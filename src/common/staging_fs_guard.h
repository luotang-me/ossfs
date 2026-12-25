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

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "disk_probe.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace OssFileSystem {

// P21 (P1-9, TosFuse disk_quota/disk_monitor + ByteFuse LocalRuntimeDirectory):
//   1. Backing-FS safety guard rejecting FUSE_SUPER_MAGIC (recursive deadlock),
//      unbounded TMPFS_MAGIC (OOM), and directories overlapping mountpoint or
//      binary installation directory.
//   2. Auto part_size-aligned staging quota calculator with 10% free reserve
//      split fairly across active mounts.
//   3. Continuous DiskMonitor tracking both byte capacity and inode exhaustion
//      (f_favail / f_files) for health checks and /metrics.

class StagingFsGuard {
 public:
  static constexpr unsigned long kFuseSuperMagic = 0x65735546UL;
  static constexpr unsigned long kTmpfsSuperMagic = 0x01021994UL;
  static constexpr unsigned long kRamfsSuperMagic = 0x858458f6UL;
  static constexpr double kDefaultReserveRatio = 0.10;

  struct BackingFsProbe {
    unsigned long fs_magic = 0;
    uint64_t total_bytes = 0;
    uint64_t avail_bytes = 0;
    uint64_t total_inodes = 0;
    uint64_t avail_inodes = 0;
    uint64_t host_mem_total_bytes = 0;
  };

  // P37-26: Fail-closed physical canonicalization (returns std::nullopt on
  // permission/symlink-loop error instead of silently falling back to lexical).
  static std::optional<std::string> canonicalize_for_overlap_checked(
      std::string_view raw) {
    if (raw.empty()) return std::nullopt;
    std::error_code ec;
    std::filesystem::path p(raw);
    std::filesystem::path canon = std::filesystem::weakly_canonical(p, ec);
    if (ec) return std::nullopt;
    std::string out = canon.string();
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
  }

  static std::string canonicalize_for_overlap(std::string_view raw) {
    auto checked = canonicalize_for_overlap_checked(raw);
    if (checked.has_value()) return *checked;
    if (raw.empty()) return {};
    std::string out = std::filesystem::path(raw).lexically_normal().string();
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
  }

  static bool paths_overlap(std::string_view a_raw, std::string_view b_raw) {
    if (a_raw.empty() || b_raw.empty()) return false;
    auto normalize_lex = [](std::string_view s) {
      std::string out = std::filesystem::path(s).lexically_normal().string();
      while (out.size() > 1 && out.back() == '/') out.pop_back();
      return out;
    };
    auto is_overlap = [](std::string_view a, std::string_view b) {
      if (a.empty() || b.empty()) return false;
      if (a == "/" || b == "/") return true;
      auto is_prefix = [](std::string_view p, std::string_view child) {
        return child == p || (child.size() > p.size() &&
                              child.compare(0, p.size(), p) == 0 &&
                              child[p.size()] == '/');
      };
      return is_prefix(a, b) || is_prefix(b, a);
    };
    // Check BOTH lexical containment and physical (weakly_canonical)
    // containment; fail closed (treat as overlapping) if canonicalization fails.
    const std::string a_lex = normalize_lex(a_raw);
    const std::string b_lex = normalize_lex(b_raw);
    if (is_overlap(a_lex, b_lex)) return true;
    auto a_phys = canonicalize_for_overlap_checked(a_raw);
    auto b_phys = canonicalize_for_overlap_checked(b_raw);
    if (!a_phys.has_value() || !b_phys.has_value()) return true;
    return is_overlap(*a_phys, *b_phys);
  }

  static uint64_t read_host_mem_total_bytes() {
    std::ifstream ifs("/proc/meminfo");
    std::string line;
    while (std::getline(ifs, line)) {
      if (line.compare(0, 9, "MemTotal:") == 0) {
        unsigned long long kb = 0;
        if (std::sscanf(line.c_str() + 9, "%llu", &kb) == 1) {
          return static_cast<uint64_t>(kb) * 1024ULL;
        }
      }
    }
    return 0;
  }

  static std::string detect_install_dir() {
    char buf[4096] = {};
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    std::string exe(buf, static_cast<size_t>(n));
    size_t slash = exe.rfind('/');
    if (slash == std::string::npos || slash == 0) return {};
    std::string bin_dir = exe.substr(0, slash);
    // P66 (G63-P0-33): When installed under a dedicated deploy tree such as
    // `<deploy_root>/bin/ossfs2`, protect the entire `<deploy_root>` (not just
    // `/bin`), while avoiding over-broadly protecting `/` or `/usr`.
    size_t pslash = bin_dir.rfind('/');
    if (pslash != std::string::npos && pslash > 0) {
      std::string leaf = bin_dir.substr(pslash + 1);
      std::string parent = bin_dir.substr(0, pslash);
      if ((leaf == "bin" || leaf == "sbin") && parent != "/usr" &&
          parent != "/usr/local" && parent != "/") {
        return parent;
      }
    }
    return bin_dir;
  }

  static bool is_forbidden_system_dir(std::string_view dir_path) {
    auto phys = canonicalize_for_overlap_checked(dir_path);
    if (!phys.has_value()) return true;
    const std::string &p = *phys;
    static const char *const kBlacklist[] = {
        "/",     "/bin",  "/sbin", "/lib",  "/lib64",
        "/usr",  "/etc",  "/proc", "/sys",  "/dev",
        "/boot", "/root", "/run/systemd",
    };
    for (const char *blk : kBlacklist) {
      std::string_view b(blk);
      if (p == b) return true;
      if (b != "/" && p.size() > b.size() &&
          p.compare(0, b.size(), b) == 0 && p[b.size()] == '/') {
        // Allow `/usr/local/var` or `/usr/tmp`? Reject all of /etc,/proc,/sys,/dev,/boot,/bin,/sbin,/lib,/lib64,/root,/run/systemd and bare /usr.
        if (b != "/usr") return true;
      }
    }
    return false;
  }

  static bool validate_probe(const BackingFsProbe &probe,
                             std::string_view dir_path,
                             std::string_view mountpoint,
                             std::string_view install_dir,
                             bool reject_unbounded_tmpfs,
                             std::string *err_out = nullptr) {
    if (is_forbidden_system_dir(dir_path)) {
      if (err_out) {
        *err_out = "staging directory " + std::string(dir_path) +
                   " resides in a forbidden system directory";
      }
      return false;
    }
    if (!mountpoint.empty() && paths_overlap(dir_path, mountpoint)) {
      if (err_out) {
        *err_out = "staging directory " + std::string(dir_path) +
                   " overlaps FUSE mountpoint " + std::string(mountpoint);
      }
      return false;
    }
    if (!install_dir.empty() && paths_overlap(dir_path, install_dir)) {
      if (err_out) {
        *err_out = "staging directory " + std::string(dir_path) +
                   " overlaps binary install directory " +
                   std::string(install_dir);
      }
      return false;
    }
    if (probe.fs_magic == kFuseSuperMagic) {
      if (err_out) {
        *err_out = "staging directory " + std::string(dir_path) +
                   " must not reside on a FUSE filesystem (FUSE_SUPER_MAGIC)";
      }
      return false;
    }
    if (reject_unbounded_tmpfs && probe.fs_magic == kRamfsSuperMagic) {
      // P76 (G71-P1-25): ramfs has no size cap and cannot be bounded with
      // `size=`; always reject when unbounded memory filesystems are disallowed.
      if (err_out) {
        *err_out = "staging directory " + std::string(dir_path) +
                   " resides on unbounded ramfs (RAMFS_MAGIC); use local disk";
      }
      return false;
    }
    if (reject_unbounded_tmpfs && probe.fs_magic == kTmpfsSuperMagic) {
      // Linux default tmpfs mounts without explicit `size=` default to 50% of
      // RAM (or >= 45% of MemTotal). Reject unbounded tmpfs to prevent silent
      // host/cgroup OOM kills during large staging uploads.
      const bool looks_unbounded =
          (probe.total_bytes == 0) ||
          (probe.host_mem_total_bytes > 0 &&
           probe.total_bytes >= (probe.host_mem_total_bytes * 45ULL) / 100ULL);
      if (looks_unbounded) {
        if (err_out) {
          *err_out = "staging directory " + std::string(dir_path) +
                     " resides on unbounded tmpfs (TMPFS_MAGIC, total=" +
                     std::to_string(probe.total_bytes) +
                     "); mount with an explicit size= cap or use local disk";
        }
        return false;
      }
    }
    return true;
  }

  static uint64_t saturating_mul_u64(uint64_t a, uint64_t b) {
    if (a == 0 || b == 0) return 0;
    unsigned __int128 prod = static_cast<unsigned __int128>(a) * b;
    if (prod > std::numeric_limits<uint64_t>::max()) {
      return std::numeric_limits<uint64_t>::max();
    }
    return static_cast<uint64_t>(prod);
  }

  static bool validate_directory(const std::string &dir_path,
                                 const std::string &mountpoint,
                                 const std::string &install_dir = {},
                                 bool reject_unbounded_tmpfs = true,
                                 std::string *err_out = nullptr) {
    // P30 (P1): Pin directory with O_DIRECTORY | O_NOFOLLOW and run fstatfs()
    // on the pinned fd to eliminate symlink/remount TOCTOU and guard against
    // f_blocks * f_bsize overflow. Also reject "/" or canonicalization errors
    // fail-closed.
    if (dir_path.empty()) {
      if (err_out) *err_out = "empty staging directory path";
      return false;
    }
    auto canon_opt = canonicalize_for_overlap_checked(dir_path);
    if (!canon_opt.has_value() || canon_opt->empty() || *canon_opt == "/") {
      if (err_out) {
        *err_out = "staging directory canonicalization failed or is root '/'";
      }
      return false;
    }
    int fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
      if (err_out) *err_out = "open(O_DIRECTORY|O_NOFOLLOW) failed for " + dir_path;
      return false;
    }
    struct statfs sfs {};
    int sr = ::fstatfs(fd, &sfs);
    ::close(fd);
    if (sr != 0) {
      if (err_out) *err_out = "fstatfs failed for " + dir_path;
      return false;
    }
    BackingFsProbe p;
    p.fs_magic = static_cast<unsigned long>(sfs.f_type);
    const uint64_t bsz = sfs.f_bsize > 0 ? static_cast<uint64_t>(sfs.f_bsize) : 4096ULL;
    p.total_bytes = saturating_mul_u64(static_cast<uint64_t>(sfs.f_blocks), bsz);
    p.avail_bytes = saturating_mul_u64(static_cast<uint64_t>(sfs.f_bavail), bsz);
    p.total_inodes = static_cast<uint64_t>(sfs.f_files);
    p.avail_inodes = static_cast<uint64_t>(sfs.f_ffree);
    p.host_mem_total_bytes = read_host_mem_total_bytes();
    const std::string eff_install =
        install_dir.empty() ? detect_install_dir() : install_dir;
    return validate_probe(p, dir_path, mountpoint, eff_install,
                          reject_unbounded_tmpfs, err_out);
  }

  // P77 (G71-P1-34): Local runtime directory installation-root admission guard
  // (inspired by ByteFuse local-runtime-directory-guard.md). Resolves symlinked
  // ancestor components even for non-existent leaf directories and rejects
  // runtime paths under `/usr/local/bin`, `/usr/local/lib/ossfs2`,
  // `/usr/local/share/ossfs2`, auto-detected install dir, or explicit
  // `install_root`.
  static bool validate_runtime_dir_not_under_install_root(
      const std::string &runtime_dir, const std::string &install_root = "",
      std::string *err_out = nullptr) {
    if (runtime_dir.empty()) {
      if (err_out) *err_out = "empty runtime directory path";
      return false;
    }
    auto resolved = canonicalize_for_overlap_checked(runtime_dir);
    if (!resolved.has_value() || resolved->empty() || *resolved == "/") {
      if (err_out) {
        *err_out = "runtime directory canonicalization failed or is root '/': " +
                   runtime_dir;
      }
      return false;
    }
    static const char *const kDefaultInstallPrefixes[] = {
        "/usr/local/bin",
        "/usr/local/lib/ossfs2",
        "/usr/local/share/ossfs2",
    };
    for (const char *pfx : kDefaultInstallPrefixes) {
      if (paths_overlap(*resolved, pfx) || paths_overlap(runtime_dir, pfx)) {
        if (err_out) {
          *err_out = "runtime directory " + runtime_dir +
                     " resolves under protected install prefix " + pfx;
        }
        return false;
      }
    }
    if (!install_root.empty()) {
      if (paths_overlap(*resolved, install_root) ||
          paths_overlap(runtime_dir, install_root)) {
        if (err_out) {
          *err_out = "runtime directory " + runtime_dir +
                     " resolves under install_root " + install_root;
        }
        return false;
      }
    } else {
      const std::string detected = detect_install_dir();
      if (!detected.empty() &&
          (paths_overlap(*resolved, detected) ||
           paths_overlap(runtime_dir, detected))) {
        if (err_out) {
          *err_out = "runtime directory " + runtime_dir +
                     " resolves under detected install directory " + detected;
        }
        return false;
      }
    }
    return true;
  }

  // P30 (P1): Detect `(st_dev, domain)` budget conflicts when multiple mounts
  // register incompatible explicit budgets on the same backing filesystem device.
  static bool register_or_check_dev_domain_budget(
      uint64_t dev_id, const std::string &domain, uint64_t quota_bytes,
      std::string *conflict_detail_out = nullptr) {
    static std::mutex mu;
    static std::unordered_map<std::string, uint64_t> registry;
    std::string key = std::to_string(dev_id) + "|" + domain;
    std::lock_guard<std::mutex> lk(mu);
    auto it = registry.find(key);
    if (it != registry.end() && it->second != quota_bytes && quota_bytes > 0 &&
        it->second > 0) {
      if (conflict_detail_out) {
        *conflict_detail_out = "dev=" + std::to_string(dev_id) +
                               " domain=" + domain + " existing=" +
                               std::to_string(it->second) + " requested=" +
                               std::to_string(quota_bytes);
      }
      return false;
    }
    if (quota_bytes > 0) registry[key] = quota_bytes;
    return true;
  }

  // Computes per-mount staging quota aligned down to `part_size` after leaving
  // `reserve_ratio` (default 10%) free disk headroom across `mount_count`.
  // P24 (P1-8) + P30: Integer 12/10 (1.2x) overcommit arithmetic avoiding
  // floating-point precision loss on multi-TB disks.
  static uint64_t compute_auto_staging_quota(
      uint64_t total_bytes, uint64_t avail_bytes, uint32_t mount_count,
      uint64_t part_size, double reserve_ratio = kDefaultReserveRatio) {
    const uint64_t eff_mounts = std::max<uint64_t>(1, mount_count);
    const uint64_t eff_part =
        std::max<uint64_t>(part_size, 4ULL * 1024 * 1024);
    const double clamped_res = std::clamp(reserve_ratio, 0.0, 0.90);
    // P58 (N-P1-06): Unknown-topology fallback ceiling (10 GiB) when
    // total_bytes == 0, and 50% capacity ceiling (`total_bytes / 2`) per host
    // so auto-staging never crowds out host OS / container disk headroom.
    constexpr uint64_t kUnknownTopologyCeilingBytes = 10ULL * 1024 * 1024 * 1024;
    if (total_bytes == 0) {
      const uint64_t capped_avail =
          std::min<uint64_t>(avail_bytes, kUnknownTopologyCeilingBytes);
      const uint64_t per_m = capped_avail / eff_mounts;
      return (per_m / eff_part) * eff_part;
    }
    const uint64_t reserve =
        static_cast<uint64_t>(static_cast<double>(total_bytes) * clamped_res);
    if (avail_bytes <= reserve) return 0;
    const uint64_t usable = std::min<uint64_t>(avail_bytes - reserve,
                                               total_bytes / 2ULL);
    uint64_t per_mount = usable / eff_mounts;
    if (eff_mounts > 2) {
      unsigned __int128 boosted =
          (static_cast<unsigned __int128>(usable) * 12ULL) /
          (static_cast<unsigned __int128>(eff_mounts) * 10ULL);
      per_mount = std::min<uint64_t>(usable, static_cast<uint64_t>(boosted));
    }
    return (per_mount / eff_part) * eff_part;
  }

  static uint64_t reconfigure_auto_quota_shares(
      const std::string &dir_path, uint32_t active_mount_count,
      uint64_t part_size, double reserve_ratio = kDefaultReserveRatio) {
    if (dir_path.empty()) return 0;
    const uint64_t eff_mounts = std::max<uint64_t>(1, active_mount_count);
    const uint64_t eff_part =
        std::max<uint64_t>(part_size, 4ULL * 1024 * 1024);
    // P68 (G63-P1-06): Never return 0 (which callers treat as UNBOUNDED!) on
    // probe timeout/failure or `avail <= reserve`; return a conservative
    // bounded fallback (10 GiB / mounts, floor 1 part) so staging stays bounded.
    constexpr uint64_t kConservativeFallbackPoolBytes =
        10ULL * 1024 * 1024 * 1024;
    auto fallback_share = [&]() -> uint64_t {
      uint64_t per_m = kConservativeFallbackPoolBytes / eff_mounts;
      uint64_t aligned = (per_m / eff_part) * eff_part;
      return std::max<uint64_t>(eff_part, aligned);
    };
    // P57 (N-P0-10): Probe via isolated DiskQuotaProbeService instead of
    // blocking the caller thread on synchronous ::statvfs().
    auto pr = DiskQuotaProbeService::global().probe(dir_path);
    if (pr.abnormal && pr.total_bytes == 0) return fallback_share();
    uint64_t q = compute_auto_staging_quota(pr.total_bytes, pr.avail_bytes,
                                            active_mount_count, part_size,
                                            reserve_ratio);
    return (q > 0) ? q : eff_part;
  }
};

inline bool validate_runtime_dir_not_under_install_root(
    const std::string &runtime_dir, const std::string &install_root = "",
    std::string *err_out = nullptr) {
  return StagingFsGuard::validate_runtime_dir_not_under_install_root(
      runtime_dir, install_root, err_out);
}

class DiskMonitor {
 public:
  struct Snapshot {
    std::string path;
    uint64_t total_bytes = 0;
    uint64_t avail_bytes = 0;
    uint64_t total_inodes = 0;
    uint64_t avail_inodes = 0;
    double free_bytes_ratio = 1.0;
    double free_inodes_ratio = 1.0;
    bool space_low = false;
    bool inodes_low = false;
    uint64_t space_alerts = 0;
    uint64_t inode_alerts = 0;
  };

  static DiskMonitor &global() {
    static DiskMonitor inst;
    return inst;
  }

  void configure_thresholds(double min_free_bytes_ratio,
                            double min_free_inodes_ratio) {
    std::lock_guard<std::mutex> lk(mu_);
    min_free_bytes_ratio_ = std::clamp(min_free_bytes_ratio, 0.0, 0.95);
    min_free_inodes_ratio_ = std::clamp(min_free_inodes_ratio, 0.0, 0.95);
  }

  Snapshot update_from_values(const std::string &path, uint64_t total_bytes,
                              uint64_t avail_bytes, uint64_t total_inodes,
                              uint64_t avail_inodes) {
    std::lock_guard<std::mutex> lk(mu_);
    last_.path = path;
    last_.total_bytes = total_bytes;
    last_.avail_bytes = avail_bytes;
    last_.total_inodes = total_inodes;
    last_.avail_inodes = avail_inodes;
    last_.free_bytes_ratio =
        (total_bytes > 0)
            ? (static_cast<double>(avail_bytes) / static_cast<double>(total_bytes))
            : 1.0;
    last_.free_inodes_ratio =
        (total_inodes > 0)
            ? (static_cast<double>(avail_inodes) / static_cast<double>(total_inodes))
            : 1.0;
    last_.space_low =
        (total_bytes > 0 && last_.free_bytes_ratio < min_free_bytes_ratio_);
    last_.inodes_low =
        (total_inodes > 0 && last_.free_inodes_ratio < min_free_inodes_ratio_);
    if (last_.space_low) {
      space_alerts_.fetch_add(1, std::memory_order_relaxed);
    }
    if (last_.inodes_low) {
      inode_alerts_.fetch_add(1, std::memory_order_relaxed);
    }
    last_.space_alerts = space_alerts_.load(std::memory_order_relaxed);
    last_.inode_alerts = inode_alerts_.load(std::memory_order_relaxed);
    return last_;
  }

  bool sample_path(const std::string &dir_path, Snapshot *out = nullptr) {
    if (dir_path.empty()) return false;
    // P57 (N-P0-10): Route disk monitoring through isolated probe worker so a
    // hung mount cannot freeze maintenance or FUSE threads.
    auto pr = DiskQuotaProbeService::global().probe(dir_path);
    if (pr.abnormal && pr.total_bytes == 0) return false;
    // P68 (G63-P1-06): Pass real probed `pr.total_inodes` so inode-exhaustion
    // alerts actually fire instead of silently dividing by 0!
    Snapshot s = update_from_values(dir_path, pr.total_bytes, pr.avail_bytes,
                                    pr.total_inodes, pr.avail_inodes);
    if (out) *out = s;
    return true;
  }

  Snapshot snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    Snapshot s = last_;
    s.space_alerts = space_alerts_.load(std::memory_order_relaxed);
    s.inode_alerts = inode_alerts_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  mutable std::mutex mu_;
  double min_free_bytes_ratio_ = 0.10;
  double min_free_inodes_ratio_ = 0.05;
  Snapshot last_;
  std::atomic<uint64_t> space_alerts_{0};
  std::atomic<uint64_t> inode_alerts_{0};
};

}  // namespace OssFileSystem

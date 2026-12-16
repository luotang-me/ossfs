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

#include "common/fuse_sys_probe.h"

#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <thread>

#include "common/cgroup_mem.h"
#include "common/erofs_export.h"
#include "common/fuse.h"
#include "common/fuse_bpf_filter.h"
#include "common/fuse_iomap.h"
#include "common/numa_affinity.h"

namespace OssFileSystem {

namespace {

bool proc_filesystems_contains(const std::string &fs_name) {
  std::ifstream ifs("/proc/filesystems");
  if (!ifs.is_open()) return false;
  std::string line;
  while (std::getline(ifs, line)) {
    std::istringstream iss(line);
    std::string a, b;
    iss >> a;
    if (a == "nodev") {
      iss >> b;
      if (b == fs_name) return true;
    } else if (a == fs_name) {
      return true;
    }
  }
  return false;
}

bool find_binary_in_path(const char *bin_name) {
  const char *path_env = std::getenv("PATH");
  if (!path_env) path_env = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/libexec";
  std::stringstream ss(path_env);
  std::string dir;
  while (std::getline(ss, dir, ':')) {
    if (dir.empty()) continue;
    std::string full = dir + "/" + bin_name;
    if (::access(full.c_str(), X_OK) == 0) return true;
  }
  std::string libexec = std::string("/usr/libexec/") + bin_name;
  return ::access(libexec.c_str(), X_OK) == 0;
}

bool read_sysfs_bool(const char *path) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  std::string s;
  std::getline(ifs, s);
  return !s.empty() && (s[0] == '1' || s[0] == 'Y' || s[0] == 'y');
}

}  // namespace

FuseSystemProbeReport run_fuse_system_probe() {
  FuseSystemProbeReport r;
  struct utsname u {};
  if (::uname(&u) == 0) {
    r.kernel_release = u.release;
    (void)std::sscanf(u.release, "%d.%d", &r.kernel_major, &r.kernel_minor);
  }
  r.libfuse_major = FUSE_MAJOR_VERSION;
  r.libfuse_minor = FUSE_MINOR_VERSION;
  r.cpu_count = std::max(1u, std::thread::hardware_concurrency());
  r.numa_nodes = static_cast<unsigned int>(
      std::max<size_t>(1, detect_numa_topology().nodes.size()));

  CgroupMemoryInfo cg = detect_cgroup_memory();
  r.cgroup_version = cg.cgroup_version;
  r.cgroup_mem_limit_bytes = cg.limit_bytes;

  r.dev_fuse_present = (::access("/dev/fuse", F_OK) == 0);
  r.kernel_fuse_uring_enabled =
      read_sysfs_bool("/sys/module/fuse/parameters/enable_uring");
#ifdef FUSE_CAP_PASSTHROUGH
  r.libfuse_passthrough = true;
#endif
#ifdef FUSE_CAP_OVER_IO_URING
  r.libfuse_io_uring = true;
#endif
#ifdef FUSE_CAP_IO_URING_BUFPOOL
  r.libfuse_io_uring_bufpool = true;
#endif
#ifdef FUSE_CAP_IO_URING_KMBUF
  r.libfuse_io_uring_kmbuf = true;
#endif
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
  r.libfuse_statx = true;
  r.libfuse_tmpfile = true;
#endif
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 19)
  r.libfuse_notify_prune = true;
#endif
#ifdef FUSE_CAP_ALLOW_IDMAP
  r.libfuse_allow_idmap = true;
#endif

  auto iomap = probe_fuse_iomap_capability();
  r.libfuse_iomap = iomap.libfuse_iomap_compiled;
  r.kernel_iomap_enabled = iomap.kernel_iomap_sysfs_enabled;
  r.bdi_sysfs_writable =
      (::access("/sys/class/bdi", R_OK | X_OK) == 0 && ::geteuid() == 0);

  auto bpf = probe_fuse_bpf_support();
  r.bpffs_available = bpf.bpffs_available;
  r.kernel_fuse_bpf_available = bpf.kernel_fuse_bpf_available;

  r.erofs_kernel_fs = proc_filesystems_contains("erofs");
  r.cachefiles_kernel_fs = proc_filesystems_contains("cachefiles");
  r.virtiofs_kernel_fs = proc_filesystems_contains("virtiofs");
  r.mkfs_erofs_installed = !find_mkfs_erofs_binary().empty();
  r.vduse_control_present = (::access("/dev/vduse/control", F_OK) == 0);
  r.virtiofsd_installed = find_binary_in_path("virtiofsd");

  std::ostringstream rec;
  rec << "--fuse_clone_fd=true --fuse_atomic_o_trunc=true --fuse_skip_access=true";
  if (r.libfuse_passthrough &&
      (r.kernel_major > 6 || (r.kernel_major == 6 && r.kernel_minor >= 9))) {
    rec << " --fuse_passthrough=true --fuse_passthrough_write=true"
        << " --fuse_passthrough_backing_pool_size=128";
  }
  if (r.libfuse_io_uring && r.kernel_fuse_uring_enabled) {
    rec << " --fuse_io_uring=on --fuse_io_uring_q_depth=32";
    if (r.libfuse_io_uring_bufpool) {
      rec << " --fuse_io_uring_bufpool=auto";
    }
  }
  if (r.bdi_sysfs_writable) {
    rec << " --fuse_bdi_read_ahead_kb=4096";
  }
  if (r.numa_nodes > 1) {
    rec << " --numa_pinning=on";
  }
  r.recommended_mount_flags = rec.str();
  return r;
}

std::string format_fuse_system_probe_text(const FuseSystemProbeReport &r) {
  auto yn = [](bool b) { return b ? "yes" : "no"; };
  std::ostringstream os;
  os << "=== ossfs2 FUSE & Kernel Acceleration Stack Probe ===\n";
  os << "Kernel Release        : " << r.kernel_release << " ("
     << r.kernel_major << "." << r.kernel_minor << ")\n";
  os << "Compiled libfuse      : " << r.libfuse_major << "."
     << r.libfuse_minor << "\n";
  os << "CPUs / NUMA Nodes     : " << r.cpu_count << " / " << r.numa_nodes
     << "\n";
  os << "Cgroup Memory         : v" << r.cgroup_version << " ("
     << (r.cgroup_mem_limit_bytes > 0
             ? std::to_string(r.cgroup_mem_limit_bytes / (1024ULL * 1024ULL)) +
                   " MiB"
             : "unlimited")
     << ")\n";
  os << "--- FUSE Core Capabilities ---\n";
  os << "  /dev/fuse           : " << yn(r.dev_fuse_present) << "\n";
  os << "  BDI sysfs tunable   : " << yn(r.bdi_sysfs_writable) << "\n";
  os << "  FUSE_PASSTHROUGH    : " << yn(r.libfuse_passthrough) << "\n";
  os << "  FUSE_IO_URING       : compiled=" << yn(r.libfuse_io_uring)
     << ", kernel_enabled=" << yn(r.kernel_fuse_uring_enabled) << "\n";
  os << "  IO_URING bufpool    : " << yn(r.libfuse_io_uring_bufpool)
     << " (kmbuf_native=" << yn(r.libfuse_io_uring_kmbuf) << ")\n";
  os << "  STATX / TMPFILE     : " << yn(r.libfuse_statx) << " / "
     << yn(r.libfuse_tmpfile) << "\n";
  os << "  NOTIFY_PRUNE/IDMAP  : " << yn(r.libfuse_notify_prune) << " / "
     << yn(r.libfuse_allow_idmap) << "\n";
  os << "  FUSE_IOMAP          : compiled=" << yn(r.libfuse_iomap)
     << ", kernel_sysfs=" << yn(r.kernel_iomap_enabled) << "\n";
  os << "--- Kernel Bypass / VM / RO Dataset Ecosystem ---\n";
  os << "  FUSE-BPF / bpffs    : fuse_bpf=" << yn(r.kernel_fuse_bpf_available)
     << ", bpffs=" << yn(r.bpffs_available) << "\n";
  os << "  EROFS / cachefiles  : erofs=" << yn(r.erofs_kernel_fs)
     << ", cachefiles=" << yn(r.cachefiles_kernel_fs)
     << ", mkfs.erofs=" << yn(r.mkfs_erofs_installed) << "\n";
  os << "  VDUSE / virtio-fs   : /dev/vduse/control="
     << yn(r.vduse_control_present)
     << ", virtiofs_fs=" << yn(r.virtiofs_kernel_fs)
     << ", virtiofsd=" << yn(r.virtiofsd_installed) << "\n";
  os << "--- Recommended Mount Flags ---\n";
  os << "  " << r.recommended_mount_flags << "\n";
  return os.str();
}

std::string format_fuse_system_probe_json(const FuseSystemProbeReport &r) {
  auto jb = [](bool b) { return b ? "true" : "false"; };
  std::ostringstream os;
  os << "{\n";
  os << "  \"kernel_release\": \"" << r.kernel_release << "\",\n";
  os << "  \"kernel_major\": " << r.kernel_major << ",\n";
  os << "  \"kernel_minor\": " << r.kernel_minor << ",\n";
  os << "  \"libfuse_version\": \"" << r.libfuse_major << "."
     << r.libfuse_minor << "\",\n";
  os << "  \"cpu_count\": " << r.cpu_count << ",\n";
  os << "  \"numa_nodes\": " << r.numa_nodes << ",\n";
  os << "  \"cgroup_version\": " << r.cgroup_version << ",\n";
  os << "  \"cgroup_mem_limit_bytes\": " << r.cgroup_mem_limit_bytes << ",\n";
  os << "  \"dev_fuse_present\": " << jb(r.dev_fuse_present) << ",\n";
  os << "  \"bdi_sysfs_writable\": " << jb(r.bdi_sysfs_writable) << ",\n";
  os << "  \"libfuse_passthrough\": " << jb(r.libfuse_passthrough) << ",\n";
  os << "  \"libfuse_io_uring\": " << jb(r.libfuse_io_uring) << ",\n";
  os << "  \"kernel_fuse_uring_enabled\": " << jb(r.kernel_fuse_uring_enabled)
     << ",\n";
  os << "  \"libfuse_io_uring_bufpool\": " << jb(r.libfuse_io_uring_bufpool)
     << ",\n";
  os << "  \"libfuse_io_uring_kmbuf\": " << jb(r.libfuse_io_uring_kmbuf)
     << ",\n";
  os << "  \"libfuse_statx\": " << jb(r.libfuse_statx) << ",\n";
  os << "  \"libfuse_tmpfile\": " << jb(r.libfuse_tmpfile) << ",\n";
  os << "  \"libfuse_notify_prune\": " << jb(r.libfuse_notify_prune) << ",\n";
  os << "  \"libfuse_allow_idmap\": " << jb(r.libfuse_allow_idmap) << ",\n";
  os << "  \"libfuse_iomap\": " << jb(r.libfuse_iomap) << ",\n";
  os << "  \"kernel_iomap_enabled\": " << jb(r.kernel_iomap_enabled) << ",\n";
  os << "  \"bpffs_available\": " << jb(r.bpffs_available) << ",\n";
  os << "  \"kernel_fuse_bpf_available\": " << jb(r.kernel_fuse_bpf_available)
     << ",\n";
  os << "  \"erofs_kernel_fs\": " << jb(r.erofs_kernel_fs) << ",\n";
  os << "  \"cachefiles_kernel_fs\": " << jb(r.cachefiles_kernel_fs) << ",\n";
  os << "  \"mkfs_erofs_installed\": " << jb(r.mkfs_erofs_installed) << ",\n";
  os << "  \"vduse_control_present\": " << jb(r.vduse_control_present) << ",\n";
  os << "  \"virtiofs_kernel_fs\": " << jb(r.virtiofs_kernel_fs) << ",\n";
  os << "  \"virtiofsd_installed\": " << jb(r.virtiofsd_installed) << ",\n";
  os << "  \"recommended_mount_flags\": \"" << r.recommended_mount_flags
     << "\"\n";
  os << "}\n";
  return os.str();
}

}  // namespace OssFileSystem

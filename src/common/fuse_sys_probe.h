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
#include <string>

namespace OssFileSystem {

// P3-2: Comprehensive host kernel / FUSE / VDUSE / virtio-fs / EROFS / BDI /
// NUMA / cgroup capability probe used by `ossfs2 sys-probe`.
struct FuseSystemProbeReport {
  std::string kernel_release;
  int kernel_major = 0;
  int kernel_minor = 0;
  int libfuse_major = 0;
  int libfuse_minor = 0;
  unsigned int cpu_count = 0;
  unsigned int numa_nodes = 1;
  uint64_t cgroup_mem_limit_bytes = 0;
  int cgroup_version = 0;

  // FUSE core & modern kernel paths
  bool dev_fuse_present = false;
  bool kernel_fuse_uring_enabled = false;
  bool libfuse_passthrough = false;
  bool libfuse_io_uring = false;
  bool libfuse_io_uring_bufpool = false;
  bool libfuse_io_uring_kmbuf = false;
  bool libfuse_statx = false;
  bool libfuse_tmpfile = false;
  bool libfuse_notify_prune = false;
  bool libfuse_allow_idmap = false;
  bool libfuse_iomap = false;
  bool kernel_iomap_enabled = false;
  bool bdi_sysfs_writable = false;

  // FUSE-BPF / EROFS / VDUSE / virtio-fs DAX ecosystem
  bool bpffs_available = false;
  bool kernel_fuse_bpf_available = false;
  bool erofs_kernel_fs = false;
  bool cachefiles_kernel_fs = false;
  bool virtiofs_kernel_fs = false;
  bool mkfs_erofs_installed = false;
  bool vduse_control_present = false;
  bool virtiofsd_installed = false;

  std::string recommended_mount_flags;
};

FuseSystemProbeReport run_fuse_system_probe();
std::string format_fuse_system_probe_text(const FuseSystemProbeReport &r);
std::string format_fuse_system_probe_json(const FuseSystemProbeReport &r);

}  // namespace OssFileSystem

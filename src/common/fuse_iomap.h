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
#include <vector>

namespace OssFileSystem {

// Logical-to-physical extent mapping descriptor aligned with Linux FIEMAP and
// upcoming FUSE_IOMAP (Linux 6.18+/7.x) data-plane bypass architecture.
struct FuseIomapExtent {
  uint64_t logical_offset = 0;
  uint64_t physical_offset = 0;
  uint64_t length = 0;
  uint32_t fiemap_flags = 0;
  bool is_unwritten = false;
  bool is_inline = false;
  bool is_delalloc = false;
  bool is_last = false;
};

struct FuseIomapCapabilityReport {
  int kernel_major = 0;
  int kernel_minor = 0;
  bool libfuse_iomap_compiled = false;
  bool kernel_iomap_sysfs_enabled = false;
  bool fiemap_ioctl_supported = true;
};

// Probes kernel & libfuse FUSE_IOMAP readiness.
FuseIomapCapabilityReport probe_fuse_iomap_capability(
    const std::string &iomap_sysfs_path =
        "/sys/module/fuse/parameters/enable_iomap");

// Queries physical extent mappings for [start_offset, start_offset + length)
// on a local backing/cache/staging file descriptor via Linux FS_IOC_FIEMAP.
// Falls back to a single synthetic logical extent (physical_offset == 0) when
// the backing filesystem (e.g. tmpfs) returns EOPNOTSUPP.
// Returns 0 on success or negative errno.
int query_file_fiemap_extents(int fd, uint64_t start_offset, uint64_t length,
                              std::vector<FuseIomapExtent> *out,
                              uint32_t max_extents = 1024);

}  // namespace OssFileSystem

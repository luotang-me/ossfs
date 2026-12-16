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

#include "common/fuse_iomap.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "common/fuse.h"

namespace OssFileSystem {

FuseIomapCapabilityReport probe_fuse_iomap_capability(
    const std::string &iomap_sysfs_path) {
  FuseIomapCapabilityReport rep;
  struct utsname u {};
  if (::uname(&u) == 0) {
    (void)std::sscanf(u.release, "%d.%d", &rep.kernel_major, &rep.kernel_minor);
  }
#ifdef FUSE_CAP_IOMAP
  rep.libfuse_iomap_compiled = true;
#endif
  int fd = ::open(iomap_sysfs_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    char c = 0;
    if (::read(fd, &c, 1) == 1 && (c == '1' || c == 'Y' || c == 'y')) {
      rep.kernel_iomap_sysfs_enabled = true;
    }
    ::close(fd);
  }
  return rep;
}

int query_file_fiemap_extents(int fd, uint64_t start_offset, uint64_t length,
                              std::vector<FuseIomapExtent> *out,
                              uint32_t max_extents) {
  if (fd < 0 || !out) return -EINVAL;
  out->clear();
  if (max_extents == 0) return 0;

  struct stat st {};
  if (::fstat(fd, &st) != 0) return -errno;
  const uint64_t file_size =
      st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0ULL;
  if (file_size == 0 || start_offset >= file_size) {
    return 0;
  }

  uint64_t end_offset = file_size;
  if (length > 0 && length < file_size - start_offset) {
    end_offset = start_offset + length;
  }

  constexpr uint32_t kBatchExtents = 64;
  std::vector<uint8_t> raw(sizeof(struct fiemap) +
                           kBatchExtents * sizeof(struct fiemap_extent));
  uint64_t cursor = start_offset;

  while (cursor < end_offset && out->size() < max_extents) {
    std::memset(raw.data(), 0, raw.size());
    auto *fm = reinterpret_cast<struct fiemap *>(raw.data());
    fm->fm_start = cursor;
    fm->fm_length = end_offset - cursor;
    fm->fm_flags = FIEMAP_FLAG_SYNC;
    fm->fm_extent_count = std::min<uint32_t>(
        kBatchExtents,
        static_cast<uint32_t>(max_extents - out->size()));

    if (::ioctl(fd, FS_IOC_FIEMAP, fm) != 0) {
      int err = errno;
      if (err == EOPNOTSUPP || err == ENOTTY || err == EINVAL) {
        // Filesystems such as tmpfs/ramfs lack FS_IOC_FIEMAP; expose a single
        // synthetic extent covering [start_offset, end_offset) so callers can
        // stay uniform across ext4/xfs/tmpfs.
        out->clear();
        FuseIomapExtent synth;
        synth.logical_offset = start_offset;
        synth.physical_offset = 0;
        synth.length = end_offset - start_offset;
        synth.is_last = true;
        out->push_back(synth);
        return 0;
      }
      return -err;
    }

    if (fm->fm_mapped_extents == 0) {
      break;
    }

    bool reached_last = false;
    for (uint32_t i = 0; i < fm->fm_mapped_extents; ++i) {
      const struct fiemap_extent &fe = fm->fm_extents[i];
      FuseIomapExtent ext;
      ext.logical_offset = fe.fe_logical;
      ext.physical_offset = fe.fe_physical;
      ext.length = fe.fe_length;
      ext.fiemap_flags = fe.fe_flags;
      ext.is_unwritten = (fe.fe_flags & FIEMAP_EXTENT_UNWRITTEN) != 0;
      ext.is_inline = (fe.fe_flags & FIEMAP_EXTENT_DATA_INLINE) != 0;
      ext.is_delalloc = (fe.fe_flags & FIEMAP_EXTENT_DELALLOC) != 0;
      ext.is_last = (fe.fe_flags & FIEMAP_EXTENT_LAST) != 0;
      out->push_back(ext);

      uint64_t next_cursor = fe.fe_logical + fe.fe_length;
      if (next_cursor <= cursor) {
        reached_last = true;
        break;
      }
      cursor = next_cursor;
      if (ext.is_last || cursor >= end_offset) {
        reached_last = true;
        break;
      }
    }
    if (reached_last) break;
  }

  return 0;
}

}  // namespace OssFileSystem

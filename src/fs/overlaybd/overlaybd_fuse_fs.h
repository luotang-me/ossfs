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
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/filesystem.h"
#include "fs/tiered_cache/tiered_cache_pipeline.h"
#include "overlaybd_image_fs.h"
#include "overlaybd_reader.h"

namespace OssFileSystem {
namespace overlaybd {

// Declarative OverlayBD layer specification (compatible with standard
// OverlayBD `config.v1.json` lowers[] entries as well as direct CLI flags).
struct OverlayBdLayerSpec {
  std::string file;        // Layer blob path (local path or tiered-cache key)
  std::string dir;         // Optional directory prefix (config.v1.json style)
  std::string target_file; // Optional TurboOCI backing OCI `.tar` / `.tar.gz`
  std::string gzip_index;  // Optional TurboOCI `ddgzidx` index for target_file
  std::string version;     // Optional ETag/digest for TieredCachePipeline
  uint64_t file_size = 0;  // Required when reading via TieredCachePipeline
  uint64_t target_size = 0;
  uint64_t gzip_index_size = 0;
};

struct OverlayBdImageSpec {
  std::vector<OverlayBdLayerSpec> lowers;  // Bottom (base) -> Top (delta)
  // Optional extra external devices for multi-device EROFS images:
  std::vector<OverlayBdLayerSpec> extra_devices;
  // Optional OSSFS2 TieredCachePipeline backing remote layers (e.g. Local SHM
  // -> FIEMAP zero-.meta / ChunkBlock / Sparse SSD -> P2P Agent -> Root -> S3).
  std::shared_ptr<tiered_cache::TieredCachePipeline> tiered_cache;
  std::string tiered_scope = "overlaybd";
  uint64_t tiered_block_size = 1024ULL * 1024;
  size_t zfile_block_cache_entries = 64;
};

// Parses an OverlayBD `config.v1.json` document into `OverlayBdImageSpec`.
int parse_overlaybd_config_json(std::string_view json_text,
                                OverlayBdImageSpec *out,
                                std::string *err_out = nullptr);

// Opens a complete OverlayBD image stack (supporting single raw/ZFile Ext4 or
// EROFS, multi-layer ZFile+LSMT+Ext4/EROFS, and TurboOCI WarpFile/xattr +
// GzIndex `.tar.gz`) over local files or OSSFS2's TieredCachePipeline.
std::shared_ptr<IReadOnlyImageFs> open_overlaybd_image(
    const OverlayBdImageSpec &spec, std::string *err_out = nullptr);

// Read-only Linux FUSE Low-Level filesystem (`IFileSystemFuseLL`) exposing any
// compressed OverlayBD (ZFile+LSMT+Ext4 / EROFS / TurboOCI) image as a standard
// POSIX directory tree suitable as a Linux kernel OverlayFS `lowerdir`.
//
// Kernel OverlayFS lowerdir invariants preserved:
//   - Deterministic collision-free inode mapping with root pinned to nodeid 1.
//   - Immutable `keep_page_cache = true` on read-only open().
//   - Clean `-ENODATA` on absent xattrs (`trusted.overlay.*` / `user.overlay.*`).
//   - Clean `-EROFS` on all mutating syscalls (writes go to OverlayFS upperdir).
class OverlayBdFuseFs : public IFileSystemFuseLL {
 public:
  explicit OverlayBdFuseFs(std::shared_ptr<IReadOnlyImageFs> image_fs,
                           size_t dir_cache_max_entries = 4096);
  ~OverlayBdFuseFs() override = default;

  std::shared_ptr<IReadOnlyImageFs> image_fs() const { return image_; }
  std::string fs_type_name() const {
    return image_ ? image_->fs_type_name() : "none";
  }

  // Convenience path resolution helper (for CLI `--inspect-only` & tests).
  int resolve_path(std::string_view abs_path, uint64_t *nodeid_out,
                   struct stat *st_out) const;
  std::string inspect_summary_json() const;

  // Formats the exact Linux `mount -t overlay` command to layer a writable
  // upperdir on top of this read-only FUSE lowerdir.
  static std::string format_overlayfs_mount_cmd(const std::string &lowerdir,
                                                const std::string &upperdir,
                                                const std::string &workdir,
                                                const std::string &merged);

  // IFileSystemFuseLL overrides:
  int lookup(uint64_t parent, std::string_view name, uint64_t *nodeid,
             struct stat *stbuf) override;
  int forget(uint64_t nodeid, uint64_t nlookup) override;
  int getattr(uint64_t nodeid, struct stat *stbuf) override;
  int setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
              struct fuse_file_info *fi = nullptr, uid_t caller_uid = 0,
              gid_t caller_gid = 0) override;
  int statfs(struct statvfs *stbuf) override;
  int rename(uint64_t old_parent, std::string_view old_name,
             uint64_t new_parent, std::string_view new_name,
             unsigned int flags) override;
  int unlink(uint64_t parent, std::string_view name, uid_t caller_uid = 0,
             gid_t caller_gid = 0) override;

  int open(uint64_t nodeid, int flags, void **fh,
           bool *keep_page_cache) override;
  int creat(uint64_t parent, std::string_view name, int flags, mode_t mode,
            uid_t uid, gid_t gid, mode_t umask, uint64_t *nodeid,
            struct stat *stbuf, void **fh) override;
  ssize_t read(uint64_t nodeid, void *fh, size_t size, off_t off,
               std::function<void(void *buf, size_t size)> read_cb) override;
  ssize_t read_into(uint64_t nodeid, void *fh, char *dst_buf, size_t size,
                    off_t off) override;
  ssize_t write(uint64_t nodeid, void *fh, const char *buf, size_t size,
                off_t off) override;
  ssize_t write_buf(uint64_t nodeid, void *fh, struct fuse_bufvec *bufv,
                    off_t off) override;
  int fsync(uint64_t nodeid, void *fh, bool datasync) override;
  int flush(uint64_t nodeid, void *fh) override;
  int release(uint64_t nodeid, void *fh) override;

  int opendir(uint64_t nodeid, struct fuse_file_info *fi) override;
  int readdir(uint64_t nodeid, off_t off, void *dh,
              int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                            const struct stat *stbuf, off_t off),
              void *filler_ctx, int (*is_interrupted)(void *ctx),
              bool readdirplus, void *interrupted_ctx) override;
  int releasedir(uint64_t nodeid, void *dh) override;
  int mkdir(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
            gid_t gid, mode_t umask, uint64_t *nodeid,
            struct stat *stbuf) override;
  int rmdir(uint64_t parent, std::string_view name) override;
  int symlink(uint64_t parent, std::string_view name, std::string_view link,
              uid_t uid, gid_t gid, uint64_t *nodeid,
              struct stat *stbuf) override;
  ssize_t readlink(uint64_t nodeid, char *buf, size_t size) override;

  int access(uint64_t nodeid, int mask, uid_t caller_uid,
             gid_t caller_gid) override;
  int getxattr(uint64_t nodeid, const char *name, char *value,
               size_t size) override;
  int listxattr(uint64_t nodeid, char *list, size_t size) override;
  int setxattr(uint64_t nodeid, const char *name, const char *value,
               size_t size, int flags) override;
  int removexattr(uint64_t nodeid, const char *name) override;

 private:
  static constexpr uint64_t kFuseRootNodeId = 1;
  static constexpr uint64_t kEscapedIno1 = 0x4000000000000001ULL;

  struct OpenFileHandle {
    uint64_t img_ino = 0;
  };
  struct OpenDirHandle {
    uint64_t img_ino = 0;
    std::vector<ImageDirent> entries;
  };

  uint64_t to_wire_ino(uint64_t img_ino) const;
  uint64_t to_img_ino(uint64_t wire_ino) const;
  int cached_getattr(uint64_t img_ino, struct stat *st_out) const;
  int cached_readdir(uint64_t img_ino, std::vector<ImageDirent> *out) const;

  std::shared_ptr<IReadOnlyImageFs> image_;
  uint64_t root_img_ino_ = 0;
  size_t cache_max_ = 4096;

  mutable std::mutex cache_mu_;
  mutable std::unordered_map<uint64_t, struct stat> attr_cache_;
  mutable std::unordered_map<uint64_t, std::vector<ImageDirent>> dir_cache_;
};

}  // namespace overlaybd
}  // namespace OssFileSystem

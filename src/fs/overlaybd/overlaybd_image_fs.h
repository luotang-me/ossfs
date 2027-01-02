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

#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/virtual_archive.h"
#include "overlaybd_reader.h"

namespace OssFileSystem {
namespace overlaybd {

struct ImageDirent {
  uint64_t ino = 0;
  std::string name;
  uint8_t d_type = 0;  // DT_REG, DT_DIR, DT_LNK, ...
};

struct ImageXattr {
  std::string name;
  std::string value;
};

struct ImageOpenOptions {
  // Optional backing OCI `.tar` or `GzIndexReader` (`.tar.gz` + `ddgzidx`)
  // for TurboOCI files carrying `user.overlaybd.tar_offset` /
  // `trusted.overlaybd.tar_offset` xattrs.
  std::shared_ptr<IBlockReader> turbo_oci_tar_reader;
  // Optional extra external devices for EROFS multi-device chunk-based images
  // (index 0 corresponds to EROFS device_id == 1).
  std::vector<std::shared_ptr<IBlockReader>> extra_devices;
};

// Unified read-only filesystem reader abstraction over any random-access
// IBlockReader (ZFile, LSMT stack, TurboOCI WarpFile, local image, or
// TieredCachePipeline).
class IReadOnlyImageFs {
 public:
  virtual ~IReadOnlyImageFs() = default;

  virtual std::string fs_type_name() const = 0;
  virtual uint64_t root_ino() const = 0;
  virtual uint32_t block_size() const = 0;

  virtual int getattr(uint64_t ino, struct stat *st_out) const = 0;
  virtual int lookup(uint64_t parent_ino, std::string_view name,
                     uint64_t *child_ino_out, struct stat *st_out) const = 0;
  virtual int readdir(uint64_t dir_ino,
                      std::vector<ImageDirent> *out) const = 0;
  virtual ssize_t read_file(uint64_t ino, uint64_t off, void *dst,
                            size_t len) const = 0;
  virtual int readlink(uint64_t ino, std::string *target_out) const = 0;
  virtual int getxattr(uint64_t ino, std::string_view name,
                       std::string *val_out) const = 0;
  virtual int listxattr(uint64_t ino,
                        std::vector<std::string> *names_out) const = 0;
  virtual int statfs(struct statvfs *stv_out) const = 0;
};

// Native self-contained read-only Ext2/Ext3/Ext4 filesystem parser (zero
// libext2fs link dependency): supports 32/64-bit group descriptors, 128/256B
// inodes, Ext4 extent trees (0xF30A) + legacy direct/indirect blocks, linear &
// HTree directories, fast & block symlinks, inline/external xattrs, and
// TurboOCI tar-offset xattr redirection.
class Ext4ImageFs : public IReadOnlyImageFs {
 public:
  static bool probe(const IBlockReader &dev);
  static std::shared_ptr<Ext4ImageFs> open(std::shared_ptr<IBlockReader> dev,
                                           const ImageOpenOptions &opts = {},
                                           std::string *err_out = nullptr);

  std::string fs_type_name() const override { return "ext4"; }
  uint64_t root_ino() const override { return 2; }
  uint32_t block_size() const override { return block_size_; }

  int getattr(uint64_t ino, struct stat *st_out) const override;
  int lookup(uint64_t parent_ino, std::string_view name,
             uint64_t *child_ino_out, struct stat *st_out) const override;
  int readdir(uint64_t dir_ino, std::vector<ImageDirent> *out) const override;
  ssize_t read_file(uint64_t ino, uint64_t off, void *dst,
                    size_t len) const override;
  int readlink(uint64_t ino, std::string *target_out) const override;
  int getxattr(uint64_t ino, std::string_view name,
               std::string *val_out) const override;
  int listxattr(uint64_t ino,
                std::vector<std::string> *names_out) const override;
  int statfs(struct statvfs *stv_out) const override;

 private:
  struct ParsedInode {
    uint64_t ino = 0;
    uint16_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t size = 0;
    uint32_t atime = 0;
    uint32_t ctime = 0;
    uint32_t mtime = 0;
    uint16_t links = 0;
    uint64_t blocks_512 = 0;
    uint32_t flags = 0;
    uint64_t file_acl_blk = 0;
    uint16_t extra_isize = 0;
    uint8_t raw_i_block[60] = {};
    std::vector<uint8_t> raw_inode;
  };

  Ext4ImageFs() = default;

  int read_inode(uint64_t ino, ParsedInode *out) const;
  int read_inode_data(const ParsedInode &in, uint64_t off, void *dst,
                      size_t len) const;
  int map_extent_block(const ParsedInode &in, uint32_t lblk, uint64_t *pblk_out,
                       uint32_t *contig_blks_out, bool *is_hole_out) const;
  int map_indirect_block(const ParsedInode &in, uint32_t lblk,
                         uint64_t *pblk_out, bool *is_hole_out) const;
  void parse_inode_xattrs(const ParsedInode &in,
                          std::vector<ImageXattr> *out) const;
  bool try_get_turbo_tar_offset(const ParsedInode &in,
                                uint64_t *tar_off_out) const;

  std::shared_ptr<IBlockReader> dev_;
  ImageOpenOptions opts_;
  uint32_t block_size_ = 4096;
  uint32_t inode_size_ = 256;
  uint32_t desc_size_ = 32;
  uint32_t inodes_count_ = 0;
  uint64_t blocks_count_ = 0;
  uint32_t first_data_block_ = 0;
  uint32_t blocks_per_group_ = 0;
  uint32_t inodes_per_group_ = 0;
  uint32_t feature_incompat_ = 0;
  std::vector<uint64_t> group_inode_tables_;
};

// Native self-contained read-only EROFS filesystem parser: supports compact
// (32B) & extended (64B) inodes, FLAT_PLAIN, FLAT_INLINE, CHUNK_BASED (with
// optional multi-device chunk indexes), compressed Z_EROFS (COMPRESSED_FULL &
// COMPRESSED_COMPACT with LZ4 / ZSTD / DEFLATE + big pclusters), sorted dirent
// lookup, symlinks, inline/shared xattrs, and TurboOCI tar-offset redirection.
class ErofsImageFs : public IReadOnlyImageFs {
 public:
  static bool probe(const IBlockReader &dev);
  static std::shared_ptr<ErofsImageFs> open(std::shared_ptr<IBlockReader> dev,
                                            const ImageOpenOptions &opts = {},
                                            std::string *err_out = nullptr);

  std::string fs_type_name() const override { return "erofs"; }
  uint64_t root_ino() const override { return root_nid_; }
  uint32_t block_size() const override { return block_size_; }

  int getattr(uint64_t ino, struct stat *st_out) const override;
  int lookup(uint64_t parent_ino, std::string_view name,
             uint64_t *child_ino_out, struct stat *st_out) const override;
  int readdir(uint64_t dir_ino, std::vector<ImageDirent> *out) const override;
  ssize_t read_file(uint64_t ino, uint64_t off, void *dst,
                    size_t len) const override;
  int readlink(uint64_t ino, std::string *target_out) const override;
  int getxattr(uint64_t ino, std::string_view name,
               std::string *val_out) const override;
  int listxattr(uint64_t ino,
                std::vector<std::string> *names_out) const override;
  int statfs(struct statvfs *stv_out) const override;

 private:
  struct ParsedInode {
    uint64_t nid = 0;
    uint16_t format = 0;
    uint8_t datalayout = 0;
    uint16_t xattr_icount = 0;
    uint16_t mode = 0;
    uint32_t nlink = 1;
    uint64_t size = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t mtime_sec = 0;
    uint32_t mtime_nsec = 0;
    uint32_t ino_num = 0;
    uint64_t raw_blkaddr = 0;  // startblk (flat) or compressed blocks
    uint16_t chunk_format = 0;
    uint32_t rdev = 0;
    uint32_t isize = 32;
    uint32_t xattr_isize = 0;
    uint64_t iloc = 0;  // byte offset of inode in image
  };

  struct ZMapHeader {
    uint16_t advise = 0;
    uint8_t alg_head1 = 0;
    uint8_t alg_head2 = 0;
    uint8_t lclusterbits = 12;
    uint16_t idata_size = 0;
    uint32_t fragmentoff = 0;
    bool is_fragment_inode = false;
  };

  struct ZLcluster {
    uint8_t type = 0;  // 0=PLAIN, 1=HEAD1, 2=NONHEAD, 3=HEAD2
    uint32_t clusterofs = 0;
    uint32_t pblk = 0;
    uint32_t delta0 = 0;
    uint32_t delta1 = 0;
    uint32_t compressedblks = 0;
  };

  ErofsImageFs() = default;

  uint64_t nid_to_iloc(uint64_t nid) const {
    return static_cast<uint64_t>(meta_blkaddr_) * block_size_ + nid * 32ULL;
  }
  int read_inode(uint64_t nid, ParsedInode *out) const;
  ssize_t read_inode_bytes(const ParsedInode &in, uint64_t off, void *dst,
                           size_t len) const;
  ssize_t read_chunk_based(const ParsedInode &in, uint64_t off, void *dst,
                           size_t len) const;
  ssize_t read_z_erofs(const ParsedInode &in, uint64_t off, void *dst,
                       size_t len) const;
  int load_z_header(const ParsedInode &in, ZMapHeader *zh_out,
                    uint64_t *idx_base_out) const;
  int load_z_lcluster(const ParsedInode &in, const ZMapHeader &zh,
                      uint64_t idx_base, uint32_t lcn, bool lookahead,
                      ZLcluster *out) const;
  void parse_inode_xattrs(const ParsedInode &in,
                          std::vector<ImageXattr> *out) const;
  bool try_get_turbo_tar_offset(const ParsedInode &in,
                                uint64_t *tar_off_out) const;

  std::shared_ptr<IBlockReader> dev_;
  ImageOpenOptions opts_;
  uint8_t blkszbits_ = 12;
  uint32_t block_size_ = 4096;
  uint32_t meta_blkaddr_ = 0;
  uint32_t xattr_blkaddr_ = 0;
  uint64_t root_nid_ = 0;
  uint64_t inos_ = 0;
  uint64_t total_blocks_ = 0;
  uint64_t epoch_ = 0;
  uint32_t fixed_nsec_ = 0;
  uint32_t feature_incompat_ = 0;
  uint16_t extra_devices_ = 0;
  uint64_t packed_nid_ = 0;
};

// Auto-detects filesystem format (EROFS or Ext2/3/4) on `dev` (unwrapping
// ZFile automatically if `dev` is a single compressed filesystem image!) and
// opens the matching IReadOnlyImageFs implementation.
std::shared_ptr<IReadOnlyImageFs> open_image_fs(
    std::shared_ptr<IBlockReader> dev, const ImageOpenOptions &opts = {},
    std::string *err_out = nullptr);

// Read-only POSIX virtual directory tree over a `.tar` or `.tar.gz` archive
// (e.g. WebDataset shards / OCI layers) backed by `TarVirtualArchive` (and
// optional `GzIndexReader` for zero-RAM O(1) random access over `.tar.gz`).
// Directly mountable via `OverlayBdFuseFs` (`ossfs2 archive-mount`).
class TarArchiveImageFs : public IReadOnlyImageFs {
 public:
  static std::shared_ptr<TarArchiveImageFs> open(
      std::shared_ptr<IBlockReader> archive_dev,
      std::shared_ptr<IBlockReader> gz_index_dev = nullptr,
      std::string *err_out = nullptr);

  std::string fs_type_name() const override { return fs_type_; }
  uint64_t root_ino() const override { return 1; }
  uint32_t block_size() const override { return 4096; }

  int getattr(uint64_t ino, struct stat *st_out) const override;
  int lookup(uint64_t parent_ino, std::string_view name,
             uint64_t *child_ino_out, struct stat *st_out) const override;
  int readdir(uint64_t dir_ino, std::vector<ImageDirent> *out) const override;
  ssize_t read_file(uint64_t ino, uint64_t off, void *dst,
                    size_t len) const override;
  int readlink(uint64_t ino, std::string *target_out) const override;
  int getxattr(uint64_t ino, std::string_view name,
               std::string *val_out) const override;
  int listxattr(uint64_t ino,
                std::vector<std::string> *names_out) const override;
  int statfs(struct statvfs *stv_out) const override;

 private:
  void fill_stat(uint64_t ino, const TarVirtualArchive::Entry &e,
                 struct stat *st_out) const;

  std::string fs_type_ = "tar";
  std::shared_ptr<IBlockReader> backing_dev_;
  TarVirtualArchive archive_;
  std::vector<std::string> ino_to_path_;  // 1-based (index 0 unused)
  std::unordered_map<std::string, uint64_t> path_to_ino_;
};

}  // namespace overlaybd
}  // namespace OssFileSystem

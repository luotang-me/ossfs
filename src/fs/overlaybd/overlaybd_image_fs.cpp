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

#include "overlaybd_image_fs.h"

#include <dirent.h>
#include <errno.h>
#include <zlib.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>

#include "oss/clouddrive/cd_lz4.h"

namespace OssFileSystem {
namespace overlaybd {

namespace {

inline uint16_t rd_le16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd_le32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd_le64(const uint8_t *p) {
  return static_cast<uint64_t>(rd_le32(p)) |
         (static_cast<uint64_t>(rd_le32(p + 4)) << 32);
}

inline uint64_t round_up_u64(uint64_t v, uint64_t a) {
  return (v + a - 1) & ~(a - 1);
}

inline uint8_t mode_to_dtype(uint16_t mode) {
  switch (mode & S_IFMT) {
    case S_IFREG:
      return DT_REG;
    case S_IFDIR:
      return DT_DIR;
    case S_IFLNK:
      return DT_LNK;
    case S_IFCHR:
      return DT_CHR;
    case S_IFBLK:
      return DT_BLK;
    case S_IFIFO:
      return DT_FIFO;
    case S_IFSOCK:
      return DT_SOCK;
    default:
      return DT_UNKNOWN;
  }
}

bool parse_turbo_offset_value(const std::string &val, uint64_t *off_out) {
  if (val.empty()) return false;
  if (val.size() == sizeof(uint64_t)) {
    // Check if printable ASCII digits first; otherwise treat as little-endian u64.
    bool all_digits = true;
    for (unsigned char c : val) {
      if (c < '0' || c > '9') {
        all_digits = false;
        break;
      }
    }
    if (!all_digits) {
      *off_out = rd_le64(reinterpret_cast<const uint8_t *>(val.data()));
      return true;
    }
  }
  char *endp = nullptr;
  unsigned long long parsed = std::strtoull(val.c_str(), &endp, 0);
  if (endp == val.c_str()) return false;
  *off_out = static_cast<uint64_t>(parsed);
  return true;
}

std::string xattr_prefix_for_index(uint8_t idx) {
  switch (idx) {
    case 1:
      return "user.";
    case 2:
      return "system.posix_acl_access";
    case 3:
      return "system.posix_acl_default";
    case 4:
      return "trusted.";
    case 5:
      return "lustre.";
    case 6:
      return "security.";
    default:
      return {};
  }
}

// ==================== Ext4 Constants ====================
static constexpr uint16_t kExt4SuperMagic = 0xEF53u;
static constexpr uint32_t kExt4Incompat64Bit = 0x0080u;
static constexpr uint32_t kExt4ExtentsFl = 0x00080000u;
static constexpr uint16_t kExt4ExtentMagic = 0xF30Au;
static constexpr uint32_t kExt4XattrMagic = 0xEA020000u;

// ==================== EROFS Constants ====================
static constexpr uint32_t kErofsSuperMagic = 0xE0F5E1E2u;
static constexpr uint64_t kErofsSuperOffset = 1024ULL;
static constexpr uint32_t kErofsIncompatZeroPadding = 0x0001u;
static constexpr uint32_t kErofsIncompat48Bit = 0x0080u;
static constexpr uint8_t kErofsLayoutFlatPlain = 0;
static constexpr uint8_t kErofsLayoutCompressedFull = 1;
static constexpr uint8_t kErofsLayoutFlatInline = 2;
static constexpr uint8_t kErofsLayoutCompressedCompact = 3;
static constexpr uint8_t kErofsLayoutChunkBased = 4;

static constexpr uint8_t kErofsCompLz4 = 0;
static constexpr uint8_t kErofsCompDeflate = 2;
static constexpr uint8_t kErofsCompZstd = 3;

static constexpr uint16_t kZErofsAdviseCompacted2B = 0x0001u;
static constexpr uint16_t kZErofsAdviseBigPcluster1 = 0x0002u;
static constexpr uint16_t kZErofsAdviseBigPcluster2 = 0x0004u;
static constexpr uint16_t kZErofsAdviseInlinePcluster = 0x0008u;

static constexpr uint8_t kZErofsLclusterPlain = 0;
static constexpr uint8_t kZErofsLclusterHead1 = 1;
static constexpr uint8_t kZErofsLclusterNonhead = 2;
static constexpr uint8_t kZErofsLclusterHead2 = 3;
static constexpr uint16_t kZErofsLiD0Cblkcnt = (1u << 11);

uint32_t decode_erofs_compacted_bits(uint32_t lobits, const uint8_t *in,
                                     uint32_t bit_pos, uint8_t *type_out) {
  const uint32_t byte_off = bit_pos / 8;
  const uint32_t bit_shift = bit_pos & 7u;
  uint32_t v = rd_le32(in + byte_off) >> bit_shift;
  const uint32_t lo = v & ((1u << lobits) - 1u);
  *type_out = static_cast<uint8_t>((v >> lobits) & 3u);
  return lo;
}

uint32_t get_erofs_compacted_la_dist(uint32_t lobits, uint32_t encodebits,
                                     uint32_t vcnt, const uint8_t *in, int i) {
  uint32_t d1 = 0;
  for (; i < static_cast<int>(vcnt); ++i) {
    uint8_t type = 0;
    uint32_t lo = decode_erofs_compacted_bits(lobits, in, encodebits * i, &type);
    if (type != kZErofsLclusterNonhead) return d1;
    ++d1;
    if (i + 1 == static_cast<int>(vcnt)) {
      if (lo & kZErofsLiD0Cblkcnt) return d1;
      return d1 + lo - 1;
    }
  }
  return d1;
}

uint32_t erofs_strip_leading_zeros(const uint8_t *buf, uint32_t len) {
  uint32_t m = 0;
  while (m < len && buf[m] == 0) ++m;
  return m;
}

int decompress_erofs_lz4_partial(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t target_out) {
  if (target_out == 0) return 0;
  if (!src || !dst || src_len == 0) return -EIO;
  const uint8_t *ip = src;
  const uint8_t *const iend = src + src_len;
  uint8_t *op = dst;
  uint8_t *const oend = dst + target_out;

  while (ip < iend && op < oend) {
    const uint8_t token = *ip++;
    size_t lit_len = token >> 4;
    if (lit_len == 15) {
      while (ip < iend) {
        const uint8_t s = *ip++;
        lit_len += s;
        if (s != 255) break;
      }
    }
    if (lit_len > static_cast<size_t>(iend - ip)) return -EIO;
    const size_t copy_lit =
        std::min<size_t>(lit_len, static_cast<size_t>(oend - op));
    if (copy_lit > 0) {
      std::memcpy(op, ip, copy_lit);
      op += copy_lit;
    }
    ip += lit_len;
    if (op >= oend) return 0;
    if (ip >= iend) return -EIO;

    if (static_cast<size_t>(iend - ip) < 2) return -EIO;
    const uint16_t offset = rd_le16(ip);
    ip += 2;
    if (offset == 0 || offset > static_cast<size_t>(op - dst)) return -EIO;

    size_t match_len = (token & 0x0Fu) + 4;
    if ((token & 0x0Fu) == 15) {
      while (ip < iend) {
        const uint8_t s = *ip++;
        match_len += s;
        if (s != 255) break;
      }
    }
    const size_t copy_match =
        std::min<size_t>(match_len, static_cast<size_t>(oend - op));
    const uint8_t *mp = op - offset;
    for (size_t k = 0; k < copy_match; ++k) {
      op[k] = mp[k];
    }
    op += copy_match;
  }
  return (op >= oend) ? 0 : -EIO;
}

int decompress_erofs_deflate(const uint8_t *src, size_t src_len, uint8_t *dst,
                             size_t dst_len) {
  z_stream strm{};
  if (inflateInit2(&strm, -15) != Z_OK) return -EIO;
  strm.next_in = const_cast<Bytef *>(src);
  strm.avail_in = static_cast<uInt>(src_len);
  strm.next_out = dst;
  strm.avail_out = static_cast<uInt>(dst_len);
  int ret = inflate(&strm, Z_FINISH);
  const size_t got = dst_len - strm.avail_out;
  inflateEnd(&strm);
  if ((ret != Z_STREAM_END && ret != Z_OK && ret != Z_BUF_ERROR) ||
      got < dst_len) {
    return -EIO;
  }
  return 0;
}

}  // namespace

// ==================== Ext4ImageFs ====================

bool Ext4ImageFs::probe(const IBlockReader &dev) {
  if (dev.size() < 2048) return false;
  uint8_t sb[1024];
  if (dev.pread(sb, sizeof(sb), 1024) != static_cast<ssize_t>(sizeof(sb))) {
    return false;
  }
  return rd_le16(sb + 56) == kExt4SuperMagic;
}

std::shared_ptr<Ext4ImageFs> Ext4ImageFs::open(
    std::shared_ptr<IBlockReader> dev, const ImageOpenOptions &opts,
    std::string *err_out) {
  if (!dev || dev->size() < 2048) {
    if (err_out) *err_out = "device too small for ext4";
    return nullptr;
  }
  uint8_t sb[1024];
  if (dev->pread(sb, sizeof(sb), 1024) != static_cast<ssize_t>(sizeof(sb))) {
    if (err_out) *err_out = "failed to read ext4 superblock";
    return nullptr;
  }
  if (rd_le16(sb + 56) != kExt4SuperMagic) {
    if (err_out) *err_out = "invalid ext4 superblock magic";
    return nullptr;
  }

  auto fs = std::shared_ptr<Ext4ImageFs>(new Ext4ImageFs());
  fs->dev_ = std::move(dev);
  fs->opts_ = opts;
  fs->inodes_count_ = rd_le32(sb + 0);
  const uint32_t blk_lo = rd_le32(sb + 4);
  const uint32_t log_bs = rd_le32(sb + 24);
  if (log_bs > 6) {
    if (err_out) *err_out = "invalid ext4 s_log_block_size";
    return nullptr;
  }
  fs->block_size_ = 1024u << log_bs;
  fs->first_data_block_ = rd_le32(sb + 20);
  fs->blocks_per_group_ = rd_le32(sb + 32);
  fs->inodes_per_group_ = rd_le32(sb + 40);
  const uint32_t rev_level = rd_le32(sb + 76);
  fs->inode_size_ = (rev_level == 0) ? 128u : rd_le16(sb + 88);
  if (fs->inode_size_ < 128u) fs->inode_size_ = 128u;
  fs->feature_incompat_ = rd_le32(sb + 96);
  const bool is_64bit = (fs->feature_incompat_ & kExt4Incompat64Bit) != 0;
  uint16_t raw_desc = rd_le16(sb + 254);
  fs->desc_size_ = (is_64bit && raw_desc >= 64) ? raw_desc : 32u;
  const uint32_t blk_hi = is_64bit ? rd_le32(sb + 336) : 0u;
  fs->blocks_count_ =
      static_cast<uint64_t>(blk_lo) | (static_cast<uint64_t>(blk_hi) << 32);

  if (fs->blocks_per_group_ == 0 || fs->inodes_per_group_ == 0) {
    if (err_out) *err_out = "invalid ext4 group geometry";
    return nullptr;
  }

  const uint64_t num_groups =
      (fs->blocks_count_ - fs->first_data_block_ + fs->blocks_per_group_ - 1) /
      fs->blocks_per_group_;
  if (num_groups == 0 || num_groups > 1000000ULL) {
    if (err_out) *err_out = "invalid ext4 group count";
    return nullptr;
  }

  // Block Group Descriptor Table starts in the block immediately following SB.
  const uint64_t gdt_blk = (fs->block_size_ == 1024) ? 2ULL : 1ULL;
  const uint64_t gdt_off = gdt_blk * fs->block_size_;
  const size_t gdt_bytes = static_cast<size_t>(num_groups * fs->desc_size_);
  std::vector<uint8_t> gdt(gdt_bytes);
  if (fs->dev_->pread(gdt.data(), gdt.size(), gdt_off) !=
      static_cast<ssize_t>(gdt.size())) {
    if (err_out) *err_out = "failed to read ext4 block group descriptors";
    return nullptr;
  }
  fs->group_inode_tables_.resize(static_cast<size_t>(num_groups));
  for (size_t g = 0; g < num_groups; ++g) {
    const uint8_t *gd = gdt.data() + g * fs->desc_size_;
    uint64_t itbl = rd_le32(gd + 8);
    if (fs->desc_size_ >= 64) {
      itbl |= (static_cast<uint64_t>(rd_le32(gd + 40)) << 32);
    }
    fs->group_inode_tables_[g] = itbl;
  }
  return fs;
}

int Ext4ImageFs::read_inode(uint64_t ino, ParsedInode *out) const {
  if (!out || ino == 0 || ino > inodes_count_) return -ENOENT;
  const uint64_t grp = (ino - 1) / inodes_per_group_;
  const uint64_t idx = (ino - 1) % inodes_per_group_;
  if (grp >= group_inode_tables_.size()) return -ENOENT;

  const uint64_t off =
      group_inode_tables_[static_cast<size_t>(grp)] * block_size_ +
      idx * inode_size_;
  out->raw_inode.resize(inode_size_);
  if (dev_->pread(out->raw_inode.data(), inode_size_, off) !=
      static_cast<ssize_t>(inode_size_)) {
    return -EIO;
  }
  const uint8_t *p = out->raw_inode.data();
  out->ino = ino;
  out->mode = rd_le16(p + 0);
  if (out->mode == 0) return -ENOENT;
  out->uid = rd_le16(p + 2) | (static_cast<uint32_t>(rd_le16(p + 120)) << 16);
  out->gid = rd_le16(p + 24) | (static_cast<uint32_t>(rd_le16(p + 122)) << 16);
  out->size = rd_le32(p + 4);
  if (S_ISREG(out->mode)) {
    out->size |= (static_cast<uint64_t>(rd_le32(p + 108)) << 32);
  }
  out->atime = rd_le32(p + 8);
  out->ctime = rd_le32(p + 12);
  out->mtime = rd_le32(p + 16);
  out->links = rd_le16(p + 26);
  out->blocks_512 = rd_le32(p + 28);
  out->flags = rd_le32(p + 32);
  std::memcpy(out->raw_i_block, p + 40, 60);
  out->file_acl_blk = rd_le32(p + 104);
  if (inode_size_ >= 128) {
    out->file_acl_blk |= (static_cast<uint64_t>(rd_le16(p + 118)) << 32);
  }
  out->extra_isize = (inode_size_ > 128) ? rd_le16(p + 128) : 0;
  return 0;
}

int Ext4ImageFs::map_extent_block(const ParsedInode &in, uint32_t lblk,
                                  uint64_t *pblk_out, uint32_t *contig_blks_out,
                                  bool *is_hole_out) const {
  std::vector<uint8_t> node_buf(in.raw_i_block, in.raw_i_block + 60);
  for (int level = 0; level < 8; ++level) {
    if (node_buf.size() < 12) return -EIO;
    const uint16_t magic = rd_le16(node_buf.data() + 0);
    const uint16_t entries = rd_le16(node_buf.data() + 2);
    const uint16_t depth = rd_le16(node_buf.data() + 6);
    if (magic != kExt4ExtentMagic) return -EIO;
    if (12u + static_cast<size_t>(entries) * 12u > node_buf.size()) return -EIO;

    if (depth == 0) {
      // Leaf extents sorted by ee_block.
      uint32_t next_start = UINT32_MAX;
      for (uint16_t i = 0; i < entries; ++i) {
        const uint8_t *e = node_buf.data() + 12 + i * 12;
        const uint32_t ee_block = rd_le32(e + 0);
        const uint16_t raw_len = rd_le16(e + 4);
        const bool unwritten = raw_len > 32768u;
        const uint32_t ee_len = unwritten ? (raw_len - 32768u) : raw_len;
        const uint64_t ee_start =
            static_cast<uint64_t>(rd_le32(e + 8)) |
            (static_cast<uint64_t>(rd_le16(e + 6)) << 32);

        if (lblk >= ee_block && lblk < ee_block + ee_len) {
          const uint32_t delta = lblk - ee_block;
          *is_hole_out = unwritten;
          *pblk_out = unwritten ? 0ULL : (ee_start + delta);
          *contig_blks_out = ee_len - delta;
          return 0;
        }
        if (ee_block > lblk) {
          next_start = ee_block;
          break;
        }
      }
      *is_hole_out = true;
      *pblk_out = 0;
      *contig_blks_out =
          (next_start != UINT32_MAX) ? (next_start - lblk) : 1u;
      return 0;
    }

    // Internal index node: pick last entry with ei_block <= lblk.
    if (entries == 0) {
      *is_hole_out = true;
      *pblk_out = 0;
      *contig_blks_out = 1;
      return 0;
    }
    int chosen = -1;
    for (uint16_t i = 0; i < entries; ++i) {
      const uint8_t *idx = node_buf.data() + 12 + i * 12;
      if (rd_le32(idx + 0) <= lblk) {
        chosen = i;
      } else {
        break;
      }
    }
    if (chosen < 0) {
      *is_hole_out = true;
      *pblk_out = 0;
      *contig_blks_out = 1;
      return 0;
    }
    const uint8_t *idx = node_buf.data() + 12 + chosen * 12;
    const uint64_t child_blk =
        static_cast<uint64_t>(rd_le32(idx + 4)) |
        (static_cast<uint64_t>(rd_le16(idx + 8)) << 32);
    node_buf.resize(block_size_);
    if (dev_->pread(node_buf.data(), block_size_, child_blk * block_size_) !=
        static_cast<ssize_t>(block_size_)) {
      return -EIO;
    }
  }
  return -EIO;
}

int Ext4ImageFs::map_indirect_block(const ParsedInode &in, uint32_t lblk,
                                    uint64_t *pblk_out,
                                    bool *is_hole_out) const {
  auto rd_u32_blk = [&](uint32_t blk, uint32_t idx, uint32_t *val) -> int {
    if (blk == 0) {
      *val = 0;
      return 0;
    }
    uint8_t buf[4];
    if (dev_->pread(buf, 4, static_cast<uint64_t>(blk) * block_size_ +
                                static_cast<uint64_t>(idx) * 4ULL) != 4) {
      return -EIO;
    }
    *val = rd_le32(buf);
    return 0;
  };

  const uint32_t ptrs = block_size_ / 4u;
  uint32_t target = 0;
  if (lblk < 12) {
    target = rd_le32(in.raw_i_block + lblk * 4);
  } else {
    lblk -= 12;
    if (lblk < ptrs) {
      uint32_t ind = rd_le32(in.raw_i_block + 12 * 4);
      int rc = rd_u32_blk(ind, lblk, &target);
      if (rc != 0) return rc;
    } else {
      lblk -= ptrs;
      if (lblk < ptrs * ptrs) {
        uint32_t dind = rd_le32(in.raw_i_block + 13 * 4);
        uint32_t l1 = 0;
        int rc = rd_u32_blk(dind, lblk / ptrs, &l1);
        if (rc != 0) return rc;
        rc = rd_u32_blk(l1, lblk % ptrs, &target);
        if (rc != 0) return rc;
      } else {
        lblk -= ptrs * ptrs;
        uint32_t tind = rd_le32(in.raw_i_block + 14 * 4);
        uint32_t l1 = 0, l2 = 0;
        int rc = rd_u32_blk(tind, lblk / (ptrs * ptrs), &l1);
        if (rc != 0) return rc;
        const uint32_t rem = lblk % (ptrs * ptrs);
        rc = rd_u32_blk(l1, rem / ptrs, &l2);
        if (rc != 0) return rc;
        rc = rd_u32_blk(l2, rem % ptrs, &target);
        if (rc != 0) return rc;
      }
    }
  }
  *is_hole_out = (target == 0);
  *pblk_out = target;
  return 0;
}

int Ext4ImageFs::read_inode_data(const ParsedInode &in, uint64_t off, void *dst,
                                 size_t len) const {
  if (off >= in.size || len == 0) return 0;
  const size_t total =
      static_cast<size_t>(std::min<uint64_t>(len, in.size - off));
  const bool uses_extents = (in.flags & kExt4ExtentsFl) != 0;

  size_t done = 0;
  while (done < total) {
    const uint64_t cur = off + done;
    const uint32_t lblk = static_cast<uint32_t>(cur / block_size_);
    const size_t in_blk = static_cast<size_t>(cur % block_size_);

    uint64_t pblk = 0;
    uint32_t contig = 1;
    bool is_hole = true;
    int rc = uses_extents
                 ? map_extent_block(in, lblk, &pblk, &contig, &is_hole)
                 : map_indirect_block(in, lblk, &pblk, &is_hole);
    if (rc != 0) return rc;

    const uint64_t span_bytes =
        static_cast<uint64_t>(contig) * block_size_ - in_blk;
    const size_t take =
        static_cast<size_t>(std::min<uint64_t>(total - done, span_bytes));
    if (is_hole) {
      std::memset(static_cast<char *>(dst) + done, 0, take);
    } else {
      ssize_t rn = dev_->pread(static_cast<char *>(dst) + done, take,
                               pblk * block_size_ + in_blk);
      if (rn != static_cast<ssize_t>(take)) return -EIO;
    }
    done += take;
  }
  return static_cast<int>(done);
}

void Ext4ImageFs::parse_inode_xattrs(const ParsedInode &in,
                                     std::vector<ImageXattr> *out) const {
  auto parse_region = [&](const uint8_t *entries_base, size_t entries_max,
                          const uint8_t *val_base, size_t val_max) {
    size_t pos = 0;
    while (pos + 16 <= entries_max) {
      const uint8_t name_len = entries_base[pos + 0];
      const uint8_t name_idx = entries_base[pos + 1];
      const uint16_t val_offs = rd_le16(entries_base + pos + 2);
      const uint32_t val_size = rd_le32(entries_base + pos + 8);
      if (name_len == 0 && name_idx == 0 && val_offs == 0 && val_size == 0) {
        break;
      }
      if (pos + 16 + name_len > entries_max) break;
      std::string full_name = xattr_prefix_for_index(name_idx);
      full_name.append(reinterpret_cast<const char *>(entries_base + pos + 16),
                       name_len);
      std::string val;
      if (val_size > 0 &&
          static_cast<size_t>(val_offs) + val_size <= val_max) {
        val.assign(reinterpret_cast<const char *>(val_base + val_offs),
                   val_size);
      }
      out->push_back(ImageXattr{std::move(full_name), std::move(val)});
      pos += round_up_u64(16u + name_len, 4u);
    }
  };

  // 1. Inline xattrs inside inode tail.
  const size_t ibody_off = 128u + in.extra_isize;
  if (ibody_off + 4 <= in.raw_inode.size() &&
      rd_le32(in.raw_inode.data() + ibody_off) == kExt4XattrMagic) {
    const uint8_t *eb = in.raw_inode.data() + ibody_off + 4;
    const size_t emax = in.raw_inode.size() - (ibody_off + 4);
    parse_region(eb, emax, eb, emax);
  }
  // 2. External xattr block (i_file_acl).
  if (in.file_acl_blk != 0) {
    std::vector<uint8_t> xblk(block_size_);
    if (dev_->pread(xblk.data(), block_size_, in.file_acl_blk * block_size_) ==
            static_cast<ssize_t>(block_size_) &&
        rd_le32(xblk.data()) == kExt4XattrMagic) {
      parse_region(xblk.data() + 32, block_size_ - 32, xblk.data(), block_size_);
    }
  }
}

bool Ext4ImageFs::try_get_turbo_tar_offset(const ParsedInode &in,
                                           uint64_t *tar_off_out) const {
  if (!opts_.turbo_oci_tar_reader) return false;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) {
    if (xa.name == "user.overlaybd.tar_offset" ||
        xa.name == "trusted.overlaybd.tar_offset" ||
        xa.name == "user.overlaybd.blob_offset") {
      return parse_turbo_offset_value(xa.value, tar_off_out);
    }
  }
  return false;
}

int Ext4ImageFs::getattr(uint64_t ino, struct stat *st_out) const {
  if (!st_out) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::memset(st_out, 0, sizeof(*st_out));
  st_out->st_ino = in.ino;
  st_out->st_mode = in.mode;
  st_out->st_nlink = in.links > 0 ? in.links : 1;
  st_out->st_uid = in.uid;
  st_out->st_gid = in.gid;
  st_out->st_size = static_cast<off_t>(in.size);
  st_out->st_blksize = static_cast<blksize_t>(block_size_);
  st_out->st_blocks = static_cast<blkcnt_t>(in.blocks_512);
  st_out->st_atim.tv_sec = static_cast<time_t>(in.atime);
  st_out->st_mtim.tv_sec = static_cast<time_t>(in.mtime);
  st_out->st_ctim.tv_sec = static_cast<time_t>(in.ctime);
  return 0;
}

int Ext4ImageFs::readdir(uint64_t dir_ino,
                         std::vector<ImageDirent> *out) const {
  if (!out) return -EINVAL;
  out->clear();
  ParsedInode in;
  int rc = read_inode(dir_ino, &in);
  if (rc != 0) return rc;
  if (!S_ISDIR(in.mode)) return -ENOTDIR;

  std::vector<uint8_t> dir_buf(static_cast<size_t>(in.size));
  if (!dir_buf.empty()) {
    int r = read_inode_data(in, 0, dir_buf.data(), dir_buf.size());
    if (r < 0) return r;
  }

  size_t pos = 0;
  while (pos + 8 <= dir_buf.size()) {
    const uint32_t child_ino = rd_le32(dir_buf.data() + pos + 0);
    const uint16_t rec_len = rd_le16(dir_buf.data() + pos + 4);
    const uint8_t name_len = dir_buf[pos + 6];
    const uint8_t ftype = dir_buf[pos + 7];
    if (rec_len < 8 || pos + rec_len > dir_buf.size()) break;
    if (child_ino != 0 && name_len > 0 && 8u + name_len <= rec_len) {
      std::string name(reinterpret_cast<const char *>(dir_buf.data() + pos + 8),
                       name_len);
      uint8_t dt = DT_UNKNOWN;
      switch (ftype) {
        case 1:
          dt = DT_REG;
          break;
        case 2:
          dt = DT_DIR;
          break;
        case 3:
          dt = DT_CHR;
          break;
        case 4:
          dt = DT_BLK;
          break;
        case 5:
          dt = DT_FIFO;
          break;
        case 6:
          dt = DT_SOCK;
          break;
        case 7:
          dt = DT_LNK;
          break;
        default:
          break;
      }
      out->push_back(ImageDirent{child_ino, std::move(name), dt});
    }
    pos += rec_len;
  }
  return 0;
}

int Ext4ImageFs::lookup(uint64_t parent_ino, std::string_view name,
                        uint64_t *child_ino_out, struct stat *st_out) const {
  if (!child_ino_out) return -EINVAL;
  std::vector<ImageDirent> entries;
  int rc = readdir(parent_ino, &entries);
  if (rc != 0) return rc;
  for (const auto &e : entries) {
    if (e.name == name) {
      *child_ino_out = e.ino;
      if (st_out) return getattr(e.ino, st_out);
      return 0;
    }
  }
  return -ENOENT;
}

ssize_t Ext4ImageFs::read_file(uint64_t ino, uint64_t off, void *dst,
                               size_t len) const {
  if (!dst) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  if (S_ISDIR(in.mode)) return -EISDIR;
  if (off >= in.size || len == 0) return 0;
  const size_t want =
      static_cast<size_t>(std::min<uint64_t>(len, in.size - off));

  uint64_t turbo_off = 0;
  if (try_get_turbo_tar_offset(in, &turbo_off)) {
    return opts_.turbo_oci_tar_reader->pread(dst, want, turbo_off + off);
  }
  return read_inode_data(in, off, dst, want);
}

int Ext4ImageFs::readlink(uint64_t ino, std::string *target_out) const {
  if (!target_out) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  if (!S_ISLNK(in.mode)) return -EINVAL;
  if (in.size <= 60 && in.blocks_512 == 0) {
    target_out->assign(reinterpret_cast<const char *>(in.raw_i_block),
                       static_cast<size_t>(in.size));
    return 0;
  }
  target_out->resize(static_cast<size_t>(in.size));
  int r = read_inode_data(in, 0, target_out->data(), target_out->size());
  return r < 0 ? r : 0;
}

int Ext4ImageFs::getxattr(uint64_t ino, std::string_view name,
                          std::string *val_out) const {
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) {
    if (xa.name == name) {
      if (val_out) *val_out = xa.value;
      return 0;
    }
  }
  return -ENODATA;
}

int Ext4ImageFs::listxattr(uint64_t ino,
                           std::vector<std::string> *names_out) const {
  if (!names_out) return -EINVAL;
  names_out->clear();
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) names_out->push_back(xa.name);
  return 0;
}

int Ext4ImageFs::statfs(struct statvfs *stv_out) const {
  if (!stv_out) return -EINVAL;
  std::memset(stv_out, 0, sizeof(*stv_out));
  stv_out->f_bsize = block_size_;
  stv_out->f_frsize = block_size_;
  stv_out->f_blocks = blocks_count_;
  stv_out->f_files = inodes_count_;
  stv_out->f_namemax = 255;
  stv_out->f_flag = ST_RDONLY;
  return 0;
}

// ==================== ErofsImageFs ====================

bool ErofsImageFs::probe(const IBlockReader &dev) {
  if (dev.size() < kErofsSuperOffset + 128) return false;
  uint8_t magic_buf[4];
  if (dev.pread(magic_buf, 4, kErofsSuperOffset) != 4) return false;
  return rd_le32(magic_buf) == kErofsSuperMagic;
}

std::shared_ptr<ErofsImageFs> ErofsImageFs::open(
    std::shared_ptr<IBlockReader> dev, const ImageOpenOptions &opts,
    std::string *err_out) {
  if (!dev || dev->size() < kErofsSuperOffset + 128) {
    if (err_out) *err_out = "device too small for EROFS";
    return nullptr;
  }
  uint8_t sb[144] = {};
  const size_t sb_read = static_cast<size_t>(
      std::min<uint64_t>(sizeof(sb), dev->size() - kErofsSuperOffset));
  if (dev->pread(sb, sb_read, kErofsSuperOffset) !=
      static_cast<ssize_t>(sb_read)) {
    if (err_out) *err_out = "failed to read EROFS superblock";
    return nullptr;
  }
  if (rd_le32(sb + 0) != kErofsSuperMagic) {
    if (err_out) *err_out = "invalid EROFS magic";
    return nullptr;
  }

  auto fs = std::shared_ptr<ErofsImageFs>(new ErofsImageFs());
  fs->dev_ = std::move(dev);
  fs->opts_ = opts;
  fs->blkszbits_ = sb[12];
  if (fs->blkszbits_ < 9 || fs->blkszbits_ > 16) {
    if (err_out) *err_out = "invalid EROFS blkszbits";
    return nullptr;
  }
  fs->block_size_ = 1u << fs->blkszbits_;
  fs->inos_ = rd_le64(sb + 16);
  fs->epoch_ = rd_le64(sb + 24);
  fs->fixed_nsec_ = rd_le32(sb + 32);
  fs->total_blocks_ = rd_le32(sb + 36);
  fs->meta_blkaddr_ = rd_le32(sb + 40);
  fs->xattr_blkaddr_ = rd_le32(sb + 44);
  fs->feature_incompat_ = rd_le32(sb + 80);
  fs->extra_devices_ = rd_le16(sb + 86);
  if (sb_read >= 104) {
    fs->packed_nid_ = rd_le64(sb + 96);
  }
  if ((fs->feature_incompat_ & kErofsIncompat48Bit) && sb_read >= 120) {
    fs->root_nid_ = rd_le64(sb + 112);
    fs->total_blocks_ |= (static_cast<uint64_t>(rd_le16(sb + 14)) << 32);
  } else {
    fs->root_nid_ = rd_le16(sb + 14);
  }
  return fs;
}

int ErofsImageFs::read_inode(uint64_t nid, ParsedInode *out) const {
  if (!out) return -EINVAL;
  const uint64_t iloc = nid_to_iloc(nid);
  if (iloc + 32 > dev_->size()) return -ENOENT;
  uint8_t raw[64] = {};
  const size_t want = static_cast<size_t>(std::min<uint64_t>(64, dev_->size() - iloc));
  if (dev_->pread(raw, want, iloc) != static_cast<ssize_t>(want)) return -EIO;

  const uint16_t fmt = rd_le16(raw + 0);
  const bool is_ext = (fmt & 1u) != 0;
  if (is_ext && want < 64) return -EIO;

  out->nid = nid;
  out->iloc = iloc;
  out->format = fmt;
  out->datalayout = static_cast<uint8_t>((fmt >> 1) & 0x7u);
  out->xattr_icount = rd_le16(raw + 2);
  out->xattr_isize =
      (out->xattr_icount == 0) ? 0u : (12u + 4u * (out->xattr_icount - 1u));
  out->mode = rd_le16(raw + 4);
  if (out->mode == 0) return -ENOENT;

  if (!is_ext) {
    out->isize = 32;
    const bool nlink_1 = (fmt & (1u << 4)) != 0;
    const uint16_t nb = rd_le16(raw + 6);
    out->nlink = (!S_ISDIR(out->mode) && nlink_1) ? 1u : nb;
    out->size = rd_le32(raw + 8);
    const uint32_t mtime_delta = rd_le32(raw + 12);
    out->mtime_sec = epoch_ + mtime_delta;
    out->mtime_nsec = fixed_nsec_;
    out->raw_blkaddr = rd_le32(raw + 16);
    if (!S_ISDIR(out->mode) && nlink_1 &&
        (feature_incompat_ & kErofsIncompat48Bit)) {
      out->raw_blkaddr |= (static_cast<uint64_t>(nb) << 32);
    }
    out->chunk_format = rd_le16(raw + 16);
    out->rdev = rd_le32(raw + 16);
    out->ino_num = rd_le32(raw + 20);
    out->uid = rd_le16(raw + 24);
    out->gid = rd_le16(raw + 26);
  } else {
    out->isize = 64;
    const uint16_t nb = rd_le16(raw + 6);
    out->size = rd_le64(raw + 8);
    out->raw_blkaddr = rd_le32(raw + 16);
    if (feature_incompat_ & kErofsIncompat48Bit) {
      out->raw_blkaddr |= (static_cast<uint64_t>(nb) << 32);
    }
    out->chunk_format = rd_le16(raw + 16);
    out->rdev = rd_le32(raw + 16);
    out->ino_num = rd_le32(raw + 20);
    out->uid = rd_le32(raw + 24);
    out->gid = rd_le32(raw + 28);
    out->mtime_sec = rd_le64(raw + 32);
    out->mtime_nsec = rd_le32(raw + 40);
    out->nlink = rd_le32(raw + 44);
  }
  return 0;
}

ssize_t ErofsImageFs::read_chunk_based(const ParsedInode &in, uint64_t off,
                                       void *dst, size_t len) const {
  const uint32_t chunkbits = blkszbits_ + (in.chunk_format & 0x1Fu);
  if (chunkbits > 30) return -EIO;
  const uint64_t chunksize = 1ULL << chunkbits;
  const bool has_indexes = (in.chunk_format & 0x20u) != 0;
  const uint64_t meta_end = in.iloc + in.isize + in.xattr_isize;
  const uint64_t tbl_off = round_up_u64(meta_end, has_indexes ? 8ULL : 4ULL);

  size_t done = 0;
  while (done < len) {
    const uint64_t cur = off + done;
    const uint64_t cidx = cur >> chunkbits;
    const uint64_t in_chunk = cur & (chunksize - 1ULL);
    const size_t take =
        static_cast<size_t>(std::min<uint64_t>(len - done, chunksize - in_chunk));

    uint64_t blkaddr = 0;
    uint16_t dev_id = 0;
    bool is_hole = false;
    if (!has_indexes) {
      uint8_t b[4];
      if (dev_->pread(b, 4, tbl_off + cidx * 4ULL) != 4) return -EIO;
      uint32_t v = rd_le32(b);
      if (v == 0xFFFFFFFFu) {
        is_hole = true;
      } else {
        blkaddr = v;
      }
    } else {
      uint8_t b[8];
      if (dev_->pread(b, 8, tbl_off + cidx * 8ULL) != 8) return -EIO;
      uint16_t hi = rd_le16(b + 0);
      dev_id = rd_le16(b + 2);
      uint32_t lo = rd_le32(b + 4);
      if (lo == 0xFFFFFFFFu && hi == 0xFFFFu) {
        is_hole = true;
      } else if (lo == 0xFFFFFFFFu && dev_id == 0 && hi == 0) {
        is_hole = true;
      } else {
        blkaddr = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
      }
    }

    if (is_hole) {
      std::memset(static_cast<char *>(dst) + done, 0, take);
    } else {
      const IBlockReader *src = dev_.get();
      if (dev_id > 0 && dev_id <= opts_.extra_devices.size() &&
          opts_.extra_devices[dev_id - 1]) {
        src = opts_.extra_devices[dev_id - 1].get();
      }
      ssize_t rn = src->pread(static_cast<char *>(dst) + done, take,
                              blkaddr * block_size_ + in_chunk);
      if (rn != static_cast<ssize_t>(take)) return -EIO;
    }
    done += take;
  }
  return static_cast<ssize_t>(done);
}

int ErofsImageFs::load_z_header(const ParsedInode &in, ZMapHeader *zh_out,
                                uint64_t *idx_base_out) const {
  const uint64_t end = in.iloc + in.isize + in.xattr_isize;
  const uint64_t mhdr_off = round_up_u64(end, 8ULL);
  uint8_t h[8];
  if (dev_->pread(h, 8, mhdr_off) != 8) return -EIO;
  zh_out->fragmentoff = rd_le32(h + 0);
  zh_out->idata_size = rd_le16(h + 2);
  zh_out->advise = rd_le16(h + 4);
  const uint8_t alg = h[6];
  const uint8_t cbits = h[7];
  zh_out->alg_head1 = alg & 0x0Fu;
  zh_out->alg_head2 = (alg >> 4) & 0x0Fu;
  zh_out->is_fragment_inode = (cbits & (1u << 7)) != 0;
  zh_out->lclusterbits = blkszbits_ + (cbits & 0x0Fu);
  if (zh_out->lclusterbits > 16) return -EIO;
  *idx_base_out =
      (in.datalayout == kErofsLayoutCompressedFull) ? (mhdr_off + 16ULL)
                                                    : (mhdr_off + 8ULL);
  return 0;
}

int ErofsImageFs::load_z_lcluster(const ParsedInode &in, const ZMapHeader &zh,
                                  uint64_t idx_base, uint32_t lcn,
                                  bool lookahead, ZLcluster *out) const {
  const uint32_t lclusterbits = zh.lclusterbits;
  const uint64_t lclustersize = 1ULL << lclusterbits;
  const uint64_t totalidx = (in.size + lclustersize - 1) >> lclusterbits;
  if (lcn >= totalidx) return -EINVAL;

  *out = ZLcluster{};
  if (in.datalayout == kErofsLayoutCompressedFull) {
    uint8_t ent[8];
    if (dev_->pread(ent, 8, idx_base + static_cast<uint64_t>(lcn) * 8ULL) != 8) {
      return -EIO;
    }
    const uint16_t advise = rd_le16(ent + 0);
    out->type = static_cast<uint8_t>(advise & 3u);
    out->clusterofs = rd_le16(ent + 2);
    if (out->type == kZErofsLclusterNonhead) {
      out->delta0 = rd_le16(ent + 4);
      out->delta1 = rd_le16(ent + 6);
      if (out->delta0 & kZErofsLiD0Cblkcnt) {
        out->compressedblks = out->delta0 & ~kZErofsLiD0Cblkcnt;
        out->delta0 = 1;
      }
    } else {
      out->pblk = rd_le32(ent + 4);
    }
    return 0;
  }

  // EROFS_INODE_COMPRESSED_COMPACT (matches erofs-utils zmap.c bit-for-bit).
  const bool big_pcluster =
      (zh.advise & (kZErofsAdviseBigPcluster1 | kZErofsAdviseBigPcluster2)) != 0;
  const uint64_t ebase = idx_base;
  const uint32_t compacted_4b_initial =
      static_cast<uint32_t>(((32u - (ebase % 32u)) / 4u) & 7u);
  uint64_t compacted_2b = 0;
  if ((zh.advise & kZErofsAdviseCompacted2B) &&
      compacted_4b_initial < totalidx) {
    compacted_2b = ((totalidx - compacted_4b_initial) / 16ULL) * 16ULL;
  }

  uint64_t pos = ebase;
  uint32_t amortizedshift = 2;  // compact_4b
  uint64_t rel_lcn = lcn;
  if (rel_lcn >= compacted_4b_initial) {
    pos += static_cast<uint64_t>(compacted_4b_initial) * 4ULL;
    rel_lcn -= compacted_4b_initial;
    if (rel_lcn < compacted_2b) {
      amortizedshift = 1;  // compact_2b
    } else {
      pos += compacted_2b * 2ULL;
      rel_lcn -= compacted_2b;
    }
  }
  pos += rel_lcn * (1ULL << amortizedshift);

  const uint32_t vcnt = (amortizedshift == 2) ? 2u : 16u;
  const uint32_t pack_bytes = vcnt << amortizedshift;  // 8B (4b) or 32B (2b)
  const uint64_t pack_off = pos & ~static_cast<uint64_t>(pack_bytes - 1u);
  uint8_t pack[40] = {};
  if (dev_->pread(pack, pack_bytes, pack_off) !=
      static_cast<ssize_t>(pack_bytes)) {
    return -EIO;
  }

  const uint32_t lobits = std::max<uint32_t>(lclusterbits, 12u);
  const uint32_t vcnt_log2 = (vcnt == 2u) ? 1u : 4u;
  const uint32_t encodebits = ((pack_bytes - 4u) * 8u) >> vcnt_log2;
  const uint32_t bytes_in_pack = static_cast<uint32_t>(pos - pack_off);
  int i = static_cast<int>(bytes_in_pack >> amortizedshift);

  uint8_t type = 0;
  uint32_t lo = decode_erofs_compacted_bits(lobits, pack, encodebits * i, &type);
  out->type = type;
  if (type == kZErofsLclusterNonhead) {
    out->clusterofs = 1u << lclusterbits;
    if (lookahead) {
      out->delta1 =
          get_erofs_compacted_la_dist(lobits, encodebits, vcnt, pack, i);
    }
    if (lo & kZErofsLiD0Cblkcnt) {
      out->compressedblks = lo & ~kZErofsLiD0Cblkcnt;
      out->delta0 = 1;
      return 0;
    }
    if (i + 1 != static_cast<int>(vcnt)) {
      out->delta0 = lo;
      return 0;
    }
    uint8_t prev_type = 0;
    uint32_t prev_lo = decode_erofs_compacted_bits(
        lobits, pack, encodebits * (i - 1), &prev_type);
    if (prev_type != kZErofsLclusterNonhead) {
      prev_lo = 0;
    } else if (prev_lo & kZErofsLiD0Cblkcnt) {
      prev_lo = 1;
    }
    out->delta0 = prev_lo + 1;
    return 0;
  }

  out->clusterofs = lo;
  uint32_t nblk = big_pcluster ? 0u : 1u;
  int j = i;
  while (j > 0) {
    --j;
    uint8_t jt = 0;
    uint32_t jlo =
        decode_erofs_compacted_bits(lobits, pack, encodebits * j, &jt);
    if (!big_pcluster) {
      if (jt == kZErofsLclusterNonhead) j -= static_cast<int>(jlo);
      if (j >= 0) ++nblk;
    } else {
      if (jt == kZErofsLclusterNonhead) {
        if (jlo & kZErofsLiD0Cblkcnt) {
          --j;
          nblk += jlo & ~kZErofsLiD0Cblkcnt;
          continue;
        }
        if (jlo > 1) j -= static_cast<int>(jlo - 2);
        continue;
      }
      ++nblk;
    }
  }
  out->pblk = rd_le32(pack + pack_bytes - 4u) + nblk;
  return 0;
}

ssize_t ErofsImageFs::read_z_erofs(const ParsedInode &in, uint64_t off,
                                   void *dst, size_t len) const {
  ZMapHeader zh;
  uint64_t idx_base = 0;
  int rc = load_z_header(in, &zh, &idx_base);
  if (rc != 0) return rc;

  if (zh.is_fragment_inode) {
    if (packed_nid_ == 0) return -EOPNOTSUPP;
    ParsedInode packed_in;
    rc = read_inode(packed_nid_, &packed_in);
    if (rc != 0) return rc;
    return read_inode_bytes(packed_in, zh.fragmentoff + off, dst, len);
  }

  const uint32_t lclusterbits = zh.lclusterbits;
  const uint64_t lclustersize = 1ULL << lclusterbits;
  const uint64_t totalidx = (in.size + lclustersize - 1) >> lclusterbits;

  size_t done = 0;
  while (done < len) {
    const uint64_t cur = off + done;
    uint32_t init_lcn = static_cast<uint32_t>(cur >> lclusterbits);
    const uint32_t ofs = static_cast<uint32_t>(cur & (lclustersize - 1ULL));

    ZLcluster lc;
    rc = load_z_lcluster(in, zh, idx_base, init_lcn, /*lookahead=*/false, &lc);
    if (rc != 0) return rc;

    // Walk backward if `ofs < lc.clusterofs` or if `lc` is NONHEAD to find
    // the HEAD lcluster covering `cur`.
    uint32_t head_lcn = init_lcn;
    ZLcluster head_lc = lc;
    if (lc.type == kZErofsLclusterNonhead) {
      uint32_t dist = lc.delta0;
      uint32_t c = init_lcn;
      while (dist > 0 && c >= dist) {
        c -= dist;
        rc = load_z_lcluster(in, zh, idx_base, c, false, &head_lc);
        if (rc != 0) return rc;
        if (head_lc.type != kZErofsLclusterNonhead) {
          head_lcn = c;
          break;
        }
        dist = head_lc.delta0;
      }
    } else if (ofs < lc.clusterofs) {
      if (init_lcn == 0) return -EIO;
      uint32_t c = init_lcn - 1;
      while (true) {
        rc = load_z_lcluster(in, zh, idx_base, c, false, &head_lc);
        if (rc != 0) return rc;
        if (head_lc.type != kZErofsLclusterNonhead) {
          head_lcn = c;
          break;
        }
        if (head_lc.delta0 == 0 || c < head_lc.delta0) return -EIO;
        c -= head_lc.delta0;
      }
    }

    const uint64_t m_la =
        (static_cast<uint64_t>(head_lcn) << lclusterbits) | head_lc.clusterofs;

    // Determine compressed pcluster block count (m_plen).
    const bool bigpcl1 = (zh.advise & kZErofsAdviseBigPcluster1) != 0;
    const bool bigpcl2 = (zh.advise & kZErofsAdviseBigPcluster2) != 0;
    uint32_t cblks = 1;
    if (((head_lc.type == kZErofsLclusterHead1 && bigpcl1) ||
         ((head_lc.type == kZErofsLclusterPlain ||
           head_lc.type == kZErofsLclusterHead2) &&
          bigpcl2)) &&
        head_lcn + 1 < totalidx) {
      ZLcluster nxt;
      rc = load_z_lcluster(in, zh, idx_base, head_lcn + 1, false, &nxt);
      if (rc != 0) return rc;
      if (nxt.type == kZErofsLclusterNonhead && nxt.compressedblks > 0) {
        cblks = nxt.compressedblks;
      }
    }

    // Determine decompressed logical length (m_llen) by scanning forward to the
    // next HEAD lcluster (or EOF).
    uint64_t m_llen = in.size - m_la;
    for (uint32_t scan = head_lcn + 1; scan < totalidx; ++scan) {
      ZLcluster slc;
      rc = load_z_lcluster(in, zh, idx_base, scan, /*lookahead=*/true, &slc);
      if (rc != 0) return rc;
      if (slc.type != kZErofsLclusterNonhead) {
        const uint64_t next_la =
            (static_cast<uint64_t>(scan) << lclusterbits) | slc.clusterofs;
        m_llen = next_la - m_la;
        break;
      }
      if (slc.delta1 > 1) {
        scan += slc.delta1 - 1;
      }
    }
    if (m_la + m_llen > in.size) m_llen = in.size - m_la;
    if (cur < m_la || cur >= m_la + m_llen) return -EIO;

    // Handle inline tail-packing pcluster if this is the final extent and
    // Z_EROFS_ADVISE_INLINE_PCLUSTER is set with non-zero idata_size.
    const bool is_inline_tail =
        (zh.advise & kZErofsAdviseInlinePcluster) != 0 && zh.idata_size > 0 &&
        (m_la + m_llen == in.size) && head_lc.pblk == 0;

    std::vector<uint8_t> comp_buf;
    if (is_inline_tail) {
      // Inline tail data sits right after the lcluster index table.
      uint64_t tail_off = idx_base;
      if (in.datalayout == kErofsLayoutCompressedFull) {
        tail_off += totalidx * 8ULL;
      } else {
        const uint32_t c4i =
            static_cast<uint32_t>(((32u - (idx_base % 32u)) / 4u) & 7u);
        uint64_t c2b = 0;
        if ((zh.advise & kZErofsAdviseCompacted2B) && c4i < totalidx) {
          c2b = ((totalidx - c4i) / 16ULL) * 16ULL;
        }
        const uint64_t rem =
            (totalidx > c4i + c2b) ? (totalidx - c4i - c2b) : 0;
        const uint64_t tail_4b = (rem + 1) / 2 * 8ULL;
        tail_off += static_cast<uint64_t>(c4i) * 4ULL + c2b * 2ULL + tail_4b;
      }
      comp_buf.resize(zh.idata_size);
      if (dev_->pread(comp_buf.data(), comp_buf.size(), tail_off) !=
          static_cast<ssize_t>(comp_buf.size())) {
        return -EIO;
      }
    } else {
      const size_t plen = static_cast<size_t>(cblks) * block_size_;
      comp_buf.resize(plen);
      if (dev_->pread(comp_buf.data(), plen,
                      static_cast<uint64_t>(head_lc.pblk) * block_size_) !=
          static_cast<ssize_t>(plen)) {
        return -EIO;
      }
    }

    std::vector<uint8_t> plain(static_cast<size_t>(m_llen), 0);
    if (head_lc.type == kZErofsLclusterPlain) {
      const size_t copy_n = std::min<size_t>(plain.size(), comp_buf.size());
      std::memcpy(plain.data(), comp_buf.data(), copy_n);
    } else {
      const uint8_t alg = (head_lc.type == kZErofsLclusterHead2)
                              ? zh.alg_head2
                              : zh.alg_head1;
      const uint32_t margin =
          (feature_incompat_ & kErofsIncompatZeroPadding)
              ? erofs_strip_leading_zeros(
                    comp_buf.data(), static_cast<uint32_t>(comp_buf.size()))
              : 0u;
      if (margin >= comp_buf.size()) return -EIO;
      const uint8_t *csrc = comp_buf.data() + margin;
      const size_t clen = comp_buf.size() - margin;

      if (alg == kErofsCompLz4) {
        int drc = decompress_erofs_lz4_partial(csrc, clen, plain.data(),
                                               plain.size());
        if (drc != 0) return -EIO;
      } else if (alg == kErofsCompZstd) {
        size_t out_n = 0;
        int drc = zstd_decompress_buf(csrc, clen, plain.data(), plain.size(),
                                      &out_n);
        if (drc != 0 || out_n < plain.size()) return -EIO;
      } else if (alg == kErofsCompDeflate) {
        int drc = decompress_erofs_deflate(csrc, clen, plain.data(),
                                           plain.size());
        if (drc != 0) return drc;
      } else {
        return -EOPNOTSUPP;
      }
    }

    const size_t in_ext = static_cast<size_t>(cur - m_la);
    const size_t take =
        std::min<size_t>(len - done, plain.size() - in_ext);
    std::memcpy(static_cast<char *>(dst) + done, plain.data() + in_ext, take);
    done += take;
  }
  return static_cast<ssize_t>(done);
}

ssize_t ErofsImageFs::read_inode_bytes(const ParsedInode &in, uint64_t off,
                                       void *dst, size_t len) const {
  if (off >= in.size || len == 0) return 0;
  const size_t want =
      static_cast<size_t>(std::min<uint64_t>(len, in.size - off));

  if (in.datalayout == kErofsLayoutFlatPlain) {
    return dev_->pread(dst, want, in.raw_blkaddr * block_size_ + off);
  }
  if (in.datalayout == kErofsLayoutFlatInline) {
    const uint64_t full_bytes = (in.size / block_size_) * block_size_;
    const uint64_t tail_pos = in.iloc + in.isize + in.xattr_isize;
    size_t done = 0;
    if (off < full_bytes) {
      const size_t take =
          static_cast<size_t>(std::min<uint64_t>(want, full_bytes - off));
      ssize_t rn = dev_->pread(dst, take, in.raw_blkaddr * block_size_ + off);
      if (rn != static_cast<ssize_t>(take)) return -EIO;
      done += take;
    }
    if (done < want) {
      const uint64_t tail_off = (off + done) - full_bytes;
      const size_t take = want - done;
      ssize_t rn = dev_->pread(static_cast<char *>(dst) + done, take,
                               tail_pos + tail_off);
      if (rn != static_cast<ssize_t>(take)) return -EIO;
      done += take;
    }
    return static_cast<ssize_t>(done);
  }
  if (in.datalayout == kErofsLayoutChunkBased) {
    return read_chunk_based(in, off, dst, want);
  }
  if (in.datalayout == kErofsLayoutCompressedFull ||
      in.datalayout == kErofsLayoutCompressedCompact) {
    return read_z_erofs(in, off, dst, want);
  }
  return -EOPNOTSUPP;
}

void ErofsImageFs::parse_inode_xattrs(const ParsedInode &in,
                                      std::vector<ImageXattr> *out) const {
  if (in.xattr_icount == 0 || in.xattr_isize < 12) return;
  std::vector<uint8_t> buf(in.xattr_isize);
  if (dev_->pread(buf.data(), buf.size(), in.iloc + in.isize) !=
      static_cast<ssize_t>(buf.size())) {
    return;
  }
  const uint8_t shared_cnt = buf[4];
  // 1. Shared xattrs via xattr_blkaddr.
  for (uint8_t i = 0; i < shared_cnt; ++i) {
    const size_t sh_off = 12u + i * 4u;
    if (sh_off + 4 > buf.size()) break;
    const uint32_t xid = rd_le32(buf.data() + sh_off);
    const uint64_t xpos =
        static_cast<uint64_t>(xattr_blkaddr_) * block_size_ +
        static_cast<uint64_t>(xid) * 4ULL;
    uint8_t hdr[4];
    if (dev_->pread(hdr, 4, xpos) != 4) continue;
    const uint8_t nlen = hdr[0];
    const uint8_t nidx = hdr[1];
    const uint16_t vsize = rd_le16(hdr + 2);
    std::string body(nlen + vsize, '\0');
    if (dev_->pread(body.data(), body.size(), xpos + 4) !=
        static_cast<ssize_t>(body.size())) {
      continue;
    }
    std::string full = xattr_prefix_for_index(nidx);
    full.append(body.data(), nlen);
    out->push_back(ImageXattr{std::move(full), body.substr(nlen, vsize)});
  }
  // 2. Inline xattrs immediately following shared id array.
  size_t pos = 12u + static_cast<size_t>(shared_cnt) * 4u;
  while (pos + 4 <= buf.size()) {
    const uint8_t nlen = buf[pos + 0];
    const uint8_t nidx = buf[pos + 1];
    const uint16_t vsize = rd_le16(buf.data() + pos + 2);
    if (pos + 4u + nlen + vsize > buf.size()) break;
    std::string full = xattr_prefix_for_index(nidx);
    full.append(reinterpret_cast<const char *>(buf.data() + pos + 4), nlen);
    std::string val(reinterpret_cast<const char *>(buf.data() + pos + 4 + nlen),
                    vsize);
    out->push_back(ImageXattr{std::move(full), std::move(val)});
    pos += round_up_u64(4u + nlen + vsize, 4u);
  }
}

bool ErofsImageFs::try_get_turbo_tar_offset(const ParsedInode &in,
                                            uint64_t *tar_off_out) const {
  if (!opts_.turbo_oci_tar_reader) return false;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) {
    if (xa.name == "user.overlaybd.tar_offset" ||
        xa.name == "trusted.overlaybd.tar_offset" ||
        xa.name == "user.overlaybd.blob_offset") {
      return parse_turbo_offset_value(xa.value, tar_off_out);
    }
  }
  return false;
}

int ErofsImageFs::getattr(uint64_t ino, struct stat *st_out) const {
  if (!st_out) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::memset(st_out, 0, sizeof(*st_out));
  st_out->st_ino = in.nid;
  st_out->st_mode = in.mode;
  st_out->st_nlink = in.nlink > 0 ? in.nlink : 1;
  st_out->st_uid = in.uid;
  st_out->st_gid = in.gid;
  st_out->st_size = static_cast<off_t>(in.size);
  st_out->st_blksize = static_cast<blksize_t>(block_size_);
  st_out->st_blocks = static_cast<blkcnt_t>((in.size + 511) / 512);
  st_out->st_mtim.tv_sec = static_cast<time_t>(in.mtime_sec);
  st_out->st_mtim.tv_nsec = static_cast<long>(in.mtime_nsec);
  st_out->st_atim = st_out->st_mtim;
  st_out->st_ctim = st_out->st_mtim;
  return 0;
}

int ErofsImageFs::readdir(uint64_t dir_ino,
                          std::vector<ImageDirent> *out) const {
  if (!out) return -EINVAL;
  out->clear();
  ParsedInode in;
  int rc = read_inode(dir_ino, &in);
  if (rc != 0) return rc;
  if (!S_ISDIR(in.mode)) return -ENOTDIR;

  std::vector<uint8_t> blk(block_size_);
  for (uint64_t off = 0; off < in.size; off += block_size_) {
    const size_t blen =
        static_cast<size_t>(std::min<uint64_t>(block_size_, in.size - off));
    ssize_t rn = read_inode_bytes(in, off, blk.data(), blen);
    if (rn != static_cast<ssize_t>(blen)) return -EIO;
    if (blen < 12) break;

    const uint16_t nameoff0 = rd_le16(blk.data() + 8);
    if (nameoff0 < 12 || nameoff0 > blen) return -EIO;
    const uint32_t ndirents = nameoff0 / 12u;
    for (uint32_t i = 0; i < ndirents; ++i) {
      const uint8_t *de = blk.data() + i * 12u;
      const uint64_t nid = rd_le64(de + 0) & ((1ULL << 63) - 1ULL);
      const uint16_t noff = rd_le16(de + 8);
      const uint8_t ftype = de[10];
      const uint16_t nend =
          (i + 1 < ndirents) ? rd_le16(blk.data() + (i + 1) * 12u + 8)
                             : static_cast<uint16_t>(blen);
      if (noff >= blen || nend > blen || nend < noff) break;
      size_t nlen = nend - noff;
      while (nlen > 0 && blk[noff + nlen - 1] == 0) --nlen;
      std::string name(reinterpret_cast<const char *>(blk.data() + noff), nlen);
      uint8_t dt = DT_UNKNOWN;
      switch (ftype) {
        case 1:
          dt = DT_REG;
          break;
        case 2:
          dt = DT_DIR;
          break;
        case 3:
          dt = DT_CHR;
          break;
        case 4:
          dt = DT_BLK;
          break;
        case 5:
          dt = DT_FIFO;
          break;
        case 6:
          dt = DT_SOCK;
          break;
        case 7:
          dt = DT_LNK;
          break;
        default:
          break;
      }
      out->push_back(ImageDirent{nid, std::move(name), dt});
    }
  }
  return 0;
}

int ErofsImageFs::lookup(uint64_t parent_ino, std::string_view name,
                         uint64_t *child_ino_out, struct stat *st_out) const {
  if (!child_ino_out) return -EINVAL;
  std::vector<ImageDirent> entries;
  int rc = readdir(parent_ino, &entries);
  if (rc != 0) return rc;
  for (const auto &e : entries) {
    if (e.name == name) {
      *child_ino_out = e.ino;
      if (st_out) return getattr(e.ino, st_out);
      return 0;
    }
  }
  return -ENOENT;
}

ssize_t ErofsImageFs::read_file(uint64_t ino, uint64_t off, void *dst,
                                size_t len) const {
  if (!dst) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  if (S_ISDIR(in.mode)) return -EISDIR;
  if (off >= in.size || len == 0) return 0;
  const size_t want =
      static_cast<size_t>(std::min<uint64_t>(len, in.size - off));

  uint64_t turbo_off = 0;
  if (try_get_turbo_tar_offset(in, &turbo_off)) {
    return opts_.turbo_oci_tar_reader->pread(dst, want, turbo_off + off);
  }
  return read_inode_bytes(in, off, dst, want);
}

int ErofsImageFs::readlink(uint64_t ino, std::string *target_out) const {
  if (!target_out) return -EINVAL;
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  if (!S_ISLNK(in.mode)) return -EINVAL;
  target_out->resize(static_cast<size_t>(in.size));
  if (in.size == 0) return 0;
  ssize_t rn = read_inode_bytes(in, 0, target_out->data(), target_out->size());
  return rn == static_cast<ssize_t>(target_out->size()) ? 0 : -EIO;
}

int ErofsImageFs::getxattr(uint64_t ino, std::string_view name,
                           std::string *val_out) const {
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) {
    if (xa.name == name) {
      if (val_out) *val_out = xa.value;
      return 0;
    }
  }
  return -ENODATA;
}

int ErofsImageFs::listxattr(uint64_t ino,
                            std::vector<std::string> *names_out) const {
  if (!names_out) return -EINVAL;
  names_out->clear();
  ParsedInode in;
  int rc = read_inode(ino, &in);
  if (rc != 0) return rc;
  std::vector<ImageXattr> xattrs;
  parse_inode_xattrs(in, &xattrs);
  for (const auto &xa : xattrs) names_out->push_back(xa.name);
  return 0;
}

int ErofsImageFs::statfs(struct statvfs *stv_out) const {
  if (!stv_out) return -EINVAL;
  std::memset(stv_out, 0, sizeof(*stv_out));
  stv_out->f_bsize = block_size_;
  stv_out->f_frsize = block_size_;
  stv_out->f_blocks = total_blocks_;
  stv_out->f_files = inos_;
  stv_out->f_namemax = 255;
  stv_out->f_flag = ST_RDONLY;
  return 0;
}

// ==================== Auto-Detecting Image FS Factory ====================

std::shared_ptr<IReadOnlyImageFs> open_image_fs(
    std::shared_ptr<IBlockReader> dev, const ImageOpenOptions &opts,
    std::string *err_out) {
  if (!dev) {
    if (err_out) *err_out = "null block device";
    return nullptr;
  }
  // Automatically unwrap single-file ZFile compression (e.g. ZFile-compressed
  // EROFS or raw Ext4 image!).
  std::string zerr;
  dev = ZFileReader::maybe_unwrap(std::move(dev), 64, &zerr);
  if (!dev) {
    if (err_out) *err_out = "ZFile unwrap failed: " + zerr;
    return nullptr;
  }
  // Automatically unwrap single-layer LSMT if caller passed an LSMT blob directly.
  if (LsmtStackReader::is_lsmt(*dev)) {
    std::string lerr;
    LsmtLayerInput inp;
    inp.layer_reader = dev;
    inp.remote_data_reader = opts.turbo_oci_tar_reader;
    auto lsmt = LsmtStackReader::open({inp}, &lerr);
    if (!lsmt) {
      if (err_out) *err_out = "LSMT unwrap failed: " + lerr;
      return nullptr;
    }
    dev = std::move(lsmt);
  }
  if (ErofsImageFs::probe(*dev)) {
    return ErofsImageFs::open(std::move(dev), opts, err_out);
  }
  if (Ext4ImageFs::probe(*dev)) {
    return Ext4ImageFs::open(std::move(dev), opts, err_out);
  }
  if (err_out) {
    *err_out = "unrecognized filesystem magic (expected EROFS 0xE0F5E1E2 or "
               "Ext2/3/4 0xEF53 at offset 1024)";
  }
  return nullptr;
}

// ==================== TarArchiveImageFs ====================

std::shared_ptr<TarArchiveImageFs> TarArchiveImageFs::open(
    std::shared_ptr<IBlockReader> archive_dev,
    std::shared_ptr<IBlockReader> gz_index_dev, std::string *err_out) {
  if (!archive_dev) {
    if (err_out) *err_out = "null archive reader";
    return nullptr;
  }

  std::shared_ptr<IBlockReader> tar_dev = archive_dev;
  std::string fs_type = "tar";

  if (gz_index_dev) {
    std::string gerr;
    auto gzr = GzIndexReader::open(archive_dev, gz_index_dev, &gerr);
    if (!gzr) {
      if (err_out) *err_out = "GzIndexReader open failed: " + gerr;
      return nullptr;
    }
    tar_dev = std::move(gzr);
    fs_type = "tar.gz";
  } else if (archive_dev->size() >= 18) {
    uint8_t magic[2] = {0, 0};
    if (archive_dev->pread(magic, 2, 0) == 2 && magic[0] == 0x1fu &&
        magic[1] == 0x8bu) {
      // Standalone .tar.gz without external ddgzidx: stream-inflate into
      // memory (capped at 512 MiB; larger shards should pass --gzip-index).
      static constexpr size_t kMaxInflateBytes = 512ULL * 1024 * 1024;
      z_stream zs {};
      if (::inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
        if (err_out) *err_out = "zlib inflateInit2 failed";
        return nullptr;
      }
      std::string plain;
      std::vector<uint8_t> in_buf(65536);
      std::vector<uint8_t> out_buf(131072);
      uint64_t off = 0;
      int zrc = Z_OK;
      while (off < archive_dev->size() && zrc != Z_STREAM_END) {
        size_t want = std::min<size_t>(
            in_buf.size(), static_cast<size_t>(archive_dev->size() - off));
        ssize_t n = archive_dev->pread(in_buf.data(), want, off);
        if (n <= 0) {
          ::inflateEnd(&zs);
          if (err_out) *err_out = "short read while inflating .tar.gz";
          return nullptr;
        }
        off += static_cast<uint64_t>(n);
        zs.next_in = in_buf.data();
        zs.avail_in = static_cast<uInt>(n);
        while (zs.avail_in > 0 && zrc != Z_STREAM_END) {
          zs.next_out = out_buf.data();
          zs.avail_out = static_cast<uInt>(out_buf.size());
          zrc = ::inflate(&zs, Z_NO_FLUSH);
          if (zrc != Z_OK && zrc != Z_STREAM_END) {
            ::inflateEnd(&zs);
            if (err_out) *err_out = "gzip inflate error (" + std::to_string(zrc) + ")";
            return nullptr;
          }
          size_t produced = out_buf.size() - zs.avail_out;
          if (plain.size() + produced > kMaxInflateBytes) {
            ::inflateEnd(&zs);
            if (err_out) {
              *err_out = "unindexed .tar.gz exceeds 512 MiB limit; pass --gzip-index";
            }
            return nullptr;
          }
          plain.append(reinterpret_cast<const char *>(out_buf.data()), produced);
        }
      }
      ::inflateEnd(&zs);
      tar_dev = std::make_shared<MemoryBlockReader>(std::move(plain), "tar.gz");
      fs_type = "tar.gz";
    }
  }

  auto fs = std::make_shared<TarArchiveImageFs>();
  fs->fs_type_ = fs_type;
  fs->backing_dev_ = tar_dev;
  std::string terr;
  int rc = fs->archive_.open(
      [dev = tar_dev](uint64_t off, void *dst, size_t len) -> ssize_t {
        return dev->pread(dst, len, off);
      },
      tar_dev->size(), &terr);
  if (rc != 0) {
    if (err_out) *err_out = "TarVirtualArchive open failed: " + terr;
    return nullptr;
  }

  // Deterministic BFS inode numbering rooted at ino == 1 ("/").
  fs->ino_to_path_.push_back("");  // slot 0 unused
  auto assign_ino = [&](const std::string &p) -> uint64_t {
    auto it = fs->path_to_ino_.find(p);
    if (it != fs->path_to_ino_.end()) return it->second;
    uint64_t id = static_cast<uint64_t>(fs->ino_to_path_.size());
    fs->ino_to_path_.push_back(p);
    fs->path_to_ino_.emplace(p, id);
    return id;
  };
  assign_ino("/");
  std::vector<std::string> bfs = {"/"};
  for (size_t i = 0; i < bfs.size(); ++i) {
    std::vector<std::string> children;
    if (fs->archive_.listdir(bfs[i], &children) != 0) continue;
    std::sort(children.begin(), children.end());
    for (const auto &ch : children) {
      std::string full = (bfs[i] == "/") ? ("/" + ch) : (bfs[i] + "/" + ch);
      assign_ino(full);
      TarVirtualArchive::Entry ce;
      if (fs->archive_.stat(full, &ce) == 0 && ce.is_dir) {
        bfs.push_back(std::move(full));
      }
    }
  }
  return fs;
}

void TarArchiveImageFs::fill_stat(uint64_t ino,
                                  const TarVirtualArchive::Entry &e,
                                  struct stat *st_out) const {
  std::memset(st_out, 0, sizeof(*st_out));
  st_out->st_ino = ino;
  if (e.is_dir) {
    st_out->st_mode = S_IFDIR | (e.mode ? (e.mode & 07777u) : 0555u);
    st_out->st_nlink = 2;
  } else if (e.is_symlink) {
    st_out->st_mode = S_IFLNK | 0777u;
    st_out->st_nlink = 1;
    st_out->st_size = static_cast<off_t>(e.linkname.size());
  } else {
    st_out->st_mode = S_IFREG | (e.mode ? (e.mode & 07777u) : 0444u);
    st_out->st_nlink = 1;
    st_out->st_size = static_cast<off_t>(e.size);
  }
  st_out->st_blksize = 4096;
  st_out->st_blocks = (st_out->st_size + 511) / 512;
  st_out->st_mtime = static_cast<time_t>(e.mtime);
  st_out->st_ctime = st_out->st_mtime;
  st_out->st_atime = st_out->st_mtime;
}

int TarArchiveImageFs::getattr(uint64_t ino, struct stat *st_out) const {
  if (!st_out) return -EINVAL;
  if (ino == 0 || ino >= ino_to_path_.size()) return -ENOENT;
  TarVirtualArchive::Entry e;
  int rc = archive_.stat(ino_to_path_[ino], &e);
  if (rc != 0) return rc;
  fill_stat(ino, e, st_out);
  return 0;
}

int TarArchiveImageFs::lookup(uint64_t parent_ino, std::string_view name,
                              uint64_t *child_ino_out,
                              struct stat *st_out) const {
  if (parent_ino == 0 || parent_ino >= ino_to_path_.size() || name.empty()) {
    return -ENOENT;
  }
  const std::string &p = ino_to_path_[parent_ino];
  std::string full =
      (p == "/") ? ("/" + std::string(name)) : (p + "/" + std::string(name));
  auto it = path_to_ino_.find(full);
  if (it == path_to_ino_.end()) return -ENOENT;
  if (child_ino_out) *child_ino_out = it->second;
  if (st_out) {
    TarVirtualArchive::Entry e;
    int rc = archive_.stat(full, &e);
    if (rc != 0) return rc;
    fill_stat(it->second, e, st_out);
  }
  return 0;
}

int TarArchiveImageFs::readdir(uint64_t dir_ino,
                               std::vector<ImageDirent> *out) const {
  if (!out) return -EINVAL;
  out->clear();
  if (dir_ino == 0 || dir_ino >= ino_to_path_.size()) return -ENOENT;
  const std::string &p = ino_to_path_[dir_ino];
  std::vector<std::string> names;
  int rc = archive_.listdir(p, &names);
  if (rc != 0) return rc;
  std::sort(names.begin(), names.end());
  out->reserve(names.size());
  for (const auto &nm : names) {
    std::string full = (p == "/") ? ("/" + nm) : (p + "/" + nm);
    auto it = path_to_ino_.find(full);
    if (it == path_to_ino_.end()) continue;
    TarVirtualArchive::Entry e;
    if (archive_.stat(full, &e) != 0) continue;
    ImageDirent de;
    de.ino = it->second;
    de.name = nm;
    de.d_type = e.is_dir ? DT_DIR : (e.is_symlink ? DT_LNK : DT_REG);
    out->push_back(std::move(de));
  }
  return 0;
}

ssize_t TarArchiveImageFs::read_file(uint64_t ino, uint64_t off, void *dst,
                                     size_t len) const {
  if (ino == 0 || ino >= ino_to_path_.size()) return -ENOENT;
  return archive_.read_file(ino_to_path_[ino], off, dst, len);
}

int TarArchiveImageFs::readlink(uint64_t ino, std::string *target_out) const {
  if (!target_out) return -EINVAL;
  if (ino == 0 || ino >= ino_to_path_.size()) return -ENOENT;
  TarVirtualArchive::Entry e;
  int rc = archive_.stat(ino_to_path_[ino], &e);
  if (rc != 0) return rc;
  if (!e.is_symlink) return -EINVAL;
  *target_out = e.linkname;
  return 0;
}

int TarArchiveImageFs::getxattr(uint64_t ino, std::string_view /*name*/,
                                std::string * /*val_out*/) const {
  if (ino == 0 || ino >= ino_to_path_.size()) return -ENOENT;
  return -ENODATA;
}

int TarArchiveImageFs::listxattr(uint64_t ino,
                                 std::vector<std::string> *names_out) const {
  if (!names_out) return -EINVAL;
  if (ino == 0 || ino >= ino_to_path_.size()) return -ENOENT;
  names_out->clear();
  return 0;
}

int TarArchiveImageFs::statfs(struct statvfs *stv_out) const {
  if (!stv_out) return -EINVAL;
  std::memset(stv_out, 0, sizeof(*stv_out));
  stv_out->f_bsize = 4096;
  stv_out->f_frsize = 4096;
  stv_out->f_blocks = (archive_.archive_size() + 4095ULL) / 4096ULL;
  stv_out->f_files = archive_.entry_count();
  stv_out->f_namemax = 255;
  stv_out->f_flag = ST_RDONLY;
  return 0;
}

}  // namespace overlaybd
}  // namespace OssFileSystem

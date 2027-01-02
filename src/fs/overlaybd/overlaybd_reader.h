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

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "fs/tiered_cache/tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace overlaybd {

// ==================== Random-Access Block Reader Abstraction ====================

// Thread-safe random-access read-only byte/block source sitting beneath ZFile,
// LSMT, GzIndex, Ext4, and EROFS readers. Allows seamless stacking atop local
// files, in-memory test buffers, or OSSFS2's full 4-FS TieredCachePipeline
// (Local SHM -> Local SSD[FIEMAP/ChunkBlock/Sparse] -> P2P Agent -> Root -> S3).
class IBlockReader {
 public:
  virtual ~IBlockReader() = default;
  virtual ssize_t pread(void *dst, size_t len, uint64_t off) const = 0;
  virtual uint64_t size() const = 0;
  virtual std::string describe() const { return "block_reader"; }
};

class LocalFileBlockReader : public IBlockReader {
 public:
  static std::shared_ptr<LocalFileBlockReader> open(const std::string &path,
                                                    std::string *err = nullptr);
  ~LocalFileBlockReader() override;

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return size_; }
  std::string describe() const override { return "file:" + path_; }

 private:
  LocalFileBlockReader(std::string path, int fd, uint64_t sz)
      : path_(std::move(path)), fd_(fd), size_(sz) {}
  std::string path_;
  int fd_ = -1;
  uint64_t size_ = 0;
};

class MemoryBlockReader : public IBlockReader {
 public:
  explicit MemoryBlockReader(std::string data, std::string label = "memory")
      : data_(std::move(data)), label_(std::move(label)) {}

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return data_.size(); }
  std::string describe() const override { return label_; }

 private:
  std::string data_;
  std::string label_;
};

// Sub-range view (used e.g. to transparently unwrap single-entry OCI tar
// envelopes around ZFile blobs or slice TurboOCI tar entries).
class SubRangeBlockReader : public IBlockReader {
 public:
  SubRangeBlockReader(std::shared_ptr<IBlockReader> base, uint64_t base_off,
                      uint64_t slice_len, std::string label = "slice")
      : base_(std::move(base)),
        base_off_(base_off),
        slice_len_(slice_len),
        label_(std::move(label)) {}

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return slice_len_; }
  std::string describe() const override { return label_; }

 private:
  std::shared_ptr<IBlockReader> base_;
  uint64_t base_off_ = 0;
  uint64_t slice_len_ = 0;
  std::string label_;
};

// Bridges OSSFS2's composable TieredCachePipeline (SHM -> FIEMAP/ChunkBlock/
// Sparse SSD -> P2P Agent -> Root -> Remote S3/OSS) into IBlockReader.
class TieredCacheBlockReader : public IBlockReader {
 public:
  TieredCacheBlockReader(
      std::shared_ptr<tiered_cache::TieredCachePipeline> pipeline,
      std::string scope, std::string path, std::string version,
      uint64_t file_size, uint64_t block_size = 1024ULL * 1024)
      : pipeline_(std::move(pipeline)),
        scope_(std::move(scope)),
        path_(std::move(path)),
        version_(std::move(version)),
        file_size_(file_size),
        block_size_(block_size > 0 ? block_size : 1024ULL * 1024) {}

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return file_size_; }
  std::string describe() const override { return "tiered:" + path_; }

 private:
  std::shared_ptr<tiered_cache::TieredCachePipeline> pipeline_;
  std::string scope_;
  std::string path_;
  std::string version_;
  uint64_t file_size_ = 0;
  uint64_t block_size_ = 1024ULL * 1024;
};

// ==================== OverlayBD ZFile (Seekable Compressed Blob) ====================

struct __attribute__((packed)) OverlayBdUuid {
  uint32_t a = 0;
  uint16_t b = 0;
  uint16_t c = 0;
  uint16_t d = 0;
  uint8_t e[6] = {};
  bool operator==(const OverlayBdUuid &o) const;
};
static_assert(sizeof(OverlayBdUuid) == 16, "OverlayBdUuid must be 16 bytes");

struct __attribute__((packed)) ZFileCompressOptions {
  static constexpr uint8_t kAlgoMiniLzo = 0;
  static constexpr uint8_t kAlgoLz4 = 1;
  static constexpr uint8_t kAlgoZstd = 2;
  static constexpr uint32_t kDefaultBlockSize = 4096;

  uint32_t block_size = kDefaultBlockSize;
  uint8_t algo = kAlgoLz4;
  uint8_t level = 0;
  uint8_t use_dict = 0;
  uint8_t padding0 = 0;
  uint32_t reserved = 0;
  uint32_t dict_size = 0;
  uint8_t verify = 0;
  uint8_t padding1[7] = {};
};
static_assert(sizeof(ZFileCompressOptions) == 24,
              "ZFileCompressOptions must be 24 bytes");

struct __attribute__((packed)) ZFileHeaderTrailer {
  static constexpr uint32_t kSpace = 512;
  static constexpr uint32_t kV10Size = 96;
  static constexpr uint32_t kV11Size = 112;
  static constexpr uint32_t kFlagHeader = 0;
  static constexpr uint32_t kFlagType = 1;
  static constexpr uint32_t kFlagSealed = 2;
  static constexpr uint32_t kFlagHeaderOverwrite = 3;
  static constexpr uint32_t kFlagIdxComp = 5;

  uint64_t magic0 = 0;
  OverlayBdUuid magic1{};
  uint32_t size = kV10Size;
  uint32_t padding0 = 0;  // Natural alignment padding in non-packed upstream struct
  uint64_t flags = 0;
  uint64_t index_offset = 0;
  uint64_t index_size = 0;
  uint64_t original_file_size = 0;
  uint64_t reserved0 = 0;  // v1.1 stores version in low 8 bits (uninitialized in v1.0)
  ZFileCompressOptions opt{};

  static uint64_t expected_magic0();
  static OverlayBdUuid expected_magic1();
  bool verify_magic() const;
  bool is_header() const { return (flags & (1ULL << kFlagHeader)) != 0; }
  bool is_header_overwrite() const {
    return (flags & (1ULL << kFlagHeaderOverwrite)) != 0;
  }
  bool is_index_compressed_flag() const {
    return (flags & (1ULL << kFlagIdxComp)) != 0;
  }
};
static_assert(sizeof(ZFileHeaderTrailer) == 96,
              "ZFileHeaderTrailer v1.0 base must be 96 bytes");

// Optional v1.1 tail (bytes 96..111 of upstream ZFile::HeaderTrailer when
// ht.size >= 112 and (ht.reserved0 & 0xff) != 0).
struct __attribute__((packed)) ZFileV11Tail {
  uint32_t dict_split_size = 0;
  uint32_t dict_uncompressed_bytes = 0;
  uint32_t index_uncompressed_bytes = 0;
  uint8_t index_compressed = 0;
  uint8_t dict_compressed = 0;
  uint16_t pad = 0;
};
static_assert(sizeof(ZFileV11Tail) == 16, "ZFileV11Tail must be 16 bytes");

struct ZFileBuildOptions {
  uint8_t algo = ZFileCompressOptions::kAlgoLz4;
  uint32_t block_size = 4096;
  bool verify_crc = true;
  bool compress_index = false;
  bool wrap_oci_tar = false;  // Optional single-entry POSIX ustar envelope
};

// Builds an upstream-compatible OverlayBD ZFile blob in memory (for tools & UT).
int build_zfile(const void *raw_data, size_t raw_len,
                const ZFileBuildOptions &opts, std::string *zfile_out,
                std::string *err_out = nullptr);

// Random-access reader for OverlayBD ZFile (LZ4 & ZSTD, raw & compressed jump
// table, optional per-block CRC32C verification, OCI tar envelope auto-unwrap,
// and bounded decompressed-block LRU cache).
class ZFileReader : public IBlockReader {
 public:
  static bool is_zfile(const IBlockReader &reader);
  // Automatically unwraps a single-entry OCI tar envelope if present, then
  // opens the inner ZFile. Returns nullptr if not a ZFile or invalid.
  static std::shared_ptr<ZFileReader> open(
      std::shared_ptr<IBlockReader> underlying, size_t block_cache_entries = 64,
      std::string *err_out = nullptr);

  // Convenience helper: if `underlying` is a ZFile (raw or OCI tar-wrapped),
  // returns a ZFileReader; otherwise returns `underlying` unchanged.
  static std::shared_ptr<IBlockReader> maybe_unwrap(
      std::shared_ptr<IBlockReader> underlying, size_t block_cache_entries = 64,
      std::string *err_out = nullptr);

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return ht_.original_file_size; }
  std::string describe() const override;

  uint32_t block_size() const { return ht_.opt.block_size; }
  uint8_t compress_algo() const { return ht_.opt.algo; }
  bool verify_enabled() const { return ht_.opt.verify != 0; }
  size_t num_blocks() const {
    return block_offsets_.empty() ? 0 : block_offsets_.size() - 1;
  }
  uint64_t cache_hits() const {
    return cache_hits_.load(std::memory_order_relaxed);
  }
  uint64_t decompress_calls() const {
    return decompress_calls_.load(std::memory_order_relaxed);
  }

 private:
  ZFileReader(std::shared_ptr<IBlockReader> raw, ZFileHeaderTrailer ht,
              std::vector<uint64_t> block_offsets, std::string dict_bytes,
              size_t cache_cap);

  int read_decompressed_block(uint64_t blk_idx,
                              std::shared_ptr<const std::string> *out) const;

  std::shared_ptr<IBlockReader> raw_;
  ZFileHeaderTrailer ht_{};
  std::vector<uint64_t> block_offsets_;  // length = num_blocks + 1
  std::string dict_bytes_;
  size_t cache_cap_ = 64;

  mutable std::mutex cache_mu_;
  mutable std::list<uint64_t> cache_lru_;
  mutable std::unordered_map<
      uint64_t, std::pair<std::shared_ptr<const std::string>,
                          std::list<uint64_t>::iterator>>
      block_cache_;

  mutable std::atomic<uint64_t> cache_hits_{0};
  mutable std::atomic<uint64_t> decompress_calls_{0};
};

// ==================== OverlayBD LSMT (Multi-Layer Block Stack + TurboOCI WarpFile) ====================

struct __attribute__((packed)) LsmtSegmentMapping {
  static constexpr uint64_t kSectorSize = 512ULL;
  static constexpr uint64_t kMaxOffset = (1ULL << 50) - 1;
  static constexpr uint32_t kMaxLength = (1u << 14) - 1;

  uint64_t offset : 50;   // Logical sector offset (units of 512B)
  uint32_t length : 14;   // Length in 512B sectors
  uint64_t moffset : 55;  // Mapped physical sector offset (512B units)
  uint32_t zeroed : 1;    // 1 = explicit zero-filled hole
  uint8_t tag;            // 0 = local layer data/fsMeta, 1 = TurboOCI remoteData

  uint64_t end() const { return offset + length; }
};
static_assert(sizeof(LsmtSegmentMapping) == 16,
              "LsmtSegmentMapping must be 16 bytes");

struct __attribute__((packed)) LsmtHeaderTrailer {
  static constexpr uint32_t kSpace = 4096;
  static constexpr uint32_t kTagSize = 256;
  static constexpr uint32_t kFlagHeader = 0;
  static constexpr uint32_t kFlagType = 1;
  static constexpr uint32_t kFlagSealed = 2;

  uint64_t magic0 = 0;
  OverlayBdUuid magic1{};
  uint32_t size = sizeof(LsmtHeaderTrailer);
  uint32_t flags = 0;
  uint64_t index_offset = 0;  // Bytes
  uint64_t index_size = 0;    // Number of LsmtSegmentMapping entries
  uint64_t virtual_size = 0;  // Bytes
  char uuid[37] = {};
  char parent_uuid[37] = {};
  uint16_t reserved = 0;
  uint8_t version = 1;
  uint8_t sub_version = 1;
  char user_tag[kTagSize] = {};

  static uint64_t expected_magic0();
  static OverlayBdUuid expected_magic1();
  bool verify_magic() const;
};

struct LsmtLayerWriteSpec {
  uint64_t virtual_size = 0;
  struct Extent {
    uint64_t logical_byte_off = 0;  // Must be 512B-aligned
    std::string data;               // Must be 512B-aligned (or zeroed_len > 0)
    uint64_t zeroed_bytes = 0;      // Non-zero => zeroed hole
    bool is_remote_warp = false;    // True => TurboOCI tag=1 pointing to remote_byte_off
    uint64_t remote_byte_off = 0;   // 512B-aligned offset inside remote blob
  };
  std::vector<Extent> extents;
  std::string uuid;
  std::string parent_uuid;
};

// Builds an upstream-compatible read-only LSMT layer blob (optionally later
// wrapped in ZFile via build_zfile()).
int build_lsmt_layer(const LsmtLayerWriteSpec &spec, std::string *lsmt_out,
                     std::string *err_out = nullptr);

struct LsmtLayerInput {
  std::shared_ptr<IBlockReader> layer_reader;       // Raw LSMT or ZFile-compressed LSMT
  std::shared_ptr<IBlockReader> remote_data_reader; // Optional TurboOCI WarpFile backing (e.g. GzIndexReader)
};

// Multi-layer read-only OverlayBD LSMT stack reader (bottom base -> top delta),
// auto-unwrapping ZFile compression per layer and supporting TurboOCI WarpFile
// remote-data mappings seamlessly.
class LsmtStackReader : public IBlockReader {
 public:
  static bool is_lsmt(const IBlockReader &reader);

  // Opens 1..N layers ordered from bottom (index 0 = base) to top (N-1 = delta).
  static std::shared_ptr<LsmtStackReader> open(
      const std::vector<LsmtLayerInput> &layers,
      std::string *err_out = nullptr);

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override { return virtual_size_; }
  std::string describe() const override;

  size_t layer_count() const { return layers_.size(); }
  uint64_t total_segments() const { return total_segments_; }

 private:
  struct LoadedLayer {
    std::shared_ptr<IBlockReader> data;
    std::shared_ptr<IBlockReader> remote_data;
    LsmtHeaderTrailer ht{};
    std::vector<LsmtSegmentMapping> segments;  // sorted by logical sector offset
  };

  LsmtStackReader(std::vector<LoadedLayer> layers, uint64_t vsize,
                  uint64_t total_segs)
      : layers_(std::move(layers)),
        virtual_size_(vsize),
        total_segments_(total_segs) {}

  ssize_t pread_sectors(uint8_t *dst, uint64_t start_sec,
                        uint64_t num_secs) const;

  std::vector<LoadedLayer> layers_;
  uint64_t virtual_size_ = 0;
  uint64_t total_segments_ = 0;
};

// ==================== OverlayBD TurboOCI GzIndex (`ddgzidx`) ====================

struct __attribute__((packed)) GzIndexHeader {
  static constexpr const char *kMagic = "ddgzidx";
  static constexpr uint32_t kWinSize = 32768u;

  char magic[8] = {};
  uint8_t major_version = 1;
  uint8_t minor_version = 0;
  uint8_t dict_compress_algo = 0;   // 0 = raw 32K dict, 1 = zlib compressed dict
  int8_t dict_compress_level = 6;
  uint8_t flag = 0;
  int32_t span = 1048576;
  int32_t window = 32768;
  int32_t index_size = 0;
  int64_t index_num = 0;
  int64_t gzip_file_size = 0;
  int64_t index_file_size = 0;
  int64_t uncompress_file_size = 0;
  char reserve[256] = {};
  int64_t index_start = 0;
  int64_t index_area_len = 0;
  uint32_t crc = 0;
};

struct __attribute__((packed)) GzIndexEntry {
  int64_t de_pos = 0;   // Uncompressed byte offset
  int64_t en_pos = 0;   // Compressed byte offset in gzip file
  int64_t win_pos = 0;  // Offset of 32 KiB dictionary window in index file
  uint8_t bits = 0;     // Bit offset before en_pos (0..7)
  uint32_t win_len = 0; // Stored dictionary window length in index file
};

// Builds a standard gzip stream AND an upstream-compatible OverlayBD `ddgzidx`
// seekable index from raw payload bytes (for tools & TurboOCI tests).
int build_gzip_and_gzindex(const void *raw_data, size_t raw_len,
                           uint32_t checkpoint_span_bytes,
                           bool compress_windows, std::string *gzip_out,
                           std::string *index_out,
                           std::string *err_out = nullptr);

// Seekable random-access reader over an unmodified OCI `.tar.gz` stream paired
// with an OverlayBD `ddgzidx` gzip index file.
class GzIndexReader : public IBlockReader {
 public:
  static std::shared_ptr<GzIndexReader> open(
      std::shared_ptr<IBlockReader> gzip_file,
      std::shared_ptr<IBlockReader> index_file,
      std::string *err_out = nullptr);

  ssize_t pread(void *dst, size_t len, uint64_t off) const override;
  uint64_t size() const override {
    return static_cast<uint64_t>(hdr_.uncompress_file_size);
  }
  std::string describe() const override { return "gzindex:" + gzip_->describe(); }
  size_t checkpoint_count() const { return entries_.size(); }

 private:
  GzIndexReader(std::shared_ptr<IBlockReader> gzip,
                std::shared_ptr<IBlockReader> idx, GzIndexHeader hdr,
                std::vector<GzIndexEntry> entries)
      : gzip_(std::move(gzip)),
        idx_(std::move(idx)),
        hdr_(hdr),
        entries_(std::move(entries)) {}

  std::shared_ptr<IBlockReader> gzip_;
  std::shared_ptr<IBlockReader> idx_;
  GzIndexHeader hdr_{};
  std::vector<GzIndexEntry> entries_;
};

// ==================== Compression Runtime Helpers (shared with EROFS) ====================

// Dynamic ZSTD decompression (via dlopen("libzstd.so.1"), zero link dep).
bool zstd_runtime_available();
int zstd_decompress_buf(const void *src, size_t src_len, void *dst,
                        size_t dst_cap, size_t *out_len,
                        const void *dict = nullptr, size_t dict_len = 0);
int zstd_compress_buf(const void *src, size_t src_len, std::string *dst_out,
                      int level = 1);

}  // namespace overlaybd
}  // namespace OssFileSystem

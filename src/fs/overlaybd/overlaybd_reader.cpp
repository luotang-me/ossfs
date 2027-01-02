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

#include "overlaybd_reader.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <sstream>

#include "common/logger.h"
#include "fs/tiered_cache/cache_tier.h"
#include "oss/clouddrive/cd_lz4.h"

namespace OssFileSystem {
namespace overlaybd {

namespace {

static constexpr uint32_t kZFileSaltPrime = 100007u;
static constexpr uint64_t kMaxZFileIndexEntries = 100000000ULL;
static constexpr uint64_t kMaxLsmtIndexEntries = 128000000ULL;

// Photon/OverlayBD-compatible raw Castagnoli CRC32C (`crc32c_extend` without
// pre/post bitwise inversion, matching hardware `crc32` instructions and
// official containerd/overlaybd ZFile + ddgzidx checksums byte-for-byte).
uint32_t crc32c_extend_raw(const void *data, size_t len, uint32_t seed) {
  static uint32_t table[256];
  static bool inited = false;
  if (!inited) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) {
        c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
      }
      table[i] = c;
    }
    inited = true;
  }
  uint32_t c = seed;
  const auto *p = static_cast<const uint8_t *>(data);
  for (size_t i = 0; i < len; ++i) {
    c = table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
  }
  return c;
}

struct DynZstdApi {
  void *handle = nullptr;
  using CompressBoundFn = size_t (*)(size_t);
  using CompressFn = size_t (*)(void *, size_t, const void *, size_t, int);
  using DecompressFn = size_t (*)(void *, size_t, const void *, size_t);
  using IsErrorFn = unsigned (*)(size_t);
  using CreateDCtxFn = void *(*)();
  using FreeDCtxFn = size_t (*)(void *);
  using DecompressUsingDictFn = size_t (*)(void *, void *, size_t, const void *,
                                           size_t, const void *, size_t);

  CompressBoundFn compress_bound = nullptr;
  CompressFn compress = nullptr;
  DecompressFn decompress = nullptr;
  IsErrorFn is_error = nullptr;
  CreateDCtxFn create_dctx = nullptr;
  FreeDCtxFn free_dctx = nullptr;
  DecompressUsingDictFn decompress_using_dict = nullptr;
  bool loaded = false;

  DynZstdApi() {
    handle = ::dlopen("libzstd.so.1", RTLD_LAZY);
    if (!handle) handle = ::dlopen("libzstd.so", RTLD_LAZY);
    if (!handle) return;
    compress_bound = reinterpret_cast<CompressBoundFn>(
        ::dlsym(handle, "ZSTD_compressBound"));
    compress = reinterpret_cast<CompressFn>(::dlsym(handle, "ZSTD_compress"));
    decompress =
        reinterpret_cast<DecompressFn>(::dlsym(handle, "ZSTD_decompress"));
    is_error = reinterpret_cast<IsErrorFn>(::dlsym(handle, "ZSTD_isError"));
    create_dctx =
        reinterpret_cast<CreateDCtxFn>(::dlsym(handle, "ZSTD_createDCtx"));
    free_dctx = reinterpret_cast<FreeDCtxFn>(::dlsym(handle, "ZSTD_freeDCtx"));
    decompress_using_dict = reinterpret_cast<DecompressUsingDictFn>(
        ::dlsym(handle, "ZSTD_decompress_usingDict"));
    loaded = (compress_bound && compress && decompress && is_error);
  }

  static const DynZstdApi &global() {
    static DynZstdApi inst;
    return inst;
  }
};

// Detects a POSIX ustar / PAX tar envelope wrapping an OverlayBD layer blob
// (e.g. `overlaybd.commit`, optionally preceded by POSIX PAX `'x'`/`'g'`
// headers such as `overlaybd.pax` in OverlayBD v0.1.0+ OCI layers) and returns
// the inner payload offset & length.
bool detect_oci_tar_envelope(const IBlockReader &reader, uint64_t *payload_off,
                             uint64_t *payload_len) {
  const uint64_t total = reader.size();
  if (total < 1024) return false;

  auto parse_tar_size = [](const char *hdr, uint64_t *out) -> bool {
    const uint8_t b0 = static_cast<uint8_t>(hdr[124]);
    if (b0 & 0x80u) {
      // GNU / POSIX base-256 big-endian binary size.
      uint64_t v = b0 & 0x7Fu;
      for (int i = 125; i < 136; ++i) {
        v = (v << 8) | static_cast<uint8_t>(hdr[i]);
      }
      *out = v;
      return true;
    }
    uint64_t fsz = 0;
    bool any_digit = false;
    for (int i = 124; i < 136; ++i) {
      char c = hdr[i];
      if (c == '\0' || c == ' ') {
        if (any_digit) break;
        continue;
      }
      if (c < '0' || c > '7') return false;
      any_digit = true;
      fsz = (fsz << 3) | static_cast<uint64_t>(c - '0');
    }
    if (!any_digit) return false;
    *out = fsz;
    return true;
  };

  uint64_t off = 0;
  bool has_pax_size = false;
  uint64_t pax_size = 0;
  for (int step = 0; step < 16 && off + 512ULL <= total; ++step) {
    char hdr[512];
    if (reader.pread(hdr, sizeof(hdr), off) !=
        static_cast<ssize_t>(sizeof(hdr))) {
      return false;
    }
    if (std::memcmp(hdr + 257, "ustar", 5) != 0) return false;

    uint64_t fsz = 0;
    if (!parse_tar_size(hdr, &fsz)) return false;
    const char tf = hdr[156];
    const uint64_t data_off = off + 512ULL;
    const uint64_t padded = (fsz + 511ULL) & ~511ULL;

    if (tf == 'x' || tf == 'g') {
      // POSIX PAX extended header (e.g. `overlaybd.pax` before `overlaybd.commit`).
      if (fsz > 0 && fsz <= 65536ULL && data_off + fsz <= total) {
        std::string pax(static_cast<size_t>(fsz), '\0');
        if (reader.pread(pax.data(), pax.size(), data_off) ==
            static_cast<ssize_t>(pax.size())) {
          size_t pos = 0;
          while (pos < pax.size()) {
            size_t sp = pax.find(' ', pos);
            size_t nl = pax.find('\n', pos);
            if (sp == std::string::npos || nl == std::string::npos || sp > nl) {
              break;
            }
            const std::string kv = pax.substr(sp + 1, nl - sp - 1);
            if (kv.rfind("size=", 0) == 0) {
              char *endp = nullptr;
              unsigned long long v = std::strtoull(kv.c_str() + 5, &endp, 10);
              if (endp && *endp == '\0') {
                pax_size = static_cast<uint64_t>(v);
                has_pax_size = true;
              }
            }
            pos = nl + 1;
          }
        }
      }
      if (data_off + padded > total) return false;
      off = data_off + padded;
      continue;
    }

    if (tf == 'L' || tf == 'K' || tf == '5') {
      if (data_off + padded > total) return false;
      off = data_off + padded;
      continue;
    }

    if (tf == '0' || tf == '\0') {
      const uint64_t final_sz = has_pax_size ? pax_size : fsz;
      if (final_sz < ZFileHeaderTrailer::kSpace * 2 ||
          data_off + final_sz > total) {
        return false;
      }
      *payload_off = data_off;
      *payload_len = final_sz;
      return true;
    }
    return false;
  }
  return false;
}

void write_tar_octal(char *dst, size_t width, uint64_t val) {
  if (width < 2) return;
  dst[width - 1] = '\0';
  for (size_t i = width - 1; i > 0; --i) {
    dst[i - 1] = static_cast<char>('0' + (val & 7u));
    val >>= 3;
  }
}

std::string wrap_single_oci_tar(const std::string &payload,
                                const std::string &name) {
  char hdr[512];
  std::memset(hdr, 0, sizeof(hdr));
  std::memcpy(hdr, name.data(), std::min<size_t>(name.size(), 99));
  std::memcpy(hdr + 100, "0000644\0", 8);
  std::memcpy(hdr + 108, "0000000\0", 8);
  std::memcpy(hdr + 116, "0000000\0", 8);
  write_tar_octal(hdr + 124, 12, payload.size());
  write_tar_octal(hdr + 136, 12, 0);
  std::memset(hdr + 148, ' ', 8);
  hdr[156] = '0';
  std::memcpy(hdr + 257, "ustar\0", 6);
  std::memcpy(hdr + 263, "00", 2);
  uint32_t csum = 0;
  for (size_t i = 0; i < 512; ++i) {
    csum += static_cast<uint8_t>(hdr[i]);
  }
  std::snprintf(hdr + 148, 7, "%06o", csum);
  hdr[154] = '\0';
  hdr[155] = ' ';

  std::string out;
  const size_t pad = (512 - (payload.size() % 512)) % 512;
  out.reserve(512 + payload.size() + pad + 1024);
  out.append(hdr, 512);
  out.append(payload);
  out.append(pad + 1024, '\0');
  return out;
}

}  // namespace

// ==================== Compression Runtime Helpers ====================

bool zstd_runtime_available() { return DynZstdApi::global().loaded; }

int zstd_decompress_buf(const void *src, size_t src_len, void *dst,
                        size_t dst_cap, size_t *out_len, const void *dict,
                        size_t dict_len) {
  const auto &api = DynZstdApi::global();
  if (!api.loaded) return -ENOSYS;
  size_t r = 0;
  if (dict && dict_len > 0 && api.create_dctx && api.free_dctx &&
      api.decompress_using_dict) {
    void *dctx = api.create_dctx();
    if (!dctx) return -ENOMEM;
    r = api.decompress_using_dict(dctx, dst, dst_cap, src, src_len, dict,
                                  dict_len);
    api.free_dctx(dctx);
  } else {
    r = api.decompress(dst, dst_cap, src, src_len);
  }
  if (api.is_error(r)) return -EIO;
  if (out_len) *out_len = r;
  return 0;
}

int zstd_compress_buf(const void *src, size_t src_len, std::string *dst_out,
                      int level) {
  const auto &api = DynZstdApi::global();
  if (!api.loaded || !dst_out) return -ENOSYS;
  size_t bound = api.compress_bound(src_len);
  dst_out->assign(bound, '\0');
  size_t csz = api.compress(dst_out->data(), dst_out->size(), src, src_len,
                            level);
  if (api.is_error(csz)) {
    dst_out->clear();
    return -EIO;
  }
  dst_out->resize(csz);
  return 0;
}

// ==================== Block Readers ====================

std::shared_ptr<LocalFileBlockReader> LocalFileBlockReader::open(
    const std::string &path, std::string *err) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (err) *err = "open(" + path + ") failed: " + std::strerror(errno);
    return nullptr;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    if (err) *err = "fstat(" + path + ") failed: " + std::strerror(errno);
    ::close(fd);
    return nullptr;
  }
  return std::shared_ptr<LocalFileBlockReader>(
      new LocalFileBlockReader(path, fd, static_cast<uint64_t>(st.st_size)));
}

LocalFileBlockReader::~LocalFileBlockReader() {
  if (fd_ >= 0) ::close(fd_);
}

ssize_t LocalFileBlockReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!dst) return -EINVAL;
  if (off >= size_ || len == 0) return 0;
  size_t want = std::min<size_t>(len, static_cast<size_t>(size_ - off));
  size_t done = 0;
  while (done < want) {
    ssize_t n = ::pread(fd_, static_cast<char *>(dst) + done, want - done,
                        static_cast<off_t>(off + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) break;
    done += static_cast<size_t>(n);
  }
  return static_cast<ssize_t>(done);
}

ssize_t MemoryBlockReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!dst) return -EINVAL;
  if (off >= data_.size() || len == 0) return 0;
  size_t want = std::min<size_t>(len, data_.size() - static_cast<size_t>(off));
  std::memcpy(dst, data_.data() + off, want);
  return static_cast<ssize_t>(want);
}

ssize_t SubRangeBlockReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!base_ || !dst) return -EINVAL;
  if (off >= slice_len_ || len == 0) return 0;
  size_t want = std::min<size_t>(len, static_cast<size_t>(slice_len_ - off));
  return base_->pread(dst, want, base_off_ + off);
}

ssize_t TieredCacheBlockReader::pread(void *dst, size_t len,
                                      uint64_t off) const {
  if (!pipeline_ || !dst) return -EINVAL;
  if (off >= file_size_ || len == 0) return 0;
  size_t want = std::min<size_t>(len, static_cast<size_t>(file_size_ - off));
  tiered_cache::TierReadContext ctx;
  // Auto-tag image headers, footers (ZFile/LSMT trailers, superblocks), and
  // small metadata index probes as high-priority so bulk data scans cannot
  // evict them when `high_priority_reserve_pct > 0`.
  if (off < 65536ULL || (off + want + 65536ULL >= file_size_) ||
      want <= 65536ULL) {
    ctx.cache_priority = 1;
  }
  return pipeline_->read_range(scope_, path_, version_, file_size_, off, dst,
                               want, &ctx);
}

// ==================== OverlayBdUuid & ZFile ====================

bool OverlayBdUuid::operator==(const OverlayBdUuid &o) const {
  return std::memcmp(this, &o, sizeof(*this)) == 0;
}

uint64_t ZFileHeaderTrailer::expected_magic0() {
  static constexpr char kM0[8] = {'Z', 'F', 'i', 'l', 'e', '\0', '\1', '\0'};
  uint64_t v = 0;
  std::memcpy(&v, kM0, sizeof(v));
  return v;
}

OverlayBdUuid ZFileHeaderTrailer::expected_magic1() {
  return OverlayBdUuid{0x696a7574u,
                       0x792eu,
                       0x6679u,
                       0x4140u,
                       {0x6cu, 0x69u, 0x62u, 0x61u, 0x62u, 0x61u}};
}

bool ZFileHeaderTrailer::verify_magic() const {
  return magic0 == expected_magic0() && magic1 == expected_magic1();
}

int build_zfile(const void *raw_data, size_t raw_len,
                const ZFileBuildOptions &opts, std::string *zfile_out,
                std::string *err_out) {
  if (!zfile_out || (!raw_data && raw_len > 0)) {
    if (err_out) *err_out = "invalid arguments";
    return -EINVAL;
  }
  const uint32_t bs = std::clamp<uint32_t>(opts.block_size, 4096u, 65536u);
  if (opts.algo != ZFileCompressOptions::kAlgoLz4 &&
      opts.algo != ZFileCompressOptions::kAlgoZstd) {
    if (err_out) *err_out = "unsupported ZFile algorithm";
    return -EINVAL;
  }
  if (opts.algo == ZFileCompressOptions::kAlgoZstd && !zstd_runtime_available()) {
    if (err_out) *err_out = "libzstd runtime not available";
    return -ENOSYS;
  }

  std::string body;
  body.resize(ZFileHeaderTrailer::kSpace, '\0');

  std::vector<uint32_t> blk_lens;
  const auto *src = static_cast<const uint8_t *>(raw_data);
  for (size_t off = 0; off < raw_len; off += bs) {
    const size_t chunk = std::min<size_t>(bs, raw_len - off);
    std::string comp;
    if (opts.algo == ZFileCompressOptions::kAlgoLz4) {
      comp.resize(clouddrive::lz4_compress_bound(chunk), '\0');
      size_t csz = 0;
      int rc = clouddrive::lz4_compress_block(
          src + off, chunk, reinterpret_cast<uint8_t *>(comp.data()),
          comp.size(), &csz);
      if (rc != 0) {
        if (err_out) *err_out = "lz4 compress failed";
        return rc;
      }
      comp.resize(csz);
    } else {
      int rc = zstd_compress_buf(src + off, chunk, &comp, /*level=*/1);
      if (rc != 0) {
        if (err_out) *err_out = "zstd compress failed";
        return rc;
      }
    }
    body.append(comp);
    uint32_t stored_len = static_cast<uint32_t>(comp.size());
    if (opts.verify_crc) {
      uint32_t crc = crc32c_extend_raw(comp.data(), comp.size(), kZFileSaltPrime);
      body.append(reinterpret_cast<const char *>(&crc), sizeof(crc));
      stored_len += sizeof(uint32_t);
    }
    blk_lens.push_back(stored_len);
  }

  const uint64_t idx_off = body.size();
  ZFileHeaderTrailer ht{};
  ht.magic0 = ZFileHeaderTrailer::expected_magic0();
  ht.magic1 = ZFileHeaderTrailer::expected_magic1();
  ht.size = opts.compress_index ? ZFileHeaderTrailer::kV11Size
                                : ZFileHeaderTrailer::kV10Size;
  ht.flags = (1ULL << ZFileHeaderTrailer::kFlagType) |
             (1ULL << ZFileHeaderTrailer::kFlagSealed);
  ht.index_offset = idx_off;
  ht.original_file_size = raw_len;
  ht.reserved0 = opts.compress_index ? 1ULL : 0ULL;
  ht.opt.block_size = bs;
  ht.opt.algo = opts.algo;
  ht.opt.verify = opts.verify_crc ? 1 : 0;

  ZFileV11Tail v11{};
  std::string raw_idx(blk_lens.size() * sizeof(uint32_t), '\0');
  if (!blk_lens.empty()) {
    std::memcpy(raw_idx.data(), blk_lens.data(), raw_idx.size());
  }

  std::string stored_idx;
  if (opts.compress_index && !raw_idx.empty()) {
    if (opts.algo == ZFileCompressOptions::kAlgoZstd &&
        zstd_compress_buf(raw_idx.data(), raw_idx.size(), &stored_idx, 1) == 0 &&
        stored_idx.size() < raw_idx.size()) {
      ht.flags |= (1ULL << ZFileHeaderTrailer::kFlagIdxComp);
      ht.index_size = stored_idx.size();
      v11.index_compressed = 1;
      v11.index_uncompressed_bytes = static_cast<uint32_t>(raw_idx.size());
    } else if (opts.algo == ZFileCompressOptions::kAlgoLz4) {
      stored_idx.resize(clouddrive::lz4_compress_bound(raw_idx.size()), '\0');
      size_t csz = 0;
      if (clouddrive::lz4_compress_block(
              reinterpret_cast<const uint8_t *>(raw_idx.data()), raw_idx.size(),
              reinterpret_cast<uint8_t *>(stored_idx.data()), stored_idx.size(),
              &csz) == 0 &&
          csz < raw_idx.size()) {
        stored_idx.resize(csz);
        ht.flags |= (1ULL << ZFileHeaderTrailer::kFlagIdxComp);
        ht.index_size = stored_idx.size();
        v11.index_compressed = 1;
        v11.index_uncompressed_bytes = static_cast<uint32_t>(raw_idx.size());
      } else {
        stored_idx = raw_idx;
        ht.index_size = blk_lens.size();
      }
    } else {
      stored_idx = raw_idx;
      ht.index_size = blk_lens.size();
    }
  } else {
    stored_idx = raw_idx;
    ht.index_size = blk_lens.size();
  }

  if (!stored_idx.empty()) {
    body.append(stored_idx);
  }

  // Write trailer (512B) and matching header (512B).
  auto make_ht_page = [&](bool is_header) {
    ZFileHeaderTrailer copy = ht;
    if (is_header) {
      copy.flags |= (1ULL << ZFileHeaderTrailer::kFlagHeader);
    } else {
      copy.flags &= ~(1ULL << ZFileHeaderTrailer::kFlagHeader);
    }
    char page[ZFileHeaderTrailer::kSpace];
    std::memset(page, 0, sizeof(page));
    std::memcpy(page, &copy, sizeof(copy));
    if (copy.size >= ZFileHeaderTrailer::kV11Size) {
      std::memcpy(page + sizeof(copy), &v11, sizeof(v11));
    }
    return std::string(page, sizeof(page));
  };

  std::string hdr_page = make_ht_page(/*is_header=*/true);
  std::memcpy(body.data(), hdr_page.data(), hdr_page.size());
  body.append(make_ht_page(/*is_header=*/false));

  if (opts.wrap_oci_tar) {
    *zfile_out = wrap_single_oci_tar(body, "overlaybd.commit");
  } else {
    *zfile_out = std::move(body);
  }
  return 0;
}

bool ZFileReader::is_zfile(const IBlockReader &reader) {
  auto check_raw = [](const IBlockReader &r) -> bool {
    if (r.size() < ZFileHeaderTrailer::kSpace * 2) return false;
    ZFileHeaderTrailer ht{};
    if (r.pread(&ht, sizeof(ht), r.size() - ZFileHeaderTrailer::kSpace) ==
            static_cast<ssize_t>(sizeof(ht)) &&
        ht.verify_magic()) {
      return true;
    }
    if (r.pread(&ht, sizeof(ht), 0) == static_cast<ssize_t>(sizeof(ht)) &&
        ht.verify_magic()) {
      return true;
    }
    return false;
  };
  if (check_raw(reader)) return true;
  uint64_t off = 0, len = 0;
  if (detect_oci_tar_envelope(reader, &off, &len)) {
    SubRangeBlockReader slice(
        std::shared_ptr<IBlockReader>(const_cast<IBlockReader *>(&reader),
                                      [](IBlockReader *) {}),
        off, len);
    return check_raw(slice);
  }
  return false;
}

std::shared_ptr<ZFileReader> ZFileReader::open(
    std::shared_ptr<IBlockReader> underlying, size_t block_cache_entries,
    std::string *err_out) {
  if (!underlying) {
    if (err_out) *err_out = "null reader";
    return nullptr;
  }

  // Unwrap single-entry OCI tar envelope automatically if present.
  uint64_t tar_off = 0, tar_len = 0;
  if (detect_oci_tar_envelope(*underlying, &tar_off, &tar_len)) {
    ZFileHeaderTrailer probe{};
    if (underlying->pread(&probe, sizeof(probe), tar_off) ==
            static_cast<ssize_t>(sizeof(probe)) &&
        probe.verify_magic()) {
      underlying = std::make_shared<SubRangeBlockReader>(
          std::move(underlying), tar_off, tar_len,
          "tar:" + underlying->describe());
    }
  }

  const uint64_t fsz = underlying->size();
  if (fsz < ZFileHeaderTrailer::kSpace * 2) {
    if (err_out) *err_out = "file too small to be a ZFile";
    return nullptr;
  }

  char ht_page[ZFileHeaderTrailer::kSpace];
  ZFileHeaderTrailer ht{};
  // Read trailer at fsz - 512 (standard sealed ZFile). Also allow header
  // overwrite mode (FLAG_SHIFT_HEADER_OVERWRITE) as fallback.
  if (underlying->pread(ht_page, sizeof(ht_page),
                        fsz - ZFileHeaderTrailer::kSpace) !=
      static_cast<ssize_t>(sizeof(ht_page))) {
    if (err_out) *err_out = "failed to read ZFile trailer";
    return nullptr;
  }
  std::memcpy(&ht, ht_page, sizeof(ht));
  if (!ht.verify_magic()) {
    if (underlying->pread(ht_page, sizeof(ht_page), 0) !=
        static_cast<ssize_t>(sizeof(ht_page))) {
      if (err_out) *err_out = "invalid ZFile magic in trailer";
      return nullptr;
    }
    std::memcpy(&ht, ht_page, sizeof(ht));
    if (!ht.verify_magic() || !ht.is_header_overwrite()) {
      if (err_out) *err_out = "invalid ZFile magic in trailer";
      return nullptr;
    }
  }

  ZFileV11Tail v11{};
  const bool is_v11 =
      (ht.size >= ZFileHeaderTrailer::kV11Size) && ((ht.reserved0 & 0xffu) != 0);
  if (is_v11) {
    std::memcpy(&v11, ht_page + sizeof(ht), sizeof(v11));
  }

  if (ht.opt.block_size == 0 || ht.opt.block_size > 1024 * 1024) {
    if (err_out) *err_out = "invalid ZFile block_size";
    return nullptr;
  }
  if (ht.opt.algo != ZFileCompressOptions::kAlgoLz4 &&
      ht.opt.algo != ZFileCompressOptions::kAlgoZstd) {
    if (err_out) *err_out = "unsupported ZFile compression algorithm";
    return nullptr;
  }
  if (ht.opt.algo == ZFileCompressOptions::kAlgoZstd &&
      !zstd_runtime_available()) {
    if (err_out) *err_out = "libzstd runtime not available for ZSTD ZFile";
    return nullptr;
  }

  const uint64_t expected_blocks =
      (ht.original_file_size + ht.opt.block_size - 1) / ht.opt.block_size;
  if (expected_blocks > kMaxZFileIndexEntries) {
    if (err_out) *err_out = "ZFile block count exceeds safety limit";
    return nullptr;
  }

  // Read optional compression dictionary right after header.
  std::string dict_bytes;
  if (ht.opt.use_dict && ht.opt.dict_size > 0) {
    if (ZFileHeaderTrailer::kSpace + ht.opt.dict_size > fsz) {
      if (err_out) *err_out = "ZFile dict_size out of bounds";
      return nullptr;
    }
    dict_bytes.resize(ht.opt.dict_size);
    if (underlying->pread(dict_bytes.data(), dict_bytes.size(),
                          ZFileHeaderTrailer::kSpace) !=
        static_cast<ssize_t>(dict_bytes.size())) {
      if (err_out) *err_out = "failed to read ZFile dictionary";
      return nullptr;
    }
    if (is_v11 && v11.dict_compressed && v11.dict_uncompressed_bytes > 0) {
      std::string uncomp_dict(v11.dict_uncompressed_bytes, '\0');
      size_t out_n = 0;
      if (clouddrive::lz4_decompress_block(
              reinterpret_cast<const uint8_t *>(dict_bytes.data()),
              dict_bytes.size(),
              reinterpret_cast<uint8_t *>(uncomp_dict.data()),
              uncomp_dict.size(), &out_n) != 0 ||
          out_n != v11.dict_uncompressed_bytes) {
        if (err_out) *err_out = "failed to decompress ZFile dictionary";
        return nullptr;
      }
      dict_bytes = std::move(uncomp_dict);
    }
  }

  // Determine whether JumpTable is compressed. Note: upstream v1.0 ZFiles
  // (ht.size == 96) can leave upper bits of `flags` uninitialized from stack
  // memory, so ONLY treat the index as compressed if v1.1 explicitly signals it
  // OR if the raw uint32_t[] size does NOT match the actual index span while
  // kFlagIdxComp is set and `index_size` matches the stored span.
  const uint64_t trailer_pos = fsz - ZFileHeaderTrailer::kSpace;
  if (ht.index_offset > trailer_pos) {
    if (err_out) *err_out = "ZFile index_offset exceeds trailer";
    return nullptr;
  }
  const uint64_t avail_idx_span = trailer_pos - ht.index_offset;
  bool idx_compressed = false;
  if (is_v11 && v11.index_compressed != 0) {
    idx_compressed = true;
  } else if (!is_v11 && ht.is_index_compressed_flag() &&
             ht.index_size * sizeof(uint32_t) != avail_idx_span &&
             ht.index_size <= avail_idx_span &&
             ht.index_size < expected_blocks * sizeof(uint32_t)) {
    idx_compressed = true;
  }

  size_t stored_idx_bytes = 0;
  if (idx_compressed) {
    stored_idx_bytes = static_cast<size_t>(ht.index_size);
  } else {
    if (ht.index_size > kMaxZFileIndexEntries) {
      if (err_out) *err_out = "ZFile raw index count too large";
      return nullptr;
    }
    stored_idx_bytes = static_cast<size_t>(ht.index_size * sizeof(uint32_t));
  }
  if (stored_idx_bytes > avail_idx_span) {
    if (err_out) *err_out = "ZFile index bounds exceed trailer";
    return nullptr;
  }

  std::string stored_idx(stored_idx_bytes, '\0');
  if (stored_idx_bytes > 0) {
    if (underlying->pread(stored_idx.data(), stored_idx.size(),
                          ht.index_offset) !=
        static_cast<ssize_t>(stored_idx.size())) {
      if (err_out) *err_out = "failed to read ZFile jump table";
      return nullptr;
    }
  }

  std::string raw_idx;
  if (idx_compressed && !stored_idx.empty()) {
    const size_t raw_bytes =
        (is_v11 && v11.index_uncompressed_bytes > 0)
            ? static_cast<size_t>(v11.index_uncompressed_bytes)
            : static_cast<size_t>(expected_blocks * sizeof(uint32_t));
    raw_idx.resize(raw_bytes, '\0');
    size_t out_n = 0;
    int drc = clouddrive::lz4_decompress_block(
        reinterpret_cast<const uint8_t *>(stored_idx.data()),
        stored_idx.size(), reinterpret_cast<uint8_t *>(raw_idx.data()),
        raw_idx.size(), &out_n);
    if (drc != 0 || out_n != raw_bytes) {
      if (zstd_decompress_buf(stored_idx.data(), stored_idx.size(),
                              raw_idx.data(), raw_idx.size(), &out_n) == 0 &&
          out_n == raw_bytes) {
        drc = 0;
      }
    }
    if (drc != 0 || out_n != raw_bytes) {
      if (err_out) *err_out = "failed to decompress ZFile jump table";
      return nullptr;
    }
  } else {
    raw_idx = std::move(stored_idx);
  }

  const size_t nblocks = raw_idx.size() / sizeof(uint32_t);
  if (nblocks < expected_blocks) {
    if (err_out) *err_out = "ZFile jump table shorter than original_file_size";
    return nullptr;
  }

  std::vector<uint64_t> offsets;
  offsets.reserve(nblocks + 1);
  uint64_t cur_off = ZFileHeaderTrailer::kSpace + ht.opt.dict_size;
  offsets.push_back(cur_off);
  const uint32_t min_len = ht.opt.verify ? sizeof(uint32_t) : 0;
  for (size_t i = 0; i < nblocks; ++i) {
    uint32_t blen = 0;
    std::memcpy(&blen, raw_idx.data() + i * sizeof(uint32_t), sizeof(blen));
    if (blen <= min_len || cur_off + blen > ht.index_offset) {
      if (err_out) *err_out = "corrupt ZFile block length in jump table";
      return nullptr;
    }
    cur_off += blen;
    offsets.push_back(cur_off);
  }

  return std::shared_ptr<ZFileReader>(
      new ZFileReader(std::move(underlying), ht, std::move(offsets),
                      std::move(dict_bytes), block_cache_entries));
}

std::shared_ptr<IBlockReader> ZFileReader::maybe_unwrap(
    std::shared_ptr<IBlockReader> underlying, size_t block_cache_entries,
    std::string *err_out) {
  if (!underlying) return nullptr;
  if (!is_zfile(*underlying)) return underlying;
  return open(std::move(underlying), block_cache_entries, err_out);
}

ZFileReader::ZFileReader(std::shared_ptr<IBlockReader> raw,
                         ZFileHeaderTrailer ht,
                         std::vector<uint64_t> block_offsets,
                         std::string dict_bytes, size_t cache_cap)
    : raw_(std::move(raw)),
      ht_(ht),
      block_offsets_(std::move(block_offsets)),
      dict_bytes_(std::move(dict_bytes)),
      cache_cap_(cache_cap) {}

std::string ZFileReader::describe() const {
  return std::string("zfile(") +
         (ht_.opt.algo == ZFileCompressOptions::kAlgoZstd ? "zstd" : "lz4") +
         "," + std::to_string(ht_.opt.block_size) + "):" + raw_->describe();
}

int ZFileReader::read_decompressed_block(
    uint64_t blk_idx, std::shared_ptr<const std::string> *out) const {
  if (blk_idx + 1 >= block_offsets_.size()) return -ERANGE;

  if (cache_cap_ > 0) {
    std::lock_guard<std::mutex> lk(cache_mu_);
    auto it = block_cache_.find(blk_idx);
    if (it != block_cache_.end()) {
      cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second.second);
      *out = it->second.first;
      cache_hits_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
  }

  const uint64_t start_off = block_offsets_[blk_idx];
  const uint64_t stored_len = block_offsets_[blk_idx + 1] - start_off;
  std::string comp(static_cast<size_t>(stored_len), '\0');
  ssize_t rn = raw_->pread(comp.data(), comp.size(), start_off);
  if (rn != static_cast<ssize_t>(comp.size())) return -EIO;

  size_t payload_len = comp.size();
  if (ht_.opt.verify) {
    if (payload_len <= sizeof(uint32_t)) return -EIO;
    payload_len -= sizeof(uint32_t);
    uint32_t expected_crc = 0;
    std::memcpy(&expected_crc, comp.data() + payload_len, sizeof(expected_crc));
    uint32_t salted = crc32c_extend_raw(comp.data(), payload_len, kZFileSaltPrime);
    if (salted != expected_crc) {
      uint32_t unsalted = crc32c_extend_raw(comp.data(), payload_len, 0);
      if (unsalted != expected_crc) return -EIO;
    }
  }

  const uint64_t raw_off = blk_idx * ht_.opt.block_size;
  const size_t expected_raw = static_cast<size_t>(std::min<uint64_t>(
      ht_.opt.block_size, ht_.original_file_size - raw_off));
  auto decomp = std::make_shared<std::string>(ht_.opt.block_size, '\0');
  size_t out_n = 0;
  int drc = -EIO;
  if (ht_.opt.algo == ZFileCompressOptions::kAlgoLz4) {
    drc = clouddrive::lz4_decompress_block(
        reinterpret_cast<const uint8_t *>(comp.data()), payload_len,
        reinterpret_cast<uint8_t *>(decomp->data()), decomp->size(), &out_n);
  } else {
    drc = zstd_decompress_buf(comp.data(), payload_len, decomp->data(),
                              decomp->size(), &out_n,
                              dict_bytes_.empty() ? nullptr : dict_bytes_.data(),
                              dict_bytes_.size());
  }
  if (drc != 0 || out_n < expected_raw) return -EIO;
  decomp->resize(out_n);
  decompress_calls_.fetch_add(1, std::memory_order_relaxed);

  if (cache_cap_ > 0) {
    std::lock_guard<std::mutex> lk(cache_mu_);
    auto it = block_cache_.find(blk_idx);
    if (it != block_cache_.end()) {
      cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second.second);
      *out = it->second.first;
      return 0;
    }
    while (block_cache_.size() >= cache_cap_ && !cache_lru_.empty()) {
      uint64_t vic = cache_lru_.back();
      cache_lru_.pop_back();
      block_cache_.erase(vic);
    }
    cache_lru_.push_front(blk_idx);
    block_cache_.emplace(blk_idx, std::make_pair(decomp, cache_lru_.begin()));
  }
  *out = std::move(decomp);
  return 0;
}

ssize_t ZFileReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!dst) return -EINVAL;
  if (off >= ht_.original_file_size || len == 0) return 0;
  const size_t total = static_cast<size_t>(
      std::min<uint64_t>(len, ht_.original_file_size - off));
  const uint32_t bs = ht_.opt.block_size;

  size_t copied = 0;
  while (copied < total) {
    const uint64_t cur = off + copied;
    const uint64_t blk_idx = cur / bs;
    const size_t in_blk = static_cast<size_t>(cur % bs);
    std::shared_ptr<const std::string> blk;
    int rc = read_decompressed_block(blk_idx, &blk);
    if (rc != 0) return rc;
    if (in_blk >= blk->size()) break;
    const size_t take =
        std::min<size_t>(total - copied, blk->size() - in_blk);
    std::memcpy(static_cast<char *>(dst) + copied, blk->data() + in_blk, take);
    copied += take;
  }
  return static_cast<ssize_t>(copied);
}

// ==================== LSMT Stack Reader & Builder ====================

uint64_t LsmtHeaderTrailer::expected_magic0() {
  static constexpr char kM0[8] = {'L', 'S', 'M', 'T', '\0', '\1', '\2', '\0'};
  uint64_t v = 0;
  std::memcpy(&v, kM0, sizeof(v));
  return v;
}

OverlayBdUuid LsmtHeaderTrailer::expected_magic1() {
  return OverlayBdUuid{0xd2637e65u,
                       0x4494u,
                       0x4c08u,
                       0xd2a2u,
                       {0xc8u, 0xecu, 0x4fu, 0xcfu, 0xaeu, 0x8au}};
}

bool LsmtHeaderTrailer::verify_magic() const {
  return magic0 == expected_magic0() && magic1 == expected_magic1();
}

int build_lsmt_layer(const LsmtLayerWriteSpec &spec, std::string *lsmt_out,
                     std::string *err_out) {
  if (!lsmt_out || (spec.virtual_size % LsmtSegmentMapping::kSectorSize) != 0) {
    if (err_out) *err_out = "virtual_size must be 512B-aligned";
    return -EINVAL;
  }

  std::string out(LsmtHeaderTrailer::kSpace, '\0');
  std::vector<LsmtSegmentMapping> segs;

  // Sort extents by logical offset for valid binary-searchable RO LSMT index.
  std::vector<size_t> order(spec.extents.size());
  for (size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
    return spec.extents[a].logical_byte_off < spec.extents[b].logical_byte_off;
  });

  for (size_t idx : order) {
    const auto &ext = spec.extents[idx];
    if ((ext.logical_byte_off % LsmtSegmentMapping::kSectorSize) != 0) {
      if (err_out) *err_out = "extent offset must be 512B-aligned";
      return -EINVAL;
    }
    const uint64_t total_bytes =
        ext.zeroed_bytes > 0 ? ext.zeroed_bytes : ext.data.size();
    if (total_bytes == 0 ||
        (total_bytes % LsmtSegmentMapping::kSectorSize) != 0) {
      if (err_out) *err_out = "extent length must be non-zero 512B-aligned";
      return -EINVAL;
    }

    uint64_t cur_log_sec = ext.logical_byte_off / LsmtSegmentMapping::kSectorSize;
    uint64_t rem_secs = total_bytes / LsmtSegmentMapping::kSectorSize;
    uint64_t data_pos = 0;
    uint64_t cur_phys_sec = 0;

    if (ext.is_remote_warp) {
      if ((ext.remote_byte_off % LsmtSegmentMapping::kSectorSize) != 0) {
        if (err_out) *err_out = "remote_byte_off must be 512B-aligned";
        return -EINVAL;
      }
      cur_phys_sec = ext.remote_byte_off / LsmtSegmentMapping::kSectorSize;
    } else if (ext.zeroed_bytes == 0) {
      cur_phys_sec = out.size() / LsmtSegmentMapping::kSectorSize;
      out.append(ext.data);
    }

    while (rem_secs > 0) {
      const uint32_t take = static_cast<uint32_t>(
          std::min<uint64_t>(rem_secs, LsmtSegmentMapping::kMaxLength));
      LsmtSegmentMapping m{};
      m.offset = cur_log_sec;
      m.length = take;
      m.moffset = (ext.zeroed_bytes > 0) ? 0 : cur_phys_sec;
      m.zeroed = (ext.zeroed_bytes > 0) ? 1 : 0;
      m.tag = ext.is_remote_warp ? 1 : 0;
      segs.push_back(m);
      cur_log_sec += take;
      if (ext.zeroed_bytes == 0) cur_phys_sec += take;
      rem_secs -= take;
      data_pos += static_cast<uint64_t>(take) * LsmtSegmentMapping::kSectorSize;
    }
    (void)data_pos;
  }

  // Pad data region to 4 KiB before index.
  const size_t pad_before_idx =
      (LsmtHeaderTrailer::kSpace - (out.size() % LsmtHeaderTrailer::kSpace)) %
      LsmtHeaderTrailer::kSpace;
  out.append(pad_before_idx, '\0');
  const uint64_t idx_off = out.size();

  if (!segs.empty()) {
    out.append(reinterpret_cast<const char *>(segs.data()),
               segs.size() * sizeof(LsmtSegmentMapping));
  }
  const size_t pad_after_idx =
      (LsmtHeaderTrailer::kSpace - (out.size() % LsmtHeaderTrailer::kSpace)) %
      LsmtHeaderTrailer::kSpace;
  out.append(pad_after_idx, '\0');

  LsmtHeaderTrailer ht{};
  ht.magic0 = LsmtHeaderTrailer::expected_magic0();
  ht.magic1 = LsmtHeaderTrailer::expected_magic1();
  ht.size = sizeof(LsmtHeaderTrailer);
  ht.flags = (1u << LsmtHeaderTrailer::kFlagType) |
             (1u << LsmtHeaderTrailer::kFlagSealed);
  ht.index_offset = idx_off;
  ht.index_size = segs.size();
  ht.virtual_size = spec.virtual_size;
  if (!spec.uuid.empty()) {
    std::memcpy(ht.uuid, spec.uuid.data(),
                std::min<size_t>(spec.uuid.size(), sizeof(ht.uuid) - 1));
  }
  if (!spec.parent_uuid.empty()) {
    std::memcpy(ht.parent_uuid, spec.parent_uuid.data(),
                std::min<size_t>(spec.parent_uuid.size(),
                                 sizeof(ht.parent_uuid) - 1));
  }

  // Write Header (offset 0) & Trailer (last 4096 bytes).
  LsmtHeaderTrailer hdr = ht;
  hdr.flags |= (1u << LsmtHeaderTrailer::kFlagHeader);
  std::memcpy(out.data(), &hdr, sizeof(hdr));

  std::string trailer_page(LsmtHeaderTrailer::kSpace, '\0');
  std::memcpy(trailer_page.data(), &ht, sizeof(ht));
  out.append(trailer_page);

  *lsmt_out = std::move(out);
  return 0;
}

bool LsmtStackReader::is_lsmt(const IBlockReader &reader) {
  if (reader.size() < LsmtHeaderTrailer::kSpace * 2) return false;
  LsmtHeaderTrailer ht{};
  if (reader.pread(&ht, sizeof(ht), reader.size() - LsmtHeaderTrailer::kSpace) ==
          static_cast<ssize_t>(sizeof(ht)) &&
      ht.verify_magic()) {
    return true;
  }
  return false;
}

std::shared_ptr<LsmtStackReader> LsmtStackReader::open(
    const std::vector<LsmtLayerInput> &layers, std::string *err_out) {
  if (layers.empty()) {
    if (err_out) *err_out = "empty LSMT layer list";
    return nullptr;
  }

  std::vector<LoadedLayer> loaded;
  loaded.reserve(layers.size());
  uint64_t vsize = 0;
  uint64_t total_segs = 0;

  for (size_t i = 0; i < layers.size(); ++i) {
    if (!layers[i].layer_reader) {
      if (err_out) *err_out = "null layer reader at index " + std::to_string(i);
      return nullptr;
    }
    std::string zerr;
    auto unwrapped =
        ZFileReader::maybe_unwrap(layers[i].layer_reader, 64, &zerr);
    if (!unwrapped) {
      if (err_out) *err_out = "ZFile unwrap failed on layer " +
                              std::to_string(i) + ": " + zerr;
      return nullptr;
    }
    const uint64_t sz = unwrapped->size();
    if (sz < LsmtHeaderTrailer::kSpace * 2) {
      if (err_out) *err_out = "LSMT layer too small";
      return nullptr;
    }
    LsmtHeaderTrailer ht{};
    if (unwrapped->pread(&ht, sizeof(ht), sz - LsmtHeaderTrailer::kSpace) !=
            static_cast<ssize_t>(sizeof(ht)) ||
        !ht.verify_magic()) {
      if (err_out) *err_out = "invalid LSMT trailer magic on layer " +
                              std::to_string(i);
      return nullptr;
    }
    if (ht.index_size > kMaxLsmtIndexEntries) {
      if (err_out) *err_out = "LSMT index_size exceeds safety limit";
      return nullptr;
    }
    const uint64_t idx_bytes = ht.index_size * sizeof(LsmtSegmentMapping);
    const uint64_t trailer_off = sz - LsmtHeaderTrailer::kSpace;
    if (ht.index_offset > trailer_off || idx_bytes > trailer_off - ht.index_offset) {
      if (err_out) *err_out = "LSMT index range out of bounds";
      return nullptr;
    }

    LoadedLayer ll;
    ll.data = std::move(unwrapped);
    ll.remote_data = layers[i].remote_data_reader;
    ll.ht = ht;
    ll.segments.resize(static_cast<size_t>(ht.index_size));
    if (idx_bytes > 0) {
      if (ll.data->pread(ll.segments.data(), static_cast<size_t>(idx_bytes),
                         ht.index_offset) != static_cast<ssize_t>(idx_bytes)) {
        if (err_out) *err_out = "failed to read LSMT segment index";
        return nullptr;
      }
      // Filter out upstream INVALID_OFFSET sentinel slots before sorting.
      ll.segments.erase(
          std::remove_if(ll.segments.begin(), ll.segments.end(),
                         [](const LsmtSegmentMapping &m) {
                           return m.offset == LsmtSegmentMapping::kMaxOffset ||
                                  m.length == 0;
                         }),
          ll.segments.end());
      // Ensure sorted order for binary search.
      if (!std::is_sorted(ll.segments.begin(), ll.segments.end(),
                          [](const LsmtSegmentMapping &a,
                             const LsmtSegmentMapping &b) {
                            return a.offset < b.offset;
                          })) {
        std::sort(ll.segments.begin(), ll.segments.end(),
                  [](const LsmtSegmentMapping &a, const LsmtSegmentMapping &b) {
                    return a.offset < b.offset;
                  });
      }
    }
    vsize = std::max<uint64_t>(vsize, ht.virtual_size);
    total_segs += ll.segments.size();
    loaded.push_back(std::move(ll));
  }

  return std::shared_ptr<LsmtStackReader>(
      new LsmtStackReader(std::move(loaded), vsize, total_segs));
}

std::string LsmtStackReader::describe() const {
  return "lsmt(layers=" + std::to_string(layers_.size()) +
         ",vsize=" + std::to_string(virtual_size_) + ")";
}

ssize_t LsmtStackReader::pread_sectors(uint8_t *dst, uint64_t start_sec,
                                       uint64_t num_secs) const {
  constexpr uint64_t kSec = LsmtSegmentMapping::kSectorSize;
  uint64_t cur = start_sec;
  const uint64_t end = start_sec + num_secs;

  while (cur < end) {
    // Search layers top-down (layers_.back() is topmost delta, layers_[0] base).
    bool matched = false;
    uint64_t next_any_start = end;

    for (size_t li = layers_.size(); li > 0; --li) {
      const auto &layer = layers_[li - 1];
      const auto &segs = layer.segments;
      if (segs.empty()) continue;

      // Find first segment with seg.offset > cur; predecessor may cover `cur`.
      auto it = std::upper_bound(
          segs.begin(), segs.end(), cur,
          [](uint64_t target, const LsmtSegmentMapping &m) {
            return target < m.offset;
          });
      if (it != segs.end() && it->offset < next_any_start) {
        next_any_start = it->offset;
      }
      if (it != segs.begin()) {
        const auto &prev = *std::prev(it);
        if (prev.offset <= cur && prev.end() > cur) {
          // Found topmost layer covering `cur`! Clamp to both `prev.end()` and
          // any higher layer segment starting sooner (`next_any_start`).
          const uint64_t span_end = std::min<uint64_t>(prev.end(), next_any_start);
          const uint64_t take_secs = span_end - cur;
          const size_t take_bytes = static_cast<size_t>(take_secs * kSec);
          uint8_t *out_ptr = dst + (cur - start_sec) * kSec;

          if (prev.zeroed) {
            std::memset(out_ptr, 0, take_bytes);
          } else {
            const uint64_t phys_sec = prev.moffset + (cur - prev.offset);
            const IBlockReader *src =
                (prev.tag > 0 && layer.remote_data) ? layer.remote_data.get()
                                                    : layer.data.get();
            ssize_t rn = src->pread(out_ptr, take_bytes, phys_sec * kSec);
            if (rn < 0) return rn;
            if (static_cast<size_t>(rn) < take_bytes) {
              std::memset(out_ptr + rn, 0, take_bytes - static_cast<size_t>(rn));
            }
          }
          cur = span_end;
          matched = true;
          break;
        }
      }
    }

    if (!matched) {
      // Unmapped gap across all layers -> zero-filled up to next_any_start.
      const uint64_t gap_secs = next_any_start - cur;
      std::memset(dst + (cur - start_sec) * kSec, 0,
                  static_cast<size_t>(gap_secs * kSec));
      cur = next_any_start;
    }
  }
  return static_cast<ssize_t>(num_secs * kSec);
}

ssize_t LsmtStackReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!dst) return -EINVAL;
  if (off >= virtual_size_ || len == 0) return 0;
  const size_t total =
      static_cast<size_t>(std::min<uint64_t>(len, virtual_size_ - off));
  constexpr uint64_t kSec = LsmtSegmentMapping::kSectorSize;

  if ((off % kSec) == 0 && (total % kSec) == 0) {
    return pread_sectors(static_cast<uint8_t *>(dst), off / kSec, total / kSec);
  }
  const uint64_t start_sec = off / kSec;
  const uint64_t end_sec = (off + total + kSec - 1) / kSec;
  const uint64_t nsecs = end_sec - start_sec;
  std::vector<uint8_t> bounce(static_cast<size_t>(nsecs * kSec));
  ssize_t rc = pread_sectors(bounce.data(), start_sec, nsecs);
  if (rc < 0) return rc;
  const size_t skip = static_cast<size_t>(off - start_sec * kSec);
  std::memcpy(dst, bounce.data() + skip, total);
  return static_cast<ssize_t>(total);
}

// ==================== TurboOCI GzIndex (`ddgzidx`) ====================

int build_gzip_and_gzindex(const void *raw_data, size_t raw_len,
                           uint32_t checkpoint_span_bytes,
                           bool compress_windows, std::string *gzip_out,
                           std::string *index_out, std::string *err_out) {
  if (!gzip_out || !index_out || (!raw_data && raw_len > 0)) {
    if (err_out) *err_out = "invalid arguments";
    return -EINVAL;
  }
  const uint32_t span = std::max<uint32_t>(checkpoint_span_bytes, 65536u);

  // 1. Compress raw_data into a standard gzip stream (windowBits = 15 + 16),
  //    emitting Z_BLOCK boundaries every `span` bytes so ddgzidx can always
  //    place random-access checkpoints even on highly compressible streams.
  {
    z_stream dstrm{};
    if (deflateInit2(&dstrm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
      if (err_out) *err_out = "deflateInit2 failed";
      return -EIO;
    }
    gzip_out->clear();
    const auto *src = static_cast<const uint8_t *>(raw_data);
    size_t off = 0;
    uint8_t out_chunk[65536];
    while (off < raw_len || raw_len == 0) {
      const size_t piece = std::min<size_t>(span, raw_len - off);
      const bool is_last = (off + piece >= raw_len);
      dstrm.next_in = const_cast<Bytef *>(src + off);
      dstrm.avail_in = static_cast<uInt>(piece);
      const int flush_mode = is_last ? Z_FINISH : Z_BLOCK;
      int ret = Z_OK;
      do {
        dstrm.next_out = out_chunk;
        dstrm.avail_out = sizeof(out_chunk);
        ret = deflate(&dstrm, flush_mode);
        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
          deflateEnd(&dstrm);
          if (err_out) *err_out = "deflate failed";
          return -EIO;
        }
        gzip_out->append(reinterpret_cast<const char *>(out_chunk),
                         sizeof(out_chunk) - dstrm.avail_out);
      } while (dstrm.avail_out == 0 || (is_last && ret != Z_STREAM_END));
      off += piece;
      if (is_last) break;
    }
    deflateEnd(&dstrm);
  }

  // 2. Inflate with Z_BLOCK to record exact bit-level checkpoints + 32 KiB
  //    sliding windows (exact upstream OverlayBD ddgzidx algorithm).
  z_stream istrm{};
  if (inflateInit2(&istrm, 47) != Z_OK) {
    if (err_out) *err_out = "inflateInit2 failed";
    return -EIO;
  }

  std::vector<uint8_t> window(GzIndexHeader::kWinSize, 0);
  std::vector<GzIndexEntry> entries;
  std::string win_blob;

  istrm.next_in = reinterpret_cast<Bytef *>(gzip_out->data());
  istrm.avail_in = static_cast<uInt>(gzip_out->size());
  uint64_t total_in = 0;
  uint64_t total_out = 0;
  uint64_t last_cp_out = 0;

  while (true) {
    istrm.next_out = window.data();
    istrm.avail_out = static_cast<uInt>(window.size());
    const uint64_t prev_in = istrm.total_in;
    const uint64_t prev_out = istrm.total_out;
    int ret = inflate(&istrm, Z_BLOCK);
    total_in += (istrm.total_in - prev_in);
    total_out += (istrm.total_out - prev_out);
    if (ret == Z_STREAM_END) break;
    if (ret != Z_OK) {
      inflateEnd(&istrm);
      if (err_out) *err_out = "inflate(Z_BLOCK) failed while building gzindex";
      return -EIO;
    }

    // Record checkpoint at deflate block boundaries whenever we advanced by
    // `span` bytes (or on the very first block).
    const bool at_block_end = (istrm.data_type & 128) != 0 &&
                              (istrm.data_type & 64) == 0;
    if (at_block_end &&
        (entries.empty() || (total_out - last_cp_out >= span))) {
      GzIndexEntry e{};
      e.de_pos = static_cast<int64_t>(total_out);
      e.en_pos = static_cast<int64_t>(total_in);
      e.bits = static_cast<uint8_t>(istrm.data_type & 7);

      // Reconstruct 32 KiB sliding window ending at `total_out` (zero-padded
      // to full 32 KiB when total_out < 32 KiB, matching official ddgzidx).
      const size_t have_win =
          static_cast<size_t>(std::min<uint64_t>(total_out, GzIndexHeader::kWinSize));
      std::string lin_win(GzIndexHeader::kWinSize, '\0');
      if (have_win > 0) {
        std::memcpy(lin_win.data() + (GzIndexHeader::kWinSize - have_win),
                    static_cast<const char *>(raw_data) + (total_out - have_win),
                    have_win);
      }

      e.win_pos = static_cast<int64_t>(sizeof(GzIndexHeader) + win_blob.size());
      if (compress_windows && !lin_win.empty()) {
        uLongf cbound = compressBound(static_cast<uLong>(lin_win.size()));
        std::string cw(cbound, '\0');
        if (compress2(reinterpret_cast<Bytef *>(cw.data()), &cbound,
                      reinterpret_cast<const Bytef *>(lin_win.data()),
                      static_cast<uLong>(lin_win.size()), 6) == Z_OK) {
          cw.resize(cbound);
          e.win_len = static_cast<uint32_t>(cw.size());
          win_blob.append(cw);
        } else {
          inflateEnd(&istrm);
          return -EIO;
        }
      } else {
        e.win_len = static_cast<uint32_t>(lin_win.size());
        win_blob.append(lin_win);
      }
      entries.push_back(e);
      last_cp_out = total_out;
    }
  }
  inflateEnd(&istrm);

  std::string index_area_blob;
  if (!entries.empty()) {
    const size_t raw_idx_bytes = entries.size() * sizeof(GzIndexEntry);
    if (compress_windows) {
      uLongf cbound = compressBound(static_cast<uLong>(raw_idx_bytes));
      index_area_blob.resize(cbound, '\0');
      if (compress2(reinterpret_cast<Bytef *>(index_area_blob.data()), &cbound,
                    reinterpret_cast<const Bytef *>(entries.data()),
                    static_cast<uLong>(raw_idx_bytes), 6) != Z_OK) {
        if (err_out) *err_out = "compress2 failed for GzIndexEntry table";
        return -EIO;
      }
      index_area_blob.resize(cbound);
    } else {
      index_area_blob.assign(reinterpret_cast<const char *>(entries.data()),
                             raw_idx_bytes);
    }
  }

  GzIndexHeader hdr{};
  std::memcpy(hdr.magic, GzIndexHeader::kMagic, 7);
  hdr.major_version = 1;
  hdr.minor_version = 0;
  hdr.dict_compress_algo = compress_windows ? 1 : 0;
  hdr.dict_compress_level = 6;
  hdr.span = static_cast<int32_t>(span);
  hdr.window = static_cast<int32_t>(GzIndexHeader::kWinSize);
  hdr.index_size = static_cast<int32_t>(sizeof(GzIndexEntry));
  hdr.index_num = static_cast<int64_t>(entries.size());
  hdr.gzip_file_size = static_cast<int64_t>(gzip_out->size());
  hdr.uncompress_file_size = static_cast<int64_t>(raw_len);
  hdr.index_start = static_cast<int64_t>(sizeof(GzIndexHeader) + win_blob.size());
  hdr.index_area_len = static_cast<int64_t>(index_area_blob.size());
  hdr.index_file_size = hdr.index_start + hdr.index_area_len;
  hdr.crc = crc32c_extend_raw(&hdr, sizeof(hdr) - sizeof(hdr.crc), 0);

  index_out->clear();
  index_out->reserve(static_cast<size_t>(hdr.index_file_size));
  index_out->append(reinterpret_cast<const char *>(&hdr), sizeof(hdr));
  index_out->append(win_blob);
  index_out->append(index_area_blob);
  return 0;
}

std::shared_ptr<GzIndexReader> GzIndexReader::open(
    std::shared_ptr<IBlockReader> gzip_file,
    std::shared_ptr<IBlockReader> index_file, std::string *err_out) {
  if (!gzip_file || !index_file) {
    if (err_out) *err_out = "null gzip or index reader";
    return nullptr;
  }

  // Support both the official 333-byte OverlayBD ddgzidx header (with 1-byte
  // flag + 256-byte reserve) and the compact 80-byte eic-p2p header variant.
  struct __attribute__((packed)) CompactGzIndexHeader {
    char magic[8];
    uint8_t major_version;
    uint8_t minor_version;
    uint8_t dict_compress_algo;
    int8_t dict_compress_level;
    uint32_t flag;
    int32_t span;
    int32_t window;
    int32_t index_size;
    int64_t index_num;
    int64_t gzip_file_size;
    int64_t index_file_size;
    int64_t uncompress_file_size;
    int64_t index_start;
    int64_t index_area_len;
    uint32_t crc;
  };
  static_assert(sizeof(GzIndexHeader) == 333, "official ddgzidx header is 333B");
  static_assert(sizeof(CompactGzIndexHeader) == 80,
                "compact ddgzidx header is 80B");

  const uint64_t idx_fsz = index_file->size();
  if (idx_fsz < sizeof(CompactGzIndexHeader)) {
    if (err_out) *err_out = "gzindex file too small";
    return nullptr;
  }

  GzIndexHeader hdr{};
  bool parsed = false;
  if (idx_fsz >= sizeof(GzIndexHeader)) {
    GzIndexHeader cand{};
    if (index_file->pread(&cand, sizeof(cand), 0) ==
            static_cast<ssize_t>(sizeof(cand)) &&
        std::memcmp(cand.magic, GzIndexHeader::kMagic, 7) == 0 &&
        cand.index_file_size == static_cast<int64_t>(idx_fsz) &&
        cand.index_start >= static_cast<int64_t>(sizeof(cand)) &&
        cand.index_area_len >= 0 &&
        cand.index_start + cand.index_area_len == static_cast<int64_t>(idx_fsz)) {
      const uint32_t raw_crc =
          crc32c_extend_raw(&cand, sizeof(cand) - sizeof(cand.crc), 0);
      const uint32_t std_crc =
          tiered_cache::tiered_crc32c(&cand, sizeof(cand) - sizeof(cand.crc));
      if (cand.crc == 0 || cand.crc == raw_crc || cand.crc == std_crc) {
        hdr = cand;
        parsed = true;
      }
    }
  }
  if (!parsed) {
    CompactGzIndexHeader ch{};
    if (index_file->pread(&ch, sizeof(ch), 0) ==
            static_cast<ssize_t>(sizeof(ch)) &&
        std::memcmp(ch.magic, GzIndexHeader::kMagic, 7) == 0 &&
        ch.index_file_size == static_cast<int64_t>(idx_fsz) &&
        ch.index_start >= static_cast<int64_t>(sizeof(ch)) &&
        ch.index_area_len >= 0 &&
        ch.index_start + ch.index_area_len == static_cast<int64_t>(idx_fsz)) {
      const uint32_t raw_crc =
          crc32c_extend_raw(&ch, sizeof(ch) - sizeof(ch.crc), 0);
      const uint32_t std_crc =
          tiered_cache::tiered_crc32c(&ch, sizeof(ch) - sizeof(ch.crc));
      if (ch.crc == 0 || ch.crc == raw_crc || ch.crc == std_crc) {
        std::memcpy(hdr.magic, ch.magic, 8);
        hdr.major_version = ch.major_version;
        hdr.minor_version = ch.minor_version;
        hdr.dict_compress_algo = ch.dict_compress_algo;
        hdr.dict_compress_level = ch.dict_compress_level;
        hdr.flag = static_cast<uint8_t>(ch.flag & 0xFFu);
        hdr.span = ch.span;
        hdr.window = ch.window;
        hdr.index_size = ch.index_size;
        hdr.index_num = ch.index_num;
        hdr.gzip_file_size = ch.gzip_file_size;
        hdr.index_file_size = ch.index_file_size;
        hdr.uncompress_file_size = ch.uncompress_file_size;
        hdr.index_start = ch.index_start;
        hdr.index_area_len = ch.index_area_len;
        hdr.crc = ch.crc;
        parsed = true;
      }
    }
  }
  if (!parsed) {
    if (err_out) *err_out = "invalid ddgzidx header or CRC32C mismatch";
    return nullptr;
  }
  if (hdr.index_num < 0 || hdr.index_start < 0 || hdr.index_area_len < 0 ||
      hdr.uncompress_file_size < 0 ||
      hdr.index_size != static_cast<int32_t>(sizeof(GzIndexEntry))) {
    if (err_out) *err_out = "invalid GzIndexHeader field bounds";
    return nullptr;
  }

  std::vector<GzIndexEntry> entries(static_cast<size_t>(hdr.index_num));
  if (!entries.empty()) {
    const size_t raw_bytes = entries.size() * sizeof(GzIndexEntry);
    const size_t area_bytes = static_cast<size_t>(hdr.index_area_len);
    std::string area(area_bytes, '\0');
    if (index_file->pread(area.data(), area.size(),
                          static_cast<uint64_t>(hdr.index_start)) !=
        static_cast<ssize_t>(area.size())) {
      if (err_out) *err_out = "failed to read GzIndexEntry area";
      return nullptr;
    }
    if (hdr.dict_compress_algo != 0) {
      uLongf dlen = static_cast<uLongf>(raw_bytes);
      int zrc = uncompress(reinterpret_cast<Bytef *>(entries.data()), &dlen,
                           reinterpret_cast<const Bytef *>(area.data()),
                           static_cast<uLong>(area.size()));
      if (zrc != Z_OK || dlen != raw_bytes) {
        // Fallback: accept uncompressed entry array if lengths match exactly.
        if (area_bytes == raw_bytes) {
          std::memcpy(entries.data(), area.data(), raw_bytes);
        } else {
          if (err_out) *err_out = "failed to decompress GzIndexEntry table";
          return nullptr;
        }
      }
    } else {
      if (area_bytes != raw_bytes) {
        if (err_out) *err_out = "GzIndexEntry area length mismatch";
        return nullptr;
      }
      std::memcpy(entries.data(), area.data(), raw_bytes);
    }
  }
  return std::shared_ptr<GzIndexReader>(
      new GzIndexReader(std::move(gzip_file), std::move(index_file), hdr,
                        std::move(entries)));
}

ssize_t GzIndexReader::pread(void *dst, size_t len, uint64_t off) const {
  if (!dst) return -EINVAL;
  const uint64_t total_sz = static_cast<uint64_t>(hdr_.uncompress_file_size);
  if (off >= total_sz || len == 0) return 0;
  const size_t want = static_cast<size_t>(std::min<uint64_t>(len, total_sz - off));

  // Locate the nearest checkpoint with entry.de_pos <= off.
  const GzIndexEntry *cp = nullptr;
  if (!entries_.empty()) {
    auto it = std::upper_bound(
        entries_.begin(), entries_.end(), static_cast<int64_t>(off),
        [](int64_t target, const GzIndexEntry &e) {
          return target < e.de_pos;
        });
    if (it != entries_.begin()) {
      cp = &(*std::prev(it));
    }
  }

  z_stream strm{};
  uint64_t gz_pos = 0;
  uint64_t cur_out = 0;
  bool raw_deflate = false;

  if (cp && cp->de_pos > 0) {
    raw_deflate = true;
    if (inflateInit2(&strm, -15) != Z_OK) return -EIO;
    if (cp->bits > 0 && cp->en_pos > 0) {
      uint8_t prev_byte = 0;
      if (gzip_->pread(&prev_byte, 1, static_cast<uint64_t>(cp->en_pos - 1)) !=
          1) {
        inflateEnd(&strm);
        return -EIO;
      }
      if (inflatePrime(&strm, cp->bits, prev_byte >> (8 - cp->bits)) != Z_OK) {
        inflateEnd(&strm);
        return -EIO;
      }
    }
    if (cp->win_len > 0) {
      std::string win_raw(cp->win_len, '\0');
      if (idx_->pread(win_raw.data(), win_raw.size(),
                      static_cast<uint64_t>(cp->win_pos)) !=
          static_cast<ssize_t>(win_raw.size())) {
        inflateEnd(&strm);
        return -EIO;
      }
      std::string dict_buf;
      if (hdr_.dict_compress_algo == 1) {
        dict_buf.resize(GzIndexHeader::kWinSize, '\0');
        uLongf dlen = static_cast<uLongf>(dict_buf.size());
        if (uncompress(reinterpret_cast<Bytef *>(dict_buf.data()), &dlen,
                       reinterpret_cast<const Bytef *>(win_raw.data()),
                       static_cast<uLong>(win_raw.size())) != Z_OK) {
          inflateEnd(&strm);
          return -EIO;
        }
        dict_buf.resize(dlen);
      } else {
        dict_buf = std::move(win_raw);
      }
      if (!dict_buf.empty()) {
        if (inflateSetDictionary(
                &strm, reinterpret_cast<const Bytef *>(dict_buf.data()),
                static_cast<uInt>(dict_buf.size())) != Z_OK) {
          inflateEnd(&strm);
          return -EIO;
        }
      }
    }
    gz_pos = static_cast<uint64_t>(cp->en_pos);
    cur_out = static_cast<uint64_t>(cp->de_pos);
  } else {
    if (inflateInit2(&strm, 47) != Z_OK) return -EIO;
    gz_pos = 0;
    cur_out = 0;
  }

  uint8_t in_buf[32768];
  uint8_t skip_buf[32768];
  size_t copied = 0;
  const uint64_t gz_size = gzip_->size();

  while (copied < want) {
    if (strm.avail_in == 0) {
      if (gz_pos >= gz_size) break;
      ssize_t rn = gzip_->pread(in_buf, sizeof(in_buf), gz_pos);
      if (rn <= 0) break;
      gz_pos += static_cast<uint64_t>(rn);
      strm.next_in = in_buf;
      strm.avail_in = static_cast<uInt>(rn);
    }

    if (cur_out < off) {
      const size_t skip =
          static_cast<size_t>(std::min<uint64_t>(off - cur_out, sizeof(skip_buf)));
      strm.next_out = skip_buf;
      strm.avail_out = static_cast<uInt>(skip);
      int ret = inflate(&strm, Z_NO_FLUSH);
      const size_t got = skip - strm.avail_out;
      cur_out += got;
      if (ret == Z_STREAM_END) break;
      if (ret != Z_OK) {
        inflateEnd(&strm);
        return -EIO;
      }
    } else {
      const size_t take = want - copied;
      strm.next_out = static_cast<Bytef *>(dst) + copied;
      strm.avail_out = static_cast<uInt>(take);
      int ret = inflate(&strm, Z_NO_FLUSH);
      const size_t got = take - strm.avail_out;
      cur_out += got;
      copied += got;
      if (ret == Z_STREAM_END) break;
      if (ret != Z_OK) {
        inflateEnd(&strm);
        return -EIO;
      }
    }
  }
  (void)raw_deflate;
  inflateEnd(&strm);
  return static_cast<ssize_t>(copied);
}

}  // namespace overlaybd
}  // namespace OssFileSystem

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

#include "cd_read_cache.h"
#include "cd_cancel_token.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <photon/thread/thread.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstring>
#include <ctime>
#include <vector>

#include "cd_lz4.h"
#include "common/disk_probe.h"
#include "common/logger.h"
#include "common/op_hang_monitor.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr char kMetaMagic[4] = {'C', 'D', 'R', 'C'};
constexpr char kLz4BlockMagic[4] = {'C', 'D', 'Z', '4'};
constexpr uint32_t kMetaVersionV1 = 1;
constexpr uint32_t kMetaVersionV2 = 2;
constexpr size_t kMaxMetaBytes = 8ULL * 1024 * 1024;
constexpr size_t kMaxPooledReadFds = 64;
constexpr uint64_t kMetaDebounceUs = 1000ULL * 1000;  // 1s debounced meta flush

uint64_t rc_steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string to_hex(const unsigned char *data, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (size_t i = 0; i < len; i++) {
    out[2 * i] = kHex[data[i] >> 4];
    out[2 * i + 1] = kHex[data[i] & 0xf];
  }
  return out;
}

std::string sha256_hex(std::string_view input) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  EVP_Digest(input.data(), input.size(), digest, &dlen, EVP_sha256(), nullptr);
  return to_hex(digest, dlen);
}

int mkdir_p(const std::string &path, mode_t mode) {
  if (path.empty()) return -EINVAL;
  size_t pos = 0;
  while (pos < path.size()) {
    size_t slash = path.find('/', pos + 1);
    std::string sub =
        (slash == std::string::npos) ? path : path.substr(0, slash);
    if (!sub.empty() && sub != "/") {
      if (::mkdir(sub.c_str(), mode) != 0 && errno != EEXIST) {
        return -errno;
      }
    }
    if (slash == std::string::npos) break;
    pos = slash;
  }
  struct stat st {};
  if (::lstat(path.c_str(), &st) != 0) return -errno;
  if (S_ISLNK(st.st_mode)) return -ELOOP;
  if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
  uid_t euid = ::geteuid();
  if (st.st_uid != euid && st.st_uid != 0) {
    LOG_ERROR("refusing read cache dir ` owned by uid ` (expected `)", path,
              st.st_uid, euid);
    return -EACCES;
  }
  if ((st.st_mode & 0022) != 0) {
    if (st.st_uid != euid) {
      LOG_ERROR("refusing group/world-writable read cache dir ` owned by uid `",
                path, st.st_uid);
      return -EACCES;
    }
    int dfd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;
    struct stat fst {};
    int r = 0;
    if (::fstat(dfd, &fst) != 0) {
      r = -errno;
    } else if (fst.st_dev != st.st_dev || fst.st_ino != st.st_ino) {
      r = -ELOOP;
    } else if (::fchmod(dfd, mode & 0700) != 0) {
      r = -errno;
    }
    ::close(dfd);
    if (r < 0) return r;
  }
  return 0;
}

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

void put_u32(std::string *out, uint32_t v) {
  char b[4];
  b[0] = static_cast<char>(v & 0xff);
  b[1] = static_cast<char>((v >> 8) & 0xff);
  b[2] = static_cast<char>((v >> 16) & 0xff);
  b[3] = static_cast<char>((v >> 24) & 0xff);
  out->append(b, 4);
}

void put_u64(std::string *out, uint64_t v) {
  for (int i = 0; i < 8; i++) {
    out->push_back(static_cast<char>((v >> (i * 8)) & 0xff));
  }
}

bool read_u32(std::string_view &in, uint32_t *out) {
  if (in.size() < 4) return false;
  uint32_t v = 0;
  for (int i = 0; i < 4; i++) {
    v |= static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << (i * 8);
  }
  in.remove_prefix(4);
  *out = v;
  return true;
}

bool read_u64(std::string_view &in, uint64_t *out) {
  if (in.size() < 8) return false;
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) {
    v |= static_cast<uint64_t>(static_cast<unsigned char>(in[i])) << (i * 8);
  }
  in.remove_prefix(8);
  *out = v;
  return true;
}

int write_all_fd(int fd, const void *buf, size_t len) {
  const char *p = static_cast<const char *>(buf);
  size_t done = 0;
  while (done < len) {
    ssize_t n = ::write(fd, p + done, len - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EIO;
    done += static_cast<size_t>(n);
  }
  return 0;
}

int pwrite_all_fd(int fd, const void *buf, size_t len, off_t off) {
  const char *p = static_cast<const char *>(buf);
  size_t done = 0;
  while (done < len) {
    ssize_t n = ::pwrite(fd, p + done, len - done, off + done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EIO;
    done += static_cast<size_t>(n);
  }
  return 0;
}

bool read_small_file(const std::string &path, std::string *out) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<size_t>(st.st_size) > kMaxMetaBytes) {
    ::close(fd);
    return false;
  }
  out->assign(static_cast<size_t>(st.st_size), '\0');
  size_t done = 0;
  while (done < out->size()) {
    ssize_t n = ::read(fd, &(*out)[done], out->size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    done += static_cast<size_t>(n);
  }
  ::close(fd);
  out->resize(done);
  return true;
}

uint64_t num_blocks_for(uint64_t file_size, uint64_t block_size) {
  if (file_size == 0 || block_size == 0) return 0;
  return (file_size + block_size - 1) / block_size;
}

bool test_bit(const std::vector<uint8_t> &bm, uint64_t idx) {
  size_t byte_i = static_cast<size_t>(idx / 8);
  if (byte_i >= bm.size()) return false;
  return (bm[byte_i] & (1U << (idx & 7U))) != 0;
}

void set_bit(std::vector<uint8_t> &bm, uint64_t idx) {
  size_t byte_i = static_cast<size_t>(idx / 8);
  if (byte_i >= bm.size()) bm.resize(byte_i + 1, 0);
  bm[byte_i] |= static_cast<uint8_t>(1U << (idx & 7U));
}

}  // namespace

std::string derive_read_cache_account_scope(const CloudDriveConfig &cfg) {
  std::string scope = std::string(provider_name(cfg.provider)) + "|" +
                      cfg.client_id + "|" + cfg.drive_id + "|" +
                      cfg.root_folder_id + "|" + cfg.api_base_url + "|" +
                      cfg.region;
  if (!cfg.team_drive_id.empty()) scope += "|td:" + cfg.team_drive_id;
  if (!cfg.site_id.empty()) scope += "|site:" + cfg.site_id;
  if (!cfg.user_id.empty()) scope += "|user:" + cfg.user_id;
  if (cfg.provider == Provider::kS3) {
    scope += "|s3ep:" + cfg.s3_endpoint + "|bkt:" + cfg.s3_bucket +
             "|pfx:" + cfg.s3_prefix + "|ak:" + cfg.s3_access_key;
    // P49 (P0-A18): Include SSE-C/SSE mode and key identity in cache scope so
    // rotating or changing SSE-C keys can never hit plaintext cached under a
    // different customer key!
    if (!cfg.s3_sse_mode.empty()) {
      scope += "|sse:" + cfg.s3_sse_mode;
      if (!cfg.s3_sse_c_key_md5.empty()) {
        scope += "|ssec_md5:" + cfg.s3_sse_c_key_md5;
      } else if (!cfg.s3_sse_c_key_file.empty()) {
        scope += "|ssec_f:" + sha256_hex(cfg.s3_sse_c_key_file).substr(0, 12);
      } else if (!cfg.s3_sse_c_key.empty()) {
        std::string smat = "ossfs2-rc-ssec|" + cfg.s3_sse_c_key;
        scope += "|ssec_k:" + sha256_hex(smat).substr(0, 12);
        OPENSSL_cleanse(&smat[0], smat.size());
      }
      if (!cfg.s3_sse_kms_key_id.empty()) {
        scope += "|kms:" + cfg.s3_sse_kms_key_id;
      }
    }
  }
  if (cfg.shared_with_me) scope += "|swm:1";
  if (cfg.trashed_only) scope += "|trash:1";
  if (!cfg.crypt_password.empty()) {
    std::string crypt_mat = "ossfs2-rc-crypt|" + cfg.crypt_password + "|" +
                            cfg.crypt_salt + "|" + cfg.crypt_format + "|" +
                            cfg.crypt_filename_encryption;
    scope += "|crypt:" + sha256_hex(crypt_mat).substr(0, 12);
    OPENSSL_cleanse(&crypt_mat[0], crypt_mat.size());
  }
  if (cfg.provider == Provider::kBaidu && cfg.user_id.empty() &&
      !cfg.cookie_bduss.empty()) {
    std::string bduss_mat = "ossfs2-rc-bduss|" + cfg.cookie_bduss;
    scope += "|bduss:" + sha256_hex(bduss_mat).substr(0, 12);
    OPENSSL_cleanse(&bduss_mat[0], bduss_mat.size());
  }
  return sha256_hex("ossfs2-rc-acct|" + scope).substr(0, 16);
}

std::string derive_read_cache_dir(const CloudDriveConfig &cfg,
                                  const std::string &base_temp_dir) {
  if (!cfg.read_cache_dir.empty()) return cfg.read_cache_dir;
  if (base_temp_dir.empty()) return {};

  std::string hash = derive_read_cache_account_scope(cfg);
  std::string base = base_temp_dir;
  while (base.size() > 1 && base.back() == '/') base.pop_back();
  return base + "/.cd_read_cache/" + hash;
}

SparseReadCache::FdHandle::~FdHandle() {
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

SparseReadCache::SparseReadCache(std::string dir, uint64_t max_bytes,
                                 uint64_t block_size, uint64_t min_free_bytes,
                                 bool fsync_writes, CompressMode compress_mode,
                                 std::string account_scope)
    : dir_(std::move(dir)),
      max_bytes_(max_bytes),
      block_size_(block_size > 0 ? block_size : 1024ULL * 1024),
      min_free_bytes_(min_free_bytes),
      fsync_writes_(fsync_writes),
      compress_mode_(compress_mode) {
  if (!account_scope.empty()) {
    account_scope_ =
        sha256_hex("ossfs2-rc-scope|" + account_scope).substr(0, 16);
    scope_prefix_ = account_scope_ + "_";
  }
}

std::string SparseReadCache::scope_key(const std::string &key) const {
  if (scope_prefix_.empty() || key.empty()) return key;
  if (key.size() > scope_prefix_.size() &&
      key.compare(0, scope_prefix_.size(), scope_prefix_) == 0) {
    return key;
  }
  return scope_prefix_ + key;
}

SparseReadCache::~SparseReadCache() {
  stop_async_meta_flusher();
  flush_dirty_meta();
  {
    std::lock_guard<std::mutex> lk(mu_);
    open_read_fds_.clear();
    fd_lru_.clear();
  }
  if (lock_fd_ >= 0) {
    ::close(lock_fd_);
    lock_fd_ = -1;
  }
  if (spill_fd_ >= 0) {
    ::close(spill_fd_);
    spill_fd_ = -1;
  }
}

std::string SparseReadCache::make_key(Provider provider,
                                      const std::string &effective_id,
                                      const std::string &version) {
  // Per-thread 64-entry ring cache eliminates repeated OpenSSL SHA-256
  // hashing on every hot read/stat/passthrough lookup with zero lock overhead
  // and zero per-DriveItem memory bloat (H5).
  struct KeySlot {
    Provider provider = Provider::kOneDrive;
    std::string effective_id;
    std::string version;
    std::string key;
    bool valid = false;
  };
  static constexpr size_t kSlots = 64;
  thread_local std::vector<KeySlot> cache(kSlots);
  thread_local size_t next_evict = 0;

  uint64_t h = 14695981039346656037ULL ^ static_cast<uint64_t>(provider);
  for (unsigned char c : effective_id) {
    h = (h ^ c) * 1099511628211ULL;
  }
  h ^= 0xFF;
  for (unsigned char c : version) {
    h = (h ^ c) * 1099511628211ULL;
  }
  const size_t base = static_cast<size_t>(h & (kSlots - 1));
  for (size_t probe = 0; probe < 4; ++probe) {
    const auto &s = cache[(base + probe) & (kSlots - 1)];
    if (s.valid && s.provider == provider && s.effective_id == effective_id &&
        s.version == version) {
      return s.key;
    }
  }

  std::string raw = std::string(provider_name(provider)) + "|" + effective_id +
                    "|" + version;
  std::string out = sha256_hex(raw).substr(0, 32);
  size_t dst = base;
  for (size_t probe = 0; probe < 4; ++probe) {
    size_t idx = (base + probe) & (kSlots - 1);
    if (!cache[idx].valid) {
      dst = idx;
      break;
    }
  }
  if (cache[dst].valid) {
    dst = (base + (next_evict++ & 3U)) & (kSlots - 1);
  }
  cache[dst] = KeySlot{provider, effective_id, version, out, true};
  return out;
}

bool SparseReadCache::range_covered(const EntryMeta &e, uint64_t offset,
                                    uint64_t len) {
  if (len == 0) return true;
  if (e.block_size == 0 || offset >= e.file_size ||
      len > e.file_size - offset) {
    return false;
  }
  uint64_t first_blk = offset / e.block_size;
  uint64_t last_blk = (offset + len - 1) / e.block_size;
  for (uint64_t b = first_blk; b <= last_blk; b++) {
    if (!test_bit(e.bitmap, b)) return false;
  }
  return true;
}

uint64_t SparseReadCache::compute_present_bytes(const EntryMeta &e) {
  if (e.file_size == 0 || e.block_size == 0) return 0;
  uint64_t nblocks = num_blocks_for(e.file_size, e.block_size);
  uint64_t total = 0;
  for (uint64_t b = 0; b < nblocks; b++) {
    if (!test_bit(e.bitmap, b)) continue;
    auto cit = e.comp_blocks.find(b);
    if (cit != e.comp_blocks.end() && cit->second > 0) {
      total += cit->second;
      continue;
    }
    uint64_t start = b * e.block_size;
    uint64_t end = std::min<uint64_t>(start + e.block_size, e.file_size);
    total += (end - start);
  }
  return total;
}

std::string SparseReadCache::serialize_meta(const EntryMeta &e) {
  constexpr uint32_t kMetaFlagFooterPinned = 1U;
  constexpr uint32_t kMetaFlagVerified = 2U;
  const bool use_v2 =
      !e.comp_blocks.empty() || e.footer_pinned || e.verified;
  std::string out;
  out.reserve(64 + e.item_id.size() + e.bitmap.size() +
              (use_v2 ? (8 + e.comp_blocks.size() * 12) : 0));
  out.append(kMetaMagic, 4);
  put_u32(&out, use_v2 ? kMetaVersionV2 : kMetaVersionV1);
  put_u64(&out, e.file_size);
  put_u64(&out, e.block_size);
  put_u64(&out, e.last_access_sec);
  put_u64(&out, e.present_bytes);
  put_u32(&out, static_cast<uint32_t>(e.item_id.size()));
  out.append(e.item_id);
  put_u32(&out, static_cast<uint32_t>(e.bitmap.size()));
  if (!e.bitmap.empty()) {
    out.append(reinterpret_cast<const char *>(e.bitmap.data()),
               e.bitmap.size());
  }
  if (use_v2) {
    uint32_t flags = (e.footer_pinned ? kMetaFlagFooterPinned : 0U) |
                     (e.verified ? kMetaFlagVerified : 0U);
    put_u32(&out, flags);
    put_u32(&out, static_cast<uint32_t>(e.comp_blocks.size()));
    for (const auto &[blk_idx, dsz] : e.comp_blocks) {
      put_u64(&out, blk_idx);
      put_u32(&out, dsz);
    }
  }
  uint32_t crc = static_cast<uint32_t>(
      ::crc32(0L, reinterpret_cast<const Bytef *>(out.data()),
              static_cast<uInt>(out.size())));
  put_u32(&out, crc);
  return out;
}

bool SparseReadCache::parse_meta(const std::string &key, std::string_view raw,
                                 EntryMeta *out) {
  if (raw.size() < 4 + 4 + 32 + 8 + 4) return false;
  std::string_view body = raw.substr(0, raw.size() - 4);
  std::string_view tail = raw.substr(raw.size() - 4);
  uint32_t expected_crc = 0;
  if (!read_u32(tail, &expected_crc)) return false;
  uint32_t actual_crc = static_cast<uint32_t>(
      ::crc32(0L, reinterpret_cast<const Bytef *>(body.data()),
              static_cast<uInt>(body.size())));
  if (actual_crc != expected_crc) return false;

  if (body.compare(0, 4, kMetaMagic, 4) != 0) return false;
  body.remove_prefix(4);
  uint32_t ver = 0;
  if (!read_u32(body, &ver) ||
      (ver != kMetaVersionV1 && ver != kMetaVersionV2)) {
    return false;
  }

  EntryMeta e;
  e.key = key;
  if (!read_u64(body, &e.file_size) || !read_u64(body, &e.block_size) ||
      !read_u64(body, &e.last_access_sec) ||
      !read_u64(body, &e.present_bytes)) {
    return false;
  }
  if (e.file_size == 0 || e.block_size == 0) return false;

  uint32_t id_len = 0;
  if (!read_u32(body, &id_len) || body.size() < 4 ||
      static_cast<size_t>(id_len) > body.size() - 4) {
    return false;
  }
  e.item_id.assign(body.data(), id_len);
  body.remove_prefix(id_len);

  uint32_t bm_len = 0;
  if (!read_u32(body, &bm_len) || body.size() < bm_len) return false;
  uint64_t nblocks = num_blocks_for(e.file_size, e.block_size);
  uint64_t expected_bm = (nblocks + 7) / 8;
  if (bm_len != expected_bm) return false;

  e.bitmap.assign(reinterpret_cast<const uint8_t *>(body.data()),
                  reinterpret_cast<const uint8_t *>(body.data()) + bm_len);
  body.remove_prefix(bm_len);

  if (ver == kMetaVersionV1) {
    if (!body.empty()) return false;
  } else {
    uint32_t flags = 0;
    uint32_t comp_cnt = 0;
    if (!read_u32(body, &flags) || !read_u32(body, &comp_cnt)) return false;
    e.footer_pinned = (flags & 1U) != 0;
    e.verified = (flags & 2U) != 0;
    if (body.size() != static_cast<size_t>(comp_cnt) * 12) return false;
    for (uint32_t i = 0; i < comp_cnt; ++i) {
      uint64_t blk_idx = 0;
      uint32_t dsz = 0;
      if (!read_u64(body, &blk_idx) || !read_u32(body, &dsz)) return false;
      if (blk_idx >= nblocks || dsz == 0) return false;
      e.comp_blocks[blk_idx] = dsz;
    }
  }
  e.present_bytes = compute_present_bytes(e);
  *out = std::move(e);
  return true;
}

int SparseReadCache::write_lz4_block_file(const std::string &key, uint64_t blk,
                                          const void *raw_data, size_t raw_len,
                                          uint64_t tmp_seq,
                                          uint32_t *disk_bytes_out) {
  if (!raw_data || raw_len == 0) return -EINVAL;
  size_t bound = lz4_compress_bound(raw_len);
  std::vector<uint8_t> comp(16 + bound);
  size_t comp_len = 0;
  int cr = lz4_compress_block(static_cast<const uint8_t *>(raw_data), raw_len,
                              comp.data() + 16, bound, &comp_len);
  if (cr < 0) return cr;
  // Require at least 10% total disk savings (including 16-byte header).
  if (comp_len + 16 >= (raw_len * 9ULL) / 10ULL) {
    return -ENOSPC;  // Signal caller: not worth compressing, store raw.
  }
  std::memcpy(comp.data(), kLz4BlockMagic, 4);
  uint32_t rlen32 = static_cast<uint32_t>(raw_len);
  uint32_t clen32 = static_cast<uint32_t>(comp_len);
  uint32_t crc = static_cast<uint32_t>(
      ::crc32(0L, comp.data() + 16, static_cast<uInt>(comp_len)));
  for (int i = 0; i < 4; ++i) {
    comp[4 + i] = static_cast<uint8_t>((rlen32 >> (i * 8)) & 0xFFU);
    comp[8 + i] = static_cast<uint8_t>((clen32 >> (i * 8)) & 0xFFU);
    comp[12 + i] = static_cast<uint8_t>((crc >> (i * 8)) & 0xFFU);
  }
  const size_t total_sz = 16 + comp_len;
  std::string dst = lz4_block_path(key, blk);
  std::string tmp = dst + ".tmp." + std::to_string(::getpid()) + "." +
                    std::to_string(tmp_seq);
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  int wr = write_all_fd(fd, comp.data(), total_sz);
  if (wr == 0 && fsync_writes_ && ::fdatasync(fd) != 0) wr = -errno;
  ::close(fd);
  if (wr < 0) {
    ::unlink(tmp.c_str());
    return wr;
  }
  if (::rename(tmp.c_str(), dst.c_str()) != 0) {
    int err = -errno;
    ::unlink(tmp.c_str());
    return err;
  }
  if (disk_bytes_out) *disk_bytes_out = static_cast<uint32_t>(total_sz);
  return 0;
}

int SparseReadCache::read_lz4_block_file(const std::string &key, uint64_t blk,
                                         size_t expected_raw_len,
                                         std::vector<uint8_t> *out) {
  if (!out) return -EINVAL;
  std::string p = lz4_block_path(key, blk);
  int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -ENOENT;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || st.st_size < 16 ||
      static_cast<uint64_t>(st.st_size) > block_size_ + 65536) {
    ::close(fd);
    return -EIO;
  }
  std::vector<uint8_t> raw_file(static_cast<size_t>(st.st_size));
  size_t done = 0;
  while (done < raw_file.size()) {
    ssize_t n = ::read(fd, raw_file.data() + done, raw_file.size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    done += static_cast<size_t>(n);
  }
  ::close(fd);
  if (done != raw_file.size()) return -EIO;
  if (std::memcmp(raw_file.data(), kLz4BlockMagic, 4) != 0) return -EIO;

  auto get_u32 = [&](size_t off) -> uint32_t {
    return static_cast<uint32_t>(raw_file[off]) |
           (static_cast<uint32_t>(raw_file[off + 1]) << 8) |
           (static_cast<uint32_t>(raw_file[off + 2]) << 16) |
           (static_cast<uint32_t>(raw_file[off + 3]) << 24);
  };
  uint32_t rlen = get_u32(4);
  uint32_t clen = get_u32(8);
  uint32_t want_crc = get_u32(12);
  if (rlen != expected_raw_len || static_cast<size_t>(clen) + 16 != done) {
    return -EIO;
  }
  uint32_t got_crc = static_cast<uint32_t>(
      ::crc32(0L, raw_file.data() + 16, static_cast<uInt>(clen)));
  if (got_crc != want_crc) return -EIO;

  out->resize(rlen);
  size_t dec_len = 0;
  int dr = lz4_decompress_block(raw_file.data() + 16, clen, out->data(), rlen,
                                &dec_len);
  if (dr < 0 || dec_len != rlen) return -EIO;
  return 0;
}

bool SparseReadCache::try_compress_block_on_disk(const std::string &key,
                                                 uint64_t blk,
                                                 const uint8_t *raw_data,
                                                 size_t raw_len,
                                                 uint64_t tmp_seq,
                                                 uint32_t *disk_bytes_out) {
  if (compress_mode_ == CompressMode::kOff || raw_len < 1024) return false;
  if (compress_mode_ == CompressMode::kAuto &&
      !lz4_is_compressible_sample(raw_data, raw_len)) {
    compression_skipped_blocks_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  uint32_t dsz = 0;
  if (write_lz4_block_file(key, blk, raw_data, raw_len, tmp_seq, &dsz) == 0) {
    compressed_raw_bytes_.fetch_add(raw_len, std::memory_order_relaxed);
    compressed_disk_bytes_.fetch_add(dsz, std::memory_order_relaxed);
    if (disk_bytes_out) *disk_bytes_out = dsz;
    return true;
  }
  compression_skipped_blocks_.fetch_add(1, std::memory_order_relaxed);
  return false;
}

int SparseReadCache::persist_meta_file(const EntryMeta &e, uint64_t tmp_seq) {
  std::lock_guard<std::mutex> persist_lk(meta_persist_mu_);
  // Guard against out-of-order concurrent meta persistence: if a newer bitmap
  // generation was already persisted (or entry was invalidated/evicted), skip
  // overwriting it with an older snapshot.
  bool need_data_sync = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(e.key);
    if (it == entries_.end() || it->second.instance_id != e.instance_id) {
      return 0;
    }
    auto pgit = persisted_gen_.find(e.key);
    if (pgit != persisted_gen_.end() && pgit->second >= e.meta_gen) {
      return 0;
    }
    if (e.present_bytes > 0) {
      auto dsit = data_synced_gen_.find(e.key);
      if (dsit == data_synced_gen_.end() || dsit->second < e.meta_gen) {
        need_data_sync = true;
      }
    }
  }

  // Crash-consistency barrier: ensure delayed-allocation blocks in <key>.sparse
  // hit stable storage BEFORE publishing a .meta bitmap that marks them valid,
  // even when per-write read_cache_fsync is false.
  if (need_data_sync) {
    int sfd = ::open(sparse_path(e.key).c_str(),
                     O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) {
      if (errno == ENOENT) return 0;  // concurrently evicted
      return -errno;
    }
    int sr = (::fdatasync(sfd) == 0) ? 0 : -errno;
    ::close(sfd);
    if (sr < 0) return sr;
  }

  std::string payload = serialize_meta(e);
  std::string target = meta_path(e.key);
  std::string tmp = target + ".tmp." + std::to_string(::getpid()) + "." +
                    std::to_string(tmp_seq);
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  int r = write_all_fd(fd, payload.data(), payload.size());
  if (r == 0 && ::fsync(fd) != 0) r = -errno;
  ::close(fd);
  if (r < 0) {
    ::unlink(tmp.c_str());
    return r;
  }

  // Serialize the atomic rename under mu_ against tombstone_entry_files_locked
  // so a slow persist_meta_file can never resurrect a .meta file for an entry
  // that was evicted or invalidated mid-flush.
  bool renamed = false;
  int rename_err = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(e.key);
    auto pgit = persisted_gen_.find(e.key);
    if (it != entries_.end() && it->second.instance_id == e.instance_id &&
        (pgit == persisted_gen_.end() || pgit->second < e.meta_gen)) {
      if (::rename(tmp.c_str(), target.c_str()) == 0) {
        renamed = true;
        persisted_gen_[e.key] = e.meta_gen;
        if (need_data_sync) {
          auto &ds = data_synced_gen_[e.key];
          if (e.meta_gen > ds) ds = e.meta_gen;
        }
      } else {
        rename_err = -errno;
      }
    }
  }
  if (!renamed) {
    ::unlink(tmp.c_str());
    return rename_err;
  }
  fsync_dir(dir_);
  return 0;
}

void SparseReadCache::unpin_locked(const std::string &key,
                                   const std::string &item_id) {
  auto pit = pinned_.find(key);
  if (pit != pinned_.end()) {
    if (pit->second <= 1) pinned_.erase(pit);
    else pit->second--;
  }
  if (!item_id.empty()) {
    auto iit = pinned_items_.find(item_id);
    if (iit != pinned_items_.end()) {
      if (iit->second <= 1) {
        pinned_items_.erase(iit);
        invalidate_gen_.erase(item_id);
      } else {
        iit->second--;
      }
    }
  }
}

bool SparseReadCache::query_avail_space(uint64_t *avail_out) const {
  if (!avail_out) return false;
  auto res = DiskQuotaProbeService::global().probe(dir_);
  if (res.abnormal || (res.avail_bytes == 0 && res.total_bytes == 0)) {
    return false;
  }
  *avail_out = res.avail_bytes;
  return true;
}

bool SparseReadCache::has_sufficient_free_space(uint64_t needed_bytes) const {
  if (min_free_bytes_ == 0) return true;
  uint64_t avail = 0;
  // P49 (P0-A19, TosFuse disk_quota.h:33): Fail CLOSED when disk probe fails
  // or times out so degraded/hung disks never bypass headroom protection!
  if (!query_avail_space(&avail)) return false;
  if (avail < min_free_bytes_ || avail - min_free_bytes_ < needed_bytes) {
    return false;
  }
  return true;
}

bool SparseReadCache::ensure_space_for_write(const std::string &exclude_key,
                                             uint64_t needed_bytes) {
  if (min_free_bytes_ == 0) return true;
  if (has_sufficient_free_space(needed_bytes)) return true;

  const uint64_t need_total =
      (needed_bytes > UINT64_MAX - min_free_bytes_)
          ? UINT64_MAX
          : (min_free_bytes_ + needed_bytes);

  auto max_reclaimable_bytes = [&]() -> uint64_t {
    std::lock_guard<std::mutex> lk(mu_);
    // Upper bound on reclaimable space across all cached entries (data + small
    // metadata/block rounding allowance).
    uint64_t meta_slack =
        static_cast<uint64_t>(entries_.size()) * 8192ULL;
    if (total_present_bytes_ > UINT64_MAX - meta_slack) return UINT64_MAX;
    return total_present_bytes_ + meta_slack;
  };

  constexpr size_t kMaxNoProgressEvictions = 4;
  size_t no_progress = 0;
  while (true) {
    uint64_t avail_before = 0;
    if (!query_avail_space(&avail_before)) return true;
    if (avail_before >= need_total) return true;

    const uint64_t deficit = need_total - avail_before;
    const uint64_t reclaimable = max_reclaimable_bytes();
    if (deficit > reclaimable) {
      LOG_WARN("cloud drive read cache dir ` free-space deficit (` B) exceeds total cache footprint (` B); skipping eviction to avoid wiping cache under external disk pressure",
               dir_, deficit, reclaimable);
      return false;
    }

    uint64_t victim_bytes = 0;
    if (!evict_one_lru_victim(exclude_key, &victim_bytes)) {
      return false;
    }

    uint64_t avail_after = 0;
    auto probe_after =
        DiskQuotaProbeService::global().probe(dir_, /*force_refresh=*/true);
    if (probe_after.avail_bytes == 0 && probe_after.total_bytes == 0)
      return true;
    avail_after = probe_after.avail_bytes;
    if (avail_after >= need_total) return true;

    if (avail_after <= avail_before) {
      ++no_progress;
      if (no_progress >= kMaxNoProgressEvictions) {
        LOG_WARN("cloud drive read cache dir ` eviction made no free-space progress after ` victims (avail=` B, target=` B); aborting eviction",
                 dir_, no_progress, avail_after, need_total);
        return false;
      }
    } else {
      no_progress = 0;
    }
  }
}

void SparseReadCache::touch_entry_lru_locked(EntryMeta &e) {
  if (e.key.empty()) return;
  if (e.in_lru) {
    entry_lru_.splice(entry_lru_.begin(), entry_lru_, e.lru_it);
  } else {
    entry_lru_.push_front(e.key);
    e.lru_it = entry_lru_.begin();
    e.in_lru = true;
  }
}

void SparseReadCache::erase_entry_lru_locked(EntryMeta &e) {
  if (e.in_lru) {
    entry_lru_.erase(e.lru_it);
    e.in_lru = false;
  }
}

void SparseReadCache::erase_pooled_fd_locked(const std::string &key) {
  auto fit = open_read_fds_.find(key);
  if (fit != open_read_fds_.end()) {
    fd_lru_.erase(fit->second.lru_it);
    open_read_fds_.erase(fit);
  }
}

bool SparseReadCache::evict_one_lru_victim(const std::string &exclude_key,
                                           uint64_t *evicted_bytes) {
  if (evicted_bytes) *evicted_bytes = 0;
  std::vector<std::string> tombstones;
  bool evicted = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    std::string victim;
    // Two-pass LRU: prefer evicting unpinned non-footer entries first so hot
    // Parquet/Safetensors/MP4 footers survive normal cache churn.
    for (int pass = 0; pass < 2 && victim.empty(); ++pass) {
      for (auto rit = entry_lru_.rbegin(); rit != entry_lru_.rend(); ++rit) {
        if (*rit == exclude_key) continue;
        if (pinned_.count(*rit) != 0) continue;
        if (pass == 0) {
          auto eit = entries_.find(*rit);
          if (eit != entries_.end() && eit->second.footer_pinned) continue;
        }
        victim = *rit;
        break;
      }
    }
    if (victim.empty()) return false;
    evicted = true;
    auto it = entries_.find(victim);
    std::string full_link;
    std::unordered_map<uint64_t, uint32_t> comp_copy;
    if (it != entries_.end()) {
      if (evicted_bytes) *evicted_bytes = it->second.present_bytes;
      full_link = std::move(it->second.full_link_path);
      comp_copy = std::move(it->second.comp_blocks);
      if (total_present_bytes_ >= it->second.present_bytes) {
        total_present_bytes_ -= it->second.present_bytes;
      } else {
        total_present_bytes_ = 0;
      }
      if (!it->second.item_id.empty()) {
        auto iit = item_to_keys_.find(it->second.item_id);
        if (iit != item_to_keys_.end()) {
          iit->second.erase(victim);
          if (iit->second.empty()) item_to_keys_.erase(iit);
        }
      }
      erase_entry_lru_locked(it->second);
      entries_.erase(it);
      persisted_gen_.erase(victim);
      data_synced_gen_.erase(victim);
      dirty_meta_keys_.erase(victim);
      erase_pooled_fd_locked(victim);
    }
    tombstone_entry_files_locked(victim, full_link, &tombstones, &comp_copy);
  }
  unlink_tombstones(tombstones);
  return evicted;
}

uint64_t SparseReadCache::evict_bytes_for_quota(uint64_t target_bytes) {
  uint64_t freed_total = 0;
  while (freed_total < target_bytes) {
    uint64_t freed_one = 0;
    if (!evict_one_lru_victim("", &freed_one)) break;
    freed_total += freed_one;
    if (freed_one == 0) break;
  }
  return freed_total;
}

void SparseReadCache::tombstone_entry_files_locked(
    const std::string &key, const std::string &full_link_path,
    std::vector<std::string> *tombstones,
    const std::unordered_map<uint64_t, uint32_t> *comp_blocks) {
  std::string tag = ".evict." + std::to_string(::getpid()) + "." +
                    std::to_string(++seq_);
  auto rename_one = [&](const std::string &src) {
    if (src.empty()) return;
    std::string dst = src + tag;
    if (::rename(src.c_str(), dst.c_str()) == 0) {
      if (tombstones) tombstones->push_back(std::move(dst));
    } else if (errno != ENOENT) {
      ::unlink(src.c_str());
    }
  };
  if (!key.empty()) {
    rename_one(meta_path(key));
    rename_one(sparse_path(key));
    if (comp_blocks) {
      for (const auto &[blk, _] : *comp_blocks) {
        rename_one(lz4_block_path(key, blk));
      }
    }
  }
  rename_one(full_link_path);
}

void SparseReadCache::unlink_tombstones(
    const std::vector<std::string> &tombstones) {
  for (const auto &p : tombstones) {
    ::unlink(p.c_str());
  }
}

void SparseReadCache::remove_entry_files(const std::string &key) {
  ::unlink(meta_path(key).c_str());
  ::unlink(sparse_path(key).c_str());
}

void SparseReadCache::collect_lru_victims_locked(
    const std::string &exclude_key, std::vector<std::string> *tombstones) {
  if (max_bytes_ == 0 || total_present_bytes_ <= max_bytes_) return;

  // Two-pass LRU tail scan: evict non-footer entries first, then footer-pinned
  // entries only if still above max_bytes_.
  for (int pass = 0; pass < 2 && total_present_bytes_ > max_bytes_; ++pass) {
    auto it = entry_lru_.end();
    while (it != entry_lru_.begin() && total_present_bytes_ > max_bytes_) {
      --it;
      const std::string k = *it;
      if (k == exclude_key || pinned_.count(k) != 0) continue;
      auto eit = entries_.find(k);
      if (eit == entries_.end()) {
        it = entry_lru_.erase(it);
        continue;
      }
      if (pass == 0 && eit->second.footer_pinned) continue;
      std::string full_link = std::move(eit->second.full_link_path);
      auto comp_copy = std::move(eit->second.comp_blocks);
      if (total_present_bytes_ >= eit->second.present_bytes) {
        total_present_bytes_ -= eit->second.present_bytes;
      } else {
        total_present_bytes_ = 0;
      }
      if (!eit->second.item_id.empty()) {
        auto iit = item_to_keys_.find(eit->second.item_id);
        if (iit != item_to_keys_.end()) {
          iit->second.erase(k);
          if (iit->second.empty()) item_to_keys_.erase(iit);
        }
      }
      it = entry_lru_.erase(it);
      eit->second.in_lru = false;
      entries_.erase(eit);
      persisted_gen_.erase(k);
      data_synced_gen_.erase(k);
      dirty_meta_keys_.erase(k);
      erase_pooled_fd_locked(k);
      tombstone_entry_files_locked(k, full_link, tombstones, &comp_copy);
    }
  }
}

int SparseReadCache::init() {
  int r = mkdir_p(dir_, 0700);
  if (r < 0) {
    LOG_ERROR("failed to create cloud drive read cache dir `: errno `", dir_,
              -r);
    return r;
  }
  ::chmod(dir_.c_str(), 0700);
  char resolved_dir[PATH_MAX];
  if (::realpath(dir_.c_str(), resolved_dir) != nullptr) {
    canonical_dir_ = resolved_dir;
  } else {
    canonical_dir_ = dir_;
  }

  // Acquire a cross-process advisory record lock so two separate mount
  // processes for the same account scope cannot simultaneously mutate the same
  // read-cache entries. Different account scopes sharing a directory use
  // isolated key prefixes and per-scope lock files.
  if (lock_fd_ < 0) {
    std::string lock_path =
        scope_prefix_.empty()
            ? (dir_ + "/.ossfs2_read_cache.lock")
            : (dir_ + "/.ossfs2_read_cache_" + account_scope_ + ".lock");
    int lfd =
        ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd >= 0) {
      struct flock fl {};
      fl.l_type = F_WRLCK;
      fl.l_whence = SEEK_SET;
      fl.l_start = 0;
      fl.l_len = 0;
      if (::fcntl(lfd, F_SETLK, &fl) != 0) {
        int e = errno;
        ::close(lfd);
        if (e == EACCES || e == EAGAIN) {
          LOG_ERROR("cloud drive read cache dir ` is already locked by another process",
                    dir_);
          return -EBUSY;
        }
      } else {
        lock_fd_ = lfd;
      }
    }
  }

  DIR *dp = ::opendir(dir_.c_str());
  if (!dp) return -errno;

  std::vector<std::string> meta_files;
  std::vector<std::string> sparse_files;
  std::vector<std::string> lz4_files;
  while (struct dirent *de = ::readdir(dp)) {
    std::string name(de->d_name);
    if (name == "." || name == "..") continue;
    // When account isolation is active, strictly ignore entries belonging to
    // other accounts (or unscoped legacy entries) so shared cache directories
    // never leak data across accounts or unlink sibling accounts' files.
    if (!scope_prefix_.empty() &&
        name.compare(0, scope_prefix_.size(), scope_prefix_) != 0) {
      continue;
    }
    if (name.find(".tmp.") != std::string::npos ||
        name.find(".evict.") != std::string::npos ||
        ends_with(name, ".full")) {
      ::unlink((dir_ + "/" + name).c_str());
      continue;
    }
    if (ends_with(name, ".meta")) {
      meta_files.push_back(std::move(name));
    } else if (ends_with(name, ".sparse")) {
      sparse_files.push_back(std::move(name));
    } else if (ends_with(name, ".lz4")) {
      lz4_files.push_back(std::move(name));
    }
  }
  ::closedir(dp);

  std::vector<std::string> bad_keys;
  std::vector<std::string> tombstones;
  std::unordered_set<std::string> live_keys;
  {
    std::lock_guard<std::mutex> lk(mu_);
    entry_lru_.clear();
    entries_.clear();
    persisted_gen_.clear();
    data_synced_gen_.clear();
    dirty_meta_keys_.clear();
    fd_lru_.clear();
    open_read_fds_.clear();
    item_to_keys_.clear();
    pinned_.clear();
    pinned_items_.clear();
    invalidate_gen_.clear();
    total_present_bytes_ = 0;

    std::vector<std::pair<uint64_t, std::string>> loaded_order;
    for (const auto &mf : meta_files) {
      std::string key = mf.substr(0, mf.size() - 5);
      std::string raw;
      EntryMeta meta;
      if (!read_small_file(dir_ + "/" + mf, &raw) ||
          !parse_meta(key, raw, &meta)) {
        bad_keys.push_back(key);
        continue;
      }
      struct stat st {};
      if (::stat(sparse_path(key).c_str(), &st) != 0 || !S_ISREG(st.st_mode) ||
          static_cast<uint64_t>(st.st_size) != meta.file_size ||
          meta.block_size != block_size_) {
        bad_keys.push_back(key);
        continue;
      }
      meta.instance_id = ++seq_;
      total_present_bytes_ += meta.present_bytes;
      if (!meta.item_id.empty()) {
        item_to_keys_[meta.item_id].insert(key);
      }
      loaded_order.emplace_back(meta.last_access_sec, key);
      data_synced_gen_[key] = meta.meta_gen;
      entries_[key] = std::move(meta);
    }
    std::sort(loaded_order.begin(), loaded_order.end(),
              [](const auto &a, const auto &b) {
                return a.first > b.first ||
                       (a.first == b.first && a.second > b.second);
              });
    for (const auto &[ts, key] : loaded_order) {
      auto eit = entries_.find(key);
      if (eit != entries_.end()) {
        entry_lru_.push_back(key);
        eit->second.lru_it = std::prev(entry_lru_.end());
        eit->second.in_lru = true;
      }
    }
    collect_lru_victims_locked("", &tombstones);
    for (const auto &[k, e] : entries_) {
      live_keys.insert(k);
    }
  }

  for (const auto &k : bad_keys) remove_entry_files(k);
  unlink_tombstones(tombstones);
  for (const auto &sf : sparse_files) {
    std::string key = sf.substr(0, sf.size() - 7);
    if (live_keys.count(key) == 0) {
      ::unlink((dir_ + "/" + sf).c_str());
    }
  }
  for (const auto &lf : lz4_files) {
    size_t dot = lf.find(".b");
    std::string key = (dot == std::string::npos) ? "" : lf.substr(0, dot);
    if (key.empty() || live_keys.count(key) == 0) {
      ::unlink((dir_ + "/" + lf).c_str());
    }
  }

  if (!live_keys.empty()) {
    LOG_INFO("loaded ` sparse read-cache entries (` bytes) from `",
             live_keys.size(), total_present_bytes(), dir_);
  }
  return 0;
}

bool SparseReadCache::has_range(const std::string &raw_key, uint64_t file_size,
                                uint64_t offset, uint64_t len) {
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it == entries_.end() || it->second.file_size != file_size) return false;
  return range_covered(it->second, offset, len);
}

SparseReadCache::BorrowedFdResult SparseReadCache::borrow_read_fd(
    const std::string &key, uint64_t file_size, uint64_t offset, uint64_t len,
    bool reject_if_compressed, bool collect_comp_blocks) {
  BorrowedFdResult res;
  std::string path_to_open;
  uint64_t snap_inst = 0;

  auto fill_meta_locked = [&](const EntryMeta &e) {
    res.instance_id = e.instance_id;
    res.full_link_path = e.full_link_path;
    if (collect_comp_blocks && !e.comp_blocks.empty() && len > 0) {
      uint64_t fb = offset / block_size_;
      uint64_t lb = (offset + len - 1) / block_size_;
      for (uint64_t b = fb; b <= lb; ++b) {
        if (e.comp_blocks.count(b) != 0) res.comp_blocks.insert(b);
      }
    }
  };

  // Phase 1: Fast-path pooled FD lookup under mu_.
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it == entries_.end() || it->second.file_size != file_size) return res;
    if (reject_if_compressed && !it->second.comp_blocks.empty()) {
      res.compressed_rejected = true;
      return res;
    }
    if (!range_covered(it->second, offset, len)) return res;
    it->second.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
    touch_entry_lru_locked(it->second);

    auto fit = open_read_fds_.find(key);
    if (fit != open_read_fds_.end() && fit->second.handle) {
      fd_lru_.splice(fd_lru_.begin(), fd_lru_, fit->second.lru_it);
      res.handle = fit->second.handle;
      fill_meta_locked(it->second);
      return res;
    }
    snap_inst = it->second.instance_id;
    path_to_open = sparse_path(key);
  }

  // Phase 2: Perform blocking ::open() completely outside mu_ so slow
  // filesystem/VFS opens never contend with concurrent cache lookups.
  int fd = ::open(path_to_open.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return res;
  lockfree_fd_opens_.fetch_add(1, std::memory_order_relaxed);
  auto opened = std::make_shared<FdHandle>(fd);

  // Declared before lock scope so any discarded or evicted FdHandle closes its
  // kernel file descriptor outside mu_ as well.
  std::shared_ptr<FdHandle> close_outside_lock;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it == entries_.end() || it->second.file_size != file_size ||
        it->second.instance_id != snap_inst ||
        !range_covered(it->second, offset, len)) {
      close_outside_lock = std::move(opened);
      return res;
    }
    if (reject_if_compressed && !it->second.comp_blocks.empty()) {
      res.compressed_rejected = true;
      close_outside_lock = std::move(opened);
      return res;
    }
    it->second.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
    touch_entry_lru_locked(it->second);

    auto fit = open_read_fds_.find(key);
    if (fit != open_read_fds_.end() && fit->second.handle) {
      // Another thread won the race while we were calling ::open().
      fd_lru_.splice(fd_lru_.begin(), fd_lru_, fit->second.lru_it);
      res.handle = fit->second.handle;
      close_outside_lock = std::move(opened);
      fill_meta_locked(it->second);
      return res;
    }
    if (open_read_fds_.size() >= kMaxPooledReadFds && !fd_lru_.empty()) {
      std::string oldest_key = fd_lru_.back();
      fd_lru_.pop_back();
      auto oit = open_read_fds_.find(oldest_key);
      if (oit != open_read_fds_.end()) {
        close_outside_lock = std::move(oit->second.handle);
        open_read_fds_.erase(oit);
      }
    }
    fd_lru_.push_front(key);
    open_read_fds_[key] = PooledFd{opened, fd_lru_.begin()};
    res.handle = std::move(opened);
    fill_meta_locked(it->second);
  }
  return res;
}

ssize_t SparseReadCache::read_to_iov(const std::string &raw_key,
                                     uint64_t file_size, uint64_t offset,
                                     const struct iovec *iov, int iovcnt,
                                     bool count_hit) {
  const std::string key = scope_key(raw_key);
  uint64_t total_len = 0;
  for (int i = 0; i < iovcnt; i++) total_len += iov[i].iov_len;
  if (total_len == 0) return 0;

  auto borrowed = borrow_read_fd(key, file_size, offset, total_len,
                                 /*reject_if_compressed=*/false,
                                 /*collect_comp_blocks=*/true);
  std::shared_ptr<FdHandle> fh = std::move(borrowed.handle);
  std::unordered_set<uint64_t> comp_blks = std::move(borrowed.comp_blocks);
  if (!fh || fh->fd < 0) {
    if (spill_fd_ >= 0) {
      ssize_t sr = read_from_spill_to_iov(key, file_size, offset, iov, iovcnt);
      if (sr >= 0) {
        if (count_hit) {
          hits_.fetch_add(1, std::memory_order_relaxed);
          DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                               0, 1);
        }
        return sr;
      }
    }
    if (count_hit) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0,
                           1);
    }
    return -ENOENT;
  }

  if (!comp_blks.empty()) {
    // Transparent per-block LZ4 decompression path.
    uint64_t pos = offset;
    uint64_t remaining = total_len;
    int iov_idx = 0;
    size_t iov_off = 0;
    auto copy_out = [&](const uint8_t *src, size_t n) {
      size_t off = 0;
      while (off < n && iov_idx < iovcnt) {
        size_t avail = iov[iov_idx].iov_len - iov_off;
        size_t take = std::min(avail, n - off);
        if (take > 0) {
          std::memcpy(static_cast<char *>(iov[iov_idx].iov_base) + iov_off,
                      src + off, take);
          iov_off += take;
          off += take;
        }
        if (iov_off == iov[iov_idx].iov_len) {
          iov_idx++;
          iov_off = 0;
        }
      }
    };
    std::vector<uint8_t> blk_buf;
    while (remaining > 0) {
      uint64_t b = pos / block_size_;
      uint64_t b_start = b * block_size_;
      uint64_t b_len = std::min<uint64_t>(block_size_, file_size - b_start);
      uint64_t in_blk_off = pos - b_start;
      uint64_t take = std::min<uint64_t>(remaining, b_len - in_blk_off);
      if (comp_blks.count(b) != 0) {
        if (read_lz4_block_file(key, b, static_cast<size_t>(b_len), &blk_buf) !=
            0) {
          if (count_hit) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics,
                                 0, 0, 1);
          }
          return -ENOENT;
        }
        copy_out(blk_buf.data() + in_blk_off, static_cast<size_t>(take));
      } else {
        blk_buf.resize(static_cast<size_t>(take));
        size_t done = 0;
        while (done < take) {
          ssize_t n = ::pread(fh->fd, blk_buf.data() + done,
                              static_cast<size_t>(take) - done,
                              static_cast<off_t>(pos + done));
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0) {
            if (count_hit) {
              misses_.fetch_add(1, std::memory_order_relaxed);
              DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics,
                                   0, 0, 1);
            }
            return -ENOENT;
          }
          done += static_cast<size_t>(n);
        }
        copy_out(blk_buf.data(), static_cast<size_t>(take));
      }
      pos += take;
      remaining -= take;
    }
    if (count_hit) {
      hits_.fetch_add(1, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                           total_len, 1);
    }
    return static_cast<ssize_t>(total_len);
  }

  uint64_t pos = offset;
  ssize_t copied = 0;
  for (int i = 0; i < iovcnt; i++) {
    char *dst = static_cast<char *>(iov[i].iov_base);
    size_t want = iov[i].iov_len;
    size_t done = 0;
    while (done < want) {
      ssize_t n = ::pread(fh->fd, dst + done, want - done,
                          static_cast<off_t>(pos + done));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        if (count_hit) {
          misses_.fetch_add(1, std::memory_order_relaxed);
          DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0,
                               0, 1);
        }
        return -ENOENT;
      }
      done += static_cast<size_t>(n);
    }
    pos += done;
    copied += static_cast<ssize_t>(done);
  }
  if (copied >= 1024 * 1024) {
    // Evict large sequential cache reads from host page cache to avoid
    // cgroup OOM pressure while keeping sparse cache file durable on disk.
    (void)::posix_fadvise(fh->fd, static_cast<off_t>(offset),
                          static_cast<off_t>(copied), POSIX_FADV_DONTNEED);
  }
  if (count_hit) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                         static_cast<uint64_t>(copied), 1);
  }
  return copied;
}

ssize_t SparseReadCache::open_cached_range_fd(const std::string &raw_key,
                                              uint64_t file_size,
                                              uint64_t offset, size_t count,
                                              int *fd_out, off_t *fd_off_out,
                                              bool count_hit) {
  const std::string key = scope_key(raw_key);
  if (!fd_out || !fd_off_out) return -EINVAL;
  *fd_out = -1;
  *fd_off_out = 0;
  if (count == 0 || offset >= file_size) return -ENOENT;
  uint64_t clamped = std::min<uint64_t>(count, file_size - offset);
  if (clamped == 0) return -ENOENT;

  auto borrowed = borrow_read_fd(key, file_size, offset, clamped,
                                 /*reject_if_compressed=*/true,
                                 /*collect_comp_blocks=*/false);
  if (borrowed.compressed_rejected) return -ENOENT;
  std::shared_ptr<FdHandle> fh = std::move(borrowed.handle);
  if (!fh || fh->fd < 0) return -ENOENT;

  int dup_fd = ::fcntl(fh->fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) return -errno;
  *fd_out = dup_fd;
  *fd_off_out = static_cast<off_t>(offset);
  if (count_hit) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                         clamped, 1);
  }
  return static_cast<ssize_t>(clamped);
}

int SparseReadCache::open_fully_cached_fd(const std::string &raw_key,
                                          uint64_t file_size, int *fd_out,
                                          bool count_hit) {
  const std::string key = scope_key(raw_key);
  if (!fd_out) return -EINVAL;
  *fd_out = -1;
  if (file_size == 0) return -ENOENT;

  auto borrowed = borrow_read_fd(key, file_size, 0, file_size,
                                 /*reject_if_compressed=*/true,
                                 /*collect_comp_blocks=*/false);
  if (borrowed.compressed_rejected) return -ENOENT;
  std::shared_ptr<FdHandle> fh = std::move(borrowed.handle);
  if (!fh || fh->fd < 0) return -ENOENT;

  int dup_fd = ::fcntl(fh->fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) return -errno;
  *fd_out = dup_fd;
  if (count_hit) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0, 0, 1);
  }
  return 0;
}

bool SparseReadCache::get_fully_cached_file_path(const std::string &raw_key,
                                                 uint64_t file_size,
                                                 std::string *path_out,
                                                 bool count_hit) {
  const std::string key = scope_key(raw_key);
  if (!path_out) return false;
  path_out->clear();
  const std::string &base_dir = canonical_dir_.empty() ? dir_ : canonical_dir_;
  if (file_size == 0 || base_dir.empty() || base_dir[0] != '/') return false;

  auto borrowed = borrow_read_fd(key, file_size, 0, file_size,
                                 /*reject_if_compressed=*/true,
                                 /*collect_comp_blocks=*/false);
  if (borrowed.compressed_rejected) return false;
  std::shared_ptr<FdHandle> fh = std::move(borrowed.handle);
  uint64_t inst_id = borrowed.instance_id;
  std::string existing_link = std::move(borrowed.full_link_path);
  if (!fh || fh->fd < 0 || inst_id == 0) return false;

  struct stat st {};
  if (::fstat(fh->fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != file_size) {
    return false;
  }

  std::string link_path = existing_link;
  if (link_path.empty()) {
    link_path = base_dir + "/" + key + "." + std::to_string(inst_id) + ".full";
    std::string spath = sparse_path(key);
    if (::link(spath.c_str(), link_path.c_str()) != 0) {
      if (errno != EEXIST) return false;
      struct stat lst {};
      if (::lstat(link_path.c_str(), &lst) != 0 || lst.st_dev != st.st_dev ||
          lst.st_ino != st.st_ino) {
        return false;
      }
    }
    bool kept = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = entries_.find(key);
      if (it != entries_.end() && it->second.instance_id == inst_id) {
        if (it->second.full_link_path.empty()) {
          it->second.full_link_path = link_path;
        } else {
          link_path = it->second.full_link_path;
        }
        kept = true;
      }
    }
    if (!kept) {
      ::unlink(link_path.c_str());
      return false;
    }
  }

  *path_out = std::move(link_path);
  if (count_hit) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0, 0, 1);
  }
  return true;
}

ssize_t SparseReadCache::read_to_fd(const std::string &raw_key,
                                    uint64_t file_size, int dst_fd,
                                    off_t fd_offset, uint64_t obj_offset,
                                    size_t count, bool count_hit) {
  const std::string key = scope_key(raw_key);
  if (count == 0) return 0;

  auto borrowed = borrow_read_fd(key, file_size, obj_offset, count,
                                 /*reject_if_compressed=*/false,
                                 /*collect_comp_blocks=*/true);
  std::shared_ptr<FdHandle> fh = std::move(borrowed.handle);
  std::unordered_set<uint64_t> comp_blks = std::move(borrowed.comp_blocks);
  if (!fh || fh->fd < 0) {
    if (spill_fd_ >= 0 && count > 0) {
      std::vector<uint8_t> tmp(count);
      struct iovec iv {
        tmp.data(), tmp.size()
      };
      ssize_t sr = read_from_spill_to_iov(key, file_size, obj_offset, &iv, 1);
      if (sr >= 0) {
        int wr = pwrite_all_fd(dst_fd, tmp.data(), static_cast<size_t>(sr),
                               fd_offset);
        if (wr == 0) {
          if (count_hit) {
            hits_.fetch_add(1, std::memory_order_relaxed);
            DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                                 0, 1);
          }
          return sr;
        }
      }
    }
    if (count_hit) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0,
                           1);
    }
    return -ENOENT;
  }

  if (!comp_blks.empty()) {
    std::vector<uint8_t> tmp(count);
    struct iovec iv {
      tmp.data(), tmp.size()
    };
    ssize_t r = read_to_iov(key, file_size, obj_offset, &iv, 1, count_hit);
    if (r < 0) return r;
    int wr = pwrite_all_fd(dst_fd, tmp.data(), static_cast<size_t>(r),
                           fd_offset);
    return wr < 0 ? wr : r;
  }

  uint64_t done = 0;
#ifdef __linux__
  {
    off_t in_off = static_cast<off_t>(obj_offset);
    off_t out_off = fd_offset;
    while (done < count) {
      ssize_t n = ::copy_file_range(fh->fd, &in_off, dst_fd, &out_off,
                                    count - done, 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EXDEV || errno == ENOSYS || errno == EINVAL ||
            errno == EOPNOTSUPP) {
          break;
        }
        return -errno;
      }
      if (n == 0) {
        if (count_hit) {
          misses_.fetch_add(1, std::memory_order_relaxed);
          DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0,
                               0, 1);
        }
        return -ENOENT;
      }
      done += static_cast<uint64_t>(n);
    }
  }
#endif
  if (done < count) {
    std::vector<char> buf(std::min<size_t>(count - done, 256 * 1024));
    while (done < count) {
      size_t step = std::min<uint64_t>(buf.size(), count - done);
      ssize_t n = ::pread(fh->fd, buf.data(), step,
                          static_cast<off_t>(obj_offset + done));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        if (count_hit) {
          misses_.fetch_add(1, std::memory_order_relaxed);
          DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0,
                               0, 1);
        }
        return -ENOENT;
      }
      int wr = pwrite_all_fd(dst_fd, buf.data(), static_cast<size_t>(n),
                             fd_offset + static_cast<off_t>(done));
      if (wr < 0) {
        return wr;
      }
      done += static_cast<uint64_t>(n);
    }
  }
  if (count_hit) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0, done,
                         1);
  }
  return static_cast<ssize_t>(done);
}

std::vector<std::pair<uint64_t, uint64_t>> SparseReadCache::find_missing_ranges(
    const std::string &raw_key, uint64_t file_size, uint64_t offset,
    uint64_t len) {
  const std::string key = scope_key(raw_key);
  std::vector<std::pair<uint64_t, uint64_t>> out;
  if (file_size == 0 || len == 0 || offset >= file_size) return out;
  uint64_t clamped_len = std::min<uint64_t>(len, file_size - offset);
  uint64_t first_blk = offset / block_size_;
  uint64_t last_blk = (offset + clamped_len - 1) / block_size_;

  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  const EntryMeta *ep =
      (it != entries_.end() && it->second.file_size == file_size &&
       it->second.block_size == block_size_)
          ? &it->second
          : nullptr;

  bool in_gap = false;
  uint64_t gap_start_blk = 0;
  for (uint64_t b = first_blk; b <= last_blk; b++) {
    bool present = (ep != nullptr) && test_bit(ep->bitmap, b);
    if (!present) {
      if (!in_gap) {
        in_gap = true;
        gap_start_blk = b;
      }
    } else if (in_gap) {
      uint64_t off = gap_start_blk * block_size_;
      uint64_t end = std::min<uint64_t>(b * block_size_, file_size);
      if (end > off) out.emplace_back(off, end - off);
      in_gap = false;
    }
  }
  if (in_gap) {
    uint64_t off = gap_start_blk * block_size_;
    uint64_t end = std::min<uint64_t>((last_blk + 1) * block_size_, file_size);
    if (end > off) out.emplace_back(off, end - off);
  }
  return out;
}

int SparseReadCache::begin_direct_write(const std::string &raw_key,
                                        const std::string &item_id,
                                        uint64_t file_size,
                                        uint64_t aligned_offset, uint64_t len,
                                        DirectWriteHandle *out) {
  if (!out || raw_key.empty() || file_size == 0 || len == 0) return -EINVAL;
  const std::string key = scope_key(raw_key);
  if (aligned_offset >= file_size || len > file_size - aligned_offset) {
    return -EINVAL;
  }
  if ((aligned_offset % block_size_) != 0) return -EINVAL;
  if ((len % block_size_) != 0 && aligned_offset + len != file_size) {
    return -EINVAL;
  }
  if (max_bytes_ > 0 && len > max_bytes_) return -E2BIG;

  uint64_t start_gen = 0;
  uint64_t start_clear_gen = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    pinned_[key]++;
    if (!item_id.empty()) pinned_items_[item_id]++;
    start_gen = get_invalidate_gen_locked(item_id);
    start_clear_gen = clear_gen_;
  }
  auto unpin = [&]() {
    std::lock_guard<std::mutex> lk(mu_);
    unpin_locked(key, item_id);
  };

  if (!ensure_space_for_write(key, len)) {
    unpin();
    return -ENOSPC;
  }

  std::string spath = sparse_path(key);
  int fd = ::open(spath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
                  0600);
  if (fd < 0) {
    int err = -errno;
    unpin();
    return err;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != file_size) {
    if (::ftruncate(fd, static_cast<off_t>(file_size)) != 0) {
      int err = -errno;
      ::close(fd);
      unpin();
      return err;
    }
  }
  out->fd = fd;
  out->key = key;
  out->item_id = item_id;
  out->file_size = file_size;
  out->aligned_offset = aligned_offset;
  out->expected_len = len;
  out->start_gen = start_gen;
  out->start_clear_gen = start_clear_gen;
  return 0;
}

void SparseReadCache::abort_direct_write(DirectWriteHandle *h) {
  if (!h) return;
  int fd = h->fd;
  h->fd = -1;
  std::vector<std::string> tombstones;
  std::vector<std::pair<uint64_t, uint64_t>> punch_ranges;
  if (!h->key.empty()) {
    std::lock_guard<std::mutex> lk(mu_);
    unpin_locked(h->key, h->item_id);
    const bool still_pinned = (pinned_.count(h->key) != 0);
    auto it = entries_.find(h->key);
    if (it == entries_.end()) {
      // Untracked .sparse created by begin_direct_write: reclaim immediately
      // so aborted downloads never leak uncounted disk blocks (H18).
      if (!still_pinned) {
        tombstone_entry_files_locked(h->key, "", &tombstones);
      }
    } else if (!still_pinned && fd >= 0 && h->expected_len > 0 &&
               h->file_size > 0 && block_size_ > 0) {
      // Existing entry: punch holes for uncommitted blocks in our written
      // range so partial blocks do not leak uncounted disk usage (H18).
      const uint64_t range_end =
          std::min<uint64_t>(h->file_size, h->aligned_offset + h->expected_len);
      if (h->aligned_offset < range_end) {
        const uint64_t first_blk = h->aligned_offset / block_size_;
        const uint64_t last_blk = (range_end - 1) / block_size_;
        for (uint64_t b = first_blk; b <= last_blk; ++b) {
          if (!test_bit(it->second.bitmap, b)) {
            uint64_t b_off = b * block_size_;
            uint64_t b_len =
                std::min<uint64_t>(block_size_, h->file_size - b_off);
            punch_ranges.emplace_back(b_off, b_len);
          }
        }
      }
    }
    h->key.clear();
    h->item_id.clear();
  }
#ifdef FALLOC_FL_PUNCH_HOLE
  if (fd >= 0) {
    for (const auto &rg : punch_ranges) {
      (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        static_cast<off_t>(rg.first),
                        static_cast<off_t>(rg.second));
    }
  }
#endif
  if (fd >= 0) {
    ::close(fd);
  }
  unlink_tombstones(tombstones);
}

int SparseReadCache::commit_direct_write(DirectWriteHandle *h,
                                         uint64_t bytes_written) {
  if (!h || h->fd < 0 || h->key.empty()) return -EINVAL;
  int fd = h->fd;
  if (bytes_written == 0 || bytes_written > h->expected_len) {
    // P64 (G63-P1-09): Keep h->fd open for abort_direct_write() so it punches
    // uncommitted sparse holes before closing the descriptor.
    abort_direct_write(h);
    return -EINVAL;
  }
  // Only commit complete block-aligned lengths (or tail reaching file_size).
  uint64_t commit_len =
      (h->aligned_offset + bytes_written == h->file_size)
          ? bytes_written
          : (bytes_written / block_size_) * block_size_;
  int sync_err = 0;
  std::unordered_map<uint64_t, uint32_t> newly_compressed;
  if (compress_mode_ != CompressMode::kOff && commit_len > 0) {
    uint64_t first_blk = h->aligned_offset / block_size_;
    uint64_t last_blk = (h->aligned_offset + commit_len - 1) / block_size_;
    std::vector<uint8_t> rbuf;
    for (uint64_t b = first_blk; b <= last_blk; ++b) {
      uint64_t b_off = b * block_size_;
      uint64_t b_len = std::min<uint64_t>(block_size_, h->file_size - b_off);
      rbuf.resize(static_cast<size_t>(b_len));
      size_t rd_done = 0;
      while (rd_done < b_len) {
        ssize_t n = ::pread(fd, rbuf.data() + rd_done,
                            static_cast<size_t>(b_len) - rd_done,
                            static_cast<off_t>(b_off + rd_done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        rd_done += static_cast<size_t>(n);
      }
      if (rd_done == b_len) {
        uint64_t tseq = 0;
        {
          std::lock_guard<std::mutex> lk(mu_);
          tseq = ++seq_;
        }
        uint32_t dsz = 0;
        if (try_compress_block_on_disk(h->key, b, rbuf.data(),
                                       static_cast<size_t>(b_len), tseq,
                                       &dsz)) {
          newly_compressed[b] = dsz;
#ifdef FALLOC_FL_PUNCH_HOLE
          (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                            static_cast<off_t>(b_off),
                            static_cast<off_t>(b_len));
#endif
        }
      }
    }
  }
  if (fsync_writes_ && commit_len > 0 && ::fdatasync(fd) != 0) {
    sync_err = -errno;
  }
  if (sync_err < 0 || commit_len == 0) {
    for (const auto &[blk, _] : newly_compressed) {
      (void)::unlink(lz4_block_path(h->key, blk).c_str());
    }
    // P64 (G63-P1-09): Pass live h->fd to abort_direct_write() so uncommitted
    // sparse disk blocks are hole-punched before fd is closed!
    abort_direct_write(h);
    return sync_err < 0 ? sync_err : 0;
  }
  h->fd = -1;
  ::close(fd);

  EntryMeta meta_snapshot;
  uint64_t tmp_seq = 0;
  bool should_flush = false;
  std::vector<std::string> tombstones;
  bool cancelled = false;
  const uint64_t now_us = rc_steady_now_us();
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (clear_gen_ != h->start_clear_gen ||
        get_invalidate_gen_locked(h->item_id) != h->start_gen) {
      cancelled = true;
    }
    unpin_locked(h->key, h->item_id);
    if (cancelled) {
      if (entries_.count(h->key) == 0 && pinned_.count(h->key) == 0) {
        tombstone_entry_files_locked(h->key, "", &tombstones,
                                     &newly_compressed);
      } else {
        auto it = entries_.find(h->key);
        for (const auto &[blk, _] : newly_compressed) {
          if (it == entries_.end() ||
              it->second.comp_blocks.find(blk) ==
                  it->second.comp_blocks.end()) {
            tombstones.push_back(lz4_block_path(h->key, blk));
          }
        }
      }
    } else {
      auto &e = entries_[h->key];
      if (e.key.empty() || e.file_size != h->file_size ||
          e.block_size != block_size_) {
        if (!e.full_link_path.empty()) {
          tombstone_entry_files_locked("", e.full_link_path, &tombstones);
          e.full_link_path.clear();
        }
        if (total_present_bytes_ >= e.present_bytes) {
          total_present_bytes_ -= e.present_bytes;
        } else {
          total_present_bytes_ = 0;
        }
        e.key = h->key;
        e.item_id = h->item_id;
        e.file_size = h->file_size;
        e.block_size = block_size_;
        e.present_bytes = 0;
        e.comp_blocks.clear();
        e.footer_pinned = false;
        e.verified = false;
        e.instance_id = ++seq_;
        e.last_meta_flush_us = 0;
        data_synced_gen_.erase(h->key);
        e.bitmap.assign(
            static_cast<size_t>(
                (num_blocks_for(h->file_size, block_size_) + 7) / 8),
            0);
      }
      if (!h->item_id.empty()) {
        e.item_id = h->item_id;
        item_to_keys_[h->item_id].insert(h->key);
      }
      uint64_t old_present = e.present_bytes;
      uint64_t first_blk = h->aligned_offset / block_size_;
      uint64_t last_blk = (h->aligned_offset + commit_len - 1) / block_size_;
      for (uint64_t b = first_blk; b <= last_blk; b++) {
        set_bit(e.bitmap, b);
        auto cit = newly_compressed.find(b);
        if (cit != newly_compressed.end()) {
          e.comp_blocks[b] = cit->second;
        } else {
          e.comp_blocks.erase(b);
        }
      }
      e.present_bytes = compute_present_bytes(e);
      e.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
      e.meta_gen++;
      if (fsync_writes_) {
        data_synced_gen_[h->key] = e.meta_gen;
      }
      touch_entry_lru_locked(e);
      total_present_bytes_ = total_present_bytes_ - old_present + e.present_bytes;
      if (fsync_writes_ &&
          (old_present == 0 ||
           now_us - e.last_meta_flush_us >= kMetaDebounceUs)) {
        should_flush = true;
        e.last_meta_flush_us = now_us;
        dirty_meta_keys_.erase(h->key);
        meta_snapshot = e;
        tmp_seq = ++seq_;
      } else {
        dirty_meta_keys_.insert(h->key);
        schedule_async_meta_flush_locked();
      }
      collect_lru_victims_locked(h->key, &tombstones);
    }
  }

  h->key.clear();
  h->item_id.clear();
  if (cancelled) {
    unlink_tombstones(tombstones);
    return 0;
  }
  int mr = 0;
  if (should_flush) {
    mr = persist_meta_file(meta_snapshot, tmp_seq);
  }
  unlink_tombstones(tombstones);
  return mr;
}

void SparseReadCache::schedule_async_meta_flush_locked() {
  std::lock_guard<std::mutex> flk(meta_flush_mu_);
  if (meta_flush_stop_) return;
  if (meta_flush_th_ == nullptr) {
    meta_flush_th_ =
        new std::thread(&SparseReadCache::run_async_meta_flusher, this);
  }
  meta_flush_pending_ = true;
  meta_flush_cv_.notify_one();
}

void SparseReadCache::run_async_meta_flusher() {
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGINT);
  sigaddset(&mask, SIGTERM);
  sigaddset(&mask, SIGHUP);
  sigaddset(&mask, SIGUSR1);
  sigaddset(&mask, SIGUSR2);
  (void)pthread_sigmask(SIG_BLOCK, &mask, nullptr);

  while (true) {
    {
      std::unique_lock<std::mutex> flk(meta_flush_mu_);
      meta_flush_cv_.wait(flk, [&]() {
        return meta_flush_stop_ || meta_flush_pending_;
      });
      if (meta_flush_stop_) break;
      // Brief 150ms coalesce window to batch consecutive block commits into a
      // single .meta flush per file without stalling Photon HTTP vCPUs (H5).
      meta_flush_cv_.wait_for(flk, std::chrono::milliseconds(150),
                              [&]() { return meta_flush_stop_; });
      meta_flush_pending_ = false;
      if (meta_flush_stop_) break;
    }
    flush_dirty_meta();
  }
}

void SparseReadCache::stop_async_meta_flusher() {
  std::thread *th = nullptr;
  {
    std::lock_guard<std::mutex> flk(meta_flush_mu_);
    meta_flush_stop_ = true;
    th = meta_flush_th_;
    meta_flush_th_ = nullptr;
  }
  meta_flush_cv_.notify_all();
  if (th) {
    th->join();
    delete th;
  }
}

void SparseReadCache::flush_dirty_meta() {
  std::vector<std::pair<EntryMeta, uint64_t>> batch;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (dirty_meta_keys_.empty()) return;
    uint64_t now_us = rc_steady_now_us();
    for (const auto &k : dirty_meta_keys_) {
      auto it = entries_.find(k);
      if (it != entries_.end()) {
        it->second.last_meta_flush_us = now_us;
        batch.emplace_back(it->second, ++seq_);
      }
    }
    dirty_meta_keys_.clear();
  }
  for (const auto &[meta, tseq] : batch) {
    persist_meta_file(meta, tseq);
  }
}

int SparseReadCache::write_aligned_blocks(const std::string &raw_key,
                                          const std::string &item_id,
                                          uint64_t file_size,
                                          uint64_t aligned_offset,
                                          const void *data, size_t len) {
  if (raw_key.empty() || file_size == 0 || len == 0) return 0;
  const std::string key = scope_key(raw_key);
  if (aligned_offset >= file_size || len > file_size - aligned_offset) {
    return -EINVAL;
  }
  if ((aligned_offset % block_size_) != 0) return -EINVAL;
  if ((len % block_size_) != 0 && aligned_offset + len != file_size) {
    return -EINVAL;
  }
  if (max_bytes_ > 0 && len > max_bytes_) return 0;

  uint64_t start_gen = 0;
  uint64_t start_clear_gen = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    pinned_[key]++;
    if (!item_id.empty()) pinned_items_[item_id]++;
    start_gen = get_invalidate_gen_locked(item_id);
    start_clear_gen = clear_gen_;
  }
  auto unpin = [&]() {
    std::lock_guard<std::mutex> lk(mu_);
    unpin_locked(key, item_id);
  };

  // Enforce local disk free-space watermark before allocating sparse blocks,
  // evicting unpinned LRU entries boundedly if space is tight.
  if (!ensure_space_for_write(key, len)) {
    LOG_WARN("cloud drive read cache dir ` below free-space watermark (` B); skipping cache fill",
             dir_, min_free_bytes_);
    unpin();
    return -ENOSPC;
  }

  std::string spath = sparse_path(key);
  int fd = ::open(spath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
                  0600);
  if (fd < 0) {
    int err = -errno;
    unpin();
    return err;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != file_size) {
    if (::ftruncate(fd, static_cast<off_t>(file_size)) != 0) {
      int err = -errno;
      ::close(fd);
      unpin();
      return err;
    }
  }
  int wr = 0;
  std::unordered_map<uint64_t, uint32_t> newly_compressed;
  if (compress_mode_ != CompressMode::kOff) {
    const uint8_t *raw_ptr = static_cast<const uint8_t *>(data);
    uint64_t first_blk = aligned_offset / block_size_;
    uint64_t last_blk = (aligned_offset + len - 1) / block_size_;
    for (uint64_t b = first_blk; b <= last_blk && wr == 0; ++b) {
      uint64_t b_off = b * block_size_;
      uint64_t b_len = std::min<uint64_t>(block_size_, file_size - b_off);
      size_t src_rel = static_cast<size_t>(b_off - aligned_offset);
      uint64_t tseq = 0;
      {
        std::lock_guard<std::mutex> lk(mu_);
        tseq = ++seq_;
      }
      uint32_t dsz = 0;
      if (try_compress_block_on_disk(key, b, raw_ptr + src_rel,
                                     static_cast<size_t>(b_len), tseq, &dsz)) {
        newly_compressed[b] = dsz;
      } else {
        for (int attempt = 0; attempt < 4; attempt++) {
          wr = pwrite_all_fd(fd, raw_ptr + src_rel, static_cast<size_t>(b_len),
                             static_cast<off_t>(b_off));
          if (wr == 0) break;
          if ((wr == -ENOSPC || wr == -EDQUOT) && evict_one_lru_victim(key)) {
            continue;
          }
          break;
        }
      }
    }
  } else {
    for (int attempt = 0; attempt < 4; attempt++) {
      wr = pwrite_all_fd(fd, data, len, static_cast<off_t>(aligned_offset));
      if (wr == 0) break;
      if ((wr == -ENOSPC || wr == -EDQUOT) && evict_one_lru_victim(key)) {
        continue;
      }
      break;
    }
  }
  // Optional durability barrier (off by default for disposable read cache).
  if (fsync_writes_ && wr == 0 && ::fdatasync(fd) != 0) {
    wr = -errno;
  }
  if (wr < 0) {
    std::vector<std::string> fail_tombstones;
    std::vector<std::pair<uint64_t, uint64_t>> punch_ranges;
    {
      std::lock_guard<std::mutex> lk(mu_);
      unpin_locked(key, item_id);
      const bool still_pinned = (pinned_.count(key) != 0);
      auto it = entries_.find(key);
      if (it == entries_.end() && !still_pinned) {
        tombstone_entry_files_locked(key, "", &fail_tombstones,
                                     &newly_compressed);
      } else {
        // P64 (G63-P1-09): Hole-punch partially written uncommitted blocks so
        // failed write_aligned_blocks() never leaks uncounted disk space!
        if (it != entries_.end() && !still_pinned && block_size_ > 0) {
          const uint64_t range_end =
              std::min<uint64_t>(file_size, aligned_offset + len);
          if (aligned_offset < range_end) {
            const uint64_t fb = aligned_offset / block_size_;
            const uint64_t lb = (range_end - 1) / block_size_;
            for (uint64_t b = fb; b <= lb; ++b) {
              if (!test_bit(it->second.bitmap, b)) {
                uint64_t b_off = b * block_size_;
                uint64_t b_len =
                    std::min<uint64_t>(block_size_, file_size - b_off);
                punch_ranges.emplace_back(b_off, b_len);
              }
            }
          }
        }
        for (const auto &[blk, _] : newly_compressed) {
          if (it == entries_.end() ||
              it->second.comp_blocks.find(blk) ==
                  it->second.comp_blocks.end()) {
            fail_tombstones.push_back(lz4_block_path(key, blk));
          }
        }
      }
    }
#ifdef FALLOC_FL_PUNCH_HOLE
    for (const auto &rg : punch_ranges) {
      (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        static_cast<off_t>(rg.first),
                        static_cast<off_t>(rg.second));
    }
#endif
    ::close(fd);
    unlink_tombstones(fail_tombstones);
    return wr;
  }
  ::close(fd);

  EntryMeta meta_snapshot;
  uint64_t tmp_seq = 0;
  std::vector<std::string> tombstones;
  bool cancelled = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (clear_gen_ != start_clear_gen ||
        get_invalidate_gen_locked(item_id) != start_gen) {
      cancelled = true;
    }
    unpin_locked(key, item_id);
    if (cancelled) {
      if (entries_.count(key) == 0 && pinned_.count(key) == 0) {
        tombstone_entry_files_locked(key, "", &tombstones, &newly_compressed);
      } else {
        auto it = entries_.find(key);
        for (const auto &[blk, _] : newly_compressed) {
          if (it == entries_.end() ||
              it->second.comp_blocks.find(blk) ==
                  it->second.comp_blocks.end()) {
            tombstones.push_back(lz4_block_path(key, blk));
          }
        }
      }
    } else {
      auto &e = entries_[key];
      if (e.key.empty() || e.file_size != file_size ||
          e.block_size != block_size_) {
        if (!e.full_link_path.empty()) {
          tombstone_entry_files_locked("", e.full_link_path, &tombstones);
          e.full_link_path.clear();
        }
        if (total_present_bytes_ >= e.present_bytes) {
          total_present_bytes_ -= e.present_bytes;
        } else {
          total_present_bytes_ = 0;
        }
        e.key = key;
        e.item_id = item_id;
        e.file_size = file_size;
        e.block_size = block_size_;
        e.present_bytes = 0;
        e.comp_blocks.clear();
        e.footer_pinned = false;
        e.verified = false;
        e.instance_id = ++seq_;
        data_synced_gen_.erase(key);
        e.bitmap.assign(
            static_cast<size_t>((num_blocks_for(file_size, block_size_) + 7) /
                                8),
            0);
      }
      if (!item_id.empty()) {
        e.item_id = item_id;
        item_to_keys_[item_id].insert(key);
      }
      uint64_t old_present = e.present_bytes;
      uint64_t first_blk = aligned_offset / block_size_;
      uint64_t last_blk = (aligned_offset + len - 1) / block_size_;
      for (uint64_t b = first_blk; b <= last_blk; b++) {
        set_bit(e.bitmap, b);
        auto cit = newly_compressed.find(b);
        if (cit != newly_compressed.end()) {
          e.comp_blocks[b] = cit->second;
        } else {
          e.comp_blocks.erase(b);
        }
      }
      e.present_bytes = compute_present_bytes(e);
      e.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
      e.meta_gen++;
      if (fsync_writes_) {
        data_synced_gen_[key] = e.meta_gen;
      }
      touch_entry_lru_locked(e);
      total_present_bytes_ = total_present_bytes_ - old_present + e.present_bytes;
      if (fsync_writes_) {
        meta_snapshot = e;
        tmp_seq = ++seq_;
      } else {
        dirty_meta_keys_.insert(key);
        schedule_async_meta_flush_locked();
      }
      collect_lru_victims_locked(key, &tombstones);
    }
  }

  if (cancelled) {
    unlink_tombstones(tombstones);
    return 0;
  }
  int mr = 0;
  if (fsync_writes_) {
    mr = persist_meta_file(meta_snapshot, tmp_seq);
  }
  unlink_tombstones(tombstones);
  return mr;
}

void SparseReadCache::invalidate_key(const std::string &raw_key) {
  if (raw_key.empty()) return;
  const std::string key = scope_key(raw_key);
  invalidate_spill_key(key);
  std::vector<std::string> tombstones;
  {
    std::lock_guard<std::mutex> lk(mu_);
    // P64 (G63-P0-11): Always bump key_invalidate_gen_ even before an entry
    // is created so in-flight writers/spills cannot commit stale blocks!
    key_invalidate_gen_[key]++;
    auto eit = entries_.find(key);
    if (eit == entries_.end()) return;
    std::string item_id = eit->second.item_id;
    // M6: Bump invalidate_gen_ for pinned writers so an in-flight download
    // cannot commit stale/corrupted blocks right after invalidate_key().
    if (!item_id.empty()) {
      invalidate_gen_[item_id]++;
    }
    std::string full_link = std::move(eit->second.full_link_path);
    std::unordered_map<uint64_t, uint32_t> comp_copy =
        std::move(eit->second.comp_blocks);
    if (total_present_bytes_ >= eit->second.present_bytes) {
      total_present_bytes_ -= eit->second.present_bytes;
    } else {
      total_present_bytes_ = 0;
    }
    erase_entry_lru_locked(eit->second);
    entries_.erase(eit);
    persisted_gen_.erase(key);
    data_synced_gen_.erase(key);
    dirty_meta_keys_.erase(key);
    erase_pooled_fd_locked(key);
    if (!item_id.empty()) {
      auto iit = item_to_keys_.find(item_id);
      if (iit != item_to_keys_.end()) {
        iit->second.erase(key);
        if (iit->second.empty()) item_to_keys_.erase(iit);
      }
    }
    tombstone_entry_files_locked(key, full_link, &tombstones, &comp_copy);
  }
  unlink_tombstones(tombstones);
}

bool SparseReadCache::is_fully_cached(const std::string &raw_key,
                                      uint64_t file_size) {
  if (raw_key.empty() || file_size == 0) return false;
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it == entries_.end()) return false;
  if (it->second.file_size != file_size ||
      it->second.block_size != block_size_) {
    return false;
  }
  return range_covered(it->second, 0, file_size);
}

bool SparseReadCache::is_entry_verified(const std::string &raw_key) {
  if (raw_key.empty()) return false;
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  return it != entries_.end() && it->second.verified;
}

void SparseReadCache::mark_entry_verified(const std::string &raw_key) {
  if (raw_key.empty()) return;
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it != entries_.end() && !it->second.verified) {
    it->second.verified = true;
    dirty_meta_keys_.insert(key);
    schedule_async_meta_flush_locked();
  }
}

void SparseReadCache::invalidate_item(const std::string &item_id) {
  if (item_id.empty()) return;
  std::vector<std::string> tombstones;
  std::vector<std::string> keys_to_unspill;
  {
    std::lock_guard<std::mutex> lk(mu_);
    // P64 (G63-P0-11): Always bump invalidate_gen_[item_id] (even when no
    // entry/pin is currently tracked) so concurrent downloads or spills for
    // this item_id are fenced!
    invalidate_gen_[item_id]++;
    auto iit = item_to_keys_.find(item_id);
    if (iit != item_to_keys_.end()) {
      for (const auto &k : iit->second) {
        key_invalidate_gen_[k]++;
        keys_to_unspill.push_back(k);
        std::string full_link;
        std::unordered_map<uint64_t, uint32_t> comp_copy;
        auto eit = entries_.find(k);
        if (eit != entries_.end()) {
          full_link = std::move(eit->second.full_link_path);
          comp_copy = std::move(eit->second.comp_blocks);
          if (total_present_bytes_ >= eit->second.present_bytes) {
            total_present_bytes_ -= eit->second.present_bytes;
          } else {
            total_present_bytes_ = 0;
          }
          erase_entry_lru_locked(eit->second);
          entries_.erase(eit);
          persisted_gen_.erase(k);
          data_synced_gen_.erase(k);
          dirty_meta_keys_.erase(k);
          erase_pooled_fd_locked(k);
        }
        tombstone_entry_files_locked(k, full_link, &tombstones, &comp_copy);
      }
      item_to_keys_.erase(iit);
    }
  }
  // P64 (G63-P0-11): Evict all matching O_TMPFILE spill blocks so overwritten
  // files never serve stale pre-overwrite bytes out of spill_ring_!
  for (const auto &k : keys_to_unspill) {
    invalidate_spill_key(k);
  }
  invalidate_spill_item(item_id);
  unlink_tombstones(tombstones);
}

size_t SparseReadCache::evict_expired(uint64_t max_age_sec, uint64_t now_sec) {
  if (max_age_sec == 0) return 0;
  uint64_t now =
      now_sec > 0 ? now_sec : static_cast<uint64_t>(std::time(nullptr));
  std::vector<std::string> tombstones;
  size_t evicted_count = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = entries_.begin(); it != entries_.end();) {
      const std::string k = it->first;
      const EntryMeta &e = it->second;
      if (pinned_.count(k) == 0 && e.last_access_sec > 0 &&
          now >= e.last_access_sec &&
          (now - e.last_access_sec) >= max_age_sec) {
        std::string full_link = std::move(it->second.full_link_path);
        auto comp_copy = std::move(it->second.comp_blocks);
        if (total_present_bytes_ >= e.present_bytes) {
          total_present_bytes_ -= e.present_bytes;
        } else {
          total_present_bytes_ = 0;
        }
        if (!e.item_id.empty()) {
          auto iit = item_to_keys_.find(e.item_id);
          if (iit != item_to_keys_.end()) {
            iit->second.erase(k);
            if (iit->second.empty()) item_to_keys_.erase(iit);
          }
        }
        persisted_gen_.erase(k);
        data_synced_gen_.erase(k);
        dirty_meta_keys_.erase(k);
        erase_pooled_fd_locked(k);
        erase_entry_lru_locked(it->second);
        it = entries_.erase(it);
        tombstone_entry_files_locked(k, full_link, &tombstones, &comp_copy);
        evicted_count++;
      } else {
        ++it;
      }
    }
  }
  unlink_tombstones(tombstones);
  if (evicted_count > 0) {
    DECLARE_METRIC_VALUE(cd_read_cache_ttl_evict, Metric::kInternalMetrics, 0,
                         0, evicted_count);
  }
  return evicted_count;
}

bool SparseReadCache::try_begin_prefetch(const std::string &raw_key,
                                         uint64_t file_size,
                                         uint64_t block_idx) {
  if (raw_key.empty() || file_size == 0) return false;
  const std::string key = scope_key(raw_key);
  uint64_t blk_offset = block_idx * block_size_;
  if (blk_offset >= file_size) return false;
  uint64_t blk_len = std::min<uint64_t>(block_size_, file_size - blk_offset);
  std::string token = key + ":" + std::to_string(block_idx);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it != entries_.end() && it->second.file_size == file_size &&
      range_covered(it->second, blk_offset, blk_len)) {
    return false;
  }
  return prefetching_.insert(std::move(token)).second;
}

bool SparseReadCache::is_block_inflight(const std::string &raw_key,
                                        uint64_t block_idx) {
  const std::string key = scope_key(raw_key);
  std::string token = key + ":" + std::to_string(block_idx);
  std::lock_guard<std::mutex> lk(mu_);
  return prefetching_.count(token) != 0;
}

void SparseReadCache::wait_for_blocks(const std::string &raw_key,
                                      uint64_t start_blk, uint64_t end_blk,
                                      uint64_t max_wait_ms) {
  if (raw_key.empty() || max_wait_ms == 0) return;
  const std::string key = scope_key(raw_key);
  uint64_t deadline_us = rc_steady_now_us() + max_wait_ms * 1000ULL;
  while (true) {
    bool any_inflight = false;
    {
      std::unique_lock<std::mutex> lk(mu_);
      for (uint64_t b = start_blk; b <= end_blk; b++) {
        if (prefetching_.count(key + ":" + std::to_string(b)) != 0) {
          any_inflight = true;
          break;
        }
      }
      if (!any_inflight) return;
      uint64_t now = rc_steady_now_us();
      if (now >= deadline_us) return;
      if (photon::CURRENT == nullptr) {
        uint64_t rem_us = deadline_us - now;
        prefetch_cv_.wait_for(
            lk, std::chrono::microseconds(std::min<uint64_t>(rem_us, 50000)));
        continue;
      }
    }
    if (rc_steady_now_us() >= deadline_us) return;
    sleep_us(1000);
  }
}

void SparseReadCache::end_prefetch(const std::string &raw_key,
                                   uint64_t block_idx) {
  const std::string key = scope_key(raw_key);
  std::string token = key + ":" + std::to_string(block_idx);
  {
    std::lock_guard<std::mutex> lk(mu_);
    prefetching_.erase(token);
  }
  prefetch_cv_.notify_all();
}

void SparseReadCache::clear() {
  clear_spill();
  std::vector<std::string> tombstones;
  {
    std::lock_guard<std::mutex> lk(mu_);
    clear_gen_++;
    for (const auto &[k, e] : entries_) {
      tombstone_entry_files_locked(k, e.full_link_path, &tombstones,
                                   &e.comp_blocks);
    }
    for (const auto &[iid, cnt] : pinned_items_) {
      if (cnt > 0) invalidate_gen_[iid]++;
    }
    entry_lru_.clear();
    entries_.clear();
    persisted_gen_.clear();
    data_synced_gen_.clear();
    dirty_meta_keys_.clear();
    fd_lru_.clear();
    open_read_fds_.clear();
    item_to_keys_.clear();
    total_present_bytes_ = 0;
  }
  unlink_tombstones(tombstones);
}

bool SparseReadCache::pin_footer(const std::string &raw_key) {
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it == entries_.end()) return false;
  it->second.footer_pinned = true;
  touch_entry_lru_locked(it->second);
  return true;
}

bool SparseReadCache::is_footer_pinned(const std::string &raw_key) {
  const std::string key = scope_key(raw_key);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  return it != entries_.end() && it->second.footer_pinned;
}

bool SparseReadCache::enable_otmpfile_spill(uint64_t max_spill_bytes) {
  std::lock_guard<std::mutex> lk(spill_mu_);
  if (spill_fd_ >= 0) return true;
  if (dir_.empty() || block_size_ == 0) return false;

  int fd = -1;
#ifdef O_TMPFILE
  fd = ::open(dir_.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
#endif
  if (fd < 0) {
    std::string fallback =
        dir_ + "/.otmp_spill_" + std::to_string(::getpid()) + "_" +
        std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());
    fd = ::open(fallback.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) {
      ::unlink(fallback.c_str());
    }
  }
  if (fd < 0) return false;

  uint64_t budget = max_spill_bytes;
  if (budget == 0) {
    uint64_t base = (max_bytes_ > 0) ? (max_bytes_ / 4) : (64ULL * 1024 * 1024);
    budget = std::min<uint64_t>(base, 256ULL * 1024 * 1024);
  }
  uint32_t slots = static_cast<uint32_t>(
      std::clamp<uint64_t>(budget / block_size_, 16, 4096));
  spill_fd_ = fd;
  spill_slots_ = slots;
  spill_cursor_ = 0;
  spill_ring_.assign(slots, SpillSlot{});
  spill_map_.clear();
  LOG_INFO("read cache O_TMPFILE anonymous prefetch spill enabled (dir=`, slots=`, block_size=`)",
           dir_, spill_slots_, block_size_);
  return true;
}

bool SparseReadCache::write_prefetch_spill_block(const std::string &raw_key,
                                                 uint64_t file_size,
                                                 uint64_t block_idx,
                                                 const void *data, size_t len,
                                                 const std::string &item_id) {
  if (spill_fd_ < 0 || !data || len == 0 || len > block_size_) return false;
  const std::string key = scope_key(raw_key);
  const std::string tag = key + "#" + std::to_string(block_idx);

  // P64 (G63-P0-11): Capture clear/key/item invalidation generations before
  // spilling so concurrent invalidate_key/invalidate_item/clear cannot be
  // overwritten with stale pre-overwrite bytes.
  uint64_t start_clear_gen = 0;
  uint64_t start_key_gen = 0;
  uint64_t start_item_gen = 0;
  {
    std::lock_guard<std::mutex> mlk(mu_);
    start_clear_gen = clear_gen_;
    start_key_gen = get_key_invalidate_gen_locked(key);
    start_item_gen = get_invalidate_gen_locked(item_id);
  }
  const uint32_t block_crc = static_cast<uint32_t>(
      ::crc32(0L, static_cast<const Bytef *>(data), static_cast<uInt>(len)));

  uint32_t slot_idx = 0;
  uint64_t my_gen = 0;
  uint64_t start_spill_inval_gen = 0;
  int fd = -1;
  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    if (spill_fd_ < 0 || spill_slots_ == 0) return false;
    fd = spill_fd_;
    start_spill_inval_gen = spill_inval_gen_;
    auto existing = spill_map_.find(tag);
    if (existing != spill_map_.end()) {
      slot_idx = existing->second.slot;
    } else {
      slot_idx = static_cast<uint32_t>(spill_cursor_++ % spill_slots_);
      auto &old_slot = spill_ring_[slot_idx];
      if (!old_slot.tag.empty()) {
        auto mit = spill_map_.find(old_slot.tag);
        if (mit != spill_map_.end() && mit->second.slot == slot_idx) {
          spill_map_.erase(mit);
        }
      }
    }
    auto &slot = spill_ring_[slot_idx];
    slot.gen++;
    my_gen = slot.gen;
    slot.tag.clear();
    slot.key.clear();
    slot.item_id.clear();
    slot.file_size = 0;
    slot.valid_len = 0;
    slot.crc32 = 0;
  }

  const off_t file_off =
      static_cast<off_t>(static_cast<uint64_t>(slot_idx) * block_size_);
  size_t done = 0;
  const uint8_t *src = static_cast<const uint8_t *>(data);
  while (done < len) {
    ssize_t n =
        ::pwrite(fd, src + done, len - done, file_off + static_cast<off_t>(done));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    done += static_cast<size_t>(n);
  }

  {
    std::lock_guard<std::mutex> mlk(mu_);
    if (clear_gen_ != start_clear_gen ||
        get_key_invalidate_gen_locked(key) != start_key_gen ||
        get_invalidate_gen_locked(item_id) != start_item_gen) {
      return false;
    }
  }

  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    if (spill_fd_ != fd || slot_idx >= spill_ring_.size() ||
        spill_inval_gen_ != start_spill_inval_gen) {
      return false;
    }
    auto &slot = spill_ring_[slot_idx];
    if (slot.gen != my_gen) return false;
    slot.tag = tag;
    slot.key = key;
    slot.item_id = item_id;
    slot.file_size = file_size;
    slot.valid_len = static_cast<uint32_t>(len);
    slot.crc32 = block_crc;
    spill_map_[tag] = SpillLoc{slot_idx, my_gen, file_size,
                               static_cast<uint32_t>(len), block_crc};
  }
  otmpfile_spill_writes_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

ssize_t SparseReadCache::read_from_spill_to_iov(const std::string &scoped_key,
                                                uint64_t file_size,
                                                uint64_t offset,
                                                const struct iovec *iov,
                                                int iovcnt) {
  if (spill_fd_ < 0 || block_size_ == 0) return -ENOENT;
  uint64_t total_len = 0;
  for (int i = 0; i < iovcnt; ++i) total_len += iov[i].iov_len;
  if (total_len == 0) return 0;
  if (offset >= file_size || total_len > file_size - offset) return -ENOENT;

  const uint64_t fb = offset / block_size_;
  const uint64_t lb = (offset + total_len - 1) / block_size_;
  struct PlannedRead {
    uint32_t slot;
    uint64_t gen;
    uint64_t in_blk_off;
    uint64_t take;
  };
  std::vector<PlannedRead> plan;
  plan.reserve(static_cast<size_t>(lb - fb + 1));
  int fd = -1;
  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    if (spill_fd_ < 0 || spill_map_.empty()) return -ENOENT;
    fd = spill_fd_;
    uint64_t pos = offset;
    uint64_t rem = total_len;
    for (uint64_t b = fb; b <= lb; ++b) {
      std::string tag = scoped_key + "#" + std::to_string(b);
      auto it = spill_map_.find(tag);
      if (it == spill_map_.end() || it->second.file_size != file_size) {
        return -ENOENT;
      }
      uint64_t b_start = b * block_size_;
      uint64_t in_off = pos - b_start;
      uint64_t b_end = std::min<uint64_t>(file_size, b_start + block_size_);
      uint64_t need = std::min<uint64_t>(rem, b_end - pos);
      if (in_off + need > it->second.valid_len) return -ENOENT;
      plan.push_back({it->second.slot, it->second.gen, in_off, need});
      pos += need;
      rem -= need;
    }
  }

  std::vector<uint8_t> tmp_buf;
  int iov_idx = 0;
  size_t iov_off = 0;
  for (const auto &pr : plan) {
    tmp_buf.resize(static_cast<size_t>(pr.take));
    const off_t foff = static_cast<off_t>(
        static_cast<uint64_t>(pr.slot) * block_size_ + pr.in_blk_off);
    size_t got = 0;
    while (got < pr.take) {
      ssize_t n =
          ::pread(fd, tmp_buf.data() + got, pr.take - got,
                  foff + static_cast<off_t>(got));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return -ENOENT;
      got += static_cast<size_t>(n);
    }
    size_t off = 0;
    while (off < pr.take && iov_idx < iovcnt) {
      size_t avail = iov[iov_idx].iov_len - iov_off;
      size_t cp = std::min<size_t>(avail, pr.take - off);
      if (cp > 0) {
        std::memcpy(static_cast<char *>(iov[iov_idx].iov_base) + iov_off,
                    tmp_buf.data() + off, cp);
        iov_off += cp;
        off += cp;
      }
      if (iov_off == iov[iov_idx].iov_len) {
        iov_idx++;
        iov_off = 0;
      }
    }
  }

  // Re-verify slot generations to rule out concurrent ring wraparound.
  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    for (const auto &pr : plan) {
      if (pr.slot >= spill_ring_.size() || spill_ring_[pr.slot].gen != pr.gen) {
        return -ENOENT;
      }
    }
  }
  otmpfile_spill_hits_.fetch_add(1, std::memory_order_relaxed);
  return static_cast<ssize_t>(total_len);
}

bool SparseReadCache::read_idle_prefetch_block(const std::string &path,
                                               uint64_t offset,
                                               std::string *data_out) {
  if (!data_out || !otmpfile_spill_active() || block_size_ == 0) return false;
  const std::string key = scope_key(path);
  const std::string tag = key + "#" + std::to_string(offset / block_size_);
  uint32_t slot_idx = 0;
  uint64_t my_gen = 0;
  uint32_t valid_len = 0;
  uint32_t expected_crc = 0;
  int fd = -1;
  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    if (spill_fd_ < 0 || spill_map_.empty()) return false;
    auto it = spill_map_.find(tag);
    if (it == spill_map_.end() || it->second.valid_len == 0) return false;
    fd = spill_fd_;
    slot_idx = it->second.slot;
    my_gen = it->second.gen;
    valid_len = it->second.valid_len;
    expected_crc = it->second.crc32;
  }
  std::string buf(valid_len, '\0');
  const off_t foff =
      static_cast<off_t>(static_cast<uint64_t>(slot_idx) * block_size_);
  size_t got = 0;
  while (got < valid_len) {
    ssize_t n = ::pread(fd, buf.data() + got, valid_len - got,
                        foff + static_cast<off_t>(got));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  {
    std::lock_guard<std::mutex> lk(spill_mu_);
    if (slot_idx >= spill_ring_.size() || spill_ring_[slot_idx].gen != my_gen) {
      return false;
    }
  }
  // P64 (G63-P1-09): Verify block-level CRC32 integrity on spill read.
  const uint32_t actual_crc = static_cast<uint32_t>(::crc32(
      0L, reinterpret_cast<const Bytef *>(buf.data()),
      static_cast<uInt>(valid_len)));
  if (actual_crc != expected_crc) {
    invalidate_spill_block(path, offset / block_size_);
    return false;
  }
  otmpfile_spill_hits_.fetch_add(1, std::memory_order_relaxed);
  *data_out = std::move(buf);
  return true;
}

void SparseReadCache::invalidate_spill_block(const std::string &raw_key,
                                             uint64_t block_idx) {
  const std::string key = scope_key(raw_key);
  const std::string tag = key + "#" + std::to_string(block_idx);
  std::lock_guard<std::mutex> lk(spill_mu_);
  spill_inval_gen_++;
  auto it = spill_map_.find(tag);
  if (it == spill_map_.end()) return;
  const uint32_t sidx = it->second.slot;
  spill_map_.erase(it);
  if (sidx < spill_ring_.size() && spill_ring_[sidx].tag == tag) {
    auto &slot = spill_ring_[sidx];
    slot.gen++;
    slot.tag.clear();
    slot.key.clear();
    slot.item_id.clear();
    slot.valid_len = 0;
    slot.crc32 = 0;
  }
}

void SparseReadCache::invalidate_spill_key(const std::string &scoped_key) {
  std::lock_guard<std::mutex> lk(spill_mu_);
  spill_inval_gen_++;
  if (spill_map_.empty()) return;
  for (auto &slot : spill_ring_) {
    if (slot.key == scoped_key) {
      spill_map_.erase(slot.tag);
      slot.gen++;
      slot.tag.clear();
      slot.key.clear();
      slot.item_id.clear();
      slot.valid_len = 0;
      slot.crc32 = 0;
    }
  }
}

void SparseReadCache::invalidate_spill_item(const std::string &item_id) {
  if (item_id.empty()) return;
  std::lock_guard<std::mutex> lk(spill_mu_);
  spill_inval_gen_++;
  if (spill_map_.empty()) return;
  for (auto &slot : spill_ring_) {
    if (slot.item_id == item_id) {
      spill_map_.erase(slot.tag);
      slot.gen++;
      slot.tag.clear();
      slot.key.clear();
      slot.item_id.clear();
      slot.valid_len = 0;
      slot.crc32 = 0;
    }
  }
}

void SparseReadCache::clear_spill() {
  std::lock_guard<std::mutex> lk(spill_mu_);
  spill_inval_gen_++;
  for (auto &slot : spill_ring_) {
    slot.gen++;
    slot.tag.clear();
    slot.key.clear();
    slot.item_id.clear();
    slot.valid_len = 0;
    slot.crc32 = 0;
  }
  spill_map_.clear();
}

size_t SparseReadCache::otmpfile_spill_cached_blocks() {
  std::lock_guard<std::mutex> lk(spill_mu_);
  return spill_map_.size();
}

uint64_t SparseReadCache::total_present_bytes() {
  std::lock_guard<std::mutex> lk(mu_);
  return total_present_bytes_;
}

size_t SparseReadCache::entry_count() {
  std::lock_guard<std::mutex> lk(mu_);
  return entries_.size();
}

int SparseReadCache::query_allocated_extents(
    const std::string &raw_key, std::vector<ExtentSpan> *extents_out) {
  if (!extents_out || raw_key.empty()) return -EINVAL;
  extents_out->clear();
  const std::string key = scope_key(raw_key);
  std::string spath;
  uint64_t fsize = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it == entries_.end()) return -ENOENT;
    spath = sparse_path(key);
    fsize = it->second.file_size;
  }
  int fd = ::open(spath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -errno;

  // Attempt native Linux FS_IOC_FIEMAP first.
  constexpr uint32_t kBatchExtents = 64;
  std::vector<uint8_t> buf(sizeof(struct fiemap) +
                           kBatchExtents * sizeof(struct fiemap_extent));
  uint64_t cur = 0;
  bool fiemap_ok = true;
  while (cur < fsize) {
    std::memset(buf.data(), 0, buf.size());
    auto *fm = reinterpret_cast<struct fiemap *>(buf.data());
    fm->fm_start = cur;
    fm->fm_length = fsize - cur;
    fm->fm_flags = FIEMAP_FLAG_SYNC;
    fm->fm_extent_count = kBatchExtents;
    if (::ioctl(fd, FS_IOC_FIEMAP, fm) != 0) {
      if (errno == EOPNOTSUPP || errno == ENOTTY || errno == EINVAL) {
        fiemap_ok = false;
        break;
      }
      int err = -errno;
      ::close(fd);
      return err;
    }
    if (fm->fm_mapped_extents == 0) break;
    bool hit_last = false;
    for (uint32_t i = 0; i < fm->fm_mapped_extents; ++i) {
      const auto &ex = fm->fm_extents[i];
      if (ex.fe_length > 0 &&
          (ex.fe_flags & FIEMAP_EXTENT_UNWRITTEN) == 0) {
        extents_out->push_back(
            ExtentSpan{ex.fe_logical, ex.fe_length, ex.fe_flags});
      }
      uint64_t next_cur = ex.fe_logical + ex.fe_length;
      if (next_cur > cur) cur = next_cur;
      if (ex.fe_flags & FIEMAP_EXTENT_LAST) hit_last = true;
    }
    if (hit_last || fm->fm_mapped_extents < kBatchExtents) break;
  }

  // Graceful SEEK_DATA / SEEK_HOLE fallback on filesystems lacking FIEMAP (e.g. tmpfs).
  if (!fiemap_ok) {
    extents_out->clear();
    off_t pos = 0;
    while (static_cast<uint64_t>(pos) < fsize) {
      off_t d = ::lseek(fd, pos, SEEK_DATA);
      if (d < 0) break;
      off_t h = ::lseek(fd, d, SEEK_HOLE);
      if (h < 0 || h <= d) break;
      uint64_t end = std::min<uint64_t>(static_cast<uint64_t>(h), fsize);
      if (end > static_cast<uint64_t>(d)) {
        extents_out->push_back(
            ExtentSpan{static_cast<uint64_t>(d),
                       end - static_cast<uint64_t>(d), 0});
      }
      pos = static_cast<off_t>(end);
    }
  }
  ::close(fd);
  return 0;
}

int SparseReadCache::punch_cold_block_range(const std::string &raw_key,
                                            uint64_t start_blk,
                                            uint64_t block_count,
                                            uint64_t *freed_bytes_out) {
  if (freed_bytes_out) *freed_bytes_out = 0;
  if (raw_key.empty() || block_count == 0) return -EINVAL;
  const std::string key = scope_key(raw_key);

  std::string spath;
  std::string full_link;
  uint64_t punch_off = 0;
  uint64_t punch_len = 0;
  uint64_t freed_bytes = 0;
  std::vector<std::string> lz4_unlinks;

  {
    std::lock_guard<std::mutex> lk(mu_);
    if (pinned_.count(key) != 0) return -EBUSY;
    auto it = entries_.find(key);
    if (it == entries_.end()) return -ENOENT;
    auto &e = it->second;
    if (e.block_size == 0 || e.file_size == 0) return -EINVAL;
    const uint64_t total_blks =
        (e.file_size + e.block_size - 1) / e.block_size;
    if (start_blk >= total_blks) return 0;
    const uint64_t end_blk = std::min<uint64_t>(total_blks,
                                                start_blk + block_count);
    const uint64_t old_present = e.present_bytes;
    for (uint64_t b = start_blk; b < end_blk; ++b) {
      size_t byte_i = static_cast<size_t>(b >> 3);
      uint8_t mask = static_cast<uint8_t>(1u << (b & 7u));
      if (byte_i < e.bitmap.size()) e.bitmap[byte_i] &= static_cast<uint8_t>(~mask);
      e.block_crcs.erase(b);
      auto cit = e.comp_blocks.find(b);
      if (cit != e.comp_blocks.end()) {
        lz4_unlinks.push_back(lz4_block_path(key, b));
        e.comp_blocks.erase(cit);
      }
    }
    e.present_bytes = compute_present_bytes(e);
    if (old_present > e.present_bytes) {
      freed_bytes = old_present - e.present_bytes;
      if (total_present_bytes_ >= freed_bytes) {
        total_present_bytes_ -= freed_bytes;
      } else {
        total_present_bytes_ = 0;
      }
    }
    e.verified = false;
    e.meta_gen++;
    if (!e.full_link_path.empty()) {
      full_link = std::move(e.full_link_path);
      e.full_link_path.clear();
    }
    punch_off = start_blk * e.block_size;
    uint64_t punch_end = std::min<uint64_t>(end_blk * e.block_size, e.file_size);
    punch_len = (punch_end > punch_off) ? (punch_end - punch_off) : 0;
    spath = sparse_path(key);
    dirty_meta_keys_.insert(key);
    schedule_async_meta_flush_locked();
  }

  if (!full_link.empty()) ::unlink(full_link.c_str());
  for (const auto &p : lz4_unlinks) ::unlink(p.c_str());

  if (punch_len > 0) {
    int fd = ::open(spath.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
#ifdef FALLOC_FL_PUNCH_HOLE
      (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        static_cast<off_t>(punch_off),
                        static_cast<off_t>(punch_len));
#endif
      ::close(fd);
    }
  }
  if (freed_bytes_out) *freed_bytes_out = freed_bytes;
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

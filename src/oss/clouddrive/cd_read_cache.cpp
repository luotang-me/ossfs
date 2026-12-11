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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <vector>

#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr char kMetaMagic[4] = {'C', 'D', 'R', 'C'};
constexpr uint32_t kMetaVersion = 1;
constexpr size_t kMaxMetaBytes = 8ULL * 1024 * 1024;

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
  if (::stat(path.c_str(), &st) != 0) return -errno;
  if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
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

std::string derive_read_cache_dir(const CloudDriveConfig &cfg,
                                  const std::string &base_temp_dir) {
  if (!cfg.read_cache_dir.empty()) return cfg.read_cache_dir;
  if (base_temp_dir.empty()) return {};

  std::string scope = std::string(provider_name(cfg.provider)) + "|" +
                      cfg.client_id + "|" + cfg.drive_id + "|" +
                      cfg.root_folder_id + "|" + cfg.api_base_url;
  if (!cfg.team_drive_id.empty()) scope += "|td:" + cfg.team_drive_id;
  if (!cfg.site_id.empty()) scope += "|site:" + cfg.site_id;
  if (!cfg.user_id.empty()) scope += "|user:" + cfg.user_id;
  std::string hash = sha256_hex(scope).substr(0, 16);
  std::string base = base_temp_dir;
  while (base.size() > 1 && base.back() == '/') base.pop_back();
  return base + "/.cd_read_cache/" + hash;
}

SparseReadCache::SparseReadCache(std::string dir, uint64_t max_bytes,
                                 uint64_t block_size, uint64_t min_free_bytes)
    : dir_(std::move(dir)),
      max_bytes_(max_bytes),
      block_size_(block_size > 0 ? block_size : 1024ULL * 1024),
      min_free_bytes_(min_free_bytes) {}

SparseReadCache::~SparseReadCache() {
  if (lock_fd_ >= 0) {
    ::close(lock_fd_);
    lock_fd_ = -1;
  }
}

std::string SparseReadCache::make_key(Provider provider,
                                      const std::string &effective_id,
                                      const std::string &version) {
  std::string raw = std::string(provider_name(provider)) + "|" + effective_id +
                    "|" + version;
  return sha256_hex(raw).substr(0, 32);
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
    uint64_t start = b * e.block_size;
    uint64_t end = std::min<uint64_t>(start + e.block_size, e.file_size);
    total += (end - start);
  }
  return total;
}

std::string SparseReadCache::serialize_meta(const EntryMeta &e) {
  std::string out;
  out.reserve(64 + e.item_id.size() + e.bitmap.size());
  out.append(kMetaMagic, 4);
  put_u32(&out, kMetaVersion);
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
  if (!read_u32(body, &ver) || ver != kMetaVersion) return false;

  EntryMeta e;
  e.key = key;
  if (!read_u64(body, &e.file_size) || !read_u64(body, &e.block_size) ||
      !read_u64(body, &e.last_access_sec) ||
      !read_u64(body, &e.present_bytes)) {
    return false;
  }
  if (e.file_size == 0 || e.block_size == 0) return false;

  uint32_t id_len = 0;
  if (!read_u32(body, &id_len) || body.size() < id_len + 4) return false;
  e.item_id.assign(body.data(), id_len);
  body.remove_prefix(id_len);

  uint32_t bm_len = 0;
  if (!read_u32(body, &bm_len) || body.size() != bm_len) return false;
  uint64_t nblocks = num_blocks_for(e.file_size, e.block_size);
  uint64_t expected_bm = (nblocks + 7) / 8;
  if (bm_len != expected_bm) return false;

  e.bitmap.assign(reinterpret_cast<const uint8_t *>(body.data()),
                  reinterpret_cast<const uint8_t *>(body.data()) + bm_len);
  e.present_bytes = compute_present_bytes(e);
  *out = std::move(e);
  return true;
}

int SparseReadCache::persist_meta_file(const EntryMeta &e, uint64_t tmp_seq) {
  std::lock_guard<std::mutex> persist_lk(meta_persist_mu_);
  // Guard against out-of-order concurrent meta persistence: if a newer bitmap
  // generation was already persisted (or entry was invalidated/evicted), skip
  // overwriting it with an older snapshot.
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(e.key);
    if (it == entries_.end()) return 0;
    auto pgit = persisted_gen_.find(e.key);
    if (pgit != persisted_gen_.end() && pgit->second >= e.meta_gen) {
      return 0;
    }
  }

  std::string payload = serialize_meta(e);
  std::string target = meta_path(e.key);
  std::string tmp = target + ".tmp." + std::to_string(::getpid()) + "." +
                    std::to_string(tmp_seq);
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  int r = write_all_fd(fd, payload.data(), payload.size());
  if (r == 0 && ::fsync(fd) != 0) r = -errno;
  ::close(fd);
  if (r < 0) {
    ::unlink(tmp.c_str());
    return r;
  }
  if (::rename(tmp.c_str(), target.c_str()) != 0) {
    int err = -errno;
    ::unlink(tmp.c_str());
    return err;
  }
  fsync_dir(dir_);
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto &pg = persisted_gen_[e.key];
    if (e.meta_gen > pg) pg = e.meta_gen;
  }
  return 0;
}

bool SparseReadCache::has_sufficient_free_space(uint64_t needed_bytes) const {
  if (min_free_bytes_ == 0) return true;
  struct statvfs sv {};
  if (::statvfs(dir_.c_str(), &sv) != 0) return true;
  uint64_t block = sv.f_frsize > 0 ? sv.f_frsize : sv.f_bsize;
  if (block == 0) return true;
  uint64_t avail = static_cast<uint64_t>(sv.f_bavail) * block;
  if (avail < min_free_bytes_ || avail - min_free_bytes_ < needed_bytes) {
    return false;
  }
  return true;
}

bool SparseReadCache::evict_one_lru_victim(const std::string &exclude_key) {
  std::string victim;
  {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t oldest_ts = UINT64_MAX;
    for (const auto &[k, e] : entries_) {
      if (k == exclude_key) continue;
      if (pinned_.count(k) != 0) continue;
      if (e.last_access_sec < oldest_ts ||
          (e.last_access_sec == oldest_ts && (victim.empty() || k < victim))) {
        oldest_ts = e.last_access_sec;
        victim = k;
      }
    }
    if (victim.empty()) return false;
    auto it = entries_.find(victim);
    if (it != entries_.end()) {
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
      entries_.erase(it);
      persisted_gen_.erase(victim);
    }
  }
  remove_entry_files(victim);
  return true;
}

void SparseReadCache::remove_entry_files(const std::string &key) {
  ::unlink(meta_path(key).c_str());
  ::unlink(sparse_path(key).c_str());
}

void SparseReadCache::collect_lru_victims_locked(
    const std::string &exclude_key, std::vector<std::string> *victims) {
  if (max_bytes_ == 0 || total_present_bytes_ <= max_bytes_) return;

  std::vector<std::pair<uint64_t, std::string>> order;
  order.reserve(entries_.size());
  for (const auto &[k, e] : entries_) {
    if (k == exclude_key) continue;
    if (pinned_.count(k) != 0) continue;
    order.emplace_back(e.last_access_sec, k);
  }
  std::sort(order.begin(), order.end(), [](const auto &a, const auto &b) {
    return a.first < b.first || (a.first == b.first && a.second < b.second);
  });

  for (const auto &[ts, k] : order) {
    if (total_present_bytes_ <= max_bytes_) break;
    auto it = entries_.find(k);
    if (it == entries_.end()) continue;
    if (total_present_bytes_ >= it->second.present_bytes) {
      total_present_bytes_ -= it->second.present_bytes;
    } else {
      total_present_bytes_ = 0;
    }
    if (!it->second.item_id.empty()) {
      auto iit = item_to_keys_.find(it->second.item_id);
      if (iit != item_to_keys_.end()) {
        iit->second.erase(k);
        if (iit->second.empty()) item_to_keys_.erase(iit);
      }
    }
    entries_.erase(it);
    persisted_gen_.erase(k);
    victims->push_back(k);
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

  // Acquire a cross-process advisory record lock so two separate mount
  // processes cannot simultaneously mutate the same read-cache directory.
  if (lock_fd_ < 0) {
    std::string lock_path = dir_ + "/.ossfs2_read_cache.lock";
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
  while (struct dirent *de = ::readdir(dp)) {
    std::string name(de->d_name);
    if (name == "." || name == "..") continue;
    if (name.find(".tmp.") != std::string::npos) {
      ::unlink((dir_ + "/" + name).c_str());
      continue;
    }
    if (ends_with(name, ".meta")) {
      meta_files.push_back(std::move(name));
    } else if (ends_with(name, ".sparse")) {
      sparse_files.push_back(std::move(name));
    }
  }
  ::closedir(dp);

  std::vector<std::string> bad_keys;
  std::vector<std::string> victims;
  std::unordered_set<std::string> live_keys;
  {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.clear();
    persisted_gen_.clear();
    item_to_keys_.clear();
    pinned_.clear();
    invalidate_gen_.clear();
    total_present_bytes_ = 0;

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
      total_present_bytes_ += meta.present_bytes;
      if (!meta.item_id.empty()) {
        item_to_keys_[meta.item_id].insert(key);
      }
      live_keys.insert(key);
      entries_[key] = std::move(meta);
    }
    collect_lru_victims_locked("", &victims);
  }

  for (const auto &k : bad_keys) remove_entry_files(k);
  for (const auto &k : victims) {
    live_keys.erase(k);
    remove_entry_files(k);
  }
  for (const auto &sf : sparse_files) {
    std::string key = sf.substr(0, sf.size() - 7);
    if (live_keys.count(key) == 0) {
      ::unlink((dir_ + "/" + sf).c_str());
    }
  }

  if (!live_keys.empty()) {
    LOG_INFO("loaded ` sparse read-cache entries (` bytes) from `",
             live_keys.size(), total_present_bytes(), dir_);
  }
  return 0;
}

bool SparseReadCache::has_range(const std::string &key, uint64_t file_size,
                                uint64_t offset, uint64_t len) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(key);
  if (it == entries_.end() || it->second.file_size != file_size) return false;
  return range_covered(it->second, offset, len);
}

int SparseReadCache::open_for_read_locked(const std::string &key,
                                          uint64_t file_size, uint64_t offset,
                                          uint64_t len) {
  auto it = entries_.find(key);
  if (it == entries_.end() || it->second.file_size != file_size) return -ENOENT;
  if (!range_covered(it->second, offset, len)) return -ENOENT;
  int fd = ::open(sparse_path(key).c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -ENOENT;
  it->second.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
  return fd;
}

ssize_t SparseReadCache::read_to_iov(const std::string &key, uint64_t file_size,
                                     uint64_t offset, const struct iovec *iov,
                                     int iovcnt) {
  uint64_t total_len = 0;
  for (int i = 0; i < iovcnt; i++) total_len += iov[i].iov_len;
  if (total_len == 0) return 0;

  int fd = -1;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = open_for_read_locked(key, file_size, offset, total_len);
  }
  if (fd < 0) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0, 1);
    return -ENOENT;
  }

  uint64_t pos = offset;
  ssize_t copied = 0;
  for (int i = 0; i < iovcnt; i++) {
    char *dst = static_cast<char *>(iov[i].iov_base);
    size_t want = iov[i].iov_len;
    size_t done = 0;
    while (done < want) {
      ssize_t n =
          ::pread(fd, dst + done, want - done, static_cast<off_t>(pos + done));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        ::close(fd);
        misses_.fetch_add(1, std::memory_order_relaxed);
        DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0,
                             1);
        return -ENOENT;
      }
      done += static_cast<size_t>(n);
    }
    pos += done;
    copied += static_cast<ssize_t>(done);
  }
  ::close(fd);
  hits_.fetch_add(1, std::memory_order_relaxed);
  DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0,
                       static_cast<uint64_t>(copied), 1);
  return copied;
}

ssize_t SparseReadCache::read_to_fd(const std::string &key, uint64_t file_size,
                                    int dst_fd, off_t fd_offset,
                                    uint64_t obj_offset, size_t count) {
  if (count == 0) return 0;

  int fd = -1;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = open_for_read_locked(key, file_size, obj_offset, count);
  }
  if (fd < 0) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0, 1);
    return -ENOENT;
  }

  std::vector<char> buf(std::min<size_t>(count, 256 * 1024));
  uint64_t done = 0;
  while (done < count) {
    size_t step = std::min<uint64_t>(buf.size(), count - done);
    ssize_t n =
        ::pread(fd, buf.data(), step, static_cast<off_t>(obj_offset + done));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      ::close(fd);
      misses_.fetch_add(1, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_read_cache_miss, Metric::kInternalMetrics, 0, 0,
                           1);
      return -ENOENT;
    }
    int wr = pwrite_all_fd(dst_fd, buf.data(), static_cast<size_t>(n),
                           fd_offset + static_cast<off_t>(done));
    if (wr < 0) {
      ::close(fd);
      return wr;
    }
    done += static_cast<uint64_t>(n);
  }
  ::close(fd);
  hits_.fetch_add(1, std::memory_order_relaxed);
  DECLARE_METRIC_VALUE(cd_read_cache_hit, Metric::kInternalMetrics, 0, done, 1);
  return static_cast<ssize_t>(done);
}

int SparseReadCache::write_aligned_blocks(const std::string &key,
                                          const std::string &item_id,
                                          uint64_t file_size,
                                          uint64_t aligned_offset,
                                          const void *data, size_t len) {
  if (key.empty() || file_size == 0 || len == 0) return 0;
  if (aligned_offset >= file_size || len > file_size - aligned_offset) {
    return -EINVAL;
  }
  if ((aligned_offset % block_size_) != 0) return -EINVAL;
  if ((len % block_size_) != 0 && aligned_offset + len != file_size) {
    return -EINVAL;
  }
  if (max_bytes_ > 0 && len > max_bytes_) return 0;

  uint64_t start_gen = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    pinned_[key]++;
    start_gen = invalidate_gen_[item_id];
  }
  auto unpin = [&]() {
    std::lock_guard<std::mutex> lk(mu_);
    auto pit = pinned_.find(key);
    if (pit != pinned_.end()) {
      if (pit->second <= 1) {
        pinned_.erase(pit);
      } else {
        pit->second--;
      }
    }
  };

  // Enforce local disk free-space watermark before allocating sparse blocks,
  // evicting unpinned LRU entries if space is tight.
  while (!has_sufficient_free_space(len)) {
    if (!evict_one_lru_victim(key)) {
      LOG_WARN("cloud drive read cache dir ` below free-space watermark (` B); skipping cache fill",
               dir_, min_free_bytes_);
      unpin();
      return -ENOSPC;
    }
  }

  std::string spath = sparse_path(key);
  int fd = ::open(spath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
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
  for (int attempt = 0; attempt < 4; attempt++) {
    wr = pwrite_all_fd(fd, data, len, static_cast<off_t>(aligned_offset));
    if (wr == 0) break;
    if ((wr == -ENOSPC || wr == -EDQUOT) && evict_one_lru_victim(key)) {
      continue;
    }
    break;
  }
  // Ensure block payload hits storage BEFORE .meta claims the block is valid,
  // preventing silent zero-filled reads after a power loss.
  if (wr == 0 && ::fdatasync(fd) != 0) {
    wr = -errno;
  }
  ::close(fd);
  if (wr < 0) {
    unpin();
    return wr;
  }

  EntryMeta meta_snapshot;
  uint64_t tmp_seq = 0;
  std::vector<std::string> victims;
  bool cancelled = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto pit = pinned_.find(key);
    if (pit != pinned_.end()) {
      if (pit->second <= 1) {
        pinned_.erase(pit);
      } else {
        pit->second--;
      }
    }
    if (invalidate_gen_[item_id] != start_gen) {
      cancelled = true;
    } else {
      auto &e = entries_[key];
      if (e.key.empty() || e.file_size != file_size ||
          e.block_size != block_size_) {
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
      }
      e.present_bytes = compute_present_bytes(e);
      e.last_access_sec = static_cast<uint64_t>(std::time(nullptr));
      e.meta_gen++;
      total_present_bytes_ = total_present_bytes_ - old_present + e.present_bytes;
      meta_snapshot = e;
      tmp_seq = ++seq_;
      collect_lru_victims_locked(key, &victims);
    }
  }

  if (cancelled) {
    remove_entry_files(key);
    return 0;
  }
  int mr = persist_meta_file(meta_snapshot, tmp_seq);
  for (const auto &vk : victims) {
    remove_entry_files(vk);
  }
  return mr;
}

void SparseReadCache::invalidate_item(const std::string &item_id) {
  if (item_id.empty()) return;
  std::vector<std::string> keys_to_remove;
  {
    std::lock_guard<std::mutex> lk(mu_);
    invalidate_gen_[item_id]++;
    auto iit = item_to_keys_.find(item_id);
    if (iit == item_to_keys_.end()) return;
    for (const auto &k : iit->second) {
      auto eit = entries_.find(k);
      if (eit != entries_.end()) {
        if (total_present_bytes_ >= eit->second.present_bytes) {
          total_present_bytes_ -= eit->second.present_bytes;
        } else {
          total_present_bytes_ = 0;
        }
        entries_.erase(eit);
        persisted_gen_.erase(k);
      }
      keys_to_remove.push_back(k);
    }
    item_to_keys_.erase(iit);
  }
  for (const auto &k : keys_to_remove) {
    remove_entry_files(k);
  }
}

size_t SparseReadCache::evict_expired(uint64_t max_age_sec, uint64_t now_sec) {
  if (max_age_sec == 0) return 0;
  uint64_t now =
      now_sec > 0 ? now_sec : static_cast<uint64_t>(std::time(nullptr));
  std::vector<std::string> victims;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = entries_.begin(); it != entries_.end();) {
      const std::string &k = it->first;
      const EntryMeta &e = it->second;
      if (pinned_.count(k) == 0 && e.last_access_sec > 0 &&
          now >= e.last_access_sec &&
          (now - e.last_access_sec) >= max_age_sec) {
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
        victims.push_back(k);
        it = entries_.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (const auto &k : victims) {
    remove_entry_files(k);
  }
  if (!victims.empty()) {
    DECLARE_METRIC_VALUE(cd_read_cache_ttl_evict, Metric::kInternalMetrics, 0,
                         0, victims.size());
  }
  return victims.size();
}

bool SparseReadCache::try_begin_prefetch(const std::string &key,
                                         uint64_t file_size,
                                         uint64_t block_idx) {
  if (key.empty() || file_size == 0) return false;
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

void SparseReadCache::end_prefetch(const std::string &key, uint64_t block_idx) {
  std::string token = key + ":" + std::to_string(block_idx);
  std::lock_guard<std::mutex> lk(mu_);
  prefetching_.erase(token);
}

void SparseReadCache::clear() {
  std::vector<std::string> keys;
  {
    std::lock_guard<std::mutex> lk(mu_);
    keys.reserve(entries_.size());
    for (const auto &[k, e] : entries_) {
      keys.push_back(k);
      if (!e.item_id.empty()) invalidate_gen_[e.item_id]++;
    }
    entries_.clear();
    item_to_keys_.clear();
    total_present_bytes_ = 0;
  }
  for (const auto &k : keys) {
    remove_entry_files(k);
  }
}

uint64_t SparseReadCache::total_present_bytes() {
  std::lock_guard<std::mutex> lk(mu_);
  return total_present_bytes_;
}

size_t SparseReadCache::entry_count() {
  std::lock_guard<std::mutex> lk(mu_);
  return entries_.size();
}

}  // namespace clouddrive
}  // namespace OssFileSystem

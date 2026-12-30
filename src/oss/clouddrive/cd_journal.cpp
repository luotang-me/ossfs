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

#include "cd_journal.h"
#include "cd_http.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>

#include "cd_json.h"
#include "cd_read_cache.h"
#include "common/disk_probe.h"
#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr size_t kCopyBufSize = 256 * 1024;
constexpr size_t kMaxMetaFileSize = 1024 * 1024;

std::string to_hex(const unsigned char *data, size_t len) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (size_t i = 0; i < len; i++) {
    out[2 * i] = kHex[data[i] >> 4];
    out[2 * i + 1] = kHex[data[i] & 0xf];
  }
  return out;
}

bool is_fast_fingerprint(std::string_view s) {
  return s.size() >= 5 && s.compare(0, 5, "fast:") == 0;
}

int compute_file_sha256(const std::string &path, uint64_t size,
                        std::string *hex_out) {
  int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -errno;
  int r = compute_fd_sha256(fd, size, hex_out);
  ::close(fd);
  return r;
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
    LOG_ERROR("refusing journal dir ` owned by uid ` (expected `)", path,
              st.st_uid, euid);
    return -EACCES;
  }
  if ((st.st_mode & 0022) != 0) {
    if (st.st_uid != euid) {
      LOG_ERROR("refusing group/world-writable journal dir ` owned by uid `",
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

int open_exclusive_temp_file(const std::string &base_prefix, int extra_flags,
                             std::string *chosen_path_out) {
  static std::atomic<uint64_t> s_nonce{0};
  const int flags = extra_flags | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
  for (int attempt = 0; attempt < 64; ++attempt) {
    uint64_t n = s_nonce.fetch_add(1, std::memory_order_relaxed);
    std::string candidate = base_prefix + "." + std::to_string(n);
    int fd = ::open(candidate.c_str(), flags, 0600);
    if (fd >= 0) {
      if (chosen_path_out) *chosen_path_out = std::move(candidate);
      return fd;
    }
    if (errno == EEXIST) continue;
    return -errno;
  }
  return -EEXIST;
}

int write_file_atomic(const std::string &dir, const std::string &target_path,
                      const std::string &content, uint64_t tmp_seq) {
  std::string tmp_base = target_path + ".tmp." + std::to_string(getpid()) + "." +
                         std::to_string(tmp_seq);
  std::string tmp;
  int fd = open_exclusive_temp_file(tmp_base, O_WRONLY, &tmp);
  if (fd < 0) return fd;
  int r = write_all_fd(fd, content.data(), content.size());
  if (r == 0 && ::fsync(fd) != 0) r = -errno;
  if (::close(fd) != 0 && r == 0) r = -errno;
  if (r < 0) {
    ::unlink(tmp.c_str());
    return r;
  }
  if (::rename(tmp.c_str(), target_path.c_str()) != 0) {
    int e = -errno;
    ::unlink(tmp.c_str());
    return e;
  }
  fsync_dir(dir);
  return 0;
}

// Attempts zero-copy local handoff from a source fd into dst_fd via:
//   1. FICLONE ioctl (O(1) CoW reflink on XFS / Btrfs / bcachefs when copying
//      the entire source file from offset 0);
//   2. Linux copy_file_range() in-kernel copy (zero userspace bounce).
// Returns 0 on success, or negative errno if unsupported (caller falls back to
// streaming pread + pwrite).
int try_zero_copy_fd(int src_fd, off_t src_off, int dst_fd, uint64_t total) {
  if (src_fd < 0 || dst_fd < 0 || total == 0) return -EOPNOTSUPP;
#ifdef FICLONE
  if (src_off == 0) {
    struct stat src_st {};
    if (::fstat(src_fd, &src_st) == 0 && S_ISREG(src_st.st_mode) &&
        static_cast<uint64_t>(src_st.st_size) == total) {
      if (::ioctl(dst_fd, FICLONE, src_fd) == 0) {
        return 0;
      }
    }
  }
#endif
#if defined(__linux__)
  off_t in_off = src_off;
  off_t out_off = 0;
  uint64_t done = 0;
  while (done < total) {
    size_t step = static_cast<size_t>(
        std::min<uint64_t>(total - done, 128ULL * 1024 * 1024));
    ssize_t n = ::copy_file_range(src_fd, &in_off, dst_fd, &out_off, step, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EIO;
    done += static_cast<uint64_t>(n);
  }
  return 0;
#else
  return -EOPNOTSUPP;
#endif
}

int publish_staged_file_exclusive(const std::string &stage_path,
                                  const std::string &dst_path) {
  if (::link(stage_path.c_str(), dst_path.c_str()) == 0) {
    ::unlink(stage_path.c_str());
    return 0;
  }
  int le = errno;
  if (le == EOPNOTSUPP || le == EPERM || le == EXDEV) {
    struct stat st {};
    if (::lstat(dst_path.c_str(), &st) == 0) {
      ::unlink(stage_path.c_str());
      return -EEXIST;
    }
    if (errno != ENOENT) {
      int se = -errno;
      ::unlink(stage_path.c_str());
      return se;
    }
    if (::rename(stage_path.c_str(), dst_path.c_str()) != 0) {
      int re = -errno;
      ::unlink(stage_path.c_str());
      return re;
    }
    return 0;
  }
  ::unlink(stage_path.c_str());
  return -le;
}

int copy_source_to_file_and_hash(UploadSource *src, const std::string &dst_path,
                                 std::string *sha256_hex,
                                 bool fast_fingerprint = false) {
  std::string stage_path;
  int fd = open_exclusive_temp_file(
      dst_path + ".stage." + std::to_string(getpid()), O_RDWR, &stage_path);
  if (fd < 0) return fd;

  const uint64_t total = src->size();
  // Fast zero-copy path for FdUploadSource (FICLONE reflink or in-kernel
  // copy_file_range), optionally skipping full SHA-256 disk re-read under
  // fast_fingerprint mode.
  int src_fd = src->raw_fd();
  if (src_fd >= 0 && total > 0) {
    int zr = try_zero_copy_fd(src_fd, src->raw_offset(), fd, total);
    if (zr == 0) {
      std::string hex;
      int hr = 0;
      if (fast_fingerprint) {
        hex = "fast:" + std::to_string(total);
      } else {
        hr = compute_fd_sha256(fd, total, &hex);
      }
      if (hr == 0 && ::fsync(fd) != 0) hr = -errno;
      if (::close(fd) != 0 && hr == 0) hr = -errno;
      if (hr < 0) {
        ::unlink(stage_path.c_str());
        return hr;
      }
      int pr = publish_staged_file_exclusive(stage_path, dst_path);
      if (pr < 0) return pr;
      *sha256_hex = std::move(hex);
      return 0;
    }
    // Reset destination file cleanly before falling back to userspace stream.
    if (::ftruncate(fd, 0) != 0 || ::lseek(fd, 0, SEEK_SET) < 0) {
      int e = -errno;
      ::close(fd);
      ::unlink(stage_path.c_str());
      return e;
    }
  }

  EVP_MD_CTX *ctx = nullptr;
  if (!fast_fingerprint) {
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
      ::close(fd);
      ::unlink(stage_path.c_str());
      return -ENOMEM;
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
      EVP_MD_CTX_free(ctx);
      ::close(fd);
      ::unlink(stage_path.c_str());
      return -EIO;
    }
  }

  std::unique_ptr<char[]> buf(new char[kCopyBufSize]);
  uint64_t off = 0;
  int r = 0;
  while (off < total) {
    size_t want = std::min<uint64_t>(kCopyBufSize, total - off);
    ssize_t n = src->pread(buf.get(), want, off);
    if (n != static_cast<ssize_t>(want)) {
      r = n < 0 ? static_cast<int>(n) : -EIO;
      break;
    }
    if (ctx && EVP_DigestUpdate(ctx, buf.get(), want) != 1) {
      r = -EIO;
      break;
    }
    r = write_all_fd(fd, buf.get(), want);
    if (r < 0) break;
    off += want;
  }

  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (r == 0) {
    if (ctx && EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
      r = -EIO;
    } else if (::fsync(fd) != 0) {
      r = -errno;
    }
  }
  if (ctx) EVP_MD_CTX_free(ctx);
  if (::close(fd) != 0 && r == 0) r = -errno;
  if (r < 0) {
    ::unlink(stage_path.c_str());
    return r;
  }
  int pr = publish_staged_file_exclusive(stage_path, dst_path);
  if (pr < 0) return pr;
  *sha256_hex =
      fast_fingerprint ? ("fast:" + std::to_string(total)) : to_hex(digest, dlen);
  return 0;
}

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool parse_entry_id_tuple(std::string_view id, uint64_t *ms_out,
                          uint64_t *pid_out, uint64_t *seq_out) {
  size_t u1 = id.find('_');
  if (u1 == std::string_view::npos || u1 == 0) return false;
  size_t u2 = id.find('_', u1 + 1);
  if (u2 == std::string_view::npos || u2 <= u1 + 1 || u2 + 1 >= id.size()) {
    return false;
  }
  auto parse_u64 = [](std::string_view sv, uint64_t *out) -> bool {
    uint64_t v = 0;
    for (char ch : sv) {
      if (ch < '0' || ch > '9') return false;
      uint64_t d = static_cast<uint64_t>(ch - '0');
      if (v > (UINT64_MAX - d) / 10ULL) return false;
      v = v * 10ULL + d;
    }
    *out = v;
    return true;
  };
  return parse_u64(id.substr(0, u1), ms_out) &&
         parse_u64(id.substr(u1 + 1, u2 - u1 - 1), pid_out) &&
         parse_u64(id.substr(u2 + 1), seq_out);
}

// Returns true when cand represents a newer user write than prev.
// Uses created_at and the monotonic <epoch_ms>_<pid>_<seq> entry_id rather than
// updated_at, because crash-recovery promotion or checkpoint progress updates
// mutate updated_at on older in-flight uploads and must never supersede newer
// queued writes for the same path.
bool is_newer_journal_entry(const UploadJournalEntry &cand,
                            const UploadJournalEntry &prev) {
  if (cand.created_at != prev.created_at) {
    return cand.created_at > prev.created_at;
  }
  uint64_t c_ms = 0, c_pid = 0, c_seq = 0;
  uint64_t p_ms = 0, p_pid = 0, p_seq = 0;
  if (parse_entry_id_tuple(cand.entry_id, &c_ms, &c_pid, &c_seq) &&
      parse_entry_id_tuple(prev.entry_id, &p_ms, &p_pid, &p_seq)) {
    if (c_ms != p_ms) return c_ms > p_ms;
    if (c_pid == p_pid && c_seq != p_seq) return c_seq > p_seq;
  }
  return cand.entry_id >= prev.entry_id;
}

bool read_file_to_string(const std::string &path, std::string *out) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  if (::fstat(fd, &st) != 0 ||
      static_cast<size_t>(st.st_size) > kMaxMetaFileSize) {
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

}  // namespace

const char *journal_state_name(JournalState state) {
  switch (state) {
    case JournalState::kUploading:
      return "uploading";
    case JournalState::kRetryPending:
      return "retry_pending";
    case JournalState::kConflict:
      return "conflict";
    case JournalState::kFailed:
      return "failed";
  }
  return "failed";
}

JournalState parse_journal_state(std::string_view s) {
  if (s == "uploading") return JournalState::kUploading;
  if (s == "retry_pending") return JournalState::kRetryPending;
  if (s == "conflict") return JournalState::kConflict;
  return JournalState::kFailed;
}

std::string derive_journal_dir(const CloudDriveConfig &cfg,
                               const std::string &base_temp_dir) {
  if (!cfg.journal_dir.empty()) return cfg.journal_dir;
  if (base_temp_dir.empty()) return {};

  // Delegate to the single authoritative account-scope fingerprint (H16) so
  // journal_dir, read_cache, and meta_cache_scope isolate identically across
  // crypt settings, Baidu cookie_bduss, region, shared_with_me, trashed_only.
  std::string hash = derive_read_cache_account_scope(cfg);
  std::string base = base_temp_dir;
  while (base.size() > 1 && base.back() == '/') base.pop_back();
  return base + "/.cd_journal/" + hash;
}

int compute_source_sha256(UploadSource *src, std::string *hex_out) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return -ENOMEM;
  if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
    EVP_MD_CTX_free(ctx);
    return -EIO;
  }
  std::unique_ptr<char[]> buf(new char[kCopyBufSize]);
  const uint64_t total = src->size();
  uint64_t off = 0;
  int r = 0;
  while (off < total) {
    size_t want = std::min<uint64_t>(kCopyBufSize, total - off);
    ssize_t n = src->pread(buf.get(), want, off);
    if (n != static_cast<ssize_t>(want)) {
      r = n < 0 ? static_cast<int>(n) : -EIO;
      break;
    }
    if (EVP_DigestUpdate(ctx, buf.get(), want) != 1) {
      r = -EIO;
      break;
    }
    off += want;
  }
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (r == 0 && EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) r = -EIO;
  EVP_MD_CTX_free(ctx);
  if (r < 0) return r;
  *hex_out = to_hex(digest, dlen);
  return 0;
}

int compute_fd_sha256(int fd, uint64_t size, std::string *hex_out) {
  FdUploadSource src(fd, 0, size);
  return compute_source_sha256(&src, hex_out);
}

UploadJournal::UploadJournal(std::string dir, Provider provider,
                             uint64_t min_free_bytes,
                             uint64_t max_failed_entries,
                             bool fast_fingerprint)
    : dir_(std::move(dir)),
      provider_(provider),
      min_free_bytes_(min_free_bytes),
      max_failed_entries_(max_failed_entries),
      fast_fingerprint_(fast_fingerprint) {}

UploadJournal::~UploadJournal() {
  if (lock_fd_ >= 0) {
    ::close(lock_fd_);
    lock_fd_ = -1;
  }
}

int UploadJournal::check_free_space(uint64_t needed_bytes) const {
  if (min_free_bytes_ == 0) return 0;
  auto res = DiskQuotaProbeService::global().probe(dir_);
  if (res.total_bytes == 0 && res.avail_bytes == 0) return 0;
  uint64_t avail = res.avail_bytes;
  // Guard against uint64 overflow when needed_bytes + min_free_bytes_ is huge.
  if (avail < min_free_bytes_ || avail - min_free_bytes_ < needed_bytes) {
    LOG_ERROR("cloud drive journal dir ` low on disk space: avail=` B, needed=` B, watermark=` B",
              dir_, avail, needed_bytes, min_free_bytes_);
    return -ENOSPC;
  }
  return 0;
}

void UploadJournal::collect_excess_terminal_locked(
    std::vector<std::string> *to_remove) {
  if (max_failed_entries_ == 0 || !to_remove) return;
  // Never auto-prune JournalState::kConflict entries: they preserve the user's
  // only local copy of conflicting edits until explicitly resolved via
  // cd-resolve-conflict. Only cap terminal kFailed entries.
  std::vector<std::pair<time_t, std::string>> failed;
  size_t conflict_count = 0;
  for (const auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kFailed) {
      failed.emplace_back(entry.updated_at, id);
    } else if (entry.state == JournalState::kConflict) {
      ++conflict_count;
    }
  }
  if (conflict_count > max_failed_entries_) {
    LOG_WARN("cloud drive journal has ` unresolved conflict entries (exceeds max_failed_entries=`); preserving all conflict copies until resolved via cd-resolve-conflict",
             conflict_count, max_failed_entries_);
  }
  if (failed.size() <= max_failed_entries_) return;
  std::sort(failed.begin(), failed.end(),
            [](const auto &a, const auto &b) {
              return a.first < b.first ||
                     (a.first == b.first && a.second < b.second);
            });
  size_t excess = failed.size() - static_cast<size_t>(max_failed_entries_);
  for (size_t i = 0; i < excess; i++) {
    entries_.erase(failed[i].second);
    to_remove->push_back(failed[i].second);
  }
}

std::string UploadJournal::data_path(const std::string &entry_id) const {
  return dir_ + "/" + entry_id + ".data";
}

std::string UploadJournal::meta_path(const std::string &entry_id) const {
  return dir_ + "/" + entry_id + ".json";
}

uint64_t UploadJournal::retry_backoff_sec(uint32_t attempts) {
  // Exponential backoff: 2s, 4s, 8s, 16s, 32s, 64s, capped at 300s, with
  // +/-25% jitter to prevent synchronized thundering-herd retries.
  uint64_t delay = 2;
  for (uint32_t i = 1; i < attempts && delay < 300; i++) {
    delay *= 2;
  }
  delay = std::min<uint64_t>(delay, 300);
  uint64_t span = std::max<uint64_t>(1, delay / 4);
  uint64_t mix = static_cast<uint64_t>(
      std::chrono::steady_clock::now().time_since_epoch().count());
  mix ^= (mix >> 17) ^ (static_cast<uint64_t>(attempts) * 0x9e3779b97f4a7c15ULL);
  int64_t delta = static_cast<int64_t>(mix % (2 * span + 1)) -
                  static_cast<int64_t>(span);
  int64_t jittered = static_cast<int64_t>(delay) + delta;
  return static_cast<uint64_t>(std::max<int64_t>(1, jittered));
}

std::string UploadJournal::next_entry_id_locked() {
  uint64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count();
  return std::to_string(ms) + "_" + std::to_string(getpid()) + "_" +
         std::to_string(++seq_);
}

bool UploadJournal::verify_data_file(const UploadJournalEntry &entry) const {
  struct stat st;
  if (::stat(data_path(entry.entry_id).c_str(), &st) != 0) return false;
  if (!S_ISREG(st.st_mode)) return false;
  return static_cast<uint64_t>(st.st_size) == entry.file_size;
}

std::string UploadJournal::serialize_entry(const UploadJournalEntry &e) {
  auto str_kv = [](std::string_view k, std::string_view v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": \"";
    out += json_escape(v);
    out += "\"";
    return out;
  };
  auto num_kv = [](std::string_view k, int64_t v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": ";
    out += std::to_string(v);
    return out;
  };
  auto u64_kv = [](std::string_view k, uint64_t v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": ";
    out += std::to_string(v);
    return out;
  };

  std::string parts = "  \"uploaded_parts\": [";
  for (size_t i = 0; i < e.uploaded_parts.size(); i++) {
    if (i > 0) parts += ", ";
    parts += std::to_string(e.uploaded_parts[i]);
  }
  parts += "]";

  std::vector<std::string> lines = {
      num_kv("version", 1),
      str_kv("entry_id", e.entry_id),
      str_kv("provider", provider_name(e.provider)),
      str_kv("path", e.path),
      str_kv("target_id", e.target_id),
      str_kv("parent_id", e.parent_id),
      str_kv("name", e.name),
      str_kv("expected_version", e.expected_version),
      str_kv("remote_version", e.remote_version),
      u64_kv("file_size", e.file_size),
      str_kv("content_sha256", e.content_sha256),
      str_kv("session_url", e.session_url),
      str_kv("upload_base", e.upload_base),
      str_kv("crypt_header", e.crypt_header),
      u64_kv("committed_offset", e.committed_offset),
      parts,
      str_kv("state", journal_state_name(e.state)),
      u64_kv("attempts", e.attempts),
      num_kv("last_error", e.last_error),
      num_kv("created_at", static_cast<int64_t>(e.created_at)),
      num_kv("updated_at", static_cast<int64_t>(e.updated_at)),
      num_kv("next_retry_at", static_cast<int64_t>(e.next_retry_at)),
      num_kv("desired_mtime_sec", static_cast<int64_t>(e.desired_mtime_sec)),
  };
  if (e.known_new) {
    lines.push_back("  \"known_new\": true");
  }

  std::string out = "{\n";
  for (size_t i = 0; i < lines.size(); i++) {
    out += lines[i];
    out += (i + 1 < lines.size()) ? ",\n" : "\n";
  }
  out += "}\n";
  return out;
}

bool UploadJournal::parse_entry(std::string_view text,
                                UploadJournalEntry *out) {
  auto doc = parse_json(text);
  if (!doc) return false;
  UploadJournalEntry e;
  e.entry_id = json_str(doc["entry_id"]);
  e.provider = parse_provider(json_str(doc["provider"]));
  e.path = json_str(doc["path"]);
  if (e.entry_id.empty() || e.path.empty()) return false;

  e.target_id = json_str(doc["target_id"]);
  e.parent_id = json_str(doc["parent_id"]);
  e.name = json_str(doc["name"]);
  e.expected_version = json_str(doc["expected_version"]);
  e.remote_version = json_str(doc["remote_version"]);
  int64_t fs = json_int(doc["file_size"], -1);
  if (fs < 0) return false;
  e.file_size = static_cast<uint64_t>(fs);
  e.content_sha256 = json_str(doc["content_sha256"]);
  e.session_url = json_str(doc["session_url"]);
  e.upload_base = json_str(doc["upload_base"]);
  e.crypt_header = json_str(doc["crypt_header"]);
  int64_t off = json_int(doc["committed_offset"], 0);
  e.committed_offset = off > 0 ? static_cast<uint64_t>(off) : 0;

  auto parts = doc["uploaded_parts"];
  for (size_t i = 0; parts && i < parts.num_children(); i++) {
    int64_t idx = json_int(parts[i], -1);
    if (idx >= 0) e.uploaded_parts.push_back(static_cast<uint64_t>(idx));
  }

  e.state = parse_journal_state(json_str(doc["state"]));
  int64_t att = json_int(doc["attempts"], 0);
  e.attempts = att > 0 ? static_cast<uint32_t>(att) : 0;
  e.last_error = static_cast<int>(json_int(doc["last_error"], 0));
  e.created_at = static_cast<time_t>(json_int(doc["created_at"], 0));
  e.updated_at = static_cast<time_t>(json_int(doc["updated_at"], 0));
  e.next_retry_at = static_cast<time_t>(json_int(doc["next_retry_at"], 0));
  e.desired_mtime_sec =
      static_cast<time_t>(json_int(doc["desired_mtime_sec"], 0));
  e.known_new = json_bool(doc["known_new"], false);

  *out = std::move(e);
  return true;
}

int UploadJournal::persist_entry_locked(const UploadJournalEntry &entry) {
  return write_file_atomic(dir_, meta_path(entry.entry_id),
                           serialize_entry(entry),
                           seq_.fetch_add(1, std::memory_order_relaxed) + 1);
}

int UploadJournal::persist_entry_serialized(const std::string &entry_id,
                                            const std::string &serialized_json,
                                            uint64_t seq_num) {
  std::lock_guard<std::mutex> dl(disk_io_mu_);
  return write_file_atomic(dir_, meta_path(entry_id), serialized_json, seq_num);
}

void UploadJournal::remove_files(const std::string &entry_id) {
  // Always unlink .json before .data so a crash mid-cleanup leaves only an
  // orphaned .data file that init() will garbage-collect cleanly.
  ::unlink(meta_path(entry_id).c_str());
  ::unlink(data_path(entry_id).c_str());
}

int UploadJournal::init() {
  int r = mkdir_p(dir_, 0700);
  if (r < 0) {
    LOG_ERROR("failed to create cloud drive journal dir `: errno `", dir_, -r);
    return r;
  }
  ::chmod(dir_.c_str(), 0700);

  // Acquire a cross-process advisory record lock so two separate mount
  // processes cannot simultaneously replay/mutate the same journal directory.
  if (lock_fd_ < 0) {
    std::string lock_path = dir_ + "/.ossfs2_journal.lock";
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
          LOG_ERROR("cloud drive journal dir ` is already locked by another process",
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

  std::vector<std::string> json_files;
  std::vector<std::string> data_files;
  while (struct dirent *de = ::readdir(dp)) {
    std::string name(de->d_name);
    if (name == "." || name == "..") continue;
    if (name.find(".tmp.") != std::string::npos) {
      ::unlink((dir_ + "/" + name).c_str());
      continue;
    }
    if (ends_with(name, ".json")) {
      json_files.push_back(std::move(name));
    } else if (ends_with(name, ".data")) {
      data_files.push_back(std::move(name));
    }
  }
  ::closedir(dp);

  std::lock_guard<std::mutex> l(mu_);
  entries_.clear();
  path_to_id_.clear();
  in_flight_.clear();
  in_flight_paths_.clear();

  std::unordered_set<std::string> live_ids;
  for (const auto &fname : json_files) {
    std::string full = dir_ + "/" + fname;
    std::string text;
    UploadJournalEntry entry;
    if (!read_file_to_string(full, &text) || !parse_entry(text, &entry)) {
      LOG_WARN("skipping unreadable cloud drive journal file `", full);
      continue;
    }
    if (entry.provider != Provider::kUnknown && entry.provider != provider_) {
      LOG_WARN("journal entry ` belongs to provider `, expected `; skipping",
               entry.entry_id, provider_name(entry.provider),
               provider_name(provider_));
      continue;
    }
    bool needs_persist = false;
    if (!verify_data_file(entry)) {
      LOG_WARN("journal entry ` data file missing or truncated; marking failed",
               entry.entry_id);
      entry.state = JournalState::kFailed;
      entry.last_error = -EIO;
      persist_entry_locked(entry);
    } else if (entry.state == JournalState::kUploading ||
               (entry.state == JournalState::kRetryPending &&
                entry.next_retry_at != 0)) {
      // Previous process exited mid-upload or while waiting for retry backoff:
      // make immediately eligible for startup recovery on remount. Defer
      // persisting until after same-path deduplication below.
      if (entry.state == JournalState::kUploading) {
        entry.known_new = false;
      }
      entry.state = JournalState::kRetryPending;
      entry.next_retry_at = 0;
      entry.updated_at = time(nullptr);
      needs_persist = true;
    }

    live_ids.insert(entry.entry_id);
    if (entry.state == JournalState::kRetryPending) {
      auto pit = path_to_id_.find(entry.path);
      if (pit == path_to_id_.end()) {
        path_to_id_[entry.path] = entry.entry_id;
      } else {
        auto &prev = entries_[pit->second];
        if (is_newer_journal_entry(entry, prev)) {
          // Newer pending entry for the same path supersedes the older one.
          std::string old_id = prev.entry_id;
          entries_.erase(old_id);
          live_ids.erase(old_id);
          remove_files(old_id);
          path_to_id_[entry.path] = entry.entry_id;
        } else {
          live_ids.erase(entry.entry_id);
          remove_files(entry.entry_id);
          continue;
        }
      }
    }
    if (needs_persist) {
      persist_entry_locked(entry);
    }
    entries_[entry.entry_id] = std::move(entry);
  }

  for (const auto &df : data_files) {
    std::string id = df.substr(0, df.size() - 5);  // strip ".data"
    if (live_ids.count(id) == 0) {
      ::unlink((dir_ + "/" + df).c_str());
    }
  }

  std::vector<std::string> pruned;
  collect_excess_terminal_locked(&pruned);
  for (const auto &pid : pruned) {
    remove_files(pid);
  }
  sync_fast_counts_locked();

  if (!entries_.empty()) {
    LOG_INFO("loaded ` cloud drive journal entries from `", entries_.size(),
             dir_);
  }
  return 0;
}

int UploadJournal::begin_upload(const std::string &norm_path,
                                const std::string &target_id,
                                const std::string &parent_id,
                                const std::string &name,
                                const std::string &expected_version,
                                UploadSource *src,
                                UploadJournalEntry *out_entry, bool *reused) {
  if (reused) *reused = false;
  const uint64_t total = src->size();

  // Fast check whether an existing entry for this path can be resumed.
  std::string candidate_id;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto pit = path_to_id_.find(norm_path);
    if (pit != path_to_id_.end() && in_flight_.count(pit->second) == 0) {
      auto eit = entries_.find(pit->second);
      if (eit != entries_.end() &&
          eit->second.state == JournalState::kRetryPending &&
          eit->second.file_size == total &&
          eit->second.target_id == target_id &&
          eit->second.expected_version == expected_version) {
        candidate_id = pit->second;
      }
    }
  }

  if (!candidate_id.empty() && !fast_fingerprint_) {
    std::string hash;
    int hr = compute_source_sha256(src, &hash);
    if (hr < 0) return hr;

    std::lock_guard<std::mutex> l(mu_);
    auto eit = entries_.find(candidate_id);
    if (eit != entries_.end() && in_flight_.count(candidate_id) == 0 &&
        eit->second.state == JournalState::kRetryPending &&
        eit->second.content_sha256 == hash && verify_data_file(eit->second)) {
      UploadJournalEntry updated = eit->second;
      updated.state = JournalState::kUploading;
      updated.attempts++;
      updated.updated_at = time(nullptr);
      if (!parent_id.empty()) updated.parent_id = parent_id;
      if (!name.empty()) updated.name = name;
      int pr = persist_entry_locked(updated);
      if (pr < 0) return pr;
      eit->second = std::move(updated);
      in_flight_.insert(candidate_id);
      add_in_flight_path_locked(norm_path);
      sync_fast_counts_locked();
      *out_entry = eit->second;
      if (reused) *reused = true;
      return 0;
    }
  }

  // Allocate a fresh entry_id and materialize the payload to disk without
  // holding mu_.
  int fsr = check_free_space(total);
  if (fsr < 0) return fsr;

  std::string new_id;
  {
    std::lock_guard<std::mutex> l(mu_);
    new_id = next_entry_id_locked();
  }

  std::string sha256;
  int cr = copy_source_to_file_and_hash(src, data_path(new_id), &sha256,
                                        fast_fingerprint_);
  if (cr < 0) {
    LOG_ERROR("failed to persist staging payload to journal `: errno `",
              data_path(new_id), -cr);
    return cr;
  }

  time_t now = time(nullptr);
  UploadJournalEntry entry;
  entry.entry_id = new_id;
  entry.provider = provider_;
  entry.path = norm_path;
  entry.target_id = target_id;
  entry.parent_id = parent_id;
  entry.name = name;
  entry.expected_version = expected_version;
  entry.file_size = total;
  entry.content_sha256 = std::move(sha256);
  entry.state = JournalState::kUploading;
  entry.attempts = 1;
  entry.created_at = now;
  entry.updated_at = now;

  // Persist the brand-new entry metadata to disk OUTSIDE mu_ so fsync +
  // fsync_dir never stalls unrelated hot reads/stats (H5).
  const std::string entry_json = serialize_entry(entry);
  const uint64_t entry_seq = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  int pr = persist_entry_serialized(new_id, entry_json, entry_seq);
  if (pr < 0) {
    ::unlink(data_path(new_id).c_str());
    return pr;
  }

  std::string superseded_id;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto pit = path_to_id_.find(norm_path);
    if (pit != path_to_id_.end() && in_flight_.count(pit->second) == 0) {
      superseded_id = pit->second;
      entries_.erase(superseded_id);
    }
    entries_[new_id] = entry;
    path_to_id_[norm_path] = new_id;
    in_flight_.insert(new_id);
    add_in_flight_path_locked(norm_path);
    sync_fast_counts_locked();
  }
  if (!superseded_id.empty()) {
    remove_files(superseded_id);
  }

  DECLARE_METRIC_VALUE(cd_journal_enqueue, Metric::kInternalMetrics, 0, total,
                       1);
  *out_entry = std::move(entry);
  return 0;
}

int UploadJournal::enqueue_async_upload(const std::string &norm_path,
                                        const std::string &target_id,
                                        const std::string &parent_id,
                                        const std::string &name,
                                        const std::string &expected_version,
                                        UploadSource *src,
                                        UploadJournalEntry *out_entry,
                                        uint64_t delay_sec, bool known_new) {
  const uint64_t total = src->size();
  int fsr = check_free_space(total);
  if (fsr < 0) return fsr;

  std::string new_id;
  {
    std::lock_guard<std::mutex> l(mu_);
    new_id = next_entry_id_locked();
  }

  std::string sha256;
  int cr = copy_source_to_file_and_hash(src, data_path(new_id), &sha256,
                                        fast_fingerprint_);
  if (cr < 0) {
    LOG_ERROR("failed to persist async writeback payload `: errno `",
              data_path(new_id), -cr);
    return cr;
  }

  time_t now = time(nullptr);
  UploadJournalEntry entry;
  entry.entry_id = new_id;
  entry.provider = provider_;
  entry.path = norm_path;
  entry.target_id = target_id;
  entry.parent_id = parent_id;
  entry.name = name;
  entry.expected_version = expected_version;
  entry.file_size = total;
  entry.content_sha256 = std::move(sha256);
  entry.state = JournalState::kRetryPending;
  entry.attempts = 0;
  entry.created_at = now;
  entry.updated_at = now;
  entry.next_retry_at =
      delay_sec > 0 ? (now + static_cast<time_t>(delay_sec)) : 0;
  entry.known_new = known_new && target_id.empty();

  // Persist the brand-new entry metadata OUTSIDE mu_ so fsync never blocks
  // unrelated hot reads/stats (H5).
  const std::string entry_json = serialize_entry(entry);
  const uint64_t entry_seq = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  int pr = persist_entry_serialized(new_id, entry_json, entry_seq);
  if (pr < 0) {
    ::unlink(data_path(new_id).c_str());
    return pr;
  }

  std::string superseded_id;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto pit = path_to_id_.find(norm_path);
    if (pit != path_to_id_.end() && in_flight_.count(pit->second) == 0) {
      superseded_id = pit->second;
      entries_.erase(superseded_id);
    }
    entries_[new_id] = entry;
    path_to_id_[norm_path] = new_id;
    sync_fast_counts_locked();
  }
  if (!superseded_id.empty()) {
    remove_files(superseded_id);
  }
  DECLARE_METRIC_VALUE(cd_journal_enqueue, Metric::kInternalMetrics, 0, total,
                       1);
  if (out_entry) *out_entry = std::move(entry);
  return 0;
}

void UploadJournal::promote_all_delayed_entries() {
  std::lock_guard<std::mutex> l(mu_);
  for (auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kRetryPending &&
        entry.next_retry_at != 0) {
      entry.next_retry_at = 0;
    }
  }
}

int UploadJournal::update_checkpoint(const std::string &entry_id,
                                     const UploadCheckpoint &cp) {
  std::string serialized;
  uint64_t seq_num = 0;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return -ENOENT;
    it->second.session_url = cp.session_url;
    it->second.committed_offset = cp.committed_offset;
    it->second.uploaded_parts = cp.uploaded_parts;
    it->second.upload_base = cp.upload_base;
    if (!cp.crypt_header.empty()) {
      it->second.crypt_header = cp.crypt_header;
    }
    it->second.updated_at = time(nullptr);
    serialized = serialize_entry(it->second);
    seq_num = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  }
  return persist_entry_serialized(entry_id, serialized, seq_num);
}

void UploadJournal::complete(const std::string &entry_id) {
  uint64_t completed_size = 0;
  bool found = false;
  {
    std::lock_guard<std::mutex> l(mu_);
    const bool was_in_flight = (in_flight_.erase(entry_id) > 0);
    cancel_tokens_.erase(entry_id);
    auto it = entries_.find(entry_id);
    if (it != entries_.end()) {
      completed_size = it->second.file_size;
      found = true;
      if (was_in_flight) remove_in_flight_path_locked(it->second.path);
      auto pit = path_to_id_.find(it->second.path);
      if (pit != path_to_id_.end() && pit->second == entry_id) {
        path_to_id_.erase(pit);
      }
      entries_.erase(it);
      sync_fast_counts_locked();
    }
  }
  remove_files(entry_id);
  if (found) {
    confirmed_count_.fetch_add(1, std::memory_order_relaxed);
    confirmed_bytes_.fetch_add(completed_size, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_journal_complete, Metric::kInternalMetrics, 0,
                         completed_size, 1);
  }
}

bool UploadJournal::complete_or_take_newer_mtime(const std::string &entry_id,
                                                 time_t applied_mtime_sec,
                                                 time_t *newer_mtime_sec_out) {
  if (newer_mtime_sec_out) *newer_mtime_sec_out = 0;
  uint64_t completed_size = 0;
  bool found = false;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto it = entries_.find(entry_id);
    if (it != entries_.end() && it->second.desired_mtime_sec > 0 &&
        it->second.desired_mtime_sec != applied_mtime_sec) {
      if (newer_mtime_sec_out) {
        *newer_mtime_sec_out = it->second.desired_mtime_sec;
      }
      return false;
    }
    const bool was_in_flight = (in_flight_.erase(entry_id) > 0);
    cancel_tokens_.erase(entry_id);
    if (it != entries_.end()) {
      completed_size = it->second.file_size;
      found = true;
      if (was_in_flight) remove_in_flight_path_locked(it->second.path);
      auto pit = path_to_id_.find(it->second.path);
      if (pit != path_to_id_.end() && pit->second == entry_id) {
        path_to_id_.erase(pit);
      }
      entries_.erase(it);
      sync_fast_counts_locked();
    }
  }
  remove_files(entry_id);
  if (found) {
    confirmed_count_.fetch_add(1, std::memory_order_relaxed);
    confirmed_bytes_.fetch_add(completed_size, std::memory_order_relaxed);
    DECLARE_METRIC_VALUE(cd_journal_complete, Metric::kInternalMetrics, 0,
                         completed_size, 1);
  }
  return true;
}

void UploadJournal::mark_retry_pending(const std::string &entry_id, int err,
                                       uint64_t retry_delay_sec) {
  std::string superseded_to_remove;
  std::vector<std::string> pruned;
  bool marked = false;
  bool exhausted = false;
  {
    std::lock_guard<std::mutex> l(mu_);
    const bool was_in_flight = (in_flight_.erase(entry_id) > 0);
    cancel_tokens_.erase(entry_id);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return;
    if (was_in_flight) remove_in_flight_path_locked(it->second.path);
    auto pit = path_to_id_.find(it->second.path);
    if (pit != path_to_id_.end() && pit->second != entry_id) {
      // A newer write already superseded this older in-flight attempt; drop it.
      superseded_to_remove = entry_id;
      entries_.erase(it);
    } else if (it->second.attempts >= kDefaultMaxRetryAttempts &&
               retry_delay_sec == 0) {
      // Bound infinite retry loops on persistently failing entries.
      if (pit != path_to_id_.end() && pit->second == entry_id) {
        path_to_id_.erase(pit);
      }
      it->second.state = JournalState::kFailed;
      it->second.last_error = err;
      it->second.updated_at = time(nullptr);
      persist_entry_locked(it->second);
      collect_excess_terminal_locked(&pruned);
      exhausted = true;
    } else {
      time_t now = time(nullptr);
      it->second.state = JournalState::kRetryPending;
      it->second.known_new = false;
      it->second.last_error = err;
      it->second.updated_at = now;
      uint64_t delay = retry_delay_sec > 0
                           ? retry_delay_sec
                           : retry_backoff_sec(it->second.attempts);
      it->second.next_retry_at = now + static_cast<time_t>(delay);
      path_to_id_[it->second.path] = entry_id;
      persist_entry_locked(it->second);
      marked = true;
      retry_count_.fetch_add(1, std::memory_order_relaxed);
    }
    sync_fast_counts_locked();
  }
  if (!superseded_to_remove.empty()) remove_files(superseded_to_remove);
  for (const auto &pid : pruned) remove_files(pid);
  if (exhausted) {
    LOG_ERROR("cloud drive journal entry ` exceeded max retry attempts (`); marked failed (last_error=`)",
              entry_id, kDefaultMaxRetryAttempts, err);
    DECLARE_METRIC_VALUE(cd_journal_failed, Metric::kInternalMetrics, 0, 0, 1);
  } else if (marked) {
    DECLARE_METRIC_VALUE(cd_journal_retry, Metric::kInternalMetrics, 0, 0, 1);
  }
}

void UploadJournal::mark_conflict(const std::string &entry_id,
                                  const std::string &remote_version, int err) {
  // Under fast_fingerprint mode, content_sha256 is "fast:<size>", which cannot
  // distinguish two distinct same-size edits. Upgrade any involved conflict
  // candidate to a real SHA-256 digest outside mu_ before deduplicating.
  std::vector<std::pair<std::string, uint64_t>> need_real_hash;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return;
    if (is_fast_fingerprint(it->second.content_sha256)) {
      need_real_hash.emplace_back(entry_id, it->second.file_size);
    }
    for (const auto &[other_id, other] : entries_) {
      if (other_id == entry_id) continue;
      if (other.state == JournalState::kConflict &&
          other.path == it->second.path &&
          other.expected_version == it->second.expected_version &&
          other.remote_version == remote_version &&
          is_fast_fingerprint(other.content_sha256)) {
        need_real_hash.emplace_back(other_id, other.file_size);
      }
    }
  }
  std::vector<std::pair<std::string, std::string>> computed_hashes;
  for (const auto &[id, sz] : need_real_hash) {
    std::string real_hex;
    if (compute_file_sha256(data_path(id), sz, &real_hex) == 0 &&
        !real_hex.empty()) {
      computed_hashes.emplace_back(id, std::move(real_hex));
    }
  }

  std::string duplicate_to_remove;
  std::vector<std::string> pruned;
  std::string preserved_data;
  {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &[id, real_hex] : computed_hashes) {
      auto hit = entries_.find(id);
      if (hit != entries_.end() &&
          is_fast_fingerprint(hit->second.content_sha256)) {
        hit->second.content_sha256 = real_hex;
        if (hit->second.state == JournalState::kConflict) {
          persist_entry_locked(hit->second);
        }
      }
    }

    const bool was_in_flight = (in_flight_.erase(entry_id) > 0);
    cancel_tokens_.erase(entry_id);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return;
    if (was_in_flight) remove_in_flight_path_locked(it->second.path);

    auto pit = path_to_id_.find(it->second.path);
    if (pit != path_to_id_.end() && pit->second == entry_id) {
      path_to_id_.erase(pit);
    }

    // Deduplicate against an identical existing conflict (e.g. fsync followed
    // immediately by close/release on the same dirty handle), but NEVER on
    // synthetic "fast:<size>" fingerprints or empty digests.
    const bool can_dedup_cur =
        !it->second.content_sha256.empty() &&
        !is_fast_fingerprint(it->second.content_sha256);
    if (can_dedup_cur) {
      for (auto &[other_id, other] : entries_) {
        if (other_id == entry_id) continue;
        if (other.state == JournalState::kConflict &&
            other.path == it->second.path &&
            other.expected_version == it->second.expected_version &&
            other.remote_version == remote_version &&
            !other.content_sha256.empty() &&
            !is_fast_fingerprint(other.content_sha256) &&
            other.content_sha256 == it->second.content_sha256) {
          other.updated_at = time(nullptr);
          persist_entry_locked(other);
          duplicate_to_remove = entry_id;
          preserved_data = data_path(other_id);
          entries_.erase(it);
          break;
        }
      }
    }

    if (duplicate_to_remove.empty()) {
      it->second.state = JournalState::kConflict;
      it->second.remote_version = remote_version;
      it->second.last_error = err;
      it->second.session_url.clear();
      it->second.committed_offset = 0;
      it->second.uploaded_parts.clear();
      it->second.updated_at = time(nullptr);
      persist_entry_locked(it->second);
      preserved_data = data_path(entry_id);
    }
    collect_excess_terminal_locked(&pruned);
    sync_fast_counts_locked();
  }
  if (!duplicate_to_remove.empty()) {
    remove_files(duplicate_to_remove);
  }
  for (const auto &pid : pruned) {
    remove_files(pid);
  }
  DECLARE_METRIC_VALUE(cd_journal_conflict, Metric::kInternalMetrics, 0, 0, 1);
  LOG_WARN("conflict dirty payload preserved locally at `", preserved_data);
}

void UploadJournal::mark_failed(const std::string &entry_id, int err) {
  std::vector<std::string> pruned;
  {
    std::lock_guard<std::mutex> l(mu_);
    const bool was_in_flight = (in_flight_.erase(entry_id) > 0);
    cancel_tokens_.erase(entry_id);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return;
    if (was_in_flight) remove_in_flight_path_locked(it->second.path);
    auto pit = path_to_id_.find(it->second.path);
    if (pit != path_to_id_.end() && pit->second == entry_id) {
      path_to_id_.erase(pit);
    }
    it->second.state = JournalState::kFailed;
    it->second.last_error = err;
    it->second.updated_at = time(nullptr);
    persist_entry_locked(it->second);
    collect_excess_terminal_locked(&pruned);
    sync_fast_counts_locked();
  }
  for (const auto &pid : pruned) {
    remove_files(pid);
  }
  DECLARE_METRIC_VALUE(cd_journal_failed, Metric::kInternalMetrics, 0, 0, 1);
}

void UploadJournal::discard_pending_for_path(const std::string &norm_path,
                                             bool *removed_unsynced_new,
                                             bool *was_in_flight) {
  if (removed_unsynced_new) *removed_unsynced_new = false;
  if (was_in_flight) *was_in_flight = false;
  std::string to_remove;
  {
    std::lock_guard<std::mutex> l(mu_);
    if (was_in_flight && in_flight_paths_.count(norm_path) != 0) {
      *was_in_flight = true;
    }
    auto pit = path_to_id_.find(norm_path);
    if (pit == path_to_id_.end()) return;
    if (in_flight_.count(pit->second) != 0) {
      if (was_in_flight) *was_in_flight = true;
      return;
    }
    auto eit = entries_.find(pit->second);
    if (eit != entries_.end() &&
        eit->second.state == JournalState::kRetryPending) {
      if (removed_unsynced_new && eit->second.target_id.empty()) {
        *removed_unsynced_new = true;
      }
      to_remove = pit->second;
      entries_.erase(eit);
      path_to_id_.erase(pit);
      sync_fast_counts_locked();
    }
  }
  if (!to_remove.empty()) remove_files(to_remove);
}

bool UploadJournal::find_active_for_path(const std::string &norm_path,
                                         UploadJournalEntry *out) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> l(mu_);
  auto pit = path_to_id_.find(norm_path);
  if (pit == path_to_id_.end()) return false;
  auto eit = entries_.find(pit->second);
  if (eit == entries_.end()) return false;
  if (eit->second.state != JournalState::kRetryPending &&
      eit->second.state != JournalState::kUploading) {
    return false;
  }
  if (out) *out = eit->second;
  return true;
}

static bool path_matches_dir_prefix(const std::string &path,
                                    const std::string &dir_prefix) {
  if (dir_prefix == "/") return path != "/";
  if (path == dir_prefix) return true;
  return path.size() > dir_prefix.size() &&
         path.compare(0, dir_prefix.size(), dir_prefix) == 0 &&
         path[dir_prefix.size()] == '/';
}

bool UploadJournal::has_active_for_path(const std::string &norm_path) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> l(mu_);
  if (in_flight_paths_.count(norm_path) != 0) return true;
  auto pit = path_to_id_.find(norm_path);
  if (pit == path_to_id_.end()) return false;
  auto eit = entries_.find(pit->second);
  if (eit == entries_.end()) return false;
  return eit->second.state == JournalState::kRetryPending ||
         eit->second.state == JournalState::kUploading;
}

bool UploadJournal::has_active_under_prefix(const std::string &dir_prefix) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[p, cnt] : in_flight_paths_) {
    if (cnt > 0 && path_matches_dir_prefix(p, dir_prefix)) return true;
  }
  for (const auto &[path, id] : path_to_id_) {
    if (!path_matches_dir_prefix(path, dir_prefix)) continue;
    auto eit = entries_.find(id);
    if (eit != entries_.end() &&
        (eit->second.state == JournalState::kRetryPending ||
         eit->second.state == JournalState::kUploading)) {
      return true;
    }
  }
  return false;
}

bool UploadJournal::has_in_flight_under_prefix(const std::string &dir_prefix) {
  if (in_flight_path_count_.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[p, cnt] : in_flight_paths_) {
    if (cnt > 0 && path_matches_dir_prefix(p, dir_prefix)) return true;
  }
  return false;
}

std::vector<UploadJournalEntry> UploadJournal::list_all_active() {
  std::vector<UploadJournalEntry> out;
  if (active_path_count_.load(std::memory_order_acquire) == 0) return out;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[path, id] : path_to_id_) {
    auto eit = entries_.find(id);
    if (eit != entries_.end() &&
        (eit->second.state == JournalState::kRetryPending ||
         eit->second.state == JournalState::kUploading)) {
      out.push_back(eit->second);
    }
  }
  return out;
}

void UploadJournal::register_cancel_token(const std::string &entry_id,
                                          CancelTokenPtr token) {
  if (entry_id.empty() || !token) return;
  std::lock_guard<std::mutex> l(mu_);
  if (in_flight_.count(entry_id) != 0) {
    cancel_tokens_[entry_id] = std::move(token);
  }
}

void UploadJournal::cancel_in_flight_for_path(const std::string &norm_path) {
  std::vector<CancelTokenPtr> tokens;
  {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &[id, tok] : cancel_tokens_) {
      auto eit = entries_.find(id);
      if (eit != entries_.end() && eit->second.path == norm_path && tok) {
        tokens.push_back(tok);
      }
    }
  }
  for (auto &t : tokens) t->cancel();
}

void UploadJournal::cancel_in_flight_under_prefix(
    const std::string &dir_prefix) {
  std::vector<CancelTokenPtr> tokens;
  {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &[id, tok] : cancel_tokens_) {
      auto eit = entries_.find(id);
      if (eit != entries_.end() &&
          path_matches_dir_prefix(eit->second.path, dir_prefix) && tok) {
        tokens.push_back(tok);
      }
    }
  }
  for (auto &t : tokens) t->cancel();
}

std::vector<UploadJournalEntry> UploadJournal::claim_entries_under_prefix(
    const std::string &dir_prefix) {
  std::vector<UploadJournalEntry> claimed;
  time_t now = time(nullptr);
  std::lock_guard<std::mutex> l(mu_);
  for (auto &[id, entry] : entries_) {
    if (entry.state != JournalState::kRetryPending) continue;
    if (!path_matches_dir_prefix(entry.path, dir_prefix)) continue;
    if (in_flight_.count(id) != 0 || in_flight_paths_.count(entry.path) != 0) {
      continue;
    }
    entry.state = JournalState::kUploading;
    entry.attempts++;
    entry.next_retry_at = 0;
    entry.updated_at = now;
    persist_entry_locked(entry);
    in_flight_.insert(id);
    add_in_flight_path_locked(entry.path);
    claimed.push_back(entry);
  }
  sync_fast_counts_locked();
  std::sort(claimed.begin(), claimed.end(),
            [](const UploadJournalEntry &a, const UploadJournalEntry &b) {
              return a.created_at < b.created_at;
            });
  return claimed;
}

std::vector<UploadJournalEntry> UploadJournal::list_active_under_dir(
    const std::string &dir_path) {
  std::vector<UploadJournalEntry> out;
  if (active_path_count_.load(std::memory_order_acquire) == 0) return out;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[path, id] : path_to_id_) {
    if (path == "/") continue;
    std::string_view parent_sv, name_sv;
    split_path(path, &parent_sv, &name_sv);
    if (parent_sv != dir_path) continue;
    auto eit = entries_.find(id);
    if (eit == entries_.end()) continue;
    if (eit->second.state == JournalState::kRetryPending ||
        eit->second.state == JournalState::kUploading) {
      out.push_back(eit->second);
    }
  }
  return out;
}

bool UploadJournal::is_latest_for_path(const std::string &entry_id) {
  std::lock_guard<std::mutex> l(mu_);
  auto it = entries_.find(entry_id);
  if (it == entries_.end()) return false;
  auto pit = path_to_id_.find(it->second.path);
  return pit != path_to_id_.end() && pit->second == entry_id;
}

void UploadJournal::update_target_id_for_path(const std::string &norm_path,
                                              const std::string &target_id) {
  if (target_id.empty()) return;
  std::lock_guard<std::mutex> l(mu_);
  auto pit = path_to_id_.find(norm_path);
  if (pit == path_to_id_.end()) return;
  auto eit = entries_.find(pit->second);
  if (eit == entries_.end() ||
      eit->second.state != JournalState::kRetryPending ||
      in_flight_.count(eit->first) != 0) {
    return;
  }
  if (eit->second.target_id.empty()) {
    eit->second.target_id = target_id;
    persist_entry_locked(eit->second);
  }
}

bool UploadJournal::set_desired_mtime_for_path(const std::string &norm_path,
                                               time_t mtime_sec) {
  std::lock_guard<std::mutex> l(mu_);
  auto pit = path_to_id_.find(norm_path);
  if (pit == path_to_id_.end()) return false;
  auto eit = entries_.find(pit->second);
  if (eit == entries_.end()) return false;
  if (eit->second.state != JournalState::kRetryPending &&
      eit->second.state != JournalState::kUploading) {
    return false;
  }
  eit->second.desired_mtime_sec = mtime_sec;
  eit->second.updated_at = time(nullptr);
  persist_entry_locked(eit->second);
  return true;
}

int UploadJournal::resolve_conflict(const std::string &entry_id, bool retry) {
  if (entry_id.empty()) return -EINVAL;
  bool should_remove_files = false;
  {
    std::lock_guard<std::mutex> l(mu_);
    auto it = entries_.find(entry_id);
    if (it == entries_.end()) return -ENOENT;
    if (in_flight_.count(entry_id) != 0) return -EBUSY;
    if (it->second.state != JournalState::kConflict &&
        it->second.state != JournalState::kFailed) {
      return -EINVAL;
    }
    if (!retry) {
      auto pit = path_to_id_.find(it->second.path);
      if (pit != path_to_id_.end() && pit->second == entry_id) {
        path_to_id_.erase(pit);
      }
      entries_.erase(it);
      should_remove_files = true;
    } else {
      if (!verify_data_file(it->second)) return -ENOENT;
      if (in_flight_paths_.count(it->second.path) != 0) return -EBUSY;
      // Clear expected_version on conflict retry so the forced overwrite
      // succeeds against the newer remote version.
      if (it->second.state == JournalState::kConflict) {
        it->second.expected_version.clear();
        it->second.remote_version.clear();
      }
      it->second.state = JournalState::kRetryPending;
      it->second.attempts = 0;
      it->second.known_new = false;
      it->second.last_error = 0;
      it->second.next_retry_at = 0;
      it->second.updated_at = time(nullptr);
      int pr = persist_entry_locked(it->second);
      if (pr < 0) return pr;
      path_to_id_[it->second.path] = entry_id;
    }
    sync_fast_counts_locked();
  }
  if (should_remove_files) {
    remove_files(entry_id);
  }
  return 0;
}

bool UploadJournal::has_due_pending(time_t now) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  if (now == 0) now = time(nullptr);
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kRetryPending &&
        in_flight_.count(id) == 0 &&
        in_flight_paths_.count(entry.path) == 0 &&
        entry.next_retry_at <= now) {
      return true;
    }
  }
  return false;
}

bool UploadJournal::has_in_flight_for_path(const std::string &norm_path) {
  if (in_flight_path_count_.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> l(mu_);
  return in_flight_paths_.count(norm_path) != 0;
}

uint64_t UploadJournal::pending_bytes() {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return 0;
  uint64_t total = 0;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kRetryPending ||
        entry.state == JournalState::kUploading) {
      total += entry.file_size;
    }
  }
  return total;
}

size_t UploadJournal::active_count() {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return 0;
  size_t count = 0;
  std::lock_guard<std::mutex> l(mu_);
  for (const auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kRetryPending ||
        entry.state == JournalState::kUploading) {
      count++;
    }
  }
  return count;
}

UploadJournal::JournalStats UploadJournal::stats() {
  JournalStats st;
  {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &[id, entry] : entries_) {
      switch (entry.state) {
        case JournalState::kRetryPending:
          st.pending_count++;
          st.staged_bytes += entry.file_size;
          st.pending_bytes += entry.file_size;
          break;
        case JournalState::kUploading:
          st.uploading_count++;
          st.uploading_bytes += entry.file_size;
          st.pending_bytes += entry.file_size;
          break;
        case JournalState::kConflict:
          st.conflict_count++;
          break;
        case JournalState::kFailed:
          st.failed_count++;
          break;
      }
    }
  }
  st.confirmed_count = confirmed_count_.load(std::memory_order_relaxed);
  st.confirmed_bytes = confirmed_bytes_.load(std::memory_order_relaxed);
  st.retry_count = retry_count_.load(std::memory_order_relaxed);
  return st;
}

std::vector<UploadJournalEntry> UploadJournal::claim_due_entries(time_t now) {
  if (now == 0) now = time(nullptr);
  std::vector<UploadJournalEntry> claimed;
  std::lock_guard<std::mutex> l(mu_);
  for (auto &[id, entry] : entries_) {
    if (entry.state == JournalState::kRetryPending &&
        in_flight_.count(id) == 0 &&
        in_flight_paths_.count(entry.path) == 0 &&
        entry.next_retry_at <= now) {
      entry.state = JournalState::kUploading;
      entry.attempts++;
      entry.updated_at = now;
      persist_entry_locked(entry);
      in_flight_.insert(id);
      add_in_flight_path_locked(entry.path);
      claimed.push_back(entry);
    }
  }
  sync_fast_counts_locked();
  std::sort(claimed.begin(), claimed.end(),
            [](const UploadJournalEntry &a, const UploadJournalEntry &b) {
              return a.created_at < b.created_at;
            });
  return claimed;
}

bool UploadJournal::claim_one_due_entry(UploadJournalEntry *out, time_t now,
                                        uint64_t max_file_size) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  if (now == 0) now = time(nullptr);
  UploadJournalEntry snap;
  std::string serialized;
  uint64_t seq_num = 0;
  {
    std::lock_guard<std::mutex> l(mu_);
    UploadJournalEntry *best = nullptr;
    for (auto &[id, entry] : entries_) {
      if (entry.state == JournalState::kRetryPending &&
          in_flight_.count(id) == 0 &&
          in_flight_paths_.count(entry.path) == 0 &&
          entry.next_retry_at <= now &&
          (max_file_size == 0 || entry.file_size <= max_file_size)) {
        if (!best || entry.created_at < best->created_at ||
            (entry.created_at == best->created_at &&
             entry.entry_id < best->entry_id)) {
          best = &entry;
        }
      }
    }
    if (!best) return false;
    best->state = JournalState::kUploading;
    best->attempts++;
    best->updated_at = now;
    in_flight_.insert(best->entry_id);
    add_in_flight_path_locked(best->path);
    sync_fast_counts_locked();
    snap = *best;
    serialized = serialize_entry(snap);
    seq_num = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  }
  persist_entry_serialized(snap.entry_id, serialized, seq_num);
  if (out) *out = std::move(snap);
  return true;
}

bool UploadJournal::claim_one_due_entry_fair(UploadJournalEntry *out,
                                             size_t total_workers, time_t now,
                                             uint64_t byte_pressure_threshold) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  if (now == 0) now = time(nullptr);
  UploadJournalEntry snap;
  std::string serialized;
  uint64_t seq_num = 0;
  {
    std::lock_guard<std::mutex> l(mu_);

    size_t large_in_flight = 0;
    size_t heavy_in_flight = 0;
    for (const auto &id : in_flight_) {
      auto it = entries_.find(id);
      if (it != entries_.end()) {
        if (it->second.file_size > kSmallFileThresholdBytes) {
          large_in_flight++;
        }
        if (it->second.file_size >= kBytePressureLargeMinBytes) {
          heavy_in_flight++;
        }
      }
    }
    const bool restrict_to_small =
        total_workers >= 2 && large_in_flight >= total_workers - 1;
    const size_t pressure_large_cap =
        (total_workers >= 2)
            ? std::min<size_t>(
                  total_workers - 1,
                  std::max<size_t>(1, std::min<size_t>(2, total_workers / 4)))
            : 1;

    UploadJournalEntry *best_small = nullptr;
    UploadJournalEntry *best_any = nullptr;
    UploadJournalEntry *best_largest = nullptr;
    uint64_t staged_bytes = 0;
    auto is_older = [](const UploadJournalEntry &a,
                       const UploadJournalEntry &b) {
      return a.created_at < b.created_at ||
             (a.created_at == b.created_at && a.entry_id < b.entry_id);
    };

    for (auto &[id, entry] : entries_) {
      if (entry.state == JournalState::kRetryPending) {
        staged_bytes += entry.file_size;
      } else {
        continue;
      }
      if (in_flight_.count(id) != 0 ||
          in_flight_paths_.count(entry.path) != 0 ||
          entry.next_retry_at > now) {
        continue;
      }
      if (entry.file_size <= kSmallFileThresholdBytes) {
        if (!best_small || is_older(entry, *best_small)) best_small = &entry;
      }
      if (!restrict_to_small) {
        if (!best_any || is_older(entry, *best_any)) best_any = &entry;
      }
      if (byte_pressure_threshold > 0 &&
          entry.file_size >= kBytePressureLargeMinBytes &&
          (!restrict_to_small || entry.file_size <= kSmallFileThresholdBytes)) {
        if (!best_largest || entry.file_size > best_largest->file_size ||
            (entry.file_size == best_largest->file_size &&
             is_older(entry, *best_largest))) {
          best_largest = &entry;
        }
      }
    }

    // Under journal byte backpressure (unclaimed staged bytes >= threshold),
    // dedicate up to pressure_large_cap (1-2) worker slots to largest-first
    // uploads so giant packfiles behind thousands of tiny files drain quickly
    // and clear foreground FLUSH backpressure without starving small-file lanes.
    UploadJournalEntry *best = nullptr;
    if (byte_pressure_threshold > 0 &&
        staged_bytes >= byte_pressure_threshold &&
        heavy_in_flight < pressure_large_cap && best_largest != nullptr) {
      best = best_largest;
    } else {
      // Always prefer due small files when any large upload is already in
      // flight (or when large slots are saturated) so multi-GB uploads cannot
      // starve small interactive writes.
      best = (best_small && (restrict_to_small || large_in_flight > 0))
                 ? best_small
                 : best_any;
      if (!best) best = best_small;
    }
    if (!best) return false;

    best->state = JournalState::kUploading;
    best->attempts++;
    best->updated_at = now;
    in_flight_.insert(best->entry_id);
    add_in_flight_path_locked(best->path);
    sync_fast_counts_locked();
    snap = *best;
    serialized = serialize_entry(snap);
    seq_num = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  }
  persist_entry_serialized(snap.entry_id, serialized, seq_num);
  if (out) *out = std::move(snap);
  return true;
}

bool UploadJournal::claim_entry_for_path(const std::string &norm_path,
                                         UploadJournalEntry *out) {
  if (active_path_count_.load(std::memory_order_acquire) == 0) return false;
  UploadJournalEntry snap;
  std::string serialized;
  uint64_t seq_num = 0;
  {
    std::lock_guard<std::mutex> l(mu_);
    if (in_flight_paths_.count(norm_path) != 0) return false;
    auto pit = path_to_id_.find(norm_path);
    if (pit == path_to_id_.end()) return false;
    auto eit = entries_.find(pit->second);
    if (eit == entries_.end() ||
        eit->second.state != JournalState::kRetryPending ||
        in_flight_.count(eit->first) != 0) {
      return false;
    }
    eit->second.state = JournalState::kUploading;
    eit->second.attempts++;
    eit->second.updated_at = time(nullptr);
    in_flight_.insert(eit->first);
    add_in_flight_path_locked(norm_path);
    sync_fast_counts_locked();
    snap = eit->second;
    serialized = serialize_entry(snap);
    seq_num = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  }
  persist_entry_serialized(snap.entry_id, serialized, seq_num);
  if (out) *out = std::move(snap);
  return true;
}

std::vector<UploadJournalEntry> UploadJournal::list_entries() {
  std::vector<UploadJournalEntry> out;
  std::lock_guard<std::mutex> l(mu_);
  out.reserve(entries_.size());
  for (const auto &[id, entry] : entries_) {
    out.push_back(entry);
  }
  std::sort(out.begin(), out.end(),
            [](const UploadJournalEntry &a, const UploadJournalEntry &b) {
              return a.created_at < b.created_at;
            });
  return out;
}

bool UploadJournal::rekey_queued_new_entry(
    const std::string &old_path, const std::string &new_path,
    const std::string &new_parent_id, const std::string &new_name,
    const std::string &dst_target_id, const std::string &dst_expected_version,
    UploadJournalEntry *out) {
  std::vector<std::string> superseded_ids;
  {
    std::lock_guard<std::mutex> l(mu_);
    if (in_flight_paths_.count(old_path) != 0 ||
        in_flight_paths_.count(new_path) != 0) {
      return false;
    }
    auto pit = path_to_id_.find(old_path);
    if (pit == path_to_id_.end()) return false;
    auto eit = entries_.find(pit->second);
    if (eit == entries_.end() ||
        eit->second.state != JournalState::kRetryPending ||
        in_flight_.count(eit->first) != 0 || !eit->second.target_id.empty() ||
        !eit->second.session_url.empty()) {
      return false;
    }

    // Validate any older entry at new_path before persisting so memory state
    // stays untouched if persist_entry_locked fails.
    std::string supersede_id;
    auto dpit = path_to_id_.find(new_path);
    if (dpit != path_to_id_.end() && dpit->second != eit->first) {
      auto deit = entries_.find(dpit->second);
      if (deit != entries_.end()) {
        if (in_flight_.count(deit->first) != 0) return false;
        if (deit->second.state == JournalState::kRetryPending) {
          supersede_id = deit->first;
        }
      }
    }

    std::string eid = eit->first;
    UploadJournalEntry updated = eit->second;
    updated.path = new_path;
    updated.parent_id = new_parent_id;
    updated.name = new_name;
    updated.target_id = dst_target_id;
    updated.expected_version = dst_expected_version;
    updated.known_new = false;
    updated.updated_at = time(nullptr);
    if (persist_entry_locked(updated) < 0) return false;

    if (dpit != path_to_id_.end() && dpit->second != eid) {
      if (!supersede_id.empty()) {
        superseded_ids.push_back(supersede_id);
        entries_.erase(supersede_id);
      }
      path_to_id_.erase(dpit);
    }
    eit->second = std::move(updated);
    path_to_id_.erase(pit);
    path_to_id_[new_path] = eid;
    sync_fast_counts_locked();
    if (out) *out = eit->second;
  }
  for (const auto &sid : superseded_ids) {
    ::unlink(meta_path(sid).c_str());
    ::unlink(data_path(sid).c_str());
  }
  return true;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

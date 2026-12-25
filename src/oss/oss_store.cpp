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

#include "oss_store.h"
#include "common/init_error.h"

#include <photon/common/checksum/crc64ecma.h>
#include <photon/common/iovector.h>
#include <photon/thread/timer.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <memory>

#include "common/async_path_lock.h"
#include "common/fast_init_probe.h"
#include "common/fault_injector.h"
#include "common/logger.h"
#include "common/op_amplification.h"
#include "common/utils.h"
#include "metric/metrics.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_s3.h"

namespace OssFileSystem {

namespace {
std::string oss_xattr_sidecar_path(std::string_view key);
std::string serialize_oss_xattr_map(
    const std::map<std::string, std::string> &xm);

// G71-P2-03: Strict strong-ETag parser rejecting weak `W/"..."` ETags and
// empty/malformed values.
bool parse_strong_etag(std::string_view raw, std::string *norm_out = nullptr) {
  while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) return false;
  if (raw.size() >= 2 && (raw[0] == 'W' || raw[0] == 'w') && raw[1] == '/') {
    return false;
  }
  if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
    raw = raw.substr(1, raw.size() - 2);
  }
  if (raw.empty()) return false;
  for (unsigned char c : raw) {
    if (c <= 0x20 || c >= 0x7F || c == '"') return false;
  }
  if (norm_out) norm_out->assign(raw.data(), raw.size());
  return true;
}

// G71-P0-15: Coroutine-safe per-key/hardlink-group sidecar I/O serializer.
AsyncPathLockTable &oss_xattr_io_locks() {
  static AsyncPathLockTable tbl;
  return tbl;
}
}  // namespace

OssStoreSharedState::OssStoreSharedState(uint64_t fast_fail_sec)
    : hardlink_reg(std::make_unique<clouddrive::HardlinkRegistry>()) {
  fast_fail.configure(fast_fail_sec * 1000ULL);
}

OssStoreSharedState::~OssStoreSharedState() = default;

#define DO_OSS_CALL(func, ...)                                       \
  ({                                                                 \
    int __ff_err = 0;                                                \
    auto __ff_guard = shared_->fast_fail.acquire_probe_guard(&__ff_err); \
    decltype(oss_client_->func(__VA_ARGS__)) ret = 0;                \
    if (__ff_err < 0) {                                              \
      ret = __ff_err;                                                \
    } else {                                                         \
      OpRpcCounterScope::record_backend_rpc(1);                      \
      refresh_creds_if_expired();                                    \
      DECLARE_METRIC_LATENCY(oss_##func, Metric::kOssMetrics);       \
      ret = oss_client_->func(__VA_ARGS__);                          \
      if (ret < 0) {                                                 \
        int saved_errno = errno;                                     \
        if (unlikely(saved_errno == 0)) {                            \
          LOG_WARN("Got unexpected errno 0");                        \
          saved_errno = EFAULT;                                      \
        }                                                            \
        ret = -saved_errno;                                          \
        if (RemoteFastFail::is_trip_worthy_errno(                    \
                static_cast<int>(ret))) {                            \
          __ff_guard.disarm();                                       \
          shared_->fast_fail.record_hard_failure(static_cast<int>(ret)); \
        } else if (ret == -ENOENT) {                                 \
          __ff_guard.disarm();                                       \
          shared_->fast_fail.record_success();                       \
        }                                                            \
      } else {                                                       \
        __ff_guard.disarm();                                         \
        shared_->fast_fail.record_success();                         \
      }                                                              \
    }                                                                \
    ret;                                                             \
  })

#define MAKE_CCL estring::make_conditional_cat_list

static constexpr mode_t kOssDirMode = (S_IFDIR | 0755);
static constexpr mode_t kOssFileMode = (S_IFREG | 0755);
static constexpr mode_t kOssSymlinkMode = (S_IFLNK | 0777);

static constexpr time_t kCredsExpiryMarginSec = 60;

namespace {
struct FdWriterCtx {
  int fd;
  off_t base_offset;
  size_t count;
  uint64_t *crc64_acc = nullptr;
};

// BodyWriter callback: pread from fd, write to output IStream.
// Photon SDK returns error if the returned val != content-length.
// Consistent with BodyWriteStream::writev: return -1 if the written bytes !=
// expected bytes.
ssize_t fd_body_writer_cb(void *ctx_ptr, IStream *output) {
  auto *ctx = static_cast<FdWriterCtx *>(ctx_ptr);
  // The HTTP layer re-invokes this callback on retry; reset the accumulator
  // so the CRC always reflects exactly the body of the final attempt.
  if (ctx->crc64_acc) *ctx->crc64_acc = 0;
  // P27 (P1-2, TosFuse 2c2a3ba0f): Use a 256 KiB heap buffer instead of a
  // 128 KiB Photon coroutine stack array to double streaming transfer chunk
  // size and eliminate Photon fiber stack pressure.
  constexpr size_t kBufSize = 256 * 1024;
  std::unique_ptr<char[]> buf_guard(new (std::nothrow) char[kBufSize]);
  if (!buf_guard) return -1;
  char *buf = buf_guard.get();
  size_t remaining = ctx->count;
  off_t offset = 0;  // offset relative to ctx->base_offset
  while (remaining > 0) {
    size_t to_read = std::min(remaining, kBufSize);
    ssize_t n;
    do {
      n = ::pread(ctx->fd, buf, to_read, ctx->base_offset + offset);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;
    if (ctx->crc64_acc) {
      *ctx->crc64_acc = crc64ecma(buf, n, *ctx->crc64_acc);
    }
    FAULT_INJECTION(FI_Modify_Staging_Data,
                    [&]() { buf[0] = static_cast<char>(buf[0] + 1); });
    ssize_t w = output->write(buf, n);
    // Simulate a connection reset mid-body: the chunk has already been
    // CRC-accumulated above, and this failure forces an HTTP-layer retry.
    FAULT_INJECTION(FI_Upload_BodyWriter_Partial_Fail, [&]() {
      w = -1;
      errno = ECONNRESET;
    });
    if (w != n) return -1;
    offset += n;
    remaining -= n;
  }
  return ctx->count;
}

struct FdReaderCtx {
  int fd;
  off_t base_offset;
  size_t count;
};

// BodyReader callback: read from input IStream, pwrite to fd.
// Photon SDK returns error if the returned val != content-length.
// Consistent with BodyReadStream::readv: return the actual bytes read if
// short-read.
ssize_t fd_body_reader_cb(void *ctx_ptr, IStream *input) {
  auto *ctx = static_cast<FdReaderCtx *>(ctx_ptr);
  constexpr size_t kBufSize = 256 * 1024;
  std::unique_ptr<char[]> buf_guard(new (std::nothrow) char[kBufSize]);
  if (!buf_guard) return -ENOMEM;
  char *buf = buf_guard.get();
  size_t total = 0;
  while (total < ctx->count) {
    size_t to_read = std::min(ctx->count - total, kBufSize);
    ssize_t n = input->read(buf, to_read);
    if (n < 0) return n;
    if (n == 0) break;
    ssize_t w;
    do {
      w = ::pwrite(ctx->fd, buf, n, ctx->base_offset + total);
    } while (w < 0 && errno == EINTR);
    if (w < 0) return w;
    total += static_cast<size_t>(w);
    if (w != n) break;
  }
  return static_cast<ssize_t>(total);
}
}  // namespace

static bool is_obj_name_valid(std::string_view obj) {
  if (obj.size() == 0) return false;
  if (obj == "." || obj == "..") return false;
  // We must do this check as d_name is a 256 size array.
  if (obj.size() > kOssfsMaxFileNameLength) return false;
  return true;
}

static bool starts_with_dotdot(const std::filesystem::path &path) {
  auto it = path.begin();
  return it != path.end() && *it == "..";
}

OssStore::OssStore(const ObjStoreOptions &options, Authenticator *auth)
    : opts_(options),
      oss_client_(new_oss_client(options, auth)),
      shared_(options.oss_shared_state
                  ? options.oss_shared_state
                  : create_oss_store_shared_state(options.fast_fail_sec)) {}

void OssStore::set_credentials(ObjCredentials &&creds, const CredsMeta &meta) {
  (void)shared_->hazard_creds.publish(creds.accessKeyId, creds.accessKeySecret,
                                      creds.securityToken);
  oss_client_->set_credentials(std::move(creds));
  creds_meta_ = meta;
}

std::string OssStore::creds_fingerprint() const {
  auto guard = shared_->hazard_creds.acquire();
  if (!guard || guard->access_key.empty()) return "anon";
  uint64_t h = 14695981039346656037ULL;
  auto mix = [&](std::string_view sv) {
    for (unsigned char c : sv) {
      h ^= c;
      h *= 1099511628211ULL;
    }
    h ^= 0xFFu;
    h *= 1099511628211ULL;
  };
  mix(guard->access_key);
  mix(guard->secret_key);
  mix(guard->session_token);
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%016llx",
                static_cast<unsigned long long>(h));
  return std::string(buf);
}

void OssStore::refresh_creds_if_expired() {
  if (!creds_refresh_handler_ || creds_meta_.expiration <= 0) return;
  if (time(nullptr) + kCredsExpiryMarginSec < creds_meta_.expiration) return;
  creds_refresh_handler_(creds_meta_.generation);
}

int OssStore::head_object(std::string_view path, ObjHeaderMeta &meta) {
  if (opts_.prefix.empty())
    return DO_OSS_CALL(head_object, path.substr(1), meta);

  estring obj_path;
  obj_path.appends(opts_.prefix, path);
  return DO_OSS_CALL(head_object, obj_path, meta);
}

ssize_t OssStore::get_object_range(std::string_view path,
                                   const struct iovec *iov, int iovcnt,
                                   off_t offset, std::string *response_etag) {
  auto time_before_req = std::chrono::steady_clock::now();

  iovector_view view((struct iovec *)iov, iovcnt);
  auto cnt = view.sum();

  ssize_t r = 0;
  ObjectHeaderMeta meta;
  ObjectHeaderMeta *meta_ptr = response_etag ? &meta : nullptr;

  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(get_object_range, path.substr(1), iov, iovcnt, offset,
                    meta_ptr);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(get_object_range, obj_path, iov, iovcnt, offset, meta_ptr);
  }

  // Got partial data (including r == 0 when cnt > 0) means oss object has been
  // truncated to smaller size after file open, return -ESTALE (P64 G63-P0-12)
  // so verified refill triggers clean inode refresh instead of bogus -EINVAL.
  if (r >= 0 && r != static_cast<ssize_t>(cnt)) {
    LOG_ERROR("Got unexpected size of object `, offset `, expected `, got `",
              path, offset, cnt, r);
    return -ESTALE;
  }

  if (r > 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read, Metric::kOssMetrics, time_before_req,
                                 r);
    if (response_etag && meta.has_etag()) {
      if (parse_strong_etag(meta.etag)) {
        *response_etag = meta.etag;
      } else {
        LOG_WARN("get_object_range rejected weak/invalid ETag for `: `", path,
                 meta.etag);
        response_etag->clear();
      }
    }
  }
  return r;
}

ssize_t OssStore::get_object_range_to_fd(std::string_view path, int fd,
                                         off_t fd_offset, off_t obj_offset,
                                         size_t count,
                                         const std::string *expected_etag) {
  auto time_before_req = std::chrono::steady_clock::now();

  // G71-P2-03: Always stream directly via fd_body_reader_cb (eliminating the
  // 16 MiB heap staging buffer) and punch out [fd_offset, fd_offset + count)
  // on any error, short read, or weak/mismatched ETag.
  FdReaderCtx ctx{fd, fd_offset, count};
  BodyReader reader{&ctx, &fd_body_reader_cb};
  ObjectHeaderMeta meta;
  ObjectHeaderMeta *meta_ptr =
      (expected_etag && !expected_etag->empty()) ? &meta : nullptr;

  ssize_t r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(get_object_range, path.substr(1), obj_offset, count,
                    reader, meta_ptr);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(get_object_range, obj_path, obj_offset, count, reader,
                    meta_ptr);
  }

  // P41-11 + P64 (G63-P0-12) + G71-P2-03: Check r >= 0 and strong ETag match,
  // returning -ESTALE on mismatch/short read and punching invalid bytes out of
  // fd on any failure.
  auto rollback_fd_range = [&]() {
#ifdef FALLOC_FL_PUNCH_HOLE
    if (fd >= 0 && count > 0) {
      (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        fd_offset, static_cast<off_t>(count));
    }
#endif
  };
  if (r < 0) {
    rollback_fd_range();
    return r;
  }
  if (r != static_cast<ssize_t>(count)) {
    LOG_ERROR("Got unexpected size of object `, offset `, expected `, got `",
              path, obj_offset, count, r);
    rollback_fd_range();
    return -ESTALE;
  }
  if (meta_ptr) {
    std::string norm_got;
    std::string norm_exp;
    if (!meta.has_etag() || !parse_strong_etag(meta.etag, &norm_got) ||
        !parse_strong_etag(*expected_etag, &norm_exp) ||
        norm_got != norm_exp) {
      LOG_WARN("Strong ETag mismatch on get_object_range_to_fd for `: expected=` got=`",
               path, *expected_etag, meta.has_etag() ? meta.etag : "<missing>");
      rollback_fd_range();
      return -ESTALE;
    }
  }

  if (r > 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read_to_disk, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  return r;
}

ssize_t OssStore::put_object(std::string_view path, const struct iovec *iov,
                             int iovcnt, uint64_t *expected_crc64,
                             mode_t /*mode*/, std::string *etag) {
  auto time_before_req = std::chrono::steady_clock::now();
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = etag;
  ssize_t r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(put_object, path.substr(1), iov, iovcnt, opts);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(put_object, obj_path, iov, iovcnt, opts);
  }

  if (r > 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  if (r >= 0) {
    // P33-9 + G71-P1-10: Propagate writes to registered hardlink peers and
    // surface copy_object failures instead of silently ignoring them.
    std::string sp(path);
    for (const auto &peer : shared_->hardlink_reg->peer_paths(sp)) {
      if (peer != sp) {
        int cpr = copy_object(sp, peer, /*overwrite=*/true, /*set_mime=*/false);
        if (cpr < 0) {
          LOG_ERROR("Failed to propagate put_object from ` to hardlink peer `: `",
                    sp, peer, cpr);
          return cpr;
        }
      }
    }
  }
  return r;
}

ssize_t OssStore::put_object_from_fd(std::string_view path, int fd,
                                     off_t offset, size_t count,
                                     uint64_t *expected_crc64,
                                     std::string *etag,
                                     const std::string * /*expected_etag*/) {
  auto time_before_req = std::chrono::steady_clock::now();
  FdWriterCtx ctx{fd, offset, count, expected_crc64};
  BodyWriter writer{&ctx, &fd_body_writer_cb};
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = etag;
  ssize_t r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(put_object, path.substr(1), count, writer, opts);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(put_object, obj_path, count, writer, opts);
  }

  if (r > 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write_from_disk, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  if (r >= 0) {
    std::string sp(path);
    for (const auto &peer : shared_->hardlink_reg->peer_paths(sp)) {
      if (peer != sp) {
        int cpr = copy_object(sp, peer, /*overwrite=*/true, /*set_mime=*/false);
        if (cpr < 0) {
          LOG_ERROR("Failed to propagate put_object_from_fd from ` to hardlink peer `: `",
                    sp, peer, cpr);
          return cpr;
        }
      }
    }
  }
  return r;
}

ssize_t OssStore::append_object(std::string_view path, const struct iovec *iov,
                                int iovcnt, off_t position,
                                uint64_t *expected_crc64, std::string *etag) {
  auto time_before_req = std::chrono::steady_clock::now();
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = etag;
  ssize_t r = 0;

  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(append_object, path.substr(1), iov, iovcnt, position, opts);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(append_object, obj_path, iov, iovcnt, position, opts);
  }

  if (r > 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  if (r >= 0) {
    // P33-9 + G71-P1-10: Propagate writes to registered hardlink peers.
    std::string sp(path);
    for (const auto &peer : shared_->hardlink_reg->peer_paths(sp)) {
      if (peer != sp) {
        int cpr = copy_object(sp, peer, /*overwrite=*/true, /*set_mime=*/false);
        if (cpr < 0) {
          LOG_ERROR("Failed to propagate append_object from ` to hardlink peer `: `",
                    sp, peer, cpr);
          return cpr;
        }
      }
    }
  }
  return r;
}

int OssStore::copy_object(std::string_view src_path, std::string_view dst_path,
                          bool overwrite, bool set_mime) {
  if (opts_.prefix.empty())
    return DO_OSS_CALL(copy_object, src_path.substr(1), dst_path.substr(1),
                       overwrite, set_mime);

  estring src_obj_path, dst_obj_path;
  src_obj_path.appends(opts_.prefix, src_path);
  dst_obj_path.appends(opts_.prefix, dst_path);
  return DO_OSS_CALL(copy_object, src_obj_path, dst_obj_path, overwrite,
                     set_mime);
}

int OssStore::init_multipart_upload(std::string_view path, void **context) {
  int r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(init_multipart_upload, path.substr(1), context);
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(init_multipart_upload, obj_path, context);
  }
  if (r == 0 && context && *context != nullptr) {
    std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
    OssStoreSharedState::MpuTrackInfo info;
    info.path = std::string(path);
    shared_->mpu_tracks[*context] = std::move(info);
  }
  return r;
}

ssize_t OssStore::upload_part(void *context, const struct iovec *iov,
                              int iovcnt, int part_number,
                              uint64_t *expected_crc64) {
  std::string part_etag;
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = &part_etag;
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = DO_OSS_CALL(upload_part, context, iov, iovcnt, part_number, opts);
  if (r > 0) {
    {
      std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
      auto it = shared_->mpu_tracks.find(context);
      if (it != shared_->mpu_tracks.end()) {
        it->second.part_sizes[part_number] = static_cast<uint64_t>(r);
        if (!part_etag.empty()) {
          it->second.part_etags[part_number] = std::move(part_etag);
        }
      }
    }
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  return r;
}

ssize_t OssStore::upload_part_from_fd(void *context, int fd, off_t offset,
                                      size_t count, int part_number,
                                      uint64_t *expected_crc64) {
  FdWriterCtx ctx{fd, offset, count, expected_crc64};
  BodyWriter writer{&ctx, &fd_body_writer_cb};
  std::string part_etag;
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = &part_etag;
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r =
      DO_OSS_CALL(upload_part, context, count, part_number, writer, opts);
  if (r > 0) {
    {
      std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
      auto it = shared_->mpu_tracks.find(context);
      if (it != shared_->mpu_tracks.end()) {
        it->second.part_sizes[part_number] = static_cast<uint64_t>(r);
        if (!part_etag.empty()) {
          it->second.part_etags[part_number] = std::move(part_etag);
        }
      }
    }
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write_from_disk, Metric::kOssMetrics,
                                 time_before_req, r);
  }
  return r;
}

void OssStore::set_mpu_copy_source_etag(void *context,
                                        std::string expected_etag) {
  std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
  auto it = shared_->mpu_tracks.find(context);
  if (it != shared_->mpu_tracks.end()) {
    it->second.previous_etag = expected_etag;
    it->second.copy_source_if_match_etag = std::move(expected_etag);
  }
}

ssize_t OssStore::put_zero_object_stream(std::string_view path, size_t size,
                                         uint64_t *expected_crc64,
                                         std::string *etag) {
  if (size == 0) {
    struct iovec iov { nullptr, 0 };
    return put_object(path, &iov, 1, expected_crc64, 0, etag);
  }
  int zfd = ::open("/dev/zero", O_RDONLY | O_CLOEXEC);
  if (zfd < 0) return -errno;
  DEFER(::close(zfd));
  return put_object_from_fd(path, zfd, 0, size, expected_crc64, etag);
}

int OssStore::upload_part_copy(void *context, off_t offset, size_t count,
                               int part_number, uint64_t *crc64_out) {
  std::string track_path;
  std::string expected_src_etag;
  {
    std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
    auto it = shared_->mpu_tracks.find(context);
    if (it != shared_->mpu_tracks.end()) {
      track_path = it->second.path;
      expected_src_etag = it->second.copy_source_if_match_etag;
    }
  }
  if (!expected_src_etag.empty() && !track_path.empty()) {
    ObjHeaderMeta hm;
    int hr = head_object(track_path, hm);
    if (hr < 0) return hr;
    if (hm.etag != expected_src_etag) {
      LOG_WARN("upload_part_copy CopySourceIfMatch mismatch on `: expected=` actual=`",
               track_path, expected_src_etag, hm.etag);
      return -ESTALE;
    }
  }
  ObjectPartCopyOptions copy_opts;
  int r = DO_OSS_CALL(upload_part_copy, context, offset, count, part_number,
                      std::string_view{}, copy_opts);
  if (r == 0 && !expected_src_etag.empty() && !track_path.empty()) {
    // P37-11: Post-copy ETag fence catches concurrent overwrite during the
    // UploadPartCopy RTT when Photon's OSS client lacks CopySourceIfMatch.
    ObjHeaderMeta hm_post;
    int hr2 = head_object(track_path, hm_post);
    if (hr2 < 0) return hr2;
    if (hm_post.etag != expected_src_etag) {
      LOG_WARN("upload_part_copy post-copy ETag changed on `: expected=` actual=`",
               track_path, expected_src_etag, hm_post.etag);
      return -ESTALE;
    }
  }
  if (r == 0) {
    {
      std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
      auto it = shared_->mpu_tracks.find(context);
      if (it != shared_->mpu_tracks.end()) {
        it->second.part_sizes[part_number] = static_cast<uint64_t>(count);
      }
    }
    if (crc64_out && copy_opts.crc64.has_value()) {
      *crc64_out = copy_opts.crc64.value();
    }
  }
  FAULT_INJECTION(FI_RandomWrite_Copy_Part_No_Crc, [&]() {
    if (r == 0 && crc64_out) *crc64_out = ~0ULL;
  });
  return r;
}

int OssStore::complete_multipart_upload(void *context, uint64_t *expected_crc64,
                                        std::string *etag) {
  OssStoreSharedState::MpuTrackInfo track;
  bool have_track = false;
  {
    std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
    auto it = shared_->mpu_tracks.find(context);
    if (it != shared_->mpu_tracks.end()) {
      track = std::move(it->second);
      shared_->mpu_tracks.erase(it);
      have_track = true;
    }
  }
  ObjectUploadOptions opts;
  opts.expected_crc64 = expected_crc64;
  opts.etag = etag;
  int r = DO_OSS_CALL(complete_multipart_upload, context, opts);
  const bool ambiguous =
      (r == -EIO || r == -ETIMEDOUT || r == -ECONNRESET || r == -EPIPE ||
       r == -EAGAIN || r == -ENOENT || r == -ECOMM);
  if (ambiguous && have_track && !track.path.empty() &&
      !track.part_sizes.empty()) {
    uint64_t expected_size = 0;
    for (const auto &kv : track.part_sizes) expected_size += kv.second;
    ObjHeaderMeta hm;
    if (head_object(track.path, hm) == 0 &&
        static_cast<uint64_t>(hm.size) == expected_size && !hm.etag.empty()) {
      // P52 (P1-12): Verify regular object type (reject Symlink/directory
      // replacement when verifying ambiguous CompleteMultipartUpload).
      if ((!hm.type.empty() && hm.type == "Symlink") ||
          (!track.path.empty() && track.path.back() == '/')) {
        LOG_WARN("OssStore complete_multipart_upload verify rejected non-reg object ` (type=`)",
                 track.path, hm.type);
        return r;
      }
      std::string norm_hm_etag;
      // G71-P2-03: Enforce strong ETag (reject weak W/"..." or malformed ETags).
      if (!parse_strong_etag(hm.etag, &norm_hm_etag)) {
        LOG_WARN("OssStore complete_multipart_upload verify rejected weak/invalid ETag on `: `",
                 track.path, hm.etag);
        return r;
      }
      std::string norm_prev_etag;
      (void)parse_strong_etag(track.previous_etag, &norm_prev_etag);
      const bool prev_conflict =
          (!norm_prev_etag.empty() && norm_hm_etag == norm_prev_etag);
      bool verified = false;
      if (!prev_conflict) {
        if (track.part_etags.size() == track.part_sizes.size()) {
          std::vector<std::string> ordered_etags;
          ordered_etags.reserve(track.part_etags.size());
          bool all_parts_strong = true;
          for (const auto &kv : track.part_etags) {
            std::string part_norm;
            if (!parse_strong_etag(kv.second, &part_norm)) {
              all_parts_strong = false;
              break;
            }
            ordered_etags.push_back(std::move(part_norm));
          }
          if (all_parts_strong) {
            const std::string expected_mp_etag =
                clouddrive::s3_compute_multipart_etag(ordered_etags);
            if (!expected_mp_etag.empty() &&
                strcasecmp(norm_hm_etag.c_str(), expected_mp_etag.c_str()) ==
                    0) {
              verified = true;
            }
          }
        }
        // Fallback when part ETags were unavailable (e.g. UploadPartCopy):
        // require an exact non-zero CRC64 match + part-count ETag suffix!
        if (!verified && expected_crc64 != nullptr && hm.crc64 != 0 &&
            hm.crc64 == *expected_crc64) {
          const std::string suffix =
              "-" + std::to_string(track.part_sizes.size());
          if (norm_hm_etag.size() > suffix.size() &&
              norm_hm_etag.compare(norm_hm_etag.size() - suffix.size(),
                                   suffix.size(), suffix) == 0) {
            verified = true;
          }
        }
      }
      if (verified) {
        LOG_WARN(
            "OssStore complete_multipart_upload ambiguous err ` verified "
            "committed via HEAD: path=` size=` etag=`",
            r, track.path, expected_size, hm.etag);
        if (etag) *etag = hm.etag;
        r = 0;
      }
    }
  }
  if (r == 0 && etag && !etag->empty() && !parse_strong_etag(*etag)) {
    LOG_ERROR("OssStore complete_multipart_upload returned weak/invalid ETag: `",
              *etag);
    etag->clear();
    return -EIO;
  }
  if (r == 0 && have_track && !track.path.empty()) {
    for (const auto &peer : shared_->hardlink_reg->peer_paths(track.path)) {
      if (peer != track.path) {
        int cpr = copy_object(track.path, peer, /*overwrite=*/true,
                              /*set_mime=*/false);
        if (cpr < 0) {
          LOG_ERROR("Failed to propagate complete_multipart_upload from ` to hardlink peer `: `",
                    track.path, peer, cpr);
          return cpr;
        }
      }
    }
  }
  return r;
}

int OssStore::abort_multipart_upload(void *context) {
  {
    std::lock_guard<std::mutex> lk(shared_->mpu_track_mu);
    shared_->mpu_tracks.erase(context);
  }
  return DO_OSS_CALL(abort_multipart_upload, context);
}

int OssStore::rename_object(std::string_view src_path,
                            std::string_view dst_path, bool set_mime,
                            bool /*dst_exists*/) {
  int r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(rename_object, src_path.substr(1), dst_path.substr(1),
                    set_mime);
  } else {
    estring src_obj_path, dst_obj_path;
    src_obj_path.appends(opts_.prefix, src_path);
    dst_obj_path.appends(opts_.prefix, dst_path);
    r = DO_OSS_CALL(rename_object, src_obj_path, dst_obj_path, set_mime);
  }
  if (r == 0) {
    std::string sp(src_path), dp(dst_path);
    while (sp.size() > 1 && sp.back() == '/') sp.pop_back();
    while (dp.size() > 1 && dp.back() == '/') dp.pop_back();
    (void)shared_->hardlink_reg->rename_path(sp, dp);
    // P64 (G63-P0-14): Migrate or delete remote .ossfs2-xattr/ sidecar on
    // rename so xattrs follow the renamed object and dst never inherits stale
    // sidecars from a deleted earlier object.
    bool had_cached_xattrs = false;
    std::string encoded_sidecar;
    {
      std::unique_lock<std::shared_mutex> xlk(shared_->xattr_mu);
      auto xit = shared_->object_xattrs.find(sp);
      if (xit != shared_->object_xattrs.end()) {
        had_cached_xattrs = true;
        shared_->object_xattrs[dp] = std::move(xit->second);
        shared_->object_xattrs.erase(xit);
        encoded_sidecar = serialize_oss_xattr_map(shared_->object_xattrs[dp]);
        shared_->xattr_hydrated_keys.insert(dp);
      } else {
        shared_->object_xattrs.erase(dp);
        shared_->xattr_hydrated_keys.erase(dp);
      }
      shared_->xattr_hydrated_keys.erase(sp);
    }
    if (oss_client_ && sp.find("/.ossfs2-xattr/") == std::string::npos &&
        dp.find("/.ossfs2-xattr/") == std::string::npos) {
      std::string src_sc = oss_xattr_sidecar_path(sp);
      std::string dst_sc = oss_xattr_sidecar_path(dp);
      if (had_cached_xattrs && !encoded_sidecar.empty()) {
        struct iovec iov {
          encoded_sidecar.data(), encoded_sidecar.size()
        };
        (void)put_object(dst_sc, &iov, 1, nullptr, 0600, nullptr);
        (void)delete_object(src_sc);
      } else {
        // Check if a cold remote sidecar exists at src_sc; move it or remove
        // any stale dst_sc.
        ObjHeaderMeta hmeta{};
        if (head_object(src_sc, hmeta) == 0 && hmeta.size > 0 &&
            hmeta.size <= kMaxObjectXattrBudgetBytes + 4096) {
          std::string buf(hmeta.size, '\0');
          struct iovec riov {
            buf.data(), buf.size()
          };
          if (get_object_range(src_sc, &riov, 1, 0) ==
              static_cast<ssize_t>(hmeta.size)) {
            (void)put_object(dst_sc, &riov, 1, nullptr, 0600, nullptr);
          }
          (void)delete_object(src_sc);
        } else {
          (void)delete_object(dst_sc);
        }
      }
    }
  }
  return r;
}

int OssStore::delete_objects_under_dir(
    std::string_view path, const std::vector<std::string_view> &objects) {
  estring dir_prefix;
  dir_prefix.appends(MAKE_CCL(!opts_.prefix.empty(), opts_.prefix, "/"),
                     path.substr(1), MAKE_CCL(path.back() != '/', "/"));

  int r = DO_OSS_CALL(delete_objects, objects, dir_prefix);
  if (r == 0) {
    // P38-8 + P64 (G63-P0-14): Clean up xattr, hydration cache, remote sidecar
    // objects, & hardlink registry state for bulk-deleted objects.
    std::string norm_dir(path);
    if (norm_dir.empty() || norm_dir.front() != '/') norm_dir.insert(0, "/");
    if (norm_dir.back() != '/') norm_dir.push_back('/');
    std::vector<std::string> sidecars_to_delete;
    {
      std::unique_lock<std::shared_mutex> xlk(shared_->xattr_mu);
      for (const auto &obj : objects) {
        std::string full = norm_dir;
        full.append(obj.data(), obj.size());
        while (full.size() > 1 && full.back() == '/') full.pop_back();
        if (full.find("/.ossfs2-xattr/") == std::string::npos) {
          if (shared_->object_xattrs.count(full) != 0 ||
              shared_->xattr_hydrated_keys.count(full) == 0) {
            sidecars_to_delete.push_back(oss_xattr_sidecar_path(full));
          }
        }
        shared_->object_xattrs.erase(full);
        shared_->xattr_hydrated_keys.erase(full);
        (void)shared_->hardlink_reg->unregister_path_with_promotion(full);
      }
    }
    if (oss_client_ && !sidecars_to_delete.empty()) {
      for (const auto &sc : sidecars_to_delete) {
        (void)delete_object(sc);
      }
    }
  }
  return r;
}

int OssStore::delete_object(std::string_view path) {
  int r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(delete_object, path.substr(1));
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(delete_object, obj_path);
  }
  if (r == 0 || r == -ENOENT) {
    std::string p(path);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    (void)shared_->hardlink_reg->unregister_path_with_promotion(p);
    {
      std::unique_lock<std::shared_mutex> xlk(shared_->xattr_mu);
      shared_->object_xattrs.erase(p);
      shared_->xattr_hydrated_keys.erase(p);
    }
    if (oss_client_ && p.find("/.ossfs2-xattr/") == std::string::npos) {
      std::string sc = oss_xattr_sidecar_path(p);
      if (opts_.prefix.empty()) {
        (void)DO_OSS_CALL(delete_object, sc.substr(1));
      } else {
        estring sc_obj;
        sc_obj.appends(opts_.prefix, sc);
        (void)DO_OSS_CALL(delete_object, sc_obj);
      }
    }
  }
  return r;
}

// oss stat function will check both file and dir
int OssStore::stat(std::string_view path, struct stat *buf, std::string *etag) {
  int r = oss_stat_file(path, buf, etag);
  if (r == 0 || r != -ENOENT) return r;
  return oss_stat_dir(path, buf);
}

int OssStore::list_dir(std::string_view path, ObjectList &results,
                       std::string *context) {
  estring dir_prefix;
  dir_prefix.appends(MAKE_CCL(!opts_.prefix.empty(), opts_.prefix, "/"),
                     path.substr(1), MAKE_CCL(path.back() != '/', "/"));
  int dir_depth = std::count(path.begin(), path.end(), '/');

  results.reserve(opts_.max_list_ret_cnt);
  auto callback = [&](const ListObjectsCBParameters &params) {
    auto name = params.key.substr(dir_prefix.size());
    if (params.is_com_prefix) {
      if (name.size() > 0 && name.back() == '/') name.remove_suffix(1);
      if (name == ".ossfs2-xattr") return 0;
      if (is_obj_name_valid(name)) {
        results.emplace_back(name, 0, timespec{}, DT_DIR, CompactEtag{});
      } else {
        LOG_WARN("skipped dir obj ` in list results under prefix `", params.key,
                 dir_prefix);
      }
    } else {
      if (is_obj_name_valid(name)) {
        unsigned char type =
            (opts_.enable_symlink && params.type == kOssObjectTypeSymlink)
                ? DT_LNK
                : DT_REG;
        size_t file_size = params.size;
        if (type == DT_LNK) {
          // Compute relative symlink size.
          file_size = symlink_size_with_root_backtrack(file_size, dir_depth);
        }
        results.emplace_back(name, file_size, timespec{params.mtime, 0}, type,
                             CompactEtag(params.etag));
      } else if (name.size() > 0) {
        LOG_WARN("skipped file obj ` in list results under prefix `",
                 params.key, dir_prefix);
      }
    }

    FAULT_INJECTION(FI_Readdir_list_Delay,
                    []() { photon::thread_usleep(1000 * 300); });

    return 0;
  };

  // List only once if context is provided.
  return oss_list_objects(dir_prefix, callback, true /*delimiter*/,
                          0 /*default max-keys*/, context);
}

int OssStore::check_bucket(bool allow_auto_create) {
  // P30 (P1): Cache verified bucket probes in InitProbeCache keyed by
  // `(endpoint, bucket, prefix, creds_fingerprint)` so credential re-checks
  // and multi-mount cold starts avoid redundant list storms.
  const std::string probe_key = InitProbeCache::make_key(
      opts_.endpoint, opts_.bucket, opts_.prefix, creds_fingerprint());
  if (!allow_auto_create) {
    InitProbeEntry cached;
    if (InitProbeCache::global().lookup(probe_key, &cached) &&
        cached.reachable && cached.last_err == 0) {
      return 0;
    }
  }
  // P35-11 + P42-1: Wire PrefixPreparationDeadlineQueue + background watchdog
  // with real saturation propagation (-EAGAIN) and deadline timeout tracking.
  PrefixPreparationDeadlineQueue::global().start_watchdog(200);
  const uint64_t prep_deadline_ms =
      static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count()) +
      15000ULL;
  auto prep_timed_out = std::make_shared<std::atomic<bool>>(false);
  int enq_rc = PrefixPreparationDeadlineQueue::global().enqueue(
      opts_.bucket, opts_.prefix, prep_deadline_ms,
      [prep_timed_out](int err) {
        if (err == -ETIMEDOUT) {
          prep_timed_out->store(true, std::memory_order_release);
        }
      });
  if (enq_rc < 0) {
    return enq_rc;
  }
  int final_rc = 0;
  DEFER({
    (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
        opts_.bucket, opts_.prefix, final_rc);
    if (final_rc < 0) {
      (void)PrefixPreparationDeadlineQueue::global().expire_overdue();
    }
  });

  auto noop = [prep_timed_out](const ListObjectsCBParameters &) {
    if (prep_timed_out->load(std::memory_order_acquire)) {
      errno = ETIMEDOUT;
      return -1;
    }
    return 0;
  };
  std::string marker;  // provide marker to do one time list only
  estring obj_path;
  if (!opts_.prefix.empty()) obj_path.appends(opts_.prefix, "/");

  int r = oss_list_objects(obj_path, noop, false, 1, &marker);
  // G71-P1-06: Honor prep_timed_out even if oss_list_objects returned 0 after
  // exceeding the prefix preparation deadline.
  if (prep_timed_out->load(std::memory_order_acquire)) {
    final_rc = -ETIMEDOUT;
    LOG_ERROR("oss check_bucket timed out: `",
              format_init_error_json(InitErrorCode::kRequestTimeout,
                                     "OSS check_bucket prefix deadline",
                                     ETIMEDOUT));
    return -ETIMEDOUT;
  }
  if (r < 0 && r != -ENOENT) {
    InitErrorCode ic = classify_errno_init_error(r);
    LOG_ERROR("oss check_bucket failed: ` (deferrable=`)",
              format_init_error_json(ic, "OSS ListObjects bucket probe", -r),
              is_deferrable_init_error(ic, InitStage::kHeadBucket, false) ? 1
                                                                          : 0);
  }
  FAULT_INJECTION(FI_Check_Bucket_List_Not_Found, [&]() { r = -ENOENT; });
  if (r == -ENOENT && opts_.auto_create_bucket && allow_auto_create) {
    LOG_INFO("bucket ` not found, auto creating (agentic_bucket=`)",
             opts_.bucket, opts_.agentic_bucket);
    int cr = DO_OSS_CALL(put_bucket, opts_.agentic_bucket);
    // -ENOTSUP maps from HTTP 409 (bucket already exists), treat as success.
    if (cr < 0 && cr != -ENOTSUP) {
      LOG_ERROR("failed to auto create bucket `, error `", opts_.bucket, cr);
      final_rc = cr;
      return cr;
    }
    r = 0;
  }
  final_rc = r;
  if (r == 0) {
    InitProbeEntry ent;
    ent.reachable = true;
    ent.last_err = 0;
    InitProbeCache::global().record(probe_key, std::move(ent));
  }
  return r;
}

int OssStore::delete_bucket() {
  return DO_OSS_CALL(delete_bucket);
}

int OssStore::is_dir_empty(std::string_view path, bool &is_empty) {
  estring dir_prefix;
  dir_prefix.appends(MAKE_CCL(!opts_.prefix.empty(), opts_.prefix, "/"),
                     path.substr(1), MAKE_CCL(path.back() != '/', "/"));

  is_empty = true;
  auto callback = [&](const ListObjectsCBParameters &params) {
    auto name = params.key.substr(dir_prefix.size());
    if (name.empty()) return 0;  // just ignore dir/ itself
    is_empty = false;
    errno = EINTR;
    return -1;
  };

  std::string context;
  int r = 0, ret_cnt = 2;
  do {
    r = oss_list_objects(dir_prefix, callback, false /*no delimiter*/, ret_cnt,
                         &context);
    if (r < 0) break;
    ret_cnt = std::min(ret_cnt * 4, 100);
  } while (!context.empty());

  if (r == -EINTR && !is_empty) {
    return 0;
  }
  return r;
}

int OssStore::list_dir_descendants(std::string_view path,
                                   std::vector<std::string> &results,
                                   std::function<bool()> checker,
                                   bool *is_dirobj) {
  estring dir_prefix;
  dir_prefix.appends(MAKE_CCL(!opts_.prefix.empty(), opts_.prefix, "/"),
                     path.substr(1), MAKE_CCL(path.back() != '/', "/"));

  if (is_dirobj) *is_dirobj = false;
  bool checker_alarmed = false;
  auto callback = [&](const ListObjectsCBParameters &params) {
    if (checker && !checker()) {
      checker_alarmed = true;
      errno = EINTR;
      return -1;
    }
    auto name = params.key.substr(dir_prefix.size());
    if (!name.empty()) {
      results.emplace_back(name);
    } else if (is_dirobj) {
      *is_dirobj = true;
    }
    return 0;
  };

  int r = oss_list_objects(dir_prefix, callback, false /*no delimiter*/);
  if (checker_alarmed && r == -EINTR) r = 0;
  return r;
}

int OssStore::oss_stat_file(std::string_view path, struct stat *buf,
                            std::string *etag) {
  ObjectMeta meta;
  int r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(get_object_meta, path.substr(1), meta);
    if (r < 0) return r;
  } else {
    estring obj_path;
    obj_path.appends(opts_.prefix, path);
    r = DO_OSS_CALL(get_object_meta, obj_path, meta);
    if (r < 0) return r;
  }

  if (buf) {
    buf->st_size = meta.size;
    buf->st_mtime = meta.mtime;
    buf->st_atim = buf->st_mtim;
    buf->st_ctim = buf->st_mtim;
    if (path.back() == '/') {
      // For object with '/' suffix, it's always treated as a directory.
      buf->st_mode = kOssDirMode;
    } else {
      if (opts_.enable_symlink && meta.type == kOssObjectTypeSymlink) {
        // The path is start with '/'.
        int dir_depth = std::count(path.begin(), path.end(), '/') - 1;
        buf->st_size =
            symlink_size_with_root_backtrack(buf->st_size, dir_depth);
        buf->st_mode = kOssSymlinkMode;
      } else {
        buf->st_mode = kOssFileMode;
      }
    }
  }

  if (etag) {
    *etag = meta.etag;
  }
  return 0;
}

int OssStore::oss_stat_dir(std::string_view path, struct stat *buf) {
  bool existed = false;
  auto callback = [&](const ListObjectsCBParameters &params) {
    existed = true;
    errno = EINTR;
    return -1;
  };

  estring dir_prefix;
  dir_prefix.appends(MAKE_CCL(!opts_.prefix.empty(), opts_.prefix, "/"),
                     path.substr(1), MAKE_CCL(path.back() != '/', "/"));

  std::string context;
  int r = 0, ret_cnt = 1;
  do {
    r = oss_list_objects(dir_prefix, callback, false /*no delimiter*/, ret_cnt,
                         &context);
    if (r < 0) break;
    ret_cnt = std::min(ret_cnt * 4, 100);
  } while (!context.empty());

  if (existed) {
    if (buf) {
      buf->st_mode = kOssDirMode;
      buf->st_size = 0;
    }
    return 0;
  }
  if (r == 0) {
    r = -ENOENT;
  }
  return r;
}

int OssStore::get_symlink(std::string_view path, std::string &target) {
  if (!opts_.enable_symlink) return -EOPNOTSUPP;

  int r = 0;
  std::string original_oss_target;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(get_symlink, path.substr(1), original_oss_target);
  } else {
    r = DO_OSS_CALL(get_symlink, opts_.prefix + path, original_oss_target);
  }

  if (r < 0) return r;

  if (!opts_.prefix.empty()) {
    if (!is_subdir(opts_.prefix, original_oss_target)) {
      LOG_ERROR("skipped invalid symlink target ` -> `", path,
                original_oss_target);
      return -EINVAL;
    }
    target = original_oss_target.substr(opts_.prefix.size() + 1);
  } else {
    target = original_oss_target;
  }

  if (!is_oss_symlink_target_valid(target, true)) {
    LOG_ERROR("skipped invalid symlink target ` -> `", path,
              original_oss_target);
    return -EINVAL;
  }

  // For oss symlink, we backtrack the path to the root and concat the target.
  int dir_depth = std::count(path.begin(), path.end(), '/') - 1;

  // The maximum length of an OSS object key is 1023 characters.
  // Therefore, the maximum depth of a valid file system path is limited to 512.
  // This is defensive code; theoretically, the link length should never
  // exceed PATH_MAX.
  if (dir_depth * 3 + target.size() > PATH_MAX) {
    LOG_ERROR("skipped too long symlink target ` -> `", path,
              original_oss_target);
    return -ENAMETOOLONG;
  }

  std::string result;
  for (int i = 0; i < dir_depth; i++) {
    result.append("../");
  }
  target.insert(0, result);

  return 0;
}

ssize_t OssStore::put_symlink(std::string_view path, std::string_view target) {
  if (!opts_.enable_symlink) return -EOPNOTSUPP;

  std::filesystem::path target_path(target);
  std::filesystem::path base(path.substr(1));
  auto normalized = (base.parent_path() / target_path).lexically_normal();
  auto oss_target = normalized.string();

  LOG_DEBUG("put oss symlink ` -> `(`)", path, oss_target, target);

  if (starts_with_dotdot(normalized) ||
      !is_oss_symlink_target_valid(oss_target, false)) {
    LOG_ERROR("invalid oss symlink target ` -> `(`)", path, oss_target, target);
    return -EINVAL;
  }

  int r = 0;
  if (opts_.prefix.empty()) {
    r = DO_OSS_CALL(put_symlink, path.substr(1), oss_target);
  } else {
    r = DO_OSS_CALL(put_symlink, opts_.prefix + path,
                    opts_.prefix + "/" + oss_target);
  }

  if (r < 0) return r;

  int dir_depth = std::count(path.begin(), path.end(), '/') - 1;
  return symlink_size_with_root_backtrack(oss_target.size(), dir_depth);
}

int OssStore::oss_list_objects(std::string_view prefix, ListObjectsCallback cb,
                               bool delimiter, int max_keys,
                               std::string *context) {
  ListObjectsParameters params;
  params.max_keys = max_keys;
  params.slash_delimiter = delimiter;
  params.ver = opts_.use_list_obj_v2 ? 2 : 1;
  return DO_OSS_CALL(list_objects, prefix, cb, params, context);
}

size_t OssStore::symlink_size_with_root_backtrack(
    size_t oss_symlink_target_size, int symlink_parent_depth) {
  size_t res = oss_symlink_target_size;
  if (opts_.prefix.empty()) {
    res = oss_symlink_target_size + symlink_parent_depth * 3;
  } else {
    if (oss_symlink_target_size > opts_.prefix.size()) {
      res = oss_symlink_target_size + symlink_parent_depth * 3 -
            opts_.prefix.size() - 1;
    }
  }
  return res;
}

bool OssStore::is_oss_symlink_target_valid(std::string_view target,
                                           bool validate_components) {
  if (target.empty()) return false;
  if (target.front() == '/') return false;
  size_t real_size = opts_.prefix.empty()
                         ? target.size()
                         : target.size() + opts_.prefix.size() + 1;
  if (real_size > kOssMaxObjectKeyLength) return false;

  if (validate_components) {
    auto components = split_string(target, "/");
    for (size_t i = 0; i < components.size(); i++) {
      // Allow empty component at the end.
      if (i != components.size() - 1 && components[i].empty()) return false;
      if (components[i] == "." || components[i] == "..") {
        return false;
      }
    }
  }
  return true;
}

int OssStore::truncate_object(std::string_view path, size_t to_size) {
  // OSS only supports truncate to 0.
  if (to_size != 0) {
    LOG_WARN("OSS only supports truncate to 0, path: `, to_size: `", path,
             to_size);
    return -ENOTSUP;
  }

  // Write empty object (equivalent to delete and create empty file).
  // Only supports Normal object.
  iovec iov{nullptr, 0};
  uint64_t expected_crc64 = 0;
  ssize_t ret = put_object(path, &iov, 1, &expected_crc64);
  if (ret < 0) {
    LOG_ERROR("Failed to truncate OSS object to 0, path: `, ret: `", path, ret);
    return ret;
  }

  return 0;
}

IObjStore *new_oss_store(const char *key, const char *key_secret,
                         const ObjStoreOptions &options) {
  auto auth = new_basic_oss_authenticator({key, key_secret});
  if (options.use_auth_cache) {
    auth = new_cached_oss_authenticator(auth);
  }
  return new OssStore(options, auth);
}

int OssStore::rename_dir(std::string_view src_path, std::string_view dst_path,
                         bool /*dst_exists*/) {
  LOG_ERROR("rename_dir is not supported in OSS mode");
  return -ENOTSUP;
}

int OssStore::set_permission(std::string_view path, mode_t mode) {
  LOG_WARN("OSS does not support chmod. path: `", path);
  return -ENOTSUP;
}

int OssStore::set_owner(std::string_view path, uid_t uid, gid_t gid,
                        int to_set) {
  LOG_WARN("OSS does not support chown. path: `", path);
  return -ENOTSUP;
}

// P30 (P1): Native OssStore POSIX hardlink parity using HardlinkRegistry +
// server-side CopyObject (non-overwriting) so `link(2)` works cleanly outside
// CloudDrive mode as well.
int OssStore::create_hardlink(std::string_view src_path,
                              std::string_view dst_path,
                              uint32_t *nlink_out) {
  if (src_path.empty() || dst_path.empty()) return -EINVAL;
  if (src_path == dst_path) return -EEXIST;
  struct stat st {};
  int sr = stat(src_path, &st, nullptr);
  if (sr < 0) return sr;
  if (S_ISDIR(st.st_mode)) return -EPERM;

  int cr = copy_object(src_path, dst_path, /*overwrite=*/false,
                       /*set_mime=*/false);
  if (cr < 0) return cr;

  std::string gid;
  std::vector<std::string> refs;
  int rr = shared_->hardlink_reg->register_link(
      std::string(src_path), std::string(dst_path), &gid, &refs);
  if (rr < 0) {
    (void)delete_object(dst_path);
    return rr;
  }
  // Share existing xattrs onto the linked peer (in-memory & durable sidecar).
  std::string peer_encoded_sidecar;
  {
    std::string norm_src(src_path);
    std::string norm_dst(dst_path);
    while (norm_src.size() > 1 && norm_src.back() == '/') norm_src.pop_back();
    while (norm_dst.size() > 1 && norm_dst.back() == '/') norm_dst.pop_back();
    (void)hydrate_xattrs_if_needed(norm_src);
    std::unique_lock<std::shared_mutex> xlk(shared_->xattr_mu);
    auto xit = shared_->object_xattrs.find(norm_src);
    if (xit != shared_->object_xattrs.end() && !xit->second.empty()) {
      shared_->object_xattrs[norm_dst] = xit->second;
      shared_->xattr_hydrated_keys.insert(norm_dst);
      peer_encoded_sidecar = serialize_oss_xattr_map(xit->second);
    }
  }
  if (oss_client_ && !peer_encoded_sidecar.empty()) {
    std::string norm_dst(dst_path);
    while (norm_dst.size() > 1 && norm_dst.back() == '/') norm_dst.pop_back();
    struct iovec iov {
      peer_encoded_sidecar.data(), peer_encoded_sidecar.size()
    };
    ssize_t pr =
        put_object(oss_xattr_sidecar_path(norm_dst), &iov, 1, nullptr, 0600,
                   nullptr);
    if (pr < 0) {
      LOG_WARN("create_hardlink failed to persist peer xattr sidecar for `: `",
               norm_dst, pr);
    }
  }
  if (nlink_out) {
    *nlink_out = std::max<uint32_t>(2u, static_cast<uint32_t>(refs.size()));
  }
  return 0;
}

// P30 (P1) + P33-9 + P60 (N-P0-12): Native OssStore xattr parity with durable
// OSS sidecar persistence (`.ossfs2-xattr/<hex-key>`) so xattrs survive
// remounts while preserving fast in-memory shared cache coherency.
namespace {
std::string oss_xattr_sidecar_path(std::string_view key) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out = "/.ossfs2-xattr/";
  out.reserve(out.size() + key.size() * 2);
  for (unsigned char c : key) {
    out.push_back(kHex[c >> 4]);
    out.push_back(kHex[c & 0x0F]);
  }
  return out;
}

std::string serialize_oss_xattr_map(
    const std::map<std::string, std::string> &xm) {
  std::string buf;
  uint32_t count = static_cast<uint32_t>(xm.size());
  buf.append(reinterpret_cast<const char *>(&count), sizeof(count));
  for (const auto &[k, v] : xm) {
    uint32_t kl = static_cast<uint32_t>(k.size());
    uint32_t vl = static_cast<uint32_t>(v.size());
    buf.append(reinterpret_cast<const char *>(&kl), sizeof(kl));
    buf.append(reinterpret_cast<const char *>(&vl), sizeof(vl));
    buf.append(k);
    buf.append(v);
  }
  return buf;
}

bool deserialize_oss_xattr_map(std::string_view data,
                               std::map<std::string, std::string> *out) {
  if (!out || data.size() < sizeof(uint32_t)) return false;
  uint32_t count = 0;
  std::memcpy(&count, data.data(), sizeof(count));
  if (count > 256) return false;
  size_t off = sizeof(uint32_t);
  std::map<std::string, std::string> parsed;
  for (uint32_t i = 0; i < count; ++i) {
    if (off + 8 > data.size()) return false;
    uint32_t kl = 0, vl = 0;
    std::memcpy(&kl, data.data() + off, 4);
    std::memcpy(&vl, data.data() + off + 4, 4);
    off += 8;
    if (kl > 256 || vl > 65536 || off + kl + vl > data.size()) return false;
    std::string k(data.data() + off, kl);
    off += kl;
    std::string v(data.data() + off, vl);
    off += vl;
    parsed[std::move(k)] = std::move(v);
  }
  *out = std::move(parsed);
  return true;
}
}  // namespace

int OssStore::hydrate_xattrs_if_needed(const std::string &key) {
  if (!oss_client_) return 0;
  {
    std::shared_lock<std::shared_mutex> rlk(shared_->xattr_mu);
    if (shared_->xattr_hydrated_keys.count(key) != 0) return 0;
  }
  // P64 (G63-P0-14): HEAD the sidecar first to obtain its exact byte size so
  // get_object_range() never fails with short-read rejection on remount!
  const std::string sp = oss_xattr_sidecar_path(key);
  ObjHeaderMeta hmeta{};
  int hr = head_object(sp, hmeta);
  if (hr == -ENOENT) {
    std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
    shared_->xattr_hydrated_keys.insert(key);
    return 0;
  }
  if (hr < 0) {
    // Transient network/auth error: do NOT poison xattr_hydrated_keys!
    return hr;
  }
  if (hmeta.size == 0 || hmeta.size > kMaxObjectXattrBudgetBytes + 4096) {
    std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
    shared_->xattr_hydrated_keys.insert(key);
    return 0;
  }
  std::string buf(hmeta.size, '\0');
  struct iovec iov {
    buf.data(), buf.size()
  };
  ssize_t rn = get_object_range(sp, &iov, 1, 0);
  if (rn == -ENOENT) {
    std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
    shared_->xattr_hydrated_keys.insert(key);
    return 0;
  }
  if (rn < 0) {
    return static_cast<int>(rn);
  }
  std::map<std::string, std::string> loaded;
  const bool parsed = deserialize_oss_xattr_map(
      std::string_view(buf.data(), static_cast<size_t>(rn)), &loaded);
  std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
  // Re-check under unique_lock: if a concurrent set_xattr/remove_xattr already
  // mutated and marked this key hydrated, never clobber its newer state!
  if (shared_->xattr_hydrated_keys.count(key) == 0) {
    shared_->xattr_hydrated_keys.insert(key);
    if (parsed) {
      shared_->object_xattrs[key] = std::move(loaded);
    }
  }
  return 0;
}

int OssStore::set_xattr(std::string_view path, const char *name,
                        const char *value, size_t size, int flags) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (size > 0 && !value) return -EINVAL;
  if (path.empty()) return -ENOENT;

  std::string key(path);
  while (key.size() > 1 && key.back() == '/') key.pop_back();
  std::string xname(name);
  if (xname.size() > 255) return -ERANGE;

  // G71-P0-15: Serialize concurrent sidecar mutations per key/hardlink group
  // so concurrent set_xattr/remove_xattr RPCs cannot reorder on OSS.
  std::vector<std::string> targets;
  targets.push_back(key);
  for (const auto &peer : shared_->hardlink_reg->peer_paths(key)) {
    if (peer != key) targets.push_back(peer);
  }
  std::sort(targets.begin(), targets.end());
  targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
  AsyncPathLockTable::Guard xio_guard;
  int lrc = oss_xattr_io_locks().lock_path(
      targets.front(), CancellableAsyncLock::Mode::kExclusive, &xio_guard);
  if (lrc < 0) return lrc;

  {
    std::shared_lock<std::shared_mutex> rlk(shared_->xattr_mu);
    if (shared_->object_xattrs.find(key) == shared_->object_xattrs.end() &&
        key != "/") {
      rlk.unlock();
      struct stat st {};
      int sr = stat(key, &st, nullptr);
      if (sr < 0) return sr;
    }
  }
  // P64 (G63-P0-14): Hydrate existing persisted sidecar before mutating so
  // setting a second key after remount never wipes previously stored xattrs!
  int hyd = hydrate_xattrs_if_needed(key);
  if (hyd < 0) return hyd;

  struct RollbackEntry {
    std::string target;
    bool had_map = false;
    std::map<std::string, std::string> prev_map;
  };
  std::vector<RollbackEntry> rollbacks;
  std::string encoded_sidecar;
  {
    std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
    auto &xm = shared_->object_xattrs[key];
    auto it = xm.find(xname);
    const bool exists = (it != xm.end());
    if ((flags & 0x1 /*XATTR_CREATE*/) && exists) return -EEXIST;
    if ((flags & 0x2 /*XATTR_REPLACE*/) && !exists) return -ENODATA;

    size_t total_bytes = 0;
    for (const auto &kv : xm) {
      if (kv.first == xname) continue;
      total_bytes += kv.first.size() + kv.second.size();
    }
    total_bytes += xname.size() + size;
    if (total_bytes > kMaxObjectXattrBudgetBytes) {
      // P64 (G63-P0-13): Oversized xattr payload maps to -E2BIG (not -ENOSPC).
      return -E2BIG;
    }

    rollbacks.reserve(targets.size());
    for (const auto &t : targets) {
      RollbackEntry rb;
      rb.target = t;
      auto tit = shared_->object_xattrs.find(t);
      if (tit != shared_->object_xattrs.end()) {
        rb.had_map = true;
        rb.prev_map = tit->second;
      }
      rollbacks.push_back(std::move(rb));
    }

    const std::string new_val(value ? value : "", size);
    xm[xname] = new_val;
    shared_->xattr_hydrated_keys.insert(key);
    for (const auto &t : targets) {
      if (t != key) {
        shared_->object_xattrs[t][xname] = new_val;
        shared_->xattr_hydrated_keys.insert(t);
      }
    }
    encoded_sidecar = serialize_oss_xattr_map(xm);
  }
  if (oss_client_ && !encoded_sidecar.empty()) {
    int persist_err = 0;
    for (const auto &t : targets) {
      std::string peer_encoded = encoded_sidecar;
      if (t != key) {
        std::shared_lock<std::shared_mutex> rlk(shared_->xattr_mu);
        auto tit = shared_->object_xattrs.find(t);
        if (tit != shared_->object_xattrs.end()) {
          peer_encoded = serialize_oss_xattr_map(tit->second);
        }
      }
      struct iovec iov {
        peer_encoded.data(), peer_encoded.size()
      };
      ssize_t pr = put_object(oss_xattr_sidecar_path(t), &iov, 1, nullptr, 0600,
                              nullptr);
      if (pr < 0) {
        persist_err = static_cast<int>(pr);
        LOG_ERROR("OssStore set_xattr sidecar persist failed for `: `", t,
                  persist_err);
        break;
      }
    }
    if (persist_err < 0) {
      std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
      for (auto &rb : rollbacks) {
        if (rb.had_map) {
          shared_->object_xattrs[rb.target] = std::move(rb.prev_map);
        } else {
          shared_->object_xattrs.erase(rb.target);
        }
      }
      return persist_err;
    }
  }
  return 0;
}

int OssStore::get_xattr(std::string_view path, const char *name, char *value,
                        size_t size) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (path.empty()) return -ENOENT;
  std::string key(path);
  while (key.size() > 1 && key.back() == '/') key.pop_back();

  int hyd = hydrate_xattrs_if_needed(key);
  if (hyd < 0) return hyd;

  std::shared_lock<std::shared_mutex> rlk(shared_->xattr_mu);
  auto oit = shared_->object_xattrs.find(key);
  if (oit == shared_->object_xattrs.end()) return -ENODATA;
  auto it = oit->second.find(name);
  if (it == oit->second.end()) return -ENODATA;
  const auto &val = it->second;
  if (size == 0) return static_cast<int>(val.size());
  if (size < val.size()) return -ERANGE;
  if (value && !val.empty()) {
    std::memcpy(value, val.data(), val.size());
  }
  return static_cast<int>(val.size());
}

int OssStore::list_xattr(std::string_view path, char *list, size_t size) {
  if (path.empty()) return -ENOENT;
  std::string key(path);
  while (key.size() > 1 && key.back() == '/') key.pop_back();

  int hyd = hydrate_xattrs_if_needed(key);
  if (hyd < 0) return hyd;

  std::shared_lock<std::shared_mutex> rlk(shared_->xattr_mu);
  auto oit = shared_->object_xattrs.find(key);
  if (oit == shared_->object_xattrs.end() || oit->second.empty()) return 0;
  size_t total = 0;
  for (const auto &kv : oit->second) total += kv.first.size() + 1;
  if (size == 0) return static_cast<int>(total);
  if (size < total) return -ERANGE;
  if (list && total > 0) {
    size_t off = 0;
    for (const auto &kv : oit->second) {
      std::memcpy(list + off, kv.first.data(), kv.first.size());
      off += kv.first.size();
      list[off++] = '\0';
    }
  }
  return static_cast<int>(total);
}

int OssStore::remove_xattr(std::string_view path, const char *name) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (path.empty()) return -ENOENT;
  std::string key(path);
  while (key.size() > 1 && key.back() == '/') key.pop_back();

  // G71-P0-15: Serialize concurrent sidecar mutations per key/hardlink group.
  std::vector<std::string> targets;
  targets.push_back(key);
  for (const auto &peer : shared_->hardlink_reg->peer_paths(key)) {
    if (peer != key) targets.push_back(peer);
  }
  std::sort(targets.begin(), targets.end());
  targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
  AsyncPathLockTable::Guard xio_guard;
  int lrc = oss_xattr_io_locks().lock_path(
      targets.front(), CancellableAsyncLock::Mode::kExclusive, &xio_guard);
  if (lrc < 0) return lrc;

  int hyd = hydrate_xattrs_if_needed(key);
  if (hyd < 0) return hyd;

  struct RollbackEntry {
    std::string target;
    bool had_map = false;
    std::map<std::string, std::string> prev_map;
    bool now_empty = false;
    std::string encoded_after;
  };
  std::vector<RollbackEntry> updates;
  {
    std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
    auto oit = shared_->object_xattrs.find(key);
    if (oit == shared_->object_xattrs.end()) return -ENODATA;
    auto it = oit->second.find(name);
    if (it == oit->second.end()) return -ENODATA;

    updates.reserve(targets.size());
    for (const auto &t : targets) {
      RollbackEntry rb;
      rb.target = t;
      auto tit = shared_->object_xattrs.find(t);
      if (tit != shared_->object_xattrs.end()) {
        rb.had_map = true;
        rb.prev_map = tit->second;
      }
      updates.push_back(std::move(rb));
    }

    for (auto &u : updates) {
      auto tit = shared_->object_xattrs.find(u.target);
      if (tit != shared_->object_xattrs.end()) {
        tit->second.erase(name);
        if (tit->second.empty()) {
          shared_->object_xattrs.erase(tit);
          u.now_empty = true;
        } else {
          u.encoded_after = serialize_oss_xattr_map(tit->second);
        }
      } else {
        u.now_empty = true;
      }
    }
  }
  if (oss_client_) {
    int persist_err = 0;
    for (auto &u : updates) {
      std::string sp = oss_xattr_sidecar_path(u.target);
      if (u.now_empty) {
        int dr = delete_object(sp);
        if (dr < 0 && dr != -ENOENT) {
          persist_err = dr;
          LOG_ERROR("OssStore remove_xattr sidecar delete failed for `: `",
                    u.target, persist_err);
          break;
        }
      } else if (!u.encoded_after.empty()) {
        struct iovec iov {
          u.encoded_after.data(), u.encoded_after.size()
        };
        ssize_t pr = put_object(sp, &iov, 1, nullptr, 0600, nullptr);
        if (pr < 0) {
          persist_err = static_cast<int>(pr);
          LOG_ERROR("OssStore remove_xattr sidecar put failed for `: `",
                    u.target, persist_err);
          break;
        }
      }
    }
    if (persist_err < 0) {
      std::unique_lock<std::shared_mutex> wlk(shared_->xattr_mu);
      for (auto &u : updates) {
        if (u.had_map) {
          shared_->object_xattrs[u.target] = std::move(u.prev_map);
        } else {
          shared_->object_xattrs.erase(u.target);
        }
      }
      return persist_err;
    }
  }
  return 0;
}

}  // namespace OssFileSystem

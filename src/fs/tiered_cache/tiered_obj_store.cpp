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

#include "tiered_obj_store.h"

#include <errno.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <vector>

#include "local_ssd_tier.h"

namespace OssFileSystem {
namespace tiered_cache {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

}  // namespace

TieredCacheObjStore::TieredCacheObjStore(
    std::unique_ptr<IObjStore> origin,
    std::shared_ptr<TieredCachePipeline> pipeline, std::string scope,
    uint64_t meta_ttl_sec)
    : origin_(std::move(origin)),
      pipeline_(std::move(pipeline)),
      origin_tier_(origin_.get(), "remote_obj_store"),
      scope_(std::move(scope)),
      meta_ttl_sec_(meta_ttl_sec > 0 ? meta_ttl_sec : 5) {}

void TieredCacheObjStore::cache_meta(std::string_view path, uint64_t size,
                                     const std::string &etag) {
  if (etag.empty()) return;
  std::lock_guard<std::mutex> lk(meta_mu_);
  if (meta_cache_.size() >= 65536 &&
      meta_cache_.find(std::string(path)) == meta_cache_.end()) {
    meta_cache_.erase(meta_cache_.begin());
  }
  meta_cache_[std::string(path)] =
      MetaCacheEntry{size, etag, steady_now_us() + meta_ttl_sec_ * 1000000ULL};
}

void TieredCacheObjStore::drop_meta(std::string_view path) {
  std::lock_guard<std::mutex> lk(meta_mu_);
  meta_cache_.erase(std::string(path));
}

bool TieredCacheObjStore::resolve_meta(std::string_view path,
                                       uint64_t *size_out,
                                       std::string *etag_out,
                                       bool force_refresh) {
  const uint64_t now = steady_now_us();
  if (!force_refresh) {
    std::lock_guard<std::mutex> lk(meta_mu_);
    auto it = meta_cache_.find(std::string(path));
    if (it != meta_cache_.end() && now < it->second.expire_us) {
      *size_out = it->second.size;
      *etag_out = it->second.etag;
      return true;
    }
  }
  // Try Root/P2P stat first via pipeline, falling back to origin stat().
  uint64_t sz = 0;
  std::string ver;
  if (pipeline_ && pipeline_->stat_file(scope_, path, &sz, &ver, nullptr,
                                        &origin_tier_) == 0 &&
      !ver.empty()) {
    cache_meta(path, sz, ver);
    *size_out = sz;
    *etag_out = std::move(ver);
    return true;
  }
  struct stat sb {};
  if (origin_->stat(path, &sb, &ver) == 0 && !ver.empty()) {
    sz = static_cast<uint64_t>(sb.st_size);
    cache_meta(path, sz, ver);
    *size_out = sz;
    *etag_out = std::move(ver);
    return true;
  }
  return false;
}

ssize_t TieredCacheObjStore::get_object_range(std::string_view path,
                                              const struct iovec *iov,
                                              int iovcnt, off_t offset,
                                              std::string *response_etag) {
  if (!pipeline_ || offset < 0) {
    return origin_->get_object_range(path, iov, iovcnt, offset, response_etag);
  }

  for (int pass = 0; pass < 2; ++pass) {
    uint64_t fsize = 0;
    std::string etag;
    if (!resolve_meta(path, &fsize, &etag, /*force_refresh=*/pass > 0) ||
        fsize == 0 || etag.empty()) {
      return origin_->get_object_range(path, iov, iovcnt, offset,
                                       response_etag);
    }

    TierReadContext ctx;
    ctx.sse_c_no_disk_persist = origin_->is_ssec_encrypted();
    ssize_t n = pipeline_->read_range_to_iov(
        scope_, path, etag, fsize, static_cast<uint64_t>(offset), iov, iovcnt,
        &ctx, &origin_tier_);
    if (n == -ESTALE && pass == 0) {
      drop_meta(path);
      pipeline_->invalidate_file(scope_, path, etag);
      continue;
    }
    if (n >= 0 && response_etag) {
      *response_etag =
          !ctx.resolved_version.empty() ? ctx.resolved_version : etag;
    }
    return n;
  }
  return -ESTALE;
}

ssize_t TieredCacheObjStore::get_object_range_to_fd(
    std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
    size_t count, const std::string *expected_etag) {
  if (!pipeline_ || obj_offset < 0 || count == 0) {
    return origin_->get_object_range_to_fd(path, fd, fd_offset, obj_offset,
                                           count, expected_etag);
  }
  uint64_t fsize = 0;
  std::string etag;
  if (!resolve_meta(path, &fsize, &etag, false) || fsize == 0 || etag.empty()) {
    return origin_->get_object_range_to_fd(path, fd, fd_offset, obj_offset,
                                           count, expected_etag);
  }
  if (expected_etag && !expected_etag->empty() && etag != *expected_etag) {
    return -ESTALE;
  }
  std::vector<char> buf(count);
  TierReadContext ctx;
  ctx.sse_c_no_disk_persist = origin_->is_ssec_encrypted();
  ssize_t n = pipeline_->read_range(scope_, path, etag, fsize,
                                    static_cast<uint64_t>(obj_offset),
                                    buf.data(), buf.size(), &ctx, &origin_tier_);
  if (n < 0) return n;
  size_t off = 0;
  while (off < static_cast<size_t>(n)) {
    ssize_t w = ::pwrite(fd, buf.data() + off, static_cast<size_t>(n) - off,
                         fd_offset + static_cast<off_t>(off));
    if (w < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    off += static_cast<size_t>(w);
  }
  return n;
}

ssize_t TieredCacheObjStore::put_object(std::string_view path,
                                        const struct iovec *iov, int iovcnt,
                                        uint64_t *expected_crc64, mode_t mode,
                                        std::string *etag) {
  ssize_t r =
      origin_->put_object(path, iov, iovcnt, expected_crc64, mode, etag);
  if (r >= 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

ssize_t TieredCacheObjStore::put_object_excl(std::string_view path,
                                             const struct iovec *iov,
                                             int iovcnt,
                                             uint64_t *expected_crc64,
                                             mode_t mode, std::string *etag) {
  ssize_t r =
      origin_->put_object_excl(path, iov, iovcnt, expected_crc64, mode, etag);
  if (r >= 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

ssize_t TieredCacheObjStore::put_object_from_fd(
    std::string_view path, int fd, off_t offset, size_t count,
    uint64_t *expected_crc64, std::string *etag,
    const std::string *expected_etag) {
  ssize_t r = origin_->put_object_from_fd(path, fd, offset, count,
                                          expected_crc64, etag, expected_etag);
  if (r >= 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

int TieredCacheObjStore::copy_object(std::string_view src_path,
                                     std::string_view dst_path, bool overwrite,
                                     bool set_mime) {
  int r = origin_->copy_object(src_path, dst_path, overwrite, set_mime);
  if (r == 0) {
    drop_meta(dst_path);
    if (pipeline_) pipeline_->invalidate_file(scope_, dst_path);
  }
  return r;
}

int TieredCacheObjStore::rename_object(std::string_view src_path,
                                       std::string_view dst_path, bool set_mime,
                                       bool dst_exists) {
  int r = origin_->rename_object(src_path, dst_path, set_mime, dst_exists);
  if (r == 0) {
    drop_meta(src_path);
    drop_meta(dst_path);
    if (pipeline_) {
      pipeline_->invalidate_file(scope_, src_path);
      pipeline_->invalidate_file(scope_, dst_path);
    }
  }
  return r;
}

int TieredCacheObjStore::rename_dir(std::string_view src_path,
                                    std::string_view dst_path,
                                    bool dst_exists) {
  int r = origin_->rename_dir(src_path, dst_path, dst_exists);
  if (r == 0) {
    {
      std::lock_guard<std::mutex> lk(meta_mu_);
      meta_cache_.clear();
    }
    if (pipeline_) pipeline_->clear();
  }
  return r;
}

int TieredCacheObjStore::delete_object(std::string_view path) {
  int r = origin_->delete_object(path);
  if (r == 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

int TieredCacheObjStore::stat(std::string_view path, struct stat *buf,
                              std::string *etag) {
  std::string local_etag;
  std::string *ep = etag ? etag : &local_etag;
  int r = origin_->stat(path, buf, ep);
  if (r == 0 && buf && S_ISREG(buf->st_mode) && !ep->empty()) {
    cache_meta(path, static_cast<uint64_t>(buf->st_size), *ep);
  }
  return r;
}

int TieredCacheObjStore::stat_for_open(std::string_view path, struct stat *buf,
                                       std::string *etag, bool *has_posix_mode,
                                       bool *has_posix_owner) {
  std::string local_etag;
  std::string *ep = etag ? etag : &local_etag;
  int r = origin_->stat_for_open(path, buf, ep, has_posix_mode, has_posix_owner);
  if (r == 0 && buf && S_ISREG(buf->st_mode) && !ep->empty()) {
    cache_meta(path, static_cast<uint64_t>(buf->st_size), *ep);
  }
  return r;
}

int TieredCacheObjStore::sync_remote_changes(
    std::vector<std::string> *invalidated_paths, bool force) {
  std::vector<std::string> local_invals;
  std::vector<std::string> *target =
      invalidated_paths ? invalidated_paths : &local_invals;
  int r = origin_->sync_remote_changes(target, force);
  if (r == 0 && !target->empty()) {
    for (const auto &p : *target) {
      drop_meta(p);
      if (pipeline_) pipeline_->invalidate_file(scope_, p);
    }
  }
  return r;
}

ssize_t TieredCacheObjStore::put_symlink(std::string_view path,
                                         std::string_view target) {
  ssize_t r = origin_->put_symlink(path, target);
  if (r >= 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

ssize_t TieredCacheObjStore::append_object(std::string_view path,
                                           const struct iovec *iov, int iovcnt,
                                           off_t position,
                                           uint64_t *expected_crc64,
                                           std::string *etag) {
  ssize_t r = origin_->append_object(path, iov, iovcnt, position,
                                     expected_crc64, etag);
  if (r >= 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

int TieredCacheObjStore::init_multipart_upload(std::string_view path,
                                               void **context) {
  int r = origin_->init_multipart_upload(path, context);
  if (r == 0 && context && *context) {
    std::lock_guard<std::mutex> lk(mpu_mu_);
    mpu_paths_[*context] = std::string(path);
  }
  return r;
}

int TieredCacheObjStore::complete_multipart_upload(void *context,
                                                   uint64_t *expected_crc64,
                                                   std::string *etag) {
  std::string path;
  {
    std::lock_guard<std::mutex> lk(mpu_mu_);
    auto it = mpu_paths_.find(context);
    if (it != mpu_paths_.end()) {
      path = std::move(it->second);
      mpu_paths_.erase(it);
    }
  }
  int r = origin_->complete_multipart_upload(context, expected_crc64, etag);
  if (r == 0 && !path.empty()) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

int TieredCacheObjStore::abort_multipart_upload(void *context) {
  {
    std::lock_guard<std::mutex> lk(mpu_mu_);
    mpu_paths_.erase(context);
  }
  return origin_->abort_multipart_upload(context);
}

int TieredCacheObjStore::delete_objects_under_dir(
    std::string_view path, const std::vector<std::string_view> &objects) {
  int r = origin_->delete_objects_under_dir(path, objects);
  if (r == 0) {
    for (auto obj : objects) {
      drop_meta(obj);
      if (pipeline_) pipeline_->invalidate_file(scope_, obj);
    }
  }
  return r;
}

int TieredCacheObjStore::truncate_object(std::string_view path,
                                         size_t to_size) {
  int r = origin_->truncate_object(path, to_size);
  if (r == 0) {
    drop_meta(path);
    if (pipeline_) pipeline_->invalidate_file(scope_, path);
  }
  return r;
}

void TieredCacheObjStore::invalidate_cached_meta(std::string_view path) {
  drop_meta(path);
  if (pipeline_) pipeline_->invalidate_file(scope_, path);
  origin_->invalidate_cached_meta(path);
}

ssize_t TieredCacheObjStore::try_get_cached_read_fd(std::string_view path,
                                                    off_t offset, size_t size,
                                                    int *fd_out,
                                                    off_t *fd_off_out) {
  if (pipeline_ && !pipeline_->is_local_ssd_bypassed() &&
      !origin_->is_ssec_encrypted() && offset >= 0) {
    auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
        pipeline_->find_tier(CacheTierKind::kLocalSsdFile));
    uint64_t fsize = 0;
    std::string etag;
    if (ssd && resolve_meta(path, &fsize, &etag, false) && fsize > 0 &&
        !etag.empty()) {
      TierCacheKey key;
      key.scope = scope_;
      key.path = std::string(path);
      key.version = etag;
      key.file_size = fsize;
      key.block_size = ssd->block_size();
      ssize_t n = ssd->open_cached_range_fd(key, static_cast<uint64_t>(offset),
                                            size, fd_out, fd_off_out);
      if (n >= 0) return n;
    }
  }
  return origin_->try_get_cached_read_fd(path, offset, size, fd_out,
                                         fd_off_out);
}

int TieredCacheObjStore::try_open_full_read_cache_fd(std::string_view path,
                                                     int *fd_out,
                                                     std::string *version_out) {
  if (pipeline_ && !pipeline_->is_local_ssd_bypassed() &&
      !origin_->is_ssec_encrypted()) {
    auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
        pipeline_->find_tier(CacheTierKind::kLocalSsdFile));
    uint64_t fsize = 0;
    std::string etag;
    if (ssd && resolve_meta(path, &fsize, &etag, false) && fsize > 0 &&
        !etag.empty()) {
      TierCacheKey key;
      key.scope = scope_;
      key.path = std::string(path);
      key.version = etag;
      key.file_size = fsize;
      key.block_size = ssd->block_size();
      if (ssd->open_fully_cached_fd(key, fd_out) == 0) {
        if (version_out) *version_out = etag;
        return 0;
      }
    }
  }
  return origin_->try_open_full_read_cache_fd(path, fd_out, version_out);
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

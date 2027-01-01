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

#include "remote_origin_tier.h"

#include <errno.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <algorithm>
#include <cstring>

namespace OssFileSystem {
namespace tiered_cache {

// ==================== RemoteObjStoreTier ====================

RemoteObjStoreTier::RemoteObjStoreTier(std::shared_ptr<IObjStore> store,
                                       std::string backend_label)
    : owned_store_(std::move(store)),
      backend_label_(std::move(backend_label)) {}

RemoteObjStoreTier::RemoteObjStoreTier(IObjStore *raw_store,
                                       std::string backend_label)
    : raw_store_(raw_store), backend_label_(std::move(backend_label)) {}

ssize_t RemoteObjStoreTier::read_block(const TierCacheKey &key,
                                       uint64_t offset_in_block, void *dst,
                                       size_t len, TierReadContext *ctx) {
  IObjStore *st = store_ptr();
  if (!st || !dst) return -EINVAL;
  if (len == 0) return 0;

  const uint64_t file_off = key.block_index * key.block_size + offset_in_block;
  if (key.file_size > 0 && file_off >= key.file_size) return 0;
  size_t clamped = len;
  if (key.file_size > 0) {
    clamped = std::min<size_t>(clamped,
                               static_cast<size_t>(key.file_size - file_off));
  }

  struct iovec iov {
    dst, clamped
  };
  std::string resp_etag;
  ssize_t n = st->get_object_range(key.path, &iov, 1,
                                   static_cast<off_t>(file_off), &resp_etag);
  if (n < 0) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return n;
  }

  if (!key.version.empty() && !resp_etag.empty() && resp_etag != key.version) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return -ESTALE;
  }

  hits_.fetch_add(1, std::memory_order_relaxed);
  bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
  if (ctx) {
    ctx->hit_tier = CacheTierKind::kRemoteOrigin;
    ctx->resolved_version = !resp_etag.empty() ? resp_etag : key.version;
  }
  return n;
}

int RemoteObjStoreTier::stat_file(std::string_view /*scope*/,
                                  std::string_view path, uint64_t *size_out,
                                  std::string *version_out,
                                  TierReadContext * /*ctx*/) {
  IObjStore *st = store_ptr();
  if (!st) return -EINVAL;
  struct stat sb {};
  std::string etag;
  int rc = st->stat(path, &sb, &etag);
  if (rc != 0) return rc;
  if (size_out) *size_out = static_cast<uint64_t>(sb.st_size);
  if (version_out) *version_out = std::move(etag);
  return 0;
}

TierStatsSnapshot RemoteObjStoreTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kRemoteOrigin;
  snap.name = backend_label_;
  snap.healthy = is_healthy();
  snap.hits = hits_.load(std::memory_order_relaxed);
  snap.errors = errors_.load(std::memory_order_relaxed);
  snap.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  return snap;
}

// ==================== CallbackRemoteOriginTier ====================

CallbackRemoteOriginTier::CallbackRemoteOriginTier(ReadRangeFn read_fn,
                                                   StatFn stat_fn,
                                                   std::string backend_label)
    : read_fn_(std::move(read_fn)),
      stat_fn_(std::move(stat_fn)),
      backend_label_(std::move(backend_label)) {}

ssize_t CallbackRemoteOriginTier::read_block(const TierCacheKey &key,
                                             uint64_t offset_in_block,
                                             void *dst, size_t len,
                                             TierReadContext *ctx) {
  if (!read_fn_ || !dst) return -EINVAL;
  if (len == 0) return 0;

  const uint64_t file_off = key.block_index * key.block_size + offset_in_block;
  if (key.file_size > 0 && file_off >= key.file_size) return 0;
  size_t clamped = len;
  if (key.file_size > 0) {
    clamped = std::min<size_t>(clamped,
                               static_cast<size_t>(key.file_size - file_off));
  }

  std::string resolved_ver;
  ssize_t n = read_fn_(key, file_off, dst, clamped, &resolved_ver);
  if (n < 0) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return n;
  }
  if (!key.version.empty() && !resolved_ver.empty() &&
      resolved_ver != key.version) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return -ESTALE;
  }
  hits_.fetch_add(1, std::memory_order_relaxed);
  bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
  if (ctx) {
    ctx->hit_tier = CacheTierKind::kRemoteOrigin;
    ctx->resolved_version = !resolved_ver.empty() ? resolved_ver : key.version;
  }
  return n;
}

int CallbackRemoteOriginTier::stat_file(std::string_view scope,
                                        std::string_view path,
                                        uint64_t *size_out,
                                        std::string *version_out,
                                        TierReadContext * /*ctx*/) {
  if (!stat_fn_) return -ENOTSUP;
  return stat_fn_(scope, path, size_out, version_out);
}

TierStatsSnapshot CallbackRemoteOriginTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kRemoteOrigin;
  snap.name = backend_label_;
  snap.healthy = is_healthy();
  snap.hits = hits_.load(std::memory_order_relaxed);
  snap.errors = errors_.load(std::memory_order_relaxed);
  snap.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

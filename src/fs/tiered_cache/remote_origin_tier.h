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

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "cache_tier.h"
#include "oss/obj_store.h"
#include "tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {

// Tier 5: Remote Storage Backend Adapter wrapping any `IObjStore`
// (uniformly supports S3 / OneDrive / Google Drive / Baidu via CloudDriveStore,
// Alibaba OSS via OssStore, and OSS-HDFS via OssHdfsStore).
class RemoteObjStoreTier : public ICacheTier {
 public:
  // Non-owning wrapper around an existing IObjStore* (or owning via shared_ptr).
  RemoteObjStoreTier(std::shared_ptr<IObjStore> store,
                     std::string backend_label = "remote_obj_store");
  explicit RemoteObjStoreTier(IObjStore *raw_store,
                              std::string backend_label = "remote_obj_store");
  ~RemoteObjStoreTier() override = default;

  CacheTierKind kind() const override { return CacheTierKind::kRemoteOrigin; }
  std::string name() const override { return backend_label_; }
  bool is_writable_cache() const override { return false; }
  bool is_healthy() const override { return store_ptr() != nullptr; }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  int stat_file(std::string_view scope, std::string_view path,
                uint64_t *size_out, std::string *version_out,
                TierReadContext *ctx = nullptr) override;
  void invalidate_file(std::string_view /*scope*/, std::string_view /*path*/,
                       std::string_view /*version*/) override {}
  TierStatsSnapshot stats() const override;

 private:
  IObjStore *store_ptr() const {
    return owned_store_ ? owned_store_.get() : raw_store_;
  }

  std::shared_ptr<IObjStore> owned_store_;
  IObjStore *raw_store_ = nullptr;
  std::string backend_label_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
};

// Tier 5: Callback-based Remote Storage Adapter (used by CloudDriveStore to
// bind its direct `ICloudDriveApi::download()` for S3/OneDrive/GDrive/Baidu
// without recursion, and by unit/integration tests for mock backends).
class CallbackRemoteOriginTier : public ICacheTier {
 public:
  using ReadRangeFn = std::function<ssize_t(
      const TierCacheKey &key, uint64_t file_offset, void *dst, size_t len,
      std::string *resolved_version_out)>;
  using StatFn = std::function<int(std::string_view scope,
                                   std::string_view path, uint64_t *size_out,
                                   std::string *version_out)>;

  CallbackRemoteOriginTier(ReadRangeFn read_fn, StatFn stat_fn = nullptr,
                           std::string backend_label = "remote_cloud");
  ~CallbackRemoteOriginTier() override = default;

  CacheTierKind kind() const override { return CacheTierKind::kRemoteOrigin; }
  std::string name() const override { return backend_label_; }
  bool is_writable_cache() const override { return false; }
  bool is_healthy() const override { return static_cast<bool>(read_fn_); }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  int stat_file(std::string_view scope, std::string_view path,
                uint64_t *size_out, std::string *version_out,
                TierReadContext *ctx = nullptr) override;
  void invalidate_file(std::string_view /*scope*/, std::string_view /*path*/,
                       std::string_view /*version*/) override {}
  TierStatsSnapshot stats() const override;

 private:
  ReadRangeFn read_fn_;
  StatFn stat_fn_;
  std::string backend_label_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

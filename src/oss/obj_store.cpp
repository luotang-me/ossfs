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

#include "obj_store.h"

#include <string>

#include "clouddrive/cd_store.h"
#include "fs/tiered_cache/tiered_obj_store.h"
#include "oss_hdfs_store.h"
#include "oss_store.h"

namespace OssFileSystem {

ObjStoreOptions::~ObjStoreOptions() = default;

static constexpr std::string_view kHdfsEndpointSuffix = "oss-dls.aliyuncs.com";

bool is_hdfs_endpoint(std::string_view endpoint) {
  if (endpoint.size() < kHdfsEndpointSuffix.size()) return false;
  return endpoint.substr(endpoint.size() - kHdfsEndpointSuffix.size()) ==
         kHdfsEndpointSuffix;
}

IObjStore *new_obj_store(const char *key, const char *key_secret,
                         const ObjStoreOptions &options) {
  if (options.cloud_drive_shared != nullptr) {
    return clouddrive::new_cloud_drive_store(options);
  }
  IObjStore *raw = nullptr;
  if (is_hdfs_endpoint(options.endpoint)) {
    raw = new_oss_hdfs_store(key, key_secret, options);
  } else {
    raw = new_oss_store(key, key_secret, options);
  }
  if (raw && options.tiered_cache_pipeline != nullptr) {
    std::string scope = options.tiered_cache_scope.empty()
                            ? (options.endpoint + "/" + options.bucket)
                            : options.tiered_cache_scope;
    return new tiered_cache::TieredCacheObjStore(
        std::unique_ptr<IObjStore>(raw), options.tiered_cache_pipeline,
        std::move(scope));
  }
  return raw;
}
}  // namespace OssFileSystem

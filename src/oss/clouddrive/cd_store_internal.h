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

#include <sys/stat.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "cd_photon_http.h"
#include "cd_store.h"

namespace OssFileSystem {
namespace clouddrive {
namespace store_detail {

constexpr mode_t kCloudDirMode = (S_IFDIR | 0755);
constexpr mode_t kCloudFileMode = (S_IFREG | 0755);
constexpr mode_t kCloudReadOnlyDirMode = (S_IFDIR | 0555);
constexpr mode_t kCloudReadOnlyFileMode = (S_IFREG | 0444);
constexpr size_t kMaxShortcutHops = 8;
constexpr uint64_t kMaxReadCacheFillBytes = 64ULL * 1024 * 1024;
constexpr const char kOneDriveDefaultUserAgent[] =
    "NONISV|AlibabaCloud|ossfs2/2.0";

void report_journal_backlog_metrics(UploadJournal *journal);

int check_onedrive_path_limit(const CloudDriveConfig &cfg,
                              std::string_view norm_path,
                              size_t root_prefix_utf16 = 0);

PhotonTransportOptions build_transport_options(
    const CloudDriveConfig &cfg, const ObjStoreOptions &opts,
    const std::shared_ptr<SharedEndpointResolver> &resolver);

std::unique_ptr<IHttpTransport> create_http_transport(
    const CloudDriveConfig &cfg, const PhotonTransportOptions &topts);

std::unique_ptr<CloudDriveStore> create_worker_store(
    CloudDriveShared *raw_shared, const ObjStoreOptions &opts);

}  // namespace store_detail
}  // namespace clouddrive
}  // namespace OssFileSystem

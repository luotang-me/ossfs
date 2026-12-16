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

#include <cstdint>
#include <string>

namespace OssFileSystem {

// P3-1: EROFS-over-fscache read-only dataset exporter (inspired by Alibaba
// Nydus / Linux 5.19+ EROFS fscache on-demand kernel read path).
struct ErofsExportOptions {
  std::string source_dir;
  std::string output_image;
  std::string manifest_path;  // default: <output_image>.manifest.json
  std::string compression = "lz4hc";  // lz4hc | zstd | none
  std::string fsid = "ossfs2-dataset";
  bool build_image = true;
  bool fscache_mode = false;
};

struct ErofsExportResult {
  bool ok = false;
  bool mkfs_erofs_available = false;
  bool image_built = false;
  uint64_t dir_count = 0;
  uint64_t file_count = 0;
  uint64_t symlink_count = 0;
  uint64_t total_bytes = 0;
  std::string manifest_path;
  std::string output_image;
  std::string mount_command;
  std::string error;
};

// Checks whether mkfs.erofs is available in $PATH (or returns its path).
std::string find_mkfs_erofs_binary();

// Exports a mounted or cached directory tree into a deterministic JSON
// dataset manifest and (when build_image && mkfs.erofs exists) builds a real
// read-only EROFS image without invoking a shell.
ErofsExportResult export_erofs_dataset(const ErofsExportOptions &opts);

}  // namespace OssFileSystem

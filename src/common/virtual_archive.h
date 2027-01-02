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

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// O(1) offset-sliced virtual random-access archive reader for POSIX ustar /
// GNU LongLink ('L'/'K') / PAX ('x') `.tar` archives (WebDataset shards, OCI
// layers, model checkpoints).
//
// Operates atop ANY random-access `ReadAtFn` callback (local file fd,
// `TieredCachePipeline`, or `overlaybd::GzIndexReader` for `.tar.gz` random
// access!) without extracting files to disk or copying full archives into RAM.
class TarVirtualArchive {
 public:
  using ReadAtFn = std::function<ssize_t(uint64_t offset, void *dst, size_t len)>;

  struct Entry {
    std::string path;      // Normalized leading-slash path, e.g. "/images/001.jpg"
    uint64_t data_offset = 0;
    uint64_t size = 0;
    uint32_t mode = 0644;
    uint64_t mtime = 0;
    bool is_dir = false;
    bool is_symlink = false;
    std::string linkname;
  };

  TarVirtualArchive() = default;

  // Scans tar headers sequentially from `reader` (total archive byte length
  // `archive_size`), building the in-memory O(1) offset-sliced index and
  // synthesizing missing parent directories. Returns 0 on success.
  int open(ReadAtFn reader, uint64_t archive_size,
           std::string *err_out = nullptr);

  // Convenience helper opening a local `.tar` file path.
  int open_local_file(const std::string &local_path,
                      std::string *err_out = nullptr);

  bool is_open() const { return open_; }
  size_t entry_count() const { return entries_.size(); }
  uint64_t archive_size() const { return archive_size_; }

  // Looks up normalized path (leading `/` optional). Returns 0 or -ENOENT.
  int stat(std::string_view path, Entry *out) const;

  // Lists direct child names under directory `dir_path` (e.g. "/" or "/a/b").
  int listdir(std::string_view dir_path, std::vector<std::string> *names_out) const;

  // Performs an O(1) offset-sliced read of [offset, offset + len) inside
  // archived member `path` directly against the backing `ReadAtFn`.
  ssize_t read_file(std::string_view path, uint64_t offset, void *dst,
                    size_t len) const;

 private:
  static std::string normalize_path(std::string_view raw);
  void ensure_parent_dirs(const std::string &norm_path, uint64_t mtime);

  ReadAtFn reader_;
  uint64_t archive_size_ = 0;
  bool open_ = false;
  std::unordered_map<std::string, Entry> entries_;
  std::unordered_map<std::string, std::vector<std::string>> dir_children_;
};

// Utility builder producing valid POSIX ustar (+ GNU LongLink 'L' for paths >
// 100 bytes) tar archives in memory for tools & unit tests.
class TarBuilder {
 public:
  void add_dir(std::string_view path, uint32_t mode = 0755, uint64_t mtime = 0);
  void add_file(std::string_view path, std::string_view data,
                uint32_t mode = 0644, uint64_t mtime = 0);
  void add_symlink(std::string_view path, std::string_view target,
                   uint64_t mtime = 0);
  std::string finalize();

 private:
  void append_header(std::string_view name, uint64_t size, char typeflag,
                     uint32_t mode, uint64_t mtime, std::string_view linkname);
  std::string buf_;
};

}  // namespace OssFileSystem

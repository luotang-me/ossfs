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
#include <memory>
#include <mutex>
#include <shared_mutex>

#include "common/filesystem.h"

namespace OssFileSystem {

class FileInode;
class OssFs;

class IWriter {
 public:
  virtual ~IWriter() = default;

  // With inode wlock held outside.
  virtual int open() = 0;
  virtual ssize_t pwrite(size_t count, off_t offset, const void *buf,
                         struct fuse_bufvec *bufv, std::string *wpath) = 0;
  virtual int flush() = 0;
  // P42-9: Optional off-exclusive-inode_lock flush entrypoint; caller passes an
  // acquired unique_lock on inode_->inode_lock which the implementation may
  // downgrade to shared_lock during WAN upload and re-lock before returning.
  virtual int flush_unlocked_upload(
      std::unique_lock<std::shared_mutex> & /*inode_wlock*/) {
    return flush();
  }
  virtual int truncate(uint64_t new_size) = 0;
  virtual int fallocate_mode(int /*mode*/, off_t /*offset*/, off_t /*length*/) {
    return -EOPNOTSUPP;
  }

  virtual void close() = 0;

  // With inode rlock held outside.
  virtual ssize_t pread_from_local(void *buf, size_t count, off_t offset) = 0;
  virtual size_t calc_remote_size() = 0;

  // With either inode rlock or wlock held outside.
  virtual bool get_is_dirty() = 0;
  virtual bool get_is_immutable() = 0;
};

// Returns base_part_size, or enlarges it to keep part count within the OSS
// 10000-part limit. base_part_size must already be chunk-aligned. Returns 0
// if file_size exceeds OSS capacity.
uint64_t calc_random_write_part_size(uint64_t file_size,
                                     uint64_t base_part_size,
                                     uint64_t chunk_size);

// P42-5 (TosFuse adaptive multipart part sizing): Scales streaming multipart
// part size in doubling tiers for production part sizes (>= 5 MiB) so
// sequential uploads smoothly reach the 5 TiB S3/OSS object limit within
// 10,000 parts without over-allocating memory on small files.
uint64_t calc_adaptive_streaming_part_size(uint64_t base_part_size,
                                           size_t completed_parts);

// P21 (P1-2, TosFuse SyncForUpload / DropPageCacheAfterUpload):
// Flushes staged dirty range outside pwrite()'s hot inode lock with EINTR retry
// and strict error propagation, then evicts uploaded pages from host PageCache.
int sync_staging_for_upload(int fd, off_t off, size_t len, bool write_through);
void drop_staging_page_cache_after_upload(int fd, off_t off, size_t len,
                                          bool force = false);

// P30 (P1): Staging write hardening helpers.
bool is_enospc_fail_fast(int err);
int ftruncate_eintr_safe(int fd, off_t length);
ssize_t pwrite_fd_incremental_crc64(int fd, const char *buf, size_t size,
                                    off_t off, uint64_t *crc64_acc);

std::unique_ptr<IWriter> create_oss_writer(OssFs *fs, std::string_view path,
                                           FileInode *inode, int flags,
                                           bool is_dirty = false);

}  // namespace OssFileSystem
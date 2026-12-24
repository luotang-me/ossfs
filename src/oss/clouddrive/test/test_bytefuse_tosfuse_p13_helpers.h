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

#include "test_bytefuse_tosfuse_common.h"

namespace OssFileSystem {
namespace p13_tests {

class MockVirtioScatterFs : public IFileSystemFuseLL {
 public:
  std::string backing_data =
      "0123456789ABCDEF_ScatterGatherZeroCopyPayload_ABCDEFGHIJKLMNOP_9876543210";
  std::string last_written;
  std::atomic<uint64_t> forget_calls{0};
  std::atomic<uint64_t> write_buf_calls{0};
  std::atomic<uint64_t> scatter_read_calls{0};
  std::atomic<uint64_t> statx_dont_sync_calls{0};
  std::atomic<uint64_t> tmpfile_calls{0};

  int lookup(uint64_t, std::string_view, uint64_t *nodeid,
             struct stat *st) override {
    *nodeid = 77;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 77;
    st->st_mode = S_IFREG | 0644;
    st->st_size = static_cast<off_t>(backing_data.size());
    return 0;
  }
  int forget(uint64_t, uint64_t nlookup) override {
    forget_calls.fetch_add(nlookup, std::memory_order_relaxed);
    return 0;
  }
  int getattr(uint64_t nodeid, struct stat *st) override {
    std::memset(st, 0, sizeof(*st));
    st->st_ino = nodeid;
    st->st_mode = S_IFREG | 0644;
    st->st_nlink = 1;
    st->st_size = static_cast<off_t>(backing_data.size());
    st->st_blksize = 4096;
    return 0;
  }
  int getattr_statx(uint64_t nodeid, struct stat *st, bool dont_sync,
                    struct timespec *btime_out, bool *has_btime_out) override {
    if (dont_sync) statx_dont_sync_calls.fetch_add(1, std::memory_order_relaxed);
    getattr(nodeid, st);
    if (btime_out) {
      btime_out->tv_sec = 1700000123;
      btime_out->tv_nsec = 456000;
    }
    if (has_btime_out) *has_btime_out = true;
    return 0;
  }
  int setattr(uint64_t, struct stat *, int, struct fuse_file_info *, uid_t,
              gid_t) override {
    return 0;
  }
  int statfs(struct statvfs *st) override {
    std::memset(st, 0, sizeof(*st));
    return 0;
  }
  int rename(uint64_t, std::string_view, uint64_t, std::string_view,
             unsigned int) override {
    return 0;
  }
  int unlink(uint64_t, std::string_view, uid_t, gid_t) override { return 0; }
  int open(uint64_t, int, void **fh, bool *keep_cache) override {
    *fh = reinterpret_cast<void *>(0x1234ULL);
    *keep_cache = true;
    return 0;
  }
  int creat(uint64_t, std::string_view, int, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *, void **) override {
    return 0;
  }
  int tmpfile(uint64_t, int, mode_t mode, uid_t, gid_t, mode_t,
              uint64_t *nodeid, struct stat *st, void **fh) override {
    tmpfile_calls.fetch_add(1, std::memory_order_relaxed);
    *nodeid = 999;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 999;
    st->st_mode = S_IFREG | (mode & 0777);
    *fh = reinterpret_cast<void *>(0x9999ULL);
    return 0;
  }
  ssize_t read(uint64_t, void *, size_t size, off_t off,
               std::function<void(void *, size_t)> read_cb) override {
    scatter_read_calls.fetch_add(1, std::memory_order_relaxed);
    if (off < 0 || static_cast<size_t>(off) >= backing_data.size()) return 0;
    size_t avail = backing_data.size() - static_cast<size_t>(off);
    size_t n = std::min(size, avail);
    // Deliver in two chunks to exercise multi-chunk scatter packing.
    size_t first = n / 2;
    if (first > 0) {
      read_cb(const_cast<char *>(backing_data.data() + off), first);
    }
    if (n > first) {
      read_cb(const_cast<char *>(backing_data.data() + off + first), n - first);
    }
    return static_cast<ssize_t>(n);
  }
  ssize_t write(uint64_t, void *, const char *buf, size_t size,
                off_t) override {
    last_written.assign(buf, size);
    return static_cast<ssize_t>(size);
  }
  ssize_t write_buf(uint64_t, void *, struct fuse_bufvec *bufv,
                    off_t) override {
    write_buf_calls.fetch_add(1, std::memory_order_relaxed);
    last_written.clear();
    for (size_t i = 0; i < bufv->count; ++i) {
      last_written.append(static_cast<const char *>(bufv->buf[i].mem),
                          bufv->buf[i].size);
    }
    return static_cast<ssize_t>(last_written.size());
  }
  int fsync(uint64_t, void *, bool) override { return 0; }
  int flush(uint64_t, void *) override { return 0; }
  int release(uint64_t, void *) override { return 0; }
  int opendir(uint64_t, struct fuse_file_info *) override { return 0; }
  int readdir(uint64_t, off_t, void *,
              int (*)(void *, uint64_t, const char *, const struct stat *,
                      off_t),
              void *, int (*)(void *), bool, void *) override {
    return 0;
  }
  int releasedir(uint64_t, void *) override { return 0; }
  int mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *) override {
    return 0;
  }
  int rmdir(uint64_t, std::string_view) override { return 0; }
  int symlink(uint64_t, std::string_view, std::string_view, uid_t, gid_t,
              uint64_t *, struct stat *) override {
    return -ENOSYS;
  }
  ssize_t readlink(uint64_t, char *, size_t) override { return -ENOSYS; }
};

}  // namespace p13_tests
}  // namespace OssFileSystem

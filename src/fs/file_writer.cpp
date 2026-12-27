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

#include "file_writer.h"

#include <fcntl.h>
#include <photon/common/checksum/crc64ecma.h>
#include <photon/common/iovector.h>
#include <photon/common/utility.h>
#include <photon/thread/thread11.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <limits>
#include <vector>

#include "common/crc64_combine.h"
#include "common/fuse.h"
#include "common/fuse_buf_utils.h"
#include "common/idle_preupload.h"
#include "common/iov_utils.h"
#include "common/mount_manager.h"
#include "common/op_amplification.h"
#include "error_codes.h"
#include "file.h"
#include "xattr_cache.h"
#include "fs.h"
#include "metric/metrics.h"
#include "random_write_context.h"
#include "smart_prefetch.h"

static constexpr int kOssMaxPartNumber = 10000;
static constexpr size_t kOssMaxAppendableObjectSize = 5368709120ULL;  // 5GB
static constexpr uint64_t kOssMaxPartSize = 5ULL * 1024 * 1024 * 1024;

namespace OssFileSystem {

uint64_t calc_random_write_part_size(uint64_t file_size,
                                     uint64_t base_part_size,
                                     uint64_t chunk_size) {
  if (base_part_size > kOssMaxPartSize) return 0;

  uint64_t num_parts = (file_size + base_part_size - 1) / base_part_size;
  if (num_parts <= static_cast<uint64_t>(kOssMaxPartNumber))
    return base_part_size;

  uint64_t min_needed = (file_size + kOssMaxPartNumber - 1) / kOssMaxPartNumber;
  uint64_t part_size = align_up(min_needed, chunk_size);
  return part_size <= kOssMaxPartSize ? part_size : 0;
}

// P46-8: Pure upfront S3/OSS 10,000-part admission helper (overflow-safe).
// Returns -EFBIG when ceil(resulting_size / part_size) > 10,000, or 0 otherwise.
int check_multipart_part_limit(uint64_t resulting_size, uint64_t part_size) {
  constexpr uint64_t kMaxS3MultipartParts =
      static_cast<uint64_t>(kOssMaxPartNumber);
  if (resulting_size == 0) return 0;
  if (part_size == 0) return -EFBIG;
  if (((resulting_size - 1ULL) / part_size) >= kMaxS3MultipartParts) {
    return -EFBIG;
  }
  return 0;
}

uint64_t calc_adaptive_streaming_part_size(uint64_t base_part_size,
                                           size_t completed_parts) {
  constexpr uint64_t kMinAdaptiveBasePartSize = 5ULL * 1024 * 1024;
  constexpr uint64_t kMaxAdaptiveStreamingPartSize = 1024ULL * 1024 * 1024;
  if (base_part_size < kMinAdaptiveBasePartSize) return base_part_size;
  uint64_t part_size = base_part_size;
  uint32_t doublings = 0;
  if (completed_parts >= 5000) {
    doublings = 7;
  } else if (completed_parts >= 3000) {
    doublings = 6;
  } else {
    doublings = static_cast<uint32_t>(completed_parts / 500);
  }
  const uint64_t cap = std::min<uint64_t>(
      kOssMaxPartSize,
      std::max<uint64_t>(base_part_size, kMaxAdaptiveStreamingPartSize));
  while (doublings > 0 && part_size < cap) {
    if (part_size > cap / 2) {
      part_size = cap;
      break;
    }
    part_size *= 2;
    --doublings;
  }
  return part_size;
}

int sync_staging_for_upload(int fd, off_t off, size_t len, bool write_through) {
  if (!write_through || len == 0) return 0;
  if (fd < 0) return -EBADF;
#if defined(__linux__) && defined(SYNC_FILE_RANGE_WRITE)
  while (true) {
    int r = ::sync_file_range(
        fd, off, static_cast<off64_t>(len),
        SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
    if (r == 0) return 0;
    if (errno == EINTR) continue;
    if (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP) break;
    return -errno;
  }
#else
  (void)off;
#endif
  while (true) {
    if (::fdatasync(fd) == 0) return 0;
    if (errno == EINTR) continue;
    return -errno;
  }
}

void drop_staging_page_cache_after_upload(int fd, off_t off, size_t len,
                                          bool force) {
  if (fd < 0 || len == 0) return;
  if (!force && len < 1024ULL * 1024) return;
#ifdef POSIX_FADV_DONTNEED
  (void)::posix_fadvise(fd, off, static_cast<off_t>(len), POSIX_FADV_DONTNEED);
#else
  (void)off;
#endif
}

// P30 (P1): Staging I/O safety helpers — save errno immediately before metrics
// or logging, accumulate incremental CRC64 strictly on bytes actually written,
// retry ftruncate on EINTR, and fail fast on ENOSPC/EDQUOT.
bool is_enospc_fail_fast(int err) {
  int e = (err < 0) ? -err : err;
  return e == ENOSPC || e == EDQUOT;
}

int ftruncate_eintr_safe(int fd, off_t length) {
  int r = 0;
  do {
    r = ::ftruncate(fd, length);
  } while (r < 0 && errno == EINTR);
  if (r < 0) return -errno;
  return 0;
}

ssize_t pwrite_fd_incremental_crc64(int fd, const char *buf, size_t size,
                                    off_t off, uint64_t *crc64_acc) {
  size_t total = 0;
  while (total < size) {
    ssize_t w = ::pwrite(fd, buf + total, size - total, off + total);
    int saved_errno = (w < 0) ? errno : 0;
    if (w < 0 && saved_errno == EINTR) continue;

    FAULT_INJECTION(FI_Pwrite_Staging_Short_Write, [&]() {
      if (w > 1) w /= 2;
    });
    FAULT_INJECTION(FI_Pwrite_Staging_Fail, [&]() {
      w = -1;
      saved_errno = EIO;
    });

    if (w <= 0) {
      if (total > 0) return static_cast<ssize_t>(total);
      return (w == 0) ? -EIO : -(saved_errno ? saved_errno : EIO);
    }
    if (crc64_acc) {
      *crc64_acc = crc64ecma(buf + total, static_cast<size_t>(w), *crc64_acc);
    }
    total += static_cast<size_t>(w);
  }
  return static_cast<ssize_t>(total);
}

static ssize_t pwrite_fd(int fd, const char *buf, size_t size, off_t off) {
  return pwrite_fd_incremental_crc64(fd, buf, size, off, nullptr);
}

static int64_t get_fd_disk_bytes(int fd) {
  struct stat st;
  int r = ::fstat(fd, &st);
  if (r < 0) {
    r = -errno;
    LOG_ERROR_RETURN(0, r, "fail to fstat fd `, err: `", fd, r);
  }
  return static_cast<int64_t>(st.st_blocks) * S_BLKSIZE;
}

static std::string random_string(int length) {
  static std::string charset =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
  std::string result;
  result.resize(length);

  for (int i = 0; i < length; i++)
    result[i] = charset[rand() % charset.length()];

  return result;
}

static ssize_t fuse_bufvec_to_fd(int dest_fd, off_t dest_off, size_t count,
                                 struct fuse_bufvec *bufv) {
  if (count == 0) return 0;

  const bool fi_active =
      IS_FAULT_INJECTION_ENABLED(FI_Pwrite_Staging_Short_Write) ||
      IS_FAULT_INJECTION_ENABLED(FI_Pwrite_Staging_Fail);

  static constexpr size_t kFallbackBufSize = 256 * 1024;
  thread_local std::vector<char> tl_tmp_buf;

  ssize_t written = 0;
  while (written < static_cast<ssize_t>(count)) {
    const struct fuse_buf *cur = fuse_bufvec_current(bufv);
    if (!cur) break;
    const size_t cur_rem = cur->size - bufv->off;
    const size_t step =
        std::min(count - static_cast<size_t>(written), cur_rem);
    if (step == 0) {
      if (!fuse_bufvec_advance(bufv, 0)) break;
      continue;
    }

    if (!(cur->flags & FUSE_BUF_IS_FD)) {
      // Fast path: direct pwrite from in-memory fuse_buf (no heap alloc/copy).
      ssize_t r = pwrite_fd(dest_fd,
                            static_cast<const char *>(cur->mem) + bufv->off,
                            step, dest_off + written);
      if (r < 0) return r;
      written += r;
      if (!fuse_bufvec_advance(bufv, static_cast<size_t>(r))) break;
      if (static_cast<size_t>(r) < step) break;
      continue;
    }

    // Zero-copy write path: splice directly from FUSE_CAP_SPLICE_READ pipe fd
    // into staging dest_fd (1 syscall, 0 userspace copy, 0 heap allocation).
    if (!fi_active && !(cur->flags & FUSE_BUF_FD_SEEK)) {
      loff_t out_off = static_cast<loff_t>(dest_off + written);
      ssize_t sp = ::splice(cur->fd, nullptr, dest_fd, &out_off, step,
                            SPLICE_F_MOVE);
      if (sp > 0) {
        written += sp;
        if (!fuse_bufvec_advance(bufv, static_cast<size_t>(sp))) break;
        continue;
      }
      if (sp == 0) break;
      if (errno == EINTR) continue;
      if (errno != EINVAL && errno != ESPIPE && errno != EOPNOTSUPP &&
          errno != ENOSYS) {
        return written > 0 ? written : -errno;
      }
      // Fallback to reusable thread_local buffer if filesystem rejects splice.
    }

    const size_t to_copy = std::min(step, kFallbackBufSize);
    if (tl_tmp_buf.size() < to_copy) {
      tl_tmp_buf.resize(to_copy);
    }
    ssize_t copied = fuse_bufvec_to_buf_copy(tl_tmp_buf.data(), bufv, to_copy);
    if (copied < 0) return written > 0 ? written : copied;
    if (copied == 0) break;

    ssize_t r = pwrite_fd(dest_fd, tl_tmp_buf.data(),
                          static_cast<size_t>(copied), dest_off + written);
    if (r < 0) return r;
    written += r;

    if (r < copied || copied < static_cast<ssize_t>(to_copy)) break;
  }

  return written;
}

class OssWriter : public IWriter {
 public:
  OssWriter(OssFs *fs, std::string_view path, FileInode *inode, int flags)
      : fs_(fs), inode_(inode), upload_path_(path), open_flags_(flags) {}

  void close() override {}

  size_t calc_remote_size() override {
    return 0;
  }

  bool get_is_dirty() override {
    return is_dirty_;
  }

  bool get_is_immutable() override {
    return immutable_;
  }

  ssize_t pread_from_local(void *buf, size_t count, off_t offset) override {
    return -ENOTSUP;
  }

  int truncate(uint64_t new_size) override {
    return -ENOTSUP;
  }

 protected:
  inline void waiting_upload_tasks() {
    while (running_upload_tasks_.load() > 0) {
      AUTO_USLEEP(1000);
    }
  }

  virtual void mark_dirty();
  virtual void mark_clean(bool data_lost = false);
  void drop_post_write_caches(bool data_lost, std::string_view path);
  bool flush_pending_access_acl(const std::string &path,
                                bool apply_mtime = false,
                                int64_t pending_mtime_ms = -1,
                                int *err_out = nullptr);

  OssFs *fs_ = nullptr;
  FileInode *inode_ = nullptr;

  // If a file is renamed during writing, upload_path_ will be updated to the
  // new path to ensure the file can be uploaded to the correct location.
  std::string upload_path_;

  int open_flags_ = 0;
  bool is_dirty_ = false;

  // On write failure, we cannot recover or safely continue I/O.
  // Mark the file as immutable and reject all subsequent write, flush, and
  // fsync operations.
  std::atomic<bool> immutable_ = {false};
  std::atomic<uint64_t> running_upload_tasks_ = {0};
};

// Memory-buffered sequential writer (supports normal multipart and appendable
// modes).
class OssSeqWriter : public OssWriter {
 public:
  OssSeqWriter(OssFs *fs, std::string_view path, FileInode *inode, int flags)
      : OssWriter(fs, path, inode, flags) {}

  ~OssSeqWriter() override;

  int open() override;
  ssize_t pwrite(size_t count, off_t offset, const void *buf,
                 struct fuse_bufvec *bufv, std::string *wpath) override;
  int flush() override;

 protected:
  // The following functions need inode's wlock.
  inline int check_writing_permission();
  inline int check_and_update_write_offset(off_t &offset);

  inline bool get_buffer();
  inline void free_buffer(std::vector<iovec> &buf);
  inline void clear_current_buffer();
  inline bool verify_crc64();

  int complete_upload();
  int get_object_attributes_from_remote();
  int prepare_merge_remote_data(off_t &offset);

  virtual int check_file_size_limit(size_t count) = 0;

  virtual int on_first_write(off_t &offset, size_t &count) = 0;
  virtual void on_upload_fail_cleanup() = 0;

  virtual int truncate_internal() = 0;
  virtual int do_merge_remote_data() = 0;

  virtual int do_upload_buffer() = 0;
  virtual int do_upload_empty() = 0;
  virtual int do_upload_last_part() = 0;

  virtual int schedule_upload(size_t part_number) = 0;

  virtual size_t get_fault_injection_buffer_index() {
    return 0;
  };
  virtual uint64_t current_upload_part_size() const {
    return fs_->options_.upload_buffer_size;
  }

  // We will delay updating current offset until the write actually happens,
  // -1 means not yet written. This is used for operation patterns like
  // open, truncate, write, close.
  off_t write_off_ = -1;

  std::vector<iovec> buffer_;
  size_t buffer_size_ = 0;
  uint64_t active_buffer_capacity_ = 0;
  // Current buffer index, used for calculating write offset or upload part
  // number.
  size_t buffer_index_ = 0;

  // expected_crc64_ stores the crc64 of whole file.
  uint64_t expected_crc64_ = 0;
  bool has_crc64_ = true;

  bool already_head_ = false;
  std::string object_type_;
};

// Streaming (Put/Multipart) object writer
class OssStreamingWriter : public OssSeqWriter {
 public:
  OssStreamingWriter(OssFs *fs, std::string_view path, FileInode *inode,
                     int flags)
      : OssSeqWriter(fs, path, inode, flags) {}

 private:
  uint64_t current_upload_part_size() const override {
    uint64_t sz = calc_adaptive_streaming_part_size(
        fs_->options_.upload_buffer_size, buffer_index_);
    if (fs_->data_buffers_) {
      const size_t lim = fs_->data_buffers_->write_hard_limit_blocks();
      if (lim != std::numeric_limits<size_t>::max()) {
        const uint64_t blk_sz = fs_->data_buffers_->block_size();
        const uint64_t max_bytes =
            (blk_sz > 0 &&
             lim <= std::numeric_limits<uint64_t>::max() / blk_sz)
                ? static_cast<uint64_t>(lim) * blk_sz
                : std::numeric_limits<uint64_t>::max();
        if (max_bytes >= fs_->options_.upload_buffer_size && sz > max_bytes) {
          sz = max_bytes;
        }
      }
    }
    return sz;
  }
  int check_file_size_limit(size_t count) override;

  int on_first_write(off_t &offset, size_t &count) override;
  void on_upload_fail_cleanup() override;

  int truncate_internal() override;
  int do_merge_remote_data() override;

  int do_upload_buffer() override;
  int do_upload_empty() override;
  int do_upload_last_part() override;

  int schedule_upload(size_t part_number) override;

  struct MultipartContext {
    OssStreamingWriter *writer = nullptr;
    std::vector<iovec> buf;
    size_t part_number = 0;
  };

  static void *do_multipart_upload(void *args);
  static void *do_multipart_copy(void *args);

  int do_complete_multipart();
  void do_abort_multipart();
  int schedule_multipart_upload(size_t part_number);
  int merge_remote_data_of_normal_object();

  void *upload_context_ = nullptr;
  friend class OssSeqWriter;
};

class OssAppendableWriter : public OssSeqWriter {
 public:
  OssAppendableWriter(OssFs *fs, std::string_view path, FileInode *inode,
                      int flags)
      : OssSeqWriter(fs, path, inode, flags) {}

  ssize_t pread_from_local(void *buf, size_t count, off_t offset) override;
  size_t calc_remote_size() override;

 protected:
  int check_file_size_limit(size_t count) override;

  int on_first_write(off_t &offset, size_t &count) override;
  void on_upload_fail_cleanup() override{};

  int truncate_internal() override;
  int do_merge_remote_data() override;

  int do_upload_buffer() override;
  int do_upload_empty() override;
  int do_upload_last_part() override;

  int schedule_upload(size_t part_number) override;

  size_t get_fault_injection_buffer_index() override;

 private:
  int do_append_upload(size_t part_number);
  int switch_object_type_normal_to_appendable();

  off_t valid_buffer_offset = 0;
  friend class OssSeqWriter;
};

class OssRandomWriter : public OssWriter {
 public:
  OssRandomWriter(OssFs *fs, std::string_view path, FileInode *inode, int flags)
      : OssWriter(fs, path, inode, flags) {}

  int open() override;
  ssize_t pwrite(size_t count, off_t offset, const void *buf,
                 struct fuse_bufvec *bufv, std::string *wpath) override;
  int flush() override;
  int flush_unlocked_upload(
      std::unique_lock<std::shared_mutex> &inode_wlock) override;
  void close() override;
  bool get_is_dirty() override;
  int truncate(uint64_t new_size) override;
  int fallocate_mode(int mode, off_t offset, off_t length) override;

 private:
  CacheKey cache_key() {
    return {inode_->rw_ctx->upload_path, &inode_->etag, inode_->attr.mtime,
            inode_->attr.size};
  }

  int create_staging(RandomWriteContext &ctx);
  void mark_dirty() override;
  void mark_clean(bool data_lost = false) override;
  int fetch_chunks(const std::vector<uint64_t> &cids);

  // ── disk space protection ──
  int reserve_randwrite_disk_budget(uint64_t bytes,
                                    bool *sq_acquired_out = nullptr);
  void release_randwrite_disk_budget(uint64_t bytes, bool sq_acquired = false);
  int64_t refresh_staging_bytes();

  // Serializes publish_refill_clean_chunk_growth() across parallel
  // multipart refill threads.
  photon::mutex refill_clean_chunk_growth_mtx_;
  void publish_refill_clean_chunk_growth();

  // ── flush helpers ──
  int flush_no_multipart(uint64_t file_size,
                         std::string *new_etag_out = nullptr);
  int flush_multipart(uint64_t file_size, std::string *new_etag_out = nullptr,
                      void *preclaimed_upload_ctx = nullptr,
                      bool preclaimed_reused_preupload = false);
  int finish_random_flush_commit_locked(uint64_t file_size, int upload_r,
                                        bool has_pt_stat,
                                        const struct stat &pt_stat_snapshot);
  int refill_range(uint64_t range_begin, uint64_t range_end,
                   IObjStore *obj_store);
  int refill_clean_chunk(uint64_t pos, uint64_t chunk_end,
                         IObjStore *obj_store);

  // ── parallel upload support ──
  std::atomic<int> upload_ret_ = {0};
  std::atomic<bool> crc_incomplete_ = {false};

  // ── CloudDrive zero-disk sequential streaming upload helpers ──
  bool is_cloud_streaming_enabled();
  int materialize_stream_buf();
  void abort_active_stream();
  void set_upload_error(int err);

  struct MultipartContext {
    OssRandomWriter *writer = nullptr;
    void *upload_ctx = nullptr;
    uint64_t part_begin = 0;
    uint64_t part_end = 0;
    int part_number = 0;
    uint64_t *part_crcs = nullptr;
  };
  static void *do_upload_or_copy_part(void *args);
};

void OssWriter::mark_dirty() {
  if (!get_is_dirty()) {
    LOG_INFO("file: `, nodeid: ` is marked to dirty", upload_path_,
             inode_->nodeid);

    inode_->is_dirty = true;
    inode_->renew_object_epoch();
    is_dirty_ = true;
    SharedPrefetchPool::global().invalidate_path(
        SharedPrefetchPool::mount_id_for_ptr(fs_), upload_path_);

    fs_->add_dirty_nodeid(inode_->nodeid);
  }
}

void OssWriter::mark_clean(bool data_lost) {
  if (get_is_dirty()) {
    LOG_INFO("file: `, nodeid: `, size: ` is marked to clean", upload_path_,
             inode_->nodeid, inode_->attr.size);

    drop_post_write_caches(data_lost, upload_path_);

    is_dirty_ = false;
    inode_->is_dirty = false;
    if (!data_lost) {
      inode_->pending_create = false;
      inode_->renew_object_epoch();
    }

    RELEASE_ASSERT(inode_->dirty_fh != nullptr);
    inode_->dirty_fh = nullptr;
    if (data_lost || !inode_->has_pending_meta()) {
      fs_->erase_dirty_nodeid(inode_->nodeid);
    }
  }
}

// Invalidate the page cache when data was lost or no trustworthy etag
// exists, and drop stale pre-write content from the shared read cache.
void OssWriter::drop_post_write_caches(bool data_lost, std::string_view path) {
  if (data_lost || inode_->etag.empty()) inode_->invalidate_data_cache = true;

  if (inode_->cache) {
    inode_->cache->drop(
        CacheKey{path, &inode_->etag, inode_->attr.mtime, inode_->attr.size});
  }
  SharedPrefetchPool::global().invalidate_path(
      SharedPrefetchPool::mount_id_for_ptr(fs_), std::string(path));

  // After every write op, FUSE kernel will invalidate attr cache(see details
  // in fuse_perfrom_write), so we only need to reset attr_time and delay
  // updating mtime until next getattr().
  inode_->attr_time = 0;
}

bool OssWriter::flush_pending_access_acl(const std::string &path,
                                         bool apply_mtime,
                                         int64_t pending_mtime_ms,
                                         int *err_out) {
  if (err_out) *err_out = 0;
  if (!fs_->is_cloud_drive_mode()) return false;
  // P23 (P0-8) + P34-2 + P37-2 + P41-1: Snapshot deferred chmod/chown/mtime/
  // atime/xattr/ACL mutations WITHOUT clearing flags or pending_create before
  // RPC succeeds so transient errors never silently drop POSIX attributes on
  // retry.
  const bool need_mode = inode_->has_pending_mode;
  const int oflags = inode_->has_pending_owner ? inode_->pending_owner_flags : 0;
  const bool need_atime = inode_->has_pending_atime;
  const int64_t pending_atime_ms = inode_->pending_atime_ms;
  const auto xattr_ops = inode_->pending_xattr_ops;
  const std::string acl = inode_->pending_access_acl;

  const bool has_any_non_mtime =
      need_mode || oflags != 0 || need_atime || !xattr_ops.empty() ||
      !acl.empty();
  if (!has_any_non_mtime && !apply_mtime) {
    inode_->pending_create = false;
    return false;
  }

  auto is_benign_unsupported = [](int rc) {
    return rc == -ENOSYS || rc == -ENOTSUP || rc == -EOPNOTSUPP;
  };

  IObjStore::BatchMetaUpdate upd;
  if (need_mode || (!acl.empty() &&
                    (inode_->has_explicit_mode() ||
                     (inode_->get_mode() & 07777) != 0))) {
    upd.has_mode = true;
    upd.mode = inode_->get_mode() & 07777;
  }
  if (oflags != 0) {
    upd.has_owner = true;
    upd.uid = inode_->get_uid();
    upd.gid = inode_->get_gid();
    upd.owner_flags = oflags;
  }
  if (apply_mtime || need_atime) {
    upd.has_times = true;
    upd.mtime_ms = apply_mtime ? pending_mtime_ms : -1;
    // P60 (N-P1-15): Preserve existing atime (pass 0 = OMIT) when only mtime
    // was explicitly set via utimens(OMIT, mtime).
    upd.atime_ms = need_atime ? pending_atime_ms : 0;
  }
  std::map<std::string, std::pair<bool, std::string>> coalesced_xattrs;
  for (const auto &op : xattr_ops) {
    if (op.is_remove) {
      coalesced_xattrs[op.name] = {true, std::string()};
    } else {
      coalesced_xattrs[op.name] = {false, op.value};
    }
  }
  for (const auto &[k, vr] : coalesced_xattrs) {
    if (vr.first) {
      upd.xattr_removes.push_back(k);
    } else {
      upd.xattr_sets.emplace_back(k, vr.second);
    }
  }
  if (!acl.empty()) {
    upd.xattr_sets.emplace_back("system.posix_acl_access", acl);
  }

  const uint64_t wb_seq =
      fs_->xattr_cache().begin_writeback_flush(inode_->nodeid);
  DEFER({
    (void)fs_->xattr_cache().end_writeback_flush_and_check_hazard(
        inode_->nodeid, wb_seq);
  });

  int br = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, batch_set_meta, path, upd);
  if (br == 0) {
    inode_->pending_create = false;
    inode_->has_pending_mode = false;
    inode_->has_pending_owner = false;
    inode_->pending_owner_flags = 0;
    inode_->has_pending_atime = false;
    inode_->pending_xattr_ops.clear();
    inode_->pending_access_acl.clear();
    if (!xattr_ops.empty()) {
      fs_->xattr_cache().invalidate_node(inode_->nodeid);
    }
    if (!acl.empty()) {
      inode_->clear_xattr_empty_hints();
      const uint64_t xttl_ms =
          std::max<uint64_t>(fs_->options_.attr_timeout, 5ULL) * 1000ULL;
      fs_->xattr_cache().put_value(inode_->nodeid, inode_->current_object_epoch(),
                                  "system.posix_acl_access", acl, xttl_ms);
    }
    if (apply_mtime) {
      struct timespec ts = (inode_->pending_mtime_ts.tv_sec > 0)
                               ? inode_->pending_mtime_ts
                               : timespec{
                                     static_cast<time_t>(pending_mtime_ms / 1000),
                                     static_cast<long>((pending_mtime_ms % 1000) *
                                                       1000000LL)};
      inode_->set_mtime(ts);
    }
    if (need_atime) {
      struct timespec ats =
          (inode_->pending_atime_ts.tv_sec > 0)
              ? inode_->pending_atime_ts
              : timespec{static_cast<time_t>(pending_atime_ms / 1000),
                         static_cast<long>((pending_atime_ms % 1000) * 1000000LL)};
      inode_->ensure_posix_ext();
      inode_->set_atime(ats);
    }
    return apply_mtime;
  }
  if (!is_benign_unsupported(br)) {
    LOG_WARN("batch_set_meta failed after flush: `, err `", path, br);
    if (err_out) *err_out = br;
    return false;
  }

  // Fallback for non-S3 CloudDrive backends without batch_set_meta:
  int first_err = 0;
  if (need_mode) {
    mode_t eff_mode = inode_->get_mode() & 07777;
    int pr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_permission, path, eff_mode);
    if (pr == 0 || is_benign_unsupported(pr)) {
      inode_->has_pending_mode = false;
    } else {
      LOG_WARN("deferred set_permission failed after flush: `, err `", path, pr);
      if (first_err == 0) first_err = pr;
    }
  }
  if (oflags != 0) {
    int orr = PERFORM_BACKGROUND_OBJ_REQUEST(
        fs_, set_owner, path, inode_->get_uid(), inode_->get_gid(), oflags);
    if (orr == 0 || is_benign_unsupported(orr)) {
      inode_->has_pending_owner = false;
      inode_->pending_owner_flags = 0;
    } else {
      LOG_WARN("deferred set_owner failed after flush: `, err `", path, orr);
      if (first_err == 0) first_err = orr;
    }
  }
  if (!coalesced_xattrs.empty()) {
    std::vector<FileInode::PendingXattrOp> remaining_xattrs;
    for (const auto &[k, vr] : coalesced_xattrs) {
      if (vr.first) {
        int rr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, remove_xattr, path,
                                                k.c_str());
        if (rr < 0 && rr != -ENODATA && !is_benign_unsupported(rr)) {
          LOG_WARN("deferred remove_xattr(`) failed after flush: `, err `",
                   k, path, rr);
          remaining_xattrs.push_back(
              FileInode::PendingXattrOp{k, {}, 0, /*is_remove=*/true});
          if (first_err == 0) first_err = rr;
        }
      } else {
        int sr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_xattr, path,
                                                k.c_str(), vr.second.data(),
                                                vr.second.size(), 0);
        if (sr < 0 && !is_benign_unsupported(sr)) {
          LOG_WARN("deferred set_xattr(`) failed after flush: `, err `",
                   k, path, sr);
          remaining_xattrs.push_back(
              FileInode::PendingXattrOp{k, vr.second, 0, /*is_remove=*/false});
          if (first_err == 0) first_err = sr;
        }
      }
    }
    inode_->pending_xattr_ops = std::move(remaining_xattrs);
    fs_->xattr_cache().invalidate_node(inode_->nodeid);
  }
  if (!acl.empty()) {
    int ar = PERFORM_BACKGROUND_OBJ_REQUEST(
        fs_, set_xattr, path, "system.posix_acl_access", acl.data(), acl.size(),
        0);
    if (ar < 0 && !is_benign_unsupported(ar)) {
      LOG_WARN("deferred set_xattr(posix_acl_access) failed after flush: `, err `",
               path, ar);
      if (first_err == 0) first_err = ar;
    } else {
      inode_->pending_access_acl.clear();
      if (ar == 0) {
        mode_t eff_mode = inode_->get_mode() & 07777;
        if (!need_mode && (inode_->has_explicit_mode() || eff_mode != 0)) {
          (void)PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_permission, path, eff_mode);
        }
        inode_->clear_xattr_empty_hints();
        const uint64_t xttl_ms =
            std::max<uint64_t>(fs_->options_.attr_timeout, 5ULL) * 1000ULL;
        fs_->xattr_cache().put_value(inode_->nodeid, inode_->current_object_epoch(),
                                    "system.posix_acl_access", acl, xttl_ms);
      }
    }
  }
  if (need_atime && !apply_mtime) {
    int atr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_times, path, -1,
                                             pending_atime_ms);
    if (atr == 0 || is_benign_unsupported(atr)) {
      inode_->has_pending_atime = false;
    } else if (first_err == 0) {
      first_err = atr;
    }
  }
  if (err_out) *err_out = first_err;
  return false;
}

OssSeqWriter::~OssSeqWriter() {
  waiting_upload_tasks();
  RELEASE_ASSERT(buffer_.empty());
}

int OssSeqWriter::flush() {
  int r = complete_upload();
  FAULT_INJECTION(FI_Data_Sync_Failed, [&]() { r = -EIO; });
  if (r < 0) {
    LOG_ERROR("Failed to fdatasync file: `, nodeid: `, r: `", upload_path_,
              inode_->nodeid, r);
  }
  bool apply_mtime =
      (r == 0 && fs_->is_cloud_drive_mode() && inode_->has_pending_mtime);
  int64_t pending_ms = inode_->pending_mtime_ms;
  struct timespec pending_ts = inode_->pending_mtime_ts;
  mark_clean(/*data_lost=*/r < 0);
  bool mtime_applied = false;
  int meta_err = 0;
  if (r == 0) {
    mtime_applied = flush_pending_access_acl(upload_path_, apply_mtime,
                                             pending_ms, &meta_err);
    if (mtime_applied) {
      inode_->has_pending_mtime = false;
    }
  }
  if (apply_mtime) {
    if (!mtime_applied && meta_err == 0) {
      int tr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_times, upload_path_,
                                              pending_ms, 0);
      if (tr < 0 && tr != -ENOSYS && tr != -ENOTSUP && tr != -EOPNOTSUPP) {
        LOG_WARN("deferred set_times failed after seq flush: `, err `",
                 upload_path_, tr);
        meta_err = tr;
      } else {
        inode_->has_pending_mtime = false;
        if (tr == 0) {
          struct timespec ts =
              (pending_ts.tv_sec > 0)
                  ? pending_ts
                  : timespec{static_cast<time_t>(pending_ms / 1000),
                             static_cast<long>((pending_ms % 1000) * 1000000LL)};
          inode_->set_mtime(ts);
        }
      }
    }
  } else if (r == 0 && inode_->attr.mtime.tv_sec == 0) {
    // Fallback only when no mutation timestamp was recorded yet; create(),
    // pwrite(), and O_TRUNC already stamp the true POSIX mtime at mutation time.
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    inode_->set_mtime(now);
  }
  if (r == 0) {
    if (inode_->has_pending_meta()) {
      fs_->add_dirty_nodeid(inode_->nodeid);
    } else if (!inode_->is_dirty) {
      fs_->erase_dirty_nodeid(inode_->nodeid);
    }
  }
  return r != 0 ? r : meta_err;
}

int OssSeqWriter::check_writing_permission() {
  // inode dirty, handle dirty : allow writing
  // inode clean, handle clean : allow writing
  // inode dirty, handle clean : don't allow writing
  // inode clean, handle dirty : invalid case
  if (inode_->is_dirty && !get_is_dirty()) {
    LOG_ERROR("file: `, nodeid: ` has already been written!", upload_path_,
              inode_->nodeid);
    return -EBUSY;
  } else if (!inode_->is_dirty && get_is_dirty()) {
    // Should not enter this case.
    LOG_WARN("somewhat file: `, nodeid: ` is clean but file handle is dirty",
             upload_path_, inode_->nodeid);
    RELEASE_ASSERT(false);
  }

  return 0;
}

int OssSeqWriter::check_and_update_write_offset(off_t &offset) {
  if (write_off_ == -1) {
    write_off_ = inode_->attr.size;
  }

  if (offset != write_off_) {
    if (open_flags_ & O_APPEND) {
      // clang-format off
      LOG_WARN("offset ` is not equal to file_end ` with O_APPEND, ignored. file: `, nodeid: `",
               offset, write_off_, upload_path_, inode_->nodeid);
      // clang-format on
      offset = write_off_;
    } else {
      // clang-format off
      LOG_ERROR("write not allow on append only file: `, nodeid: `, size: `, offset: `, file_end: `",
                upload_path_, inode_->nodeid, inode_->attr.size, offset, write_off_);
      // clang-format on
      return -EINVAL;
    }
  }

  return 0;
}

bool OssSeqWriter::verify_crc64() {
  return fs_->options_.enable_crc64 && has_crc64_;
}

int OssSeqWriter::open() {
  if ((open_flags_ & O_CREAT) && inode_->pending_create) {
    mark_dirty();
  } else if (open_flags_ & O_TRUNC) {
    int r = truncate_internal();
    if (r < 0) return r;

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    // The etag stays valid until flush lands the deferred truncate.
    inode_->update_attr(0, now);
  }
  return 0;
}

ssize_t OssSeqWriter::pwrite(size_t count, off_t offset, const void *buf,
                             struct fuse_bufvec *bufv, std::string *wpath) {
  ssize_t r = 0;
  if (immutable_) {
    LOG_ERROR("file: `, nodeid: ` is immutable!", upload_path_, inode_->nodeid);
    return -EIO;
  }

  if (inode_->attr.size == 0 && !get_is_dirty() && inode_->is_dirty) {
    // A previously opened handle may have marked as dirty via O_TRUNC or
    // create, yet written no actual data (empty dirty handle). In this case, we
    // force-flush that handle to revert it to a clean state, thereby permitting
    // this handle to write.
    if (wpath == nullptr) {
      return -E_READ_PATH_NEEDED;
    } else {
      LOG_WARN("force flush dirty handle for empty file: `, nodeid: `",
               upload_path_, inode_->nodeid);
      auto dirty_file = inode_->dirty_fh;
      RELEASE_ASSERT(dirty_file);
      r = dirty_file->fdatasync_lock_held();
      if (r < 0) return r;
    }
    FAULT_INJECTION(FI_Force_Flush_Dirty_Handle_Delay,
                    []() { AUTO_USLEEP(2'000'000); });
  }

  r = check_writing_permission();
  if (r < 0) return r;

  r = check_and_update_write_offset(offset);
  if (r < 0) return r;

  if (!get_is_dirty()) {
    if (wpath == nullptr) {
      // This is the first write, grab the path lock to make sure do_write() can
      // work with rename_dir() well.
      return -E_READ_PATH_NEEDED;
    } else {
      if (!wpath->empty() && (*wpath) != upload_path_) {
        LOG_INFO("file: nodeid: ` reset path from ` to `", inode_->nodeid,
                 upload_path_, *wpath);
        upload_path_ = *wpath;
      }
    }

    r = on_first_write(offset, count);
    if (r < 0) return r;
  }

  uint64_t buffer_off = buffer_size_;

  r = check_file_size_limit(count);
  if (r < 0) return r;

  size_t written = 0;
  while (written < count) {
    if (buffer_.empty()) {
      if (!get_buffer()) {
        r = -ENOMEM;
        break;
      }
    }
    const uint64_t upload_buffer_size =
        active_buffer_capacity_ > 0 ? active_buffer_capacity_
                                    : current_upload_part_size();

    size_t write_size =
        std::min(count - written, upload_buffer_size - buffer_off);
    auto view = build_iov_view(buffer_, buffer_off, write_size);

    if (buf) {
      memcpy_to_iov(view.data(), iovcnt(view), (char *)buf + written,
                    write_size);
      r = write_size;
    } else {
      DECLARE_METRIC_LATENCY(fuse_bufv_copy, Metric::kInternalMetrics);
      r = fuse_bufvec_to_iov_copy(view.data(), iovcnt(view), bufv, write_size);
    }

    if (r < 0) break;

    if (verify_crc64()) {
      expected_crc64_ = crc64ecma_iov(view, r, expected_crc64_);
    }

    FAULT_INJECTION(FI_Modify_Write_Buffer, [&]() {
      size_t index = get_fault_injection_buffer_index();
      auto fi_view = build_iov_view(buffer_, index, 1);
      char *p = static_cast<char *>(fi_view.front().iov_base);
      char old = '\0';
      do {
        old = *p;
        *p = (*p + 1) % 256;
      } while (*p == old);
    });

    buffer_off += r;
    written += r;
    buffer_size_ += r;

    // Only occur when fuse_bufvec_to_buf_copy reads from FUSE device but
    // returns a size less than write_size.
    if (unlikely(r < static_cast<ssize_t>(write_size))) {
      // clang-format off
      LOG_ERROR(
          "Read partial data from FUSE device of file: `, nodeid: `, offset: `, count: `, actual: `",
          upload_path_, inode_->nodeid, offset + written - r, write_size, r);
      // clang-format on
      break;
    }

    if (buffer_off == upload_buffer_size) {
      r = schedule_upload(++buffer_index_);
      if (r < 0) break;

      active_buffer_capacity_ = 0;
      buffer_size_ = 0;
      buffer_off = 0;
    }
  }

  if (r < 0) {
    LOG_ERROR("Failed to write file: `, nodeid:`, r: `, offset: `, count: `",
              upload_path_, inode_->nodeid, r, offset, count);
    inode_->invalidate_data_cache = true;
    immutable_ = true;

    free_buffer(buffer_);

    return r;
  } else {
    inode_->has_pending_mtime = false;
    inode_->attr.size = std::max(inode_->attr.size, offset + written);
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    inode_->set_mtime(now);
    write_off_ = offset + written;
    mark_dirty();
  }

  return written;
}

int OssSeqWriter::complete_upload() {
  int r = 0;

  if (inode_->is_unlinked_tmpfile && !inode_->is_stale) {
    // Open-unlinked pending_create / O_TMPFILE: keep local staging intact
    // while open so pread/pwrite work with zero remote RPCs; release() sets
    // is_stale=true before final close to discard staging.
    return 0;
  }

  if (inode_->is_stale) {
    LOG_ERROR("aborting upload for deleted file: `", upload_path_);
    immutable_ = true;
    goto cleanup;
  }

  if (immutable_) {
    r = -EIO;
    goto cleanup;
  }

  if ((write_off_ == -1 && inode_->attr.size == 0) && get_is_dirty()) {
    write_off_ = 0;
    return do_upload_empty();
  }

  // Upload remaining buffer and do final completion
  r = do_upload_last_part();
  if (r < 0) {
    goto cleanup;
  }

  return 0;

cleanup:
  clear_current_buffer();
  on_upload_fail_cleanup();
  return r;
}

bool OssSeqWriter::get_buffer() {
  RELEASE_ASSERT(buffer_.empty());
  RELEASE_ASSERT(fs_->data_buffers_ != nullptr);
  const size_t block_size = fs_->data_buffers_->block_size();
  const uint64_t buffer_bytes = current_upload_part_size();
  const size_t block_count = (buffer_bytes + block_size - 1) / block_size;

  auto blocks = fs_->data_buffers_->allocate_write(block_count);
  if (blocks.size() != block_count) {
    if (!blocks.empty()) fs_->data_buffers_->deallocate_write(blocks);
    return false;
  }

  buffer_.reserve(block_count);
  uint64_t remain = buffer_bytes;
  for (char *block : blocks) {
    size_t seg_len = std::min(remain, static_cast<uint64_t>(block_size));
    buffer_.push_back({block, seg_len});
    remain -= seg_len;
  }
  active_buffer_capacity_ = buffer_bytes;
  return true;
}

void OssSeqWriter::free_buffer(std::vector<iovec> &buf) {
  if (buf.empty()) return;
  std::vector<char *> blocks;
  blocks.reserve(buf.size());
  for (const auto &seg : buf) {
    blocks.push_back(static_cast<char *>(seg.iov_base));
  }
  fs_->data_buffers_->deallocate_write(blocks);
  buf.clear();
}

void OssSeqWriter::clear_current_buffer() {
  if (!buffer_.empty()) {
    free_buffer(buffer_);
    buffer_size_ = 0;
    active_buffer_capacity_ = 0;
  }
}

int OssSeqWriter::get_object_attributes_from_remote() {
  ObjHeaderMeta obj_meta;
  int r =
      PERFORM_BACKGROUND_OBJ_REQUEST(fs_, head_object, upload_path_, obj_meta);
  if (r < 0) {
    LOG_ERROR("Failed to head file: `, nodeid: ` r: `", upload_path_,
              inode_->nodeid, r);
    return r;
  }

  // Archived objects not supported.
  if (obj_meta.storage_class != "Standard" && obj_meta.storage_class != "IA") {
    LOG_ERROR("File: `, nodeid: `, is unsupported storge class: `",
              upload_path_, inode_->nodeid, obj_meta.storage_class);
    return -ENOTSUP;
  }

  has_crc64_ = obj_meta.has_crc64();
  expected_crc64_ = obj_meta.crc64;
  FAULT_INJECTION(FI_OssError_No_Crc64, [&]() {
    has_crc64_ = false;
    expected_crc64_ = 0;
  });
  if (!has_crc64_) {
    LOG_WARN("File: `, nodeid: `, has no crc64, will not check crc64",
             upload_path_, inode_->nodeid);
  }
  already_head_ = true;

  LOG_INFO(
      "Trying to merge file: `, inode: `, size: `, remote_size: `, type: `",
      upload_path_, inode_->nodeid, inode_->attr.size, obj_meta.size,
      obj_meta.type);

  inode_->attr.size = obj_meta.size;
  write_off_ = obj_meta.size;

  // Store object type for derived class to use
  object_type_ = obj_meta.type;

  // Symlink is not supported for both normal and appendable writers
  if (object_type_ == kOssObjectTypeSymlink) {
    return -ENOTSUP;
  }

  return 0;
}

int OssSeqWriter::prepare_merge_remote_data(off_t &offset) {
  int r = 0;
  if (!already_head_) {
    r = get_object_attributes_from_remote();
    if (r < 0) return r;
  }

  return check_and_update_write_offset(offset);
}

int OssStreamingWriter::schedule_multipart_upload(size_t part_number) {
  int r = 0;
  if (upload_context_ == nullptr) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, init_multipart_upload, upload_path_,
                                       &upload_context_);
    if (r < 0) {
      LOG_ERROR("Failed to init multipart upload: `, nodeid: ` r: `",
                upload_path_, inode_->nodeid, r);
      return r;
    }
  }

  fs_->upload_sem_->wait(1);
  running_upload_tasks_.fetch_add(1);

  auto ctx = new MultipartContext;
  ctx->writer = this;
  ctx->part_number = part_number;
  ctx->buf.swap(buffer_);

  auto th = photon::thread_create(do_multipart_upload, ctx);
  photon::thread_migrate(th,
                         fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());

  return r;
}

void *OssStreamingWriter::do_multipart_upload(void *args) {
  auto ctx = static_cast<MultipartContext *>(args);
  thread_local auto obj_store =
      ctx->writer->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();

  int r = obj_store->upload_part(ctx->writer->upload_context_, ctx->buf.data(),
                                 iovcnt(ctx->buf), ctx->part_number);
  if (r < 0) {
    LOG_ERROR("Failed to upload file: `, part: ` r: `",
              ctx->writer->inode_->nodeid, ctx->part_number, r);
    ctx->writer->immutable_ = true;
  }

  ctx->writer->free_buffer(ctx->buf);
  ctx->writer->fs_->upload_sem_->signal(1);
  ctx->writer->running_upload_tasks_.fetch_sub(1);

  delete ctx;
  return nullptr;
}

int OssStreamingWriter::do_complete_multipart() {
  RELEASE_ASSERT(upload_context_ != nullptr);

  waiting_upload_tasks();
  if (immutable_) {
    return -EIO;
  }

  std::string new_etag;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(
      fs_, complete_multipart_upload, upload_context_,
      verify_crc64() ? &expected_crc64_ : nullptr, &new_etag);
  if (r < 0) {
    LOG_ERROR("Failed to complete multipart file: `, r: `", inode_->nodeid, r);
    immutable_ = true;
  } else if (!new_etag.empty()) {
    inode_->etag.assign(new_etag);
  }

  upload_context_ = nullptr;
  buffer_index_ = 0;
  return r;
}

void OssStreamingWriter::do_abort_multipart() {
  RELEASE_ASSERT(immutable_);
  RELEASE_ASSERT(upload_context_ != nullptr);

  waiting_upload_tasks();
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, abort_multipart_upload,
                                         upload_context_);
  if (r < 0) {
    LOG_ERROR("Failed to abort multipart upload: ` r: `", inode_->nodeid, r);
  }

  upload_context_ = nullptr;
  buffer_index_ = 0;
}

int OssStreamingWriter::do_upload_empty() {
  iovec iov{nullptr, 0};
  std::string new_etag;
  mode_t put_mode = inode_->get_mode() & kPermMask;
  if (put_mode == 0 && !inode_->has_explicit_mode()) put_mode = 0644;
  ssize_t r =
      PERFORM_BACKGROUND_OBJ_REQUEST(fs_, put_object, upload_path_, &iov, 1,
                                     &expected_crc64_, put_mode, &new_etag);
  if (r < 0) {
    LOG_ERROR("Failed to upload file: `, nodeid: ` r: `", upload_path_,
              inode_->nodeid, r);
    immutable_ = true;
    return r;
  }

  if (!new_etag.empty()) {
    inode_->etag.assign(new_etag);
  }
  return 0;
}

int OssStreamingWriter::merge_remote_data_of_normal_object() {
  const size_t part_size = fs_->options_.upload_buffer_size;
  size_t copy_num_parts = inode_->attr.size / part_size;
  if (copy_num_parts > 0) {
    RELEASE_ASSERT(upload_context_ == nullptr && buffer_index_ == 0);
    int r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, init_multipart_upload,
                                           upload_path_, &upload_context_);
    if (r < 0) {
      LOG_ERROR("Failed to init multipart upload: `, nodeid: ` r: `",
                upload_path_, inode_->nodeid, r);
      return r;
    }

    for (size_t i = 0; i < copy_num_parts; i++) {
      fs_->upload_copy_sem_->wait(1);
      running_upload_tasks_.fetch_add(1);

      auto ctx = new MultipartContext;
      ctx->writer = this;
      ctx->part_number = ++buffer_index_;

      auto th = photon::thread_create(do_multipart_copy, ctx);
      photon::thread_migrate(
          th, fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
    }
  }

  // Download the remained data to the buffer.
  size_t remain_size = inode_->attr.size % part_size;
  RELEASE_ASSERT(buffer_.empty() && buffer_size_ == 0);

  if (!get_buffer()) {
    immutable_ = true;
    return -ENOMEM;
  }

  auto view = build_iov_view(buffer_, 0, remain_size);

  off_t offset = copy_num_parts * part_size;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, get_object_range, upload_path_,
                                         view.data(), iovcnt(view), offset);
  FAULT_INJECTION(FI_Download_Failed_During_Merge_Remote_Data,
                  [&]() { r = -EIO; });

  if (r < 0) {
    LOG_ERROR(
        "Failed to download file: `, nodeid: `, offset: `, count: `, r: `",
        upload_path_, inode_->nodeid, offset, remain_size, r);
    immutable_ = true;
    free_buffer(buffer_);
  } else {
    buffer_size_ = remain_size;
  }

  return r;
}

void *OssStreamingWriter::do_multipart_copy(void *args) {
  auto ctx = static_cast<MultipartContext *>(args);
  thread_local auto obj_store =
      ctx->writer->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();

  off_t offset =
      (ctx->part_number - 1) * ctx->writer->fs_->options_.upload_buffer_size;
  size_t count = ctx->writer->fs_->options_.upload_buffer_size;

  int r = obj_store->upload_part_copy(ctx->writer->upload_context_, offset,
                                      count, ctx->part_number);
  if (r < 0) {
    LOG_ERROR("Failed to upload file: `, part: ` r: `",
              ctx->writer->inode_->nodeid, ctx->part_number, r);
    ctx->writer->immutable_ = true;
  }
  ctx->writer->fs_->upload_copy_sem_->signal(1);
  ctx->writer->running_upload_tasks_.fetch_sub(1);

  delete ctx;
  return nullptr;
}

int OssStreamingWriter::do_upload_buffer() {
  auto view = build_iov_view(buffer_, 0, buffer_size_);
  ssize_t r = 0;
  uint64_t *expected_crc64 = verify_crc64() ? &expected_crc64_ : nullptr;

  if (upload_context_ != nullptr) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, upload_part, upload_context_,
                                       view.data(), iovcnt(view),
                                       ++buffer_index_);
    if (r < 0) {
      LOG_ERROR("Failed to upload file: `, nodeid: `, part: ` r: `",
                upload_path_, inode_->nodeid, buffer_index_, r);
    }
  } else {
    std::string new_etag;
    mode_t put_mode = inode_->get_mode() & kPermMask;
    if (put_mode == 0 && !inode_->has_explicit_mode()) put_mode = 0644;
    r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, put_object, upload_path_,
                                       view.data(), iovcnt(view),
                                       expected_crc64, put_mode, &new_etag);
    if (r < 0) {
      LOG_ERROR("Failed to upload file: `, nodeid: ` r: `", upload_path_,
                inode_->nodeid, r);
    } else if (!new_etag.empty()) {
      inode_->etag.assign(new_etag);
    }
  }

  if (r < 0) {
    immutable_ = true;
    return r;
  }

  return 0;
}

int OssStreamingWriter::on_first_write(off_t &offset, size_t &count) {
  if (write_off_ != 0) {
    // The remote data may have already been merged by an earlier write on this
    // still clean handle. Skip if already merged.
    if (upload_context_ != nullptr || !buffer_.empty()) return 0;

    int r = prepare_merge_remote_data(offset);
    if (r < 0) return r;

    return do_merge_remote_data();
  }
  return 0;
}

int OssStreamingWriter::truncate_internal() {
  // Only mark dirty and overwrite during complete upload
  if (inode_->attr.size != 0) mark_dirty();
  return 0;
}

int OssStreamingWriter::check_file_size_limit(size_t count) {
  if (count == 0) return 0;
  constexpr uint64_t kMaxS3ObjectSize = 5ULL * 1024 * 1024 * 1024 * 1024;
  const uint64_t base_part_size = fs_->options_.upload_buffer_size;
  if (base_part_size < 5ULL * 1024 * 1024) {
    // Preserve exact fixed-part-size boundary for small unit-test buffers.
    uint64_t buffer_off = buffer_size_;
    size_t num_new_buffers = (buffer_off + count - 1) / base_part_size;
    if (kOssMaxPartNumber < buffer_index_ + 1 + num_new_buffers) {
      LOG_ERROR("file: `, nodeid: ` has already reached the max part number: `",
                upload_path_, inode_->nodeid, kOssMaxPartNumber);
      return -EFBIG;
    }
    return 0;
  }
  if (write_off_ >= 0 &&
      static_cast<uint64_t>(write_off_) + count > kMaxS3ObjectSize) {
    LOG_ERROR("file: `, nodeid: ` exceeds max 5TiB object size", upload_path_,
              inode_->nodeid);
    return -EFBIG;
  }
  size_t sim_index = buffer_index_;
  uint64_t sim_off = buffer_size_;
  uint64_t rem = count;
  while (rem > 0) {
    if (sim_index >= static_cast<size_t>(kOssMaxPartNumber)) {
      LOG_ERROR("file: `, nodeid: ` has already reached the max part number: `",
                upload_path_, inode_->nodeid, kOssMaxPartNumber);
      return -EFBIG;
    }
    const uint64_t part_cap =
        (sim_index == buffer_index_ && active_buffer_capacity_ > 0)
            ? active_buffer_capacity_
            : calc_adaptive_streaming_part_size(base_part_size, sim_index);
    const uint64_t avail = (part_cap > sim_off) ? (part_cap - sim_off) : 0;
    if (rem <= avail) break;
    rem -= avail;
    ++sim_index;
    sim_off = 0;
  }
  return 0;
}

int OssStreamingWriter::schedule_upload(size_t part_number) {
  return schedule_multipart_upload(part_number);
}

void OssStreamingWriter::on_upload_fail_cleanup() {
  if (upload_context_) {
    do_abort_multipart();
  }
}

int OssStreamingWriter::do_upload_last_part() {
  int r = 0;

  if (!buffer_.empty()) {
    r = do_upload_buffer();
    clear_current_buffer();
    if (r < 0) {
      return r;
    }
  }

  if (upload_context_ != nullptr) {
    FAULT_INJECTION(FaultInjectionId::FI_Complete_Multipart_Delay, [&]() {
      photon::thread_usleep(500'000);  // 500ms delay
    });
    r = do_complete_multipart();
  }

  return r;
}

int OssStreamingWriter::do_merge_remote_data() {
  return merge_remote_data_of_normal_object();
}

int OssAppendableWriter::do_upload_buffer() {
  off_t off =
      valid_buffer_offset + buffer_index_ * fs_->options_.upload_buffer_size;
  size_t upload_size = buffer_size_ - valid_buffer_offset;
  auto view = build_iov_view(buffer_, valid_buffer_offset, upload_size);

  uint64_t *expected_crc64 = verify_crc64() ? &expected_crc64_ : nullptr;
  std::string new_etag;
  ssize_t r = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, append_object, upload_path_,
                                             view.data(), iovcnt(view), off,
                                             expected_crc64, &new_etag);
  if (r < 0) {
    LOG_ERROR("Failed to upload file: `, nodeid: ` r: `", upload_path_,
              inode_->nodeid, r);
    immutable_ = true;
    return r;
  }

  if (!new_etag.empty()) {
    inode_->etag.assign(new_etag);
  }
  return 0;
}

int OssAppendableWriter::do_upload_empty() {
  iovec iov{nullptr, 0};
  std::string new_etag;
  ssize_t r =
      PERFORM_BACKGROUND_OBJ_REQUEST(fs_, append_object, upload_path_, &iov, 1,
                                     0, &expected_crc64_, &new_etag);
  if (r < 0) {
    LOG_ERROR("Failed to upload file: `, nodeid: ` r: `", upload_path_,
              inode_->nodeid, r);
    immutable_ = true;
    return r;
  }

  if (!new_etag.empty()) {
    inode_->etag.assign(new_etag);
  }
  return 0;
}

int OssAppendableWriter::on_first_write(off_t &offset, size_t &count) {
  if (open_flags_ & O_CREAT) return 0;

  int r = prepare_merge_remote_data(offset);
  if (r < 0) return r;

  return do_merge_remote_data();
}

int OssAppendableWriter::truncate_internal() {
  // Appendable objects should be deleted before writing.
  int r = fs_->truncate_inode_data(inode_, upload_path_, 0);
  if (r < 0) {
    LOG_ERROR("fail to truncate file `, nodeid `, r `", upload_path_,
              inode_->nodeid, r);
    return r;
  }
  return 0;
}

int OssAppendableWriter::check_file_size_limit(size_t count) {
  // Check if exceeds max appendable object size (5GB)
  if (inode_->attr.size + count > kOssMaxAppendableObjectSize) {
    LOG_ERROR("file: `, nodeid: ` exceeds max appendable object size: `",
              upload_path_, inode_->nodeid, kOssMaxAppendableObjectSize);
    return -EFBIG;
  }
  return 0;
}

int OssAppendableWriter::schedule_upload(size_t part_number) {
  return do_append_upload(part_number);
}

size_t OssAppendableWriter::get_fault_injection_buffer_index() {
  return valid_buffer_offset;
}

int OssAppendableWriter::do_merge_remote_data() {
  if (object_type_ == kOssObjectTypeAppendable) {
    valid_buffer_offset = inode_->attr.size % fs_->options_.upload_buffer_size;
    buffer_size_ = valid_buffer_offset;
    buffer_index_ = inode_->attr.size / fs_->options_.upload_buffer_size;
    return 0;
  }

  // Need to switch from normal to appendable
  if (inode_->attr.size <=
      fs_->options_.appendable_object_autoswitch_threshold) {
    return switch_object_type_normal_to_appendable();
  } else {
    return -ENOTSUP;
  }
}

int OssAppendableWriter::do_upload_last_part() {
  int r = 0;

  if (!buffer_.empty()) {
    r = do_upload_buffer();

    free_buffer(buffer_);
    if (r < 0) {
      return r;
    }

    // For an appendable object, we should store the next offset of valid data
    // after uploading data to keep the offset of buffer mapped to the object
    // data. For a normal object, we always download the last part of the object
    // to the buffer, so buffer_size_ will be updated during remote-data-merge.
    valid_buffer_offset = buffer_size_;
  }

  return r;
}

size_t OssAppendableWriter::calc_remote_size() {
  size_t dirty_size = buffer_size_ - valid_buffer_offset;
  return inode_->attr.size - dirty_size;
}

ssize_t OssAppendableWriter::pread_from_local(void *buf, size_t count,
                                              off_t offset) {
  if (unlikely(offset >= (int64_t)inode_->attr.size)) {
    return 0;
  }

  RELEASE_ASSERT(!buffer_.empty());

  size_t buffer_index = offset / fs_->options_.upload_buffer_size;
  RELEASE_ASSERT(buffer_index == buffer_index_);

  off_t buffer_offset = offset % fs_->options_.upload_buffer_size;
  RELEASE_ASSERT(buffer_offset >= valid_buffer_offset);

  count = std::min(count, buffer_size_ - (size_t)buffer_offset);
  auto view = build_iov_view(buffer_, buffer_offset, count);
  memcpy_from_iov(static_cast<char *>(buf), view.data(), iovcnt(view), count);
  return count;
}

int OssAppendableWriter::do_append_upload(size_t part_number) {
  off_t off = valid_buffer_offset +
              (part_number - 1) * fs_->options_.upload_buffer_size;
  size_t upload_size = buffer_size_ - valid_buffer_offset;
  auto view = build_iov_view(buffer_, valid_buffer_offset, upload_size);
  valid_buffer_offset = 0;

  std::string new_etag;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(
      fs_, append_object, upload_path_, view.data(), iovcnt(view), off,
      verify_crc64() ? &expected_crc64_ : nullptr, &new_etag);
  if (r < 0) {
    LOG_ERROR("Failed to do append upload file: `, nodeid: `, r: `",
              upload_path_, inode_->nodeid, r);
  } else if (!new_etag.empty()) {
    inode_->etag.assign(new_etag);
  }

  return r;
}

int OssAppendableWriter::switch_object_type_normal_to_appendable() {
  auto generate_hidden_object_name_fn = [&](std::string *out) {
    // prefix + "_" + object name + "_" + random string + "_" + unix timestamp
    const std::string prefix = ".ossfs_hidden_file";
    const std::string random_str = random_string(8);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    long long timestamp_ms = ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    const std::string timestamp_str = std::to_string(timestamp_ms);

    // path starts with "/".
    std::string path(upload_path_);
    size_t pos = path.rfind("/");
    RELEASE_ASSERT(pos != std::string::npos);
    std::string parent = path.substr(0, pos);
    std::string name = path.substr(pos + 1);

    std::string new_name =
        prefix + "_" + name + "_" + random_str + "_" + timestamp_str;
    *out = parent + "/" + new_name;

    return 0;
  };

  const size_t part_size = fs_->options_.upload_buffer_size;
  size_t copy_num_parts = inode_->attr.size / part_size;

  RELEASE_ASSERT(buffer_.empty() && buffer_size_ == 0);
  if (!get_buffer()) return -ENOMEM;

  auto background_env =
      fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
  int r = background_env.executor->perform([&]() {
    auto obj_store = background_env.obj_store;

    // 1. Rename the remote file to the tmpfile.
    // TODO: add retry if oss return error FileAlreadyExists
    bool need_copy = inode_->attr.size > 0;
    int r = 0;
    std::string tmp_file_path;
    r = generate_hidden_object_name_fn(&tmp_file_path);
    if (r < 0) return r;

    if (need_copy) {
      r = obj_store->copy_object(upload_path_, tmp_file_path,
                                 false /*overwrite*/);
      if (r < 0) {
        LOG_ERROR("Failed to rename file: ` to `, nodeid: `, r: `",
                  upload_path_, tmp_file_path, inode_->nodeid, r);
        return r;
      }
    }

    // 2. Delete the old file.
    r = obj_store->delete_object(upload_path_);
    if (r < 0) {
      LOG_ERROR("Failed to delete file: `, nodeid: `, r: `", upload_path_,
                inode_->nodeid, r);
      return r;
    }

    // 3. Doing switch.
    // TODO: use pipeline to optimize the speed
    has_crc64_ = true;
    expected_crc64_ = 0;
    buffer_size_ = inode_->attr.size % part_size;
    if (buffer_size_ > 0) copy_num_parts++;

    // The last append's etag reflects the whole object.
    std::string new_etag;
    for (size_t i = 0; i < copy_num_parts; i++) {
      size_t copy_size = (buffer_size_ > 0 && i == copy_num_parts - 1)
                             ? buffer_size_
                             : part_size;

      auto view = build_iov_view(buffer_, 0, copy_size);

      ssize_t ret = obj_store->get_object_range(tmp_file_path, view.data(),
                                                iovcnt(view), i * part_size);
      if (ret < 0) {
        // clang-format off
        LOG_ERROR(
            "Failed to download file: `, nodeid: `, offset: `, count: `, r: `",
            tmp_file_path, inode_->nodeid, i * part_size, part_size, ret);
        // clang-format on
        return static_cast<int>(ret);
      }

      uint64_t *crc64_ptr = nullptr;
      if (verify_crc64()) {
        expected_crc64_ = crc64ecma_iov(view, copy_size, expected_crc64_);
        crc64_ptr = &expected_crc64_;
      }

      ret = obj_store->append_object(upload_path_, view.data(), iovcnt(view),
                                     i * part_size, crc64_ptr, &new_etag);
      if (ret < 0) {
        LOG_ERROR("Failed to append upload file: `, nodeid: `, r: `",
                  upload_path_, inode_->nodeid, ret);
        return static_cast<int>(ret);
      }
    }

    // 4. Delete the tmpfile and ignore error.
    if (need_copy) {
      r = obj_store->delete_object(tmp_file_path.c_str());
      if (r < 0) {
        LOG_ERROR("Failed to delete tmpfile: `, nodeid: `, r: `", tmp_file_path,
                  inode_->nodeid, r);
      };
    }

    valid_buffer_offset = buffer_size_;
    buffer_index_ = inode_->attr.size / part_size;
    if (!new_etag.empty()) {
      inode_->etag.assign(new_etag);
    }
    return 0;
  });

  if (r < 0) {
    free_buffer(buffer_);
    buffer_size_ = 0;
  }

  return r;
}

// Inode wlock held outside.
int OssRandomWriter::open() {
  if (!inode_->rw_ctx) {  // first open
    auto ctx = std::make_unique<RandomWriteContext>(
        fs_->options_.random_write_chunk_size);
    int r = create_staging(*ctx);
    if (r < 0) return r;
    ctx->upload_path = upload_path_;
    ctx->remote_size = inode_->attr.size;
    inode_->rw_ctx = ctx.release();
  } else {  // already opened
    // Refresh upload_path in case a rename left it stale (O_TRUNC dirties the
    // inode below, which would skip pwrite's phase-A refresh this cycle).
    if (!upload_path_.empty() && inode_->rw_ctx->upload_path != upload_path_) {
      LOG_INFO("open: nodeid ` reset upload_path from ` to `", inode_->nodeid,
               inode_->rw_ctx->upload_path, upload_path_);
      inode_->rw_ctx->upload_path = upload_path_;
    }

    fs_->resync_randwrite_remote_size(inode_);

    if (open_flags_ & O_TRUNC) {
      abort_active_stream();
      // P37-1: Cancel & drain any active background pre-upload session and bump
      // part_versions BEFORE truncating staging_fd so pre-truncate ETags can
      // never be resurrected by a subsequent sparse write or flush_multipart().
      if (!inode_->rw_ctx->reset_preupload_session(30000)) {
        LOG_ERROR("O_TRUNC timed out draining preupload_session: nodeid `",
                  inode_->nodeid);
        return -EBUSY;
      }
      inode_->rw_ctx->stream_buf.clear();
      inode_->rw_ctx->stream_written = 0;
      inode_->rw_ctx->stream_known_total = 0;
      inode_->rw_ctx->stream_error = 0;
      inode_->rw_ctx->stream_eligible = false;
      inode_->rw_ctx->notify_stream_progress();
      int64_t old_bytes = inode_->rw_ctx->staging_disk_bytes;
      DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));
      if (::ftruncate(inode_->rw_ctx->staging_fd, 0) < 0) {
        int r = -errno;
        LOG_ERROR("ftruncate staging for O_TRUNC failed: nodeid `, r `",
                  inode_->nodeid, r);
        return r;
      }
      inode_->rw_ctx->chunks.clear();
      inode_->has_pending_mtime = false;
      inode_->has_pending_atime = false;
    } else if (open_flags_ != 0 && inode_->rw_ctx->stream_eligible &&
               inode_->rw_ctx->stream_ctx == nullptr) {
      // A second real writer opened this inode (open_flags_ == 0 is reserved
      // for transient random_write_truncate handles which update
      // stream_known_total directly): materialize any in-memory stream buffer
      // into staging so multi-writer writes stay safe.
      int mr = materialize_stream_buf();
      if (mr < 0) return mr;
    }
  }

  inode_->rw_ctx->ref_count++;
  if (open_flags_ & O_TRUNC) {
    inode_->rw_ctx->remote_size = 0;
    inode_->attr.size = 0;
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    inode_->set_mtime(now);
    mark_dirty();
  } else if ((open_flags_ & O_CREAT) && inode_->pending_create) {
    mark_dirty();
  }

  if (inode_->rw_ctx->ref_count == 1 && inode_->rw_ctx->remote_size == 0 &&
      inode_->attr.size == 0 && inode_->rw_ctx->stream_ctx == nullptr &&
      is_cloud_streaming_enabled()) {
    inode_->rw_ctx->stream_eligible = true;
    inode_->rw_ctx->stream_written = 0;
    inode_->rw_ctx->stream_known_total = 0;
    if (fs_->bg_vcpu_env_.bg_obj_store_env) {
      auto bg_ctx = fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
      if (bg_ctx.obj_store) {
        inode_->rw_ctx->stream_write_wait_ms =
            bg_ctx.obj_store->cloud_write_wait_ms();
      }
    }
    inode_->rw_ctx->notify_stream_progress();
  }

  return 0;
}

bool OssRandomWriter::is_cloud_streaming_enabled() {
  if (inode_->is_unlinked_tmpfile || !fs_->is_cloud_drive_mode() ||
      !fs_->bg_vcpu_env_.bg_obj_store_env) {
    return false;
  }
  auto bg_ctx = fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
  return bg_ctx.obj_store &&
         bg_ctx.obj_store->supports_cloud_streaming_upload(1);
}

void OssRandomWriter::abort_active_stream() {
  auto *ctx = inode_->rw_ctx;
  if (!ctx || !ctx->stream_ctx) return;
  void *sctx = ctx->stream_ctx;
  auto *exec = ctx->stream_executor;
  auto *store = ctx->stream_store;
  ctx->stream_ctx = nullptr;
  ctx->stream_executor = nullptr;
  ctx->stream_store = nullptr;
  if (exec && store) {
    exec->perform([&]() { return store->abort_cloud_streaming_upload(sctx); });
  }
}

int OssRandomWriter::materialize_stream_buf() {
  auto *ctx = inode_->rw_ctx;
  if (!ctx || !ctx->stream_eligible) return 0;
  if (ctx->stream_ctx != nullptr) return -ESPIPE;

  if (!ctx->stream_buf.empty()) {
    const size_t n = ctx->stream_buf.size();
    bool sq_acq = false;
    int r = reserve_randwrite_disk_budget(n, &sq_acq);
    if (r < 0) return r;
    DEFER(release_randwrite_disk_budget(n, sq_acq));

    int64_t old_bytes = ctx->staging_disk_bytes;
    uint64_t stream_crc = 0;
    ssize_t w = pwrite_fd_incremental_crc64(
        ctx->staging_fd, ctx->stream_buf.data(), n, 0,
        fs_->options_.enable_crc64 ? &stream_crc : nullptr);
    if (w < static_cast<ssize_t>(n)) {
      int err = (w < 0) ? static_cast<int>(w) : -EIO;
      if (is_enospc_fail_fast(err)) {
        LOG_ERROR("materialize_stream_buf hit ENOSPC/EDQUOT fail-fast: `", err);
      }
      return err;
    }
    fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes());
    const uint64_t chunk_size = ctx->chunks.chunk_size();
    for (uint64_t cid = 0; cid * chunk_size < n; ++cid) {
      ctx->chunks.mark_dirty(cid);
    }
  }
  if (ctx->stream_known_total > ctx->stream_buf.size()) {
    int64_t old_bytes = ctx->staging_disk_bytes;
    DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));
    if (::ftruncate(ctx->staging_fd,
                    static_cast<off_t>(ctx->stream_known_total)) < 0) {
      return -errno;
    }
  }
  ctx->stream_buf.clear();
  ctx->stream_buf.shrink_to_fit();
  ctx->stream_written = 0;
  ctx->stream_known_total = 0;
  ctx->stream_eligible = false;
  ctx->notify_stream_progress();
  return 0;
}

int OssRandomWriter::create_staging(RandomWriteContext &ctx) {
  // P53 (P2-17): Prefer atomic unnamed `O_TMPFILE` staging (0 directory entries,
  // 0 SIGKILL orphan leak window), falling back cleanly to `mkostemp + unlink`
  // on filesystems that do not support `O_TMPFILE`.
#ifdef O_TMPFILE
  int tfd = ::open(fs_->options_.temp_dir.c_str(),
                   O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
  if (tfd >= 0) {
    ctx.staging_fd = tfd;
    return 0;
  }
#endif
  std::string tmpl = fs_->options_.temp_dir + "/.ossfs2_rw_" +
                     std::to_string(inode_->nodeid) + "_XXXXXX";
  auto fd = ::mkostemp(tmpl.data(), O_CLOEXEC);
  if (fd < 0) {
    int r = -errno;
    LOG_ERROR("mkstemp failed for staging file: `, errno: `", tmpl, r);
    return r;
  }
  if (::unlink(tmpl.c_str()) < 0) {
    int r = -errno;
    LOG_ERROR("unlink staging file failed: `, errno: `", tmpl, r);
    ::close(fd);
    return r;
  }

  ctx.staging_fd = fd;
  return 0;
}

// Inode wlock held outside.
ssize_t OssRandomWriter::pwrite(size_t count, off_t offset, const void *buf,
                                struct fuse_bufvec *bufv, std::string *wpath) {
  // O_APPEND writes must land at EOF; the kernel usually enforces this, but
  // defend here like the sequential writer does.
  if (open_flags_ & O_APPEND) {
    const off_t eof = static_cast<off_t>(inode_->attr.size);
    if (offset != eof) {
      LOG_WARN("O_APPEND offsets to EOF, file: `, nodeid: `, offset ` -> `",
               upload_path_, inode_->nodeid, offset, eof);
      offset = eof;
    }
  }

  if (offset < 0) return -EINVAL;
  const uint64_t max_file_size = fs_->options_.random_write_max_file_size;
  const uint64_t off_u = static_cast<uint64_t>(offset);
  if (count > std::numeric_limits<uint64_t>::max() - off_u ||
      (max_file_size > 0 &&
       (off_u > max_file_size || count > max_file_size - off_u))) {
    LOG_ERROR(
        "pwrite exceeds max file size `: file: ` nodeid `, offset `, count `",
        max_file_size, upload_path_, inode_->nodeid, offset, count);
    return -EFBIG;
  }

  // P46-8: Upfront 10,000-part S3/OSS admission guard at the VERY ENTRY of
  // pwrite() BEFORE any mark_dirty(), prefetch invalidation, staging mutation,
  // or size change (zero side effects on rejection).
  {
    const uint64_t resulting_size =
        std::max<uint64_t>(inode_->attr.size, off_u + count);
    const uint64_t max_part_sz = std::min<uint64_t>(
        kOssMaxPartSize,
        std::max<uint64_t>(fs_->random_write_base_part_size(),
                           std::max<uint64_t>(fs_->options_.upload_buffer_size,
                                              512ULL * 1024 * 1024)));
    if (int limit_r = check_multipart_part_limit(resulting_size, max_part_sz);
        limit_r < 0) {
      LOG_ERROR(
          "random write exceeds 10,000-part object limit: off=`, count=`, "
          "resulting_size=`, max_part_sz=`",
          offset, count, resulting_size, max_part_sz);
      return limit_r;
    }
  }

  // Out-of-order concurrent FUSE write wait (rclone --vfs-write-wait style):
  // when streaming upload is active and a concurrent write arrives ahead of
  // stream_written, release inode_lock briefly (up to stream_write_wait_ms) so
  // the preceding sequential writer can commit first.
  if (inode_->rw_ctx && inode_->rw_ctx->stream_eligible &&
      inode_->rw_ctx->stream_error == 0 && inode_->rw_ctx->ref_count == 1 &&
      inode_->rw_ctx->stream_write_wait_ms > 0 &&
      off_u > inode_->rw_ctx->stream_written &&
      (inode_->rw_ctx->stream_known_total == 0 ||
       off_u + count <= inode_->rw_ctx->stream_known_total)) {
    auto *ctx = inode_->rw_ctx;
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(ctx->stream_write_wait_ms);
    while (ctx->stream_eligible && ctx->stream_error == 0 &&
           ctx->ref_count == 1 && off_u > ctx->stream_written) {
      if (std::chrono::steady_clock::now() >= deadline) break;
      inode_->inode_lock.unlock();
      if (photon::CURRENT != nullptr) {
        while (std::chrono::steady_clock::now() < deadline &&
               ctx->stream_eligible_atomic.load(std::memory_order_acquire) &&
               ctx->stream_written_atomic.load(std::memory_order_acquire) <
                   off_u) {
          photon::thread_usleep(2000);
        }
      } else {
        std::unique_lock<std::mutex> wlk(ctx->stream_wait_mu);
        ctx->stream_wait_cv.wait_until(wlk, deadline, [&]() {
          return !ctx->stream_eligible_atomic.load(std::memory_order_acquire) ||
                 ctx->stream_written_atomic.load(std::memory_order_acquire) >=
                     off_u;
        });
      }
      inode_->inode_lock.lock();
      if (!inode_->rw_ctx) return -EIO;
      if (inode_->rw_ctx != ctx) break;
    }
  }

  const bool was_clean = !inode_->is_dirty;
  // P46-8: Capture clean object_epoch BEFORE mark_dirty() bumps object_epoch
  // and invalidates SharedPrefetchPool so overlapping clean prefetch blocks can
  // be transferred directly into staging_fd with zero network GETs.
  const uint64_t clean_epoch = inode_->current_object_epoch();

  // ── Phase A (prep): refresh upload_path before mutating dirty state ──
  if (was_clean) {
    if (wpath == nullptr) return -E_READ_PATH_NEEDED;
    if (!wpath->empty() && *wpath != inode_->rw_ctx->upload_path) {
      LOG_INFO("file: nodeid: ` reset upload_path from ` to `", inode_->nodeid,
               inode_->rw_ctx->upload_path, *wpath);
      inode_->rw_ctx->upload_path = *wpath;
    }
  }

  // Roll back if nothing was persisted: a stuck is_dirty misroutes later reads
  // through the random-write dirty path.
  ssize_t written = 0;
  bool pretransferred_from_prefetch = false;
  DEFER({
    if (was_clean && written <= 0) {
      inode_->rw_ctx->chunks.clear();
      if (pretransferred_from_prefetch && inode_->rw_ctx->staging_fd >= 0) {
        int64_t pre_b = inode_->rw_ctx->staging_disk_bytes;
        (void)ftruncate_eintr_safe(inode_->rw_ctx->staging_fd, 0);
        fs_->staging_disk_usage_update(pre_b, refresh_staging_bytes());
      }
      mark_clean();
    }
  });

  const uint64_t chunk_size = inode_->rw_ctx->chunks.chunk_size();
  const uint64_t end = off_u + count;  // exclusive end

  // ── CloudDrive zero-disk sequential streaming upload fast path ──
  if (inode_->rw_ctx->stream_eligible) {
    if (was_clean && !inode_->is_dirty) {
      mark_dirty();
    }
    auto *ctx = inode_->rw_ctx;
    if (ctx->stream_error < 0) {
      written = ctx->stream_error;
      return ctx->stream_error;
    }
    bool sequential = (off_u == ctx->stream_written) &&
                      (ctx->stream_known_total == 0 ||
                       end <= ctx->stream_known_total) &&
                      (ctx->ref_count == 1);
    if (!sequential) {
      if (ctx->stream_ctx != nullptr) {
        LOG_ERROR(
            "non-sequential write not supported after streaming upload started: "
            "file `, nodeid `, off `, expected `",
            ctx->upload_path, inode_->nodeid, off_u, ctx->stream_written);
        abort_active_stream();
        ctx->stream_buf.clear();
        ctx->stream_error = -ESPIPE;
        ctx->notify_stream_progress();
        written = -ESPIPE;
        return -ESPIPE;
      }
      int mr = materialize_stream_buf();
      if (mr < 0) return mr;
    } else {
      size_t prev_buf_size = ctx->stream_buf.size();
      ctx->stream_buf.resize(prev_buf_size + count);
      if (buf) {
        memcpy(&ctx->stream_buf[prev_buf_size], buf, count);
      } else {
        ssize_t copied = fuse_bufvec_to_buf_copy(
            &ctx->stream_buf[prev_buf_size], bufv, count);
        if (copied < static_cast<ssize_t>(count)) {
          ctx->stream_buf.resize(prev_buf_size);
          return copied < 0 ? copied : -EIO;
        }
      }
      ctx->stream_written += count;
      ctx->notify_stream_progress();
      if (!was_clean) {
        inode_->renew_object_epoch();
      }
      inode_->has_pending_mtime = false;
      if (end > inode_->attr.size) inode_->attr.size = end;
      {
        struct timespec now {};
        clock_gettime(CLOCK_REALTIME, &now);
        inode_->set_mtime(now);
      }
      written = static_cast<ssize_t>(count);

      if (ctx->stream_chunk_size == 0 && ctx->stream_buf.size() >= 256 * 1024) {
        auto bg_ctx =
            fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
        uint64_t csz = bg_ctx.executor->perform([&]() {
          return bg_ctx.obj_store->cloud_streaming_chunk_size();
        });
        ctx->stream_chunk_size = csz;
      }

      // Flush full chunks whenever strictly more than one chunk is buffered so
      // flush()/close() always owns a non-empty final chunk.
      while (ctx->stream_chunk_size > 0 &&
             ctx->stream_buf.size() > ctx->stream_chunk_size) {
        if (ctx->stream_ctx == nullptr) {
          auto bg_ctx =
              fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
          if (!bg_ctx.obj_store->supports_cloud_streaming_upload(
                  ctx->stream_known_total)) {
            int mr = materialize_stream_buf();
            if (mr < 0) {
              written = mr;
              return mr;
            }
            return written;
          }
          int br = bg_ctx.executor->perform([&]() {
            return bg_ctx.obj_store->begin_cloud_streaming_upload(
                ctx->upload_path, ctx->stream_known_total, &ctx->stream_ctx);
          });
          if (br == -EOPNOTSUPP) {
            int mr = materialize_stream_buf();
            if (mr < 0) {
              written = mr;
              return mr;
            }
            return written;
          }
          if (br < 0) {
            ctx->stream_buf.resize(prev_buf_size);
            ctx->stream_written -= count;
            if (ctx->stream_known_total == 0) {
              inode_->attr.size = ctx->stream_written;
            }
            ctx->notify_stream_progress();
            written = br;
            return br;
          }
          ctx->stream_executor = bg_ctx.executor;
          ctx->stream_store = bg_ctx.obj_store;
        }

        int wr = ctx->stream_executor->perform([&]() {
          return ctx->stream_store->write_cloud_streaming_chunk(
              ctx->stream_ctx, ctx->stream_buf.data(), ctx->stream_chunk_size,
              /*is_final=*/false, nullptr);
        });
        if (wr < 0) {
          LOG_ERROR("streaming chunk upload failed: `, nodeid `, err `",
                    ctx->upload_path, inode_->nodeid, wr);
          abort_active_stream();
          ctx->stream_buf.clear();
          ctx->stream_error = wr;
          ctx->notify_stream_progress();
          written = wr;
          return wr;
        }
        ctx->stream_buf.erase(0, ctx->stream_chunk_size);
      }
      return written;
    }
  }

  // ── Phase B: identify CLEAN chunks that need GET-on-write ──
  // 1. CLEAN + (chunk-start ≥ remote_size): hole region, no GET needed.
  // 2. CLEAN + whole cover: pwrite fully overwrites the chunk, no GET needed.
  // 3. Otherwise, download the chunk.

  // TODO: can be simplified. as only sid && eid should matter.
  std::vector<uint64_t> need_fetch;
  for (uint64_t cid = off_u / chunk_size; cid * chunk_size < end; ++cid) {
    if (inode_->rw_ctx->chunks.is_dirty(cid) ||
        inode_->rw_ctx->chunks.is_loaded(cid)) {
      continue;
    }
    uint64_t chunk_begin = cid * chunk_size;
    bool whole_cover =
        (off_u <= chunk_begin) && (end >= chunk_begin + chunk_size);
    if (!whole_cover && chunk_begin < inode_->rw_ctx->remote_size) {
      need_fetch.push_back(cid);
    }
  }

  // ── P46-8: Transfer overlapping clean prefetch blocks BEFORE mark_dirty() ──
  // On the first clean->dirty transition, copy any overlapping clean chunks
  // (plus cached sibling clean chunks within the touched base multipart
  // part(s)) directly from SharedPrefetchPool (keyed by `clean_epoch`) into
  // `staging_fd` BEFORE `mark_dirty()` bumps `object_epoch` and invalidates
  // the path's prefetch entries. Both `fetch_chunks()` and `refill_clean_chunk()`
  // then see `chunks.is_loaded(cid) == true` and skip redundant network GETs.
  if (was_clean && !inode_->is_dirty && inode_->rw_ctx->remote_size > 0) {
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
    const size_t refill_unit =
        std::max<size_t>(1, fs_->options_.cache_refill_unit);
    const int sfd = inode_->rw_ctx->staging_fd;
    auto &pool = SharedPrefetchPool::global();
    int64_t pre_bytes = inode_->rw_ctx->staging_disk_bytes;
    DEFER(fs_->staging_disk_usage_update(pre_bytes, refresh_staging_bytes()));

    std::vector<uint64_t> remaining_need_fetch;
    remaining_need_fetch.reserve(need_fetch.size());
    for (uint64_t cid : need_fetch) {
      const uint64_t chunk_begin = cid * chunk_size;
      const uint64_t want =
          std::min(chunk_size, inode_->rw_ctx->remote_size - chunk_begin);
      const uint64_t aligned_off = (chunk_begin / refill_unit) * refill_unit;
      if (pool.has_range(mid, inode_->rw_ctx->upload_path, chunk_begin, want,
                         aligned_off, clean_epoch)) {
        bool sq_acq = false;
        int space_r = reserve_randwrite_disk_budget(want, &sq_acq);
        if (space_r < 0) return space_r;
        DEFER(release_randwrite_disk_budget(want, sq_acq));
        if (pool.write_range_direct(
                mid, inode_->rw_ctx->upload_path, chunk_begin, want,
                aligned_off, clean_epoch,
                [&](const char *src, size_t n, size_t dst_rel) -> bool {
                  return pwrite_fd(sfd, src, n,
                                   static_cast<off_t>(chunk_begin + dst_rel)) ==
                         static_cast<ssize_t>(n);
                })) {
          pretransferred_from_prefetch = true;
          inode_->rw_ctx->chunks.mark_loaded(cid);
          inode_->rw_ctx->clean_chunk_cache_reuses++;
          continue;
        }
      }
      remaining_need_fetch.push_back(cid);
    }
    need_fetch = std::move(remaining_need_fetch);

    // Opportunistically stage cached sibling clean chunks inside the dirty
    // base multipart part(s) overlapping [off_u, end) so flush()'s
    // `refill_clean_chunk()` reuses them with zero remote GETs as well.
    const uint64_t base_part_sz = fs_->random_write_base_part_size();
    if (base_part_sz > chunk_size && count > 0) {
      const uint64_t first_part_begin = (off_u / base_part_sz) * base_part_sz;
      const uint64_t last_part_end = std::min<uint64_t>(
          ((end - 1ULL) / base_part_sz + 1ULL) * base_part_sz,
          inode_->rw_ctx->remote_size);
      constexpr size_t kMaxOpportunisticSiblingChunks = 64;
      size_t inspected = 0;
      for (uint64_t cid = first_part_begin / chunk_size;
           cid * chunk_size < last_part_end &&
           inspected < kMaxOpportunisticSiblingChunks;
           ++cid, ++inspected) {
        if (inode_->rw_ctx->chunks.is_dirty(cid) ||
            inode_->rw_ctx->chunks.is_loaded(cid)) {
          continue;
        }
        const uint64_t chunk_begin = cid * chunk_size;
        const bool whole_cover =
            (off_u <= chunk_begin) && (end >= chunk_begin + chunk_size);
        if (whole_cover) continue;
        // Skip chunks overlapping [off_u, end) that already missed above.
        if (chunk_begin + chunk_size > off_u && chunk_begin < end) continue;
        const uint64_t want =
            std::min(chunk_size, inode_->rw_ctx->remote_size - chunk_begin);
        const uint64_t aligned_off = (chunk_begin / refill_unit) * refill_unit;
        if (!pool.has_range(mid, inode_->rw_ctx->upload_path, chunk_begin, want,
                            aligned_off, clean_epoch)) {
          continue;
        }
        bool sq_acq = false;
        if (reserve_randwrite_disk_budget(want, &sq_acq) < 0) {
          break;  // Opportunistic only: never fail pwrite on disk pressure.
        }
        DEFER(release_randwrite_disk_budget(want, sq_acq));
        if (pool.write_range_direct(
                mid, inode_->rw_ctx->upload_path, chunk_begin, want,
                aligned_off, clean_epoch,
                [&](const char *src, size_t n, size_t dst_rel) -> bool {
                  return pwrite_fd(sfd, src, n,
                                   static_cast<off_t>(chunk_begin + dst_rel)) ==
                         static_cast<ssize_t>(n);
                })) {
          pretransferred_from_prefetch = true;
          inode_->rw_ctx->chunks.mark_loaded(cid);
          inode_->rw_ctx->clean_chunk_cache_reuses++;
        }
      }
    }
  }

  // ── Phase A (commit): mark dirty, bump object_epoch, invalidate prefetch ──
  if (was_clean && !inode_->is_dirty) {
    mark_dirty();
  }

  // ── Phase C: fetch remaining uncached chunks ──
  int r = fetch_chunks(need_fetch);
  if (r < 0) return r;

  // ── Phase D: write user data to staging ──
  // pwrite_fd below may overwrite downloaded range in staging file, but it's OK
  // to conservatively reserve another `count` bytes (usually small).
  bool sq_acq = false;
  r = reserve_randwrite_disk_budget(count, &sq_acq);
  if (r < 0) return r;
  DEFER(release_randwrite_disk_budget(count, sq_acq));

  int64_t old_staging_bytes = inode_->rw_ctx->staging_disk_bytes;

  // P33-6 (TosFuse BeginRewrite / FinishRewriteBarrier): Bump part generation
  // and wait for any in-flight IdlePreuploadScheduler task reading overlapping
  // parts from staging_fd BEFORE mutating staging_fd (prevents torn uploads
  // and stale pre-upload ETag clobbering).
  {
    const uint64_t part_sz = fs_->random_write_base_part_size();
    if (part_sz > 0 && count > 0) {
      const uint32_t first_p =
          static_cast<uint32_t>(static_cast<uint64_t>(offset) / part_sz) + 1u;
      const uint32_t last_p =
          static_cast<uint32_t>(
              (static_cast<uint64_t>(offset) + count - 1ULL) / part_sz) +
          1u;
      if (inode_->rw_ctx->part_versions) {
        for (uint32_t p = first_p; p <= last_p; ++p) {
          inode_->rw_ctx->part_versions->bump_part_generation(p);
          inode_->rw_ctx->preupload_submitted_parts.erase(p);
        }
      }
      if (inode_->rw_ctx->preupload_session) {
        void *mpu_ptr = nullptr;
        {
          std::lock_guard<std::mutex> slk(inode_->rw_ctx->preupload_session->mu);
          mpu_ptr = inode_->rw_ctx->preupload_session->mpu_ctx;
        }
        if (mpu_ptr && fs_->get_obj_store_direct()) {
          for (uint32_t p = first_p; p <= last_p; ++p) {
            fs_->get_obj_store_direct()->bump_multipart_part_generation(
                mpu_ptr, static_cast<int>(p));
          }
        }
        if (!inode_->rw_ctx->preupload_session->wait_parts_range_inflight(
                first_p, last_p, 30000)) {
          LOG_WARN("pwrite rewrite barrier timed out waiting on parts `..`",
                   first_p, last_p);
          return -EBUSY;
        }
      }
    }
  }

  const int staging_fd = inode_->rw_ctx->staging_fd;
  uint64_t pwrite_crc = 0;
  if (buf) {
    written = pwrite_fd_incremental_crc64(
        staging_fd, static_cast<const char *>(buf), count, offset,
        fs_->options_.enable_crc64 ? &pwrite_crc : nullptr);
  } else {
    written = fuse_bufvec_to_fd(staging_fd, offset, count, bufv);
  }
  // P68 (G63-P1-10): Record per-4 KiB dirty page bitmap & full-page CRC64
  // anti-bitrot checksums instead of discarding `pwrite_crc`!
  if (written > 0 && inode_->rw_ctx) {
    const uint64_t start_u = static_cast<uint64_t>(offset);
    const uint64_t end_u = start_u + static_cast<uint64_t>(written);
    const uint64_t first_pg = start_u / 4096ULL;
    const uint64_t last_pg = (end_u - 1ULL) / 4096ULL;
    for (uint64_t pg = first_pg; pg <= last_pg; ++pg) {
      inode_->rw_ctx->dirty_4k_pages.insert(pg);
      if (buf && fs_->options_.enable_crc64 &&
          pg * 4096ULL >= start_u && (pg + 1ULL) * 4096ULL <= end_u) {
        const char *pg_ptr =
            static_cast<const char *>(buf) + (pg * 4096ULL - start_u);
        inode_->rw_ctx->staging_page_crc64[pg] =
            crc64ecma(pg_ptr, 4096ULL, 0);
      } else {
        inode_->rw_ctx->staging_page_crc64.erase(pg);
      }
    }
    if (buf && fs_->options_.enable_crc64 && count == 4096ULL &&
        (start_u % 4096ULL) == 0) {
      inode_->rw_ctx->staging_page_crc64[first_pg] = pwrite_crc;
    }
  }
  if (written < static_cast<ssize_t>(count)) {
    if (written < 0 && is_enospc_fail_fast(static_cast<int>(written))) {
      LOG_ERROR(
          "pwrite staging ENOSPC/EDQUOT fail-fast: `, nodeid: `, off: `, count: `, err: `",
          inode_->rw_ctx->upload_path, inode_->nodeid, offset, count, written);
      return written;
    }
    LOG_ERROR(
        "pwrite staging failed: `, nodeid: `, off: `, count: `, written: `",
        inode_->rw_ctx->upload_path, inode_->nodeid, offset, count, written);
    // Whole-covered CLEAN chunks skipped GET in phase B, so a partially
    // written one would serve/upload zeros; fail with -EIO instead of
    // marking dirty. Also triggers the DEFER rollback when clean.
    if (written >= 0) written = -EIO;
    return written;
  }

  // ── Phase E: mark dirty chunks, invalidate rewritten parts, and extend size ──
  if (written > 0) {
    // P45-1: Bump object_epoch on every mutating pwrite (not only the first
    // clean->dirty transition) so flush_unlocked_upload() reliably detects any
    // concurrent write that mutated staging_fd.
    inode_->renew_object_epoch();
    inode_->has_pending_mtime = false;
    {
      struct timespec now {};
      clock_gettime(CLOCK_REALTIME, &now);
      inode_->set_mtime(now);
    }
    fs_->staging_disk_usage_update(old_staging_bytes, refresh_staging_bytes());
    uint64_t end_written = static_cast<uint64_t>(offset) + written;
    for (uint64_t cid = static_cast<uint64_t>(offset) / chunk_size;
         cid * chunk_size < end_written; ++cid) {
      inode_->rw_ctx->chunks.mark_dirty(cid);
    }
    if (end_written > inode_->attr.size) {
      inode_->set_size(end_written);
    }
    // P21 (P1-2, TosFuse SyncForUpload / DropPageCacheAfterUpload):
    // Never execute blocking fdatasync() inside pwrite() while holding the
    // exclusive inode_lock! Track the dirty range asynchronously and sync +
    // DONTNEED right around upload I/O off the hot write lock.
    if (fs_->options_.staging_write_through && staging_fd >= 0) {
      if (inode_->rw_ctx->wt_unflushed_bytes == 0) {
        inode_->rw_ctx->wt_window_start = offset;
      } else if (offset < inode_->rw_ctx->wt_window_start) {
        inode_->rw_ctx->wt_window_start = offset;
      }
      inode_->rw_ctx->wt_unflushed_bytes += static_cast<uint64_t>(written);
      const uint64_t wt_thresh =
          std::max<uint64_t>(fs_->options_.staging_write_through_bytes,
                             256ULL * 1024);
      if (inode_->rw_ctx->wt_unflushed_bytes >= wt_thresh) {
#if defined(__linux__) && defined(SYNC_FILE_RANGE_WRITE)
        // Non-blocking writeback kick only (no WAIT_AFTER under inode_lock).
        (void)::sync_file_range(
            staging_fd, inode_->rw_ctx->wt_window_start,
            static_cast<off64_t>(inode_->rw_ctx->wt_unflushed_bytes),
            SYNC_FILE_RANGE_WRITE);
#endif
        inode_->rw_ctx->wt_unflushed_bytes = 0;
        inode_->rw_ctx->wt_flushes++;
      }
    }
    // P16-B2 (TosFuse PartVersionTracker + 3-full-part IdlePreuploadScheduler):
    // Invalidate part versions for rewritten byte ranges and submit background
    // idle pre-upload preparation once >= 3 full dirty parts exist.
    const uint64_t part_sz = fs_->random_write_base_part_size();
    if (part_sz > 0 && inode_->rw_ctx->part_versions) {
      const uint32_t first_p =
          static_cast<uint32_t>(static_cast<uint64_t>(offset) / part_sz) + 1u;
      const uint32_t last_p =
          static_cast<uint32_t>((end_written - 1) / part_sz) + 1u;
      for (uint32_t p = first_p; p <= last_p; ++p) {
        inode_->rw_ctx->part_versions->bump_part_generation(p);
        inode_->rw_ctx->preupload_submitted_parts.erase(p);
      }
      constexpr uint64_t kMaxS3MultipartParts = 10000ULL;
      const uint64_t total_full_parts = inode_->attr.size / part_sz;
      // P20 (P0-9): Never submit fixed-base_part_size UploadPart beyond part
      // 10,000 (which S3 rejects with 400 InvalidArgument and flush_multipart()
      // would discard anyway when upsizing part_size). Cancel any active
      // base-size pre-upload session once the file exceeds 10,000 base parts.
      if (total_full_parts > kMaxS3MultipartParts ||
          last_p > kMaxS3MultipartParts) {
        if (inode_->rw_ctx->preupload_session) {
          // P29 (NEW-P0-11) + P37-1: Wait for in-flight pre-upload tasks using
          // the shared staging FD to exit before resetting the session.
          if (inode_->rw_ctx->preupload_session->cancel_and_wait_inflight(
                  30000)) {
            inode_->rw_ctx->preupload_session.reset();
            inode_->rw_ctx->preupload_submitted_parts.clear();
          }
        }
      } else if (total_full_parts >= 3 &&
                 inode_->rw_ctx->chunks.is_range_fully_dirty(0, 3 * part_sz) &&
                 fs_->bg_vcpu_env_.bg_obj_store_env &&
                 !fs_->bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
        // P26 (P0-11): Require 3 CONSECUTIVE full dirty parts (0..3*part_sz)
        // before activating idle pre-upload, defer init_multipart_upload OFF
        // inode_lock onto the idle worker, share ONE dup'd staging FD per
        // PreuploadSession (no per-part F_DUPFD_CLOEXEC EMFILE risk), and
        // respect fs_->upload_sem_ inside the background upload.
        auto *probe_store = fs_->get_obj_store_direct();
        const bool can_real_preupload =
            fs_->is_cloud_drive_mode() && probe_store &&
            probe_store->supports_multipart_upload_copy() &&
            !fs_->options_.enable_crc64;
        const bool newly_activated_preupload =
            (inode_->rw_ctx->preupload_session == nullptr &&
             inode_->rw_ctx->preupload_submitted_parts.empty());
        if (can_real_preupload && !inode_->rw_ctx->preupload_session) {
          int sfd = ::fcntl(staging_fd, F_DUPFD_CLOEXEC, 0);
          if (sfd >= 0) {
            auto sess = std::make_shared<PreuploadSession>();
            sess->shared_dup_fd = sfd;
            sess->part_size = part_sz;
            sess->upload_path = inode_->rw_ctx->upload_path;
            sess->snapshot_attr_pub_version =
                inode_->attr_pub_version.load(std::memory_order_acquire);
            sess->snapshot_nlink = inode_->cached_nlink;
            OssFs *fs_raw = fs_;
            std::string upath = sess->upload_path;
            sess->init_fn = [fs_raw, upath](void **ctx_out) -> int {
              if (!fs_raw || !fs_raw->bg_vcpu_env_.bg_obj_store_env ||
                  fs_raw->bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
                return -ENOTCONN;
              }
              auto bg_ctx =
                  fs_raw->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
              return bg_ctx.executor->perform([&]() -> int {
                IdlePreuploadScheduler::ScopedIdleWorker idle_scope;
                return bg_ctx.obj_store->init_multipart_upload(upath, ctx_out);
              });
            };
            sess->abort_fn = [fs_raw](void *ctx) {
              if (!ctx || !fs_raw || !fs_raw->bg_vcpu_env_.bg_obj_store_env ||
                  fs_raw->bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
                return;
              }
              (void)PERFORM_BACKGROUND_OBJ_REQUEST(
                  fs_raw, abort_multipart_upload, ctx);
            };
            inode_->rw_ctx->preupload_session = std::move(sess);
          }
        }

        // P38-2 (TosFuse part.cc:7797): When crossing the 3-full-part threshold
        // for the first time, enqueue parts 1..last_p (not just last_p) so
        // parts 1 and 2 are pre-uploaded immediately rather than deferred to flush.
        const uint32_t submit_begin =
            newly_activated_preupload ? 1u : first_p;
        for (uint32_t p = submit_begin; p <= last_p && p <= total_full_parts;
             ++p) {
          uint64_t pb = static_cast<uint64_t>(p - 1) * part_sz;
          uint64_t pe = pb + part_sz;
          if (inode_->rw_ctx->preupload_submitted_parts.count(p) == 0 &&
              inode_->rw_ctx->chunks.is_range_fully_dirty(pb, pe)) {
            auto [ug, pg] = inode_->rw_ctx->part_versions->snapshot_part(p);
            inode_->rw_ctx->preupload_submitted_parts.insert(p);
            auto tracker = inode_->rw_ctx->part_versions;
            auto sess = inode_->rw_ctx->preupload_session;
            IdlePreuploadScheduler::Task t;
            t.mount_id = fs_->preupload_mount_id();
            t.part_num = p;
            t.snap_upload_gen = ug;
            t.snap_part_gen = pg;
            t.tracker = std::move(tracker);
            if (sess && sess->shared_dup_fd >= 0 &&
                sess->part_size == part_sz &&
                sess->upload_path == inode_->rw_ctx->upload_path) {
              auto bg_ctx =
                  fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
              const bool wt = fs_->options_.staging_write_through;
              OssFs *fs_raw = fs_;
              auto pv_ref = inode_->rw_ctx->part_versions;
              t.execute = [sess, bg_ctx, pb, part_sz, p, wt, fs_raw, pv_ref, ug,
                           pg](std::string *etag_out) -> int {
                if (sess->cancelled.load(std::memory_order_acquire)) {
                  return -ECANCELED;
                }
                sess->enter_inflight();
                DEFER(sess->leave_inflight());
                // P41-11: Enter per-part rewrite barrier BEFORE init_fn AND
                // re-verify part generation after entering the barrier so a
                // concurrent pwrite() can never slip past wait_parts_range_inflight()
                // and mutate staging_fd during upload_part_from_fd()!
                sess->enter_part_inflight(p);
                DEFER(sess->leave_part_inflight(p));
                if (pv_ref && !pv_ref->is_current(p, ug, pg)) {
                  return -ECANCELED;
                }
                void *ctx_ptr = nullptr;
                int sfd = -1;
                {
                  std::lock_guard<std::mutex> lk(sess->mu);
                  sfd = sess->shared_dup_fd;
                  if (!sess->mpu_ctx && !sess->init_attempted &&
                      !sess->cancelled.load(std::memory_order_acquire) &&
                      sess->init_fn) {
                    sess->init_attempted = true;
                    void *new_ctx = nullptr;
                    if (sess->init_fn(&new_ctx) == 0 && new_ctx != nullptr) {
                      sess->mpu_ctx = new_ctx;
                    }
                  }
                  ctx_ptr = sess->mpu_ctx;
                }
                if (!ctx_ptr || sfd < 0 ||
                    sess->cancelled.load(std::memory_order_acquire) ||
                    (pv_ref && !pv_ref->is_current(p, ug, pg))) {
                  return -ECANCELED;
                }
                std::string srv_etag;
                int sr = sync_staging_for_upload(
                    sfd, static_cast<off_t>(pb), part_sz, wt);
                if (sr < 0) return sr;
                int ur = bg_ctx.executor->perform([&]() -> int {
                  IdlePreuploadScheduler::ScopedIdleWorker idle_scope;
                  if (fs_raw && fs_raw->upload_sem_) {
                    fs_raw->upload_sem_->wait(1);
                  }
                  DEFER({
                    if (fs_raw && fs_raw->upload_sem_) {
                      fs_raw->upload_sem_->signal(1);
                    }
                  });
                  if (sess->cancelled.load(std::memory_order_acquire)) {
                    return -ECANCELED;
                  }
                  ssize_t up = bg_ctx.obj_store->upload_part_from_fd(
                      ctx_ptr, sfd, static_cast<off_t>(pb), part_sz,
                      static_cast<int>(p), nullptr);
                  if (up < 0) return static_cast<int>(up);
                  drop_staging_page_cache_after_upload(
                      sfd, static_cast<off_t>(pb), part_sz, wt);
                  (void)bg_ctx.obj_store->get_multipart_part_etag(
                      ctx_ptr, static_cast<int>(p), &srv_etag);
                  return 0;
                });
                if (ur < 0) return ur;
                if (etag_out) *etag_out = std::move(srv_etag);
                return 0;
              };
              (void)IdlePreuploadScheduler::global().submit(std::move(t));
            } else {
              int dup_fd = ::fcntl(staging_fd, F_DUPFD_CLOEXEC, 0);
              if (dup_fd >= 0) {
                // P42-5 / P41: Own dup_fd in a shared_ptr with close deleter so
                // coalesced/discarded queue tasks never leak the FD.
                auto owned_fd = std::shared_ptr<int>(
                    new int(dup_fd), [](int *pfd) {
                      if (pfd) {
                        if (*pfd >= 0) ::close(*pfd);
                        delete pfd;
                      }
                    });
                t.execute = [owned_fd, pb, part_sz](std::string *etag_out) -> int {
                  (void)::posix_fadvise(*owned_fd, static_cast<off_t>(pb),
                                        static_cast<off_t>(part_sz),
                                        POSIX_FADV_WILLNEED);
                  if (etag_out) {
                    *etag_out = "staged:" + std::to_string(pb) + ":" +
                                std::to_string(part_sz);
                  }
                  return 0;
                };
                (void)IdlePreuploadScheduler::global().submit(std::move(t));
              }
            }
          }
        }
      }
    }
  }

  return written;
}

// Inode wlock + path rlock held outside.
int OssRandomWriter::flush() {
  struct stat pt_stat_snapshot {};
  bool has_pt_stat = false;
  if (inode_->rw_ctx && inode_->rw_ctx->write_passthrough_active &&
      inode_->rw_ctx->staging_fd >= 0 && !inode_->is_stale) {
    if (::fstat(inode_->rw_ctx->staging_fd, &pt_stat_snapshot) == 0) {
      has_pt_stat = true;
      const uint64_t real_size = static_cast<uint64_t>(pt_stat_snapshot.st_size);
      const bool changed =
          (real_size != inode_->rw_ctx->passthrough_synced_size) ||
          (pt_stat_snapshot.st_mtim.tv_sec !=
           inode_->rw_ctx->passthrough_synced_mtime.tv_sec) ||
          (pt_stat_snapshot.st_mtim.tv_nsec !=
           inode_->rw_ctx->passthrough_synced_mtime.tv_nsec);
      if (changed || inode_->is_dirty) {
        const int64_t old_staging_bytes = inode_->rw_ctx->staging_disk_bytes;
        fs_->staging_disk_usage_update(old_staging_bytes,
                                       refresh_staging_bytes());
        inode_->update_attr(real_size, pt_stat_snapshot.st_mtim);
        const uint64_t cs = inode_->rw_ctx->chunks.chunk_size();
        const uint64_t nchunks = (real_size + cs - 1) / cs;
        for (uint64_t cid = 0; cid < nchunks; ++cid) {
          inode_->rw_ctx->chunks.mark_dirty(cid);
        }
        inode_->rw_ctx->chunks.erase_above_chunk(real_size);
        mark_dirty();
      }
    }
  }

  if (!inode_->is_dirty) {
    // P41-1 + P52 (P1-05): If data already flushed cleanly on an earlier attempt
    // whose batch_set_meta() failed transiently (even after close() tore down
    // rw_ctx), retry ONLY the remaining deferred POSIX metadata!
    if (fs_->is_cloud_drive_mode() && inode_->has_pending_meta() &&
        !inode_->is_stale && !inode_->is_unlinked_tmpfile) {
      const std::string &meta_path =
          (inode_->rw_ctx != nullptr && !inode_->rw_ctx->upload_path.empty())
              ? inode_->rw_ctx->upload_path
              : upload_path_;
      if (!meta_path.empty()) {
        bool apply_mtime = inode_->has_pending_mtime;
        int64_t pending_ms = inode_->pending_mtime_ms;
        struct timespec pending_ts = inode_->pending_mtime_ts;
        int meta_err = 0;
        bool mtime_applied = flush_pending_access_acl(
            meta_path, apply_mtime, pending_ms, &meta_err);
        if (mtime_applied) {
          inode_->has_pending_mtime = false;
        }
        if (apply_mtime && !mtime_applied && meta_err == 0) {
          int tr = PERFORM_BACKGROUND_OBJ_REQUEST(
              fs_, set_times, meta_path, pending_ms, pending_ms);
        if (tr < 0 && tr != -ENOSYS && tr != -ENOTSUP && tr != -EOPNOTSUPP) {
          meta_err = tr;
        } else {
          inode_->has_pending_mtime = false;
          if (tr == 0) {
            struct timespec ts =
                (pending_ts.tv_sec > 0)
                    ? pending_ts
                    : timespec{static_cast<time_t>(pending_ms / 1000),
                               static_cast<long>((pending_ms % 1000) * 1000000LL)};
            inode_->set_mtime(ts);
          }
        }
      }
      if (inode_->has_pending_meta()) {
        fs_->add_dirty_nodeid(inode_->nodeid);
      } else if (!inode_->is_dirty) {
        fs_->erase_dirty_nodeid(inode_->nodeid);
      }
      return meta_err;
      }
    }
    return 0;
  }

  if (inode_->is_unlinked_tmpfile && !inode_->is_stale) {
    // Open-unlinked pending_create / O_TMPFILE: keep local staging intact
    // while open so pread/pwrite work with zero remote RPCs; release() sets
    // is_stale=true before final close to discard staging.
    return 0;
  }

  if (inode_->is_stale) {
    if (inode_->is_unlinked_tmpfile) {
      LOG_DEBUG("discarding unlinked O_TMPFILE on release: nodeid `",
                inode_->nodeid);
    } else {
      LOG_ERROR("aborting flush for unlinked file: nodeid `", inode_->nodeid);
    }
    abort_active_stream();
    if (inode_->rw_ctx) {
      inode_->rw_ctx->stream_buf.clear();
      inode_->rw_ctx->stream_eligible = false;
      inode_->rw_ctx->notify_stream_progress();
    }
    mark_clean();
    return 0;
  }

  if (!inode_->rw_ctx) return 0;

  uint64_t file_size = inode_->attr.size;
  if (inode_->rw_ctx->stream_eligible) {
    auto *ctx = inode_->rw_ctx;
    if (ctx->stream_error < 0) {
      abort_active_stream();
      ctx->stream_buf.clear();
      return ctx->stream_error;
    }
    const uint64_t kMaxInMemStreamFlushBytes =
        std::max<uint64_t>(ctx->stream_chunk_size, 8ULL * 1024 * 1024);
    if (ctx->stream_ctx == nullptr && file_size > kMaxInMemStreamFlushBytes) {
      // Large sparse ftruncate (e.g. truncate -s 2G): materialize into sparse
      // staging_fd and fall through to disk-backed flush instead of allocating
      // a multi-GiB zero buffer in RAM.
      ctx->stream_known_total = std::max(ctx->stream_known_total, file_size);
      int mr = materialize_stream_buf();
      if (mr < 0) return mr;
    }
  }
  if (inode_->rw_ctx->stream_eligible) {
    auto *ctx = inode_->rw_ctx;
    std::string new_etag;
    int r = 0;
    if (ctx->stream_ctx != nullptr) {
      void *sctx = ctx->stream_ctx;
      auto *exec = ctx->stream_executor;
      auto *store = ctx->stream_store;
      ctx->stream_ctx = nullptr;
      ctx->stream_executor = nullptr;
      ctx->stream_store = nullptr;
      // If ftruncate pre-declared a larger file_size than actually written,
      // stream bounded zero-filled chunks before closing with is_final=true.
      uint64_t pad_remaining =
          (file_size > ctx->stream_written) ? (file_size - ctx->stream_written)
                                            : 0;
      if (pad_remaining > 0) {
        const size_t pad_chunk =
            ctx->stream_chunk_size > 0
                ? std::min<size_t>(ctx->stream_chunk_size, 4ULL * 1024 * 1024)
                : (1ULL * 1024 * 1024);
        if (!ctx->stream_buf.empty()) {
          r = exec->perform([&]() {
            return store->write_cloud_streaming_chunk(
                sctx, ctx->stream_buf.data(), ctx->stream_buf.size(),
                /*is_final=*/false, nullptr);
          });
          ctx->stream_buf.clear();
        }
        if (r == 0) {
          std::string zeros(std::min<uint64_t>(pad_remaining, pad_chunk), '\0');
          while (pad_remaining > 0 && r == 0) {
            size_t send_len =
                static_cast<size_t>(std::min<uint64_t>(pad_remaining, zeros.size()));
            bool is_last = (send_len == pad_remaining);
            r = exec->perform([&]() {
              return store->write_cloud_streaming_chunk(
                  sctx, zeros.data(), send_len, is_last,
                  is_last ? &new_etag : nullptr);
            });
            pad_remaining -= send_len;
          }
        }
        if (r < 0) {
          exec->perform([&]() { return store->abort_cloud_streaming_upload(sctx); });
        }
      } else {
        r = exec->perform([&]() {
          return store->write_cloud_streaming_chunk(
              sctx, ctx->stream_buf.data(), ctx->stream_buf.size(),
              /*is_final=*/true, &new_etag);
        });
      }
      ctx->stream_buf.clear();
      ctx->stream_buf.shrink_to_fit();
      if (r < 0) {
        ctx->stream_error = r;
        ctx->notify_stream_progress();
        LOG_ERROR("streaming flush failed: `, nodeid `, size `", r,
                  inode_->nodeid, file_size);
        return r;
      }
      ctx->stream_eligible = false;
      ctx->notify_stream_progress();
    } else {
      // Entire sequential file fit in memory (<= 1 streaming chunk, 0 disk).
      if (file_size > ctx->stream_buf.size()) {
        ctx->stream_buf.resize(file_size, '\0');
      }
      auto bg_ctx =
          fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
      r = bg_ctx.executor->perform([&]() {
        struct iovec iov {
          ctx->stream_buf.empty() ? nullptr
                                  : const_cast<char *>(ctx->stream_buf.data()),
              ctx->stream_buf.size()
        };
        mode_t put_mode = (inode_->get_mode() & 07777);
        if (put_mode == 0 && !inode_->has_explicit_mode()) put_mode = 0644;
        ssize_t put_r = bg_ctx.obj_store->put_object(
            ctx->upload_path, &iov, ctx->stream_buf.empty() ? 0 : 1, nullptr,
            put_mode, &new_etag);
        return put_r < 0 ? static_cast<int>(put_r) : 0;
      });
      if (r < 0) {
        LOG_ERROR("streaming small-file flush failed: `, nodeid `, size `", r,
                  inode_->nodeid, file_size);
        return r;
      }
      ctx->stream_buf.clear();
      ctx->stream_buf.shrink_to_fit();
      ctx->stream_eligible = false;
      ctx->notify_stream_progress();
    }

    if (!new_etag.empty()) {
      inode_->etag.assign(new_etag);
    }
    ctx->chunks.clear();
    ctx->remote_size = file_size;
    bool apply_mtime =
        (fs_->is_cloud_drive_mode() && inode_->has_pending_mtime);
    int64_t pending_ms = inode_->pending_mtime_ms;
    struct timespec pending_ts = inode_->pending_mtime_ts;
    mark_clean();
    int meta_err = 0;
    bool mtime_applied = flush_pending_access_acl(ctx->upload_path, apply_mtime,
                                                  pending_ms, &meta_err);
    if (mtime_applied) {
      inode_->has_pending_mtime = false;
    }
    if (apply_mtime) {
      if (!mtime_applied && meta_err == 0) {
        int tr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, set_times, ctx->upload_path,
                                                pending_ms, pending_ms);
        if (tr < 0 && tr != -ENOSYS && tr != -ENOTSUP && tr != -EOPNOTSUPP) {
          LOG_WARN("deferred set_times failed after streaming flush: `, err `",
                   ctx->upload_path, tr);
          meta_err = tr;
        } else {
          inode_->has_pending_mtime = false;
          if (tr == 0) {
            struct timespec ts =
                (pending_ts.tv_sec > 0)
                    ? pending_ts
                    : timespec{static_cast<time_t>(pending_ms / 1000),
                               static_cast<long>((pending_ms % 1000) * 1000000LL)};
            inode_->set_mtime(ts);
          }
        }
      }
    } else if (inode_->attr.mtime.tv_sec == 0) {
      struct timespec now {};
      clock_gettime(CLOCK_REALTIME, &now);
      inode_->set_mtime(now);
    }
    if (inode_->has_pending_meta()) {
      fs_->add_dirty_nodeid(inode_->nodeid);
    } else if (!inode_->is_dirty) {
      fs_->erase_dirty_nodeid(inode_->nodeid);
    }
    return meta_err;
  }
  const bool can_multipart =
      !fs_->is_cloud_drive_mode() ||
      (fs_->get_obj_store_direct() &&
       fs_->get_obj_store_direct()->supports_multipart_upload_copy());
  int r = (file_size <= fs_->random_write_base_part_size() || !can_multipart)
              ? flush_no_multipart(file_size)
              : flush_multipart(file_size);
  return finish_random_flush_commit_locked(file_size, r, has_pt_stat,
                                           pt_stat_snapshot);
}

int OssRandomWriter::finish_random_flush_commit_locked(
    uint64_t file_size, int r, bool has_pt_stat,
    const struct stat &pt_stat_snapshot) {
  // Refill publishers already chained growth into usage, so this last link
  // off the CURRENT cache is normally a no-op; it heals any cache drift and
  // yields the authoritative staging_bytes for the truncate deduction below.
  int64_t pre_bytes = inode_->rw_ctx->staging_disk_bytes;
  int64_t staging_bytes = refresh_staging_bytes();
  fs_->staging_disk_usage_update(pre_bytes, staging_bytes);

  if (r < 0) {
    LOG_ERROR("flush failed: `, nodeid `, size `", r, inode_->nodeid,
              file_size);
    // P60 (N-P1-13): Clear preupload tracking & bump part generation on flush
    // failure so subsequent retries never adopt stale/aborted preupload parts.
    inode_->rw_ctx->preupload_submitted_parts.clear();
    if (inode_->rw_ctx->part_versions) {
      inode_->rw_ctx->part_versions->bump_upload_generation();
    }
    // Data stays in staging for retry; close() invalidates if it is lost.
    return r;
  }

  inode_->rw_ctx->chunks.clear();
  inode_->rw_ctx->remote_size = file_size;
  // P38-2: Clear submitted pre-upload tracking & advance upload generation
  // after flush so subsequent writes on this open file can pre-upload again.
  inode_->rw_ctx->preupload_submitted_parts.clear();
  if (inode_->rw_ctx->part_versions) {
    inode_->rw_ctx->part_versions->bump_upload_generation();
  }

  // Data is durable in OSS now, so the staging blocks are dead: reads route to
  // OSS once chunks are clean, and a later partial write re-fetches via
  // GET-on-write regardless of what staging still holds. Drop the blocks to
  // free the constrained temp-dir disk. A truncate failure only leaks space
  // (the pre-existing behavior), so warn and continue.
  if (staging_bytes > 0 && !inode_->rw_ctx->write_passthrough_active) {
    if (::ftruncate(inode_->rw_ctx->staging_fd, 0) < 0) {
      int tr_err = -errno;
      LOG_WARN("release staging after flush failed: nodeid `, err `",
               inode_->nodeid, tr_err);
    } else {
      fs_->staging_disk_usage_update(staging_bytes, 0);
      inode_->rw_ctx->staging_disk_bytes = 0;
    }
  }

  if (has_pt_stat && inode_->rw_ctx) {
    inode_->rw_ctx->passthrough_synced_size =
        static_cast<uint64_t>(pt_stat_snapshot.st_size);
    inode_->rw_ctx->passthrough_synced_mtime = pt_stat_snapshot.st_mtim;
  }

  bool apply_mtime = (fs_->is_cloud_drive_mode() && inode_->has_pending_mtime);
  int64_t pending_ms = inode_->pending_mtime_ms;
  struct timespec pending_ts = inode_->pending_mtime_ts;
  mark_clean();
  int meta_err = 0;
  bool mtime_applied = flush_pending_access_acl(inode_->rw_ctx->upload_path,
                                                apply_mtime, pending_ms,
                                                &meta_err);
  if (mtime_applied) {
    inode_->has_pending_mtime = false;
  }
  if (apply_mtime) {
    if (!mtime_applied && meta_err == 0) {
      int tr = PERFORM_BACKGROUND_OBJ_REQUEST(
          fs_, set_times, inode_->rw_ctx->upload_path, pending_ms, 0);
      if (tr < 0 && tr != -ENOSYS && tr != -ENOTSUP && tr != -EOPNOTSUPP) {
        LOG_WARN("deferred set_times failed after random flush: `, err `",
                 inode_->rw_ctx->upload_path, tr);
        meta_err = tr;
      } else {
        inode_->has_pending_mtime = false;
        if (tr == 0) {
          struct timespec ts =
              (pending_ts.tv_sec > 0)
                  ? pending_ts
                  : timespec{static_cast<time_t>(pending_ms / 1000),
                             static_cast<long>((pending_ms % 1000) * 1000000LL)};
          inode_->set_mtime(ts);
        }
      }
    }
  } else if (inode_->attr.mtime.tv_sec == 0) {
    // Preserve the exact POSIX create/write/truncate/passthrough mtime rather
    // than drifting st_mtime forward to upload-completion wall-clock time
    // (fixes pjdfstest utimensat/02.t UTIME_OMIT mtime drift).
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    inode_->set_mtime(now);
  }
  // P45-10: Keep nodeid in dirty_nodeids_ until deferred POSIX metadata
  // succeeds so transient metadata failures are never dropped by periodic_sync
  // or rename pre-flush.
  if (inode_->has_pending_meta()) {
    fs_->add_dirty_nodeid(inode_->nodeid);
  } else if (!inode_->is_dirty) {
    fs_->erase_dirty_nodeid(inode_->nodeid);
  }
  return meta_err;
}

// P42-9 + P45-1 (TosFuse off-exclusive-inode_lock flush): Downgrade inode_lock
// from unique_lock to shared_lock across the WAN upload phase so concurrent
// pread() and getattr() on the same inode never stall behind multi-second fsync
// uploads. Re-validate rw_ctx / epoch / size immediately after acquiring
// shared_lock, guard ETag assignment strictly behind post-upload epoch
// validation, and loop/retry cleanly if a concurrent mutation raced.
int OssRandomWriter::flush_unlocked_upload(
    std::unique_lock<std::shared_mutex> &inode_wlock) {
  constexpr int kMaxEpochRetries = 4;
  for (int attempt = 0; attempt <= kMaxEpochRetries; ++attempt) {
    if (!inode_->rw_ctx) {
      return 0;
    }
    if (!inode_wlock.owns_lock() || inode_->rw_ctx->stream_eligible ||
        !inode_->is_dirty || inode_->is_unlinked_tmpfile || inode_->is_stale ||
        inode_->rw_ctx->write_passthrough_active) {
      return flush();
    }

    const uint64_t file_size = inode_->attr.size;
    const bool can_multipart =
        !fs_->is_cloud_drive_mode() ||
        (fs_->get_obj_store_direct() &&
         fs_->get_obj_store_direct()->supports_multipart_upload_copy());
    const bool use_multipart =
        !(file_size <= fs_->random_write_base_part_size() || !can_multipart);

    // Claim and drain any preupload_session while exclusive inode_wlock is held.
    void *preclaimed_mpu = nullptr;
    bool preclaimed_reused = false;
    if (use_multipart && inode_->rw_ctx->preupload_session) {
      const uint64_t chunk_size = inode_->rw_ctx->chunks.chunk_size();
      const uint64_t base_part_size = fs_->random_write_base_part_size();
      const uint64_t part_size =
          calc_random_write_part_size(file_size, base_part_size, chunk_size);
      if (part_size == 0) {
        LOG_ERROR("flush_multipart: file too large, nodeid `, size `",
                  inode_->nodeid, file_size);
        return -EFBIG;
      }
      auto sess = std::move(inode_->rw_ctx->preupload_session);
      const bool drained = sess->cancel_and_wait_inflight(5000);
      if (!drained) {
        inode_->rw_ctx->preupload_session = std::move(sess);
        LOG_ERROR("flush_multipart timed out draining preupload_session: nodeid `",
                  inode_->nodeid);
        return -EBUSY;
      }
      // P64 (G63-P0-20): Validate PreuploadSession metadata/xattr/hardlink
      // version fence in flush_unlocked_upload() just like flush_multipart()
      // so concurrent chmod/chown/setxattr/link is never silently discarded!
      const bool meta_unchanged =
          (sess->snapshot_attr_pub_version ==
               inode_->attr_pub_version.load(std::memory_order_acquire) &&
           sess->snapshot_nlink == inode_->cached_nlink);
      if (meta_unchanged && sess->part_size == part_size &&
          sess->upload_path == inode_->rw_ctx->upload_path) {
        preclaimed_mpu = sess->claim_mpu_ctx();
        if (preclaimed_mpu != nullptr) {
          preclaimed_reused = true;
        }
      }
    }

    const uint64_t snap_epoch = inode_->current_object_epoch();
    std::string uploaded_etag;
    int upload_r = 0;
    bool snap_mismatch = false;

    // Downgrade to shared_lock during WAN upload; readers & getattr proceed
    // concurrently while writers/close/truncate remain serialized by shared_lock
    // and flush_in_progress coordination.
    inode_wlock.unlock();
    {
      std::shared_lock<std::shared_mutex> inode_rlock(inode_->inode_lock);
      if (!inode_->rw_ctx || inode_->is_stale || !inode_->is_dirty ||
          inode_->is_unlinked_tmpfile || inode_->rw_ctx->stream_eligible ||
          inode_->rw_ctx->write_passthrough_active ||
          inode_->current_object_epoch() != snap_epoch ||
          inode_->attr.size != file_size) {
        snap_mismatch = true;
      } else {
        upload_r = use_multipart
                       ? flush_multipart(file_size, &uploaded_etag,
                                         preclaimed_mpu, preclaimed_reused)
                       : flush_no_multipart(file_size, &uploaded_etag);
        preclaimed_mpu = nullptr;  // ownership transferred to flush_multipart
      }
    }
    if (snap_mismatch && preclaimed_mpu != nullptr) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(fs_, abort_multipart_upload,
                                           preclaimed_mpu);
      preclaimed_mpu = nullptr;
    }
    inode_wlock.lock();

    if (snap_mismatch) {
      if (!inode_->rw_ctx || inode_->is_stale) {
        return 0;
      }
      if (attempt < kMaxEpochRetries) {
        continue;
      }
      return flush();
    }

    if (!inode_->rw_ctx || inode_->is_stale) {
      return upload_r;
    }

    // If a writer raced into the downgrade->upgrade gap and mutated staging,
    // we MUST still record the newly uploaded remote ETag + remote_size before
    // retrying (otherwise the retry sends the stale pre-upload ETag in
    // If-Match / CopySourceIfMatch and triggers a self-inflicted -ESTALE!),
    // while NOT truncating staging_fd or clearing is_dirty.
    if (inode_->current_object_epoch() != snap_epoch ||
        inode_->attr.size != file_size) {
      if (upload_r < 0) return upload_r;
      if (!uploaded_etag.empty()) {
        inode_->etag.assign(uploaded_etag);
      }
      inode_->rw_ctx->remote_size = file_size;
      int64_t pre_bytes = inode_->rw_ctx->staging_disk_bytes;
      int64_t staging_bytes = refresh_staging_bytes();
      fs_->staging_disk_usage_update(pre_bytes, staging_bytes);
      if (!inode_->is_dirty) {
        return flush();
      }
      if (attempt < kMaxEpochRetries) {
        continue;
      }
      return flush();
    }

    if (upload_r == 0 && !uploaded_etag.empty()) {
      inode_->etag.assign(uploaded_etag);
    }

    struct stat unused_pt_stat {};
    return finish_random_flush_commit_locked(file_size, upload_r,
                                             /*has_pt_stat=*/false,
                                             unused_pt_stat);
  }
  return flush();
}

bool OssRandomWriter::get_is_dirty() {
  return inode_->is_dirty || inode_->has_pending_meta();
}

void OssRandomWriter::mark_dirty() {
  inode_->renew_object_epoch();
  if (inode_->rw_ctx) {
    SharedPrefetchPool::global().invalidate_path(
        SharedPrefetchPool::mount_id_for_ptr(fs_),
        inode_->rw_ctx->upload_path);
  }
  if (inode_->is_dirty) return;
  inode_->is_dirty = true;
  fs_->add_dirty_nodeid(inode_->nodeid);
  // Drop prefetched clean-state blocks; they must not be served while dirty.
  if (inode_->cache && inode_->cache->drop(cache_key())) {
    LOG_INFO("file: `, nodeid: ` marked dirty, drop prefetched cache",
             inode_->rw_ctx->upload_path, inode_->nodeid);
  }
}

void OssRandomWriter::mark_clean(bool data_lost) {
  if (!data_lost) {
    inode_->pending_create = false;
    inode_->renew_object_epoch();
  }
  if (!inode_->is_dirty) return;
  inode_->is_dirty = false;
  drop_post_write_caches(data_lost, inode_->rw_ctx->upload_path);
  if (data_lost || !inode_->has_pending_meta()) {
    fs_->erase_dirty_nodeid(inode_->nodeid);
  }
  LOG_INFO("file: `, nodeid: `, size: ` is marked to clean (random)",
           inode_->rw_ctx->upload_path, inode_->nodeid, inode_->attr.size);
}

// TODO: also use staging_disk_usage_ to limit the disk space usage for current
//       current ossfs2 process.
// Invoked every time before data are written to staging file.
int OssRandomWriter::reserve_randwrite_disk_budget(uint64_t bytes,
                                                   bool *sq_acquired_out) {
  RequestStageTraceGuard stg_res(RequestStage38::kStagingBudgetReserve);
  if (sq_acquired_out) *sq_acquired_out = false;
  uint64_t reserved_after = fs_->staging_reserved_add(bytes);
  uint64_t avail = 0;
  int r = fs_->staging_disk_avail(inode_->rw_ctx->staging_fd, &avail);
  if (r < 0) {
    fs_->staging_reserved_sub(bytes);
    return r;
  }

  if (avail < reserved_after + fs_->options_.temp_dir_free_bytes) {
    // clang-format off
    LOG_ERROR(
        "Staging disk space insufficient. Disk avail: `, need free space ` + reserved ` bytes",
        avail, fs_->options_.temp_dir_free_bytes, reserved_after);
    // clang-format on
    fs_->staging_reserved_sub(bytes);
    return -ENOSPC;
  }
  // P16-C2 / P21 (P1-3) / P27 (P1-5) / P30 (P1): Coordinate staging bytes with
  // process-wide SharedStagingQuota using a true per-mount ID, clean-eviction
  // callback, and hard enforcement (return -ENOSPC if quota cannot be acquired).
  auto &sq = MountInstanceManager::global().shared_quota();
  if (sq.snapshot().active_mounts > 0) {
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
    const std::string mount_qid = "rw-" + std::to_string(mid);
    OssFs *fs_ptr = fs_;
    (void)sq.join(
        mount_qid,
        [fs_ptr](SharedStagingQuota::EvictPhase phase,
                 uint64_t target_bytes) -> uint64_t {
          // P45-3: Never evict uncharged RAM blocks from SharedPrefetchPool
          // during disk staging EvictPhase::kClean; only dirty staging files
          // (whose flush releases their charged bytes via
          // staging_disk_usage_update -> sq.release) reclaim disk quota here.
          if (phase == SharedStagingQuota::EvictPhase::kDirty && fs_ptr) {
            return fs_ptr->evict_largest_dirty_staging_bytes(target_bytes);
          }
          return 0;
        },
        /*self_releasing=*/true);
    bool acquired =
        sq.try_acquire(mount_qid, bytes, /*enforce_fairness=*/true);
    if (!acquired) {
      acquired = sq.acquire_wait(mount_qid, bytes, /*timeout_ms=*/50,
                                 /*enforce_fairness=*/false);
    }
    if (!acquired) {
      LOG_WARN("SharedStagingQuota exhausted for mount ` (need ` bytes)",
               mount_qid, bytes);
      fs_->staging_reserved_sub(bytes);
      return -ENOSPC;
    }
    if (sq_acquired_out) *sq_acquired_out = true;
  }
  return 0;
}

void OssRandomWriter::release_randwrite_disk_budget(uint64_t bytes,
                                                    bool sq_acquired) {
  fs_->staging_reserved_sub(bytes);
  if (sq_acquired) {
    auto &sq = MountInstanceManager::global().shared_quota();
    const std::string mount_qid =
        "rw-" + std::to_string(SharedPrefetchPool::mount_id_for_ptr(fs_));
    sq.release(mount_qid, bytes);
  }
}

int64_t OssRandomWriter::refresh_staging_bytes() {
  int64_t cur = get_fd_disk_bytes(inode_->rw_ctx->staging_fd);
  if (cur >= 0) {
    inode_->rw_ctx->staging_disk_bytes = cur;
  }
  return cur;
}

// Only called from refill_clean_chunk(): publish the refilled chunk's
// growth right after download (the sole off-wlock staging mutation site).
// Each publisher chains its delta off the shared cache under the mutex.
void OssRandomWriter::publish_refill_clean_chunk_growth() {
  SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
  int64_t old_bytes = inode_->rw_ctx->staging_disk_bytes;
  int64_t cur_bytes = refresh_staging_bytes();
  fs_->staging_disk_usage_update(old_bytes, cur_bytes);
}

// Called from OssFileHandle::close() under inode wlock, AFTER flush() ran.
// The last writer deletes the ctx so its destructor closes staging_fd.
void OssRandomWriter::close() {
  if (!inode_->rw_ctx) return;

  // Only the owning write-passthrough writer (or the final handle closing the
  // context) may clear write_passthrough_active; transient internal writers
  // (periodic_sync, random_write_truncate, rename dirty-flush) must leave it
  // intact so subsequent kernel passthrough writes are still reconciled by
  // fstat(staging_fd) on final flush.
  if (inode_->rw_ctx->write_passthrough_owner == this ||
      inode_->rw_ctx->ref_count <= 1) {
    inode_->rw_ctx->write_passthrough_active = false;
    inode_->rw_ctx->write_passthrough_owner = nullptr;
    fs_->erase_write_passthrough_nodeid(inode_->nodeid);
  }
  --inode_->rw_ctx->ref_count;
  if (inode_->rw_ctx->ref_count == 0) {
    // Release staging disk usage before ctx destruction closes the fd. The
    // cache is exact here: flush() ran under the same wlock and every
    // mutating site refreshes it.
    int64_t final_bytes = inode_->rw_ctx->staging_disk_bytes;
    DEFER({
      if (final_bytes > 0) {
        fs_->staging_disk_usage_update(final_bytes, 0);
      }
    });

    // If flush failed, yet the user still closes this last handle, the dirty
    // data is irrecoverably lost. Clean up inode state.
    if (inode_->is_dirty) {
      LOG_ERROR("last writer closing with unflushed data, data lost: nodeid `",
                inode_->nodeid);
      abort_active_stream();
      inode_->attr.size = inode_->rw_ctx->remote_size;
      inode_->rw_ctx->chunks.clear();
      mark_clean(/*data_lost=*/true);
    } else {
      abort_active_stream();
    }
    delete inode_->rw_ctx;
    inode_->rw_ctx = nullptr;
    // P52 (P1-05): Keep inode tracked in dirty_nodeids_ if deferred POSIX
    // metadata failed transiently on flush so periodic_sync/flush_all retries!
    if (!inode_->is_stale && !inode_->is_unlinked_tmpfile &&
        inode_->has_pending_meta()) {
      fs_->add_dirty_nodeid(inode_->nodeid);
    }
  }
}

// Inode wlock held outside.
int OssRandomWriter::truncate(uint64_t new_size) {
  auto *ctx = inode_->rw_ctx;
  RELEASE_ASSERT(ctx);

  // P46-8: Upfront max-file-size & 10,000-part S3/OSS admission guard at the
  // VERY ENTRY of truncate() BEFORE any mark_dirty(), stream flush, staging
  // ftruncate, or size mutation (zero side effects on rejection).
  {
    const uint64_t max_file_size = fs_->options_.random_write_max_file_size;
    if (max_file_size > 0 && new_size > max_file_size) {
      LOG_ERROR("truncate exceeds max file size `: nodeid `, new_size `",
                max_file_size, inode_->nodeid, new_size);
      return -EFBIG;
    }
    const uint64_t max_part_sz = std::min<uint64_t>(
        kOssMaxPartSize,
        std::max<uint64_t>(fs_->random_write_base_part_size(),
                           std::max<uint64_t>(fs_->options_.upload_buffer_size,
                                              512ULL * 1024 * 1024)));
    if (int limit_r = check_multipart_part_limit(new_size, max_part_sz);
        limit_r < 0) {
      LOG_ERROR(
          "truncate exceeds 10,000-part object limit: nodeid `, new_size=`, "
          "max_part_sz=`",
          inode_->nodeid, new_size, max_part_sz);
      return limit_r;
    }
  }

  // Refresh upload_path in case a rename since the last write left it stale.
  if (!upload_path_.empty() && ctx->upload_path != upload_path_) {
    LOG_INFO("truncate: nodeid ` reset upload_path from ` to `", inode_->nodeid,
             ctx->upload_path, upload_path_);
    ctx->upload_path = upload_path_;
  }

  if (ctx->stream_eligible) {
    if (ctx->stream_ctx != nullptr) {
      if (new_size == 0) {
        abort_active_stream();
        ctx->stream_buf.clear();
        ctx->stream_written = 0;
        ctx->stream_known_total = 0;
        ctx->stream_error = 0;
        ctx->remote_size = 0;
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        inode_->update_attr(0, now);
        mark_dirty();
        return 0;
      }
      // P24 (P1-11): Flush active stream to remote before truncating to a
      // non-zero size so truncate() succeeds cleanly instead of failing with
      // -ESPIPE.
      int fr = flush();
      if (fr < 0) return fr;
      ctx->stream_eligible = false;
      ctx->stream_buf.clear();
      ctx->stream_written = 0;
      ctx->stream_known_total = 0;
    } else if (ctx->stream_written == 0 || new_size == 0) {
      ctx->stream_buf.clear();
      ctx->stream_written = 0;
      ctx->stream_known_total = new_size;
      struct timespec now;
      clock_gettime(CLOCK_REALTIME, &now);
      inode_->update_attr(new_size, now);
      mark_dirty();
      return 0;
    } else {
      int mr = materialize_stream_buf();
      if (mr < 0) return mr;
    }
  }

  // P29 (NEW-P0-11) + P37-1: Cancel & drain in-flight background pre-upload
  // tasks BEFORE calling `::ftruncate(ctx->staging_fd, ...)`; never ignore
  // barrier timeout!
  if (!ctx->reset_preupload_session(30000)) {
    LOG_ERROR("truncate timed out draining preupload_session: nodeid `",
              inode_->nodeid);
    return -EBUSY;
  }

  int64_t old_bytes = ctx->staging_disk_bytes;
  DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));
  // ftruncate grow is sparse (no blocks) and shrink frees blocks, so no disk
  // budget reservation is needed here; just reconcile the accounting.
  int tr = ftruncate_eintr_safe(ctx->staging_fd, static_cast<off_t>(new_size));
  if (tr < 0) {
    LOG_ERROR("truncate staging failed: nodeid `, new_size `, r `",
              inode_->nodeid, new_size, tr);
    return tr;
  }

  // A chunk straddling new_size keeps its dirty mark; its valid data
  // [chunk_begin, new_size) still lives in staging.
  ctx->chunks.erase_above_chunk(new_size);

  // Cap remote_size so pwrite's GET-on-write and flush's upload_part_copy never
  // read remote bytes beyond the new size.
  ctx->remote_size = std::min(ctx->remote_size, new_size);

  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  // P37-2: Truncate supersedes any earlier deferred utimensat mtime.
  inode_->has_pending_mtime = false;
  // The etag stays valid until flush lands the deferred truncate.
  inode_->update_attr(new_size, now);

  mark_dirty();
  return 0;
}

// P23 (P0-1): Safe POSIX fallocate on OssRandomWriter staging_fd.
// Fetches untouched remote boundary chunks BEFORE marking chunks dirty, avoids
// dirtying existing clean chunks on pure KEEP_SIZE / in-bounds preallocation,
// reserves staging disk budget, and invalidates affected part_versions and
// preupload_session so flush_multipart() never reuses stale pre-uploaded ETags.
// Inode wlock held outside.
int OssRandomWriter::fallocate_mode(int mode, off_t offset, off_t length) {
  auto *ctx = inode_->rw_ctx;
  if (!ctx || ctx->staging_fd < 0) return -EBADF;
  if (offset < 0 || length < 0) return -EINVAL;
  if (length == 0) return 0;
  if (offset > std::numeric_limits<off_t>::max() - length) return -EFBIG;

  if (!upload_path_.empty() && ctx->upload_path != upload_path_) {
    ctx->upload_path = upload_path_;
  }

  const uint64_t off_u = static_cast<uint64_t>(offset);
  const uint64_t len_u = static_cast<uint64_t>(length);
  const uint64_t end = off_u + len_u;

  constexpr uint64_t kMaxS3MultipartParts = 10000ULL;
  if (fs_->options_.random_write_max_file_size > 0 &&
      end > fs_->options_.random_write_max_file_size) {
    return -EFBIG;
  }
  const uint64_t max_part_sz = std::min<uint64_t>(
      kOssMaxPartSize,
      std::max<uint64_t>(fs_->random_write_base_part_size(),
                         std::max<uint64_t>(fs_->options_.upload_buffer_size,
                                            512ULL * 1024 * 1024)));
  if (int limit_r = check_multipart_part_limit(end, max_part_sz); limit_r < 0) {
    return limit_r;
  }

  const bool keep_size =
#ifdef FALLOC_FL_KEEP_SIZE
      (mode & FALLOC_FL_KEEP_SIZE) != 0;
#else
      false;
#endif
  const bool is_punch =
#ifdef FALLOC_FL_PUNCH_HOLE
      (mode & FALLOC_FL_PUNCH_HOLE) != 0;
#else
      false;
#endif
  const bool is_zero =
#ifdef FALLOC_FL_ZERO_RANGE
      (mode & FALLOC_FL_ZERO_RANGE) != 0;
#else
      false;
#endif
  const bool zero_or_punch = is_punch || is_zero;

  if (ctx->stream_eligible) {
    if (ctx->stream_ctx != nullptr) {
      int fr = flush();
      if (fr < 0) return fr;
      ctx->stream_eligible = false;
      ctx->stream_buf.clear();
      ctx->stream_written = 0;
      ctx->stream_known_total = 0;
    } else {
      int mr = materialize_stream_buf();
      if (mr < 0) return mr;
    }
  }

  if (ctx->write_passthrough_active && ctx->staging_fd >= 0) {
    // P41-11: Reconcile kernel write-passthrough size before computing old_size.
    struct stat pt_st {};
    if (::fstat(ctx->staging_fd, &pt_st) == 0) {
      const uint64_t pt_sz = static_cast<uint64_t>(pt_st.st_size);
      if (pt_sz != inode_->attr.size) {
        inode_->set_size(pt_sz);
      }
    }
  }

  const uint64_t old_size = inode_->attr.size;
  const uint64_t cs = ctx->chunks.chunk_size();

  // Pure space preallocation (mode == FALLOC_FL_KEEP_SIZE, or mode == 0 with
  // end <= old_size) does not alter logical file content or size; still charge
  // SharedStagingQuota before reserving physical blocks on disk (G63-P1-10)!
  if (!zero_or_punch && (keep_size || end <= old_size)) {
    bool ks_sq_acq = false;
    int br = reserve_randwrite_disk_budget(static_cast<uint64_t>(length),
                                           &ks_sq_acq);
    if (br < 0) return br;
    DEFER(release_randwrite_disk_budget(static_cast<uint64_t>(length),
                                        ks_sq_acq));
    int64_t old_bytes = ctx->staging_disk_bytes;
    DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));
    int fr = ::fallocate(ctx->staging_fd, mode, offset, length);
    if (fr < 0 && errno != EOPNOTSUPP && errno != ENOSYS) {
      return -errno;
    }
    return 0;
  }

  // Compute the exact byte range [mod_start, mod_end) whose logical contents
  // are mutated (zeroed/punched or extended with zeros).
  uint64_t mod_start = 0;
  uint64_t mod_end = 0;
  if (is_punch || (is_zero && keep_size)) {
    if (off_u >= old_size) return 0;  // punching/zeroing beyond EOF is a no-op
    mod_start = off_u;
    mod_end = std::min(end, old_size);
  } else if (is_zero) {
    mod_start = std::min(off_u, old_size);
    mod_end = end;
  } else {
    // mode == 0 extending file from old_size to end.
    mod_start = old_size;
    mod_end = end;
  }
  if (mod_end <= mod_start) return 0;

  // Fetch any CLEAN boundary chunks overlapping [mod_start, mod_end) that
  // contain untouched remote bytes so staging_fd preserves them intact.
  std::vector<uint64_t> need_fetch;
  const uint64_t first_cid = mod_start / cs;
  const uint64_t last_cid = (mod_end - 1) / cs;
  for (uint64_t cid = first_cid; cid <= last_cid; ++cid) {
    if (ctx->chunks.is_dirty(cid) || ctx->chunks.is_loaded(cid)) continue;
    const uint64_t c_begin = cid * cs;
    if (c_begin >= ctx->remote_size) continue;
    const uint64_t c_remote_end = std::min(ctx->remote_size, c_begin + cs);
    // Only skip GET when the zeroed/punched range covers every existing remote
    // byte in this chunk.
    const bool covers_all_remote =
        (mod_start <= c_begin) && (mod_end >= c_remote_end);
    if (!covers_all_remote) {
      need_fetch.push_back(cid);
    }
  }
  int r = fetch_chunks(need_fetch);
  if (r < 0) return r;

  bool sq_acq = false;
  const uint64_t budget_bytes = is_punch ? 0ULL : (mod_end - mod_start);
  if (budget_bytes > 0) {
    r = reserve_randwrite_disk_budget(budget_bytes, &sq_acq);
    if (r < 0) return r;
  }
  DEFER({
    if (budget_bytes > 0) release_randwrite_disk_budget(budget_bytes, sq_acq);
  });

  // P29 (NEW-P0-11): Before mutating staging_fd via fallocate/zero/punch,
  // cancel and drain any active background pre-upload session so no background
  // upload_part_from_fd races on the shared staging FD!
  if (ctx->preupload_session) {
    const uint64_t pre_part_sz = fs_->random_write_base_part_size();
    const uint64_t new_sz = (!keep_size && end > old_size) ? end : old_size;
    if (zero_or_punch ||
        (pre_part_sz > 0 && (new_sz / pre_part_sz) > kMaxS3MultipartParts)) {
      if (!ctx->reset_preupload_session(30000)) {
        LOG_ERROR("fallocate timed out draining preupload_session: nodeid `",
                  inode_->nodeid);
        return -EBUSY;
      }
    } else if (pre_part_sz > 0 && mod_end > mod_start) {
      // P41-11: Also wait on overlapping in-flight pre-uploaded parts during
      // extending fallocate(mode=0) before mutating staging_fd!
      const uint32_t fp = static_cast<uint32_t>(mod_start / pre_part_sz) + 1u;
      const uint32_t lp = static_cast<uint32_t>((mod_end - 1) / pre_part_sz) + 1u;
      ctx->preupload_session->wait_parts_range_inflight(fp, lp);
    }
  }

  int64_t old_bytes = ctx->staging_disk_bytes;
  DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));

  int fr = ::fallocate(ctx->staging_fd, mode, offset, length);
  if (fr < 0) {
    int err = errno;
    if (err == EOPNOTSUPP || err == ENOSYS) {
      if (zero_or_punch) {
        std::vector<char> zeros(
            std::min<size_t>(static_cast<size_t>(mod_end - mod_start),
                             256ULL * 1024),
            0);
        uint64_t pos = mod_start;
        while (pos < mod_end) {
          size_t step = static_cast<size_t>(
              std::min<uint64_t>(zeros.size(), mod_end - pos));
          ssize_t w = pwrite_fd(ctx->staging_fd, zeros.data(), step,
                                static_cast<off_t>(pos));
          if (w <= 0) {
            int err = w < 0 ? static_cast<int>(w) : -EIO;
            if (is_enospc_fail_fast(err)) return err;
            return err;
          }
          pos += static_cast<uint64_t>(w);
        }
      } else if (!keep_size && end > old_size) {
        int tr = ftruncate_eintr_safe(ctx->staging_fd, static_cast<off_t>(end));
        if (tr < 0) return tr;
      }
    } else {
      return -err;
    }
  } else if (is_punch || (is_zero && keep_size)) {
    // Ensure staging_fd is at least mod_end bytes long if any chunk beyond
    // staging_fd's physical EOF was punched/zeroed after a clean-skip.
    struct stat st {};
    if (::fstat(ctx->staging_fd, &st) == 0 &&
        static_cast<uint64_t>(st.st_size) < mod_end) {
      (void)ftruncate_eintr_safe(ctx->staging_fd, static_cast<off_t>(mod_end));
    }
  }

  if (is_punch) {
    ctx->has_punched_holes = true;
  }
  for (uint64_t cid = first_cid; cid <= last_cid; ++cid) {
    ctx->chunks.mark_dirty(cid);
  }

  // Invalidate affected pre-uploaded parts so flush_multipart() never reuses
  // stale ETags from before the punch/zero/extension.
  const uint64_t part_sz = fs_->random_write_base_part_size();
  if (part_sz > 0) {
    const uint32_t first_p = static_cast<uint32_t>(mod_start / part_sz) + 1u;
    const uint32_t last_p = static_cast<uint32_t>((mod_end - 1) / part_sz) + 1u;
    if (ctx->part_versions) {
      for (uint32_t p = first_p; p <= last_p; ++p) {
        ctx->part_versions->bump_part_generation(p);
        ctx->preupload_submitted_parts.erase(p);
      }
    }
    if (ctx->preupload_session) {
      // Cancel any active base-size pre-upload session if any part overlapped
      // or file grew past 10,000 base parts.
      const uint64_t new_sz = (!keep_size && end > old_size) ? end : old_size;
      if (zero_or_punch || (new_sz / part_sz) > kMaxS3MultipartParts ||
          last_p > kMaxS3MultipartParts) {
        if (!ctx->reset_preupload_session(30000)) {
          LOG_ERROR("fallocate post-op timed out draining preupload_session: `",
                    inode_->nodeid);
          return -EBUSY;
        }
      }
    }
  }

  if (!keep_size && end > old_size) {
    inode_->set_size(end);
  }
  struct timespec now {};
  clock_gettime(CLOCK_REALTIME, &now);
  inode_->set_mtime(now);
  inode_->has_pending_mtime = false;
  inode_->renew_object_epoch();
  mark_dirty();
  SharedPrefetchPool::global().invalidate_path(
      SharedPrefetchPool::mount_id_for_ptr(fs_), ctx->upload_path);
  return 0;
}

int OssRandomWriter::fetch_chunks(const std::vector<uint64_t> &cids) {
  if (cids.empty()) return 0;

  const uint64_t chunk_size = inode_->rw_ctx->chunks.chunk_size();
  int64_t old_bytes = inode_->rw_ctx->staging_disk_bytes;
  DEFER(fs_->staging_disk_usage_update(old_bytes, refresh_staging_bytes()));

  auto fetch_one = [&](uint64_t cid) -> int {
    {
      SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
      if (inode_->rw_ctx->chunks.is_loaded(cid)) {
        return 0;
      }
    }
    uint64_t chunk_begin = cid * chunk_size;
    RELEASE_ASSERT(chunk_begin < inode_->rw_ctx->remote_size);
    uint64_t want =
        std::min(chunk_size, inode_->rw_ctx->remote_size - chunk_begin);

    bool sq_acq = false;
    int space_r = reserve_randwrite_disk_budget(want, &sq_acq);
    if (space_r < 0) return space_r;
    DEFER(release_randwrite_disk_budget(want, sq_acq));

    // P16-B2: Reuse clean local prefetch / SparseReadCache bytes before
    // issuing a remote S3 Range GET on partial write.
    bool reused_local = false;
    if (fs_->bg_vcpu_env_.bg_obj_store_env &&
        !fs_->bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
      auto *store = fs_->get_obj_store_direct();
      int cfd = -1;
      off_t coff = 0;
      ssize_t avail = store->try_get_cached_read_fd(
          inode_->rw_ctx->upload_path, static_cast<off_t>(chunk_begin), want,
          &cfd, &coff);
      if (avail >= static_cast<ssize_t>(want) && cfd >= 0) {
        size_t copied = 0;
        bool ok = true;
        // P53 (P3-12): Try kernel zero-copy copy_file_range() first when
        // promoting cached read blocks into staging_fd; fall back to pread/pwrite
        // on EXDEV/ENOSYS/EINVAL.
        off_t src_cfr_off = coff;
        off_t dst_cfr_off = static_cast<off_t>(chunk_begin);
        bool cfr_supported = true;
        while (cfr_supported && copied < want) {
          ssize_t cr = ::copy_file_range(cfd, &src_cfr_off,
                                         inode_->rw_ctx->staging_fd,
                                         &dst_cfr_off, want - copied, 0);
          if (cr > 0) {
            copied += static_cast<size_t>(cr);
          } else if (cr < 0 && errno == EINTR) {
            continue;
          } else {
            cfr_supported = false;
          }
        }
        if (copied < want) {
          std::vector<char> cbuf(std::min<size_t>(want - copied, 256 * 1024));
          while (copied < want) {
            size_t step = std::min(cbuf.size(), static_cast<size_t>(want - copied));
            ssize_t rd = ::pread(cfd, cbuf.data(), step,
                                 coff + static_cast<off_t>(copied));
          if (rd <= 0) {
            ok = false;
            break;
          }
          ssize_t wr = pwrite_fd(inode_->rw_ctx->staging_fd, cbuf.data(),
                                 static_cast<size_t>(rd),
                                 static_cast<off_t>(chunk_begin + copied));
          if (wr < 0 && is_enospc_fail_fast(static_cast<int>(wr))) {
            ::close(cfd);
            return static_cast<int>(wr);
          }
          if (wr != rd) {
            ok = false;
            break;
          }
          copied += static_cast<size_t>(rd);
          }
        }
        ::close(cfd);
        if (ok && copied == want) {
          reused_local = true;
          inode_->rw_ctx->clean_chunk_cache_reuses++;
        }
      } else if (cfd >= 0) {
        ::close(cfd);
      }
    }
    if (!reused_local && !fs_->is_ssec_encrypted()) {
      // P27 (P1-2) + P34-1 (TosFuse 2c2a3ba0f): Stream prefetched sub-blocks
      // straight into `staging_fd` via write_range_direct() without allocating
      // an 8 MiB intermediate heap buffer on misses OR hits.
      const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
      const uint64_t epoch =
          inode_->object_epoch.load(std::memory_order_acquire);
      const size_t refill_unit =
          std::max<size_t>(1, fs_->options_.cache_refill_unit);
      const uint64_t aligned_off = (chunk_begin / refill_unit) * refill_unit;
      int sfd = inode_->rw_ctx->staging_fd;
      int staging_enospc = 0;
      if (SharedPrefetchPool::global().write_range_direct(
              mid, inode_->rw_ctx->upload_path, chunk_begin, want, aligned_off,
              epoch, [&](const char *src, size_t n, size_t dst_rel) -> bool {
                ssize_t wr = pwrite_fd(sfd, src, n,
                                       static_cast<off_t>(chunk_begin + dst_rel));
                if (wr < 0 && is_enospc_fail_fast(static_cast<int>(wr))) {
                  staging_enospc = static_cast<int>(wr);
                }
                return wr == static_cast<ssize_t>(n);
              })) {
        reused_local = true;
        inode_->rw_ctx->clean_chunk_cache_reuses++;
      } else if (staging_enospc < 0) {
        return staging_enospc;
      }
    }
    if (reused_local) {
      SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
      inode_->rw_ctx->chunks.mark_loaded(cid);
      return 0;
    }

    std::string pinned_etag_str;
    const std::string *pinned_etag = nullptr;
    if (!inode_->etag.empty()) {
      pinned_etag_str = inode_->etag.to_string();
      pinned_etag = &pinned_etag_str;
    }
    ssize_t r = PERFORM_BACKGROUND_OBJ_REQUEST(
        fs_, get_object_range_to_fd, inode_->rw_ctx->upload_path,
        inode_->rw_ctx->staging_fd, static_cast<off_t>(chunk_begin),
        static_cast<off_t>(chunk_begin), want, pinned_etag);
    FAULT_INJECTION(FI_RandomWrite_Get_Chunk_Fail, [&]() { r = -EIO; });
    if (r < 0) {
      // clang-format off
      LOG_ERROR(
          "fetch_chunks: get_object_range_to_fd failed, nodeid: `, cid: `, r: `",
          inode_->nodeid, cid, r);
      // clang-format on
      return static_cast<int>(r);
    }
    // P41-11: Reject short/0-byte remote reads instead of marking chunk loaded
    // with trailing zeros that silently corrupt the file on flush!
    if (static_cast<size_t>(r) != want) {
      LOG_ERROR(
          "fetch_chunks: short read, nodeid: `, cid: `, expected: `, got: `",
          inode_->nodeid, cid, want, r);
      return -EIO;
    }
    {
      SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
      inode_->rw_ctx->chunks.mark_loaded(cid);
    }
    return 0;
  };

  if (cids.size() == 1 || photon::CURRENT == nullptr) {
    for (uint64_t cid : cids) {
      int r = fetch_one(cid);
      if (r < 0) return r;
    }
    return 0;
  }

  constexpr size_t kMaxFetchConcurrency = 4;
  std::atomic<size_t> next_idx{0};
  std::atomic<int> first_err{0};
  const size_t workers = std::min(kMaxFetchConcurrency, cids.size());
  std::vector<photon::join_handle *> jhs;
  jhs.reserve(workers);
  for (size_t w = 0; w < workers; w++) {
    jhs.push_back(photon::thread_enable_join(photon::thread_create11([&]() {
      while (first_err.load(std::memory_order_acquire) == 0) {
        size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
        if (idx >= cids.size()) break;
        int r = fetch_one(cids[idx]);
        if (r < 0) {
          int expected = 0;
          first_err.compare_exchange_strong(expected, r,
                                            std::memory_order_acq_rel);
          break;
        }
      }
    })));
  }
  for (auto *jh : jhs) photon::thread_join(jh);
  return first_err.load(std::memory_order_acquire);
}

int OssRandomWriter::refill_clean_chunk(uint64_t pos, uint64_t chunk_end,
                                        IObjStore *obj_store) {
  auto *ctx = inode_->rw_ctx;
  uint64_t remote_end = std::min(chunk_end, ctx->remote_size);
  if (pos >= remote_end) {
    // Hole part. pread from staging also reads zeros, so do nothing here.
    return 0;
  }

  const uint64_t cs = ctx->chunks.chunk_size();
  const uint64_t cid = pos / cs;
  const bool full_chunk =
      (pos == cid * cs) && (remote_end == std::min((cid + 1) * cs, ctx->remote_size));
  {
    SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
    if (ctx->chunks.is_loaded(cid)) {
      return 0;
    }
  }

  size_t count = static_cast<size_t>(remote_end - pos);

  bool sq_acq = false;
  int space_r = reserve_randwrite_disk_budget(count, &sq_acq);
  if (space_r < 0) return space_r;
  DEFER(release_randwrite_disk_budget(count, sq_acq));

  // P16-B2: Reuse completed local clean read-cache / SharedPrefetchPool bytes
  // before falling back to a remote S3 Range GET.
  bool reused_local = false;
  if (obj_store) {
    int cfd = -1;
    off_t coff = 0;
    ssize_t avail = obj_store->try_get_cached_read_fd(
        ctx->upload_path, static_cast<off_t>(pos), count, &cfd, &coff);
    if (avail >= static_cast<ssize_t>(count) && cfd >= 0) {
      std::vector<char> cbuf(std::min<size_t>(count, 256 * 1024));
      size_t copied = 0;
      bool ok = true;
      while (copied < count) {
        size_t step = std::min(cbuf.size(), count - copied);
        ssize_t rd = ::pread(cfd, cbuf.data(), step,
                             coff + static_cast<off_t>(copied));
        if (rd <= 0) {
          ok = false;
          break;
        }
        ssize_t wr = pwrite_fd(ctx->staging_fd, cbuf.data(),
                               static_cast<size_t>(rd),
                               static_cast<off_t>(pos + copied));
        if (wr < 0 && is_enospc_fail_fast(static_cast<int>(wr))) {
          ::close(cfd);
          return static_cast<int>(wr);
        }
        if (wr != rd) {
          ok = false;
          break;
        }
        copied += static_cast<size_t>(rd);
      }
      ::close(cfd);
      if (ok && copied == count) {
        reused_local = true;
      }
    } else if (cfd >= 0) {
      ::close(cfd);
    }
  }
  if (!reused_local && !fs_->is_ssec_encrypted()) {
    // P34-1 (TosFuse 2c2a3ba0f): Stream SharedPrefetchPool blocks directly into
    // staging_fd without speculative heap allocation.
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
    const uint64_t epoch = inode_->object_epoch.load(std::memory_order_acquire);
    const size_t refill_unit =
        std::max<size_t>(1, fs_->options_.cache_refill_unit);
    const uint64_t aligned_off = (pos / refill_unit) * refill_unit;
    int staging_enospc = 0;
    if (SharedPrefetchPool::global().write_range_direct(
            mid, ctx->upload_path, pos, count, aligned_off, epoch,
            [&](const char *src, size_t n, size_t dst_rel) -> bool {
              ssize_t wr = pwrite_fd(ctx->staging_fd, src, n,
                                     static_cast<off_t>(pos + dst_rel));
              if (wr < 0 && is_enospc_fail_fast(static_cast<int>(wr))) {
                staging_enospc = static_cast<int>(wr);
              }
              return wr == static_cast<ssize_t>(n);
            })) {
      reused_local = true;
    } else if (staging_enospc < 0) {
      return staging_enospc;
    }
  }

  if (reused_local) {
    publish_refill_clean_chunk_growth();
    SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
    ctx->clean_chunk_cache_reuses++;
    if (full_chunk) ctx->chunks.mark_loaded(cid);
    return 0;
  }

  std::string pinned_etag_str;
  const std::string *pinned_etag = nullptr;
  if (!inode_->etag.empty()) {
    pinned_etag_str = inode_->etag.to_string();
    pinned_etag = &pinned_etag_str;
  }
  ssize_t got = obj_store->get_object_range_to_fd(
      ctx->upload_path, ctx->staging_fd, static_cast<off_t>(pos),
      static_cast<off_t>(pos), count, pinned_etag);
  publish_refill_clean_chunk_growth();
  if (got < 0) {
    LOG_ERROR("refill: get_object_range failed, nodeid `, off `, r `",
              inode_->nodeid, pos, got);
    return static_cast<int>(got);
  }
  // P41-11: Reject short/0-byte clean refills instead of uploading zeros!
  if (static_cast<size_t>(got) != count) {
    LOG_ERROR("refill: short read, nodeid `, off `, expected `, got `",
              inode_->nodeid, pos, count, got);
    return -EIO;
  }
  if (full_chunk) {
    SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
    ctx->chunks.mark_loaded(cid);
  }

  return 0;
}

int OssRandomWriter::refill_range(uint64_t range_begin, uint64_t range_end,
                                  IObjStore *obj_store) {
  auto *ctx = inode_->rw_ctx;
  const uint64_t chunk_size = ctx->chunks.chunk_size();
  uint64_t pos = range_begin;
  while (pos < range_end) {
    uint64_t cid = pos / chunk_size;
    uint64_t chunk_end = std::min((cid + 1) * chunk_size, range_end);
    if (!ctx->chunks.is_dirty(cid)) {
      int r = refill_clean_chunk(pos, chunk_end, obj_store);
      if (r < 0) return r;
    }
    pos = chunk_end;
  }
  return 0;
}

// Single-shot PUT for files that fit in one multipart part.
int OssRandomWriter::flush_no_multipart(uint64_t file_size,
                                        std::string *new_etag_out) {
  auto bg_ctx = fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
  std::string new_etag;
  int r = bg_ctx.executor->perform([&]() {
    if (file_size > 0) {
      int rr = refill_range(0, file_size, bg_ctx.obj_store);
      if (rr < 0) return rr;
    }
    uint64_t crc64 = 0;
    std::string prior_etag;
    const std::string *expected_etag = nullptr;
    if (fs_->is_cloud_drive_mode() && !inode_->etag.empty()) {
      prior_etag = inode_->etag.to_string();
      expected_etag = &prior_etag;
    }
    int sr = sync_staging_for_upload(inode_->rw_ctx->staging_fd, 0, file_size,
                                     fs_->options_.staging_write_through);
    if (sr < 0) return sr;
    ssize_t put_r = bg_ctx.obj_store->put_object_from_fd(
        inode_->rw_ctx->upload_path, inode_->rw_ctx->staging_fd, 0, file_size,
        fs_->options_.enable_crc64 ? &crc64 : nullptr, &new_etag,
        expected_etag);
    if (put_r >= 0) {
      drop_staging_page_cache_after_upload(inode_->rw_ctx->staging_fd, 0,
                                           file_size,
                                           fs_->options_.staging_write_through);
    }
    return put_r < 0 ? static_cast<int>(put_r) : 0;
  });

  if (r < 0) {
    LOG_ERROR("flush_no_multipart: failed, nodeid `, size `, r `",
              inode_->nodeid, file_size, r);
  } else if (!new_etag.empty()) {
    if (new_etag_out) {
      *new_etag_out = std::move(new_etag);
    } else {
      inode_->etag.assign(new_etag);
    }
  }
  return r;
}

int OssRandomWriter::flush_multipart(uint64_t file_size,
                                     std::string *new_etag_out,
                                     void *preclaimed_upload_ctx,
                                     bool preclaimed_reused_preupload) {
  const uint64_t chunk_size = inode_->rw_ctx->chunks.chunk_size();
  const uint64_t base_part_size = fs_->random_write_base_part_size();
  const uint64_t part_size =
      calc_random_write_part_size(file_size, base_part_size, chunk_size);
  if (part_size == 0) {
    if (preclaimed_upload_ctx != nullptr) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(fs_, abort_multipart_upload,
                                           preclaimed_upload_ctx);
    }
    LOG_ERROR("flush_multipart: file too large, nodeid `, size `",
              inode_->nodeid, file_size);
    return -EFBIG;
  }
  uint64_t num_parts = (file_size + part_size - 1) / part_size;
  if (part_size > base_part_size) {
    LOG_INFO(
        "flush_multipart: part size enlarged, nodeid `, size `, part_size `",
        inode_->nodeid, file_size, part_size);
  }

  void *upload_ctx = preclaimed_upload_ctx;
  bool reused_preupload_session = preclaimed_reused_preupload;
  if (upload_ctx == nullptr && !new_etag_out &&
      inode_->rw_ctx->preupload_session) {
    auto sess = std::move(inode_->rw_ctx->preupload_session);
    const bool drained = sess->cancel_and_wait_inflight(5000);
    if (!drained) {
      // P41-11: NEVER proceed to flush + ftruncate(staging_fd, 0) while a
      // background pre-upload worker is still reading staging_fd!
      inode_->rw_ctx->preupload_session = std::move(sess);
      LOG_ERROR("flush_multipart timed out draining preupload_session: nodeid `",
                inode_->nodeid);
      return -EBUSY;
    }
    // P60 (N-P1-13): Validate metadata/xattr/hardlink version before adopting
    // PreuploadSession so concurrent chmod/chown/setxattr/link is never lost.
    const bool meta_unchanged =
        (sess->snapshot_attr_pub_version ==
             inode_->attr_pub_version.load(std::memory_order_acquire) &&
         sess->snapshot_nlink == inode_->cached_nlink);
    if (meta_unchanged && sess->part_size == part_size &&
        sess->upload_path == inode_->rw_ctx->upload_path) {
      upload_ctx = sess->claim_mpu_ctx();
      if (upload_ctx != nullptr) {
        reused_preupload_session = true;
      }
    }
  }
  int r = 0;
  FAULT_INJECTION(FI_RandomWrite_Init_Multipart_Fail, [&]() { r = -EIO; });
  if (r == 0 && upload_ctx == nullptr) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(
        fs_, init_multipart_upload, inode_->rw_ctx->upload_path, &upload_ctx);
  }
  if (r < 0) {
    if (upload_ctx != nullptr) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(fs_, abort_multipart_upload,
                                           upload_ctx);
    }
    LOG_ERROR("flush_multipart: init failed, nodeid `, r `", inode_->nodeid, r);
    return r;
  }

  // P33-5 (TosFuse upload.cc:371): Pin CopySourceIfMatch to the inode's base
  // object ETag so server-side upload_part_copy fails atomically with -ESTALE
  // if the remote object was externally replaced.
  if (upload_ctx != nullptr && !inode_->etag.empty()) {
    std::string base_etag = inode_->etag.to_string();
    if (!base_etag.empty() && base_etag.compare(0, 6, "local:") != 0) {
      if (auto *direct = fs_->get_obj_store_direct()) {
        direct->set_mpu_copy_source_etag(upload_ctx, std::move(base_etag));
      }
    }
  }

  upload_ret_.store(0, std::memory_order_release);
  RELEASE_ASSERT(running_upload_tasks_.load() == 0);

  bool has_crc = fs_->options_.enable_crc64;
  std::vector<uint64_t> part_crcs(has_crc ? num_parts : 0, 0);
  uint64_t whole_crc = 0;
  crc_incomplete_.store(false, std::memory_order_relaxed);
  auto *direct_store =
      (reused_preupload_session && fs_->bg_vcpu_env_.bg_obj_store_env &&
       !fs_->bg_vcpu_env_.bg_obj_store_env->obj_stores.empty())
          ? fs_->get_obj_store_direct()
          : nullptr;

  for (uint64_t i = 0; i < num_parts; ++i) {
    if (upload_ret_.load(std::memory_order_acquire) != 0) break;

    const int pnum = static_cast<int>(i + 1);
    if (reused_preupload_session && !has_crc && direct_store &&
        inode_->rw_ctx->part_versions) {
      std::string committed_et, srv_et;
      if (inode_->rw_ctx->part_versions->get_committed_etag(
              static_cast<uint32_t>(pnum), &committed_et) &&
          !committed_et.empty() &&
          committed_et.compare(0, 7, "staged:") != 0 &&
          direct_store->get_multipart_part_etag(upload_ctx, pnum, &srv_et) &&
          srv_et == committed_et) {
        // P17 (P0-3) + P42-9: Reuse unchanged background pre-uploaded part ETag.
        {
          SCOPED_LOCK(refill_clean_chunk_growth_mtx_);
          inode_->rw_ctx->preupload_reused_parts++;
        }
        continue;
      }
    }

    fs_->upload_sem_->wait(1);
    running_upload_tasks_.fetch_add(1);

    auto ctx = new MultipartContext;
    ctx->writer = this;
    ctx->upload_ctx = upload_ctx;
    ctx->part_begin = i * part_size;
    ctx->part_end = std::min(ctx->part_begin + part_size, file_size);
    ctx->part_number = pnum;
    ctx->part_crcs = has_crc ? part_crcs.data() : nullptr;

    auto th = photon::thread_create(do_upload_or_copy_part, ctx);
    photon::thread_migrate(th,
                           fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
  }

  waiting_upload_tasks();
  r = upload_ret_.load(std::memory_order_acquire);
  std::string new_etag;
  if (r < 0) goto cleanup;

  if (has_crc && !crc_incomplete_.load(std::memory_order_acquire)) {
    whole_crc = part_crcs[0];
    for (uint64_t i = 1; i < num_parts; ++i) {
      uint64_t plen = std::min(part_size, file_size - i * part_size);
      whole_crc = crc64ecma_combine(whole_crc, part_crcs[i], plen);
    }
    FAULT_INJECTION(FI_RandomWrite_Complete_Crc_Mismatch,
                    [&]() { whole_crc ^= 1; });
  }

  FAULT_INJECTION(FI_RandomWrite_Complete_Multipart_Fail, [&]() { r = -EIO; });
  if (r == 0) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(
        fs_, complete_multipart_upload, upload_ctx,
        has_crc && !crc_incomplete_.load(std::memory_order_acquire) ? &whole_crc
                                                                    : nullptr,
        &new_etag);
    // Complete consumes the context on every outcome; never reuse it.
    upload_ctx = nullptr;
  }
  if (r < 0) {
    LOG_ERROR("complete failed, nodeid `, r `", inode_->nodeid, r);
    goto cleanup;
  }
  if (!new_etag.empty()) {
    if (new_etag_out) {
      *new_etag_out = std::move(new_etag);
    } else {
      inode_->etag.assign(new_etag);
    }
  }
  return 0;

cleanup:
  if (upload_ctx != nullptr) {
    int abort_r =
        PERFORM_BACKGROUND_OBJ_REQUEST(fs_, abort_multipart_upload, upload_ctx);
    if (abort_r < 0) {
      LOG_ERROR("abort failed, nodeid `, abort_r `", inode_->nodeid, abort_r);
    }
  }
  return r;
}

void OssRandomWriter::set_upload_error(int err) {
  int expected = 0;
  upload_ret_.compare_exchange_strong(expected, err, std::memory_order_acq_rel,
                                      std::memory_order_acquire);
}

void *OssRandomWriter::do_upload_or_copy_part(void *args) {
  auto multipart_ctx = static_cast<MultipartContext *>(args);
  auto writer = multipart_ctx->writer;
  thread_local auto obj_store =
      writer->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();

  int r = 0;
  size_t part_len =
      static_cast<size_t>(multipart_ctx->part_end - multipart_ctx->part_begin);
  auto *rw_ctx = writer->inode_->rw_ctx;

  if (multipart_ctx->part_end <= rw_ctx->remote_size &&
      !rw_ctx->chunks.is_range_dirty(multipart_ctx->part_begin,
                                     multipart_ctx->part_end)) {
    // TODO: ~0ULL sentinel could theoretically collide with a valid CRC64.
    // Consider adding a bool *crc_obtained output param to upload_part_copy.
    uint64_t copy_crc =
        ~0ULL;  // sentinel: photon leaves untouched if no header
    r = obj_store->upload_part_copy(
        multipart_ctx->upload_ctx,
        static_cast<off_t>(multipart_ctx->part_begin), part_len,
        multipart_ctx->part_number,
        multipart_ctx->part_crcs ? &copy_crc : nullptr);
    if (r < 0) {
      LOG_ERROR("parallel upload_part_copy failed, nodeid `, part `, r `",
                writer->inode_->nodeid, multipart_ctx->part_number, r);
      writer->set_upload_error(r);
    } else if (multipart_ctx->part_crcs) {
      if (copy_crc == ~0ULL) {
        LOG_WARN("copy part missing crc64 header, nodeid `, part `",
                 writer->inode_->nodeid, multipart_ctx->part_number);
        writer->crc_incomplete_.store(true, std::memory_order_release);
      } else {
        multipart_ctx->part_crcs[multipart_ctx->part_number - 1] = copy_crc;
      }
    }
  } else {
    r = writer->refill_range(multipart_ctx->part_begin, multipart_ctx->part_end,
                             obj_store);
    if (r < 0) {
      LOG_ERROR("fill sparse range failed, nodeid `, part `, r `",
                writer->inode_->nodeid, multipart_ctx->part_number, r);
      writer->set_upload_error(r);
    } else {
      const bool wt = writer->fs_->options_.staging_write_through;
      int sr = sync_staging_for_upload(
          rw_ctx->staging_fd, static_cast<off_t>(multipart_ctx->part_begin),
          part_len, wt);
      if (sr < 0) {
        LOG_ERROR("sync_staging_for_upload failed, nodeid `, part `, r `",
                  writer->inode_->nodeid, multipart_ctx->part_number, sr);
        writer->set_upload_error(sr);
      } else {
        uint64_t part_crc = 0;
        ssize_t up = obj_store->upload_part_from_fd(
            multipart_ctx->upload_ctx, rw_ctx->staging_fd,
            static_cast<off_t>(multipart_ctx->part_begin), part_len,
            multipart_ctx->part_number,
            multipart_ctx->part_crcs ? &part_crc : nullptr);
        if (up >= 0) {
          drop_staging_page_cache_after_upload(
              rw_ctx->staging_fd, static_cast<off_t>(multipart_ctx->part_begin),
              part_len, wt);
        }
        if (up < 0) {
          LOG_ERROR("parallel upload_part(fd) failed, nodeid `, part `, r `",
                    writer->inode_->nodeid, multipart_ctx->part_number, up);
          writer->set_upload_error(static_cast<int>(up));
        } else if (multipart_ctx->part_crcs) {
          multipart_ctx->part_crcs[multipart_ctx->part_number - 1] = part_crc;
        }
      }
    }
  }

  writer->fs_->upload_sem_->signal(1);
  writer->running_upload_tasks_.fetch_sub(1);
  delete multipart_ctx;

  return nullptr;
}

std::unique_ptr<IWriter> create_oss_writer(OssFs *fs, std::string_view path,
                                           FileInode *inode, int flags,
                                           bool is_dirty) {
  switch (fs->write_mode()) {
    case WriteMode::Random:
      return std::make_unique<OssRandomWriter>(fs, path, inode, flags);
    case WriteMode::Appendable:
      return std::make_unique<OssAppendableWriter>(fs, path, inode, flags);
    case WriteMode::Streaming:
      return std::make_unique<OssStreamingWriter>(fs, path, inode, flags);
  }
  return nullptr;
}

}  // namespace OssFileSystem

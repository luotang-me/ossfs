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

#include "file.h"

#include <fcntl.h>
#include <unistd.h>

#include <limits>

#include "common/fuse.h"
#include "common/fuse_buf_utils.h"
#include "common/macros.h"
#include "error_codes.h"
#include "fs.h"
#include "xattr_cache.h"

namespace OssFileSystem {

OssFileHandle::OssFileHandle(OssFs *fs, std::string_view path, FileInode *inode,
                             std::unique_ptr<IReader> reader,
                             std::unique_ptr<IWriter> writer)
    : fs_(fs),
      inode_(inode),
      ref_cnt_(1),
      reader_(std::move(reader)),
      writer_(std::move(writer)) {
  RELEASE_ASSERT(reader_ != nullptr);
}

int OssFileHandle::fsync() {
  int r = fdatasync();
  if (r < 0) return r;
  // P33-10: POSIX fsync(2) must also flush queued async metadata writeback
  // (chmod/chown/utimens/xattr) for this file path.
  auto ref = fs_->get_inode_ref(inode_->nodeid,
                                OssFs::InodeRefPathType::kPathTypeRead);
  if (ref.inode) {
    DEFER(fs_->return_inode_ref(ref));
    if (!ref.inode_path.empty()) {
      int dr = PERFORM_BACKGROUND_OBJ_REQUEST(fs_, drain_metadata_writeback,
                                              ref.inode_path);
      if (dr < 0 && dr != -ENOSYS && dr != -ENOTSUP) return dr;
    }
  }
  return 0;
}

int OssFileHandle::fdatasync() {
  if (writer_ == nullptr) return 0;

  auto is_dirty_locked = [&]() -> bool {
    const bool pt_active = (fs_->write_mode() == WriteMode::Random &&
                            inode_->rw_ctx != nullptr &&
                            inode_->rw_ctx->write_passthrough_active);
    return inode_->is_dirty || inode_->pending_create ||
           inode_->has_pending_meta() || pt_active || writer_->get_is_dirty();
  };

  // P34-3 + P38-1 + P41-1: Fast-path clean fdatasync under shared inode_lock
  // (zero writer exclusion on clean reads), and coordinate flush ownership on
  // inode_->flush_mu (pinned by InodeRef, never raw rw_ctx*) WITHOUT ever
  // waiting on flush_cv while holding inode_lock (eliminates ABBA deadlock).
  {
    std::shared_lock<std::shared_mutex> sl(inode_->inode_lock);
    if (!is_dirty_locked()) {
      return 0;
    }
  }

  auto ref = fs_->get_inode_ref(inode_->nodeid,
                                OssFs::InodeRefPathType::kPathTypeRead);
  DEFER(fs_->return_inode_ref(ref));

  bool owns_flush = false;
  int r = 0;
  DEFER({
    if (owns_flush) {
      {
        std::lock_guard<std::mutex> fl(inode_->flush_mu);
        inode_->flush_in_progress = false;
        inode_->flush_in_progress_atomic.store(false,
                                               std::memory_order_release);
        inode_->last_flush_err = r;
        inode_->flush_gen++;
      }
      inode_->flush_cv.notify_all();
    }
  });

  if (fs_->write_mode() == WriteMode::Random) {
    while (true) {
      bool waited = false;
      int coalesced_err = 0;
      {
        std::unique_lock<std::mutex> fl(inode_->flush_mu);
        if (inode_->flush_in_progress) {
          const uint64_t target_gen = inode_->flush_gen;
          if (photon::CURRENT != nullptr) {
            while (inode_->flush_in_progress &&
                   inode_->flush_gen == target_gen) {
              fl.unlock();
              photon::thread_usleep(1000);
              fl.lock();
            }
          } else {
            inode_->flush_cv.wait(fl, [&]() {
              return !inode_->flush_in_progress ||
                     inode_->flush_gen != target_gen;
            });
          }
          coalesced_err = inode_->last_flush_err;
          waited = true;
        } else {
          inode_->flush_in_progress = true;
          inode_->flush_in_progress_atomic.store(true,
                                                 std::memory_order_release);
          owns_flush = true;
          break;
        }
      }
      if (waited) {
        // Re-check cleanliness under shared inode_lock AFTER dropping flush_mu.
        // If still dirty (e.g., new writes arrived during the coalesced flush),
        // drop inode_lock first and loop back to claim the next flush turn.
        std::shared_lock<std::shared_mutex> sl(inode_->inode_lock);
        if (!is_dirty_locked()) {
          return coalesced_err;
        }
      }
    }
  }

  // P38-5: Fence concurrent xattr mutations across the entire data writeback.
  const uint64_t wb_seq =
      fs_->xattr_cache().begin_writeback_flush(inode_->nodeid);
  DEFER({
    (void)fs_->xattr_cache().end_writeback_flush_and_check_hazard(
        inode_->nodeid, wb_seq);
  });

  // We don't care whether the inode is stale or not here as if
  // the inode is stale, we will not flush any data anyway.
  std::unique_lock<std::shared_mutex> l(inode_->inode_lock);
  RandomWriteContext *active_ctx =
      (fs_->write_mode() == WriteMode::Random) ? inode_->rw_ctx : nullptr;
  if (active_ctx != nullptr && !ref.inode_path.empty() &&
      active_ctx->upload_path != ref.inode_path) {
    active_ctx->upload_path = ref.inode_path;
  }
  if (fs_->write_mode() == WriteMode::Random && writer_) {
    r = writer_->flush_unlocked_upload(l);
  } else {
    r = fdatasync_lock_held();
  }
  return r;
}

void OssFileHandle::close_reader() {
  if (!reader_closed_ && reader_) {
    reader_closed_ = true;
    reader_->close();
  }
}

int OssFileHandle::close() {
  if (closed_) return -EBADF;
  closed_ = true;

  close_reader();
  int r = fdatasync_lock_held();
  if (writer_) writer_->close();

  // Detach to avoid a dangling dirty_fh; never set in Random mode.
  if (fs_->write_mode() != WriteMode::Random && inode_->dirty_fh == this) {
    inode_->dirty_fh = nullptr;
  }

  return r;
}

ssize_t OssFileHandle::pwrite(const void *buf, size_t count, off_t offset) {
  return do_write(count, offset, buf, nullptr);
}

ssize_t OssFileHandle::write_buf(struct fuse_bufvec *bufv, off_t offset) {
  return do_write(fuse_bufv_size(bufv), offset, nullptr, bufv);
}

ssize_t OssFileHandle::do_write(size_t count, off_t offset, const void *buf,
                                struct fuse_bufvec *bufv) {
  if (writer_ == nullptr) return -ENOTSUP;
  assert(buf != nullptr || bufv != nullptr);

  if (unlikely(count == 0)) return 0;

  bool grab_path = false;

retry_with_path_lock:
  InodeRef ref;
  std::string *wpath = nullptr;
  if (grab_path) {
    ref = fs_->get_inode_ref(inode_->nodeid,
                             OssFs::InodeRefPathType::kPathTypeRead);
    wpath = &ref.inode_path;
  }
  DEFER(fs_->return_inode_ref(ref));

  std::unique_lock<std::shared_mutex> l(inode_->inode_lock);
  // P45-1: Coordinate with in-flight off-wlock flush_unlocked_upload() without
  // ever waiting on flush_cv while holding inode_lock.
  if (fs_->write_mode() == WriteMode::Random) {
    while (unlikely(inode_->flush_in_progress_atomic.load(
               std::memory_order_acquire))) {
      l.unlock();
      inode_->wait_flush_idle_unlocked();
      l.lock();
    }
  }
  ssize_t r = writer_->pwrite(count, offset, buf, bufv, wpath);
  if (r == -E_READ_PATH_NEEDED) {
    grab_path = true;
    goto retry_with_path_lock;
  }

  if (r > 0 && fs_->write_mode() != WriteMode::Random) {
    if (!inode_->dirty_fh) {
      inode_->dirty_fh = this;
    }
  }

  return r;
}

int OssFileHandle::open() {
  if (!writer_) return 0;
  auto r = writer_->open();
  if (r < 0) return r;
  if (fs_->write_mode() != WriteMode::Random && writer_->get_is_dirty() &&
      !inode_->dirty_fh) {
    inode_->dirty_fh = this;
  }
  return 0;
}

ssize_t OssFileHandle::pread(void *buf, size_t count, off_t offset) {
  // G71-P1-13: Guard negative offset and offset + count overflow.
  if (unlikely(offset < 0)) return -EINVAL;
  if (unlikely(count == 0)) return 0;
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  bool path_refreshed = false;
  bool etag_refreshed = false;

  // P1-1 + P4-1 (Open-Unlink detached inode protection): Lock-free atomic check
  // avoids acquiring inode_lock twice on every FUSE read.
  if (unlikely(inode_->is_hidden.load(std::memory_order_acquire))) {
    path_refreshed = true;
  }

retry_with_path_lock:
  // Resolve the current path.
  InodeRef ref;
  if (path_refreshed) {
    ref = fs_->get_inode_ref(inode_->nodeid,
                             OssFs::InodeRefPathType::kPathTypeRead);
    if (!ref.inode) return -ESTALE;  // inode unlinked
    reader_->set_path(ref.inode_path);
  }
  DEFER(fs_->return_inode_ref(ref));

  ssize_t r;
  {
    std::shared_lock<std::shared_mutex> l(inode_->inode_lock);
    if (fs_->write_mode() == WriteMode::Streaming && writer_) {
      if (writer_->get_is_dirty()) {
        LOG_EVERY_N(1000, ALOG_ERROR,
                    "Fail to read dirty file: `, offset: `, count: `",
                    get_path(), offset, count);
        return -EBUSY;
      }
    }
    r = reader_->pread_rlocked(buf, count, offset);
  }
  // Inode rlock released.
  if (r == -E_CONTINUE_READ) {
    r = reader_->pread(buf, count, offset);
  }
  if (is_refill_verify_error(r)) {
    // P0-1 (ByteFuse clean remote-overwrite self-refresh): When a clean inode
    // hits ETag mismatch after an external overwrite, refresh remote stat/ETag
    // once and retry cleanly instead of returning -EIO.
    if (r == -E_REFILL_ETAG_MISMATCH && !etag_refreshed) {
      etag_refreshed = true;
      InodeRef cur_ref = fs_->get_inode_ref(
          inode_->nodeid, OssFs::InodeRefPathType::kPathTypeRead);
      DEFER(fs_->return_inode_ref(cur_ref));
      if (!cur_ref.inode) return -ESTALE;
      reader_->set_path(cur_ref.inode_path);
      int rr = fs_->refresh_clean_inode_from_remote(inode_, cur_ref.inode_path);
      if (rr == -ENOENT) return -ENOENT;
      if (rr == 0) {
        path_refreshed = true;
        goto retry_with_path_lock;
      }
    }
    // Retry once with the refreshed path.
    if (!path_refreshed) {
      path_refreshed = true;
      goto retry_with_path_lock;
    }
    // Retry exhausted: trust the error. The anchored path really does not
    // exist, or the object was replaced externally while locally dirty.
    return (r == -E_REFILL_PATH_ENOENT) ? -ENOENT : -EIO;
  }
  return r;
}

ssize_t OssFileHandle::pin(off_t offset, size_t count, void **buf) {
  // G71-P1-13: Guard negative offset, null output pointer, and overflow.
  if (unlikely(offset < 0 || !buf)) return -EINVAL;
  if (unlikely(count == 0)) {
    *buf = nullptr;
    return 0;
  }
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  ssize_t r = 0;
  DEFER({
    if (r > 0) ref_cnt_.fetch_add(1);
  });

  {
    std::shared_lock<std::shared_mutex> l(inode_->inode_lock);
    r = reader_->pin_rlocked(offset, count, buf);
    if (r != -E_CONTINUE_PIN) return r;
  }
  r = reader_->pin(offset, count, buf);
  return r;
}

IFileHandleFuseLL *create_oss_file_handle(OssFs *fs, const std::string &path,
                                          FileInode *inode, int flags) {
  std::unique_ptr<IWriter> writer;
  if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) ||
      (flags & O_CREAT)) {
    writer = create_oss_writer(fs, path, inode, flags);
  }
  auto reader = create_oss_reader(fs, path, inode, fs->enable_prefetching());
  return new OssFileHandle(fs, path, inode, std::move(reader),
                           std::move(writer));
}

};  // namespace OssFileSystem

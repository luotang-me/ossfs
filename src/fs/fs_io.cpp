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

#include "fs.h"

#include <fcntl.h>
#include <gflags/gflags.h>
#include <linux/fs.h>
#include <photon/common/iovector.h>
#include <photon/common/utility.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <queue>
#include <thread>

#include "common/cgroup_mem.h"
#include "common/diagnostic_log.h"
#include "common/fuse.h"
#include "common/macros.h"
#include "common/op_amplification.h"
#include "common/posix_acl_inherit.h"
#include "common/posix_lock_manager.h"
#include "common/request_cpu_scope.h"
#include "common/utils.h"
#include "disk_cache.h"
#include "error_codes.h"
#include "file.h"
#include "file_hdfs.h"
#include "mem_cache.h"
#include "metric/metrics.h"
#include "random_write_context.h"

#include "fs_internal.h"

namespace OssFileSystem {

namespace {

// P46-11a: Returns true when a failed remote namespace creation error is
// ambiguous/transient (e.g. -ETIMEDOUT, -EIO, -EAGAIN, -EINTR, -ECONNRESET)
// and the server may have committed the object despite returning an error.
bool is_ambiguous_create_error(int err) {
  if (err >= 0) return false;
  switch (err) {
    case -EROFS:
    case -EINVAL:
    case -ENAMETOOLONG:
    case -ENOTDIR:
    case -EISDIR:
    case -ENOTEMPTY:
    case -ENOSYS:
    case -ENOTSUP:
#if defined(EOPNOTSUPP) && (EOPNOTSUPP != ENOTSUP)
    case -EOPNOTSUPP:
#endif
    case -ENOMEM:
    case -ESTALE:
    case -EACCES:
    case -EPERM:
    case -ENOENT:
    case -EEXIST:
      return false;
    default:
      return true;
  }
}

}  // namespace

#define INVALIDATE_PARENT_NAME_CACHE_ON_AMBIGUOUS_CREATE(parent_id, nm, rc) \
  do {                                                                      \
    const int _amb_rc = (rc);                                               \
    const bool _check_eexist = (_amb_rc == -EEXIST);                        \
    if (_amb_rc < 0 &&                                                      \
        (_check_eexist || is_ambiguous_create_error(_amb_rc))) {            \
      auto _pref =                                                          \
          get_inode_ref((parent_id), InodeRefPathType::kPathTypeNone);      \
      if (_pref.inode) {                                                    \
        if (_pref.inode->is_dir()) {                                        \
          auto *_pdir = static_cast<DirInode *>(_pref.inode);               \
          if (!_check_eexist ||                                             \
              _pdir->name_cache.query((nm)) ==                              \
                  DirectoryNameCache::QueryResult::kDefinitelyAbsent) {     \
            _pdir->name_cache.invalidate();                                 \
          }                                                                 \
        }                                                                   \
        return_inode_ref(_pref);                                            \
      }                                                                     \
    }                                                                       \
  } while (0)

// ********************* RW related apis *********************
// parent's wlock
int OssFs::creat(uint64_t parent, std::string_view name, int flags, mode_t mode,
                 uid_t uid, gid_t gid, mode_t umask, uint64_t *nodeid,
                 struct stat *stbuf, void **fh) {
  LOG_INFO("create. parent: `, name: `, flags: `, append: `", parent, name,
           flags, (flags & O_APPEND) > 0);
  if (options_.readonly) return -EROFS;
  // P26 (P0-7) + P64 (G63-P0-20): Pass raw mode + umask into create_internal
  // so POSIX.1e ~umask is applied ONLY when the parent has NO default ACL!
  int r = create_internal(parent, name, flags, nodeid, stbuf, fh,
                          InodeType::kFile, "", mode & kPermMask, uid, gid,
                          umask, /*apply_umask_if_no_acl=*/true);
  if (r < 0) {
    INVALIDATE_PARENT_NAME_CACHE_ON_AMBIGUOUS_CREATE(parent, name, r);
  }
  return r;
}

// inode's wlock
int OssFs::open(uint64_t nodeid, int flags, void **fh, bool *keep_page_cache) {
  return open_with_symlink_epoch(nodeid, flags, fh, keep_page_cache, 0, 0);
}

int OssFs::open_with_symlink_epoch(uint64_t nodeid, int flags, void **fh,
                                   bool *keep_page_cache,
                                   uint64_t entry_node_sym_epoch,
                                   uint64_t entry_global_sym_epoch) {
  if (options_.readonly &&
      ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) != 0)) {
    return -EROFS;
  }
  const bool is_writable_open =
      ((flags & O_ACCMODE) != O_RDONLY) || ((flags & O_TRUNC) != 0);
  if (is_writable_open && entry_node_sym_epoch != 0 &&
      !sub_->symlink_split_epochs_.read_validate(nodeid, entry_node_sym_epoch)) {
    LOG_WARN("open: pre-lock node symlink split-epoch tripped for ino=` -> ESTALE",
             nodeid);
    return -ESTALE;
  }
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);

  RELEASE_ASSERT_WITH_MSG(!ref.inode->is_dir(), "open: nodeid ` is a directory",
                          nodeid);
  if (ref.inode->is_symlink()) {
    return -ESTALE;
  }
  FileInode *inode = static_cast<FileInode *>(ref.inode);
  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  std::string retained_hidden_path;
  if (inode->is_stale) {
    // P16-C1 / P23 (P0-6): Atomically promote retained overwritten entry out of
    // OverwriteRetentionTable onto `inode->promoted_hidden_path` on late
    // open(O_RDONLY) so 128 subsequent overwrites can NEVER evict and delete
    // the backing S3 object while this file descriptor is open!
    if ((flags & O_ACCMODE) == O_RDONLY && (flags & O_TRUNC) == 0) {
      if (!inode->promoted_hidden_path.empty()) {
        retained_hidden_path = inode->promoted_hidden_path;
      } else {
        RetainedReadEntry ret_ent;
        if (sub_->overwrite_retention_.take(nodeid, &ret_ent) &&
            !ret_ent.hidden_key.empty()) {
          std::string hp = std::move(ret_ent.hidden_key);
          if (hp[0] != '/') hp.insert(hp.begin(), '/');
          inode->set_promoted_hidden_path(hp);
          retained_hidden_path = std::move(hp);
        } else {
          return -ESTALE;
        }
      }
    } else {
      return -ESTALE;
    }
  }
  if (inode->is_dir() || inode->is_symlink() ||
      S_ISDIR(inode->get_mode()) || S_ISLNK(inode->get_mode())) {
    return -ESTALE;
  }

  const std::string full_path =
      retained_hidden_path.empty() ? ref.inode_path : retained_hidden_path;

  // TODO: we also head object when try to append to non-zero file, merge
  // them in one head request.
  const uint64_t sym_epoch =
      is_writable_open ? sub_->symlink_split_epochs_.read_begin(full_path) : 0;
  const bool global_sym_moved =
      is_writable_open && entry_global_sym_epoch != 0 &&
      !sub_->symlink_split_epochs_.read_validate_global(entry_global_sym_epoch);

  bool open_cache_fresh = false;
  if (!global_sym_moved && options_.open_cache_sec > 0 &&
      inode->attr_time > 0) {
    time_t now_s = time(nullptr);
    if (now_s >= inode->attr_time &&
        static_cast<uint64_t>(now_s - inode->attr_time) <
            options_.open_cache_sec) {
      open_cache_fresh = true;
    }
  }
  const bool need_cold_posix_refresh =
      is_cloud_drive_mode() && !inode->is_dirty && !inode->posix_meta_hydrated;
  // P29 (P0-10) + P33-16: Always revalidate remote object type on O_TRUNC or
  // when a concurrent symlink write raced with pre-lock open dispatch.
  const bool force_trunc_revalidate =
      (((flags & O_TRUNC) != 0) || global_sym_moved) && !inode->is_dirty;
  bool ro_publish_keep_cache = true;
  if ((options_.close_to_open && !inode->is_dirty && !open_cache_fresh) ||
      need_cold_posix_refresh || force_trunc_revalidate) {
    if (options_.attr_timeout == 0) {
      if (auto *store = get_obj_store_direct()) {
        store->invalidate_cached_meta(full_path);
      }
    }
    // P33-20 (ByteFuse 4806445de): Release exclusive `inode_lock` across the
    // remote HEAD RTT and publish via VersionedAttrCacheCoordinator::try_commit_ex
    // so concurrent read-only opens do not serialize or thrash kernel page cache.
    const AttrFetchToken fetch_tok =
        VersionedAttrCacheCoordinator::begin_fetch(*inode);
    l.unlock();

    struct stat stbuf = {};
    CompactEtag remote_etag;
    bool has_posix_mode = false;
    bool has_posix_owner = false;
    int r = is_cloud_drive_mode()
                ? stat_remote_for_open(full_path, &stbuf, &remote_etag,
                                       &has_posix_mode, &has_posix_owner)
                : stat_remote(full_path, &stbuf, &remote_etag);

    l.lock();
    if (r < 0) {
      LOG_ERROR("fail to open ` on the cloud with r `", full_path, r);
      if (r == -ENOENT) {
        // P37-8: Anti-ABA guard — do not mark the inode stale from a stale
        // -ENOENT if a concurrent writer/flush advanced attr_pub_version or
        // object_epoch while inode_lock was unlocked across stat_remote().
        const bool version_unchanged =
            (inode->attr_pub_version.load(std::memory_order_acquire) ==
             fetch_tok.pub_version) &&
            (inode->object_epoch.load(std::memory_order_acquire) ==
             fetch_tok.object_epoch) &&
            (inode->binding_epoch.load(std::memory_order_acquire) ==
             fetch_tok.binding_epoch);
        if (inode->open_ref_cnt == 0 && !inode->is_dirty &&
            !inode->pending_create && version_unchanged) {
          std::lock_guard<std::mutex> ml(inodes_map_lck_);
          inode->is_stale = true;
        }
      }
      return r;
    }

    if (inode->is_stale && retained_hidden_path.empty()) {
      return -ESTALE;
    }
    if (inode->is_dir() || inode->is_symlink() ||
        S_ISDIR(inode->get_mode()) || S_ISLNK(inode->get_mode())) {
      return -ESTALE;
    }

    // Guard against remote type mutation (regular file replaced by directory or
    // symlink externally) before any O_TRUNC or file-handle creation.
    if (S_ISDIR(stbuf.st_mode) || S_ISLNK(stbuf.st_mode)) {
      if (S_ISLNK(stbuf.st_mode)) {
        (void)sub_->symlink_split_epochs_.begin_write(full_path);
        sub_->symlink_split_epochs_.end_write(full_path);
        (void)sub_->symlink_split_epochs_.begin_write(nodeid);
        sub_->symlink_split_epochs_.end_write(nodeid);
      }
      LOG_WARN("open: remote object ` mutated type (mode=`) -> ESTALE",
               full_path, stbuf.st_mode);
      if (inode->open_ref_cnt == 0) {
        std::lock_guard<std::mutex> ml(inodes_map_lck_);
        inode->is_stale = true;
      }
      return -ESTALE;
    }

    if (!inode->is_dirty) {
      const bool data_changed = inode->is_data_changed(&stbuf, remote_etag);
      const bool attr_changed =
          (has_posix_mode &&
           ((stbuf.st_mode & 07777) != (inode->get_mode() & 07777))) ||
          (has_posix_owner && (stbuf.st_uid != inode->get_uid() ||
                               stbuf.st_gid != inode->get_gid()));
      const AttrPublishMode pub_mode =
          !is_writable_open ? AttrPublishMode::kReadOnlyOpen
                            : AttrPublishMode::kGeneral;
      auto pub_res = VersionedAttrCacheCoordinator::global().try_commit_ex(
          *inode, fetch_tok, pub_mode, data_changed, attr_changed, [&]() {
            inode->refresh_etag(&stbuf, remote_etag);
            inode->update_attr(stbuf.st_size, stbuf.st_mtim, stbuf.st_atim);
            if (has_posix_mode) {
              inode->ensure_posix_ext();
              inode->set_mode(stbuf.st_mode);
            }
            if (has_posix_owner) {
              inode->ensure_posix_ext();
              inode->set_uid(stbuf.st_uid);
              inode->set_gid(stbuf.st_gid);
            }
            inode->posix_meta_hydrated = true;
            resync_randwrite_remote_size(inode);
          });
      if (!pub_res.accepted) {
        ro_publish_keep_cache = false;
        inode->attr_time = 0;
        enqueue_async_notify_inval_inode(nodeid, -1, 0);
      } else {
        ro_publish_keep_cache = pub_res.keep_page_cache;
        // P51 (W06 / P1-07): When CTO open() observes remote attr/size change,
        // invalidate kernel inode attr cache (preserving page cache when
        // keep_page_cache is true via off=-1, or flushing pages when false).
        if (pub_res.attr_cache_dirty) {
          enqueue_async_notify_inval_inode(
              nodeid, pub_res.keep_page_cache ? -1 : 0, 0);
        }
      }
    } else {
      ro_publish_keep_cache = false;
    }
  }
  // P24 (P1-12) + P33-16: 64-stripe symlink split-epoch fence catches
  // concurrent file -> symlink replacement both pre-lock and post-lock.
  if (is_writable_open &&
      (!sub_->symlink_split_epochs_.read_validate(full_path, sym_epoch) ||
       (entry_node_sym_epoch != 0 &&
        !sub_->symlink_split_epochs_.read_validate(nodeid, entry_node_sym_epoch)))) {
    LOG_WARN("open: symlink split-epoch tripped for ` -> ESTALE", full_path);
    return -ESTALE;
  }

  if (inode->invalidate_data_cache) {
    evict_inode_cache(inode, full_path);
  }

  // G71-P2-14: Reject O_TRUNC on busy dirty sequential files BEFORE allocating
  // inode->cache, size cache with 0 on O_TRUNC, and roll back cache if open()
  // fails while open_ref_cnt == 0.
  if (flags & O_TRUNC) {
    if (write_mode() != WriteMode::Random && inode->is_dirty &&
        inode->attr.size != 0) {
      LOG_ERROR("file ` is being written, cannot be truncated", nodeid);
      return -EBUSY;
    }
  }

  // Random write + prefetching needs shared cache so mark_clean() can drop it.
  bool created_cache = false;
  if (inode->open_ref_cnt == 0 && enable_prefetching() &&
      (options_.share_fd_read_buffer || write_mode() == WriteMode::Random)) {
    const uint64_t init_cache_size =
        (flags & O_TRUNC) ? 0ULL : inode->attr.size;
    inode->cache = create_inode_cache(init_cache_size);
    created_cache = (inode->cache != nullptr);
  }

  auto file_handle = create_file_handle(full_path, inode, flags,
                                        inode->get_mode() & kPermMask);
  auto r = file_handle->open();
  if (r < 0) {
    file_handle->release();
    if (created_cache && inode->open_ref_cnt == 0) {
      inode->cache.reset();
    }
    return r;
  }

  *fh = file_handle;
  inode->open_ref_cnt++;
  persist_mmap_inode_refs(inode);
  if (is_writable_open) {
    inode->active_writer_cnt++;
  }

  // P18 (P1-11): Multi-writer keep_cache auto-downgrade guard: when multiple
  // writers (or concurrent writer + reader) share an inode, disable keep_cache
  // so stale Linux FUSE buffered pages are never served across writers.
  const bool multi_writer_race =
      (inode->active_writer_cnt > 1) ||
      (inode->active_writer_cnt > 0 && inode->open_ref_cnt > 1);
  const bool keep_pc = ((flags & O_TRUNC) == 0) &&
                       !inode->invalidate_data_cache && !multi_writer_race &&
                       ro_publish_keep_cache;
  if (keep_page_cache != nullptr) {
    *keep_page_cache = keep_pc;
  }
  inode->invalidate_data_cache = false;

  // clang-format off
  LOG_INFO(
      "open file: `, nodeid: `, size: `, flags: `, read_only: `, truncate: `, append: `, keep_cache: `",
      full_path, nodeid, inode->attr.size, flags, (flags & O_ACCMODE) == O_RDONLY,
      (flags & O_TRUNC) > 0, (flags & O_APPEND) > 0, keep_pc);
  // clang-format on

  return 0;
}

void OssFs::maybe_notify_store_on_open(uint64_t nodeid, int flags) {
  // P1-3 / M2: Invoked by ossfs2_open() AFTER passthrough / direct_io
  // negotiation (only when backing_id == 0 && direct_io == 0), so we never
  // waste a 256 KiB page-cache copy on passthrough or direct_io handles.
  if (!options_.fuse_notify_store || fuse_se_ == nullptr ||
      !is_cloud_drive_mode() || (flags & O_ACCMODE) != O_RDONLY ||
      (flags & O_TRUNC) != 0 || !bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return;
  }
  if (should_skip_notify_store_for_backoff()) return;

  auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
  if (!ref.inode) return;
  DEFER(return_inode_ref(ref));
  if (!ref.inode->is_file()) return;
  auto *inode = static_cast<FileInode *>(ref.inode);

  uint64_t file_size = 0;
  uint64_t expected_epoch = 0;
  {
    std::shared_lock<std::shared_mutex> rl(inode->inode_lock);
    if (inode->is_stale || inode->is_dirty || inode->attr.size == 0 ||
        (write_mode() == WriteMode::Random && inode->rw_ctx != nullptr)) {
      return;
    }
    file_size = inode->attr.size;
    expected_epoch = inode->current_object_epoch();
  }

  const size_t inject_len =
      static_cast<size_t>(std::min<uint64_t>(file_size, 256U * 1024U));
  int cfd = -1;
  off_t coff = 0;
  ssize_t avail = get_obj_store_direct()->try_get_cached_read_fd(
      ref.inode_path, 0, inject_len, &cfd, &coff);
  if (avail > 0 && cfd >= 0) {
    auto now_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    const bool full_file = (static_cast<uint64_t>(avail) >= file_size);
    inode->notify_store_read_seen.store(false, std::memory_order_relaxed);
    inode->notify_store_full_file.store(full_file, std::memory_order_relaxed);
    inode->notify_store_injected_at_us.store(now_us, std::memory_order_relaxed);
    inode->notify_store_injected.store(true, std::memory_order_release);
    enqueue_notify_store_task(nodeid, cfd, coff, static_cast<size_t>(avail),
                              expected_epoch);
  } else if (cfd >= 0) {
    ::close(cfd);
  }
}

int OssFs::tmpfile(uint64_t parent, int flags, mode_t mode, uid_t uid,
                   gid_t gid, mode_t umask, uint64_t *nodeid,
                   struct stat *stbuf, void **fh) {
  if (options_.readonly) return -EROFS;
  if (write_mode() != WriteMode::Random) return -EOPNOTSUPP;
  if (!nodeid || !stbuf || !fh) return -EINVAL;

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent);
  if (!ref.inode || !ref.inode->is_dir()) return -ENOTDIR;
  DirInode *parent_inode = static_cast<DirInode *>(ref.inode);
  mode_t parent_mode = 0;
  gid_t parent_gid = gid;
  uint64_t parent_obj_epoch = 0;
  bool parent_sys_xattrs_empty = true;
  {
    std::shared_lock<std::shared_mutex> prl(parent_inode->inode_lock);
    if (parent_inode->is_stale) return -ESTALE;
    parent_mode = parent_inode->get_mode();
    parent_gid = parent_inode->get_gid();
    parent_obj_epoch = parent_inode->current_object_epoch();
    parent_sys_xattrs_empty =
        parent_inode->sys_xattrs_known_empty.load(std::memory_order_acquire);
  }

  // G71-P1-07: Apply POSIX.1e parent default ACL inheritance (skipping ~umask
  // when a default ACL is present), parent S_ISGID gid inheritance, and
  // explicit posix_ext hydration (preserving 0000 and 0600 permissions).
  std::string inherited_access_acl;
  mode_t eff_perm = mode & kPermMask;
  if (is_cloud_drive_mode() && !parent_sys_xattrs_empty) {
    std::string cached_acl;
    auto acl_res = sub_->xattr_cache_.get(parent, parent_obj_epoch,
                                          "system.posix_acl_default",
                                          &cached_acl);
    bool have_acl = (acl_res == XAttrCache::LookupResult::kHitValue);
    if (acl_res == XAttrCache::LookupResult::kMiss) {
      char acl_buf[2048];
      const std::string parent_xattr_path = add_backslash(ref.inode_path);
      int cr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, try_get_cached_xattr, parent_xattr_path,
          "system.posix_acl_default", acl_buf, sizeof(acl_buf));
      if (cr > 0) {
        cached_acl.assign(acl_buf, static_cast<size_t>(cr));
        have_acl = true;
      } else {
        ssize_t gr = PERFORM_BACKGROUND_OBJ_REQUEST(
            this, get_xattr, parent_xattr_path, "system.posix_acl_default",
            acl_buf, sizeof(acl_buf));
        const uint64_t xttl_ms =
            std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
        if (gr > 0) {
          cached_acl.assign(acl_buf, static_cast<size_t>(gr));
          have_acl = true;
          sub_->xattr_cache_.put_value(parent, parent_obj_epoch,
                                       "system.posix_acl_default", cached_acl,
                                       xttl_ms);
        } else if (gr == -ENODATA || gr == -ENOENT) {
          sub_->xattr_cache_.put_negative(parent, parent_obj_epoch,
                                          "system.posix_acl_default", xttl_ms);
        }
      }
    }
    if (have_acl && !cached_acl.empty()) {
      mode_t acl_perm = eff_perm;
      if (PosixAclHelper::inherit_default_to_access(cached_acl, &acl_perm,
                                                    &inherited_access_acl)) {
        eff_perm = acl_perm & kPermMask;
      }
    }
  }
  if (inherited_access_acl.empty()) {
    mode_t eff_umask = options_.has_umask ? (options_.umask | umask) : umask;
    eff_perm = (eff_perm & ~eff_umask) & kPermMask;
  }
  if (parent_mode & S_ISGID) {
    gid = parent_gid;
  }

  uint64_t new_nodeid = allocate_nodeid();
  uint32_t seq = hidden_inode_seq_.fetch_add(1, std::memory_order_relaxed) + 1;
  std::string tmp_name = ".fuse_tmpfile_" + std::to_string(seq) + "_" +
                         std::to_string(new_nodeid);
  // Anchor anonymous O_TMPFILE to immortal mp_inode_ rather than `parent_inode`:
  // O_TMPFILE is never linked into `parent_inode->children`, so rmdir(parent)+
  // forget could otherwise delete parent_inode while the tmpfile stays open.
  std::string full_path = "/" + tmp_name;

  struct timespec now {};
  clock_gettime(CLOCK_REALTIME, &now);
  // P33-3 (TosFuse 79b946d43) / G71-P1-07: Preserve explicit 0000 & 0600 perms.
  mode_t perm = eff_perm;

  auto *child = static_cast<FileInode *>(create_new_inode(
      new_nodeid, tmp_name, 0, now, now, InodeType::kFile, /*is_dirty=*/true,
      kMountPointNodeId, mp_inode_, CompactEtag(), perm, uid, gid));
  if (!options_.escape_permission) {
    child->ensure_posix_ext();
    child->set_mode(Attribute::build_mode(InodeType::kFile, perm));
    child->set_uid(uid);
    child->set_gid(gid);
  }
  if (!inherited_access_acl.empty() && is_cloud_drive_mode()) {
    child->pending_access_acl = inherited_access_acl;
  }
  child->is_hidden = true;
  child->is_unlinked_tmpfile = true;

  auto *file_handle =
      create_file_handle(full_path, child, flags | O_CREAT | O_RDWR, perm);
  int r = 0;
  {
    std::unique_lock<std::shared_mutex> cwl(child->inode_lock);
    r = file_handle->open();
  }
  if (r < 0) {
    file_handle->release();
    delete child;
    return r;
  }

  child->open_ref_cnt = 1;
  child->active_writer_cnt = 1;
  child->increment_lookupcnt();
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    add_new_inode_to_global_map(child);
  }
  child->fill_statbuf(stbuf);
  stbuf->st_nlink = 0;  // POSIX O_TMPFILE starts unlinked.
  *nodeid = new_nodeid;
  *fh = file_handle;
  return 0;
}

off_t OssFs::lseek(uint64_t nodeid, void *fh, off_t off, int whence) {
  if (whence != SEEK_DATA && whence != SEEK_HOLE) return -EINVAL;
  // P64 (G63-P0-20): POSIX lseek(2) returns -EINVAL for negative offsets.
  if (off < 0) return -EINVAL;

  // P18 (P1-2): Resolve FileInode directly via open file handle `fh` so
  // lseek(SEEK_DATA/SEEK_HOLE) succeeds on open-unlinked files without -ESTALE.
  FileInode *inode = nullptr;
  InodeRef fallback_ref{};
  bool have_fallback_ref = false;
  DEFER({
    if (have_fallback_ref) return_inode_ref(fallback_ref);
  });
  if (fh != nullptr) {
    auto *handle = static_cast<IFileHandleFuseLL *>(fh);
    Inode *raw = static_cast<Inode *>(handle->get_inode());
    if (!raw) return -EBADF;
    if (!raw->is_file()) return -EISDIR;
    inode = static_cast<FileInode *>(raw);
  } else {
    fallback_ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeNone);
    if (fallback_ref.inode == nullptr) return -ESTALE;
    have_fallback_ref = true;
    if (!fallback_ref.inode->is_file()) return -EISDIR;
    inode = static_cast<FileInode *>(fallback_ref.inode);
  }
  std::shared_lock<std::shared_mutex> rl(inode->inode_lock);
  if (fh == nullptr && inode->is_stale) return -ESTALE;

  uint64_t file_size = inode->attr.size;
  if (write_mode() == WriteMode::Random && inode->rw_ctx != nullptr &&
      inode->rw_ctx->staging_fd >= 0) {
    if (inode->rw_ctx->write_passthrough_active) {
      struct stat bst {};
      if (::fstat(inode->rw_ctx->staging_fd, &bst) == 0) {
        file_size = static_cast<uint64_t>(bst.st_size);
      }
    }
    RandomWriteContext *ctx = inode->rw_ctx;
    if (ctx->remote_size == 0 || ctx->write_passthrough_active) {
      // Staging fd holds the entire authoritative file content.
      off_t res = ::lseek(ctx->staging_fd, off, whence);
      if (res >= 0) {
        if (static_cast<uint64_t>(res) <= file_size) return res;
        return (whence == SEEK_HOLE) ? static_cast<off_t>(file_size) : -ENXIO;
      }
      return -errno;
    }
    // G71-P0-06: When remote_size > 0 and holes were punched locally, NEVER
    // delegate raw ::lseek(staging_fd, ...) across unpulled remote chunks (the
    // sparse staging_fd has empty holes for unpulled remote ranges!). Scan
    // chunk-by-chunk, treating unmaterialized chunks below remote_size as DATA
    // and querying ::lseek(staging_fd) strictly within materialized chunks.
    if (ctx->has_punched_holes) {
      if (static_cast<uint64_t>(off) >= file_size) return -ENXIO;
      const uint64_t chunk_sz = ctx->chunks.chunk_size();
      if (chunk_sz > 0) {
        uint64_t pos = static_cast<uint64_t>(off);
        while (pos < file_size) {
          const uint64_t cid = pos / chunk_sz;
          const uint64_t next_boundary =
              (cid < (std::numeric_limits<uint64_t>::max() / chunk_sz))
                  ? (cid + 1) * chunk_sz
                  : file_size;
          const uint64_t chunk_end = std::min<uint64_t>(next_boundary, file_size);
          const bool materialized =
              ctx->chunks.is_dirty(cid) || ctx->chunks.is_loaded(cid);
          if (!materialized) {
            if (pos < ctx->remote_size) {
              const uint64_t remote_end =
                  std::min<uint64_t>(chunk_end, ctx->remote_size);
              if (whence == SEEK_DATA) return static_cast<off_t>(pos);
              // SEEK_HOLE: [pos, remote_end) is unpulled remote DATA.
              if (remote_end < chunk_end) {
                return static_cast<off_t>(remote_end);
              }
              pos = chunk_end;
            } else {
              // Unmaterialized range beyond remote_size is zero-filled HOLE.
              if (whence == SEEK_HOLE) return static_cast<off_t>(pos);
              pos = chunk_end;
            }
          } else {
            off_t res =
                ::lseek(ctx->staging_fd, static_cast<off_t>(pos), whence);
            if (res >= 0) {
              if (static_cast<uint64_t>(res) < chunk_end) {
                return res;
              }
              pos = chunk_end;
            } else {
              int err = errno;
              if (err == ENXIO) {
                if (whence == SEEK_HOLE) {
                  // pos is at/past staging_fd physical EOF -> hole starts here.
                  return static_cast<off_t>(pos);
                }
                // SEEK_DATA: no data in this materialized chunk tail.
                pos = chunk_end;
              } else {
                return -err;
              }
            }
          }
        }
        return (whence == SEEK_HOLE) ? static_cast<off_t>(file_size) : -ENXIO;
      }
    }
  }

  if (static_cast<uint64_t>(off) >= file_size) {
    return -ENXIO;
  }
  return (whence == SEEK_DATA) ? off : static_cast<off_t>(file_size);
}

// inode's wlock
int OssFs::release(uint64_t nodeid, void *fh) {
  // This is special, we don't care if we get the path lock or not as the
  // inode itself could be stale in release.
  auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
  DEFER(return_inode_ref(ref));

  // No need to hold path lock as fh is valid definitely.
  IFileHandleFuseLL *handle = static_cast<IFileHandleFuseLL *>(fh);
  RELEASE_ASSERT(handle);
  FileInode *inode = static_cast<FileInode *>(handle->get_inode());

  // Wait for any in-flight prefetch tasks BEFORE acquiring exclusive inode_lock
  // so closing a handle never blocks concurrent getattr/lookup/readdirplus on
  // the same inode (H4).
  if (!is_hdfs_mode()) {
    static_cast<OssFileHandle *>(handle)->close_reader();
  }

  int r = 0;
  bool delete_hidden = false;
  {
    // P45-1: Coordinate release()/close() with any in-flight off-wlock
    // flush_unlocked_upload() on inode->flush_mu BEFORE taking unique_lock
    // on inode->inode_lock (never waiting on flush_cv while holding
    // inode_lock).
    bool owns_release_flush = false;
    DEFER({
      if (owns_release_flush) {
        {
          std::lock_guard<std::mutex> fl(inode->flush_mu);
          inode->flush_in_progress = false;
          inode->flush_in_progress_atomic.store(false,
                                                std::memory_order_release);
          inode->last_flush_err = r;
          inode->flush_gen++;
        }
        inode->flush_cv.notify_all();
      }
    });
    if (!is_hdfs_mode() && write_mode() == WriteMode::Random &&
        static_cast<OssFileHandle *>(handle)->raw_writer() != nullptr) {
      std::unique_lock<std::mutex> fl(inode->flush_mu);
      while (inode->flush_in_progress) {
        if (photon::CURRENT != nullptr) {
          fl.unlock();
          photon::thread_usleep(1000);
          fl.lock();
        } else {
          inode->flush_cv.wait(fl, [&]() { return !inode->flush_in_progress; });
        }
      }
      inode->flush_in_progress = true;
      inode->flush_in_progress_atomic.store(true, std::memory_order_release);
      owns_release_flush = true;
    }

    std::unique_lock<std::shared_mutex> l(inode->inode_lock);
    inode->open_ref_cnt--;
    if (!is_hdfs_mode() &&
        static_cast<OssFileHandle *>(handle)->raw_writer() != nullptr &&
        inode->active_writer_cnt > 0) {
      inode->active_writer_cnt--;
    }
    const bool is_final_release = (inode->open_ref_cnt == 0);
    if (is_final_release) {
      inode->active_writer_cnt = 0;
    }

    // P45-9: Refresh detached retained_meta->st from live write-passthrough
    // backing staging_fd BEFORE handle->close() destroys rw_ctx / closes
    // staging_fd; mark final_release_seen strictly AFTER close() completes.
    if (inode->has_retained_detached_meta()) {
      overlay_write_passthrough_stat(inode, &inode->retained_meta->st);
    }

    if (is_final_release && inode->is_unlinked_tmpfile) {
      // Unlinked O_TMPFILE: mark stale before close() so flush() skips remote
      // upload and immediately discards local staging blocks.
      inode->is_stale = true;
    } else if (is_final_release && inode->is_hidden) {
      delete_hidden = true;
    } else if (is_final_release && inode->lookup_cnt == 0 &&
               !inode->promoted_hidden_path.empty()) {
      // P37-8: Only delete promoted_hidden_path immediately on release() if no
      // kernel lookup_cnt remains; otherwise retain until final eviction in
      // try_invalidate_inode() so subsequent late open(O_RDONLY) succeeds.
      sub_->hidden_delete_queue_.enqueue(inode->take_promoted_hidden_path());
    }

    if (is_hdfs_mode()) {
      auto *hfile = as_hdfs_handle(handle);
      r = hfile->close_with_path(ref.inode_path);
    } else {
      if (write_mode() == WriteMode::Random && inode->rw_ctx != nullptr &&
          !ref.inode_path.empty() &&
          inode->rw_ctx->upload_path != ref.inode_path) {
        inode->rw_ctx->upload_path = ref.inode_path;
      }
      // P68 (G63-P1-14): Wrap flush/close writeback in WritebackXattrHazard so
      // any racing xattr mutation invalidates stale cached xattrs cleanly.
      const uint64_t xh_seq = sub_->xattr_cache_.begin_writeback_flush(nodeid);
      r = handle->close();
      (void)sub_->xattr_cache_.end_writeback_flush_and_check_hazard(nodeid,
                                                                    xh_seq);
    }
    if (is_final_release && inode->retained_meta) {
      inode->retained_meta->final_release_seen = true;
    }
    if (r < 0) {
      LOG_ERROR("fail to close file, nodeid: `, error: `", nodeid, r);
      inode->invalidate_data_cache = true;
    } else {
      LOG_INFO("release file, nodeid: `", nodeid);
      persist_mmap_inode(inode);
    }

    if (is_final_release) {
      if (inode->notify_store_injected.exchange(false,
                                                std::memory_order_acq_rel)) {
        const bool had_read = inode->notify_store_read_seen.exchange(
            false, std::memory_order_relaxed);
        const bool full_file = inode->notify_store_full_file.exchange(
            false, std::memory_order_relaxed);
        const uint64_t inj_us = inode->notify_store_injected_at_us.load(
            std::memory_order_relaxed);
        const uint64_t now_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
        const uint64_t dur_us = (now_us >= inj_us) ? (now_us - inj_us) : 0;
        // M2: When the entire file (<= 256 KiB) was pushed into kernel page
        // cache via notify_store, a successful zero-upcall read produces NO
        // userspace FUSE_READ — do not misclassify it as an unused fast close.
        if (had_read || !full_file) {
          record_notify_store_release(had_read, dur_us);
        } else {
          notify_store_unused_streak_.store(0, std::memory_order_relaxed);
        }
      }
      if (inode->cache) inode->cache.reset();
    }
  }

  // Delete the hidden object only after close(), which may flush data to it.
  if (delete_hidden) {
    delete_hidden_inode(inode, ref.inode_path);
  }

  handle->release();
  return r;
}

// ********************* dir related apis *********************
// dir's wlock
int OssFs::opendir(uint64_t nodeid, struct fuse_file_info *fi) {
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  RELEASE_ASSERT(ref.inode->is_dir());
  DirInode *dir_inode = static_cast<DirInode *>(ref.inode);
  {
    std::unique_lock<std::shared_mutex> wl(dir_inode->inode_lock);
    if (dir_inode->is_stale) {
      return -ESTALE;
    }

    if (options_.kernel_readdir_cache_timeout > 0) {
      fi->cache_readdir = 1;
      if (dir_inode->is_kernel_readdir_cache_valid(
              options_.kernel_readdir_cache_timeout)) {
        fi->keep_cache = 1;
      } else {
        dir_inode->update_kernel_readdir_cache_status();
      }
    }
    dir_inode->open_ref_cnt++;
    persist_mmap_inode_refs(dir_inode);
  }

  auto dh = new OssDirHandle(this, static_cast<DirInode *>(dir_inode),
                             ref.inode_path, options_.readdir_remember_count);
  const uint64_t persistent_fh_id =
      next_dir_fh_id_.fetch_add(1, std::memory_order_acq_rel);
  dh->set_persistent_fh_id(persistent_fh_id);
  {
    std::lock_guard<std::mutex> dlk(dir_handles_mu_);
    dir_handles_by_id_[persistent_fh_id] = dh;
    dir_handles_by_raw_fh_[reinterpret_cast<uint64_t>(dh)] = dh;
  }
  LOG_INFO("open dir: ` nodeid: ` dir_fh_id: `", ref.inode_path, nodeid,
           persistent_fh_id);

  fi->fh = reinterpret_cast<uint64_t>(dh);
  if (dir_cursor_store_) {
    PersistedDirCursorStore::CursorRecord cur;
    cur.fh = persistent_fh_id;
    cur.dir_nodeid = nodeid;
    cur.offset = 0;
    cur.is_eof = false;
    int prc = dir_cursor_store_->upsert(cur);
    if (prc < 0) {
      dh->mark_cursor_persist_failed(prc);
    }
  }

  return 0;
}

// dir's wlock: readdirplus
// dir's rlock: readdir
int OssFs::readdir(uint64_t nodeid, off_t off, void *dh,
                   int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                                 const struct stat *stbuf, off_t off),
                   void *filler_ctx, int (*is_interrupted)(void *ctx),
                   bool readdirplus, void *interrupted_ctx) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  RequestStageTraceGuard stage_guard(RequestStage38::kReaddirListPage);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kReaddir, nullptr,
                              /*record_on_zero=*/false);
  int r = 0;

  // FUSE kernel does not increment the lookup_cnt for ./.. when readdirplus.
  // consult: fuse_direntplus_link() in readdir.c
  auto fill_dotdot_stat = [&](uint64_t parent_nodeid) -> int {
    struct stat st2 = {};

    // If current node is the root node, fill .. with itself instead.
    // in that case, ll -a will get the real stat of the parent of the
    // mountpath in the outside filesystem.
    if (parent_nodeid == kMountPointNodeId) {
      std::shared_lock<std::shared_mutex> l(mp_inode_->inode_lock);
      mp_inode_->fill_statbuf(&st2);
      return filler(filler_ctx, kMountPointNodeId, "..", &st2, 2);
    }

    GET_INODE_REF_ONLY_WITH_RET(parent_nodeid);
    Inode *parent_inode = ref.inode;

    std::shared_lock<std::shared_mutex> pl(parent_inode->inode_lock);
    // Ignore stale parent, just fill buf as long as it exists.
    parent_inode->fill_statbuf(&st2);
    return filler(filler_ctx, parent_inode->nodeid, "..", &st2, 2);
  };

  if (off == 0) {
    // off 0: fill ., ..
    GET_INODE_REF_ONLY_WITH_RET(nodeid);
    Inode *inode = ref.inode;

    uint64_t parent_nodeid;
    struct stat st1 = {};
    {
      std::shared_lock<std::shared_mutex> l(inode->inode_lock);
      if (inode->is_stale) {
        // P52 (P1-07): Per POSIX, readdir() on an already-open unlinked
        // directory returns empty EOF (0) rather than failing with -ESTALE.
        if (dh != nullptr) return 0;
        static diagnostic_log::ThrottledErrorGate s_stale_dir_gate(10000);
        uint64_t suppressed = 0;
        if (s_stale_dir_gate.should_log(&suppressed)) {
          LOG_ERROR("readdir: ` is stale (suppressed=`)", nodeid, suppressed);
        }
        return -ESTALE;
      }

      inode->fill_statbuf(&st1);
      if ((r = filler(filler_ctx, nodeid, ".", &st1, 1)) != 0) {
        return r;
      }

      parent_nodeid = inode->parent_nodeid;
      if (inode->nodeid == kMountPointNodeId) {
        parent_nodeid = kMountPointNodeId;
      }
    }

    if ((r = fill_dotdot_stat(parent_nodeid)) != 0) {
      return r;
    }
  } else if (unlikely(off == 1)) {
    // off 1: fill ..
    GET_INODE_REF_ONLY_WITH_RET(nodeid);
    Inode *inode = ref.inode;

    uint64_t parent_nodeid;
    {
      std::shared_lock<std::shared_mutex> l(inode->inode_lock);
      if (inode->is_stale) {
        // P52 (P1-07): Per POSIX, readdir() on an already-open unlinked
        // directory returns empty EOF (0) rather than failing with -ESTALE.
        if (dh != nullptr) return 0;
        static diagnostic_log::ThrottledErrorGate s_stale_dir_gate(10000);
        uint64_t suppressed = 0;
        if (s_stale_dir_gate.should_log(&suppressed)) {
          LOG_ERROR("readdir: ` is stale (suppressed=`)", nodeid, suppressed);
        }
        return -ESTALE;
      }

      parent_nodeid = inode->parent_nodeid;
      if (inode->nodeid == kMountPointNodeId) {
        parent_nodeid = kMountPointNodeId;
      }
    }

    if ((r = fill_dotdot_stat(parent_nodeid)) != 0) {
      return r;
    }
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  // is_dir and nodeid are constant attrs of an inode, and thus readdir(nodeid)
  // being sent means the inode specified by nodeid must be a dir_inode.
  RELEASE_ASSERT_WITH_MSG(ref.inode->is_dir(), "readdir: nodeid ` is not a dir",
                          nodeid);
  DirInode *parent_inode = static_cast<DirInode *>(ref.inode);

  const bool stateless = (dh == nullptr);
  const uint64_t now_ms =
      stateless ? static_cast<uint64_t>(
                      std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now().time_since_epoch())
                          .count())
                : 0;
  if (stateless && off >= 2) {
    const int64_t eof_off =
        parent_inode->stateless_eof_off.load(std::memory_order_acquire);
    const uint64_t eof_ms =
        parent_inode->stateless_eof_ms.load(std::memory_order_acquire);
    if (eof_off == static_cast<int64_t>(off) && options_.attr_timeout > 0 &&
        now_ms >= eof_ms &&
        (now_ms - eof_ms) <= options_.attr_timeout * 1000ULL) {
      std::shared_lock<std::shared_mutex> prl(parent_inode->inode_lock);
      if (!parent_inode->is_stale) {
        return 0;
      }
    }
  }

  const off_t start = (off >= 2) ? (off - 2) : 0;
  std::unique_ptr<OssDirHandle> transient_dh;
  bool reused_stashed_dh = false;
  bool reused_was_plus = false;
  OssDirHandle *odh = static_cast<OssDirHandle *>(dh);
  if (stateless) {
    if (start > 0) {
      transient_dh = pop_stateless_dir_handle(
          nodeid, parent_inode, ref.inode_path, readdirplus, start, now_ms,
          &reused_was_plus);
      if (transient_dh) {
        reused_stashed_dh = true;
      }
    }
    if (!transient_dh) {
      transient_dh = std::make_unique<OssDirHandle>(
          this, parent_inode, ref.inode_path, options_.readdir_remember_count);
    }
    odh = transient_dh.get();
  }
  DEFER({
    if (transient_dh) {
      release_stateless_dir_handle(std::move(transient_dh));
    }
  });

  if (!stateless && odh->get_full_path() != ref.inode_path) {
    // renamed_dir() is called between two readdir() calls.
    // odh->full_path is changed and odh->last_marker is invalid now.
    return -ESTALE;
  }
  if (!stateless && odh->cursor_persist_failed()) {
    return odh->cursor_persist_error();
  }

  bool stateless_has_more = false;
  off_t stateless_end_off = 0;
  if (readdirplus) {
    std::unique_lock<std::shared_mutex> pwl(parent_inode->inode_lock);
    if (parent_inode->is_stale) return stateless ? -ESTALE : 0;
    // P49 (P0-A01): Serialize concurrent readdirplus on the same directory
    // handle just like plain readdir().
    std::lock_guard<std::mutex> dlk(odh->dir_lock_);

    // G71-P1-08: Snapshot DirectoryNlinkTracker epoch before start==0 listing
    // so full-listing EOF reconciles st_nlink without clobbering concurrent
    // mkdir/rmdir/rename deltas.
    if (start == 0 && !is_hdfs_mode() && !ref.inode_path.empty()) {
      odh->begin_nlink_scan(
          sub_->dir_nlink_tracker_.snapshot_mutation_epoch(ref.inode_path));
    }

    r = seek_dir_plus(parent_inode, odh, start, is_interrupted, interrupted_ctx,
                      stateless && !reused_stashed_dh);
    odh->sync_reply_names_budget_locked();
    if (r != 0) {
      odh->abort_nlink_scan();
      return r;
    }
    if (reused_stashed_dh && !reused_was_plus) {
      construct_inodes_if_needed(parent_inode, odh);
    }

    // P38-4: Attach ReaddirGuard on `OssDirHandle` at start == 0 so multi-page
    // readdirplus streams accumulate across pages and publish on terminal EOF.
    if (start == 0) {
      odh->begin_name_cache_guard(&parent_inode->name_cache);
    }
    std::unordered_set<std::string> filled_names;
    auto *names_out = &filled_names;
    r = readdir_fill_plus(parent_inode, odh, filler, filler_ctx, names_out);
    odh->sync_reply_names_budget_locked();
    if (r == 0 || r == -ENOSPC) {
      for (const auto &nm : filled_names) {
        odh->observe_name_cache_entry(nm);
      }
    } else {
      odh->abort_name_cache_guard();
      odh->abort_nlink_scan();
    }

    // The listing ran from the start to the end: reap ghost file children
    // left by remote deletions or renames, and publish DirectoryNameCache.
    if (r == 0) {
      if (start == 0) {
        if (odh->telldir() == 0) {
          mark_ghost_children_stale(parent_inode);
        } else if (is_cloud_drive_mode() && odh->get() == nullptr) {
          mark_ghost_children_stale(parent_inode, &filled_names);
        }
      }
      if (odh->get() == nullptr) {
        if (!is_hdfs_mode() && !ref.inode_path.empty()) {
          uint64_t counted_subdirs = 0;
          uint64_t nlink_ep = 0;
          if (odh->finish_nlink_scan(&counted_subdirs, &nlink_ep)) {
            const uint64_t prev_recs = sub_->dir_nlink_tracker_.reconciliations();
            uint64_t new_nlink =
                sub_->dir_nlink_tracker_.reconcile_from_listing_if_epoch(
                    ref.inode_path, counted_subdirs, nlink_ep);
            if (sub_->dir_nlink_tracker_.reconciliations() > prev_recs) {
              parent_inode->nlink_tracker_authoritative.store(
                  true, std::memory_order_release);
              parent_inode->cached_nlink = static_cast<uint32_t>(
                  std::min<uint64_t>(new_nlink, UINT32_MAX));
            }
          }
        }
        if (options_.attr_timeout > 0) {
          odh->commit_name_cache_guard(options_.attr_timeout * 1000ULL);
        }
      }
    }
    if (stateless) {
      stateless_has_more = (odh->get() != nullptr);
      stateless_end_off = odh->telldir();
      if (r == 0 && !stateless_has_more) {
        parent_inode->stateless_eof_ms.store(now_ms, std::memory_order_release);
        parent_inode->stateless_eof_off.store(
            static_cast<int64_t>(stateless_end_off + 2),
            std::memory_order_release);
      }
    }
  } else {
    std::shared_lock<std::shared_mutex> prl(parent_inode->inode_lock);
    if (parent_inode->is_stale) return stateless ? -ESTALE : 0;

    std::lock_guard<std::mutex> lk(odh->dir_lock_);

    if (start == 0 && !is_hdfs_mode() && !ref.inode_path.empty()) {
      odh->begin_nlink_scan(
          sub_->dir_nlink_tracker_.snapshot_mutation_epoch(ref.inode_path));
    }

    r = seek_dir(parent_inode, odh, start, is_interrupted, interrupted_ctx,
                 stateless && !reused_stashed_dh);
    odh->sync_reply_names_budget_locked();
    if (r != 0) {
      odh->abort_nlink_scan();
      return r;
    }

    FAULT_INJECTION(FI_Readdir_Delay_Noplus, []() {
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
    });

    // P38-4: Plain readdir() also accumulates & publishes DirectoryNameCache
    // across single or multi-page directory scans.
    if (start == 0) {
      odh->begin_name_cache_guard(&parent_inode->name_cache);
    }
    r = readdir_fill(parent_inode, odh, filler, filler_ctx);
    odh->sync_reply_names_budget_locked();
    if (r == 0 && odh->get() == nullptr) {
      if (!is_hdfs_mode() && !ref.inode_path.empty()) {
        uint64_t counted_subdirs = 0;
        uint64_t nlink_ep = 0;
        if (odh->finish_nlink_scan(&counted_subdirs, &nlink_ep)) {
          const uint64_t prev_recs = sub_->dir_nlink_tracker_.reconciliations();
          (void)sub_->dir_nlink_tracker_.reconcile_from_listing_if_epoch(
              ref.inode_path, counted_subdirs, nlink_ep);
          if (sub_->dir_nlink_tracker_.reconciliations() > prev_recs) {
            parent_inode->nlink_tracker_authoritative.store(
                true, std::memory_order_release);
          }
        }
      }
      if (options_.attr_timeout > 0) {
        odh->commit_name_cache_guard(options_.attr_timeout * 1000ULL);
      }
    } else if (r < 0 && r != -ENOSPC) {
      odh->abort_name_cache_guard();
      odh->abort_nlink_scan();
    }
    if (stateless) {
      stateless_has_more = (odh->get() != nullptr);
      stateless_end_off = odh->telldir();
      if (r == 0 && !stateless_has_more) {
        parent_inode->stateless_eof_ms.store(now_ms, std::memory_order_release);
        parent_inode->stateless_eof_off.store(
            static_cast<int64_t>(stateless_end_off + 2),
            std::memory_order_release);
      }
    }
  }

  if (stateless) {
    if ((r == 0 || r == -ENOSPC) && stateless_has_more &&
        stateless_end_off > start) {
      stash_stateless_dir_handle(nodeid, parent_inode, ref.inode_path,
                                 readdirplus, now_ms, std::move(transient_dh));
    } else if (!reused_stashed_dh && r == 0 && start == 0) {
      evict_stateless_dir_handle(nodeid);
    }
  }

  return r;
}

void OssFs::release_stateless_dir_handle(std::unique_ptr<OssDirHandle> dh) {
  if (!dh) return;
  std::unordered_set<uint64_t> redundant_set;
  {
    std::lock_guard<std::mutex> lk(dh->dir_lock_);
    dh->get_pending_fill_nodeids(redundant_set);
  }
  dh.reset();
  for (uint64_t rid : redundant_set) {
    try_invalidate_inode(rid, 1 /*nlookup*/, false /*recursive*/);
  }
}

std::unique_ptr<OssDirHandle> OssFs::pop_stateless_dir_handle(
    uint64_t nodeid, DirInode *inode_ptr, std::string_view full_path,
    bool readdirplus, off_t start, uint64_t now_ms,
    bool *was_readdirplus_out) {
  if (was_readdirplus_out) *was_readdirplus_out = false;
  const uint64_t ttl_ms =
      std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
  std::unique_ptr<OssDirHandle> expired_or_mismatch;
  std::unique_ptr<OssDirHandle> matched;
  bool matched_was_plus = false;
  {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    auto it = stateless_dh_index_.find(nodeid);
    if (it == stateless_dh_index_.end()) return nullptr;
    auto &entry = *(it->second);
    const bool alive =
        entry.dh != nullptr && entry.inode_ptr == inode_ptr &&
        entry.full_path == full_path && now_ms >= entry.stash_ms &&
        (now_ms - entry.stash_ms) <= ttl_ms;
    if (!alive) {
      expired_or_mismatch = std::move(entry.dh);
      stateless_dh_lru_.erase(it->second);
      stateless_dh_index_.erase(it);
    } else if (entry.dh->telldir() == start) {
      // Allow seamless continuation across READDIRPLUS_AUTO mode switches
      // (plus=1 on page 1 -> plus=0 on page 2, or vice versa).
      matched = std::move(entry.dh);
      matched_was_plus = entry.readdirplus;
      stateless_dh_lru_.erase(it->second);
      stateless_dh_index_.erase(it);
    } else {
      return nullptr;
    }
  }
  if (expired_or_mismatch) {
    release_stateless_dir_handle(std::move(expired_or_mismatch));
    return nullptr;
  }
  if (matched) {
    if (matched_was_plus && !readdirplus) {
      // Switching from READDIRPLUS to plain READDIR: release unused
      // pre-constructed pending_fill_nodeids outside all locks.
      std::unordered_set<uint64_t> redundant_set;
      {
        std::lock_guard<std::mutex> lk(matched->dir_lock_);
        matched->get_pending_fill_nodeids(redundant_set);
      }
      for (uint64_t rid : redundant_set) {
        try_invalidate_inode(rid, 1 /*nlookup*/, false /*recursive*/);
      }
    }
    if (was_readdirplus_out) *was_readdirplus_out = matched_was_plus;
  }
  return matched;
}

void OssFs::stash_stateless_dir_handle(uint64_t nodeid, DirInode *inode_ptr,
                                       const std::string &full_path,
                                       bool readdirplus, uint64_t stash_ms,
                                       std::unique_ptr<OssDirHandle> dh) {
  if (!dh) return;
  std::vector<std::unique_ptr<OssDirHandle>> to_release;
  {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    auto it = stateless_dh_index_.find(nodeid);
    if (it != stateless_dh_index_.end()) {
      if (it->second->dh) to_release.push_back(std::move(it->second->dh));
      stateless_dh_lru_.erase(it->second);
      stateless_dh_index_.erase(it);
    }
    while (stateless_dh_lru_.size() >= kMaxStashedStatelessDirHandles) {
      auto &back = stateless_dh_lru_.back();
      if (back.dh) to_release.push_back(std::move(back.dh));
      stateless_dh_index_.erase(back.nodeid);
      stateless_dh_lru_.pop_back();
    }
    stateless_dh_lru_.push_front(StashedStatelessDirHandle{
        nodeid, inode_ptr, full_path, readdirplus, stash_ms, std::move(dh)});
    stateless_dh_index_[nodeid] = stateless_dh_lru_.begin();
  }
  for (auto &old_dh : to_release) {
    release_stateless_dir_handle(std::move(old_dh));
  }
}

void OssFs::evict_stateless_dir_handle(uint64_t nodeid) {
  std::unique_ptr<OssDirHandle> evicted;
  {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    auto it = stateless_dh_index_.find(nodeid);
    if (it == stateless_dh_index_.end()) return;
    evicted = std::move(it->second->dh);
    stateless_dh_lru_.erase(it->second);
    stateless_dh_index_.erase(it);
  }
  if (evicted) {
    release_stateless_dir_handle(std::move(evicted));
  }
}

int OssFs::releasedir(uint64_t nodeid, void *dh) {
  if (dh == nullptr) return 0;
  // This must be valid and we don't need path lock to protect anything.
  OssDirHandle *odh = static_cast<OssDirHandle *>(dh);
  const uint64_t persistent_fh_id = odh->persistent_fh_id();
  auto dir_inode = odh->inode();
  LOG_INFO("release dir: ` nodeid: ` dir_fh_id: `", odh->get_full_path(),
           nodeid, persistent_fh_id);

  {
    std::lock_guard<std::mutex> dlk(dir_handles_mu_);
    if (persistent_fh_id != 0) {
      auto it = dir_handles_by_id_.find(persistent_fh_id);
      if (it != dir_handles_by_id_.end() && it->second == odh) {
        dir_handles_by_id_.erase(it);
      }
    }
    dir_handles_by_raw_fh_.erase(reinterpret_cast<uint64_t>(dh));
  }

  {
    std::unique_lock<std::shared_mutex> wl(dir_inode->inode_lock);
    RELEASE_ASSERT_WITH_MSG(dir_inode->open_ref_cnt > 0,
                            "dir nodeid `, open_ref_cnt `, which should be > 0",
                            nodeid, dir_inode->open_ref_cnt);
    dir_inode->open_ref_cnt--;
    persist_mmap_inode_refs(dir_inode);
  }
  if (dir_cursor_store_ && persistent_fh_id != 0) {
    (void)dir_cursor_store_->erase(persistent_fh_id);
  }

  std::unordered_set<uint64_t> redundant_set;
  {
    std::lock_guard<std::mutex> lk(odh->dir_lock_);
    odh->get_pending_fill_nodeids(redundant_set);
  }

  for (auto it = redundant_set.begin(); it != redundant_set.end(); ++it) {
    try_invalidate_inode(*it, 1 /*nlookup*/, false /*recursive*/);
  }

  delete odh;
  return 0;
}

int OssFs::persist_dir_cursor(
    const PersistedDirCursorStore::CursorRecord &rec) {
  if (!dir_cursor_store_) return 0;
  return dir_cursor_store_->upsert(rec);
}

bool OssFs::export_dir_cursor_for_handle(
    void *dh, PersistedDirCursorStore::CursorRecord *out) const {
  if (!dh || !out) return false;
  std::lock_guard<std::mutex> dlk(dir_handles_mu_);
  auto it = dir_handles_by_raw_fh_.find(reinterpret_cast<uint64_t>(dh));
  if (it == dir_handles_by_raw_fh_.end() || !it->second) return false;
  *out = it->second->export_cursor();
  return true;
}

bool OssFs::restore_dir_cursor_for_handle(
    void *dh, const PersistedDirCursorStore::CursorRecord &rec) {
  if (!dh) return false;
  uint64_t old_pfh = 0;
  uint64_t new_pfh = 0;
  PersistedDirCursorStore::CursorRecord commit_rec;
  {
    std::lock_guard<std::mutex> dlk(dir_handles_mu_);
    auto it = dir_handles_by_raw_fh_.find(reinterpret_cast<uint64_t>(dh));
    if (it == dir_handles_by_raw_fh_.end() || !it->second) return false;
    OssDirHandle *odh = it->second;
    old_pfh = odh->persistent_fh_id();
    if (rec.fh != 0 && rec.fh != old_pfh) {
      if (old_pfh != 0) {
        auto oit = dir_handles_by_id_.find(old_pfh);
        if (oit != dir_handles_by_id_.end() && oit->second == odh) {
          dir_handles_by_id_.erase(oit);
        }
      }
      dir_handles_by_id_[rec.fh] = odh;
      const uint64_t min_next = rec.fh + 1;
      uint64_t cur = next_dir_fh_id_.load(std::memory_order_acquire);
      while (cur < min_next &&
             !next_dir_fh_id_.compare_exchange_weak(
                 cur, min_next, std::memory_order_acq_rel,
                 std::memory_order_acquire)) {
      }
      new_pfh = rec.fh;
    } else {
      new_pfh = old_pfh;
    }
    odh->restore_cursor(rec);
    commit_rec = odh->export_cursor();
  }
  if (dir_cursor_store_) {
    if (old_pfh != 0 && new_pfh != 0 && old_pfh != new_pfh) {
      (void)dir_cursor_store_->erase(old_pfh);
    }
    if (commit_rec.fh != 0 && commit_rec.dir_nodeid != 0) {
      if (!commit_rec.is_eof &&
          commit_rec.last_marker_name.size() >
              PersistedDirCursorStore::kMaxMarkerBytes) {
        commit_rec.offset = 0;
        commit_rec.last_marker_name.clear();
      }
      int prc = dir_cursor_store_->upsert(commit_rec);
      if (prc < 0) {
        std::lock_guard<std::mutex> dlk(dir_handles_mu_);
        auto it = dir_handles_by_raw_fh_.find(reinterpret_cast<uint64_t>(dh));
        if (it != dir_handles_by_raw_fh_.end() && it->second) {
          it->second->mark_cursor_persist_failed(prc);
        }
      }
    }
  }
  return true;
}

std::vector<PersistedDirCursorStore::CursorRecord>
OssFs::export_open_dir_cursors() const {
  std::vector<PersistedDirCursorStore::CursorRecord> out;
  std::lock_guard<std::mutex> dlk(dir_handles_mu_);
  out.reserve(dir_handles_by_id_.size());
  for (const auto &kv : dir_handles_by_id_) {
    if (kv.second) {
      out.push_back(kv.second->export_cursor());
    }
  }
  return out;
}

size_t OssFs::restore_open_dir_cursors(
    const std::vector<PersistedDirCursorStore::CursorRecord> &cursors,
    std::unordered_map<uint64_t, void *> *restored_handles_out) {
  size_t restored = 0;
  for (const auto &cur : cursors) {
    if (cur.dir_nodeid == 0) continue;
    struct fuse_file_info dfi {};
    int rc = opendir(cur.dir_nodeid, &dfi);
    if (rc != 0 || dfi.fh == 0) continue;
    void *new_dh = reinterpret_cast<void *>(dfi.fh);
    if (restore_dir_cursor_for_handle(new_dh, cur)) {
      if (restored_handles_out && cur.fh != 0) {
        (*restored_handles_out)[cur.fh] = new_dh;
      }
      ++restored;
    } else {
      (void)releasedir(cur.dir_nodeid, new_dh);
    }
  }
  return restored;
}

std::vector<PersistedDirCursorStore::CursorRecord>
OssFs::take_recovered_dir_cursors() {
  std::lock_guard<std::mutex> dlk(dir_handles_mu_);
  std::vector<PersistedDirCursorStore::CursorRecord> out;
  out.swap(sub_->recovered_dir_cursors_);
  return out;
}

int OssFs::mkdir(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
                 gid_t gid, mode_t umask, uint64_t *nodeid,
                 struct stat *stbuf) {
  LOG_INFO("mkdir. parent: `, name: `", parent, name);
  if (options_.readonly) return -EROFS;
  // P26 (P0-7) + P64 (G63-P0-20): Defer ~umask to create_internal() so POSIX.1e
  // parent default ACL inheritance runs before umask stripping!
  int r = create_internal(parent, name, 0, nodeid, stbuf, nullptr,
                          InodeType::kDir, "", mode & kPermMask, uid, gid,
                          umask, /*apply_umask_if_no_acl=*/true);
  if (r < 0) {
    INVALIDATE_PARENT_NAME_CACHE_ON_AMBIGUOUS_CREATE(parent, name, r);
  }
  return r;
}

// parent's rlock + inode's wlock
// No need to delete the inode inside. FUSE kernel will handle it later
// (forget).
int OssFs::rmdir(uint64_t parent, std::string_view name) {
  LOG_INFO("rmdir. parent: `, name `", parent, name);
  if (options_.readonly) return -EROFS;

  GET_PARENT_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent, name);
  DirInode *parent_inode = ref.parent;

  // P37-5 + P42-8: Unified leaf-keyed continuation path lock (shared parent,
  // exclusive child `(parent, name)`) + EXCLUSIVE parent_inode lock.
  std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> rmdir_cont_grant;
  {
    AsyncContinuationPathLock::LockTarget rt;
    rt.nodeid = parent;
    rt.mode = AsyncContinuationPathLock::LockMode::kWrite;
    rt.leaf_name.assign(name.data(), name.size());
    int rpl = acquire_continuation_path_lock({rt}, &rmdir_cont_grant);
    if (rpl < 0) return rpl;
  }

  std::unique_lock<std::shared_mutex> pl(parent_inode->inode_lock);
  if (parent_inode->is_stale) return -ESTALE;

  auto child = parent_inode->find_child_node(name);
  if (child == nullptr) {
    LOG_ERROR("no child named ` for dir `", name, parent);
    return -ENOENT;
  }

  // It's possible that parent/name becomes a file instead of a dir
  // before parent inode is locked.
  if (!child->is_dir()) {
    LOG_ERROR("parent: `, name: `, is not a dir", parent, name);
    return -ENOTDIR;
  }

  std::unique_lock<std::shared_mutex> l(child->inode_lock);
  if (child->is_stale) {
    return -ESTALE;
  }

  std::string child_name;
  if (!(static_cast<DirInode *>(child)->is_dir_empty(&child_name))) {
    // clang-format off
    LOG_ERROR(
        "fail to remove nonempty dir named ` of parent `, whose children includes: `",
        name, parent, child_name);
    // clang-format on
    return -ENOTEMPTY;
  }

  auto full_path = ref.parent_path;
  if (full_path.back() != '/') full_path.append("/");
  full_path.append(name.data(), name.size());
  // P29 (NEW-P0-13): Protect `.ossfs2-hidden` namespace from user rmdir.
  if (MountHiddenNamespace::overlaps_hidden_dir(full_path)) {
    return -EACCES;
  }

  // An empty local children cache does not prove the remote dir is empty (it
  // is only filled by readdir/lookup), so optionally verify on the backend.
  if (options_.rmdir_complete_empty_check) {
    bool is_empty = false;
    int r =
        PERFORM_BACKGROUND_OBJ_REQUEST(this, is_dir_empty, full_path, is_empty);
    if (r != 0) {
      LOG_ERROR("fail to check if dir ` is empty with error code `", full_path,
                r);
      return r;
    }
    if (!is_empty) {
      LOG_ERROR("dir ` is not empty on the cloud, cannot rmdir", full_path);
      return -ENOTEMPTY;
    }
  }

  // P23 (P0-10): Preserve stat + xattrs on open-rmdir'd directories so
  // fstat/fgetxattr/flistxattr/fsetxattr/fremovexattr continue working on
  // open directory FDs even after rmdir() and path reuse. Under Linux
  // FUSE_CAP_NO_OPENDIR_SUPPORT, open(O_DIRECTORY) skips FUSE_OPENDIR so
  // open_ref_cnt stays 0 while lookup_cnt > 0 pins the directory inode.
  if (child->open_ref_cnt > 0 || child->lookup_cnt > 0) {
    prepare_retained_detached_meta(child, full_path);
  }

  // It's OK this dir has been deleted from cloud, 404 will not be returned.
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object,
                                         add_backslash(full_path));
  if (r < 0) {
    // P46-11a: Invalidate parent & child DirectoryNameCache on ambiguous
    // remote rmdir failure.
    parent_inode->name_cache.invalidate();
    static_cast<DirInode *>(child)->name_cache.invalidate();
    if (!ref.parent_path.empty()) {
      sub_->dir_nlink_tracker_.mark_parent_uncertain(ref.parent_path);
      parent_inode->nlink_tracker_authoritative.store(
          false, std::memory_order_release);
    }
    child->clear_retained_meta();
    LOG_ERROR("fail to delete dir ` on the cloud with error code `", full_path,
              r);
    return r;
  }

  const uint64_t child_nodeid = child->nodeid;
  {
    std::lock_guard<std::mutex> ml(inodes_map_lck_);
    child->is_stale = true;
    if (parent_inode->cached_nlink > 2) {
      parent_inode->cached_nlink--;
    }
  }
  static_cast<DirInode *>(child)->name_cache.invalidate();
  parent_inode->name_cache.record_remove(name);
  parent_inode->name_mutation_epoch.fetch_add(1, std::memory_order_acq_rel);
  sub_->parent_meta_coalescer_.erase(full_path);
  // P52 (W20 / P1-11): Update DirectoryNlinkTracker on native OSS & CloudDrive.
  if (!ref.parent_path.empty()) {
    sub_->dir_nlink_tracker_.adjust_subdir_delta(ref.parent_path, -1);
  }
  bool parent_was_future = false;
  struct timespec rmdir_now {};
  {
    clock_gettime(CLOCK_REALTIME, &rmdir_now);
    parent_was_future =
        VersionedAttrCacheCoordinator::compare_timespec(
            rmdir_now, parent_inode->attr.mtime) < 0;
    (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
        *parent_inode, rmdir_now, /*is_local_mutation=*/true);
    (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.parent_path, 0,
                                                     &rmdir_now);
  }
  static_cast<DirInode *>(child)->stateless_eof_off.store(
      -1, std::memory_order_release);
  static_cast<DirInode *>(child)->stateless_eof_ms.store(
      0, std::memory_order_release);
  parent_inode->stateless_eof_off.store(-1, std::memory_order_release);
  parent_inode->stateless_eof_ms.store(0, std::memory_order_release);
  l.unlock();
  pl.unlock();
  if (parent_was_future && is_cloud_drive_mode() && !ref.parent_path.empty()) {
    int64_t now_ms = static_cast<int64_t>(rmdir_now.tv_sec) * 1000LL +
                     static_cast<int64_t>(rmdir_now.tv_nsec) / 1000000LL;
    (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, ref.parent_path,
                                         now_ms, -1);
  }
  evict_stateless_dir_handle(child_nodeid);
  evict_stateless_dir_handle(parent);
  return 0;
}

int OssFs::symlink(uint64_t parent, std::string_view name,
                   std::string_view link, uid_t uid, gid_t gid,
                   uint64_t *nodeid, struct stat *stbuf) {
  LOG_INFO("symlink. parent: `, name: `, link: `", parent, name, link);
  if (options_.readonly) return -EROFS;

  if (!options_.enable_symlink) return -ENOTSUP;
  if (link.empty()) return -EINVAL;

  // P18 (P1-1): In CloudDrive S3 mode, preserve POSIX symlink targets verbatim
  // (including relative, absolute, and dangling targets) instead of restricting
  // to mountpoint-relative OSS symlinks.
  std::string effective_link(link);
  if (!is_cloud_drive_mode()) {
    // Normalize link to handle '.', '..', consecutive '/', etc.
    std::string normalized_link =
        std::filesystem::path(link).lexically_normal().string();
    effective_link = normalized_link;

    auto starts_with_mountpoint = [this](std::string_view path) {
      // Normalized Mount point path(e.g., "/mnt/ossfs")
      auto mp = options_.mountpoint;
      if (mp.empty() || path.size() <= mp.size() + 1) return false;
      return path.substr(0, mp.size()) == mp && path[mp.size()] == '/';
    };

    if (normalized_link.front() == '/') {
      if (!starts_with_mountpoint(normalized_link)) {
        LOG_WARN("Absolute symlink target not under mountpoint: `",
                 normalized_link);
        return -EINVAL;
      }

      // Strip mountpoint: "/mnt/ossfs2/a/c/file" -> "a/c/file"
      std::string mount_rel =
          std::string(normalized_link.substr(options_.mountpoint.size() + 1));

      // Make relative to symlink's parent directory.
      GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent);
      auto parent_rel = std::filesystem::path(ref.inode_path.substr(1));
      effective_link = std::filesystem::path(mount_rel)
                           .lexically_relative(parent_rel)
                           .string();
    }
  }

  // P27 (P1-7) + P29 (P0-10): `symlink_split_epochs_` is now bumped inside
  // `create_internal()` with the canonical `full_path` matching `open()`.
  int r = create_internal(parent, name, 0, nodeid, stbuf, nullptr,
                          InodeType::kSymlink, effective_link, 0777, uid, gid);
  if (r < 0) {
    INVALIDATE_PARENT_NAME_CACHE_ON_AMBIGUOUS_CREATE(parent, name, r);
  }
  return r;
}

ssize_t OssFs::readlink(uint64_t nodeid, char *buf, size_t size) {
  if (!options_.enable_symlink) return -ENOTSUP;

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
  if (ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (ref.inode->is_stale) {
    if (ref.inode->has_retained_detached_meta() &&
        !ref.inode->retained_meta->symlink_target.empty()) {
      const auto &t = ref.inode->retained_meta->symlink_target;
      auto write_size = std::min(size, t.size());
      memcpy(buf, t.c_str(), write_size);
      return static_cast<ssize_t>(write_size);
    }
    return -ESTALE;
  }

  const auto &full_path = ref.inode_path;
  std::string target;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_symlink, full_path, target);
  if (r < 0) {
    return r;
  }

  auto write_size = std::min(size, target.size());
  memcpy(buf, target.c_str(), write_size);
  return write_size;
}

int OssFs::flush_pending_file_metadata_locked(FileInode *fi,
                                              const std::string &path) {
  if (!fi || !is_cloud_drive_mode()) return 0;
  // P34-2 + P37-2: Snapshot pending mode/owner/mtime/atime/xattrs/ACL without
  // clearing before RPC succeeds; propagate real backend errors.
  const bool need_mode = fi->has_pending_mode;
  const int oflags = fi->has_pending_owner ? fi->pending_owner_flags : 0;
  const bool need_mtime = fi->has_pending_mtime;
  const int64_t mms = fi->pending_mtime_ms;
  const bool need_atime = fi->has_pending_atime;
  const int64_t ams = fi->pending_atime_ms;
  const auto ops = fi->pending_xattr_ops;
  const std::string acl = fi->pending_access_acl;

  auto is_benign_unsupported = [](int rc) {
    return rc == -ENOSYS || rc == -ENOTSUP || rc == -EOPNOTSUPP;
  };

  IObjStore::BatchMetaUpdate upd;
  if (need_mode) {
    upd.has_mode = true;
    upd.mode = fi->get_mode() & 07777;
  }
  if (oflags != 0) {
    upd.has_owner = true;
    upd.uid = fi->get_uid();
    upd.gid = fi->get_gid();
    upd.owner_flags = oflags;
  }
  if (need_mtime || need_atime) {
    upd.has_times = true;
    upd.mtime_ms = need_mtime ? mms : -1;
    upd.atime_ms = need_atime ? ams : 0;
  }
  std::map<std::string, std::pair<bool, std::string>> coalesced_ops;
  for (const auto &op : ops) {
    if (op.is_remove) {
      coalesced_ops[op.name] = {true, std::string()};
    } else {
      coalesced_ops[op.name] = {false, op.value};
    }
  }
  for (const auto &[k, vr] : coalesced_ops) {
    if (vr.first) {
      upd.xattr_removes.push_back(k);
    } else {
      upd.xattr_sets.emplace_back(k, vr.second);
    }
  }
  if (!acl.empty()) {
    upd.xattr_sets.emplace_back("system.posix_acl_access", acl);
  }
  if (upd.has_mode || upd.has_owner || upd.has_times ||
      !upd.xattr_sets.empty() || !upd.xattr_removes.empty()) {
    const uint64_t wb_seq = sub_->xattr_cache_.begin_writeback_flush(fi->nodeid);
    DEFER({ (void)sub_->xattr_cache_.end_writeback_flush_and_check_hazard(fi->nodeid, wb_seq); });
    int br = PERFORM_BACKGROUND_OBJ_REQUEST(this, batch_set_meta, path, upd);
    if (br == 0) {
      fi->has_pending_mode = false;
      fi->has_pending_owner = false;
      fi->pending_owner_flags = 0;
      fi->has_pending_mtime = false;
      fi->has_pending_atime = false;
      fi->pending_xattr_ops.clear();
      fi->pending_access_acl.clear();
      if (!ops.empty()) sub_->xattr_cache_.invalidate_node(fi->nodeid);
      if (!fi->is_dirty && !fi->has_pending_meta()) {
        erase_dirty_nodeid(fi->nodeid);
      }
      return 0;
    }
    if (!is_benign_unsupported(br)) {
      LOG_WARN("flush_pending_file_metadata batch_set_meta failed: ` err `",
               path, br);
      return br;
    }
  }
  int first_err = 0;
  if (need_mode) {
    mode_t eff_mode = fi->get_mode() & 07777;
    int pr = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission, path,
                                            eff_mode);
    if (pr == 0 || is_benign_unsupported(pr)) {
      fi->has_pending_mode = false;
    } else {
      LOG_WARN("flush_pending_file_metadata set_permission failed: ` err `",
               path, pr);
      if (first_err == 0) first_err = pr;
    }
  }
  if (oflags != 0) {
    int orr = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_owner, path,
                                             fi->get_uid(), fi->get_gid(),
                                             oflags);
    if (orr == 0 || is_benign_unsupported(orr)) {
      fi->has_pending_owner = false;
      fi->pending_owner_flags = 0;
    } else {
      LOG_WARN("flush_pending_file_metadata set_owner failed: ` err `", path,
               orr);
      if (first_err == 0) first_err = orr;
    }
  }
  if (need_mtime || need_atime) {
    int tr = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, path,
                                            need_mtime ? mms : -1,
                                            need_atime ? ams : 0);
    if (tr == 0 || is_benign_unsupported(tr)) {
      fi->has_pending_mtime = false;
      fi->has_pending_atime = false;
    } else {
      LOG_WARN("flush_pending_file_metadata set_times failed: ` err `", path,
               tr);
      if (first_err == 0) first_err = tr;
    }
  }
  if (!coalesced_ops.empty()) {
    std::vector<FileInode::PendingXattrOp> rem;
    for (const auto &[k, vr] : coalesced_ops) {
      int xr = vr.first
                   ? PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr, path,
                                                    k.c_str())
                   : PERFORM_BACKGROUND_OBJ_REQUEST(this, set_xattr, path,
                                                    k.c_str(), vr.second.data(),
                                                    vr.second.size(), 0);
      if (xr < 0 && !(vr.first && xr == -ENODATA) &&
          !is_benign_unsupported(xr)) {
        rem.push_back(FileInode::PendingXattrOp{k, vr.second, 0, vr.first});
        if (first_err == 0) first_err = xr;
      }
    }
    fi->pending_xattr_ops = std::move(rem);
    sub_->xattr_cache_.invalidate_node(fi->nodeid);
  }
  if (!acl.empty()) {
    int ar = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_xattr, path,
                                            "system.posix_acl_access",
                                            acl.data(), acl.size(), 0);
    if (ar == 0 || is_benign_unsupported(ar)) {
      fi->pending_access_acl.clear();
    } else if (first_err == 0) {
      first_err = ar;
    }
  }
  if (!fi->is_dirty && !fi->has_pending_meta()) {
    erase_dirty_nodeid(fi->nodeid);
  }
  return first_err;
}

int OssFs::link(uint64_t ino, uint64_t newparent, std::string_view newname,
                uint64_t *nodeid, struct stat *stbuf) {
  LOG_INFO("link. ino: `, newparent: `, newname: `", ino, newparent, newname);
  if (options_.readonly) return -EROFS;
  if (is_hdfs_mode()) {
    // P30/P31: Rate-limited link(2) EOPNOTSUPP logging (1st + every 100th).
    uint64_t cnt =
        link_unsupported_log_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (cnt == 1 || (cnt % 100ULL) == 0) {
      LOG_WARN("link(2) unsupported on HDFS backend (count=`)", cnt);
    }
    return -EOPNOTSUPP;
  }
  if (newname.empty()) return -EINVAL;
  if (newname.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;
  if (ino == newparent) return -EPERM;

  auto ref_pair = get_inode_ref_pair(ino, newparent);
  InodeRef &src_ref = ref_pair.first;
  InodeRef &parent_ref = ref_pair.second;
  if (!src_ref.inode || !parent_ref.inode) {
    return_inode_ref(src_ref);
    return_inode_ref(parent_ref);
    return -ESTALE;
  }
  DEFER({
    return_inode_ref(src_ref);
    return_inode_ref(parent_ref);
  });

  // P34-2 + P64 (G63-P0-15): POSIX link(2) permits hardlinking regular files
  // AND symlinks (only directories return -EPERM).
  if (!src_ref.inode->is_file() && !src_ref.inode->is_symlink()) return -EPERM;
  if (!parent_ref.inode->is_dir()) return -ENOTDIR;

  std::string dst_path = parent_ref.inode_path;
  if (dst_path.empty() || dst_path.back() != '/') dst_path.push_back('/');
  dst_path.append(newname.data(), newname.size());
  // P29 (NEW-P0-13): Protect `.ossfs2-hidden` namespace from hardlinks.
  if (MountHiddenNamespace::overlaps_hidden_dir(src_ref.inode_path) ||
      MountHiddenNamespace::overlaps_hidden_dir(dst_path)) {
    return -EACCES;
  }

  std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> link_dst_grant;
  {
    AsyncContinuationPathLock::LockTarget lt;
    lt.nodeid = newparent;
    lt.mode = AsyncContinuationPathLock::LockMode::kWrite;
    lt.leaf_name.assign(newname.data(), newname.size());
    int plr = acquire_continuation_path_lock({lt}, &link_dst_grant);
    if (plr < 0) return plr;
  }

  // P29 (P0-3): Always lock parent directory BEFORE source file inode to
  // preserve VFS parent-before-child lock hierarchy and prevent AB-BA deadlock
  // against concurrent unlink()/rename()/rmdir() holding parent -> child!
  std::unique_lock<std::shared_mutex> parent_lock(parent_ref.inode->inode_lock);
  std::unique_lock<std::shared_mutex> src_lock(src_ref.inode->inode_lock);

  if (src_ref.inode->is_stale || parent_ref.inode->is_stale) return -ESTALE;
  if (src_ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }

  auto *src_node = src_ref.inode;
  FileInode *src_fi =
      src_node->is_file() ? static_cast<FileInode *>(src_node) : nullptr;
  auto *parent_dir = static_cast<DirInode *>(parent_ref.inode);

  // P37-8 + P41-3: Reject linking a 0-link hidden (unlinked) inode with
  // -ENOENT, EXCEPT anonymous O_TMPFILE inodes which are legally materialized
  // via POSIX linkat(AT_EMPTY_PATH).
  if (src_node->is_hidden.load(std::memory_order_acquire) &&
      !(src_fi && src_fi->is_unlinked_tmpfile)) {
    return -ENOENT;
  }

  if (Inode *existing = parent_dir->find_child_node(newname)) {
    if (!existing->is_stale) return -EEXIST;
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    parent_dir->erase_child_node(newname, existing->nodeid);
  }

  // P37-8 + P41-3: Support POSIX linkat(AT_EMPTY_PATH) materializing an
  // anonymous O_TMPFILE into `newparent/newname` with cold -EEXIST check,
  // is_hidden clearing, safe negative_cache_ guard, and dir cache invalidation.
  if (src_fi && src_fi->is_unlinked_tmpfile) {
    {
      struct stat cold_st {};
      CompactEtag cold_etag;
      int sr = stat_remote(dst_path, &cold_st, &cold_etag);
      if (sr == 0) return -EEXIST;
      if (sr != -ENOENT) return sr;
    }
    if (write_mode() == WriteMode::Random && src_fi->rw_ctx != nullptr) {
      std::string prev_upload_path = src_fi->rw_ctx->upload_path;
      src_fi->rw_ctx->upload_path = dst_path;
      src_fi->is_unlinked_tmpfile = false;
      int fr = flush_dirty_inodes_for_rename(src_fi, dst_path);
      if (fr < 0) {
        parent_dir->name_cache.invalidate();
        src_fi->rw_ctx->upload_path = std::move(prev_upload_path);
        src_fi->is_unlinked_tmpfile = true;
        return fr;
      }
    } else {
      iovec iov{nullptr, 0};
      uint64_t expected_crc64 = 0;
      mode_t put_mode = src_fi->get_mode() & kPermMask;
      int pr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, put_object, dst_path, &iov, 1, &expected_crc64, put_mode);
      if (pr < 0) {
        parent_dir->name_cache.invalidate();
        return pr;
      }
      src_fi->is_unlinked_tmpfile = false;
    }
    int mr = flush_pending_file_metadata_locked(src_fi, dst_path);
    if (mr < 0) {
      parent_dir->name_cache.invalidate();
      src_fi->is_unlinked_tmpfile = true;
      return mr;
    }
    src_fi->is_hidden.store(false, std::memory_order_release);
    {
      std::lock_guard<std::mutex> ml(inodes_map_lck_);
      if (src_fi->parent && src_fi->parent->is_dir()) {
        static_cast<DirInode *>(src_fi->parent)
            ->erase_child_node(src_fi->name, src_fi->nodeid);
      }
      src_fi->parent_nodeid = newparent;
      src_fi->parent = parent_dir;
      src_fi->name = std::string(newname);
      parent_dir->add_child_node(src_fi);
      src_fi->lookup_cnt++;
      src_fi->cached_nlink = 1;
      src_fi->binding_epoch.fetch_add(1, std::memory_order_acq_rel);
    }
    src_fi->touch_ctime();
    if (stbuf) {
      memset(stbuf, 0, sizeof(struct stat));
      src_fi->fill_statbuf(stbuf);
      stbuf->st_nlink = 1;
    }
    if (nodeid) *nodeid = src_fi->nodeid;
    parent_dir->name_cache.record_add(newname);
    {
      struct timespec link_now {};
      clock_gettime(CLOCK_REALTIME, &link_now);
      const bool parent_was_future =
          VersionedAttrCacheCoordinator::compare_timespec(
              link_now, parent_dir->attr.mtime) < 0;
      (void)VersionedAttrCacheCoordinator::global()
          .try_update_parent_time_ordered(*parent_dir, link_now,
                                          /*is_local_mutation=*/true);
      if (!parent_ref.inode_path.empty()) {
        (void)sub_->parent_meta_coalescer_.record_dirty_parent(
            parent_ref.inode_path, 0, &link_now);
        if (parent_was_future && is_cloud_drive_mode()) {
          int64_t now_ms = static_cast<int64_t>(link_now.tv_sec) * 1000LL +
                           static_cast<int64_t>(link_now.tv_nsec) / 1000000LL;
          (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times,
                                               parent_ref.inode_path, now_ms,
                                               -1);
        }
      }
    }
    parent_dir->stateless_eof_off.store(-1, std::memory_order_release);
    parent_dir->stateless_eof_ms.store(0, std::memory_order_release);
    if (negative_cache_) negative_cache_->erase(dst_path);
    rm_from_staged_cache_if_needed(newparent, newname);
    persist_mmap_inode(src_fi);
    parent_lock.unlock();
    src_lock.unlock();
    evict_stateless_dir_handle(newparent);
    return 0;
  }

  int r = 0;
  if (src_fi) {
    r = flush_dirty_inodes_for_rename(src_fi, src_ref.inode_path);
    if (r < 0) return r;
    if (src_fi->pending_create) {
      // Unflushed newly-created empty file: materialize remotely AND flush any
      // pending chmod/chown/mtime/xattr/ACL metadata BEFORE linking (P29 P0-6).
      iovec iov{nullptr, 0};
      uint64_t expected_crc64 = 0;
      r = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object, src_ref.inode_path,
                                         &iov, 1, &expected_crc64,
                                         src_fi->get_mode() & kPermMask);
      if (r < 0) return r;
      src_fi->pending_create = false;
      int mr = flush_pending_file_metadata_locked(src_fi, src_ref.inode_path);
      if (mr < 0) return mr;
    }
  }

  uint32_t nlink = 0;
  r = PERFORM_BACKGROUND_OBJ_REQUEST(this, create_hardlink, src_ref.inode_path,
                                     dst_path, &nlink);
  if (r == -ENOSYS || r == -EOPNOTSUPP) {
    uint64_t cnt =
        link_unsupported_log_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (cnt == 1 || (cnt % 100ULL) == 0) {
      LOG_WARN("link(2) returned EOPNOTSUPP from backend (count=`)", cnt);
    }
    return -EOPNOTSUPP;
  }
  if (r < 0) {
    parent_dir->name_cache.invalidate();
    return r;
  }

  // P23 (P0-9) + P64 (G63-P0-15): Share the exact same Inode / nodeid (st_ino)
  // across hardlink aliases for both regular files AND symlinks!
  const uint32_t eff_nlink = std::max<uint32_t>(nlink, 2);
  src_node->touch_ctime();
  src_node->cached_nlink = eff_nlink;
  increment_inode_lookupcnt(src_node, newparent, newname);
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    parent_dir->set_alias_child(newname, src_node);
    // G71-P0-09: Track hardlink aliases uniformly for BOTH files and symlinks.
    src_node->hardlink_aliases.emplace_back(newparent, std::string(newname));
  }
  parent_dir->name_cache.record_add(newname);
  {
    struct timespec link_now {};
    clock_gettime(CLOCK_REALTIME, &link_now);
    const bool parent_was_future =
        VersionedAttrCacheCoordinator::compare_timespec(
            link_now, parent_dir->attr.mtime) < 0;
    (void)VersionedAttrCacheCoordinator::global()
        .try_update_parent_time_ordered(*parent_dir, link_now,
                                        /*is_local_mutation=*/true);
    if (!parent_ref.inode_path.empty()) {
      (void)sub_->parent_meta_coalescer_.record_dirty_parent(
          parent_ref.inode_path, 0, &link_now);
      if (parent_was_future && is_cloud_drive_mode()) {
        int64_t now_ms = static_cast<int64_t>(link_now.tv_sec) * 1000LL +
                         static_cast<int64_t>(link_now.tv_nsec) / 1000000LL;
        (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times,
                                             parent_ref.inode_path, now_ms, -1);
      }
    }
  }
  parent_dir->stateless_eof_off.store(-1, std::memory_order_release);
  parent_dir->stateless_eof_ms.store(0, std::memory_order_release);
  if (negative_cache_) negative_cache_->erase(dst_path);
  rm_from_staged_cache_if_needed(newparent, newname);

  if (nodeid) *nodeid = src_node->nodeid;
  if (stbuf) {
    memset(stbuf, 0, sizeof(struct stat));
    src_node->fill_statbuf(stbuf);
    stbuf->st_nlink = eff_nlink;
  }
  parent_lock.unlock();
  src_lock.unlock();
  evict_stateless_dir_handle(newparent);
  return 0;
}

int OssFs::mknod(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
                 gid_t gid, uint64_t *nodeid, struct stat *stbuf, dev_t rdev) {
  return mknod(parent, name, mode, uid, gid, nodeid, stbuf, rdev, /*umask=*/0,
               /*apply_umask=*/false);
}

int OssFs::mknod(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
                 gid_t gid, uint64_t *nodeid, struct stat *stbuf, dev_t rdev,
                 mode_t umask, bool apply_umask) {
  LOG_INFO("mknod. parent: `, name: `, mode: 0o`, rdev: `", parent, name,
           OCT(mode), rdev);
  if (options_.readonly) return -EROFS;

  mode_t type = mode & S_IFMT;
  // G71-P1-07: Support regular file (S_IFREG or 0) mknod uniformly across
  // native OSS, HDFS, and CloudDrive with parent default ACL inheritance,
  // conditional ~umask, and parent S_ISGID gid inheritance via create_internal().
  if (type == 0 || type == S_IFREG) {
    int r = create_internal(parent, name, 0, nodeid, stbuf, nullptr,
                            InodeType::kFile, "", mode & kPermMask, uid, gid,
                            umask, /*apply_umask_if_no_acl=*/apply_umask);
    if (r < 0) {
      INVALIDATE_PARENT_NAME_CACHE_ON_AMBIGUOUS_CREATE(parent, name, r);
    }
    return r;
  }
  if (is_hdfs_mode()) {
    LOG_WARN("mknod: unsupported type 0o`", OCT(type));
    return -ENOTSUP;
  }
  if (!is_cloud_drive_mode()) return -ENOSYS;

  // P18 (P1-1): CloudDrive S3 POSIX mknod supporting S_IFIFO, S_IFSOCK,
  // S_IFCHR, S_IFBLK with full mode & st_rdev persistence.
  if (type != S_IFIFO && type != S_IFSOCK && type != S_IFCHR &&
      type != S_IFBLK) {
    LOG_WARN("mknod: unsupported type 0o`", OCT(type));
    return -ENOTSUP;
  }
  if (name.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent);
  if (!ref.inode->is_dir()) return -ENOTDIR;
  // P52 (P1-08): Align mknod() special files with create_internal() invariants:
  // hidden-namespace guard, leaf-keyed continuation path lock, single T0
  // pre-sampled timestamp (tv_nsec=0 on CloudDrive), parent mtime/coalescer,
  // and stateless dir handle eviction.
  std::string full_path = ref.inode_path;
  if (full_path.empty() || full_path.back() != '/') full_path.push_back('/');
  full_path.append(name.data(), name.size());
  if (MountHiddenNamespace::overlaps_hidden_dir(full_path)) {
    return -EACCES;
  }
  std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> mknod_cont_grant;
  {
    AsyncContinuationPathLock::LockTarget mt;
    mt.nodeid = parent;
    mt.mode = AsyncContinuationPathLock::LockMode::kWrite;
    mt.leaf_name.assign(name.data(), name.size());
    int mpl = acquire_continuation_path_lock({mt}, &mknod_cont_grant);
    if (mpl < 0) return mpl;
  }

  DirInode *parent_inode = static_cast<DirInode *>(ref.inode);
  std::unique_lock<std::shared_mutex> pwl(parent_inode->inode_lock);
  if (parent_inode->is_stale) return -ESTALE;

  if (Inode *existing = parent_inode->find_child_node(name)) {
    std::shared_lock<std::shared_mutex> crl(existing->inode_lock);
    if (!existing->is_stale) return -EEXIST;
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    parent_inode->erase_child_node(name, existing->nodeid);
  }

  NodeBudgetReservation budget_res;
  bool parent_relocked = false;
  if (!reserve_inode_budget(NodeAdmissionClass::kOrdinary, name.size(),
                            &budget_res, &pwl, &parent_relocked)) {
    return -ENOMEM;
  }
  DEFER({
    if (budget_res.active) {
      NodeTableBudget::global().cancel_pending(&budget_res);
    }
  });
  if (parent_relocked) {
    if (parent_inode->is_stale) return -ESTALE;
    if (Inode *existing = parent_inode->find_child_node(name)) {
      std::shared_lock<std::shared_mutex> crl(existing->inode_lock);
      if (!existing->is_stale) return -EEXIST;
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      parent_inode->erase_child_node(name, existing->nodeid);
    }
  }

  // G71-P1-07: Apply POSIX.1e parent default ACL inheritance, conditional
  // ~umask (only when no default ACL exists), and parent S_ISGID gid
  // inheritance uniformly for special nodes just like regular files.
  std::string inherited_access_acl;
  mode_t eff_mode = mode;
  if (!parent_inode->sys_xattrs_known_empty.load(std::memory_order_acquire)) {
    std::string cached_acl;
    auto acl_res = sub_->xattr_cache_.get(
        parent, parent_inode->current_object_epoch(),
        "system.posix_acl_default", &cached_acl);
    bool have_acl = (acl_res == XAttrCache::LookupResult::kHitValue);
    if (acl_res == XAttrCache::LookupResult::kMiss) {
      char acl_buf[2048];
      const std::string parent_xattr_path = add_backslash(ref.inode_path);
      int cr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, try_get_cached_xattr, parent_xattr_path,
          "system.posix_acl_default", acl_buf, sizeof(acl_buf));
      if (cr > 0) {
        cached_acl.assign(acl_buf, static_cast<size_t>(cr));
        have_acl = true;
      } else {
        ssize_t gr = PERFORM_BACKGROUND_OBJ_REQUEST(
            this, get_xattr, parent_xattr_path, "system.posix_acl_default",
            acl_buf, sizeof(acl_buf));
        const uint64_t xttl_ms =
            std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
        if (gr > 0) {
          cached_acl.assign(acl_buf, static_cast<size_t>(gr));
          have_acl = true;
          sub_->xattr_cache_.put_value(
              parent, parent_inode->current_object_epoch(),
              "system.posix_acl_default", cached_acl, xttl_ms);
        } else if (gr == -ENODATA || gr == -ENOENT) {
          sub_->xattr_cache_.put_negative(
              parent, parent_inode->current_object_epoch(),
              "system.posix_acl_default", xttl_ms);
        }
      }
    }
    if (have_acl && !cached_acl.empty()) {
      mode_t perm_bits = eff_mode & kPermMask;
      if (PosixAclHelper::inherit_default_to_access(
              cached_acl, &perm_bits, &inherited_access_acl)) {
        eff_mode = (eff_mode & ~kPermMask) | (perm_bits & kPermMask);
      }
    }
  }
  if (apply_umask && inherited_access_acl.empty()) {
    mode_t mask_to_apply =
        options_.has_umask ? (options_.umask | umask) : umask;
    eff_mode =
        (eff_mode & ~kPermMask) | ((eff_mode & ~mask_to_apply) & kPermMask);
  }
  if (parent_inode->get_mode() & S_ISGID) {
    gid = parent_inode->get_gid();
  }

  // Single pre-sampled creation timestamp T0 (clamping nsec=0 on CloudDrive).
  struct timespec now {};
  clock_gettime(CLOCK_REALTIME, &now);
  if (is_cloud_drive_mode()) {
    now.tv_nsec = 0;
  }

  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, mknod_object, full_path,
                                         eff_mode, rdev, uid, gid);
  if (r < 0) {
    parent_inode->name_cache.invalidate();
    return r;
  }

  Inode *child_inode = create_new_inode(
      allocate_nodeid(), name, 0, now, now, InodeType::kFile, false,
      parent, parent_inode, CompactEtag{}, eff_mode & kPermMask, uid, gid);
  child_inode->ensure_posix_ext();
  child_inode->set_mode(eff_mode & (S_IFMT | 07777));
  child_inode->set_uid(uid);
  child_inode->set_gid(gid);
  child_inode->set_rdev(rdev);
  static_cast<FileInode *>(child_inode)->posix_meta_hydrated = true;

  if (!inherited_access_acl.empty()) {
    (void)PERFORM_BACKGROUND_OBJ_REQUEST(
        this, set_xattr, full_path, "system.posix_acl_access",
        inherited_access_acl.data(), inherited_access_acl.size(), 0);
    const uint64_t xttl_ms =
        std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
    sub_->xattr_cache_.put_value(
        child_inode->nodeid, child_inode->current_object_epoch(),
        "system.posix_acl_access", inherited_access_acl, xttl_ms);
  }

  increment_inode_lookupcnt(child_inode, parent, name);
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    add_new_inode_to_global_map(child_inode, &budget_res);
    parent_inode->add_child_node_directly(child_inode);
  }
  parent_inode->name_cache.record_add(name);
  (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
      *parent_inode, now, /*is_local_mutation=*/true);
  if (!ref.inode_path.empty()) {
    (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.inode_path, 0,
                                                           &now);
  }
  parent_inode->stateless_eof_off.store(-1, std::memory_order_release);
  parent_inode->stateless_eof_ms.store(0, std::memory_order_release);
  if (negative_cache_) negative_cache_->erase(full_path);

  if (nodeid) *nodeid = child_inode->nodeid;
  if (stbuf) {
    memset(stbuf, 0, sizeof(struct stat));
    child_inode->fill_statbuf(stbuf);
  }
  pwl.unlock();
  evict_stateless_dir_handle(parent);
  return 0;
}

int OssFs::flock(uint64_t nodeid, void *fh, int op, uint64_t lock_owner) {
  if (!is_hdfs_mode()) {
    // P18 (P1-2) / P20 (P0-3): Advisory BSD flock() routed into dedicated
    // FL_FLOCK domain with Photon-cooperative wait & FUSE_INTERRUPT (-EINTR).
    auto cancel_tok = FuseInterruptRegistry::current_token();
    return PosixLockManager::global().flock_op(nodeid, lock_owner, op,
                                               cancel_tok, 0ULL);
  }

  int real_op = op & ~LOCK_NB;
  const bool blocking = (real_op != LOCK_UN && !(op & LOCK_NB));

  int16_t type;
  if (real_op == LOCK_EX) {
    type = static_cast<int16_t>(LockType::WrLock);
  } else if (real_op == LOCK_SH) {
    type = static_cast<int16_t>(LockType::RdLock);
  } else if (real_op == LOCK_UN) {
    type = static_cast<int16_t>(LockType::UnLock);
  } else {
    return -ENOTSUP;
  }

  std::string full_path;
  {
    GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
    std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
    if (ref.inode->is_stale) return -ESTALE;
    full_path = ref.inode_path;
  }

  // P63 (G63-P0-07): Support blocking HDFS flock with cooperative backoff &
  // FUSE_INTERRUPT (-EINTR) WITHOUT holding inode_lock across waits!
  auto cancel_tok = FuseInterruptRegistry::current_token();
  uint64_t backoff_us = 5000;
  int r = 0;
  while (true) {
    if (blocking && cancel_tok && cancel_tok->is_cancelled()) return -EINTR;
    r = PERFORM_BACKGROUND_OBJ_REQUEST(
        this, set_lock, full_path, static_cast<int64_t>(0),
        static_cast<int64_t>(0), type, static_cast<int64_t>(getpid()),
        lock_owner);
    if (!blocking || (r != -EAGAIN && r != -EWOULDBLOCK)) break;
    if (photon::CURRENT != nullptr) {
      photon::thread_usleep(backoff_us);
    } else {
      std::this_thread::sleep_for(std::chrono::microseconds(backoff_us));
    }
    backoff_us = std::min<uint64_t>(backoff_us * 2, 50000);
  }

  // Track flock state on handle AND PosixLockManager for lease renewal/fencing.
  if (r == 0) {
    PosixLockManager::global().clear_lease_lost(nodeid, lock_owner);
    (void)PosixLockManager::global().flock_op(nodeid, lock_owner,
                                              real_op | LOCK_NB, nullptr, 0ULL);
    if (fh) {
      auto *handle = static_cast<HdfsFileHandle *>(fh);
      if (real_op == LOCK_UN) {
        handle->clear_flock_held();
      } else {
        handle->set_flock_held(lock_owner);
      }
    }
  }
  return r;
}

int OssFs::getlk(uint64_t nodeid, void * /*fh*/, struct flock *lock,
                 uint64_t lock_owner) {
  if (!lock) return -EINVAL;
  if (!is_hdfs_mode()) {
    return PosixLockManager::global().getlk(nodeid, lock_owner, lock);
  }
  std::string full_path;
  {
    GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
    std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
    if (ref.inode->is_stale) return -ESTALE;
    full_path = ref.inode_path;
  }
  int64_t off = static_cast<int64_t>(lock->l_start);
  int64_t len = static_cast<int64_t>(lock->l_len);
  int16_t ltype = static_cast<int16_t>(
      lock->l_type == F_WRLCK
          ? LockType::WrLock
          : (lock->l_type == F_RDLCK ? LockType::RdLock : LockType::UnLock));
  int64_t lpid = static_cast<int64_t>(lock->l_pid);
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_lock, full_path, off,
                                         len, ltype, lpid, lock_owner);
  if (r == -ENOSYS || r == -ENOTSUP) {
    return PosixLockManager::global().getlk(nodeid, lock_owner, lock);
  }
  if (r < 0) return r;
  lock->l_start = static_cast<off_t>(off);
  lock->l_len = static_cast<off_t>(len);
  lock->l_pid = static_cast<pid_t>(lpid);
  if (ltype == static_cast<int16_t>(LockType::WrLock)) {
    lock->l_type = F_WRLCK;
  } else if (ltype == static_cast<int16_t>(LockType::RdLock)) {
    lock->l_type = F_RDLCK;
  } else {
    lock->l_type = F_UNLCK;
  }
  return 0;
}

int OssFs::setlk(uint64_t nodeid, void * /*fh*/, const struct flock *lock,
                 bool sleep, uint64_t lock_owner) {
  if (!lock) return -EINVAL;
  if (!is_hdfs_mode()) {
    auto cancel_tok = FuseInterruptRegistry::current_token();
    return PosixLockManager::global().setlk(nodeid, lock_owner, *lock, sleep,
                                            0ULL, cancel_tok);
  }
  int16_t ltype = static_cast<int16_t>(LockType::UnLock);
  if (lock->l_type == F_WRLCK) {
    ltype = static_cast<int16_t>(LockType::WrLock);
  } else if (lock->l_type == F_RDLCK) {
    ltype = static_cast<int16_t>(LockType::RdLock);
  } else if (lock->l_type != F_UNLCK) {
    return -EINVAL;
  }
  // P63 (G63-P0-07): Resolve path and RELEASE inode_lock BEFORE remote RPC or
  // blocking PosixLockManager fallback — eliminates AB-BA deadlock on F_SETLKW!
  std::string full_path;
  {
    GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
    std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
    if (ref.inode->is_stale) return -ESTALE;
    full_path = ref.inode_path;
  }
  auto cancel_tok = FuseInterruptRegistry::current_token();
  uint64_t backoff_us = 5000;
  int r = 0;
  while (true) {
    if (sleep && cancel_tok && cancel_tok->is_cancelled()) return -EINTR;
    r = PERFORM_BACKGROUND_OBJ_REQUEST(
        this, set_lock, full_path, static_cast<int64_t>(lock->l_start),
        static_cast<int64_t>(lock->l_len), ltype,
        static_cast<int64_t>(lock->l_pid > 0 ? lock->l_pid : getpid()),
        lock_owner);
    if (!sleep || ltype == static_cast<int16_t>(LockType::UnLock) ||
        (r != -EAGAIN && r != -EWOULDBLOCK)) {
      break;
    }
    if (photon::CURRENT != nullptr) {
      photon::thread_usleep(backoff_us);
    } else {
      std::this_thread::sleep_for(std::chrono::microseconds(backoff_us));
    }
    backoff_us = std::min<uint64_t>(backoff_us * 2, 50000);
  }
  if (r == -ENOSYS || r == -ENOTSUP) {
    return PosixLockManager::global().setlk(nodeid, lock_owner, *lock, sleep,
                                            0ULL, cancel_tok);
  }
  if (r == 0) {
    // Mirror HDFS lock ownership in PosixLockManager so background lease
    // renewal renews it and FUSE_FLUSH/close unlocks it cleanly.
    PosixLockManager::global().clear_lease_lost(nodeid, lock_owner);
    (void)PosixLockManager::global().setlk(nodeid, lock_owner, *lock,
                                           /*sleep=*/false, 0ULL, nullptr);
  }
  return r;
}

int OssFs::setxattr(uint64_t nodeid, const char *name, const char *value,
                    size_t size, int flags) {
  // P49 (P0-A11): Strictly enforce --readonly immutability on setxattr.
  if (options_.readonly) {
    return -EROFS;
  }
  if (!(options_.enable_xattr || is_cloud_drive_mode())) {
    return -ENOTSUP;
  }
  // P52/P55 (P3-10): Reject reserved internal.* xattr namespace from user space.
  if (name && std::strncmp(name, "internal.", 9) == 0) {
    return -ENOTSUP;
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  std::unique_lock<std::shared_mutex> l(ref.inode->inode_lock);
  if (ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (ref.inode->is_stale) {
    if (!ref.inode->has_retained_detached_meta()) return -ESTALE;
    if (!name || name[0] == '\0') return -EINVAL;
    auto &xm = ref.inode->retained_meta->xattrs;
    std::string k(name);
    const bool exists = (xm.count(k) != 0);
    if ((flags & 0x1) && exists) return -EEXIST;
    if ((flags & 0x2) && !exists) return -ENODATA;
    size_t add_bytes = k.size() + size;
    if (exists) {
      size_t old_sz = xm[k].size();
      add_bytes = (size > old_sz) ? (size - old_sz) : 0;
    }
    if (add_bytes > 0 &&
        !ref.inode->retained_meta->try_charge_xattr_budget(add_bytes)) {
      return -E2BIG;
    }
    xm[std::move(k)] = std::string(value ? value : "", size);
    ref.inode->retained_meta->has_xattrs = true;
    ref.inode->retained_meta->local_xattr_modified = true;
    clock_gettime(CLOCK_REALTIME, &ref.inode->retained_meta->st.st_ctim);
    return 0;
  }
  const auto &full_path = ref.inode_path;
  // P23 (P0-8) + P37-11: Buffer setxattr on ANY dirty or pending_create file
  // (including existing dirty files with active preupload_session MPU) so
  // CompleteMultipartUpload never wipes concurrent xattr mutations!
  if (is_cloud_drive_mode() && ref.inode->is_file()) {
    auto *fi = static_cast<FileInode *>(ref.inode);
    if (fi->pending_create || fi->is_dirty || fi->has_pending_meta()) {
      if (!name || name[0] == '\0') return -EINVAL;
      std::string k(name);
      bool found_in_pending = false;
      bool exists = false;
      for (const auto &op : fi->pending_xattr_ops) {
        if (op.name == k) {
          found_in_pending = true;
          exists = !op.is_remove;
        }
      }
      if (!found_in_pending && !fi->pending_create && !fi->etag.empty() &&
          (flags & (0x1 | 0x2)) != 0) {
        char probe[1];
        ssize_t pr = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, full_path,
                                                    name, probe, 0);
        // P52 (P1-09): Fail closed on transient network/backend errors instead
        // of swallowing them as -ENODATA and letting XATTR_CREATE overwrite!
        if (pr < 0 && pr != -ENODATA && pr != -ENOENT) {
          return static_cast<int>(pr);
        }
        exists = (pr >= 0);
      }
      if ((flags & 0x1) && exists) return -EEXIST;
      if ((flags & 0x2) && !exists) return -ENODATA;
      // P52 (P1-09) + P64 (G63-P0-13 / G63-P1-14): Unified 8 KiB wire-header
      // budget returning -E2BIG, deduplicating repeated pending writes to the
      // same key so overwriting one key N times never trips a false limit!
      constexpr size_t kMaxHeaderBytes = 8192ULL;
      std::unordered_map<std::string, size_t> latest_pending;
      for (const auto &op : fi->pending_xattr_ops) {
        if (op.is_remove) {
          latest_pending.erase(op.name);
        } else {
          latest_pending[op.name] = op.name.size() + op.value.size() * 2ULL;
        }
      }
      latest_pending[k] = k.size() + size * 2ULL;
      size_t est_bytes = 0;
      for (const auto &kv : latest_pending) est_bytes += kv.second;
      if (est_bytes > kMaxHeaderBytes) {
        return -E2BIG;
      }
      (void)sub_->xattr_cache_.begin_mutation(nodeid);
      DEFER({ sub_->xattr_cache_.end_mutation(nodeid); });
      fi->pending_xattr_ops.push_back(FileInode::PendingXattrOp{
          k, std::string(value ? value : "", size), flags, /*is_remove=*/false});
      add_dirty_nodeid(nodeid);
      fi->touch_ctime();
      fi->clear_xattr_empty_hints();
      if (k == "security.capability") {
        mark_mount_saw_security_capability_xattr();
        fi->saw_security_capability_xattr.store(true,
                                                std::memory_order_release);
        fi->security_cap_known_absent.store(false, std::memory_order_release);
      }
      sub_->xattr_cache_.invalidate_node(nodeid);
      if (value && !XAttrCache::is_dynamic_uncacheable_xattr(k)) {
        sub_->xattr_cache_.put_value(nodeid, fi->current_object_epoch(), k,
                               std::string_view(value, size));
      }
      return 0;
    }
  }
  (void)sub_->xattr_cache_.begin_mutation(nodeid);
  DEFER({ sub_->xattr_cache_.end_mutation(nodeid); });

  // G71-P0-15: Disambiguate directory xattr targets with trailing '/'.
  const std::string xattr_path =
      ref.inode->is_dir() ? add_backslash(full_path) : full_path;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_xattr, xattr_path, name,
                                         value, size, flags);
  if (r == 0) {
    ref.inode->touch_ctime();
    ref.inode->clear_xattr_empty_hints();
    if (name && std::string_view(name) == "security.capability") {
      mark_mount_saw_security_capability_xattr();
      ref.inode->saw_security_capability_xattr.store(true,
                                                     std::memory_order_release);
      ref.inode->security_cap_known_absent.store(false,
                                                 std::memory_order_release);
    }
    sub_->xattr_cache_.invalidate_node(nodeid);
    if (name && value && !XAttrCache::is_dynamic_uncacheable_xattr(name)) {
      sub_->xattr_cache_.put_value(nodeid, ref.inode->current_object_epoch(), name,
                             std::string_view(value, size));
    }
  }
  LOG_DEBUG("setxattr, nodeid: `, path: `, name: `, size: `, flags: `, r: `",
            nodeid, full_path, name, size, flags, r);
  return r;
}

int OssFs::getxattr(uint64_t nodeid, const char *name, char *value,
                    size_t size) {
  if (!(options_.enable_xattr || is_cloud_drive_mode())) {
    return -ENOTSUP;
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
  if (ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (ref.inode->is_stale) {
    if (!ref.inode->has_retained_detached_meta()) return -ESTALE;
    if (!ref.inode->retained_meta->has_xattrs &&
        !ref.inode->retained_meta->local_xattr_modified) {
      return -ESTALE;
    }
    if (!name || name[0] == '\0') return -EINVAL;
    const auto &xm = ref.inode->retained_meta->xattrs;
    auto it = xm.find(name);
    if (it == xm.end()) return -ENODATA;
    if (size == 0) return static_cast<int>(it->second.size());
    if (size < it->second.size()) return -ERANGE;
    if (value && !it->second.empty()) {
      std::memcpy(value, it->second.data(), it->second.size());
    }
    return static_cast<int>(it->second.size());
  }
  const auto &full_path = ref.inode_path;
  const std::string_view name_sv = name ? std::string_view(name) : "";
  // P23 (P0-8) + P26 (P0-15): Read-your-own-writes overlay for buffered
  // dirty/pending_create xattrs; never fall through to remote S3 (-ENOENT) when
  // the newly created object has not been flushed yet.
  if (is_cloud_drive_mode() && ref.inode->is_file()) {
    const auto *fi = static_cast<const FileInode *>(ref.inode);
    for (auto it = fi->pending_xattr_ops.rbegin();
         it != fi->pending_xattr_ops.rend(); ++it) {
      if (it->name == name_sv) {
        if (it->is_remove) return -ENODATA;
        if (size == 0) return static_cast<int>(it->value.size());
        if (size < it->value.size()) return -ERANGE;
        if (value && !it->value.empty()) {
          std::memcpy(value, it->value.data(), it->value.size());
        }
        return static_cast<int>(it->value.size());
      }
    }
    // P60 (N-P1-15): Expose pending inherited POSIX access ACL before
    // returning -ENODATA on newly created unuploaded files!
    if (name_sv == "system.posix_acl_access" &&
        !fi->pending_access_acl.empty()) {
      if (size == 0) return static_cast<int>(fi->pending_access_acl.size());
      if (size < fi->pending_access_acl.size()) return -ERANGE;
      if (value) {
        std::memcpy(value, fi->pending_access_acl.data(),
                    fi->pending_access_acl.size());
      }
      return static_cast<int>(fi->pending_access_acl.size());
    }
    if (fi->pending_create || (fi->is_dirty && fi->etag.empty())) {
      return -ENODATA;
    }
  }

  if (is_cloud_drive_mode() &&
      name_sv == "user.clouddrive.local_cache_path") {
    if (!ref.inode->is_file() || ref.inode->is_hidden) {
      return -ENODATA;
    }
    const auto *finode = static_cast<const FileInode *>(ref.inode);
    if (finode->attr.size == 0 || finode->is_dirty ||
        finode->rw_ctx != nullptr || finode->dirty_fh != nullptr) {
      return -ENODATA;
    }
    if (!bg_vcpu_env_.bg_obj_store_env ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
      return -ENODATA;
    }
    int r = get_obj_store_direct()->try_get_cached_xattr(full_path, name, value,
                                                         size);
    if (r > 0 && get_obj_store_direct()->should_hint_small_file_prefetch(
                     full_path)) {
      auto bg_ctx = bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
      std::string path_copy(full_path);
      bg_ctx.executor->async_perform(
          new auto([store = bg_ctx.obj_store, path = std::move(path_copy)]() {
            store->hint_small_file_prefetch(path);
          }));
    }
    LOG_DEBUG("getxattr(local_cache_path), nodeid: `, path: `, size: `, r: `",
              nodeid, full_path, size, r);
    return (r == -EAGAIN) ? -ENODATA : r;
  }

  // Fast-path 1 (P17 P0-5 + P26 P0-15 + P42-7 + P49 P0-A09 + P68 G63-P1-14):
  // Use per-inode TTL-bounded empty-xattr & known-absent security.capability
  // fast paths (do NOT short-circuit cold remount probes via a mount-wide
  // `!mount_saw_security_capability_xattr()` latch, which hides pre-existing
  // remote `security.capability` on first `getxattr(..., 0)`!).
  if (ref.inode->is_xattrs_known_empty_fresh(options_.attr_timeout) ||
      (name_sv == "security.capability" &&
       ref.inode->is_security_cap_known_absent_fresh(options_.attr_timeout))) {
    xattr_empty_fastpath_hits_.fetch_add(1, std::memory_order_relaxed);
    return -ENODATA;
  }

  // Fast-path 2: versioned positive/negative XAttrCache keyed by object_epoch
  // with per-node mutation epoch barrier.
  RequestStageTraceGuard xattr_st(RequestStage38::kXattrCacheLookup);
  const uint64_t obj_epoch = ref.inode->current_object_epoch();
  const uint64_t mut_epoch = sub_->xattr_cache_.read_mutation_epoch(nodeid);
  std::string cached_val;
  auto hit = sub_->xattr_cache_.get(nodeid, obj_epoch, name_sv, &cached_val);
  if (hit == XAttrCache::LookupResult::kHitNegative) {
    return -ENODATA;
  }
  if (hit == XAttrCache::LookupResult::kHitValue) {
    if (size == 0) return static_cast<int>(cached_val.size());
    if (size < cached_val.size()) return -ERANGE;
    if (value && !cached_val.empty()) {
      std::memcpy(value, cached_val.data(), cached_val.size());
    }
    return static_cast<int>(cached_val.size());
  }

  // P27 (P1-4, ByteFuse eb07de13a): On Linux VFS `size == 0` length probes,
  // fetch into a small stack buffer so the value is populated into XAttrCache
  // immediately, eliminating a 2nd remote RPC on the follow-up read.
  char probe_val_buf[1024];
  char *fetch_val = value;
  size_t fetch_sz = size;
  const bool probe_cache_fill = (value == nullptr && size == 0);
  if (probe_cache_fill) {
    fetch_val = probe_val_buf;
    fetch_sz = sizeof(probe_val_buf);
  }
  // G71-P0-15: Disambiguate directory xattr targets with trailing '/'.
  const std::string xattr_path =
      ref.inode->is_dir() ? add_backslash(full_path) : full_path;
  int r = -EAGAIN;
  if (is_cloud_drive_mode() && bg_vcpu_env_.bg_obj_store_env &&
      !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    r = get_obj_store_direct()->try_get_cached_xattr(xattr_path, name,
                                                     fetch_val, fetch_sz);
  }
  if (r == -EAGAIN) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, xattr_path, name,
                                       fetch_val, fetch_sz);
  }
  if (probe_cache_fill && r == -ERANGE) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, xattr_path, name,
                                       nullptr, 0);
    fetch_val = nullptr;
    fetch_sz = 0;
  }
  if (r == -ERANGE) {
    sub_->xattr_cache_.invalidate_key(nodeid, name_sv);
    sub_->xattr_cache_.bump_refill_epoch(nodeid);
  } else if (r == -ENODATA || r == -ENOTSUP) {
    if (name_sv == "security.capability") {
      ref.inode->mark_security_cap_known_absent(true);
      ref.inode->saw_security_capability_xattr.store(false,
                                                     std::memory_order_release);
    }
    (void)sub_->xattr_cache_.put_negative_if_epoch(nodeid, obj_epoch, mut_epoch,
                                             name_sv);
  } else if (r >= 0) {
    if (name_sv == "security.capability") {
      mark_mount_saw_security_capability_xattr();
      ref.inode->saw_security_capability_xattr.store(true,
                                                     std::memory_order_release);
      ref.inode->mark_security_cap_known_absent(false);
    }
    if (fetch_val != nullptr && fetch_sz >= static_cast<size_t>(r)) {
      std::string_view val_sv(fetch_val, static_cast<size_t>(r));
      // P51 (W19): Reconcile cached positive values & negative tombstones
      // against the authoritative remote observation before populating cache.
      std::vector<std::pair<std::string, std::string>> observed_kv;
      observed_kv.emplace_back(std::string(name_sv), std::string(val_sv));
      (void)sub_->xattr_cache_.invalidate_observed_value_conflicts(
          nodeid, obj_epoch, observed_kv, /*complete_snapshot=*/false,
          /*check_positive_values=*/true);
      if (val_sv.size() <= XAttrCache::kSmallBundledXattrMaxBytes) {
        (void)sub_->xattr_cache_.put_bundled_small_xattrs_if_epoch(
            nodeid, obj_epoch, mut_epoch, observed_kv,
            /*list_is_complete=*/false);
      } else {
        (void)sub_->xattr_cache_.put_value_if_epoch(nodeid, obj_epoch, mut_epoch,
                                              name_sv, val_sv);
      }
    }
  }
  LOG_DEBUG("getxattr, nodeid: `, path: `, name: `, size: `, r: `", nodeid,
            full_path, name, size, r);
  return r;
}

int OssFs::listxattr(uint64_t nodeid, char *list, size_t size) {
  if (!(options_.enable_xattr || is_cloud_drive_mode())) {
    return -ENOTSUP;
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  std::shared_lock<std::shared_mutex> l(ref.inode->inode_lock);
  if (ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (ref.inode->is_stale) {
    if (!ref.inode->has_retained_detached_meta()) return -ESTALE;
    if (!ref.inode->retained_meta->has_xattrs &&
        !ref.inode->retained_meta->local_xattr_modified) {
      return -ESTALE;
    }
    const auto &xm = ref.inode->retained_meta->xattrs;
    size_t total = 0;
    for (const auto &kv : xm) total += kv.first.size() + 1;
    if (size == 0) return static_cast<int>(total);
    if (size < total) return -ERANGE;
    if (list && total > 0) {
      size_t off = 0;
      for (const auto &kv : xm) {
        std::memcpy(list + off, kv.first.data(), kv.first.size());
        off += kv.first.size();
        list[off++] = '\0';
      }
    }
    return static_cast<int>(total);
  }
  const auto &full_path = ref.inode_path;

  // P26 (P0-15): Overlay buffered dirty/pending_create xattr mutations on
  // listxattr() so newly created unuploaded files never hit remote S3 (-ENOENT)
  // and dirty edits are immediately visible via flistxattr().
  const FileInode *pending_fi =
      (is_cloud_drive_mode() && ref.inode->is_file())
          ? static_cast<const FileInode *>(ref.inode)
          : nullptr;
  auto emit_name_list = [&](const std::vector<std::string> &names) -> int {
    size_t total = 0;
    for (const auto &n : names) total += n.size() + 1;
    if (size == 0) return static_cast<int>(total);
    if (size < total) return -ERANGE;
    if (list && total > 0) {
      size_t off = 0;
      for (const auto &n : names) {
        std::memcpy(list + off, n.data(), n.size());
        off += n.size();
        list[off++] = '\0';
      }
    }
    return static_cast<int>(total);
  };
  auto merge_pending_xattrs = [&](std::vector<std::string> &names) {
    if (!pending_fi ||
        (pending_fi->pending_xattr_ops.empty() &&
         pending_fi->pending_access_acl.empty())) {
      return;
    }
    std::unordered_set<std::string> merged(names.begin(), names.end());
    if (!pending_fi->pending_access_acl.empty()) {
      merged.insert("system.posix_acl_access");
    }
    for (const auto &op : pending_fi->pending_xattr_ops) {
      if (op.is_remove) {
        merged.erase(op.name);
      } else {
        merged.insert(op.name);
      }
    }
    names.assign(merged.begin(), merged.end());
    std::sort(names.begin(), names.end());
  };
  if (pending_fi &&
      (pending_fi->pending_create ||
       (pending_fi->is_dirty && pending_fi->etag.empty()))) {
    std::vector<std::string> names;
    merge_pending_xattrs(names);
    return emit_name_list(names);
  }

  const bool has_pending_xattrs =
      pending_fi && (!pending_fi->pending_xattr_ops.empty() ||
                     !pending_fi->pending_access_acl.empty());
  if (!has_pending_xattrs &&
      ref.inode->is_xattrs_known_empty_fresh(options_.attr_timeout)) {
    xattr_empty_fastpath_hits_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  const uint64_t obj_epoch = ref.inode->current_object_epoch();
  const uint64_t mut_epoch = sub_->xattr_cache_.read_mutation_epoch(nodeid);
  std::vector<std::string> cached_names;
  if (sub_->xattr_cache_.get_list(nodeid, obj_epoch, &cached_names)) {
    merge_pending_xattrs(cached_names);
    return emit_name_list(cached_names);
  }

  std::string scratch_list;
  char *fetch_buf = list;
  size_t fetch_sz = size;
  // P52 (P2-11): Populate xattr_cache_ on listxattr(NULL, 0) size probes too
  // so the immediate follow-up listxattr(buf, sz) hits cache (eliminating 2x RPC).
  const bool probe_fill_cache = (list == nullptr && size == 0);
  if (has_pending_xattrs || probe_fill_cache) {
    scratch_list.resize(4096);
    fetch_buf = scratch_list.data();
    fetch_sz = scratch_list.size();
  }
  // G71-P0-15: Disambiguate directory xattr targets with trailing '/'.
  const std::string xattr_path =
      ref.inode->is_dir() ? add_backslash(full_path) : full_path;
  int r = -EAGAIN;
  if (is_cloud_drive_mode() && bg_vcpu_env_.bg_obj_store_env &&
      !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    r = get_obj_store_direct()->try_list_cached_xattr(xattr_path, fetch_buf,
                                                      fetch_sz);
  }
  if (r == -EAGAIN) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, xattr_path, fetch_buf,
                                       fetch_sz);
  }
  if ((has_pending_xattrs || probe_fill_cache) && r == -ERANGE) {
    int need = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, xattr_path,
                                              nullptr, 0);
    if (need > 0 && need <= 65536) {
      scratch_list.resize(static_cast<size_t>(need));
      fetch_buf = scratch_list.data();
      fetch_sz = scratch_list.size();
      r = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, xattr_path,
                                         fetch_buf, fetch_sz);
    } else if (need > 65536 && probe_fill_cache) {
      // P64 (G63-P1-14): Never return -ERANGE on a listxattr(nullptr, 0) size
      // probe when the list exceeds the 64 KiB cache scratch buffer!
      if (!has_pending_xattrs) return need;
      if (need <= 1024 * 1024) {
        scratch_list.resize(static_cast<size_t>(need));
        fetch_buf = scratch_list.data();
        fetch_sz = scratch_list.size();
        r = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, xattr_path,
                                           fetch_buf, fetch_sz);
      } else {
        return need;
      }
    }
  }
  if (r == -ERANGE) {
    sub_->xattr_cache_.invalidate_node(nodeid);
    sub_->xattr_cache_.bump_refill_epoch(nodeid);
  } else if (r == 0) {
    if (!has_pending_xattrs) {
      ref.inode->mark_xattrs_known_empty(true);
      ref.inode->mark_security_cap_known_absent(true);
    }
    (void)sub_->xattr_cache_.put_list_if_epoch(nodeid, obj_epoch, mut_epoch, {});
    // P29 (P0-17): Clear stale positive cached values when remote listxattr
    // returns empty, and bump refill epoch against racing getxattr fills.
    sub_->xattr_cache_.invalidate_list_conflicts(nodeid, obj_epoch, {});
    sub_->xattr_cache_.bump_refill_epoch(nodeid);
    if (has_pending_xattrs) {
      std::vector<std::string> names;
      merge_pending_xattrs(names);
      return emit_name_list(names);
    }
  } else if (r > 0 && fetch_buf != nullptr &&
             fetch_sz >= static_cast<size_t>(r)) {
    // P29 (P0-17): Clear xattrs_known_empty whenever remote listxattr reports
    // at least one xattr so fast-path never returns stale 0!
    ref.inode->mark_xattrs_known_empty(false);
    std::vector<std::string> names;
    bool has_sec_cap = false;
    size_t pos = 0;
    size_t len = static_cast<size_t>(r);
    while (pos < len) {
      size_t end = pos;
      while (end < len && fetch_buf[end] != '\0') ++end;
      if (end > pos) {
        std::string nm(fetch_buf + pos, end - pos);
        if (nm == "security.capability") has_sec_cap = true;
        names.push_back(std::move(nm));
      }
      pos = end + 1;
    }
    if (!has_sec_cap) {
      ref.inode->mark_security_cap_known_absent(true);
    } else {
      mark_mount_saw_security_capability_xattr();
      ref.inode->saw_security_capability_xattr.store(true,
                                                     std::memory_order_release);
      ref.inode->mark_security_cap_known_absent(false);
    }
    (void)sub_->xattr_cache_.put_list_if_epoch(nodeid, obj_epoch, mut_epoch, names);
    // P24 (P1-12) + P26 (P0-15): Evict stale cached value entries and bump
    // refill epoch so racing in-flight getxattr calls cannot backfill stale
    // values.
    sub_->xattr_cache_.invalidate_list_conflicts(nodeid, obj_epoch, names);
    sub_->xattr_cache_.bump_refill_epoch(nodeid);
    if (has_pending_xattrs) {
      merge_pending_xattrs(names);
      return emit_name_list(names);
    }
  }
  LOG_DEBUG("listxattr, nodeid: `, path: `, size: `, r: `", nodeid, full_path,
            size, r);
  return r;
}

int OssFs::removexattr(uint64_t nodeid, const char *name) {
    // P49 (P0-A11): Strictly enforce --readonly immutability on removexattr.
  if (options_.readonly) {
    return -EROFS;
  }
  if (!(options_.enable_xattr || is_cloud_drive_mode())) {
    return -ENOTSUP;
  }
  if (name && std::strncmp(name, "internal.", 9) == 0) {
    return -ENOTSUP;
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  std::unique_lock<std::shared_mutex> l(ref.inode->inode_lock);
  if (ref.inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (ref.inode->is_stale) {
    if (!ref.inode->has_retained_detached_meta()) return -ESTALE;
    // G71-P2-14: Match detached getxattr/listxattr -ESTALE semantics when
    // xattrs were neither hydrated nor locally modified.
    if (!ref.inode->retained_meta->has_xattrs &&
        !ref.inode->retained_meta->local_xattr_modified) {
      return -ESTALE;
    }
    if (!name || name[0] == '\0') return -EINVAL;
    auto &xm = ref.inode->retained_meta->xattrs;
    auto it = xm.find(name);
    if (it == xm.end()) return -ENODATA;
    // P52 (P2-11): Release freed xattr bytes back to global detached budget!
    const size_t freed_bytes = it->first.size() + it->second.size();
    xm.erase(it);
    ref.inode->retained_meta->release_xattr_bytes(freed_bytes);
    clock_gettime(CLOCK_REALTIME, &ref.inode->retained_meta->st.st_ctim);
    return 0;
  }
  const auto &full_path = ref.inode_path;
  if (is_cloud_drive_mode() && ref.inode->is_file()) {
    auto *fi = static_cast<FileInode *>(ref.inode);
    if (fi->pending_create || fi->is_dirty || fi->has_pending_meta()) {
      if (!name || name[0] == '\0') return -EINVAL;
      std::string k(name);
      bool found_in_pending = false;
      bool exists = false;
      for (const auto &op : fi->pending_xattr_ops) {
        if (op.name == k) {
          found_in_pending = true;
          exists = !op.is_remove;
        }
      }
      if (!found_in_pending && !fi->pending_create && !fi->etag.empty()) {
        char probe[1];
        ssize_t pr = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, full_path,
                                                    name, probe, 0);
        if (pr < 0 && pr != -ENODATA && pr != -ENOENT) {
          return static_cast<int>(pr);
        }
        exists = (pr >= 0);
      }
      if (!exists) return -ENODATA;
      (void)sub_->xattr_cache_.begin_mutation(nodeid);
      DEFER({ sub_->xattr_cache_.end_mutation(nodeid); });
      fi->pending_xattr_ops.push_back(
          FileInode::PendingXattrOp{k, {}, 0, /*is_remove=*/true});
      add_dirty_nodeid(nodeid);
      fi->touch_ctime();
      sub_->xattr_cache_.invalidate_node(nodeid);
      return 0;
    }
  }
  (void)sub_->xattr_cache_.begin_mutation(nodeid);
  DEFER({ sub_->xattr_cache_.end_mutation(nodeid); });

  // G71-P0-15: Disambiguate directory xattr targets with trailing '/'.
  const std::string xattr_path =
      ref.inode->is_dir() ? add_backslash(full_path) : full_path;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr, xattr_path, name);
  if (r == 0) {
    ref.inode->touch_ctime();
    ref.inode->clear_xattr_empty_hints();
    if (name && std::string_view(name) == "security.capability") {
      ref.inode->saw_security_capability_xattr.store(false,
                                                     std::memory_order_release);
    }
    sub_->xattr_cache_.invalidate_node(nodeid);
  }
  LOG_DEBUG("removexattr, nodeid: `, path: `, name: `, r: `", nodeid, full_path,
            name, r);
  return r;
}

ssize_t OssFs::copy_file_range(uint64_t nodeid_in, off_t off_in,
                               void *fh_in, uint64_t nodeid_out,
                               off_t off_out, void *fh_out, size_t len,
                               int flags) {
  if (is_hdfs_mode() || flags != 0 || nodeid_in == nodeid_out ||
      off_in < 0 || off_out < 0) {
    return -EOPNOTSUPP;
  }
  if (options_.readonly) return -EROFS;
  if (len == 0) return 0;

  // Atomically acquire both read path locks in a single inodes_map_lck_ section
  // (via try_get_path2) so concurrent writer-preferring rename/rmdir on a
  // shared ancestor directory cannot deadlock with sequential path-lock acquires.
  auto ref_pair = get_inode_ref_pair(nodeid_in, nodeid_out);
  InodeRef &ref_in = ref_pair.first;
  InodeRef &ref_out = ref_pair.second;
  if (!ref_in.inode || !ref_out.inode) {
    return_inode_ref(ref_in);
    return_inode_ref(ref_out);
    return -ESTALE;
  }
  DEFER({
    return_inode_ref(ref_in);
    return_inode_ref(ref_out);
  });

  std::shared_lock<std::shared_mutex> in_lock(ref_in.inode->inode_lock,
                                              std::defer_lock);
  std::unique_lock<std::shared_mutex> out_lock(ref_out.inode->inode_lock,
                                               std::defer_lock);
  if (nodeid_in < nodeid_out) {
    in_lock.lock();
    out_lock.lock();
  } else {
    out_lock.lock();
    in_lock.lock();
  }

  if (ref_in.inode->is_stale || ref_out.inode->is_stale) return -ESTALE;
  if (!ref_in.inode->is_file() || !ref_out.inode->is_file()) {
    return -EOPNOTSUPP;
  }

  auto *src_fi = static_cast<FileInode *>(ref_in.inode);
  auto *dst_fi = static_cast<FileInode *>(ref_out.inode);
  // Reject server-side copy when either side has active write-passthrough:
  // dst's 0-byte staging_fd would otherwise clobber the server-side copy on
  // close(), and src's seeded O_RDWR staging may hold uncommitted writes.
  if (src_fi->is_dirty_file() ||
      (src_fi->rw_ctx && src_fi->rw_ctx->write_passthrough_active) ||
      (dst_fi->rw_ctx && dst_fi->rw_ctx->write_passthrough_active)) {
    return -EOPNOTSUPP;
  }

  uint64_t src_size = src_fi->attr.size;
  if (static_cast<uint64_t>(off_in) >= src_size) return 0;

  // Whole-file server-side copy fast path (matches cp(1) on Linux >= 5.3)
  // across BOTH CloudDrive and native OssStore!
  if (off_in != 0 || off_out != 0 || src_size == 0 || len < src_size ||
      dst_fi->attr.size != 0) {
    // Preserve explicit whole-file-copy decline on empty-dst offset-0 partial
    // range in CloudDrive mode (for kernel cp(1) fallback), while allowing
    // non-zero-offset / non-empty-dst sub-range copy fallback when open handles
    // are present (P34-2).
    const bool cd_empty_partial_decline =
        is_cloud_drive_mode() && off_in == 0 && off_out == 0 &&
        dst_fi->attr.size == 0 && len < src_size;
    if (cd_empty_partial_decline || fh_in == nullptr || fh_out == nullptr) {
      return -EOPNOTSUPP;
    }
    // P30 (P1) + P34-2: Sub-range / non-empty target fallback when handles are
    // open, with SUID/SGID/capability clearing on successful write.
    const size_t avail =
        static_cast<size_t>(src_size - static_cast<uint64_t>(off_in));
    const size_t want = std::min(len, avail);
    in_lock.unlock();
    out_lock.unlock();
    auto *in_h = static_cast<IFileHandleFuseLL *>(fh_in);
    auto *out_h = static_cast<IFileHandleFuseLL *>(fh_out);
    std::vector<char> chunk_buf(std::min<size_t>(want, 256ULL * 1024));
    size_t copied = 0;
    while (copied < want) {
      size_t step = std::min(chunk_buf.size(), want - copied);
      ssize_t rn =
          in_h->pread(chunk_buf.data(), step, off_in + static_cast<off_t>(copied));
      if (rn < 0) return copied > 0 ? static_cast<ssize_t>(copied) : rn;
      if (rn == 0) break;
      ssize_t wn = out_h->pwrite(chunk_buf.data(), static_cast<size_t>(rn),
                                 off_out + static_cast<off_t>(copied));
      if (wn < 0) return copied > 0 ? static_cast<ssize_t>(copied) : wn;
      copied += static_cast<size_t>(wn);
      if (wn < rn) break;
    }
    if (copied > 0) {
      maybe_clear_suid_sgid_after_write_inode(nodeid_out, dst_fi,
                                              &ref_out.inode_path);
      std::unique_lock<std::shared_mutex> dl(dst_fi->inode_lock);
      if (dst_fi->retained_meta) {
        dst_fi->retained_meta->st.st_size =
            static_cast<off_t>(dst_fi->attr.size);
      }
    }
    return static_cast<ssize_t>(copied);
  }

  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, copy_object, ref_in.inode_path,
                                         ref_out.inode_path, false, true);
  if (r == -ENOTSUP || r == -ENOSYS) return -EOPNOTSUPP;
  if (r < 0) return r;

  struct stat dst_st {};
  CompactEtag dst_etag;
  if (stat_remote(ref_out.inode_path, &dst_st, &dst_etag) == 0) {
    apply_remote_stat(dst_fi, &dst_st, dst_etag);
  } else {
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    dst_fi->update_attr(src_size, now);
  }
  if (dst_fi->retained_meta) {
    dst_fi->retained_meta->st.st_size = static_cast<off_t>(dst_fi->attr.size);
  }
  dst_fi->invalidate_data_cache = true;
  if (dst_fi->rw_ctx) {
    if (dst_fi->rw_ctx->stream_ctx && dst_fi->rw_ctx->stream_executor &&
        dst_fi->rw_ctx->stream_store) {
      void *sctx = dst_fi->rw_ctx->stream_ctx;
      auto *exec = dst_fi->rw_ctx->stream_executor;
      auto *store = dst_fi->rw_ctx->stream_store;
      dst_fi->rw_ctx->stream_ctx = nullptr;
      dst_fi->rw_ctx->stream_executor = nullptr;
      dst_fi->rw_ctx->stream_store = nullptr;
      exec->perform([&]() { return store->abort_cloud_streaming_upload(sctx); });
    }
    dst_fi->rw_ctx->stream_buf.clear();
    dst_fi->rw_ctx->stream_eligible = false;
    dst_fi->rw_ctx->notify_stream_progress();
    dst_fi->rw_ctx->chunks.clear();
    dst_fi->rw_ctx->remote_size = dst_fi->attr.size;
  }
  if (dst_fi->is_dirty) {
    dst_fi->is_dirty = false;
    erase_dirty_nodeid(dst_fi->nodeid);
  }
  in_lock.unlock();
  out_lock.unlock();
  maybe_clear_suid_sgid_after_write_inode(nodeid_out, dst_fi,
                                          &ref_out.inode_path);
  return static_cast<ssize_t>(src_size);
}

ssize_t OssFs::read(uint64_t nodeid, void *fh, size_t size, off_t off,
                    std::function<void(void *buf, size_t size)> read_cb) {
  // G71-P1-13: Guard negative offsets and off + size overflow at VFS entry.
  if (off < 0) return -EINVAL;
  if (size > static_cast<size_t>(std::numeric_limits<off_t>::max()) ||
      static_cast<uint64_t>(off) >
          static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - size) {
    return -EINVAL;
  }
  if (PosixLockManager::global().check_lock_io(nodeid) < 0) return -EIO;
  RequestCpuScope cpu_scope(CpuOpCategory::kRead);
  RequestStageTraceGuard stage_guard(RequestStage38::kFuseIngress);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kRead, nullptr,
                              /*record_on_zero=*/false);
  void *transient_fh = nullptr;
  if (fh == nullptr) {
    bool keep_cache = false;
    int orr = open(nodeid, O_RDONLY, &transient_fh, &keep_cache);
    if (orr < 0) return orr;
    fh = transient_fh;
  }
  DEFER({
    if (transient_fh != nullptr) {
      release(nodeid, transient_fh);
    }
  });
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  if (auto *fi = static_cast<FileInode *>(file_handle->get_inode())) {
    if (fi->notify_store_injected.load(std::memory_order_relaxed)) {
      fi->notify_store_read_seen.store(true, std::memory_order_relaxed);
    }
  }
  stage_guard.transition(RequestStage38::kBlockCacheRead);
  void *mem = nullptr;
  auto r = file_handle->pin(off, size, &mem);
  if (r > 0) {
    stage_guard.transition(RequestStage38::kFuseReplySerialize);
    read_cb(mem, r);
    file_handle->unpin(off);
    return r;
  }

  DECLARE_METRIC_LATENCY(pread, Metric::MetricsType::kInternalMetrics);
  bool from_pool = false;
  if (size <= options_.cache_block_size && data_buffers_ != nullptr) {
    mem = static_cast<void *>(data_buffers_->allocate(1).front());
    from_pool = true;
  } else {
    r = posix_memalign(&mem, 4096, size);
    if (r != 0) {
      return -ENOMEM;
    }
  }

  r = file_handle->pread(mem, size, off);
  if (r >= 0) {
    stage_guard.transition(RequestStage38::kFuseReplySerialize);
    read_cb(mem, r);
  }

  if (from_pool) {
    std::vector<char *> ptr_vec{static_cast<char *>(mem)};
    data_buffers_->deallocate(ptr_vec);
  } else {
    free(mem);
  }
  return r;
}

ssize_t OssFs::read_into(uint64_t nodeid, void *fh, char *dst_buf, size_t size,
                         off_t off) {
  // G71-P1-13: Guard negative offsets and off + size overflow at VFS entry.
  if (off < 0) return -EINVAL;
  if (size > static_cast<size_t>(std::numeric_limits<off_t>::max()) ||
      static_cast<uint64_t>(off) >
          static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - size) {
    return -EINVAL;
  }
  if (PosixLockManager::global().check_lock_io(nodeid) < 0) return -EIO;
  if (!dst_buf) return -ENOSYS;
  RequestCpuScope cpu_scope(CpuOpCategory::kRead);
  RequestStageTraceGuard stage_guard(RequestStage38::kFuseIngress);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kRead, nullptr,
                              /*record_on_zero=*/false);
  void *transient_fh = nullptr;
  if (fh == nullptr) {
    bool keep_cache = false;
    int orr = open(nodeid, O_RDONLY, &transient_fh, &keep_cache);
    if (orr < 0) return orr;
    fh = transient_fh;
  }
  DEFER({
    if (transient_fh != nullptr) {
      release(nodeid, transient_fh);
    }
  });
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  if (auto *fi = static_cast<FileInode *>(file_handle->get_inode())) {
    if (fi->notify_store_injected.load(std::memory_order_relaxed)) {
      fi->notify_store_read_seen.store(true, std::memory_order_relaxed);
    }
  }
  stage_guard.transition(RequestStage38::kBlockCacheRead);
  void *mem = nullptr;
  auto r = file_handle->pin(off, size, &mem);
  if (r > 0) {
    stage_guard.transition(RequestStage38::kFuseReplySerialize);
    memcpy(dst_buf, mem, static_cast<size_t>(r));
    file_handle->unpin(off);
    return r;
  }

  DECLARE_METRIC_LATENCY(pread, Metric::MetricsType::kInternalMetrics);
  r = file_handle->pread(dst_buf, size, off);
  if (r >= 0) {
    stage_guard.transition(RequestStage38::kFuseReplySerialize);
  }
  return r;
}

ssize_t OssFs::try_get_read_cache_fd(uint64_t nodeid, void * /*fh*/,
                                     size_t size, off_t off, int *fd_out,
                                     off_t *fd_off_out) {
  if (!is_cloud_drive_mode() || size == 0 || off < 0 || !fd_out ||
      !fd_off_out) {
    return -ENOSYS;
  }
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  if (!ref.inode || ref.inode->is_dir()) return -ENOENT;
  FileInode *inode = static_cast<FileInode *>(ref.inode);
  std::shared_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale || inode->is_dirty || inode->rw_ctx != nullptr) {
    return -ENOENT;
  }
  // Run directly on the calling FUSE worker / io_uring ring thread:
  // CloudDriveStore::try_get_cached_read_fd only touches thread-safe local
  // cache/journal/id_cache state with zero network I/O, avoiding a costly
  // cross-thread Photon executor hop and unlocking io_uring CQE batching.
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return -ENOSYS;
  }
  ssize_t r = get_obj_store_direct()->try_get_cached_read_fd(
      ref.inode_path, off, size, fd_out, fd_off_out);
  if (r > 0 && inode->notify_store_injected.load(std::memory_order_relaxed)) {
    inode->notify_store_read_seen.store(true, std::memory_order_relaxed);
  }
  if (r > 0 && off == 0 &&
      get_obj_store_direct()->should_hint_small_file_prefetch(ref.inode_path)) {
    auto bg_ctx = bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
    std::string path_copy(ref.inode_path);
    bg_ctx.executor->async_perform(
        new auto([store = bg_ctx.obj_store, path = std::move(path_copy)]() {
          store->hint_small_file_prefetch(path);
        }));
  }
  return r;
}

int OssFs::try_open_passthrough_backing_fd(uint64_t nodeid, void * /*fh*/,
                                           int *fd_out,
                                           std::string *version_out) {
  if (!is_cloud_drive_mode() || !fd_out || !version_out) {
    return -ENOSYS;
  }
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  if (!ref.inode || ref.inode->is_dir()) return -ENOENT;
  FileInode *inode = static_cast<FileInode *>(ref.inode);
  std::shared_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale || inode->is_dirty || inode->rw_ctx != nullptr ||
      inode->dirty_fh != nullptr) {
    return -ENOENT;
  }
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return -ENOSYS;
  }
  int r = get_obj_store_direct()->try_open_full_read_cache_fd(
      ref.inode_path, fd_out, version_out);
  if (r != 0 && version_out->empty() && !inode->etag.empty()) {
    *version_out = inode->etag.to_string();
  }
  if (r == 0 &&
      get_obj_store_direct()->should_hint_small_file_prefetch(ref.inode_path)) {
    auto bg_ctx = bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
    std::string path_copy(ref.inode_path);
    bg_ctx.executor->async_perform(
        new auto([store = bg_ctx.obj_store, path = std::move(path_copy)]() {
          store->hint_small_file_prefetch(path);
        }));
  }
  return r;
}

int OssFs::try_open_write_passthrough_backing_fd(uint64_t nodeid, void *fh,
                                                 int flags, int *fd_out,
                                                 std::string *version_out) {
  if (!fd_out || !version_out || fh == nullptr) return -EINVAL;
  *fd_out = -1;
  version_out->clear();
  if (write_mode() != WriteMode::Random) return -ENOSYS;
  if (flags & O_APPEND) return -EOPNOTSUPP;

  auto *handle = static_cast<OssFileHandle *>(fh);
  IWriter *owner_writer = handle ? handle->raw_writer() : nullptr;
  if (!owner_writer) return -EINVAL;

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  if (!ref.inode || !ref.inode->is_file()) return -ENOENT;
  FileInode *inode = static_cast<FileInode *>(ref.inode);
  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale || inode->rw_ctx == nullptr) return -ENOENT;
  RandomWriteContext *ctx = inode->rw_ctx;
  if (ctx->staging_fd < 0 || ctx->ref_count != 1 || ctx->stream_ctx != nullptr ||
      ctx->write_passthrough_active) {
    return -EAGAIN;
  }

  bool seeded_existing = false;
  struct stat seeded_st {};
  if (ctx->remote_size != 0 || inode->attr.size != 0) {
    // P1-2: Extend write-path FUSE_PASSTHROUGH to existing 100%-cached cloud
    // files opened O_RDWR / O_WRONLY (non-O_TRUNC): fast-clone the local
    // SparseReadCache file into staging_fd via FICLONE (or copy_file_range),
    // turning random read-modify-write workloads (e.g. fio mixed_70_30_4k)
    // into native kernel-passthrough I/O with a single upload on close/fsync.
    if (!is_cloud_drive_mode() || inode->is_dirty ||
        inode->attr.size > options_.random_write_max_file_size ||
        !bg_vcpu_env_.bg_obj_store_env ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
      return -EAGAIN;
    }
    int cache_fd = -1;
    std::string cache_ver;
    if (get_obj_store_direct()->try_open_full_read_cache_fd(
            ref.inode_path, &cache_fd, &cache_ver) != 0 ||
        cache_fd < 0) {
      return -EAGAIN;
    }
    DEFER(::close(cache_fd));

    struct stat cst {};
    if (::fstat(cache_fd, &cst) != 0 ||
        cst.st_size != static_cast<off_t>(inode->attr.size)) {
      return -EAGAIN;
    }
    if (::ftruncate(ctx->staging_fd, 0) != 0) {
      return -errno;
    }
    bool cloned = false;
#ifdef FICLONE
    if (::ioctl(ctx->staging_fd, FICLONE, cache_fd) == 0) {
      cloned = true;
    }
#endif
    if (!cloned) {
      // M5: Non-FICLONE full-file staging copy allocates real disk blocks in
      // temp_dir; enforce temp_dir_free_bytes + staging reservation budget
      // before copying so a large file cannot exhaust the host partition.
      const uint64_t copy_bytes = static_cast<uint64_t>(cst.st_size);
      const uint64_t reserved_after = staging_reserved_add(copy_bytes);
      DEFER(staging_reserved_sub(copy_bytes));
      uint64_t avail_bytes = 0;
      if (staging_disk_avail(ctx->staging_fd, &avail_bytes) < 0 ||
          avail_bytes < reserved_after + options_.temp_dir_free_bytes) {
        LOG_WARN(
            "Skipping write-passthrough staging copy for nodeid ` (` bytes): "
            "insufficient temp_dir space (avail=` need=`+`)",
            nodeid, copy_bytes, avail_bytes, options_.temp_dir_free_bytes,
            reserved_after);
        return -EAGAIN;
      }
      off_t in_off = 0;
      off_t out_off = 0;
      size_t remaining = static_cast<size_t>(cst.st_size);
      bool copy_ok = true;
      while (remaining > 0) {
        ssize_t n = ::copy_file_range(cache_fd, &in_off, ctx->staging_fd,
                                      &out_off, remaining, 0);
        if (n < 0) {
          if (errno == EINTR) continue;
          copy_ok = false;
          break;
        }
        if (n == 0) {
          copy_ok = false;
          break;
        }
        remaining -= static_cast<size_t>(n);
      }
      if (!copy_ok && remaining > 0) {
        std::vector<char> buf(std::min<size_t>(remaining, 256U * 1024U));
        while (remaining > 0) {
          size_t chunk = std::min(remaining, buf.size());
          ssize_t rn = ::pread(cache_fd, buf.data(), chunk, in_off);
          if (rn <= 0) {
            if (rn < 0 && errno == EINTR) continue;
            if (::ftruncate(ctx->staging_fd, 0) != 0) {
              LOG_WARN("write_passthrough seed read failed and rollback "
                       "ftruncate(0) failed: nodeid=`, errno=`",
                       nodeid, errno);
            }
            return -EIO;
          }
          size_t off_in_buf = 0;
          while (off_in_buf < static_cast<size_t>(rn)) {
            ssize_t wn = ::pwrite(ctx->staging_fd, buf.data() + off_in_buf,
                                  static_cast<size_t>(rn) - off_in_buf,
                                  out_off);
            if (wn < 0) {
              if (errno == EINTR) continue;
              const int saved_err = errno;
              if (::ftruncate(ctx->staging_fd, 0) != 0) {
                LOG_WARN("write_passthrough seed pwrite failed and rollback "
                         "ftruncate(0) failed: nodeid=`, errno=`",
                         nodeid, errno);
              }
              return -saved_err;
            }
            off_in_buf += static_cast<size_t>(wn);
            out_off += wn;
          }
          in_off += rn;
          remaining -= static_cast<size_t>(rn);
        }
      }
    }
    // Preserve original cloud mtime on the seeded staging_fd so a no-write
    // O_RDWR open skips upload while any in-place write bumps mtime to now.
    struct timespec ts[2] = {{0, UTIME_OMIT}, inode->attr.mtime};
    (void)::futimens(ctx->staging_fd, ts);
    if (::fstat(ctx->staging_fd, &seeded_st) != 0) {
      const int saved_err = errno;
      if (::ftruncate(ctx->staging_fd, 0) != 0) {
        LOG_WARN("write_passthrough fstat failed and rollback ftruncate(0) "
                 "failed: nodeid=`, errno=`",
                 nodeid, errno);
      }
      return -saved_err;
    }
    int64_t new_disk_bytes = static_cast<int64_t>(seeded_st.st_blocks) * 512;
    staging_disk_usage_update(ctx->staging_disk_bytes, new_disk_bytes);
    ctx->staging_disk_bytes = new_disk_bytes;
    seeded_existing = true;
  }

  int dup_fd = ::fcntl(ctx->staging_fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) return -errno;

  // Disable zero-disk streaming mode so flush() uploads directly from
  // staging_fd after kernel passthrough writes complete.
  ctx->stream_eligible = false;
  ctx->stream_buf.clear();
  ctx->stream_written = 0;
  ctx->notify_stream_progress();
  ctx->write_passthrough_active = true;
  ctx->write_pt_marked_dirty = false;
  ctx->write_pt_seeded_existing = seeded_existing;
  ctx->write_passthrough_owner = owner_writer;
  inode->renew_object_epoch();
  add_write_passthrough_nodeid(inode->nodeid);
  if (seeded_existing) {
    ctx->passthrough_synced_size = static_cast<uint64_t>(seeded_st.st_size);
    ctx->passthrough_synced_mtime = seeded_st.st_mtim;
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    // If file mtime is within the same second as now, conservatively mark
    // dirty so a sub-jiffy same-size write cannot collide with seeded_st.st_mtim.
    if (now.tv_sec <= seeded_st.st_mtim.tv_sec + 1 && !inode->is_dirty) {
      inode->is_dirty = true;
      ctx->write_pt_marked_dirty = true;
      add_dirty_nodeid(inode->nodeid);
    }
  } else {
    ctx->passthrough_synced_size = 0;
    ctx->passthrough_synced_mtime = {};
    if (!inode->is_dirty) {
      inode->is_dirty = true;
      ctx->write_pt_marked_dirty = true;
      add_dirty_nodeid(inode->nodeid);
    }
  }

  *fd_out = dup_fd;
  *version_out = "__write_pt_" + std::to_string(nodeid) + "_" +
                 std::to_string(reinterpret_cast<uintptr_t>(fh));
  return 0;
}

void OssFs::disable_write_passthrough(uint64_t nodeid, void *fh) {
  if (write_mode() != WriteMode::Random) return;
  auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
  if (!ref.inode) return;
  DEFER(return_inode_ref(ref));
  if (!ref.inode->is_file()) return;
  FileInode *inode = static_cast<FileInode *>(ref.inode);
  void *owner =
      fh ? static_cast<OssFileHandle *>(fh)->raw_writer() : nullptr;
  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->rw_ctx != nullptr &&
      (owner == nullptr || inode->rw_ctx->write_passthrough_owner == nullptr ||
       inode->rw_ctx->write_passthrough_owner == owner)) {
    RandomWriteContext *ctx = inode->rw_ctx;
    ctx->write_passthrough_active = false;
    ctx->write_passthrough_owner = nullptr;
    erase_write_passthrough_nodeid(inode->nodeid);
    // M5: Pre-reply conflict/interrupt fallback happens before any userspace
    // passthrough writes could occur; restore clean state & drop seeded copy so
    // close() will not spuriously re-upload an unmodified file.
    if (ctx->write_pt_marked_dirty) {
      inode->is_dirty = false;
      erase_dirty_nodeid(inode->nodeid);
      ctx->write_pt_marked_dirty = false;
    }
    if (ctx->write_pt_seeded_existing && ctx->staging_fd >= 0) {
      if (::ftruncate(ctx->staging_fd, 0) == 0) {
        if (ctx->staging_disk_bytes > 0) {
          staging_disk_usage_update(ctx->staging_disk_bytes, 0);
          ctx->staging_disk_bytes = 0;
        }
      } else {
        LOG_WARN("disable_write_passthrough: ftruncate(0) failed: nodeid=`, "
                 "errno=`",
                 nodeid, errno);
      }
      ctx->write_pt_seeded_existing = false;
    }
  }
}

void OssFs::maybe_clear_suid_sgid_after_write_inode(
    uint64_t nodeid, FileInode *fi, const std::string *known_path,
    bool kill_priv) {
  if (!kill_priv || !fi) return;
  Inode *inode = fi;
  bool cleared = false;
  bool deferred_to_flush = false;
  mode_t cleared_mode = 0;
  bool clear_sec_cap = false;
  if (inode->has_suid_sgid.load(std::memory_order_acquire) ||
      inode->saw_security_capability_xattr.load(std::memory_order_acquire)) {
    std::unique_lock<std::shared_mutex> wl(inode->inode_lock);
    if (inode->has_suid_sgid.load(std::memory_order_acquire)) {
      cleared = inode->clear_suid_sgid_bits_locked();
      if (cleared) cleared_mode = inode->get_mode() & 07777;
    }
    clear_sec_cap = inode->saw_security_capability_xattr.exchange(
        false, std::memory_order_acq_rel);
    // P33-10: Defer SUID/SGID mode and security.capability removal to flush
    // when pending_create or dirty so we never hit remote -ENOENT or waste a
    // self-copy before flush.
    if (is_cloud_drive_mode() && (fi->pending_create || fi->is_dirty)) {
      if (cleared) {
        fi->has_pending_mode = true;
        deferred_to_flush = true;
      }
      if (clear_sec_cap) {
        fi->pending_xattr_ops.push_back(FileInode::PendingXattrOp{
            "security.capability", "", 0, /*is_remove=*/true});
        sub_->xattr_cache_.invalidate_node(nodeid);
        clear_sec_cap = false;
      }
    }
  }
  if (cleared && !deferred_to_flush && is_cloud_drive_mode()) {
    if (known_path && !known_path->empty()) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission, *known_path,
                                           cleared_mode);
    } else {
      auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
      if (ref.inode) {
        DEFER(return_inode_ref(ref));
        (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission,
                                             ref.inode_path, cleared_mode);
      }
    }
  }
  if (clear_sec_cap) {
    (void)removexattr(nodeid, "security.capability");
  }
}

void OssFs::maybe_clear_suid_sgid_after_write(uint64_t nodeid,
                                              IFileHandleFuseLL *file_handle,
                                              bool kill_priv) {
  if (!kill_priv || !file_handle) return;
  Inode *inode = static_cast<Inode *>(file_handle->get_inode());
  if (!inode || !inode->is_file()) return;
  maybe_clear_suid_sgid_after_write_inode(
      nodeid, static_cast<FileInode *>(inode), nullptr, kill_priv);
}

ssize_t OssFs::write(uint64_t nodeid, void *fh, const char *buf, size_t size,
                     off_t off) {
  return write_with_kill_priv(nodeid, fh, buf, size, off, /*kill_priv=*/true);
}

ssize_t OssFs::write_with_kill_priv(uint64_t nodeid, void *fh, const char *buf,
                                    size_t size, off_t off, bool kill_priv) {
  if (PosixLockManager::global().check_lock_io(nodeid) < 0) return -EIO;
  RequestCpuScope cpu_scope(CpuOpCategory::kWrite);
  RequestStageTraceGuard stage_guard(RequestStage38::kFuseIngress);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kWrite, nullptr,
                              /*record_on_zero=*/false);
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  stage_guard.transition(RequestStage38::kStagingPwrite);
  ssize_t r = file_handle->pwrite(buf, size, off);
  if (r > 0) {
    maybe_clear_suid_sgid_after_write(nodeid, file_handle, kill_priv);
    Inode *raw = static_cast<Inode *>(file_handle->get_inode());
    // P29/P30 hot-path optimization: lock-free atomic check skips exclusive
    // inode_lock on 99.99% of writes (non-detached inodes).
    if (raw != nullptr && raw->has_retained_detached_meta_atomic()) {
      std::unique_lock<std::shared_mutex> l(raw->inode_lock);
      if (raw->has_retained_detached_meta()) {
        raw->retained_meta->st.st_size = static_cast<off_t>(raw->attr.size);
        raw->retained_meta->st.st_mtim = raw->attr.mtime;
        raw->retained_meta->st.st_ctim = raw->get_ctime();
      }
    }
  }
  return r;
}

ssize_t OssFs::write_buf(uint64_t nodeid, void *fh, struct fuse_bufvec *bufv,
                         off_t off) {
  return write_buf_with_kill_priv(nodeid, fh, bufv, off, /*kill_priv=*/true);
}

ssize_t OssFs::write_buf_with_kill_priv(uint64_t nodeid, void *fh,
                                        struct fuse_bufvec *bufv, off_t off,
                                        bool kill_priv) {
  if (PosixLockManager::global().check_lock_io(nodeid) < 0) return -EIO;
  RequestCpuScope cpu_scope(CpuOpCategory::kWrite);
  RequestStageTraceGuard stage_guard(RequestStage38::kFuseIngress);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kWrite, nullptr,
                              /*record_on_zero=*/false);
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  stage_guard.transition(RequestStage38::kStagingPwrite);
  ssize_t r = file_handle->write_buf(bufv, off);
  if (r > 0) {
    maybe_clear_suid_sgid_after_write(nodeid, file_handle, kill_priv);
    Inode *raw = static_cast<Inode *>(file_handle->get_inode());
    if (raw != nullptr && raw->has_retained_detached_meta_atomic()) {
      std::unique_lock<std::shared_mutex> l(raw->inode_lock);
      if (raw->has_retained_detached_meta()) {
        raw->retained_meta->st.st_size = static_cast<off_t>(raw->attr.size);
        raw->retained_meta->st.st_mtim = raw->attr.mtime;
        raw->retained_meta->st.st_ctim = raw->get_ctime();
      }
    }
  }
  return r;
}

int OssFs::fsync(uint64_t nodeid, void *fh, bool datasync) {
  // G71-P0-02: Validate non-null fh, matching nodeid, and uncertain_unlink
  // fence BEFORE any dereference!
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  if (!file_handle) return -EBADF;
  Inode *inode = static_cast<Inode *>(file_handle->get_inode());
  if (!inode || inode->nodeid != nodeid) return -EBADF;
  if (inode->uncertain_unlink.load(std::memory_order_acquire)) return -EIO;
  if (inode->is_file()) {
    auto *finode = static_cast<FileInode *>(inode);
    if (finode->is_unlinked_tmpfile) {
      std::shared_lock<std::shared_mutex> rl(finode->inode_lock);
      if (finode->rw_ctx && finode->rw_ctx->staging_fd >= 0) {
        int r = datasync ? ::fdatasync(finode->rw_ctx->staging_fd)
                         : ::fsync(finode->rw_ctx->staging_fd);
        return r < 0 ? -errno : 0;
      }
      return 0;
    }
  }
  int result = datasync ? file_handle->fdatasync() : file_handle->fsync();
  return result;
}

int OssFs::flush(uint64_t nodeid, void *fh) {
  // G71-P0-02: Validate non-null fh, matching nodeid, and uncertain_unlink
  // fence BEFORE any dereference!
  auto file_handle = static_cast<IFileHandleFuseLL *>(fh);
  if (!file_handle) return -EBADF;
  Inode *inode = static_cast<Inode *>(file_handle->get_inode());
  if (!inode || inode->nodeid != nodeid) return -EBADF;
  if (inode->uncertain_unlink.load(std::memory_order_acquire)) return -EIO;
  if (inode->is_file() &&
      static_cast<FileInode *>(inode)->is_unlinked_tmpfile) {
    // Unlinked O_TMPFILE has no remote path; keep local-only until release().
    return 0;
  }
  return file_handle->fsync();
}

}  // namespace OssFileSystem

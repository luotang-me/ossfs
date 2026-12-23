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
#include "attr_cache.h"
#include "common/request_cpu_scope.h"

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
#include <queue>
#include <thread>

#include "common/cgroup_mem.h"
#include "common/fuse.h"
#include "common/macros.h"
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

std::atomic<uint64_t> NegativeCache::create_cache_hit_cnt_ = ATOMIC_VAR_INIT(0);
std::atomic<uint64_t> NegativeCache::lookup_cache_hit_cnt_ = ATOMIC_VAR_INIT(0);

gid_t Attribute::DEFAULT_GID = 0;
uid_t Attribute::DEFAULT_UID = 0;
mode_t Attribute::DEFAULT_DIR_MODE = 0755;
mode_t Attribute::DEFAULT_FILE_MODE = 0644;
blksize_t Attribute::DEFAULT_BLKSIZE = 4096;  // Default to OSS mode

OssFs::OssFs(const OssFsOptions &options, BackgroundVCpuEnv bg_vcpu_env,
             std::unique_ptr<IIdManager> id_manager)
    : options_(options),
      write_mode_(compute_write_mode(options)),
      bg_vcpu_env_(bg_vcpu_env),
      id_manager_(std::move(id_manager)),
      prefetch_sem_(
          std::make_unique<photon::semaphore>(options_.prefetch_concurrency)),
      upload_sem_(
          std::make_unique<photon::semaphore>(options_.upload_concurrency)),
      upload_copy_sem_(std::make_unique<photon::semaphore>(
          options_.upload_copy_concurrency)),
      rename_sem_(
          std::make_unique<photon::semaphore>(options_.rename_dir_concurrency)),
      total_create_cnt_(0) {
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  mp_inode_ =
      create_new_inode(kMountPointNodeId, "", 0, now, now, InodeType::kDir,
                       false, 0, nullptr, CompactEtag{});
  mp_inode_->increment_lookupcnt();
  add_new_inode_to_global_map(mp_inode_);

  Attribute::set_default_gid_uid(options_.gid, options_.uid);
  mode_t eff_dir_mode =
      options_.has_umask ? (0777 & ~options_.umask) : options_.dir_mode;
  mode_t eff_file_mode =
      options_.has_umask ? (0666 & ~options_.umask) : options_.file_mode;
  Attribute::set_default_mode(eff_dir_mode, eff_file_mode);
  if (options_.has_mp_umask) {
    mp_inode_->ensure_posix_ext();
    mp_inode_->set_mode(S_IFDIR | (0777 & ~options_.mp_umask));
  }

  init_prefetch_options();
  // Derive base part size: aligned to chunk_size so parts never split chunks.
  random_write_base_part_size_ =
      align_up(options_.upload_buffer_size, options_.random_write_chunk_size);

  auto budget = compute_data_buffer_budget(options_);
  if (budget.needed) {
    data_buffers_ = std::make_shared<SharedDataBufferPool>(
        budget.block_size, budget.pool_capacity, budget.max_cached_blocks,
        options_.mempool_purge_interval_ms, budget.read_quota_blocks);
  }

  if (enable_staged_cache()) {
    // We don't evict inodes when inserting, but inside the eviction background
    // thread.
    staged_inodes_cache_ =
        std::make_unique<StagedInodeCache>(options_.attr_timeout);
  }

  if (enabled_negative_cache()) {
    negative_cache_ = std::make_unique<NegativeCache>(
        options_.oss_negative_cache_timeout, options_.oss_negative_cache_size);
  }

  async_task_manager_ = new AsyncTaskManager(options_.async_task_limit);

  // P17 (P0-3): Wire UnlinkIntentJournal to HiddenDeleteQueue and open a
  // persistent per-temp-dir WAL when temp_dir is configured.
  hidden_delete_queue_.attach_journal(&unlink_intent_journal_);
  if (!options_.temp_dir.empty()) {
    std::string wal_path = options_.temp_dir + "/.ossfs2-unlink-intent.wal";
    (void)unlink_intent_journal_.open(wal_path);
  }
}

void OssFs::set_fuse_transport(IFuseTransport *transport) {
  std::unique_lock<std::shared_mutex> lk(fuse_transport_mu_);
  fuse_transport_ = transport;
}

void OssFs::detach_fuse_transport() {
  std::unique_lock<std::shared_mutex> lk(fuse_transport_mu_);
  fuse_transport_ = nullptr;
}

void OssFs::detach_fuse_session() {
  is_stopping_.store(true, std::memory_order_release);
  detach_fuse_transport();
  set_passthrough_invalidation_callback(nullptr);
  stop_notify_store_worker();
  if (reverse_invalidate_th_) {
    reverse_invalidate_th_->join();
    delete reverse_invalidate_th_;
    reverse_invalidate_th_ = nullptr;
  }
  if (health_check_th_) {
    health_check_th_->join();
    delete health_check_th_;
    health_check_th_ = nullptr;
  }
  fuse_se_ = nullptr;
}

OssFs::~OssFs() {
  detach_fuse_session();

#define JOIN_AND_DELETE_THREAD(th) \
  if (th) {                        \
    th->join();                    \
    delete th;                     \
    th = nullptr;                  \
  }
#define DELETE_VAR(var) \
  if (var) {            \
    delete var;         \
    var = nullptr;      \
  }

  if (creds_refresh_executor_) {
    bg_vcpu_env_.bg_obj_store_env->for_each_obj_store(
        [](IObjStore *store) { store->set_creds_refresh_handler(nullptr); });
    creds_refresh_executor_->perform([&]() {
      delete creds_refresh_timer_;
      creds_refresh_timer_ = nullptr;
    });
    delete creds_refresh_executor_;
    creds_refresh_executor_ = nullptr;
  }
  JOIN_AND_DELETE_THREAD(uds_server_th_);
  JOIN_AND_DELETE_THREAD(reverse_invalidate_th_);
  JOIN_AND_DELETE_THREAD(health_check_th_);
  JOIN_AND_DELETE_THREAD(transmission_control_th_);

  if (bg_vcpu_env_.bg_obj_store_env &&
      !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    // P16-C1 / P17 (P0-10): Bounded clean-umount sweep (3s budget) of any
    // retained overwrite / deferred hidden delete objects under
    // .ossfs2-hidden/<mount_id>/. If shutdown times out, PRESERVE the
    // UnlinkIntentJournal intact so the next mount replays remaining orphans.
    for (auto &ent : overwrite_retention_.drain_all()) {
      hidden_delete_queue_.enqueue(std::move(ent.hidden_key));
    }
    bool umount_sweep_timed_out = false;
    hidden_delete_queue_.sweep_all_on_umount(
        [this](const std::string &key) {
          return PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, key);
        },
        HiddenDeleteQueue::kDefaultUmountBudgetMs, &umount_sweep_timed_out);
    if (umount_sweep_timed_out) {
      LOG_WARN(
          "umount hidden delete sweep exceeded `ms budget; preserving "
          "UnlinkIntentJournal for next-mount recovery",
          HiddenDeleteQueue::kDefaultUmountBudgetMs);
    }
  }

  if (is_cloud_drive_mode() && bg_vcpu_env_.bg_obj_store_env) {
    PERFORM_BACKGROUND_OBJ_REQUEST(this, flush_background_work, true);
  }

  if (enable_staged_cache()) {
    LOG_INFO("Remained staged inodes number: `", staged_inodes_cache_->size());
  }

  DELETE_VAR(async_task_manager_);
  DELETE_VAR(creds_provider_);

  {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    stateless_dh_lru_.clear();
    stateless_dh_index_.clear();
  }

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    LOG_INFO("Remained inodes number: `", global_inodes_map_.size());
    for (auto &it : global_inodes_map_) {
      delete it.second;
    }
    global_inodes_map_.clear();
  }

#undef JOIN_AND_DELETE_THREAD
#undef DELETE_VAR
}

// ********************* metadata related apis *********************
// parent's rlock + inode's wlock -> release -> parent's wlock + inode's wlock
int OssFs::lookup(uint64_t parent, std::string_view name, uint64_t *nodeid,
                  struct stat *stbuf) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  if (name.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;

  // Consult VFS code (namei.c): path_lookupat() -> link_path_walk() ->
  // walk_component() -> handle_dots().
  // "." and ".." are handled by VFS so fuse daemon will not receive a lookup
  // request with name of "." or "..". The only exception is when ossfs2
  // mountpath is exported as an NFS share, but this needs the flag
  // FUSE_CAP_EXPORT_SUPPORT being set, which is not set by us now.
  DirInode *parent_inode = nullptr;
  int r = 0;

  {
    GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent);
    RELEASE_ASSERT_WITH_MSG(ref.inode->is_dir(),
                            "lookup: parent inode: `, is not a directory",
                            parent);
    parent_inode = static_cast<DirInode *>(ref.inode);

    std::string full_path(ref.inode_path);
    if (full_path.back() != '/') full_path.append("/");
    full_path.append(name.data(), name.size());

    r = lookup_with_inode_ref(parent_inode, name, full_path, false, nullptr,
                              stbuf);
    if (r != -E_WRITE_PATH_NEEDED) {
      if (r == 0) *nodeid = stbuf->st_ino;
      return r;
    }
  }

  GET_PARENT_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent, name);
  parent_inode = ref.parent;
  Inode *wlocked_inode = ref.inode;

  std::string full_path(ref.parent_path);
  if (full_path.back() != '/') full_path.append("/");
  full_path.append(name.data(), name.size());
  r = lookup_with_inode_ref(parent_inode, name, full_path, true, wlocked_inode,
                            stbuf);
  if (r == 0) *nodeid = stbuf->st_ino;
  return r;
}

// parent's wlock (if parent exists) + inode's wlock
int OssFs::forget(uint64_t nodeid, uint64_t nlookup) {
  if (nodeid == kMountPointNodeId) return 0;

  FAULT_INJECTION(FI_Forget_Delay, []() {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  });

  // P16-C1: Release any Lookup-to-Open retained read entry once forgotten.
  RetainedReadEntry retained_ev;
  if (overwrite_retention_.take(nodeid, &retained_ev)) {
    hidden_delete_queue_.enqueue(std::move(retained_ev.hidden_key));
  }

  if (!enable_staged_cache()) {
    try_invalidate_inode(nodeid, nlookup, true);
    return 0;
  }
  return forget_and_insert_to_staged_cache(nodeid, nlookup);
}

// inode's rlock -> release -> inode's wlock
int OssFs::getattr(uint64_t nodeid, struct stat *stbuf) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  if (nodeid == mp_inode_->nodeid) {
    std::shared_lock<std::shared_mutex> mprl(mp_inode_->inode_lock);
    mp_inode_->fill_statbuf(stbuf);
    return 0;
  }

  bool acquire_write_path_lock = false;

retry_with_write_path_lock:
  int r = 0;
  auto path_type = acquire_write_path_lock ? InodeRefPathType::kPathTypeWrite
                                           : InodeRefPathType::kPathTypeRead;
  auto ref = get_inode_ref(nodeid, path_type);
  if (!ref.inode) return -ESTALE;
  DEFER(return_inode_ref(ref));

  Inode *inode = ref.inode;
  const auto &full_path = ref.inode_path;

  // Return true: no need to keep going.
  auto fill_if_not_need_check = [&]() -> bool {
    if (inode->is_stale) {
      r = -ESTALE;
      return true;
    }

    // While an exclusive write-passthrough handle owns staging_fd, the backing
    // file is the authoritative source of live size/blocks/mtime regardless of
    // whether a prior fsync invalidated attr_time — never fall through to
    // stat_remote() and clobber live local writes with stale cloud metadata.
    if (inode->is_file()) {
      const auto *fi = static_cast<const FileInode *>(inode);
      if (write_mode() == WriteMode::Random && fi->rw_ctx != nullptr &&
          fi->rw_ctx->write_passthrough_active &&
          fi->rw_ctx->staging_fd >= 0) {
        inode->fill_statbuf(stbuf);
        struct stat bst {};
        if (::fstat(fi->rw_ctx->staging_fd, &bst) == 0) {
          stbuf->st_size = bst.st_size;
          stbuf->st_blocks = bst.st_blocks;
          stbuf->st_mtim = bst.st_mtim;
        }
        r = 0;
        return true;
      }
    }

    if (inode->is_attr_valid(options_.attr_timeout)) {
      inode->fill_statbuf(stbuf);
      r = 0;
      return true;
    }

    return false;
  };

  AttrFetchToken fetch_tok;
  {
    std::shared_lock<std::shared_mutex> l(inode->inode_lock);
    if (fill_if_not_need_check()) {
      // cache hit
      return r;
    }
    fetch_tok = VersionedAttrCacheCoordinator::begin_fetch(*inode);
  }

  // P18 (P1-6): Release `inode_lock` across remote HEAD/stat I/O so concurrent
  // readers/statx/writers never stall behind network RTT, then commit via
  // VersionedAttrCacheCoordinator anti-ABA guard.
  struct stat remote_st {};
  CompactEtag remote_etag;
  r = stat_remote(full_path, &remote_st, &remote_etag);
  if (r == 0) {
    InodeType new_type = Inode::mode_to_inode_type(remote_st.st_mode);
    if (inode->type != new_type) {
      LOG_ERROR("inode type changed for ` from ` to `", full_path,
                Inode::inode_type_to_string(inode->type),
                Inode::inode_type_to_string(new_type));
      r = -ENOENT;  // just go through the reverse delete process
    }
  }

  std::unique_lock<std::shared_mutex> wl(inode->inode_lock);
  if (fill_if_not_need_check()) {
    return r;
  }

  if (r < 0) {
    // If a concurrent local mutation raced while stat_remote was in flight,
    // do not clobber or stale-mark the inode with a superseded -ENOENT.
    if (inode->attr_pub_version.load(std::memory_order_acquire) !=
            fetch_tok.pub_version ||
        inode->object_epoch.load(std::memory_order_acquire) !=
            fetch_tok.object_epoch ||
        inode->binding_epoch.load(std::memory_order_acquire) !=
            fetch_tok.binding_epoch) {
      inode->fill_statbuf(stbuf);
      return 0;
    }
    LOG_ERROR(
        "[getattr] fail to stat from cloud. nodeid `, path ` with error `",
        nodeid, full_path, r);
    if (r == -ENOENT) {
      if (inode->is_dir() && options_.allow_rename_dir &&
          options_.allow_mark_dir_stale_recursively &&
          !static_cast<DirInode *>(inode)->is_dir_empty()) {
        if (!acquire_write_path_lock) {
          acquire_write_path_lock = true;
          goto retry_with_write_path_lock;
        }

        mark_inode_stale_if_needed(inode, true);
        LOG_DEBUG("mark inode stale recursively for dir ` `", nodeid,
                  full_path);
      } else {
        mark_inode_stale_if_needed(inode, false);
      }
    }
    return r;
  }

  (void)VersionedAttrCacheCoordinator::global().try_commit(
      *inode, fetch_tok,
      [&]() { apply_remote_stat(inode, &remote_st, remote_etag); });
  inode->fill_statbuf(stbuf);
  return 0;
}

int OssFs::getattr_statx(uint64_t nodeid, struct stat *stbuf, bool dont_sync,
                         struct timespec *btime_out, bool *has_btime_out) {
  if (has_btime_out) *has_btime_out = false;
  if (btime_out) *btime_out = {};

  if (nodeid == mp_inode_->nodeid) {
    std::shared_lock<std::shared_mutex> mprl(mp_inode_->inode_lock);
    mp_inode_->fill_statbuf(stbuf);
    return 0;
  }

  std::string path_for_btime;
  if (dont_sync) {
    auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    if (!ref.inode) return -ESTALE;
    DEFER(return_inode_ref(ref));
    Inode *inode = ref.inode;
    {
      std::shared_lock<std::shared_mutex> l(inode->inode_lock);
      if (inode->is_stale) return -ESTALE;
      inode->fill_statbuf(stbuf);
      if (inode->is_file()) {
        const auto *fi = static_cast<const FileInode *>(inode);
        if (write_mode() == WriteMode::Random && fi->rw_ctx != nullptr &&
            fi->rw_ctx->write_passthrough_active &&
            fi->rw_ctx->staging_fd >= 0) {
          struct stat bst {};
          if (::fstat(fi->rw_ctx->staging_fd, &bst) == 0) {
            stbuf->st_size = bst.st_size;
            stbuf->st_blocks = bst.st_blocks;
            stbuf->st_mtim = bst.st_mtim;
          }
        }
      }
    }
    if (is_cloud_drive_mode() && btime_out && has_btime_out) {
      *has_btime_out = get_obj_store_direct()->try_get_cached_btime(
          ref.inode_path, btime_out);
    }
    return 0;
  }

  int r = getattr(nodeid, stbuf);
  if (r == 0 && is_cloud_drive_mode() && btime_out && has_btime_out) {
    auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    if (ref.inode) {
      path_for_btime = ref.inode_path;
      return_inode_ref(ref);
      *has_btime_out = get_obj_store_direct()->try_get_cached_btime(
          path_for_btime, btime_out);
    }
  }
  return r;
}

// inode's wlock.
// Routes to hdfs_setattr in HDFS mode; OSS only supports mtime and
// truncation to 0.
int OssFs::setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                   struct fuse_file_info *fi, uid_t caller_uid,
                   gid_t caller_gid) {
  if (is_hdfs_mode()) {
    return hdfs_setattr(nodeid, stbuf, to_set, fi, caller_uid, caller_gid);
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  Inode *inode = ref.inode;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale) return -ESTALE;

  // P17 (P0-4): Full FUSE_HANDLE_KILLPRIV_V2 handling in setattr().
  bool kill_suidgid = (to_set & FUSE_SET_ATTR_KILL_SUIDGID) != 0;
#ifdef FUSE_SET_ATTR_KILL_SUID
  if (to_set & FUSE_SET_ATTR_KILL_SUID) kill_suidgid = true;
#endif
#ifdef FUSE_SET_ATTR_KILL_SGID
  if (to_set & FUSE_SET_ATTR_KILL_SGID) kill_suidgid = true;
#endif
  bool mode_changed = false;
  int owner_to_set = 0;
  if (to_set & FUSE_SET_ATTR_MODE) {
    inode->ensure_posix_ext();
    inode->set_mode(Attribute::build_mode(inode->type, stbuf->st_mode & 07777));
    mode_changed = true;
  }
  if (to_set & FUSE_SET_ATTR_UID) {
    inode->ensure_posix_ext();
    inode->set_uid(stbuf->st_uid);
    owner_to_set |= IObjStore::kSetUid;
    if (!inode->is_dir()) kill_suidgid = true;
  }
  if (to_set & FUSE_SET_ATTR_GID) {
    inode->ensure_posix_ext();
    inode->set_gid(stbuf->st_gid);
    owner_to_set |= IObjStore::kSetGid;
    if (!inode->is_dir()) kill_suidgid = true;
  }
  if ((to_set & FUSE_SET_ATTR_SIZE) && !inode->is_dir()) {
    kill_suidgid = true;
  }
  if (kill_suidgid && !inode->is_dir()) {
    if (inode->clear_suid_sgid_bits_locked()) {
      mode_changed = true;
    }
    if (inode->saw_security_capability_xattr.exchange(
            false, std::memory_order_acq_rel)) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr, ref.inode_path,
                                           "security.capability");
      xattr_cache_.invalidate_key(nodeid, "security.capability");
    }
  }
  if (is_cloud_drive_mode() &&
      (inode->is_dir() || !static_cast<FileInode *>(inode)->is_dirty_file())) {
    if (mode_changed) {
      int pr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, set_permission, ref.inode_path, inode->get_mode() & 07777);
      if (pr < 0 && pr != -ENOSYS && pr != -EOPNOTSUPP && pr != -ENOENT) {
        LOG_WARN("setattr set_permission failed for `: `", ref.inode_path, pr);
      }
    }
    if (owner_to_set != 0) {
      int orr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, set_owner, ref.inode_path, inode->get_uid(), inode->get_gid(),
          owner_to_set);
      if (orr < 0 && orr != -ENOSYS && orr != -EOPNOTSUPP && orr != -ENOENT) {
        LOG_WARN("setattr set_owner failed for `: `", ref.inode_path, orr);
      }
    }
  }
  if (to_set & FUSE_SET_ATTR_CTIME) {
    inode->attr_time = time(nullptr);
  }

  const bool set_mtime = (to_set & FUSE_SET_ATTR_MTIME) != 0;
  const bool set_atime = (to_set & FUSE_SET_ATTR_ATIME) != 0;
  if (set_mtime || set_atime) {
    struct timespec new_mtime = inode->attr.mtime;
    struct timespec new_atime = inode->get_atime();
    if (set_mtime) {
      new_mtime = stbuf->st_mtim;
      if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &new_mtime);
      }
    }
    if (set_atime) {
      new_atime = stbuf->st_atim;
      if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &new_atime);
      }
      inode->ensure_posix_ext();
      inode->set_atime(new_atime);
    }
    if (is_cloud_drive_mode()) {
      int64_t mtime_ms =
          set_mtime ? (new_mtime.tv_sec * 1000 + new_mtime.tv_nsec / 1000000)
                    : -1;
      int64_t atime_ms =
          set_atime ? (new_atime.tv_sec * 1000 + new_atime.tv_nsec / 1000000)
                    : 0;
      if (inode->is_dir() || !static_cast<FileInode *>(inode)->is_dirty_file()) {
        int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, ref.inode_path,
                                               mtime_ms, atime_ms);
        if (r < 0 && r != -ENOSYS && r != -ENOTSUP) return r;
      } else if (set_mtime) {
        auto *finode = static_cast<FileInode *>(inode);
        finode->has_pending_mtime = true;
        finode->pending_mtime_ms = mtime_ms;
      }
    }
    if (set_mtime) {
      inode->update_attr(inode->attr.size, new_mtime,
                         set_atime ? new_atime : timespec{});
    } else if (set_atime) {
      inode->attr_time = time(nullptr);
    }
  }
  if (to_set & FUSE_SET_ATTR_SIZE) {
    if (inode->is_dir()) return -EISDIR;

    if (write_mode() == WriteMode::Random) {
      RELEASE_ASSERT(stbuf->st_size >= 0);
      uint64_t new_size = static_cast<uint64_t>(stbuf->st_size);
      auto *finode = static_cast<FileInode *>(inode);
      if (new_size != inode->attr.size ||
          (finode->rw_ctx != nullptr &&
           finode->rw_ctx->write_passthrough_active)) {
        int r = random_write_truncate(finode, ref.inode_path, new_size);
        if (r < 0) return r;
      }
    } else {
      if (stbuf->st_size != 0) {
        LOG_WARN("nodeid ` truncate to non-zero is not supported.", nodeid);
        return -ENOTSUP;
      }

      if (inode->attr.size == 0) goto exit;

      if (static_cast<FileInode *>(inode)->is_dirty_file()) {
        LOG_ERROR("nodeid ` is dirty, cannot be truncated", nodeid);
        return -EBUSY;
      }

      int r = truncate_inode_data(inode, ref.inode_path, 0);
      if (r < 0) return r;
    }
  }

exit:
  // FUSE needs refill stat buffer.
  inode->fill_statbuf(stbuf);
  return 0;
}

int OssFs::hdfs_setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                        struct fuse_file_info *fi, uid_t caller_uid,
                        gid_t caller_gid) {
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  Inode *inode = ref.inode;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale) return -ESTALE;

  // setattr processes multiple flags sequentially. If any operation fails,
  // subsequent operations are skipped but completed operations are NOT rolled
  // back (partial failure). Order matches libfuse's fuse_lib_setattr
  // (lib/fuse.c:2787): chmod -> chown -> truncate -> utimens.

  // P17 (P0-4): Handle FUSE_HANDLE_KILLPRIV_V2 kill-suidgid bits on HDFS too.
  bool hdfs_kill_priv = (to_set & FUSE_SET_ATTR_KILL_SUIDGID) != 0;
#ifdef FUSE_SET_ATTR_KILL_SUID
  if (to_set & FUSE_SET_ATTR_KILL_SUID) hdfs_kill_priv = true;
#endif
#ifdef FUSE_SET_ATTR_KILL_SGID
  if (to_set & FUSE_SET_ATTR_KILL_SGID) hdfs_kill_priv = true;
#endif
  if (hdfs_kill_priv && !inode->is_dir() && !(to_set & FUSE_SET_ATTR_MODE)) {
    if (inode->clear_suid_sgid_bits_locked()) {
      (void)do_hdfs_setattr_mode(nodeid, ref.inode_path, inode->get_mode(),
                                 inode, caller_uid, caller_gid);
    }
    if (inode->saw_security_capability_xattr.exchange(
            false, std::memory_order_acq_rel)) {
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr, ref.inode_path,
                                           "security.capability");
      xattr_cache_.invalidate_key(nodeid, "security.capability");
    }
  }

  // chmod.
  if (to_set & FUSE_SET_ATTR_MODE) {
    int r = do_hdfs_setattr_mode(nodeid, ref.inode_path, stbuf->st_mode, inode,
                                 caller_uid, caller_gid);
    if (r < 0) return r;
  }

  // chown.
  if (to_set & (FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID)) {
    int r = do_hdfs_setattr_uid_gid(nodeid, ref.inode_path, stbuf, to_set,
                                    inode, caller_uid, caller_gid);
    if (r < 0) return r;
  }

  // truncate.
  if (to_set & FUSE_SET_ATTR_SIZE) {
    // Both branches below decide extend versus shrink from the cached size.
    int r = refresh_attr_if_expired(inode, ref.inode_path);
    if (r < 0) return r;

    if (fi && fi->fh) {
      r = do_hdfs_ftruncate(nodeid, inode, ref.inode_path, stbuf->st_size, fi,
                            caller_uid, caller_gid);
    } else {
      r = do_hdfs_setattr_size(nodeid, inode, ref.inode_path, stbuf->st_size,
                               caller_uid, caller_gid);
    }
    if (r < 0) return r;
  }

  // utimensat.
  if (to_set & (FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_MTIME)) {
    int r = do_hdfs_setattr_times(inode, ref.inode_path, stbuf, to_set,
                                  caller_uid, caller_gid);
    if (r < 0) return r;
  }

  // Refresh attributes from backend so the setattr reply carries real values
  // (equivalent to libfuse high-level API's automatic getattr after setattr).
  // If stat fails, propagate the error.
  int stat_ret = PERFORM_BACKGROUND_OBJ_REQUEST(this, stat, ref.inode_path,
                                                stbuf, nullptr);
  if (stat_ret < 0) return stat_ret;

  inode->set_mode(stbuf->st_mode);
  inode->set_uid(stbuf->st_uid);
  inode->set_gid(stbuf->st_gid);
  // The backend cannot see unflushed streaming writes of a dirty open file,
  // so its stat would report a stale (smaller) size. Keep the local size and
  // mtime to avoid shrinking the cached view. In HDFS mode the union slot is
  // hdfs_dirty_count, the number of open writing handles.
  if (!inode->is_dir() &&
      static_cast<FileInode *>(inode)->hdfs_dirty_count > 0) {
    stbuf->st_size = inode->attr.size;
    stbuf->st_mtim = inode->attr.mtime;
  }
  inode->update_attr(stbuf->st_size, stbuf->st_mtim, stbuf->st_atim);
  inode->fill_statbuf(stbuf);
  return 0;
}

int OssFs::do_hdfs_setattr_mode(uint64_t nodeid, std::string_view path,
                                mode_t mode, Inode *inode, uid_t caller_uid,
                                gid_t caller_gid) {
  int r = check_permission(PermOp::Chmod, inode, caller_uid, caller_gid);
  if (r < 0) return r;

  r = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission, path,
                                     mode & kPermMask);
  if (r < 0) {
    LOG_ERROR("Failed to chmod, path: `, mode: 0o`, error: `", path,
              OCT(mode & kPermMask), r);
    return r;
  }

  inode->set_mode((inode->get_mode() & ~kPermMask) | (mode & kPermMask));
  LOG_INFO("chmod success, nodeid: `, path: `, mode: 0o`", nodeid, path,
           OCT(mode & kPermMask));
  return 0;
}

int OssFs::do_hdfs_setattr_uid_gid(uint64_t nodeid, std::string_view path,
                                   const struct stat *stbuf, int to_set,
                                   Inode *inode, uid_t caller_uid,
                                   gid_t caller_gid) {
  int r = check_permission(PermOp::Chown, inode, caller_uid, caller_gid);
  if (r < 0) return r;

  uid_t uid = (to_set & FUSE_SET_ATTR_UID) ? stbuf->st_uid : inode->get_uid();
  gid_t gid = (to_set & FUSE_SET_ATTR_GID) ? stbuf->st_gid : inode->get_gid();

  // Convert FUSE flags to store layer flags.
  int store_to_set = 0;
  if (to_set & FUSE_SET_ATTR_UID) store_to_set |= IObjStore::kSetUid;
  if (to_set & FUSE_SET_ATTR_GID) store_to_set |= IObjStore::kSetGid;

  r = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_owner, path, uid, gid,
                                     store_to_set);
  if (r < 0) {
    LOG_ERROR("Failed to chown, path: `, uid: `, gid: `, error: `", path, uid,
              gid, r);
    return r;
  }

  if (to_set & FUSE_SET_ATTR_UID) inode->set_uid(stbuf->st_uid);
  if (to_set & FUSE_SET_ATTR_GID) inode->set_gid(stbuf->st_gid);
  LOG_INFO("chown success, nodeid: `, path: `, uid: `, gid: `", nodeid, path,
           uid, gid);
  return 0;
}

int OssFs::check_permission(PermOp op, Inode *inode, uid_t uid, gid_t gid) {
  if (!is_hdfs_mode()) return 0;

  struct stat stbuf;
  inode->fill_statbuf(&stbuf);
  resolve_unresolved_uid_gid(&stbuf, uid, gid);
  return PERFORM_BACKGROUND_OBJ_REQUEST(this, check_permission, op, &stbuf, uid,
                                        gid);
}

int OssFs::do_hdfs_setattr_times(Inode *inode, std::string_view path,
                                 const struct stat *stbuf, int to_set,
                                 uid_t caller_uid, gid_t caller_gid) {
  // Save original timestamps for no-op detection.
  struct timespec old_atime = inode->get_atime();
  struct timespec old_mtime = inode->get_mtime();

  // clock_gettime once to ensure both NOW timestamps use the same value.
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);

  // Compute target timestamps.
  struct timespec new_atime = old_atime;
  struct timespec new_mtime = old_mtime;
  if (to_set & FUSE_SET_ATTR_ATIME) {
    new_atime = (to_set & FUSE_SET_ATTR_ATIME_NOW) ? now : stbuf->st_atim;
  }
  if (to_set & FUSE_SET_ATTR_MTIME) {
    new_mtime = (to_set & FUSE_SET_ATTR_MTIME_NOW) ? now : stbuf->st_mtim;
  }

  // Convert to milliseconds first (HDFS only supports ms precision).
  int64_t new_atime_ms = new_atime.tv_sec * 1000 + new_atime.tv_nsec / 1000000;
  int64_t new_mtime_ms = new_mtime.tv_sec * 1000 + new_mtime.tv_nsec / 1000000;
  int64_t old_atime_ms = old_atime.tv_sec * 1000 + old_atime.tv_nsec / 1000000;
  int64_t old_mtime_ms = old_mtime.tv_sec * 1000 + old_mtime.tv_nsec / 1000000;

  // Permission check: non-owner non-root.
  uid_t owner_uid = inode->get_uid();
  if (owner_uid == kReservedUnresolvedUid) owner_uid = caller_uid;
  if (caller_uid != 0 && caller_uid != owner_uid) {
    bool atime_now = (to_set & FUSE_SET_ATTR_ATIME_NOW) != 0;
    bool mtime_now = (to_set & FUSE_SET_ATTR_MTIME_NOW) != 0;
    if (atime_now && mtime_now) {
      int r =
          check_permission(PermOp::Utimensat, inode, caller_uid, caller_gid);
      if (r < 0) return r;
    } else if (new_atime_ms == old_atime_ms && new_mtime_ms == old_mtime_ms) {
      // no-op: timestamps unchanged.
    } else {
      return -EPERM;
    }
  }

  // Only call RPC if milliseconds actually changed.
  if (new_atime_ms != old_atime_ms || new_mtime_ms != old_mtime_ms) {
    int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, path, new_mtime_ms,
                                           new_atime_ms);
    if (r < 0) return r;

    inode->set_atime(new_atime);
    inode->set_mtime(new_mtime);
    LOG_INFO("utimensat success, path: `, atime_ms: `, mtime_ms: `", path,
             new_atime_ms, new_mtime_ms);
  }
  return 0;
}

// Dirty inodes are skipped: their local size is authoritative.
// Requires the inode's wlock.
int OssFs::refresh_attr_if_expired(Inode *inode, std::string_view full_path) {
  if (inode->is_attr_valid(options_.attr_timeout)) {
    return 0;
  }

  struct stat stbuf = {};
  CompactEtag remote_etag;
  int r = stat_remote(full_path, &stbuf, &remote_etag);
  if (r < 0) {
    LOG_ERROR("fail to refresh attr of ` with r `", full_path, r);
    return r;
  }

  // Writing a foreign type into st_mode would leave the inode reporting an
  // inconsistent file kind, as the other refresh sites guard against.
  InodeType new_type = Inode::mode_to_inode_type(stbuf.st_mode);
  if (inode->type != new_type) {
    LOG_ERROR("inode type changed for ` from ` to `", full_path,
              Inode::inode_type_to_string(inode->type),
              Inode::inode_type_to_string(new_type));
    return -ENOENT;
  }

  apply_remote_stat(inode, &stbuf, remote_etag);
  return 0;
}

int OssFs::do_hdfs_setattr_size(uint64_t nodeid, Inode *inode,
                                std::string_view full_path, off_t target_size,
                                uid_t caller_uid, gid_t caller_gid) {
  if (inode->is_dir()) return -EISDIR;

  int r = check_permission(PermOp::Truncate, inode, caller_uid, caller_gid);
  if (r < 0) return r;

  FileInode *file_inode = static_cast<FileInode *>(inode);
  off_t current_size = static_cast<off_t>(inode->attr.size);

  if (target_size == current_size) return 0;

  if (target_size > current_size) {
    RawObjHandle *raw_handle = nullptr;
    int open_ret = PERFORM_BACKGROUND_OBJ_REQUEST(
        this, open_object, full_path, O_WRONLY, (mode_t)0777, &raw_handle);
    if (open_ret < 0) {
      LOG_ERROR("Failed to open for fallocate, nodeid: `, ret: `", nodeid,
                open_ret);
      return open_ret;
    }

    DEFER({
      if (raw_handle) {
        int close_ret = raw_handle->close(full_path);
        if (close_ret < 0) {
          LOG_ERROR("Failed to close raw handle, nodeid: `, r: `", nodeid,
                    close_ret);
        }
        delete raw_handle;
      }
    });

    off_t extend_len = target_size - current_size;
    r = raw_handle->fallocate(full_path, current_size, extend_len);
    if (r < 0) {
      LOG_ERROR("Failed to fallocate, nodeid: `, offset: `, len: `, r: `",
                nodeid, current_size, extend_len, r);
      return r;
    }

    inode->attr.size = target_size;
    clock_gettime(CLOCK_REALTIME, &inode->attr.mtime);
    return 0;
  }

  r = PERFORM_BACKGROUND_OBJ_REQUEST(this, truncate_object, full_path,
                                     target_size);
  if (r < 0) {
    LOG_ERROR("Failed to truncate, nodeid: `, size: `, r: `", nodeid,
              target_size, r);
    return r;
  }

  file_inode->invalidate_data_cache = true;
  file_inode->attr.size = target_size;
  clock_gettime(CLOCK_REALTIME, &inode->attr.mtime);
  LOG_INFO("truncate success, nodeid: `, path: `, target_size: `", nodeid,
           full_path, target_size);
  return 0;
}

HdfsFileHandle *OssFs::as_hdfs_handle(void *fh) {
  RELEASE_ASSERT(is_hdfs_mode());
  return static_cast<HdfsFileHandle *>(fh);
}

int OssFs::do_hdfs_ftruncate(uint64_t nodeid, Inode *inode,
                             std::string_view cur_path, off_t target_size,
                             struct fuse_file_info *fi, uid_t caller_uid,
                             gid_t caller_gid) {
  if (!fi || !fi->fh) {
    LOG_ERROR("ftruncate called without file handle, nodeid: `", nodeid);
    return -EBADF;
  }

  int r = check_permission(PermOp::Ftruncate, inode, caller_uid, caller_gid);
  if (r < 0) return r;

  auto *handle = as_hdfs_handle(reinterpret_cast<void *>(fi->fh));
  r = handle->ftruncate_with_path(cur_path, target_size);
  if (r < 0) return r;

  // size is already updated by handle->ftruncate_with_path().
  // Invalidate caches so next getattr fetches fresh mtime/size from backend.
  auto *file_inode = static_cast<FileInode *>(inode);
  file_inode->invalidate_data_cache = true;
  inode->attr_time = 0;
  LOG_INFO("ftruncate success, nodeid: `, target_size: `", nodeid, target_size);
  return 0;
}

int OssFs::fallocate(uint64_t nodeid, off_t offset, off_t length, void *fh) {
  if (!is_hdfs_mode()) return -ENOTSUP;

  if (length > 0 && offset > std::numeric_limits<off_t>::max() - length) {
    return -EFBIG;
  }
  // POSIX fallocate(2) with length 0 is a no-op.
  if (length == 0) return 0;

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  Inode *inode = ref.inode;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if (inode->is_stale) return -ESTALE;

  // A stale size makes the handle skip a required extension.
  int r = refresh_attr_if_expired(inode, ref.inode_path);
  if (r < 0) return r;

  auto *handle = as_hdfs_handle(fh);
  return handle->fallocate_with_path(ref.inode_path, offset, length);
}

int OssFs::statfs(struct statvfs *stbuf) {
  memset(stbuf, 0, sizeof(struct statvfs));
  if (is_cloud_drive_mode()) {
    int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, statfs, stbuf);
    if (r == 0) return 0;
  }
  stbuf->f_bsize = 0x2000;           // Filesystem block size
  stbuf->f_frsize = stbuf->f_bsize;  // Fragment size

  stbuf->f_blocks =
      kMaxFsSize / stbuf->f_bsize;               // Size of fs in f_frsize units
  stbuf->f_bfree = kMaxFsSize / stbuf->f_bsize;  // Number of free blocks
  stbuf->f_bavail =
      stbuf->f_bfree;  // Number of free blocks for unprivileged users

  stbuf->f_files = kMaxFsInodes;    // Number of inodes
  stbuf->f_ffree = stbuf->f_files;  // Number of free inodes
  stbuf->f_favail =
      stbuf->f_ffree;  // Number of free inodes for unprivileged users

  stbuf->f_namemax = kOssfsMaxFileNameLength;

  return 0;
}

int OssFs::flush_dirty_inodes_for_rename(Inode *src_node,
                                         std::string_view src_path) {
  if (is_hdfs_mode()) return 0;

  const bool random_mode = (write_mode() == WriteMode::Random);
  std::vector<std::pair<FileInode *, std::string>> dirty_inodes;
  if (!src_node->is_dir()) {
    FileInode *src_file_node = static_cast<FileInode *>(src_node);
    const bool has_write_pt =
        random_mode && src_file_node->rw_ctx != nullptr &&
        src_file_node->rw_ctx->write_passthrough_active;
    if (src_file_node->is_dirty_file() || has_write_pt) {
      dirty_inodes.emplace_back(src_file_node, std::string(src_path));
      LOG_INFO("rename for ` which is dirty/write-pt inode", src_path);
    }
  } else {
    auto all_dirty_nodeids = get_dirty_and_write_pt_nodeids();
    std::lock_guard<std::mutex> l(inodes_map_lck_);

    for (auto nodeid : all_dirty_nodeids) {
      auto it = global_inodes_map_.find(nodeid);
      if (it == global_inodes_map_.end()) continue;

      Inode *inode = it->second;
      std::vector<std::string> rel_parts;
      while (inode && inode->nodeid != kMountPointNodeId) {
        if (inode->is_stale) break;
        if (inode == src_node) {
          std::string live_path(src_path);
          for (auto rit = rel_parts.rbegin(); rit != rel_parts.rend(); ++rit) {
            if (!live_path.empty() && live_path.back() != '/') {
              live_path.push_back('/');
            }
            live_path.append(*rit);
          }
          dirty_inodes.emplace_back(static_cast<FileInode *>(it->second),
                                    std::move(live_path));
          break;
        }
        rel_parts.push_back(inode->name);
        inode = inode->parent;
      }
    }
    LOG_INFO("rename for ` found ` dirty/write-pt inodes, total ` tracked",
             src_path, dirty_inodes.size(), all_dirty_nodeids.size());
  }

  // dirty_fh and rw_ctx alias one union slot; the write mode picks the member.
  for (auto &entry : dirty_inodes) {
    FileInode *dinode = entry.first;
    const std::string &live_path = entry.second;
    std::unique_lock<std::shared_mutex> wl(dinode->inode_lock, std::defer_lock);
    if (dinode != src_node) wl.lock();
    if (!random_mode && dinode->dirty_fh) {
      auto file = dinode->dirty_fh;
      int r = file->fdatasync_lock_held();
      if (r < 0) {
        LOG_ERROR("fail to fdatasync dirty file `, with error: `",
                  dinode->nodeid, r);
        return r;
      }
    } else if (random_mode && dinode->rw_ctx &&
               (dinode->is_dirty ||
                dinode->rw_ctx->write_passthrough_active)) {
      if (!live_path.empty() && dinode->rw_ctx->upload_path != live_path) {
        dinode->rw_ctx->upload_path = live_path;
      }
      // Random mode: flush via a transient writer (see random_write_truncate).
      auto writer = create_oss_writer(this, dinode->rw_ctx->upload_path, dinode,
                                      /*flags=*/0);
      int r = writer->open();
      if (r < 0) {
        LOG_ERROR("rename: transient writer open failed, nodeid `, r `",
                  dinode->nodeid, r);
        return r;
      }
      DEFER(writer->close());
      r = writer->flush();
      if (r < 0) {
        LOG_ERROR("rename: transient writer flush failed, nodeid `, r `",
                  dinode->nodeid, r);
        return r;
      }
    }
  }
  return 0;
}

// src_parent's wlock + dst_parent's wlock
// src_file's wlock
int OssFs::rename(uint64_t old_parent, std::string_view old_name,
                  uint64_t new_parent, std::string_view new_name,
                  unsigned int flags) {
  LOG_INFO("rename. from `, ` to `, ` flags `", old_parent, old_name,
           new_parent, new_name, flags);
  if (options_.readonly) return -EROFS;
  if (flags & RENAME_EXCHANGE) return -ENOTSUP;
#ifdef RENAME_WHITEOUT
  if (flags & RENAME_WHITEOUT) return -ENOTSUP;
#endif
  if ((flags & ~static_cast<unsigned int>(RENAME_NOREPLACE)) != 0) {
    return -EINVAL;
  }
  if (new_name.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;

  GET_PARENT_REF2_AND_LOCK_PATH_IF_NEEDED_WITH_RET(old_parent, old_name,
                                                   new_parent, new_name);
  if (old_parent == new_parent) {
    RELEASE_ASSERT(ref.ref1.parent == ref.ref2.parent);
  }

  DirInode *o_parent = ref.ref1.parent;
  DirInode *n_parent = ref.ref2.parent;

  // In case of deadlock, lock the 2 parent locks in the order of nodeid.
  Inode *first_lock_node = o_parent, *sec_lock_node = n_parent;
  if (o_parent->nodeid > n_parent->nodeid) {
    first_lock_node = n_parent;
    sec_lock_node = o_parent;
  }

  std::unique_lock<std::shared_mutex> fwl(first_lock_node->inode_lock);
  std::unique_lock<std::shared_mutex> swl(sec_lock_node->inode_lock,
                                          std::defer_lock);
  if (first_lock_node != sec_lock_node) swl.lock();
  if (first_lock_node->is_stale || sec_lock_node->is_stale) {
    return -ESTALE;
  }

  // check src
  Inode *src_node = o_parent->find_child_node(old_name);
  RELEASE_ASSERT(src_node == ref.ref1.inode);

  std::unique_lock<std::shared_mutex> scwl(src_node->inode_lock);
  if (src_node->is_dir() && !options_.allow_rename_dir) {
    LOG_ERROR("src `, ` is a dir, rename is not supported", old_parent,
              old_name);
    return -ENOTSUP;
  }
  if (src_node->is_stale) return -ESTALE;

  const uint64_t src_dir_nodeid = src_node->is_dir() ? src_node->nodeid : 0;
  int r = do_rename_locked(o_parent, n_parent, src_node, old_name, new_name,
                           new_parent, ref.ref1.parent_path,
                           ref.ref2.parent_path, flags);
  if (r == 0) {
    o_parent->stateless_eof_off.store(-1, std::memory_order_release);
    o_parent->stateless_eof_ms.store(0, std::memory_order_release);
    n_parent->stateless_eof_off.store(-1, std::memory_order_release);
    n_parent->stateless_eof_ms.store(0, std::memory_order_release);
    if (src_dir_nodeid != 0) {
      auto *sdir = static_cast<DirInode *>(src_node);
      sdir->stateless_eof_off.store(-1, std::memory_order_release);
      sdir->stateless_eof_ms.store(0, std::memory_order_release);
    }
  }
  scwl.unlock();
  if (swl.owns_lock()) swl.unlock();
  fwl.unlock();
  if (r == 0) {
    evict_stateless_dir_handle(old_parent);
    if (new_parent != old_parent) evict_stateless_dir_handle(new_parent);
    if (src_dir_nodeid != 0) evict_stateless_dir_handle(src_dir_nodeid);
  }
  return r;
}

// Caller must hold the unique inode_lock of both parents (locked in nodeid
// order) and the unique inode_lock of src_node.
int OssFs::do_rename_locked(DirInode *o_parent, DirInode *n_parent,
                            Inode *src_node, std::string_view old_name,
                            std::string_view new_name, uint64_t new_parent,
                            std::string_view src_parent_path,
                            std::string_view dst_parent_path,
                            unsigned int flags) {
  // check dst
  Inode *dst_node = n_parent->find_child_node(new_name);
  DEFER(if (dst_node) dst_node->inode_lock.unlock());
  if (dst_node) {
    dst_node->inode_lock.lock();
    if (dst_node->is_dir() && !(dst_node->is_stale) &&
        !static_cast<DirInode *>(dst_node)->is_dir_empty()) {
      LOG_ERROR("dst `, ` not empty, rename is not supported", new_parent,
                new_name);
      return -ENOTEMPTY;
    }
    if (!dst_node->is_stale && (flags & RENAME_NOREPLACE)) {
      LOG_ERROR("dst `, ` already exists, rename is not supported", new_parent,
                new_name);
      return -EEXIST;
    }
  }

  std::string src_path(src_parent_path);
  std::string dst_path(dst_parent_path);
  if (src_path.back() != '/') src_path.append("/");
  if (dst_path.back() != '/') dst_path.append("/");
  src_path.append(old_name.data(), old_name.size());
  dst_path.append(new_name.data(), new_name.size());

  // Check if the destination node exists.
  // It's possible we have no local inode created but the dir/file exists
  // remotely.
  bool dst_exists = dst_node && !dst_node->is_stale;
  if (is_hdfs_mode()) {
    // Always probe even with a fresh local inode: other clients may have
    // changed the remote dst behind our back.
    int r = hdfs_probe_rename_dst(src_node, dst_path, flags, &dst_exists);
    if (r < 0) return r;
  } else if (!dst_node && (flags & RENAME_NOREPLACE)) {
    struct stat st;
    int r = stat_remote(dst_path, &st, nullptr);
    if (r == 0) {
      return -EEXIST;
    } else if (r != -ENOENT) {
      LOG_ERROR("fail to stat from cloud, path ` with error `", dst_path, r);
      return r;
    }
    // If we are here, we'll be sure that no dst_path(file or dir) exists on the
    // cloud.
  } else if (src_node->is_dir() || (dst_node && dst_node->is_dir())) {
    bool is_empty = false;
    int r =
        PERFORM_BACKGROUND_OBJ_REQUEST(this, is_dir_empty, dst_path, is_empty);
    if (r != 0) {
      LOG_ERROR("fail to list dir `, with error: `", dst_path, r);
      return r;
    }
    if (!is_empty) {
      LOG_ERROR("dir ` is not empty in cloud, cannot rename", dst_path);
      return -ENOTEMPTY;
    }
  }

  int r = flush_dirty_inodes_for_rename(src_node, src_path);
  if (r < 0) return r;

  bool need_hide = enable_hide_inode() && dst_node && !dst_node->is_stale &&
                   dst_node->is_file() && dst_node->open_ref_cnt > 0;
  // P16-C1 (Lookup-to-Open overwrite retention, kRetainedRead 128-slot cap):
  // When an overwritten file has active kernel lookup_cnt > 0 but open_ref_cnt
  // == 0, copy/preserve it under mount-scoped `.ossfs2-hidden/<mount_id>/` so
  // an in-flight `lookup() -> open(O_RDONLY)` does not fail with -ESTALE.
  bool need_retain_lookup =
      enable_hide_inode() && !need_hide && dst_node && !dst_node->is_stale &&
      dst_node->is_file() && dst_node->open_ref_cnt == 0 &&
      dst_node->lookup_cnt > 0 && is_cloud_drive_mode();
  if (need_hide) {
    r = hide_inode(n_parent, dst_node, dst_parent_path);
    if (r < 0) return r;
  } else if (need_retain_lookup) {
    (void)ensure_hidden_namespace_dir_ready();
    std::string hkey = hidden_ns_.make_hidden_key(
        dst_node->nodeid, hidden_inode_seq_.fetch_add(1));
    (void)unlink_intent_journal_.record_prepare(hkey);
    int hr = rename_file(dst_path, "/" + hkey, /*dst_exists=*/false);
    if (hr == 0) {
      RetainedReadEntry ent;
      ent.nodeid = dst_node->nodeid;
      ent.original_path = dst_path;
      ent.hidden_key = std::move(hkey);
      ent.etag = get_inode_etag(dst_node).to_string();
      ent.size = dst_node->attr.size;
      RetainedReadEntry evicted;
      bool did_evict = false;
      overwrite_retention_.retain(std::move(ent), &evicted, &did_evict);
      if (did_evict && !evicted.hidden_key.empty()) {
        hidden_delete_queue_.enqueue(std::move(evicted.hidden_key));
      }
    } else {
      (void)unlink_intent_journal_.record_commit(hkey);
    }
  }

  if (src_node->is_dir()) {
    r = rename_dir(src_path, dst_path, dst_exists);
  } else {
    r = rename_file(src_path, dst_path, dst_exists && !need_hide);
  }
  if (r < 0) {
    LOG_ERROR("fail to rename from ` to ` on the cloud", src_path, dst_path);
    return r;
  }

  // P16-C1 (AcceptRenameCopyETag): adopt new ETag from Copy+Delete fallback
  // immediately so post-rename reads do not incur spurious 412 invalidations.
  if (!src_node->is_dir()) {
    std::string copied_etag;
    if (rename_copy_etag_handoff_.consume(dst_path, &copied_etag)) {
      static_cast<FileInode *>(src_node)->etag.assign(copied_etag);
    }
  }

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    if (o_parent != n_parent) {
      src_node->parent_nodeid = new_parent;
      src_node->parent = n_parent;
    }

    // Must precede the rename: erase_child_node looks the child up by name.
    o_parent->erase_child_node(old_name, src_node->nodeid);
    src_node->name = new_name;

    // Mark dst as stale and overwrite the dst then.
    if (dst_node && !need_hide) {
      dst_node->is_stale = true;
      n_parent->erase_child_node(new_name, dst_node->nodeid);
    }

    n_parent->add_child_node_directly(src_node);
  }
  o_parent->name_cache.record_remove(old_name);
  n_parent->name_cache.record_add(new_name);

  // Keep RandomWriteContext::upload_path aligned immediately on file rename
  // (including hide_inode() -> ".fuse_hidden...") so write-passthrough flushes
  // never target the pre-rename path.
  if (write_mode() == WriteMode::Random && !src_node->is_dir()) {
    auto *src_file = static_cast<FileInode *>(src_node);
    if (src_file->rw_ctx != nullptr) {
      src_file->rw_ctx->upload_path = dst_path;
    }
  }

  // Suppose a/c is in the negative cache. rename a/b -> a/c.
  // Its inode's attr_time is not updated, so if we don't erase the a/c from
  // the neg cache, it will be possible that the rename just finished, but the
  // inode's attr timeouts, and the following lookup for a/c returns -ENOENT.
  // And this is the same case for the descendants of the dst_dir of
  // rename_dir as well.
  if (negative_cache_) {
    negative_cache_->erase(dst_path);
    if (src_node->is_dir()) {
      negative_cache_->erase_by_prefix(dst_path + "/");
    }
  }

  // Even though src_node's lookup_cnt is not incremented, we do get a new inode
  // for new_parent/n_name now. So we still need to remove it from the staged
  // cache.
  rm_from_staged_cache_if_needed(new_parent, new_name);

  // Invalidate any pooled/active passthrough backing_id for overwritten dst or
  // renamed file so stale backing fds do not survive rename (H12).
  if (dst_node && !need_hide && !dst_node->is_dir()) {
    notify_passthrough_invalidate(dst_node->nodeid);
  }
  if (!src_node->is_dir()) {
    notify_passthrough_invalidate(src_node->nodeid);
  }

  return 0;
}

// Probe the remote dst before rename, in HDFS mode only. jdo_rename reports
// success but silently misbehaves on an existing dst (no-op on a file, moves
// src into a dir), so reject invalid renames (-EEXIST/-ENOTDIR/-EISDIR/
// -ENOTEMPTY) and report the real existence via *dst_exists for the
// pre-delete. This only shrinks, not closes, the race window.
int OssFs::hdfs_probe_rename_dst(Inode *src_node, std::string_view dst_path,
                                 unsigned int flags, bool *dst_exists) {
  struct stat dst_st;
  int r = stat_remote(dst_path, &dst_st, nullptr);
  if (r == -ENOENT) {
    *dst_exists = false;
    return 0;
  }
  if (r < 0) {
    LOG_ERROR("fail to stat from cloud, path ` with error `", dst_path, r);
    return r;
  }

  if (flags & RENAME_NOREPLACE) {
    LOG_ERROR("dst ` already exists, rename is not supported", dst_path);
    return -EEXIST;
  }

  bool dst_is_dir = S_ISDIR(dst_st.st_mode);
  if (src_node->is_dir() && !dst_is_dir) {
    LOG_ERROR("dst ` is a file, cannot rename dir to it", dst_path);
    return -ENOTDIR;
  }
  if (!src_node->is_dir() && dst_is_dir) {
    LOG_ERROR("dst ` is a dir, cannot rename file to it", dst_path);
    return -EISDIR;
  }

  if (dst_is_dir) {
    bool is_empty = false;
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, is_dir_empty, dst_path, is_empty);
    if (r != 0) {
      LOG_ERROR("fail to list dir `, with error: `", dst_path, r);
      return r;
    }
    if (!is_empty) {
      LOG_ERROR("dir ` is not empty in cloud, cannot rename", dst_path);
      return -ENOTEMPTY;
    }
  }

  *dst_exists = true;
  return 0;
}

bool OssFs::ensure_hidden_namespace_dir_ready() {
  if (hidden_ns_dir_ready_.load(std::memory_order_acquire)) return true;
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return false;
  }
  struct iovec empty_iov {
    nullptr, 0
  };
  uint64_t crc = 0;
  std::string root_dir =
      std::string("/") + MountHiddenNamespace::kHiddenRootPrefix + "/";
  int r1 = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object, root_dir,
                                          &empty_iov, 1, &crc, 0700);
  if (r1 < 0 && r1 != -EEXIST) return false;
  std::string mnt_dir = "/" + hidden_ns_.mount_prefix();
  int r2 = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object, mnt_dir, &empty_iov,
                                          1, &crc, 0700);
  if (r2 < 0 && r2 != -EEXIST) return false;
  hidden_ns_dir_ready_.store(true, std::memory_order_release);
  return true;
}

size_t OssFs::drain_hidden_deletes_once() {
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return 0;
  }
  return hidden_delete_queue_.process_due([this](const std::string &key) {
    return PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, key);
  });
}

size_t OssFs::replay_unlink_intent_journal_once() {
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return 0;
  }
  return hidden_delete_queue_.replay_from_journal(
      [this](const std::string &key) {
        return PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, key);
      });
}

// Rename a file to mount-scoped `.ossfs2-hidden/<mount_id>/...` (in CloudDrive
// mode with crash-safe UnlinkIntentJournal PREPARE->COMMIT and zero user-dir
// clutter) or `.fuse_hiddenXXX` under the same parent.
// Caller must hold the unique inode_lock of parent and src_node.
int OssFs::hide_inode(DirInode *parent, Inode *src_node,
                      std::string_view parent_path) {
  RELEASE_ASSERT(!src_node->is_dir());
  RELEASE_ASSERT(src_node->parent == parent);
  RELEASE_ASSERT(src_node->open_ref_cnt > 0);

  if (is_cloud_drive_mode() && ensure_hidden_namespace_dir_ready()) {
    std::string old_name = src_node->name;
    std::string src_path(parent_path);
    if (src_path.empty() || src_path.back() != '/') src_path.push_back('/');
    src_path.append(old_name);

    std::string hkey = hidden_ns_.make_hidden_key(
        src_node->nodeid, hidden_inode_seq_.fetch_add(1));
    std::string dst_path = "/" + hkey;
    int fr = flush_dirty_inodes_for_rename(src_node, src_path);
    if (fr < 0) return fr;
    (void)unlink_intent_journal_.record_prepare(hkey);
    int rr = rename_file(src_path, dst_path, /*dst_exists=*/false);
    if (rr == 0) {
      std::string copied_etag;
      if (rename_copy_etag_handoff_.consume(dst_path, &copied_etag)) {
        static_cast<FileInode *>(src_node)->etag.assign(copied_etag);
      }
      {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        parent->erase_child_node(old_name, src_node->nodeid);
        // Anchor hidden inode to immortal mp_inode_ without inserting into
        // mp_inode_->children so user directories stay empty (rmdir succeeds
        // while unlinked file stays open) and path lookup yields `/<hkey>`.
        src_node->parent = mp_inode_;
        src_node->parent_nodeid = kMountPointNodeId;
        src_node->name = hkey;
      }
      parent->name_cache.record_remove(old_name);
      src_node->is_hidden = true;
      if (write_mode() == WriteMode::Random) {
        auto *fi = static_cast<FileInode *>(src_node);
        if (fi->rw_ctx != nullptr) {
          fi->rw_ctx->upload_path = dst_path;
        }
      }
      notify_passthrough_invalidate(src_node->nodeid);
      LOG_INFO("hide_inode (mount-scoped): ` -> ` (nodeid=`)", src_path,
               dst_path, src_node->nodeid);
      return 0;
    }
    (void)unlink_intent_journal_.record_commit(hkey);
    if (rr != -ENOENT) {
      LOG_WARN("mount-scoped hide_inode failed (` -> `, err=`), falling back",
               src_path, dst_path, rr);
    }
  }

  constexpr int kMaxRetry = 10;
  for (int i = 0; i < kMaxRetry; ++i) {
    char hidden_name[48];
    snprintf(hidden_name, sizeof(hidden_name), ".fuse_hidden%08x%08x%08x",
             (unsigned int)(src_node->nodeid >> 32),
             (unsigned int)(src_node->nodeid & 0xffffffff),
             hidden_inode_seq_.fetch_add(1));
    LOG_INFO("hide_inode. parent: `, name: `, hidden_name: `", parent->nodeid,
             src_node->name, hidden_name);
    int r = do_rename_locked(parent, parent, src_node, src_node->name,
                             hidden_name, parent->nodeid, parent_path,
                             parent_path, RENAME_NOREPLACE);
    if (r == 0) {
      src_node->is_hidden = true;
      return 0;
    }
    if (r != -EEXIST) return r;
    LOG_WARN("hidden name ` already exists under `, retry", hidden_name,
             parent->nodeid);
  }

  LOG_ERROR("fail to hide ` under ` after ` retries", src_node->name,
            parent->nodeid, kMaxRetry);
  return -EBUSY;
}

void OssFs::delete_hidden_inode(FileInode *inode, std::string_view inode_path) {
  DirInode *parent = static_cast<DirInode *>(inode->parent);
  std::unique_lock<std::shared_mutex> pl(parent->inode_lock);
  std::unique_lock<std::shared_mutex> il(inode->inode_lock);

  if (inode->open_ref_cnt != 0) return;

  if (inode_path.empty()) {
    LOG_ERROR("fail to delete hidden object, nodeid: `, empty path",
              inode->nodeid);
    return;
  }

  // Hold the parent lock until the delete lands so a concurrent readdirplus
  // cannot fill the hidden entry with this inode while the object is being
  // deleted, and a rename/create against the hidden name cannot take over
  // the path first.
  int dr = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, inode_path);
  if (dr < 0 && dr != -ENOENT) {
    LOG_ERROR("fail to delete hidden object `, error: `, queuing backoff retry",
              inode_path, dr);
    hidden_delete_queue_.enqueue(std::string(inode_path));
    return;
  }
  (void)unlink_intent_journal_.record_commit(inode_path);

  {
    std::lock_guard<std::mutex> ml(inodes_map_lck_);
    inode->is_stale = true;
  }
  parent->name_cache.record_remove(inode->name);
  LOG_INFO("deleted hidden object `, nodeid: `", inode_path, inode->nodeid);
}

void OssFs::mark_ghost_children_stale(
    DirInode *parent_inode,
    const std::unordered_set<std::string> *present_names) {
  parent_inode->children.for_each([&](Inode *child) {
    // Only files are reaped; a dir's local state may not be fully uploaded.
    if (!child->is_file()) return;
    if (present_names && present_names->count(child->name) > 0) return;

    std::unique_lock<std::shared_mutex> cl(child->inode_lock);
    if (child->is_stale || child->open_ref_cnt != 0) return;
    // A dirty file may not be visible in the remote listing yet.
    if (static_cast<FileInode *>(child)->is_dirty) return;

    LOG_INFO("mark ghost child ` of dir ` stale after remote listing",
             child->name, parent_inode->nodeid);
    {
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      child->is_stale = true;
    }
  });
}

// parent's wlock + inode's wlock (for the whole func)
// No need to delete the inode inside. FUSE kernel will handle it later
// (forget).
int OssFs::unlink(uint64_t parent, std::string_view name, uid_t caller_uid,
                  gid_t caller_gid) {
  LOG_INFO("unlink. parent: `, name `", parent, name);
  if (options_.readonly) return -EROFS;

  GET_PARENT_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent, name);
  DirInode *parent_inode = ref.parent;

  std::unique_lock<std::shared_mutex> pl(parent_inode->inode_lock);
  if (parent_inode->is_stale) return -ESTALE;

  Inode *child = parent_inode->find_child_node(name);
  if (child == nullptr) {
    LOG_ERROR("no child named ` for dir `", name, parent);
    return -ENOENT;
  }

  std::unique_lock<std::shared_mutex> cl(child->inode_lock);
  if (child->is_stale) {
    LOG_ERROR("unlink: stale child ` of `", name, parent);
    return -ESTALE;
  }

  if (is_hdfs_mode()) {
    // HDFS-specific: check permission on the child inode rather than parent
    // directory. HDFS NameNode enforces the real permission on unlink RPC;
    // this pre-check is a fast-path rejection to avoid unnecessary RPCs.
    int r = check_permission(PermOp::Unlink, child, caller_uid, caller_gid);
    if (r < 0) return r;
  }

  if (enable_hide_inode() && child->is_file() && child->open_ref_cnt > 0) {
    return hide_inode(parent_inode, child, ref.parent_path);
  }

  auto full_path = ref.parent_path;
  if (full_path.back() != '/') full_path.append("/");
  full_path.append(name.data(), name.size());

  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, full_path);
  if (r < 0 && r != -ENOENT) {
    LOG_ERROR("fail to delete ` on the cloud", full_path);
    return r;
  }

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    child->is_stale = true;
  }
  parent_inode->name_cache.record_remove(name);
  if (!child->is_dir()) {
    notify_passthrough_invalidate(child->nodeid);
  }

  return 0;
}

std::string OssFs::inspect_node_exact(uint64_t nodeid, uint64_t expected_gen) {
  auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeNone);
  Inode *inode = ref.inode;
  if (!inode) {
    return "{\"found\":false,\"nodeid\":" + std::to_string(nodeid) + "}";
  }
  DEFER(return_inode_ref(ref));

  const uint64_t obj_epoch = inode->object_epoch.load(std::memory_order_acquire);
  const uint64_t bind_epoch =
      inode->binding_epoch.load(std::memory_order_acquire);
  if (expected_gen != 0 && expected_gen != bind_epoch) {
    return "{\"found\":false,\"generation_mismatch\":true,\"nodeid\":" +
           std::to_string(nodeid) + ",\"expected_gen\":" +
           std::to_string(expected_gen) + ",\"actual_gen\":" +
           std::to_string(bind_epoch) + "}";
  }

  const bool stale = inode->is_stale.load(std::memory_order_acquire);
  const bool hidden = inode->is_hidden.load(std::memory_order_acquire);
  const bool xattr_empty =
      inode->xattrs_known_empty.load(std::memory_order_acquire);
  const bool sys_xattr_empty =
      inode->sys_xattrs_known_empty.load(std::memory_order_acquire);

  uint64_t lookup_cnt = 0;
  int open_ref = 0;
  int ref_ctr = 0;
  uint64_t parent_id = 0;
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    lookup_cnt = inode->lookup_cnt;
    open_ref = inode->open_ref_cnt;
    ref_ctr = inode->ref_ctr;
    parent_id = inode->parent_nodeid;
  }

  std::string out = "{\"found\":true,\"nodeid\":" + std::to_string(nodeid);
  out += ",\"type\":\"" + Inode::inode_type_to_string(inode->type) + "\"";
  out += ",\"parent_nodeid\":" + std::to_string(parent_id);
  out += ",\"is_stale\":" + std::string(stale ? "true" : "false");
  out += ",\"is_hidden\":" + std::string(hidden ? "true" : "false");
  out += ",\"object_epoch\":" + std::to_string(obj_epoch);
  out += ",\"binding_epoch\":" + std::to_string(bind_epoch);
  out += ",\"lookup_cnt\":" + std::to_string(lookup_cnt);
  out += ",\"open_ref_cnt\":" + std::to_string(open_ref);
  out += ",\"ref_ctr\":" + std::to_string(ref_ctr);
  out += ",\"xattrs_known_empty\":" + std::string(xattr_empty ? "true" : "false");
  out += ",\"sys_xattrs_known_empty\":" +
         std::string(sys_xattr_empty ? "true" : "false");

  std::shared_lock<std::shared_mutex> rl(inode->inode_lock, std::try_to_lock);
  if (rl.owns_lock()) {
    auto esc = [](std::string_view sv) {
      std::string r;
      r.reserve(sv.size());
      for (char c : sv) {
        if (c == '"' || c == '\\') r.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) r.push_back(c);
      }
      return r;
    };
    out += ",\"lock_contended\":false";
    out += ",\"name\":\"" + esc(inode->name) + "\"";
    out += ",\"size\":" + std::to_string(inode->attr.size);
    out += ",\"mode\":" + std::to_string(static_cast<uint32_t>(inode->get_mode()));
    out += ",\"mtime_sec\":" + std::to_string(inode->attr.mtime.tv_sec);
    if (inode->is_file()) {
      const auto *fi = static_cast<const FileInode *>(inode);
      out += ",\"is_dirty\":" + std::string(fi->is_dirty ? "true" : "false");
      out += ",\"pending_create\":" +
             std::string(fi->pending_create ? "true" : "false");
      out += ",\"etag\":\"" + esc(fi->etag.to_string()) + "\"";
    }
  } else {
    out += ",\"lock_contended\":true";
  }
  out += "}";
  return out;
}

}  // namespace OssFileSystem

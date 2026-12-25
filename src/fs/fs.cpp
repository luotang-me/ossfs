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
#include "common/op_amplification.h"
#include "common/request_cpu_scope.h"
#include "oss/clouddrive/cd_meta_writeback.h"

#include <fcntl.h>
#include <gflags/gflags.h>
#include <linux/falloc.h>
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
#include "common/fsx_ioctl.h"
#include "common/fuse.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/posix_lock_manager.h"
#include "common/utils.h"
#include "disk_cache.h"
#include "error_codes.h"
#include "file.h"
#include "file_hdfs.h"
#include "mem_cache.h"
#include "smart_prefetch.h"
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
      total_create_cnt_(0),
      sub_(std::make_unique<Subsystems>(
          options.attr_timeout == 0
              ? 0ULL
              : std::min<uint64_t>(XAttrCache::kDefaultTtlMs,
                                   options.attr_timeout * 1000ULL))) {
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
    configure_write_buffer_hard_limit();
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
  sub_->hidden_delete_queue_.attach_journal(&sub_->unlink_intent_journal_);
  if (!options_.temp_dir.empty()) {
    std::string wal_path = options_.temp_dir + "/.ossfs2-unlink-intent.wal";
    (void)sub_->unlink_intent_journal_.open(wal_path);
  }
  // P29 (P0-18) + P51 (W08): Bind per-mount SharedPrefetchPool spill callbacks
  // AND register a dynamic multi-mount capacity lease so the shared pool scales
  // with active mounts instead of staying hardcoded at 512 MiB.
  {
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(this);
    const uint64_t lease_bytes =
        (options_.memory_data_cache_size > 0)
            ? options_.memory_data_cache_size
            : SharedPrefetchPool::kDefaultBudgetBytes;
    SharedPrefetchPool::global().register_capacity_lease(mid, lease_bytes);
    if (bg_vcpu_env_.bg_obj_store_env) {
      bg_vcpu_env_.bg_obj_store_env->for_each_obj_store(
          [mid](IObjStore *store) {
            if (store) store->set_prefetch_mount_id(mid);
          });
    }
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
  // P29 (P0-12): Cancel and drain any background idle pre-upload tasks tied
  // to this OssFs instance BEFORE tearing down bg_vcpu_env_ / upload_sem_!
  (void)IdlePreuploadScheduler::global().cancel_and_drain_mount(
      preupload_mount_id_, 5000);
  const uint64_t mount_ptr_id = SharedPrefetchPool::mount_id_for_ptr(this);
  SharedPrefetchPool::global().clear_mount_spill_callbacks(mount_ptr_id);
  SharedPrefetchPool::global().invalidate_mount(mount_ptr_id);
  SharedPrefetchPool::global().unregister_capacity_lease(mount_ptr_id);
  // P30 (P1): Release per-mount SharedStagingQuota slot on OssFs teardown so
  // departed mounts never leak quota accounting or block sibling rebalancing.
  MountInstanceManager::global().shared_quota().leave(
      "rw-" + std::to_string(mount_ptr_id));
  if (!posix_lock_persist_path_.empty() &&
      PosixLockManager::global().persist_path() == posix_lock_persist_path_) {
    PosixLockManager::global().close_persist_file();
  }
  posix_lock_persist_path_.clear();
  if (dir_cursor_store_) {
    dir_cursor_store_->close();
    dir_cursor_store_.reset();
  }
  if (oplog_store_) {
    oplog_store_->close();
    oplog_store_.reset();
  }
  // P47-1: Destroy PersistentNodeIdManager BEFORE GlobalMetaStore since it
  // holds a non-owning pointer to global_meta_store_.
  persistent_nodeid_mgr_.reset();
  if (global_meta_store_) {
    global_meta_store_->close();
    global_meta_store_.reset();
  }
  if (mmap_node_table_) {
    (void)mmap_node_table_->checkpoint();
    mmap_node_table_->close();
    mmap_node_table_.reset();
  }

  if (bg_vcpu_env_.bg_obj_store_env &&
      !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    // P16-C1 / P17 (P0-10) / P23 (P0-6): Only purge retained overwrite / hidden
    // objects remotely when caller FUSE/io_uring requests have cleanly drained;
    // on timed-out/forced shutdown, preserve UnlinkIntentJournal intact so no
    // in-flight reader has its backing object deleted out from under it.
    if (!shutdown_caller_requests_drained_.load(std::memory_order_acquire)) {
      LOG_WARN(
          "umount caller requests did not drain cleanly; skipping remote "
          "hidden-object purge and preserving UnlinkIntentJournal");
    } else {
      for (auto &ent : sub_->overwrite_retention_.drain_all()) {
        std::string hk = std::move(ent.hidden_key);
        if (!hk.empty() && hk[0] != '/') hk.insert(hk.begin(), '/');
        sub_->hidden_delete_queue_.enqueue(std::move(hk));
      }
      bool umount_sweep_timed_out = false;
      sub_->hidden_delete_queue_.sweep_all_on_umount(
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
  }

  if (is_cloud_drive_mode() && bg_vcpu_env_.bg_obj_store_env) {
    PERFORM_BACKGROUND_OBJ_REQUEST(this, flush_background_work, true);
  }

  if (enable_staged_cache()) {
    LOG_INFO("Remained staged inodes number: `", staged_inodes_cache_->size());
  }

  DELETE_VAR(async_task_manager_);
  DELETE_VAR(creds_provider_);
  // P42-8: Wake any queued path-lock waiters cleanly with -ESHUTDOWN on unmount.
  (void)sub_->async_path_lock_.close();
  // P42-5: Release any persistent SharedStagingQuota charge held by this mount.
  {
    const uint64_t rem =
        staging_quota_charged_.exchange(0, std::memory_order_acq_rel);
    if (rem > 0) {
      const std::string mount_qid =
          "rw-" + std::to_string(SharedPrefetchPool::mount_id_for_ptr(this));
      MountInstanceManager::global().shared_quota().release(mount_qid, rem);
    }
  }

  {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    stateless_dh_lru_.clear();
    stateless_dh_index_.clear();
  }

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    LOG_INFO("Remained inodes number: `", global_inodes_map_.size());
    for (auto &it : global_inodes_map_) {
      if (it.second) {
        // P29 (P0-16) + P65 (G63-P0-27): Release per-mount NodeTableBudget::Account.
        uint64_t est = sizeof(FileInode) + it.second->name.size() + 64;
        sub_->node_budget_account_.release_active(1, est);
        delete it.second;
      }
    }
    global_inodes_map_.clear();
  }
  (void)sub_->node_budget_account_.close_and_drain(2000);

#undef JOIN_AND_DELETE_THREAD
#undef DELETE_VAR
}

// ********************* metadata related apis *********************
// parent's rlock + inode's wlock -> release -> parent's wlock + inode's wlock
int OssFs::lookup(uint64_t parent, std::string_view name, uint64_t *nodeid,
                  struct stat *stbuf) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  RequestStageTraceGuard lookup_st(RequestStage38::kInodeLookupCache);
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
    if (parent_inode->is_stale || ref.inode_path.empty()) return -ESTALE;

    std::string full_path(ref.inode_path);
    if (full_path.back() != '/') full_path.append("/");
    full_path.append(name.data(), name.size());

    r = lookup_with_inode_ref(parent_inode, name, full_path, false, nullptr,
                              stbuf);
    if (r != -E_WRITE_PATH_NEEDED) {
      if (r == 0) {
        *nodeid = stbuf->st_ino;
      }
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
  if (r == 0) {
    *nodeid = stbuf->st_ino;
  }
  return r;
}

// parent's wlock (if parent exists) + inode's wlock
int OssFs::forget(uint64_t nodeid, uint64_t nlookup) {
  if (nodeid == kMountPointNodeId) return 0;

  FAULT_INJECTION(FI_Forget_Delay, []() {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  });

  // P33-4 (TosFuse 6d2c96789): Do NOT release overwrite_retention_ here before
  // verifying lookup_cnt dropped to 0! A partial forget(nodeid, 1) when
  // lookup_cnt >= 2 would prematurely destroy the backing hidden S3 object.
  // Cleanup now occurs inside try_invalidate_inode() / staged-cache eviction
  // strictly once lookup_cnt == 0.
  if (!enable_staged_cache()) {
    try_invalidate_inode(nodeid, nlookup, true);
    return 0;
  }
  return forget_and_insert_to_staged_cache(nodeid, nlookup);
}

// inode's rlock -> release -> inode's wlock
int OssFs::getattr(uint64_t nodeid, struct stat *stbuf) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  RequestStageTraceGuard attr_st(RequestStage38::kAttrCacheValidate);
  auto apply_dir_overlay = [&](DirInode *di, const std::string &dir_path,
                               struct stat *out_st) {
    struct timespec ryow_mt {};
    bool ryow_explicit = false;
    if (sub_->parent_meta_coalescer_.peek_ryow_mtime(dir_path, &ryow_mt,
                                                     &ryow_explicit)) {
      out_st->st_mtim = ryow_mt;
      if (!ryow_explicit &&
          VersionedAttrCacheCoordinator::compare_timespec(
              ryow_mt, out_st->st_ctim) > 0) {
        out_st->st_ctim = ryow_mt;
      }
    }
    if (!is_hdfs_mode()) {
      uint64_t tracked = sub_->dir_nlink_tracker_.effective_nlink(dir_path);
      if (di->nlink_tracker_authoritative.load(std::memory_order_acquire) &&
          !sub_->dir_nlink_tracker_.is_parent_uncertain(dir_path)) {
        out_st->st_nlink = static_cast<nlink_t>(tracked);
      } else if (tracked > out_st->st_nlink) {
        out_st->st_nlink = static_cast<nlink_t>(tracked);
      }
    }
  };
  if (nodeid == mp_inode_->nodeid) {
    std::shared_lock<std::shared_mutex> mprl(mp_inode_->inode_lock);
    mp_inode_->fill_statbuf(stbuf);
    apply_dir_overlay(static_cast<DirInode *>(mp_inode_), "/", stbuf);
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
    // G71-P0-01: Must set `r = -EIO; return true;` (returning `-EIO` directly
    // coerced to `true` and left `r == 0` with uninitialized `*stbuf`!).
    if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
      r = -EIO;
      return true;
    }
    if (inode->is_stale) {
      if (inode->has_retained_detached_meta()) {
        *stbuf = inode->retained_meta->st;
        overlay_write_passthrough_stat(inode, stbuf);
        r = 0;
        return true;
      }
      r = -ESTALE;
      return true;
    }

    // While an exclusive write-passthrough handle owns staging_fd, the backing
    // file is the authoritative source of live size/blocks/mtime regardless of
    // whether a prior fsync invalidated attr_time — never fall through to
    // stat_remote() and clobber live local writes with stale cloud metadata.
    if (inode->is_file() && write_mode() == WriteMode::Random) {
      const auto *fi = static_cast<const FileInode *>(inode);
      if (fi->rw_ctx != nullptr && fi->rw_ctx->write_passthrough_active &&
          fi->rw_ctx->staging_fd >= 0) {
        inode->fill_statbuf(stbuf);
        overlay_write_passthrough_stat(inode, stbuf);
        r = 0;
        return true;
      }
    }

    if (inode->is_attr_valid(options_.attr_timeout)) {
      inode->fill_statbuf(stbuf);
      if (inode->is_dir()) {
        apply_dir_overlay(static_cast<DirInode *>(inode), full_path, stbuf);
      }
      r = 0;
      return true;
    }

    return false;
  };

  constexpr int kMaxAttrCommitRetries = 3;
  for (int attempt = 0; attempt <= kMaxAttrCommitRetries; ++attempt) {
    AttrFetchToken fetch_tok;
    {
      std::shared_lock<std::shared_mutex> l(inode->inode_lock);
      if (fill_if_not_need_check()) {
        // cache hit
        return r;
      }
      fetch_tok = VersionedAttrCacheCoordinator::begin_fetch(*inode);
    }

    // P18 (P1-6) + P45-8: Release `inode_lock` across remote HEAD/stat I/O so
    // concurrent readers/statx/writers never stall behind network RTT, then
    // commit via VersionedAttrCacheCoordinator anti-ABA guard with bounded
    // retry on version conflict (and never swallowing non-ENOENT errors).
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

    // G71-P1-11: Helper distinguishing active local writer/pending-meta ownership
    // from completed owner retirement / concurrent clean refresh.
    auto has_active_local_writer = [&](const Inode *ino) -> bool {
      if (!ino->is_file()) return false;
      const auto *fi = static_cast<const FileInode *>(ino);
      if (fi->is_dirty || fi->pending_create || fi->has_pending_meta() ||
          fi->active_writer_cnt > 0) {
        return true;
      }
      if (write_mode() == WriteMode::Random && fi->rw_ctx != nullptr &&
          fi->rw_ctx->write_passthrough_active) {
        return true;
      }
      return false;
    };

    if (r < 0) {
      const bool obj_moved =
          inode->object_epoch.load(std::memory_order_acquire) !=
          fetch_tok.object_epoch;
      const bool bind_moved =
          inode->binding_epoch.load(std::memory_order_acquire) !=
          fetch_tok.binding_epoch;
      const bool version_moved =
          (inode->attr_pub_version.load(std::memory_order_acquire) !=
               fetch_tok.pub_version ||
           obj_moved || bind_moved);
      // Only suppress stale-marking for -ENOENT when a concurrent mutation
      // moved the version during stat_remote(); retry instead of returning
      // stale attrs, and NEVER swallow -EIO/-EACCES/etc.
      if (r == -ENOENT && version_moved) {
        if (attempt < kMaxAttrCommitRetries) {
          wl.unlock();
          AUTO_USLEEP(static_cast<uint64_t>(attempt + 1) * 1000ULL);
          continue;
        }
        if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
          return -EIO;
        }
        if (inode->is_stale) {
          if (inode->has_retained_detached_meta()) {
            *stbuf = inode->retained_meta->st;
            overlay_write_passthrough_stat(inode, stbuf);
            return 0;
          }
          return -ESTALE;
        }
        if (has_active_local_writer(inode) || obj_moved || bind_moved) {
          inode->fill_statbuf(stbuf);
          overlay_write_passthrough_stat(inode, stbuf);
          if (inode->is_dir()) {
            apply_dir_overlay(static_cast<DirInode *>(inode), full_path, stbuf);
          }
          return 0;
        }
        // Only attr_pub_version moved (no local writer, no object/binding
        // replacement): remote object genuinely vanished; fall through to
        // stale handling and return -ENOENT.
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

    const bool committed = VersionedAttrCacheCoordinator::global().try_commit(
        *inode, fetch_tok,
        [&]() { apply_remote_stat(inode, &remote_st, remote_etag); });
    if (!committed) {
      if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
        return -EIO;
      }
      if (inode->is_stale) {
        if (inode->has_retained_detached_meta()) {
          *stbuf = inode->retained_meta->st;
          overlay_write_passthrough_stat(inode, stbuf);
          return 0;
        }
        return -ESTALE;
      }
      if (attempt < kMaxAttrCommitRetries) {
        wl.unlock();
        AUTO_USLEEP(static_cast<uint64_t>(attempt + 1) * 1000ULL);
        continue;
      }
      // G71-P1-11: Distinguish completed owner retirement / clean concurrent
      // refresh vs active local writer contention on retry exhaustion.
      const bool active_writer = has_active_local_writer(inode);
      const bool same_obj_and_binding =
          (inode->object_epoch.load(std::memory_order_acquire) ==
               fetch_tok.object_epoch &&
           inode->binding_epoch.load(std::memory_order_acquire) ==
               fetch_tok.binding_epoch);
      if (!active_writer && same_obj_and_binding) {
        apply_remote_stat(inode, &remote_st, remote_etag);
        inode->attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
      } else if (!active_writer) {
        // Object/binding was updated locally (e.g., writer just retired after
        // flush); keep newer local attrs and force refresh on subsequent stat.
        inode->attr_time = 0;
      }
    }
    inode->fill_statbuf(stbuf);
    overlay_write_passthrough_stat(inode, stbuf);
    if (inode->is_dir()) {
      apply_dir_overlay(static_cast<DirInode *>(inode), full_path, stbuf);
    }
    return 0;
  }
  return r;
}

int OssFs::getattr_statx(uint64_t nodeid, struct stat *stbuf, bool dont_sync,
                         struct timespec *btime_out, bool *has_btime_out) {
  if (has_btime_out) *has_btime_out = false;
  if (btime_out) *btime_out = {};

  auto apply_statx_dir_overlay = [&](DirInode *di, const std::string &dir_path,
                                     struct stat *out_st) {
    struct timespec ryow_mt {};
    bool ryow_explicit = false;
    if (sub_->parent_meta_coalescer_.peek_ryow_mtime(dir_path, &ryow_mt,
                                                     &ryow_explicit)) {
      out_st->st_mtim = ryow_mt;
      if (!ryow_explicit &&
          VersionedAttrCacheCoordinator::compare_timespec(
              ryow_mt, out_st->st_ctim) > 0) {
        out_st->st_ctim = ryow_mt;
      }
    }
    if (!is_hdfs_mode()) {
      uint64_t tracked = sub_->dir_nlink_tracker_.effective_nlink(dir_path);
      if (di->nlink_tracker_authoritative.load(std::memory_order_acquire) &&
          !sub_->dir_nlink_tracker_.is_parent_uncertain(dir_path)) {
        out_st->st_nlink = static_cast<nlink_t>(tracked);
      } else if (tracked > out_st->st_nlink) {
        out_st->st_nlink = static_cast<nlink_t>(tracked);
      }
    }
  };
  if (nodeid == mp_inode_->nodeid) {
    std::shared_lock<std::shared_mutex> mprl(mp_inode_->inode_lock);
    mp_inode_->fill_statbuf(stbuf);
    apply_statx_dir_overlay(static_cast<DirInode *>(mp_inode_), "/", stbuf);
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
      if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
        return -EIO;
      }
      if (inode->is_stale) {
        if (inode->has_retained_detached_meta()) {
          *stbuf = inode->retained_meta->st;
          overlay_write_passthrough_stat(inode, stbuf);
          return 0;
        }
        return -ESTALE;
      }
      inode->fill_statbuf(stbuf);
      overlay_write_passthrough_stat(inode, stbuf);
      if (inode->is_dir()) {
        apply_statx_dir_overlay(static_cast<DirInode *>(inode), ref.inode_path,
                                stbuf);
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

int OssFs::get_dir_state(uint64_t nodeid, struct ::fsx_dir_state_info *out) {
  if (!out) return -EINVAL;
  std::memset(out, 0, sizeof(*out));
  auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeNone);
  if (!ref.inode) return -ENOENT;
  DEFER(return_inode_ref(ref));
  Inode *inode = ref.inode;
  if (!inode->is_dir()) return -ENOTDIR;
  auto *dir_inode = static_cast<DirInode *>(inode);

  std::shared_lock<std::shared_mutex> rl(inode->inode_lock);
  if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  uint64_t lookup_cnt = 0;
  {
    std::lock_guard<std::mutex> ml(inodes_map_lck_);
    lookup_cnt = inode->lookup_cnt;
  }
  const auto nc_snap = dir_inode->name_cache.snapshot();
  size_t alias_cnt = 0;
  {
    std::lock_guard<std::mutex> alk(dir_inode->alias_mu);
    alias_cnt = dir_inode->alias_children.size();
  }
  const uint64_t child_cnt =
      static_cast<uint64_t>(dir_inode->children.size() + alias_cnt);
  const uint64_t cached_entries =
      nc_snap.complete ? std::max<uint64_t>(child_cnt, nc_snap.entry_count)
                       : child_cnt;

  uint32_t flags = FSX_DIR_STATE_FLAG_IS_DIR;
  if (inode->is_stale.load(std::memory_order_acquire)) {
    flags |= FSX_DIR_STATE_FLAG_STALE;
  }
  if (nc_snap.complete || inode->is_attr_valid(options_.attr_timeout)) {
    flags |= FSX_DIR_STATE_FLAG_CACHE_VALID;
  }

  out->version = FSX_DIR_STATE_ABI_VERSION;
  out->flags = flags;
  out->nodeid = inode->nodeid;
  out->lookup_cnt = lookup_cnt;
  out->open_ref_cnt =
      (inode->open_ref_cnt > 0) ? static_cast<uint64_t>(inode->open_ref_cnt) : 0;
  out->cached_entries = cached_entries;
  out->generation = inode->binding_epoch.load(std::memory_order_acquire);
  return 0;
}

// inode's wlock.
// Routes to hdfs_setattr in HDFS mode; OSS only supports mtime and
// truncation to 0.
int OssFs::setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                   struct fuse_file_info *fi, uid_t caller_uid,
                   gid_t caller_gid) {
  if (options_.readonly) return -EROFS;
  if (is_hdfs_mode()) {
    return hdfs_setattr(nodeid, stbuf, to_set, fi, caller_uid, caller_gid);
  }

  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  Inode *inode = ref.inode;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  // P45-1: Coordinate truncate with in-flight off-wlock flush_unlocked_upload()
  // without holding inode_lock across flush_cv wait.
  if ((to_set & FUSE_SET_ATTR_SIZE) && inode->is_file() &&
      write_mode() == WriteMode::Random) {
    auto *finode = static_cast<FileInode *>(inode);
    while (unlikely(finode->flush_in_progress_atomic.load(
               std::memory_order_acquire))) {
      l.unlock();
      finode->wait_flush_idle_unlocked();
      l.lock();
    }
  }
  // P49 (P0-A05 + P0-A06): Normalize POSIX setattr flags before mutating either
  // detached or live inodes: strip UINT_MAX sentinel UID/GID (chown(-1)),
  // honor UTIME_OMIT/UTIME_NOW and standalone FUSE_SET_ATTR_*_NOW flags, and
  // enforce 0 <= st_size <= OFF_MAX - 511 without RELEASE_ASSERT crashes.
  if ((to_set & FUSE_SET_ATTR_UID) &&
      stbuf->st_uid == static_cast<uid_t>(-1)) {
    to_set &= ~FUSE_SET_ATTR_UID;
  }
  if ((to_set & FUSE_SET_ATTR_GID) &&
      stbuf->st_gid == static_cast<gid_t>(-1)) {
    to_set &= ~FUSE_SET_ATTR_GID;
  }
  if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
    to_set |= FUSE_SET_ATTR_ATIME;
  } else if (to_set & FUSE_SET_ATTR_ATIME) {
    if (stbuf->st_atim.tv_nsec == UTIME_OMIT) {
      to_set &= ~FUSE_SET_ATTR_ATIME;
    } else if (stbuf->st_atim.tv_nsec == UTIME_NOW) {
      to_set |= FUSE_SET_ATTR_ATIME_NOW;
    }
  }
  if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
    to_set |= FUSE_SET_ATTR_MTIME;
  } else if (to_set & FUSE_SET_ATTR_MTIME) {
    if (stbuf->st_mtim.tv_nsec == UTIME_OMIT) {
      to_set &= ~FUSE_SET_ATTR_MTIME;
    } else if (stbuf->st_mtim.tv_nsec == UTIME_NOW) {
      to_set |= FUSE_SET_ATTR_MTIME_NOW;
    }
  }
  constexpr uint64_t kMaxSupportedFileSize =
      static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - 511ULL;

  if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (inode->is_stale) {
    // P20 (P0-10): Detached open-unlinked inodes retain full POSIX metadata so
    // fchmod/fchown/futimens/ftruncate on an open fd succeed cleanly until close.
    if (!inode->has_retained_detached_meta()) return -ESTALE;
    auto &rst = inode->retained_meta->st;
    bool kill_priv = (to_set & FUSE_SET_ATTR_KILL_SUIDGID) != 0;
#ifdef FUSE_SET_ATTR_KILL_SUID
    if (to_set & FUSE_SET_ATTR_KILL_SUID) kill_priv = true;
#endif
#ifdef FUSE_SET_ATTR_KILL_SGID
    if (to_set & FUSE_SET_ATTR_KILL_SGID) kill_priv = true;
#endif
    if (to_set & FUSE_SET_ATTR_SIZE) {
      if (S_ISDIR(rst.st_mode)) return -EISDIR;
      if (stbuf->st_size < 0) return -EINVAL;
      if (static_cast<uint64_t>(stbuf->st_size) > kMaxSupportedFileSize) {
        return -EFBIG;
      }
    }
    if (to_set & FUSE_SET_ATTR_MODE) {
      rst.st_mode = (rst.st_mode & S_IFMT) | (stbuf->st_mode & 07777);
    }
    if (to_set & FUSE_SET_ATTR_UID) {
      rst.st_uid = stbuf->st_uid;
      if (!S_ISDIR(rst.st_mode)) kill_priv = true;
    }
    if (to_set & FUSE_SET_ATTR_GID) {
      rst.st_gid = stbuf->st_gid;
      if (!S_ISDIR(rst.st_mode)) kill_priv = true;
    }
    if (to_set & FUSE_SET_ATTR_SIZE) {
      if (inode->is_file()) {
        auto *dfi = static_cast<FileInode *>(inode);
        if (write_mode() == WriteMode::Random && dfi->rw_ctx != nullptr &&
            dfi->rw_ctx->staging_fd >= 0) {
          // P37-1: Drain & cancel preupload_session before mutating detached staging_fd.
          if (!dfi->rw_ctx->reset_preupload_session(30000)) {
            return -EBUSY;
          }
          if (::ftruncate(dfi->rw_ctx->staging_fd, stbuf->st_size) < 0) {
            return -errno;
          }
          dfi->rw_ctx->chunks.erase_above_chunk(
              static_cast<uint64_t>(stbuf->st_size));
          dfi->rw_ctx->remote_size = std::min<uint64_t>(
              dfi->rw_ctx->remote_size, static_cast<uint64_t>(stbuf->st_size));
        } else if (dfi->cache) {
          // P64 (G63-P0-20): On detached ftruncate without an active rw_ctx,
          // invalidate cached pages and truncate backing hidden object if
          // present so reads never observe stale pre-truncate bytes!
          CacheKey ck{dfi->promoted_hidden_path.empty()
                          ? dfi->name
                          : dfi->promoted_hidden_path,
                      &dfi->etag, dfi->attr.mtime,
                      static_cast<size_t>(dfi->attr.size)};
          dfi->cache->drop(ck);
          if (!dfi->promoted_hidden_path.empty()) {
            (void)PERFORM_BACKGROUND_OBJ_REQUEST(
                this, truncate_object, dfi->promoted_hidden_path,
                static_cast<size_t>(stbuf->st_size));
          }
        }
        dfi->set_size(static_cast<uint64_t>(stbuf->st_size));
      }
      rst.st_size = stbuf->st_size;
      rst.st_blocks = static_cast<blkcnt_t>(
          (static_cast<uint64_t>(rst.st_size) + 511ULL) >> 9);
      kill_priv = true;
    }
    if (kill_priv && !S_ISDIR(rst.st_mode)) {
      mode_t kill_bits = S_ISUID;
      if ((rst.st_mode & S_ISGID) && (rst.st_mode & S_IXGRP)) {
        kill_bits |= S_ISGID;
      }
      rst.st_mode &= ~kill_bits;
      // P60 (N-P1-15): Clear security.capability on detached fchown/ftruncate too.
      inode->retained_meta->xattrs.erase("security.capability");
    }
    if (to_set & FUSE_SET_ATTR_ATIME) {
      if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &rst.st_atim);
      } else {
        rst.st_atim = stbuf->st_atim;
      }
    }
    if (to_set & FUSE_SET_ATTR_MTIME) {
      if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &rst.st_mtim);
      } else {
        rst.st_mtim = stbuf->st_mtim;
      }
    }
    // G71-P2-14: Only advance st_ctim on detached setattr when an attribute
    // field was actually requested to change (to_set != 0).
    if (to_set != 0) {
      clock_gettime(CLOCK_REALTIME, &rst.st_ctim);
    }
    *stbuf = rst;
    return 0;
  }

  // P17 (P0-4): Full FUSE_HANDLE_KILLPRIV_V2 handling in setattr().
  bool kill_suidgid = (to_set & FUSE_SET_ATTR_KILL_SUIDGID) != 0;
#ifdef FUSE_SET_ATTR_KILL_SUID
  if (to_set & FUSE_SET_ATTR_KILL_SUID) kill_suidgid = true;
#endif
#ifdef FUSE_SET_ATTR_KILL_SGID
  if (to_set & FUSE_SET_ATTR_KILL_SGID) kill_suidgid = true;
#endif
  // P49 (P0-A05 + P1-04): Validate FUSE_SET_ATTR_SIZE preconditions (including
  // directory -> -EISDIR, negative -> -EINVAL, > OFF_MAX-511 -> -EFBIG) BEFORE
  // root-node EOPNOTSUPP or any metadata mutation.
  if (to_set & FUSE_SET_ATTR_SIZE) {
    if (inode->is_dir()) return -EISDIR;
    if (stbuf->st_size < 0) return -EINVAL;
    if (static_cast<uint64_t>(stbuf->st_size) > kMaxSupportedFileSize) {
      return -EFBIG;
    }
    if (write_mode() != WriteMode::Random) {
      if (stbuf->st_size != 0) {
        LOG_WARN("nodeid ` truncate to non-zero is not supported.", nodeid);
        return -ENOTSUP;
      }
      if (inode->attr.size != 0 &&
          static_cast<FileInode *>(inode)->is_dirty_file()) {
        LOG_ERROR("nodeid ` is dirty, cannot be truncated", nodeid);
        return -EBUSY;
      }
    }
  }
  // P26 (P0-15) + P60 (N-P1-11): Reject non-size setattr mutations on unprefixed
  // full-bucket CloudDrive S3 root `/`, while allowing prefix-mounted root
  // `<prefix>/` to persist POSIX mode/owner/times onto the prefix marker object.
  const bool is_prefixed_cd_root =
      (nodeid == kMountPointNodeId && is_cloud_drive_mode() &&
       bg_vcpu_env_.bg_obj_store_env &&
       !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty() &&
       get_obj_store_direct()->has_bucket_prefix());
  if (nodeid == kMountPointNodeId && is_cloud_drive_mode() &&
      !is_prefixed_cd_root &&
      (to_set & (FUSE_SET_ATTR_MODE | FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID |
                 FUSE_SET_ATTR_MTIME | FUSE_SET_ATTR_ATIME |
                 FUSE_SET_ATTR_MTIME_NOW | FUSE_SET_ATTR_ATIME_NOW)) != 0) {
    return -EOPNOTSUPP;
  }

  // P29 (P0-6): Snapshot mutable inode attributes BEFORE applying local edits
  // so any failed remote set_permission/set_owner/set_times RPC rolls back
  // cleanly without leaving phantom RAM-only mutations behind!
  const bool had_posix_ext = (inode->posix_ext != nullptr);
  const mode_t orig_mode = inode->get_mode();
  const uid_t orig_uid = inode->get_uid();
  const gid_t orig_gid = inode->get_gid();
  const struct timespec orig_atime = inode->get_atime();
  const struct timespec orig_mtime = inode->attr.mtime;
  const struct timespec orig_ctime = inode->get_ctime();
  auto rollback_attrs = [&]() {
    if (had_posix_ext && inode->posix_ext) {
      inode->set_mode(orig_mode);
      inode->set_uid(orig_uid);
      inode->set_gid(orig_gid);
      inode->set_atime(orig_atime);
      inode->set_ctime(orig_ctime);
    } else if (!had_posix_ext) {
      inode->posix_ext.reset();
    }
    inode->attr.mtime = orig_mtime;
    // P52 (P1-07): Invalidate attr_time on failed setattr rollback so next
    // getattr re-synchronizes fresh remote state instead of serving stale cache.
    inode->attr_time = 0;
  };

  bool mode_changed = false;
  int owner_to_set = 0;
  if (to_set & FUSE_SET_ATTR_MODE) {
    // P33-3: Preserve special file type bits (S_IFIFO/S_IFSOCK/S_IFCHR/S_IFBLK)
    // stored in inode->get_mode() when chmod updates permission bits; clobbering
    // S_IFMT to S_IFREG causes the Linux FUSE kernel to reject SETATTR with -EIO!
    const mode_t existing_ft = inode->get_mode() & S_IFMT;
    inode->ensure_posix_ext();
    const mode_t new_mode =
        (existing_ft != 0)
            ? (existing_ft | (stbuf->st_mode & 07777))
            : Attribute::build_mode(inode->type, stbuf->st_mode & 07777);
    inode->set_mode(new_mode);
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
  bool need_clear_sec_cap = false;
  if (kill_suidgid && !inode->is_dir()) {
    if (inode->clear_suid_sgid_bits_locked()) {
      mode_changed = true;
    }
    if (inode->saw_security_capability_xattr.load(std::memory_order_acquire)) {
      need_clear_sec_cap = true;
    }
  }
  // P29 (P0-6) + P45-10: Unflushed `pending_create` / dirty / pending-meta
  // files defer mode/owner/mtime updates in order so prior deferred metadata
  // is never bypassed or reordered.
  bool defer_remote_meta =
      !inode->is_dir() &&
      (static_cast<FileInode *>(inode)->is_dirty_file() ||
       static_cast<FileInode *>(inode)->pending_create ||
       static_cast<FileInode *>(inode)->has_pending_meta());

  bool set_mtime = (to_set & FUSE_SET_ATTR_MTIME) != 0;
  const bool set_atime = (to_set & FUSE_SET_ATTR_ATIME) != 0;
  struct timespec new_mtime = inode->attr.mtime;
  struct timespec new_atime = inode->get_atime();
  int64_t mtime_ms = -1;
  int64_t atime_ms = 0;
  if (set_mtime || set_atime) {
    if (set_mtime) {
      new_mtime = stbuf->st_mtim;
      if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &new_mtime);
      }
      mtime_ms = new_mtime.tv_sec * 1000 + new_mtime.tv_nsec / 1000000;
    }
    if (set_atime) {
      new_atime = stbuf->st_atim;
      if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &new_atime);
      }
      atime_ms = new_atime.tv_sec * 1000 + new_atime.tv_nsec / 1000000;
      inode->ensure_posix_ext();
      inode->set_atime(new_atime);
    }
  }

  // P41-11: Execute FUSE_SET_ATTR_SIZE data truncation BEFORE persisting remote
  // mode/owner/times so a truncate failure never leaves remote metadata half-
  // mutated and an explicit FUSE_SET_ATTR_MTIME always wins over truncate's
  // auto CLOCK_REALTIME mtime! Also update mtime/ctime on same-size truncate
  // per POSIX truncate(2).
  bool did_truncate_size = false;
  if (to_set & FUSE_SET_ATTR_SIZE) {
    if (write_mode() == WriteMode::Random) {
      uint64_t new_size = static_cast<uint64_t>(stbuf->st_size);
      auto *finode = static_cast<FileInode *>(inode);
      if (new_size != inode->attr.size ||
          (finode->rw_ctx != nullptr &&
           finode->rw_ctx->write_passthrough_active)) {
        int r = random_write_truncate(finode, ref.inode_path, new_size);
        if (r < 0) {
          rollback_attrs();
          return r;
        }
        did_truncate_size = true;
      } else {
        // POSIX truncate(2): same-size truncate still updates mtime & ctime.
        did_truncate_size = true;
        if (!set_mtime) {
          struct timespec now {};
          clock_gettime(CLOCK_REALTIME, &now);
          inode->set_mtime(now);
          if (is_cloud_drive_mode()) {
            new_mtime = now;
            set_mtime = true;
            mtime_ms = now.tv_sec * 1000 + now.tv_nsec / 1000000;
            // G71-P2-14: For writable/dirty open files, defer same-size
            // ftruncate mtime via pending_meta instead of forcing a synchronous
            // remote set_times (CopyObject REPLACE) RPC.
            if (finode->active_writer_cnt > 0 || finode->is_dirty_file() ||
                finode->pending_create || finode->has_pending_meta() ||
                finode->rw_ctx != nullptr) {
              defer_remote_meta = true;
            }
          }
        }
        inode->touch_ctime();
      }
      // Refresh defer_remote_meta after random_write_truncate (which may have
      // dirtied the file in staging).
      if (is_cloud_drive_mode() && inode->is_file()) {
        auto *dfi = static_cast<FileInode *>(inode);
        if (dfi->pending_create || dfi->is_dirty_file() ||
            dfi->has_pending_meta()) {
          defer_remote_meta = true;
        }
      }
    } else {
      if (inode->attr.size != 0) {
        int r = truncate_inode_data(inode, ref.inode_path, 0);
        if (r < 0) {
          rollback_attrs();
          return r;
        }
        did_truncate_size = true;
      } else {
        did_truncate_size = true;
        if (!set_mtime) {
          struct timespec now {};
          clock_gettime(CLOCK_REALTIME, &now);
          inode->set_mtime(now);
        }
        inode->touch_ctime();
      }
    }
  }

  if (is_cloud_drive_mode()) {
    if (!defer_remote_meta) {
      const int meta_domains = (mode_changed ? 1 : 0) +
                               (owner_to_set != 0 ? 1 : 0) +
                               ((set_mtime || set_atime) ? 1 : 0) +
                               (need_clear_sec_cap ? 1 : 0);
      bool batched_ok = false;
      if (meta_domains >= 2) {
        IObjStore::BatchMetaUpdate bupd;
        if (mode_changed) {
          bupd.has_mode = true;
          bupd.mode = inode->get_mode() & 07777;
        }
        if (owner_to_set != 0) {
          bupd.has_owner = true;
          bupd.uid = inode->get_uid();
          bupd.gid = inode->get_gid();
          bupd.owner_flags = owner_to_set;
        }
        if (set_mtime || set_atime) {
          bupd.has_times = true;
          bupd.mtime_ms = mtime_ms;
          bupd.atime_ms = atime_ms;
        }
        if (need_clear_sec_cap) {
          bupd.xattr_removes.push_back("security.capability");
        }
        int br = PERFORM_BACKGROUND_OBJ_REQUEST(this, batch_set_meta,
                                                ref.inode_path, bupd);
        if (br == 0) {
          batched_ok = true;
          if (need_clear_sec_cap) {
            inode->saw_security_capability_xattr.store(
                false, std::memory_order_release);
            sub_->xattr_cache_.invalidate_key(nodeid, "security.capability");
            need_clear_sec_cap = false;
          }
        } else if (br != -ENOSYS && br != -ENOTSUP && br != -EOPNOTSUPP) {
          // P37-11: Propagate -ENOENT too rather than silently returning 0 on a
          // remotely deleted file.
          LOG_WARN("setattr batch_set_meta failed for `: `", ref.inode_path, br);
          rollback_attrs();
          return br;
        }
      }
      if (!batched_ok) {
        if (mode_changed) {
          int pr = PERFORM_BACKGROUND_OBJ_REQUEST(
              this, set_permission, ref.inode_path, inode->get_mode() & 07777);
          if (pr < 0 && pr != -ENOSYS && pr != -ENOTSUP && pr != -EOPNOTSUPP) {
            LOG_WARN("setattr set_permission failed for `: `", ref.inode_path,
                     pr);
            rollback_attrs();
            return pr;
          }
        }
        if (owner_to_set != 0) {
          int orr = PERFORM_BACKGROUND_OBJ_REQUEST(
              this, set_owner, ref.inode_path, inode->get_uid(),
              inode->get_gid(), owner_to_set);
          if (orr < 0 && orr != -ENOSYS && orr != -ENOTSUP &&
              orr != -EOPNOTSUPP) {
            LOG_WARN("setattr set_owner failed for `: `", ref.inode_path, orr);
            rollback_attrs();
            return orr;
          }
        }
        if (set_mtime || set_atime) {
          int tr = PERFORM_BACKGROUND_OBJ_REQUEST(
              this, set_times, ref.inode_path, mtime_ms, atime_ms);
          if (tr < 0 && tr != -ENOSYS && tr != -ENOTSUP && tr != -EOPNOTSUPP) {
            rollback_attrs();
            return tr;
          }
        }
        if (need_clear_sec_cap) {
          // P37-11: Remove security.capability AFTER primary setattr succeeds.
          inode->saw_security_capability_xattr.store(false,
                                                     std::memory_order_release);
          (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr,
                                               ref.inode_path,
                                               "security.capability");
          sub_->xattr_cache_.invalidate_key(nodeid, "security.capability");
          need_clear_sec_cap = false;
        }
      }
    } else {
      // P23 (P0-8) + P37-2: Record deferred chmod/chown/mtime/atime/cap-clear on
      // dirty/pending_create files so writer flush() persists POSIX metadata
      // onto S3 right after upload!
      auto *dfi = static_cast<FileInode *>(inode);
      if (mode_changed) dfi->has_pending_mode = true;
      if (owner_to_set != 0) {
        dfi->has_pending_owner = true;
        dfi->pending_owner_flags |= owner_to_set;
      }
      if (set_mtime) {
        dfi->has_pending_mtime = true;
        dfi->pending_mtime_ms = mtime_ms;
        dfi->pending_mtime_ts = new_mtime;
      }
      if (set_atime) {
        dfi->has_pending_atime = true;
        dfi->pending_atime_ms = atime_ms;
        dfi->pending_atime_ts = new_atime;
      }
      if (need_clear_sec_cap) {
        dfi->saw_security_capability_xattr.store(false,
                                                 std::memory_order_release);
        dfi->pending_xattr_ops.push_back(FileInode::PendingXattrOp{
            "security.capability", {}, 0, /*is_remove=*/true});
        sub_->xattr_cache_.invalidate_key(nodeid, "security.capability");
        need_clear_sec_cap = false;
      }
      if (dfi->has_pending_meta()) {
        add_dirty_nodeid(nodeid);
      }
    }
  } else if (need_clear_sec_cap) {
    inode->saw_security_capability_xattr.store(false,
                                               std::memory_order_release);
    (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, remove_xattr, ref.inode_path,
                                         "security.capability");
    sub_->xattr_cache_.invalidate_key(nodeid, "security.capability");
    need_clear_sec_cap = false;
  }
  if (inode->is_dir() && (set_mtime || set_atime)) {
    // P37-8 / P38-5: Explicit utimensat() on a directory supersedes any
    // earlier coalesced child-mutation mtime in OssFs::parent_meta_coalescer_.
    sub_->parent_meta_coalescer_.record_explicit_utimens(
        ref.inode_path, set_mtime ? new_mtime : inode->attr.mtime);
  }
  if (to_set & FUSE_SET_ATTR_CTIME) {
    inode->touch_ctime();
    inode->attr_time = time(nullptr);
  } else if (mode_changed || owner_to_set != 0 || did_truncate_size ||
             set_mtime || set_atime) {
    // P49 (P0-A06): POSIX utimensat(2) must advance st_ctime on mtime/atime updates.
    inode->touch_ctime();
  }
  if (set_mtime) {
    inode->update_attr(inode->attr.size, new_mtime,
                       set_atime ? new_atime : timespec{});
  } else if (set_atime || mode_changed || owner_to_set != 0 ||
             did_truncate_size) {
    inode->attr_time = time(nullptr);
  }

  // FUSE needs refill stat buffer.
  inode->fill_statbuf(stbuf);
  persist_mmap_inode(inode);
  return 0;
}

int OssFs::hdfs_setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                        struct fuse_file_info *fi, uid_t caller_uid,
                        gid_t caller_gid) {
  if (options_.readonly) return -EROFS;
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(nodeid);
  Inode *inode = ref.inode;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  if ((to_set & FUSE_SET_ATTR_UID) &&
      stbuf->st_uid == static_cast<uid_t>(-1)) {
    to_set &= ~FUSE_SET_ATTR_UID;
  }
  if ((to_set & FUSE_SET_ATTR_GID) &&
      stbuf->st_gid == static_cast<gid_t>(-1)) {
    to_set &= ~FUSE_SET_ATTR_GID;
  }
  if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
    to_set |= FUSE_SET_ATTR_ATIME;
  } else if (to_set & FUSE_SET_ATTR_ATIME) {
    if (stbuf->st_atim.tv_nsec == UTIME_OMIT) {
      to_set &= ~FUSE_SET_ATTR_ATIME;
    } else if (stbuf->st_atim.tv_nsec == UTIME_NOW) {
      to_set |= FUSE_SET_ATTR_ATIME_NOW;
    }
  }
  if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
    to_set |= FUSE_SET_ATTR_MTIME;
  } else if (to_set & FUSE_SET_ATTR_MTIME) {
    if (stbuf->st_mtim.tv_nsec == UTIME_OMIT) {
      to_set &= ~FUSE_SET_ATTR_MTIME;
    } else if (stbuf->st_mtim.tv_nsec == UTIME_NOW) {
      to_set |= FUSE_SET_ATTR_MTIME_NOW;
    }
  }
  constexpr uint64_t kHdfsMaxSupportedFileSize =
      static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - 511ULL;
  if (inode->uncertain_unlink.load(std::memory_order_acquire)) {
    return -EIO;
  }
  if (inode->is_stale) {
    // P20 (P0-10): Detached open-unlinked inodes retain full POSIX metadata so
    // fchmod/fchown/futimens/ftruncate on an open fd succeed cleanly until close.
    if (!inode->has_retained_detached_meta()) return -ESTALE;
    auto &rst = inode->retained_meta->st;
    bool kill_priv = (to_set & FUSE_SET_ATTR_KILL_SUIDGID) != 0;
#ifdef FUSE_SET_ATTR_KILL_SUID
    if (to_set & FUSE_SET_ATTR_KILL_SUID) kill_priv = true;
#endif
#ifdef FUSE_SET_ATTR_KILL_SGID
    if (to_set & FUSE_SET_ATTR_KILL_SGID) kill_priv = true;
#endif
    if (to_set & FUSE_SET_ATTR_SIZE) {
      if (S_ISDIR(rst.st_mode)) return -EISDIR;
      if (stbuf->st_size < 0) return -EINVAL;
      if (static_cast<uint64_t>(stbuf->st_size) > kHdfsMaxSupportedFileSize) {
        return -EFBIG;
      }
    }
    if (to_set & FUSE_SET_ATTR_MODE) {
      rst.st_mode = (rst.st_mode & S_IFMT) | (stbuf->st_mode & 07777);
    }
    if (to_set & FUSE_SET_ATTR_UID) {
      rst.st_uid = stbuf->st_uid;
      if (!S_ISDIR(rst.st_mode)) kill_priv = true;
    }
    if (to_set & FUSE_SET_ATTR_GID) {
      rst.st_gid = stbuf->st_gid;
      if (!S_ISDIR(rst.st_mode)) kill_priv = true;
    }
    if (to_set & FUSE_SET_ATTR_SIZE) {
      if (inode->is_file()) {
        auto *dfi = static_cast<FileInode *>(inode);
        if (write_mode() == WriteMode::Random && dfi->rw_ctx != nullptr &&
            dfi->rw_ctx->staging_fd >= 0) {
          // P37-1: Drain & cancel preupload_session before mutating detached staging_fd.
          if (!dfi->rw_ctx->reset_preupload_session(30000)) {
            return -EBUSY;
          }
          if (::ftruncate(dfi->rw_ctx->staging_fd, stbuf->st_size) < 0) {
            return -errno;
          }
          dfi->rw_ctx->chunks.erase_above_chunk(
              static_cast<uint64_t>(stbuf->st_size));
          dfi->rw_ctx->remote_size = std::min<uint64_t>(
              dfi->rw_ctx->remote_size, static_cast<uint64_t>(stbuf->st_size));
        } else if (dfi->cache) {
          // P64 (G63-P0-20): On detached ftruncate without an active rw_ctx,
          // invalidate cached pages and truncate backing hidden object if
          // present so reads never observe stale pre-truncate bytes!
          CacheKey ck{dfi->promoted_hidden_path.empty()
                          ? dfi->name
                          : dfi->promoted_hidden_path,
                      &dfi->etag, dfi->attr.mtime,
                      static_cast<size_t>(dfi->attr.size)};
          dfi->cache->drop(ck);
          if (!dfi->promoted_hidden_path.empty()) {
            (void)PERFORM_BACKGROUND_OBJ_REQUEST(
                this, truncate_object, dfi->promoted_hidden_path,
                static_cast<size_t>(stbuf->st_size));
          }
        }
        dfi->set_size(static_cast<uint64_t>(stbuf->st_size));
      }
      rst.st_size = stbuf->st_size;
      rst.st_blocks = static_cast<blkcnt_t>(
          (static_cast<uint64_t>(rst.st_size) + 511ULL) >> 9);
      kill_priv = true;
    }
    if (kill_priv && !S_ISDIR(rst.st_mode)) {
      mode_t kill_bits = S_ISUID;
      if ((rst.st_mode & S_ISGID) && (rst.st_mode & S_IXGRP)) {
        kill_bits |= S_ISGID;
      }
      rst.st_mode &= ~kill_bits;
      // P60 (N-P1-15): Clear security.capability on detached fchown/ftruncate too.
      inode->retained_meta->xattrs.erase("security.capability");
    }
    if (to_set & FUSE_SET_ATTR_ATIME) {
      if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &rst.st_atim);
      } else {
        rst.st_atim = stbuf->st_atim;
      }
    }
    if (to_set & FUSE_SET_ATTR_MTIME) {
      if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &rst.st_mtim);
      } else {
        rst.st_mtim = stbuf->st_mtim;
      }
    }
    if (to_set != 0) {
      clock_gettime(CLOCK_REALTIME, &rst.st_ctim);
    }
    *stbuf = rst;
    return 0;
  }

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
      sub_->xattr_cache_.invalidate_key(nodeid, "security.capability");
    }
  }

  // P67 (G63-P1-23): Track whether any partial mutation succeeded so that if a
  // later setattr sub-operation fails, cached `inode->attr_time` is invalidated
  // and the next stat re-fetches accurate remote metadata.
  bool did_mutate = false;
  auto invalidate_on_partial_fail = [&]() {
    if (did_mutate) inode->attr_time = 0;
  };

  // chmod.
  if (to_set & FUSE_SET_ATTR_MODE) {
    int r = do_hdfs_setattr_mode(nodeid, ref.inode_path, stbuf->st_mode, inode,
                                 caller_uid, caller_gid);
    if (r < 0) {
      invalidate_on_partial_fail();
      return r;
    }
    did_mutate = true;
  }

  // chown.
  if (to_set & (FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID)) {
    int r = do_hdfs_setattr_uid_gid(nodeid, ref.inode_path, stbuf, to_set,
                                    inode, caller_uid, caller_gid);
    if (r < 0) {
      invalidate_on_partial_fail();
      return r;
    }
    did_mutate = true;
  }

  // truncate.
  if (to_set & FUSE_SET_ATTR_SIZE) {
    // Both branches below decide extend versus shrink from the cached size.
    int r = refresh_attr_if_expired(inode, ref.inode_path);
    if (r < 0) {
      invalidate_on_partial_fail();
      return r;
    }

    if (fi && fi->fh) {
      r = do_hdfs_ftruncate(nodeid, inode, ref.inode_path, stbuf->st_size, fi,
                            caller_uid, caller_gid);
    } else {
      r = do_hdfs_setattr_size(nodeid, inode, ref.inode_path, stbuf->st_size,
                               caller_uid, caller_gid);
    }
    if (r < 0) {
      invalidate_on_partial_fail();
      return r;
    }
    did_mutate = true;
  }

  // utimensat.
  if (to_set & (FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_MTIME)) {
    int r = do_hdfs_setattr_times(inode, ref.inode_path, stbuf, to_set,
                                  caller_uid, caller_gid);
    if (r < 0) {
      invalidate_on_partial_fail();
      return r;
    }
    did_mutate = true;
  }

  // Refresh attributes from backend so the setattr reply carries real values
  // (equivalent to libfuse high-level API's automatic getattr after setattr).
  // If stat fails, propagate the error.
  int stat_ret = PERFORM_BACKGROUND_OBJ_REQUEST(this, stat, ref.inode_path,
                                                stbuf, nullptr);
  if (stat_ret < 0) {
    invalidate_on_partial_fail();
    return stat_ret;
  }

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
  if (!handle->is_writable()) {
    LOG_ERROR("ftruncate on read-only HDFS handle, nodeid: `", nodeid);
    return -EINVAL;
  }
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
  return fallocate_mode(nodeid, 0, offset, length, fh);
}

int OssFs::fallocate_mode(uint64_t nodeid, int mode, off_t offset, off_t length,
                          void *fh) {
  if (options_.readonly) return -EROFS;
  if (offset < 0 || length < 0) return -EINVAL;
  if (length > 0 && offset > std::numeric_limits<off_t>::max() - length) {
    return -EFBIG;
  }
  // POSIX fallocate(2) with length 0 is a no-op.
  if (length == 0) return 0;

  if (is_hdfs_mode()) {
    if (mode != 0) return -EOPNOTSUPP;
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

  // P21 (P1-7): Support POSIX fallocate (0, FALLOC_FL_KEEP_SIZE,
  // FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, FALLOC_FL_ZERO_RANGE) in
  // S3/OSS random-write mode over staging_fd.
  if (options_.readonly) return -EROFS;
  if (write_mode() != WriteMode::Random) return -ENOTSUP;

  constexpr int kSupportedModes =
#ifdef FALLOC_FL_KEEP_SIZE
      FALLOC_FL_KEEP_SIZE |
#endif
#ifdef FALLOC_FL_PUNCH_HOLE
      FALLOC_FL_PUNCH_HOLE |
#endif
#ifdef FALLOC_FL_ZERO_RANGE
      FALLOC_FL_ZERO_RANGE |
#endif
      0;
  if ((mode & ~kSupportedModes) != 0) return -EOPNOTSUPP;
#if defined(FALLOC_FL_PUNCH_HOLE) && defined(FALLOC_FL_KEEP_SIZE)
  if ((mode & FALLOC_FL_PUNCH_HOLE) != 0 &&
      (mode & FALLOC_FL_KEEP_SIZE) == 0) {
    return -EOPNOTSUPP;
  }
#endif

  // G71-P2-14: Support fallocate_mode() on open-unlinked files when `fh`
  // resolves a live OssFileHandle / staging_fd, updating retained_meta->st.
  if (fh == nullptr) return -EBADF;
  auto *handle =
      dynamic_cast<OssFileHandle *>(static_cast<IFileHandleFuseLL *>(fh));
  if (!handle || !handle->raw_writer()) return -EOPNOTSUPP;
  Inode *raw_inode = static_cast<Inode *>(handle->get_inode());
  if (!raw_inode || raw_inode->nodeid != nodeid) return -EBADF;
  if (!raw_inode->is_file()) return -EISDIR;
  auto *fi = static_cast<FileInode *>(raw_inode);

  InodeRef path_ref{};
  bool have_path_ref = false;
  if (!fi->is_stale.load(std::memory_order_acquire)) {
    path_ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    if (path_ref.inode != nullptr) {
      have_path_ref = true;
    }
  }
  DEFER({
    if (have_path_ref) return_inode_ref(path_ref);
  });

  std::unique_lock<std::shared_mutex> l(fi->inode_lock);
  if (fi->uncertain_unlink.load(std::memory_order_acquire)) return -EIO;
  while (unlikely(
      fi->flush_in_progress_atomic.load(std::memory_order_acquire))) {
    l.unlock();
    fi->wait_flush_idle_unlocked();
    l.lock();
  }
  const bool detached_with_live_fd =
      fi->is_stale.load(std::memory_order_acquire) &&
      ((fi->rw_ctx != nullptr && fi->rw_ctx->staging_fd >= 0) ||
       fi->has_retained_detached_meta() || fi->is_unlinked_tmpfile);
  if (fi->is_stale && !detached_with_live_fd) return -ESTALE;

  int fr = handle->raw_writer()->fallocate_mode(mode, offset, length);
  const bool mutates_data =
      ((mode & FALLOC_FL_KEEP_SIZE) == 0)
#ifdef FALLOC_FL_PUNCH_HOLE
      || ((mode & FALLOC_FL_PUNCH_HOLE) != 0)
#endif
#ifdef FALLOC_FL_ZERO_RANGE
      || ((mode & FALLOC_FL_ZERO_RANGE) != 0)
#endif
      ;
  bool was_stale = fi->is_stale.load(std::memory_order_acquire);
  if (fr == 0 && fi->has_retained_detached_meta()) {
    auto &rst = fi->retained_meta->st;
    rst.st_size = static_cast<off_t>(fi->attr.size);
    rst.st_blocks =
        static_cast<blkcnt_t>((static_cast<uint64_t>(rst.st_size) + 511ULL) >> 9);
    rst.st_mtim = fi->attr.mtime;
    rst.st_ctim = fi->get_ctime();
    if (mutates_data && !S_ISDIR(rst.st_mode)) {
      mode_t kill_bits = S_ISUID;
      if ((rst.st_mode & S_ISGID) && (rst.st_mode & S_IXGRP)) {
        kill_bits |= S_ISGID;
      }
      rst.st_mode &= ~kill_bits;
      fi->retained_meta->xattrs.erase("security.capability");
    }
  }
  l.unlock();
  if (fr == 0 && mutates_data && !was_stale) {
    // P41-11: Clear SUID/SGID and security.capability after mutating file data/size.
    maybe_clear_suid_sgid_after_write_inode(
        nodeid, fi, have_path_ref ? &path_ref.inode_path : nullptr,
        /*kill_priv=*/true);
  }
  return fr;
}

int OssFs::statfs(struct statvfs *stbuf) {
  memset(stbuf, 0, sizeof(struct statvfs));
  // P52 (P2-15) + P60 (N-P1-19): Propagate real backend statfs errors
  // uniformly across ALL backends (CloudDrive, HDFS, OSS) — mapping -EACCES to
  // -EPERM — while synthesizing defaults ONLY when backend reports
  // -ENOSYS/-ENOTSUP/-EOPNOTSUPP.
  if (bg_vcpu_env_.bg_obj_store_env &&
      !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, statfs, stbuf);
    if (r == 0) return 0;
    if (r != -ENOSYS && r != -ENOTSUP && r != -EOPNOTSUPP) {
      return (r == -EACCES) ? -EPERM : r;
    }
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
  std::vector<FileInode *> pinned_descendants;
  DEFER({
    if (!pinned_descendants.empty()) {
      std::vector<uint64_t> to_invalidate;
      {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        for (FileInode *p : pinned_descendants) {
          p->ref_ctr--;
          if (p->ref_ctr == 0) to_invalidate.push_back(p->nodeid);
        }
      }
      for (uint64_t nid : to_invalidate) {
        try_invalidate_inode(nid, 0, true);
      }
    }
  });
  if (!src_node->is_dir()) {
    FileInode *src_file_node = static_cast<FileInode *>(src_node);
    const bool has_write_pt =
        random_mode && src_file_node->rw_ctx != nullptr &&
        src_file_node->rw_ctx->write_passthrough_active;
    if (src_file_node->is_dirty_file() || src_file_node->has_pending_meta() ||
        has_write_pt) {
      dirty_inodes.emplace_back(src_file_node, std::string(src_path));
      LOG_INFO("rename for ` which is dirty/pending-meta/write-pt inode",
               src_path);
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
          // P41-2: Pin descendant ref_ctr under inodes_map_lck_ so concurrent
          // release()+forget() cannot delete `dinode` before we lock it!
          auto *dfi = static_cast<FileInode *>(it->second);
          dfi->ref_ctr++;
          pinned_descendants.push_back(dfi);
          dirty_inodes.emplace_back(dfi, std::move(live_path));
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
               (dinode->is_dirty || dinode->has_pending_meta() ||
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
    } else if (dinode->has_pending_meta() && !dinode->is_dirty &&
               !dinode->pending_create && !live_path.empty()) {
      int r = flush_pending_file_metadata_locked(dinode, live_path);
      if (r < 0) {
        LOG_ERROR("rename: flush pending metadata failed, nodeid `, r `",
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
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  RequestStageTraceGuard stage_guard(RequestStage38::kDirRenameMoveChild);
  LOG_INFO("rename. from `, ` to `, ` flags `", old_parent, old_name,
           new_parent, new_name, flags);
  if (options_.readonly) return -EROFS;
  // P45-2: Validate Linux renameat2(2) flag combinations FIRST (-EINVAL for
  // unknown bits or mutually exclusive RENAME_EXCHANGE + NOREPLACE/WHITEOUT),
  // and ONLY THEN return -ENOTSUP for valid unsupported flags.
  unsigned int known_flags =
      static_cast<unsigned int>(RENAME_NOREPLACE) |
      static_cast<unsigned int>(RENAME_EXCHANGE);
  unsigned int exchange_conflict_flags =
      static_cast<unsigned int>(RENAME_NOREPLACE);
#ifdef RENAME_WHITEOUT
  known_flags |= static_cast<unsigned int>(RENAME_WHITEOUT);
  exchange_conflict_flags |= static_cast<unsigned int>(RENAME_WHITEOUT);
#endif
  if ((flags & ~known_flags) != 0) {
    return -EINVAL;
  }
  if ((flags & RENAME_EXCHANGE) && (flags & exchange_conflict_flags)) {
    return -EINVAL;
  }
  if (flags & RENAME_EXCHANGE) return -ENOTSUP;
#ifdef RENAME_WHITEOUT
  if (flags & RENAME_WHITEOUT) return -ENOTSUP;
#endif
  if (new_name.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;

  // P41-2: Pre-check identical (parent, name) before acquiring pathlocks,
  // honoring RENAME_NOREPLACE -> -EEXIST per Linux renameat2(2).
  if (old_parent == new_parent && old_name == new_name) {
    return (flags & RENAME_NOREPLACE) ? -EEXIST : 0;
  }

  auto ref = get_inode_ref(old_parent, old_name, new_parent, new_name);
  DEFER(return_inode_ref(ref));
  if (ref.err == -EALREADY) {
    return (flags & RENAME_NOREPLACE) ? -EEXIST : 0;
  }
  if (ref.err != 0) return ref.err;
  if (!ref.ref1.parent || !ref.ref2.parent || !ref.ref1.inode) return -ESTALE;
  // P42-8: Single unified leaf-keyed continuation path lock — locks parent
  // directory + ancestors in SHARED READ and only the `(parent, name)` child
  // entries exclusively, unlocking full sibling concurrency while respecting
  // FUSE_INTERRUPT cancellation.
  std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> cont_rename_grant;
  {
    std::string p1 = ref.ref1.parent_path;
    if (!p1.empty() && p1.back() != '/') p1.push_back('/');
    p1.append(old_name.data(), old_name.size());
    std::string p2 = ref.ref2.parent_path;
    if (!p2.empty() && p2.back() != '/') p2.push_back('/');
    p2.append(new_name.data(), new_name.size());
    // P29 (NEW-P0-13): Protect mount-scoped `.ossfs2-hidden` namespace from
    // user-initiated renames.
    if (MountHiddenNamespace::overlaps_hidden_dir(p1) ||
        MountHiddenNamespace::overlaps_hidden_dir(p2)) {
      return -EACCES;
    }
    std::vector<AsyncContinuationPathLock::LockTarget> ctargets;
    AsyncContinuationPathLock::LockTarget t1;
    t1.nodeid = old_parent;
    t1.mode = AsyncContinuationPathLock::LockMode::kWrite;
    t1.leaf_name.assign(old_name.data(), old_name.size());
    ctargets.push_back(std::move(t1));
    AsyncContinuationPathLock::LockTarget t2;
    t2.nodeid = new_parent;
    t2.mode = AsyncContinuationPathLock::LockMode::kWrite;
    t2.leaf_name.assign(new_name.data(), new_name.size());
    ctargets.push_back(std::move(t2));
    int clr = acquire_continuation_path_lock(ctargets, &cont_rename_grant);
    if (clr < 0) return clr;
  }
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

  // check src & dst (P29 P0-3: lock src_node and dst_node in ascending nodeid
  // order to eliminate AB-BA deadlock between concurrent opposite renames!)
  Inode *src_node = o_parent->find_child_node(old_name);
  RELEASE_ASSERT(src_node == ref.ref1.inode);
  Inode *dst_node = n_parent->find_child_node(new_name);
  if (dst_node == src_node) {
    return (flags & RENAME_NOREPLACE) ? -EEXIST : 0;
  }
  std::unique_lock<std::shared_mutex> scwl(src_node->inode_lock,
                                           std::defer_lock);
  std::unique_lock<std::shared_mutex> dcwl;
  if (dst_node != nullptr) {
    dcwl = std::unique_lock<std::shared_mutex>(dst_node->inode_lock,
                                               std::defer_lock);
    if (src_node->nodeid < dst_node->nodeid) {
      scwl.lock();
      dcwl.lock();
    } else {
      dcwl.lock();
      scwl.lock();
    }
  } else {
    scwl.lock();
  }
  if (src_node->is_dir() && !options_.allow_rename_dir) {
    LOG_ERROR("src `, ` is a dir, rename is not supported", old_parent,
              old_name);
    return -ENOTSUP;
  }
  if (src_node->is_stale) return -ESTALE;

  const uint64_t src_dir_nodeid = src_node->is_dir() ? src_node->nodeid : 0;
  int r = 0;
  {
    OpRpcCounterScope rn_rpc(AmplifiedOpKind::kRename, nullptr,
                             /*record_on_zero=*/false);
    r = do_rename_locked(o_parent, n_parent, src_node, old_name, new_name,
                         new_parent, ref.ref1.parent_path,
                         ref.ref2.parent_path, flags, dst_node,
                         /*dst_already_locked=*/true,
                         /*is_internal_hide=*/false);
  }
  if (r == 0) {
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    const bool op_was_future =
        VersionedAttrCacheCoordinator::compare_timespec(
            now, o_parent->attr.mtime) < 0;
    (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
        *o_parent, now, /*is_local_mutation=*/true);
    bool np_was_future = false;
    if (n_parent != o_parent) {
      np_was_future = VersionedAttrCacheCoordinator::compare_timespec(
                          now, n_parent->attr.mtime) < 0;
      (void)VersionedAttrCacheCoordinator::global()
          .try_update_parent_time_ordered(*n_parent, now,
                                          /*is_local_mutation=*/true);
    }
    if (is_cloud_drive_mode()) {
      int64_t now_ms = static_cast<int64_t>(now.tv_sec) * 1000LL +
                       static_cast<int64_t>(now.tv_nsec) / 1000000LL;
      if (op_was_future && !ref.ref1.parent_path.empty()) {
        (void)PERFORM_BACKGROUND_OBJ_REQUEST(
            this, set_times, ref.ref1.parent_path, now_ms, -1);
      }
      if (np_was_future && !ref.ref2.parent_path.empty()) {
        (void)PERFORM_BACKGROUND_OBJ_REQUEST(
            this, set_times, ref.ref2.parent_path, now_ms, -1);
      }
    }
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
  if (dcwl.owns_lock()) dcwl.unlock();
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
                            unsigned int flags, Inode *dst_node_hint,
                            bool dst_already_locked, bool is_internal_hide) {
  (void)is_internal_hide;
  // check dst
  Inode *dst_node =
      dst_already_locked ? dst_node_hint : n_parent->find_child_node(new_name);
  // P26 (P0-1): POSIX rename(2) mandates a no-op returning 0 when oldpath and
  // newpath refer to the exact same inode (e.g. two hardlinks sharing one
  // FileInode). Locking dst_node->inode_lock here would instantly self-deadlock
  // on src_node->inode_lock!
  if (dst_node == src_node) {
    return (flags & RENAME_NOREPLACE) ? -EEXIST : 0;
  }
  bool locked_dst_locally = false;
  DEFER(if (locked_dst_locally && dst_node) dst_node->inode_lock.unlock());
  if (dst_node) {
    if (!dst_already_locked) {
      dst_node->inode_lock.lock();
      locked_dst_locally = true;
    }
    if (!dst_node->is_stale) {
      // P41-2: Enforce POSIX -EISDIR / -ENOTDIR on cached destinations too!
      if (!src_node->is_dir() && dst_node->is_dir()) {
        return -EISDIR;
      }
      if (src_node->is_dir() && !dst_node->is_dir()) {
        return -ENOTDIR;
      }
      if (dst_node->is_dir() &&
          !static_cast<DirInode *>(dst_node)->is_dir_empty()) {
        LOG_ERROR("dst `, ` not empty, rename is not supported", new_parent,
                  new_name);
        return -ENOTEMPTY;
      }
      if (flags & RENAME_NOREPLACE) {
        LOG_ERROR("dst `, ` already exists, rename is not supported", new_parent,
                  new_name);
        return -EEXIST;
      }
    }
  }

  std::string src_path(src_parent_path);
  std::string dst_path(dst_parent_path);
  if (src_path.back() != '/') src_path.append("/");
  if (dst_path.back() != '/') dst_path.append("/");
  src_path.append(old_name.data(), old_name.size());
  dst_path.append(new_name.data(), new_name.size());

  // P41-2: Reject renaming a directory into its own subtree with -EINVAL.
  if (src_node->is_dir() && dst_path.size() > src_path.size() &&
      dst_path.compare(0, src_path.size(), src_path) == 0 &&
      dst_path[src_path.size()] == '/') {
    return -EINVAL;
  }

  // Check if the destination node exists.
  // It's possible we have no local inode created but the dir/file exists
  // remotely.
  bool dst_exists = dst_node && !dst_node->is_stale;
  bool cold_dst_was_dir = false;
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
    // P37-8 + P41-2: Enforce POSIX -ENOTDIR / -EISDIR against cold remote
    // destination when dst_node is not cached locally and record cold_dst_was_dir.
    if (dst_node == nullptr) {
      struct stat cold_st {};
      CompactEtag cold_etag;
      int sr = stat_remote(dst_path, &cold_st, &cold_etag);
      if (sr == 0) {
        if (src_node->is_dir() && !S_ISDIR(cold_st.st_mode)) {
          return -ENOTDIR;
        }
        if (!src_node->is_dir() && S_ISDIR(cold_st.st_mode)) {
          return -EISDIR;
        }
        if (S_ISDIR(cold_st.st_mode)) {
          cold_dst_was_dir = true;
          dst_exists = true;
        }
      } else if (sr != -ENOENT) {
        return sr;
      }
    }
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
  } else if (dst_node == nullptr && !src_node->is_dir()) {
    // Cold remote check when renaming a file onto an uncached path: reject
    // overwriting a remote directory with -EISDIR.
    struct stat cold_st {};
    CompactEtag cold_etag;
    int sr = stat_remote(dst_path, &cold_st, &cold_etag);
    if (sr == 0 && S_ISDIR(cold_st.st_mode)) {
      return -EISDIR;
    } else if (sr < 0 && sr != -ENOENT) {
      return sr;
    }
  }

  int r = flush_dirty_inodes_for_rename(src_node, src_path);
  if (r < 0) return r;

  // P26 (P0-1) / G71-P0-09: Detect whether overwriting dst_node (file or
  // symlink) leaves surviving hardlinks so rename never hides or marks stale a
  // still-referenced hardlink group.
  bool dst_is_secondary_alias = false;
  bool dst_has_surviving_hardlink = false;
  if (dst_node && !dst_node->is_stale &&
      (dst_node->is_file() || dst_node->is_symlink())) {
    std::lock_guard<std::mutex> ml(inodes_map_lck_);
    if (n_parent->has_alias_child(new_name, dst_node)) {
      dst_is_secondary_alias = true;
      dst_has_surviving_hardlink = true;
    } else if (!dst_node->hardlink_aliases.empty()) {
      dst_has_surviving_hardlink = true;
    }
  }

  bool need_hide = !dst_has_surviving_hardlink && enable_hide_inode() &&
                   dst_node && !dst_node->is_stale && dst_node->is_file() &&
                   dst_node->open_ref_cnt > 0;
  // P16-C1 (Lookup-to-Open overwrite retention, kRetainedRead 128-slot cap):
  // When an overwritten file has active kernel lookup_cnt > 0 but open_ref_cnt
  // == 0, copy/preserve it under mount-scoped `.ossfs2-hidden/<mount_id>/` so
  // an in-flight `lookup() -> open(O_RDONLY)` does not fail with -ESTALE.
  bool need_retain_lookup = !dst_has_surviving_hardlink &&
                            enable_hide_inode() && !need_hide && dst_node &&
                            !dst_node->is_stale && dst_node->is_file() &&
                            dst_node->open_ref_cnt == 0 &&
                            dst_node->lookup_cnt > 0;
  bool did_retain_lookup = false;
  bool reserved_retain_slot = false;
  DEFER({
    if (reserved_retain_slot) release_overwrite_retention_slot();
  });
  std::string retained_hpath;
  RetainedReadEntry pending_retain_entry;
  std::string hidden_orig_name;
  uint64_t hidden_orig_parent_id = 0;
  Inode *hidden_orig_parent = nullptr;
  std::string hidden_moved_path;
  if (need_hide) {
    hidden_orig_name = dst_node->name;
    hidden_orig_parent_id = dst_node->parent_nodeid;
    hidden_orig_parent = dst_node->parent;
    r = hide_inode(n_parent, dst_node, dst_parent_path);
    if (r < 0) return r;
    if (dst_node->is_hidden) {
      if (dst_node->parent == mp_inode_) {
        hidden_moved_path = "/" + dst_node->name;
      } else {
        hidden_moved_path = dst_parent_path.empty() || dst_parent_path.back() == '/'
                                ? (std::string(dst_parent_path) + dst_node->name)
                                : (std::string(dst_parent_path) + "/" + dst_node->name);
      }
    }
  } else if (need_retain_lookup && try_reserve_overwrite_retention_slot()) {
    reserved_retain_slot = true;
    (void)ensure_hidden_namespace_dir_ready();
    std::string hkey = sub_->hidden_ns_.make_hidden_key(
        dst_node->nodeid, hidden_inode_seq_.fetch_add(1));
    std::string hpath =
        (!hkey.empty() && hkey[0] == '/') ? hkey : ("/" + hkey);
    const std::string dst_orig_etag = get_inode_etag(dst_node).to_string();
    (void)sub_->unlink_intent_journal_.record_prepare_v2(
        hpath, sub_->hidden_ns_.mount_id(), dst_orig_etag);
    int hr = rename_file(dst_path, hpath, /*dst_exists=*/false);
    if (hr == 0) {
      // P37-8 + P49 (P1-10): Two-phase Lookup-to-Open retention — adopt any
      // Copy+Delete ETag handoff on the hidden copy so follow-up O_RDONLY open
      // never hits 412/-ESTALE!
      std::string retained_etag = dst_orig_etag;
      std::string copied_hidden_etag;
      if (sub_->rename_copy_etag_handoff_.consume(hpath, &copied_hidden_etag)) {
        retained_etag = std::move(copied_hidden_etag);
      }
      did_retain_lookup = true;
      retained_hpath = hpath;
      pending_retain_entry.nodeid = dst_node->nodeid;
      pending_retain_entry.binding_epoch =
          dst_node->binding_epoch.load(std::memory_order_acquire);
      pending_retain_entry.original_path = dst_path;
      pending_retain_entry.hidden_key = hpath;
      pending_retain_entry.etag = std::move(retained_etag);
      pending_retain_entry.size = dst_node->attr.size;
    } else {
      n_parent->name_cache.invalidate();
      const bool uncertain_err =
          (hr == -ETIMEDOUT || hr == -ECONNRESET || hr == -EIO ||
           hr == -EAGAIN || hr == -EPIPE);
      if (uncertain_err) {
        // P57 (N-P0-08) + P64 (G63-P0-17): Retain WAL intent, isolate target
        // inode via uncertain_unlink fence, and FAIL CLOSED — NEVER continue
        // into a destructive rename overwriting dst after uncertain hide!
        dst_node->uncertain_unlink.store(true, std::memory_order_release);
        sub_->hidden_delete_queue_.enqueue(hpath);
        release_overwrite_retention_slot();
        reserved_retain_slot = false;
        return hr;
      } else {
        (void)sub_->unlink_intent_journal_.record_commit(hpath);
      }
      release_overwrite_retention_slot();
      reserved_retain_slot = false;
    }
  }

  // P23 (P0-2): Detect live open descendants under `src_node` so S3 directory
  // rename uses DirectoryRenameScheduler's synchronous sequential fallback.
  bool src_has_live_open_descendants = false;
  if (src_node->is_dir()) {
    std::vector<DirInode *> stack;
    stack.push_back(static_cast<DirInode *>(src_node));
    while (!stack.empty() && !src_has_live_open_descendants) {
      DirInode *cur = stack.back();
      stack.pop_back();
      // P29 (P0-4): Hold shared lock on descendant dirs while inspecting
      // child states (src_node itself is already exclusively locked).
      std::shared_lock<std::shared_mutex> cur_rl(cur->inode_lock,
                                                 std::defer_lock);
      if (cur != src_node) cur_rl.lock();
      cur->children.for_each([&](Inode *c) {
        if (!c || c->is_stale) return;
        if (c->open_ref_cnt > 0) {
          src_has_live_open_descendants = true;
          return;
        }
        if (c->is_dir()) stack.push_back(static_cast<DirInode *>(c));
      });
    }
  }
  clouddrive::DirectoryRenamePool::ScopedLiveOpenPrefix live_open_guard(
      src_has_live_open_descendants ? &clouddrive::DirectoryRenamePool::global()
                                    : nullptr,
      src_has_live_open_descendants ? src_path : std::string());

  // P26 (P0-3) + P45-9: Snapshot RetainedDetachedMeta for an overwritten open
  // OR O_PATH/lookup-pinned dst_node BEFORE `rename_file(src_path, dst_path)`
  // replaces the remote object at `dst_path`; otherwise cold symlink/xattr
  // hydration reads `src_node`'s metadata and contaminates `dst_node`!
  bool did_prepare_dst_retained = false;
  if (dst_node && !dst_has_surviving_hardlink && !need_hide &&
      (dst_node->open_ref_cnt > 0 || dst_node->lookup_cnt > 0)) {
    prepare_retained_detached_meta(dst_node, dst_path,
                                   /*local_only=*/dst_node->open_ref_cnt == 0);
    did_prepare_dst_retained = true;
  }

  if (src_node->is_dir()) {
    r = rename_dir(src_path, dst_path, dst_exists);
  } else {
    r = rename_file(src_path, dst_path,
                    dst_exists && !need_hide && !did_retain_lookup);
  }
  if (r < 0) {
    // P46-11a: Invalidate DirectoryNameCache on both parents (and renamed dir)
    // when remote rename fails ambiguously so negative/positive caches never
    // hide a server-committed rename or serve stale entries.
    o_parent->name_cache.invalidate();
    if (n_parent != o_parent) {
      n_parent->name_cache.invalidate();
    }
    if (src_node->is_dir()) {
      static_cast<DirInode *>(src_node)->name_cache.invalidate();
    }
    if (did_prepare_dst_retained && dst_node) {
      dst_node->clear_retained_meta();
    }
    // P49 (P0-A03, TosFuse ProtectedTargetRename::CheckBeforeRestore):
    // NEVER restore hidden old `dst` on uncertain rename errors (timeout, reset,
    // I/O, publish-before-delete) where `src` may already have committed at `dst`!
    // Even on definite errors, require `HEAD(dst) == -ENOENT` before restoring.
    auto is_rename_outcome_uncertain = [](int err) -> bool {
      return err == -ETIMEDOUT || err == -ECONNRESET || err == -ECONNABORTED ||
             err == -EPIPE || err == -EIO || err == -EAGAIN ||
             err == -EWOULDBLOCK || err == -EINTR || err == -EHOSTUNREACH ||
             err == -ENETUNREACH;
    };
    auto safe_to_restore_dst = [&]() -> bool {
      if (is_rename_outcome_uncertain(r)) {
        // P64 (G63-P0-17): Isolate dst_node when post-retention/hide rename
        // fails with an uncertain error so no subsequent op uses ambiguous dst.
        if (dst_node) {
          dst_node->uncertain_unlink.store(true, std::memory_order_release);
        }
        LOG_WARN(
            "rename ` -> ` failed with uncertain error `; skipping hidden dst "
            "rollback to protect potentially published src",
            src_path, dst_path, r);
        return false;
      }
      struct stat probe_st {};
      int sr = stat_remote(dst_path, &probe_st, nullptr);
      if (sr != -ENOENT) {
        LOG_WARN(
            "rename rollback skipped for ` -> `: stat_remote(dst) returned ` "
            "(expected -ENOENT)",
            src_path, dst_path, sr);
        return false;
      }
      return true;
    };
    // P23 (P0-6) + P37-8 + P49 (P0-A03): Roll back preemptively moved `dst_path`
    // only when safe_to_restore_dst() proves `dst_path` is absent.
    if (did_retain_lookup && !retained_hpath.empty()) {
      if (safe_to_restore_dst()) {
        int rb = rename_file(retained_hpath, dst_path, /*dst_exists=*/false);
        if (rb == 0) {
          (void)sub_->unlink_intent_journal_.record_commit(retained_hpath);
        } else {
          LOG_ERROR("rename rollback failed: ` -> ` (err=`)", retained_hpath,
                    dst_path, rb);
        }
      }
    } else if (need_hide && dst_node && dst_node->is_hidden &&
               !hidden_moved_path.empty()) {
      if (safe_to_restore_dst()) {
        int rb = rename_file(hidden_moved_path, dst_path, /*dst_exists=*/false);
        if (rb == 0) {
          std::lock_guard<std::mutex> l(inodes_map_lck_);
          if (dst_node->parent) {
            static_cast<DirInode *>(dst_node->parent)
                ->erase_child_node(dst_node->name, dst_node->nodeid);
          }
          dst_node->name = hidden_orig_name;
          dst_node->parent_nodeid = hidden_orig_parent_id;
          dst_node->parent = hidden_orig_parent;
          dst_node->is_hidden = false;
          n_parent->add_child_node_directly(dst_node);
          (void)sub_->unlink_intent_journal_.record_commit(hidden_moved_path);
        } else {
          LOG_ERROR("rename hide_inode rollback failed: ` -> ` (err=`)",
                    hidden_moved_path, dst_path, rb);
        }
      }
    }
    LOG_ERROR("fail to rename from ` to ` on the cloud", src_path, dst_path);
    return r;
  }

  // P16-C1 (AcceptRenameCopyETag): adopt new ETag from Copy+Delete fallback
  // immediately so post-rename reads do not incur spurious 412 invalidations.
  if (!src_node->is_dir()) {
    std::string copied_etag;
    if (sub_->rename_copy_etag_handoff_.consume(dst_path, &copied_etag)) {
      static_cast<FileInode *>(src_node)->etag.assign(copied_etag);
    }
  }

  bool src_was_alias = false;
  const bool dst_was_dir =
      (dst_node != nullptr && dst_node->is_dir()) || cold_dst_was_dir;
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    bool src_is_alias = o_parent->has_alias_child(old_name, src_node);
    src_was_alias = src_is_alias;

    // Mark dst as stale and remove overwritten dst entry first (unless dst_node
    // has surviving hardlinks, in which case only the overwritten link is
    // detached and a surviving alias is promoted if primary was overwritten).
    if (dst_node && !need_hide) {
      if (did_retain_lookup && !dst_has_surviving_hardlink) {
        // P37-8 + P45-9: Publish retained entry ONLY after rename committed
        // and release pre-reserved slot atomically.
        if (!commit_overwrite_retention_slot(std::move(pending_retain_entry),
                                             &reserved_retain_slot)) {
          sub_->hidden_delete_queue_.enqueue(retained_hpath);
        }
      }
      if (dst_has_surviving_hardlink &&
          (dst_node->is_file() || dst_node->is_symlink())) {
        if (dst_is_secondary_alias) {
          n_parent->erase_alias_child(new_name, dst_node);
          auto &als = dst_node->hardlink_aliases;
          als.erase(std::remove_if(als.begin(), als.end(),
                                   [&](const auto &p) {
                                     return p.first == new_parent &&
                                            p.second == new_name;
                                   }),
                    als.end());
        } else {
          n_parent->erase_child_node(new_name, dst_node->nodeid);
          bool promoted = false;
          while (!dst_node->hardlink_aliases.empty() && !promoted) {
            auto next_al = dst_node->hardlink_aliases.front();
            dst_node->hardlink_aliases.erase(dst_node->hardlink_aliases.begin());
            auto pit = global_inodes_map_.find(next_al.first);
            if (pit != global_inodes_map_.end() && pit->second &&
                pit->second->is_dir()) {
              auto *alt_dir = static_cast<DirInode *>(pit->second);
              alt_dir->erase_alias_child(next_al.second, dst_node);
              dst_node->parent_nodeid = next_al.first;
              dst_node->parent = alt_dir;
              dst_node->name = next_al.second;
              dst_node->attr_time = 0;
              alt_dir->add_child_node_directly(dst_node);
              promoted = true;
              if (dst_node->is_file()) {
                auto *dfi = static_cast<FileInode *>(dst_node);
                if (write_mode() == WriteMode::Random &&
                    dfi->rw_ctx != nullptr) {
                  std::vector<std::string_view> comps;
                  for (Inode *cur = dfi;
                       cur && cur->nodeid != kMountPointNodeId;
                       cur = cur->parent) {
                    comps.push_back(cur->name);
                  }
                  std::string ppath = "/";
                  for (auto cit = comps.rbegin(); cit != comps.rend(); ++cit) {
                    if (ppath.size() > 1) ppath.push_back('/');
                    ppath.append(cit->data(), cit->size());
                  }
                  dfi->rw_ctx->upload_path = std::move(ppath);
                }
              }
            }
          }
          if (!promoted) {
            dst_node->is_stale = true;
          }
        }
        if (dst_node->cached_nlink > 1) dst_node->cached_nlink--;
        dst_node->touch_ctime();
      } else {
        dst_node->is_stale = true;
        n_parent->erase_child_node(new_name, dst_node->nodeid);
      }
    }

    if (src_is_alias && (src_node->is_file() || src_node->is_symlink())) {
      o_parent->erase_alias_child(old_name, src_node);
      n_parent->set_alias_child(new_name, src_node);
      for (auto &al : src_node->hardlink_aliases) {
        if (al.first == o_parent->nodeid && al.second == old_name) {
          al.first = new_parent;
          al.second.assign(new_name.data(), new_name.size());
          break;
        }
      }
    } else {
      if (o_parent != n_parent) {
        src_node->parent_nodeid = new_parent;
        src_node->parent = n_parent;
      }
      // Must precede the rename: erase_child_node looks the child up by name.
      o_parent->erase_child_node(old_name, src_node->nodeid);
      src_node->name = new_name;
      n_parent->add_child_node_directly(src_node);
    }

    // P23 (P0-6) + P26 (P0-15): Maintain parent directory st_nlink across
    // directory renames without ever corrupting unhydrated `0` to `1` or
    // overflowing `UINT32_MAX`.
    if (src_node->is_dir()) {
      if (o_parent != n_parent) {
        if (o_parent->cached_nlink > 2) o_parent->cached_nlink--;
        if (!dst_was_dir) {
          if (n_parent->cached_nlink >= 2) {
            if (n_parent->cached_nlink < UINT32_MAX) {
              n_parent->cached_nlink++;
            }
          } else if (n_parent->cached_nlink == 0) {
            n_parent->cached_nlink = 3;
          }
        }
      } else if (dst_was_dir && n_parent->cached_nlink > 2) {
        n_parent->cached_nlink--;
      }
    }
  }
  // G71-P1-08: Update DirectoryNlinkTracker on directory rename (decrement old
  // parent, increment new parent when not replacing a dir, relocate moved prefix).
  if (src_node->is_dir() && !is_hdfs_mode()) {
    if (o_parent != n_parent) {
      if (!src_parent_path.empty()) {
        sub_->dir_nlink_tracker_.adjust_subdir_delta(
            std::string(src_parent_path), -1);
      }
      if (!dst_was_dir && !dst_parent_path.empty()) {
        sub_->dir_nlink_tracker_.adjust_subdir_delta(
            std::string(dst_parent_path), +1);
      }
    } else if (dst_was_dir && !dst_parent_path.empty()) {
      sub_->dir_nlink_tracker_.adjust_subdir_delta(std::string(dst_parent_path),
                                                   -1);
    }
    sub_->dir_nlink_tracker_.rename_prefix(src_path, dst_path);
  }
  o_parent->name_cache.record_remove(old_name);
  n_parent->name_cache.record_add(new_name);
  {
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(this);
    if (src_node->is_dir()) {
      SharedPrefetchPool::global().invalidate_prefix(mid, src_path);
      SharedPrefetchPool::global().invalidate_prefix(mid, dst_path);
    } else {
      SharedPrefetchPool::global().invalidate_path(mid, src_path);
      SharedPrefetchPool::global().invalidate_path(mid, dst_path);
    }
  }

  // P64 (G63-P0-16): Keep RandomWriteContext::upload_path aligned on BOTH
  // primary file renames (skipping secondary hardlink aliases whose shared
  // anchor upload_path did NOT move!) AND directory renames (rewriting every
  // relocated descendant dirty file's upload_path prefix from src_path to dst_path)!
  if (write_mode() == WriteMode::Random) {
    if (!src_node->is_dir()) {
      if (!src_was_alias) {
        auto *src_file = static_cast<FileInode *>(src_node);
        if (src_file->rw_ctx != nullptr) {
          src_file->rw_ctx->upload_path = dst_path;
        }
      }
    } else {
      auto dirty_nids = get_dirty_and_write_pt_nodeids();
      std::string src_prefix = src_path;
      if (src_prefix.empty() || src_prefix.back() != '/') {
        src_prefix.push_back('/');
      }
      std::string dst_prefix = dst_path;
      if (dst_prefix.empty() || dst_prefix.back() != '/') {
        dst_prefix.push_back('/');
      }
      std::vector<FileInode *> pinned_desc;
      {
        std::lock_guard<std::mutex> ml(inodes_map_lck_);
        for (auto nid : dirty_nids) {
          auto it = global_inodes_map_.find(nid);
          if (it == global_inodes_map_.end() || !it->second ||
              !it->second->is_file()) {
            continue;
          }
          auto *dfi = static_cast<FileInode *>(it->second);
          dfi->ref_ctr++;
          pinned_desc.push_back(dfi);
        }
      }
      DEFER({
        if (!pinned_desc.empty()) {
          std::lock_guard<std::mutex> ml(inodes_map_lck_);
          for (auto *dfi : pinned_desc) {
            if (dfi->ref_ctr > 0) dfi->ref_ctr--;
          }
        }
      });
      for (auto *dfi : pinned_desc) {
        std::unique_lock<std::shared_mutex> dl(dfi->inode_lock);
        if (dfi->rw_ctx != nullptr &&
            dfi->rw_ctx->upload_path.size() > src_prefix.size() &&
            dfi->rw_ctx->upload_path.compare(0, src_prefix.size(),
                                             src_prefix) == 0) {
          dfi->rw_ctx->upload_path =
              dst_prefix + dfi->rw_ctx->upload_path.substr(src_prefix.size());
        }
      }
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

  // P35-6: Close ParentDirMetaCoalescer write-read RYOW loop on rename.
  (void)sub_->parent_meta_coalescer_.record_dirty_parent(src_parent_path);
  if (dst_parent_path != src_parent_path) {
    (void)sub_->parent_meta_coalescer_.record_dirty_parent(dst_parent_path);
  }
  if (src_node->is_dir()) {
    sub_->parent_meta_coalescer_.relocate_prefix(src_path, dst_path);
  }
  persist_mmap_inode(src_node);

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
  // P29 (NEW-P0-13) + P30 (P1): Ensure physical parent directories
  // `/.ossfs2-hidden/` and `/.ossfs2-hidden/<mount_id>/` exist across
  // CloudDrive, native OSS, AND HDFS/HNS hierarchical backends!
  std::string root_dir =
      std::string("/") + MountHiddenNamespace::kHiddenRootPrefix + "/";
  int r1 = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object, root_dir,
                                          &empty_iov, 1, &crc, 0700);
  if (r1 < 0 && r1 != -EEXIST) return false;
  std::string mnt_dir = "/" + sub_->hidden_ns_.mount_prefix();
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
  return sub_->hidden_delete_queue_.process_due([this](const std::string &key) {
    return PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, key);
  });
}

size_t OssFs::replay_unlink_intent_journal_once() {
  if (!bg_vcpu_env_.bg_obj_store_env ||
      bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    return 0;
  }
  const std::string &my_mount_id = sub_->hidden_ns_.mount_id();
  std::string reject_reason;
  if (sub_->unlink_intent_journal_.should_reject_new_mount(my_mount_id,
                                                           &reject_reason)) {
    LOG_WARN(
        "UnlinkIntentJournal automatic replay paused (quarantined/foreign "
        "submitted intent): `",
        reject_reason);
    return 0;
  }
  // P49 (P0-A04): Exclude every currently live hidden inode (including open
  // hot-upgraded hidden FDs) and every active OverwriteRetentionTable entry!
  std::unordered_set<std::string> live_hidden_keys =
      sub_->overwrite_retention_.snapshot_hidden_keys();
  {
    std::lock_guard<std::mutex> lk(inodes_map_lck_);
    for (const auto &kv : global_inodes_map_) {
      const Inode *ino = kv.second;
      if (ino && ino->is_hidden && !ino->name.empty()) {
        live_hidden_keys.insert(ino->name);
        if (ino->name.front() != '/') {
          live_hidden_keys.insert("/" + ino->name);
        }
      }
    }
  }
  return sub_->hidden_delete_queue_.replay_from_journal(
      [this](const std::string &key) {
        return PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, key);
      },
      /*override_now_ms=*/0, my_mount_id, &live_hidden_keys);
}

// Rename a file to mount-scoped `.ossfs2-hidden/<mount_id>/...` (across
// CloudDrive, native OSS, and HDFS with crash-safe UnlinkIntentJournal
// PREPARE->COMMIT and zero user-dir clutter) or fallback `.fuse_hiddenXXX`.
// Caller must hold the unique inode_lock of parent and src_node.
int OssFs::hide_inode(DirInode *parent, Inode *src_node,
                      std::string_view parent_path) {
  RELEASE_ASSERT(!src_node->is_dir());
  RELEASE_ASSERT(src_node->parent == parent);
  RELEASE_ASSERT(src_node->open_ref_cnt > 0);

  if (ensure_hidden_namespace_dir_ready()) {
    std::string old_name = src_node->name;
    std::string src_path(parent_path);
    if (src_path.empty() || src_path.back() != '/') src_path.push_back('/');
    src_path.append(old_name);

    std::string hkey = sub_->hidden_ns_.make_hidden_key(
        src_node->nodeid, hidden_inode_seq_.fetch_add(1));
    std::string dst_path = "/" + hkey;
    int fr = flush_dirty_inodes_for_rename(src_node, src_path);
    if (fr < 0) return fr;
    const std::string cur_etag =
        src_node->is_file()
            ? static_cast<FileInode *>(src_node)->etag.to_string()
            : std::string();
    (void)sub_->unlink_intent_journal_.record_prepare_v2(
        hkey, sub_->hidden_ns_.mount_id(), cur_etag);
    int rr = rename_file(src_path, dst_path, /*dst_exists=*/false);
    if (rr == 0) {
      std::string copied_etag;
      if (sub_->rename_copy_etag_handoff_.consume(dst_path, &copied_etag)) {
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
      persist_mmap_inode(src_node, /*unlinked_override=*/true);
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
    const bool uncertain_hide_err =
        (rr == -ETIMEDOUT || rr == -ECONNRESET || rr == -EIO ||
         rr == -EAGAIN || rr == -EPIPE);
    if (uncertain_hide_err) {
      // P57 (N-P0-08) + P64 (G63-P0-17): Retain WAL intent on uncertain hide
      // rename failure and isolate inode via uncertain_unlink fence.
      src_node->uncertain_unlink.store(true, std::memory_order_release);
      parent->name_cache.invalidate();
      sub_->hidden_delete_queue_.enqueue(dst_path);
      LOG_WARN("mount-scoped hide_inode uncertain error (` -> `, err=`); "
               "retaining WAL intent and isolating inode",
               src_path, dst_path, rr);
      return rr;
    }
    (void)sub_->unlink_intent_journal_.record_commit(hkey);
    parent->name_cache.invalidate();
    // P64 (G63-P0-17): Never pollute user directories with `.fuse_hiddenXXX`
    // (which breaks rmdir(2) on non-empty parent!) when mount-scoped hidden
    // namespace is active in CloudDrive mode — return the real error instead.
    if (is_cloud_drive_mode()) {
      LOG_WARN("mount-scoped hide_inode failed (` -> `, err=`); refusing user-dir .fuse_hidden fallback",
               src_path, dst_path, rr);
      return rr;
    }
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
                             parent_path, RENAME_NOREPLACE, nullptr, false,
                             /*is_internal_hide=*/true);
    if (r == 0) {
      src_node->is_hidden = true;
      persist_mmap_inode(src_node, /*unlinked_override=*/true);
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
  // P52 (P1-06): Mount-scoped `.ossfs2-hidden/<mount_id>/...` inodes are
  // anchored to `mp_inode_` WITHOUT being inserted into `mp_inode_->children`.
  // Never hold root `/` `mp_inode_->inode_lock` across the remote S3 DELETE RTT!
  const bool unlock_root_across_rpc =
      (parent == mp_inode_) && inode->is_hidden &&
      MountHiddenNamespace::is_hidden_namespace_path(inode_path);

  std::unique_lock<std::shared_mutex> pl(parent->inode_lock, std::defer_lock);
  if (!unlock_root_across_rpc) pl.lock();
  std::unique_lock<std::shared_mutex> il(inode->inode_lock);

  if (inode->open_ref_cnt != 0) return;

  if (inode_path.empty()) {
    LOG_ERROR("fail to delete hidden object, nodeid: `, empty path",
              inode->nodeid);
    return;
  }

  // P30 (P1): Only delete objects belonging to our mount's hidden namespace
  // (or legacy .fuse_hidden fallback) and track SUBMIT -> COMMIT / QUARANTINE.
  if (MountHiddenNamespace::is_hidden_namespace_path(inode_path) &&
      !sub_->hidden_ns_.is_own_hidden_key(inode_path)) {
    LOG_WARN("skipping delete_hidden_inode on foreign mount hidden key `",
             inode_path);
    return;
  }
  const std::string owned_path(inode_path);
  (void)sub_->unlink_intent_journal_.record_submitted(owned_path,
                                                sub_->hidden_ns_.mount_id());
  if (unlock_root_across_rpc) {
    il.unlock();
  }
  int dr = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, owned_path);
  if (unlock_root_across_rpc) {
    il.lock();
    if (inode->open_ref_cnt != 0) return;
  }
  if (dr < 0 && dr != -ENOENT) {
    if (!unlock_root_across_rpc) {
      parent->name_cache.invalidate();
    }
    // P57 (N-P0-08): Do NOT write QUARANTINE on a single transient delete
    // timeout/EIO — that permanently bricks future mounts with -EBUSY! Keep
    // SUBMITTED in the WAL and retry via HiddenDeleteQueue exponential backoff.
    LOG_ERROR("fail to delete hidden object `, error: `, queuing backoff retry",
              owned_path, dr);
    sub_->hidden_delete_queue_.enqueue(owned_path);
    return;
  }
  (void)sub_->unlink_intent_journal_.record_commit(owned_path);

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
void OssFs::prepare_retained_detached_meta(Inode *inode,
                                           const std::string &full_path,
                                           bool local_only) {
  if (!inode) return;
  // P36: Final-close fence — if a newer final-release snapshot was already
  // recorded on this inode, never let a late precheck overwrite it.
  if (inode->retained_meta && inode->retained_meta->final_release_seen) {
    return;
  }
  auto rm = std::make_unique<RetainedDetachedMeta>();
  rm->active = true;
  rm->owner_generation = inode->binding_epoch.load(std::memory_order_acquire);
  inode->fill_statbuf(&rm->st);
  const bool pt_live = overlay_write_passthrough_stat(inode, &rm->st);
  rm->st.st_nlink = 0;
  clock_gettime(CLOCK_REALTIME, &rm->st.st_ctim);
  // P45-9: Symlinks are pinned via O_PATH|O_NOFOLLOW (open_ref_cnt == 0,
  // lookup_cnt > 0 -> local_only == true), so always snapshot symlink_target.
  if (inode->is_symlink() && options_.enable_symlink && !full_path.empty()) {
    std::string target;
    if (PERFORM_BACKGROUND_OBJ_REQUEST(this, get_symlink, full_path, target) ==
        0) {
      rm->symlink_target = std::move(target);
    }
  }
  const uint64_t obj_ep = inode->current_object_epoch();
  std::vector<std::string> xattr_names;
  bool got_list = sub_->xattr_cache_.get_list(inode->nodeid, obj_ep, &xattr_names);
  const bool is_unflushed_pending =
      inode->is_file() && static_cast<FileInode *>(inode)->pending_create;
  bool remote_type_checked = false;
  bool remote_type_matches = !is_unflushed_pending;
  auto verify_remote_type_once = [&]() -> bool {
    if (remote_type_checked) return remote_type_matches;
    remote_type_checked = true;
    if (is_unflushed_pending || !is_cloud_drive_mode()) {
      remote_type_matches = !is_unflushed_pending;
      return remote_type_matches;
    }
    // P26 (P0-3) + P29 (P0-11) + P33-10 (TosFuse 1a99b5e5f / 21266dca4):
    // Verify remote object type still matches inode->type from the unlink HEAD
    // EVEN when xattr_cache_ hits, and refresh rm->st from the same HEAD!
    struct stat rst {};
    int sr = stat_remote(full_path, &rst, nullptr);
    if (sr != 0) {
      remote_type_matches = false;
    } else if (inode->is_dir()) {
      remote_type_matches = S_ISDIR(rst.st_mode);
    } else if (inode->is_symlink()) {
      remote_type_matches = S_ISLNK(rst.st_mode);
    } else {
      remote_type_matches = S_ISREG(rst.st_mode);
    }
    if (remote_type_matches && sr == 0) {
      // Refresh retained stat from the same unlink HEAD (preserving nlink=0
      // and local dirty size/mtime when the file has unflushed writes).
      const bool local_dirty =
          inode->is_file() &&
          (static_cast<FileInode *>(inode)->is_dirty || pt_live);
      if (!local_dirty) {
        rm->st.st_size = rst.st_size;
        rm->st.st_mtim = rst.st_mtim;
      }
      if (rst.st_mode != 0) {
        rm->st.st_mode =
            (rst.st_mode & 07777) | Attribute::get_file_type_bits(inode->type);
      }
      rm->st.st_uid = rst.st_uid;
      rm->st.st_gid = rst.st_gid;
      rm->st.st_nlink = 0;
    }
    return remote_type_matches;
  };
  bool xattrs_ok = is_unflushed_pending;
  if (local_only) {
    // P36-3: O_PATH / lookup-only retention snapshots local stat + cached
    // xattrs without issuing extra remote HEAD/listxattr RPCs on closed unlink.
    xattrs_ok =
        is_unflushed_pending || got_list ||
        inode->is_xattrs_known_empty_fresh(options_.attr_timeout);
  } else if (!is_unflushed_pending && is_cloud_drive_mode()) {
    // Always run replacement-type check BEFORE binding cached or remote xattrs.
    if (verify_remote_type_once()) {
      xattrs_ok = true;
      if (!got_list &&
          !inode->is_xattrs_known_empty_fresh(options_.attr_timeout)) {
        std::string lbuf(4096, '\0');
        int lr = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, full_path,
                                                lbuf.data(), lbuf.size());
        if (lr == -ERANGE) {
          int lsz = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, full_path,
                                                   nullptr, 0);
          if (lsz > 0 && lsz <= 65536) {
            lbuf.assign(static_cast<size_t>(lsz), '\0');
            lr = PERFORM_BACKGROUND_OBJ_REQUEST(this, list_xattr, full_path,
                                                lbuf.data(), lbuf.size());
          }
        }
        if (lr >= 0) {
          size_t pos = 0;
          const size_t len = static_cast<size_t>(lr);
          while (pos < len) {
            size_t end = pos;
            while (end < len && lbuf[end] != '\0') ++end;
            if (end > pos) xattr_names.emplace_back(lbuf.data() + pos, end - pos);
            pos = end + 1;
          }
          got_list = true;
        } else if (lr != -ENOSYS && lr != -ENOTSUP && lr != -ENODATA) {
          xattrs_ok = false;
        }
      }
    } else {
      xattrs_ok = false;
      xattr_names.clear();
    }
  } else if (!is_unflushed_pending) {
    xattrs_ok = true;
  }

  size_t total_xattr_bytes = 0;
  if (xattrs_ok) {
    for (const auto &xn : xattr_names) {
      std::string xv;
      if (sub_->xattr_cache_.get(inode->nodeid, obj_ep, xn, &xv) ==
          XAttrCache::LookupResult::kHitValue) {
        total_xattr_bytes += xn.size() + xv.size();
        rm->xattrs[xn] = std::move(xv);
      } else if (!local_only && !is_unflushed_pending && is_cloud_drive_mode()) {
        std::string vbuf(4096, '\0');
        int gr = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, full_path,
                                                xn.c_str(), vbuf.data(),
                                                vbuf.size());
        if (gr == -ERANGE) {
          int vsz = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, full_path,
                                                   xn.c_str(), nullptr, 0);
          if (vsz >= 0 && vsz <= 65536) {
            vbuf.assign(static_cast<size_t>(vsz), '\0');
            gr = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_xattr, full_path,
                                                xn.c_str(), vbuf.data(),
                                                vbuf.size());
          }
        }
        if (gr >= 0) {
          vbuf.resize(static_cast<size_t>(gr));
          total_xattr_bytes += xn.size() + vbuf.size();
          rm->xattrs[xn] = std::move(vbuf);
        } else if (gr != -ENODATA && gr != -ENOSYS && gr != -ENOTSUP) {
          xattrs_ok = false;
          break;
        }
      }
    }
  }
  if (inode->is_file()) {
    auto *fi = static_cast<FileInode *>(inode);
    for (const auto &op : fi->pending_xattr_ops) {
      if (op.is_remove) {
        auto it = rm->xattrs.find(op.name);
        if (it != rm->xattrs.end()) {
          size_t b = it->first.size() + it->second.size();
          total_xattr_bytes =
              (total_xattr_bytes > b) ? (total_xattr_bytes - b) : 0;
          rm->xattrs.erase(it);
        }
      } else {
        auto it = rm->xattrs.find(op.name);
        if (it != rm->xattrs.end()) {
          size_t old_b = it->first.size() + it->second.size();
          total_xattr_bytes =
              (total_xattr_bytes > old_b) ? (total_xattr_bytes - old_b) : 0;
        }
        total_xattr_bytes += op.name.size() + op.value.size();
        rm->xattrs[op.name] = op.value;
      }
      rm->local_xattr_modified = true;
    }
  }
  if (xattrs_ok && rm->try_charge_xattr_budget(total_xattr_bytes)) {
    rm->has_xattrs = true;
  } else {
    // Degrade only xattrs on replacement-type mismatch / remote error / budget
    // exhaustion while preserving retained stat (P33-10 / ByteFuse P1-5).
    rm->xattrs.clear();
    rm->has_xattrs = false;
  }
  inode->set_retained_meta(std::move(rm));
}

int OssFs::unlink(uint64_t parent, std::string_view name, uid_t caller_uid,
                  gid_t caller_gid) {
  RequestCpuScope cpu_scope(CpuOpCategory::kMeta);
  RequestStageTraceGuard stage_guard(RequestStage38::kPathLockAcquire);
  OpRpcCounterScope rpc_scope(AmplifiedOpKind::kUnlink, nullptr,
                              /*record_on_zero=*/false);
  LOG_INFO("unlink. parent: `, name `", parent, name);
  if (options_.readonly) return -EROFS;

  GET_PARENT_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent, name);
  std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> cont_unlink_grant;
  {
    std::string full_lock_path = ref.parent_path;
    if (!full_lock_path.empty() && full_lock_path.back() != '/') {
      full_lock_path.push_back('/');
    }
    full_lock_path.append(name.data(), name.size());
    // P29 (NEW-P0-13): Protect mount-scoped `.ossfs2-hidden` namespace from
    // user-initiated unlink destruction.
    if (MountHiddenNamespace::overlaps_hidden_dir(full_lock_path)) {
      return -EACCES;
    }
    AsyncContinuationPathLock::LockTarget ut;
    ut.nodeid = parent;
    ut.mode = AsyncContinuationPathLock::LockMode::kWrite;
    ut.leaf_name.assign(name.data(), name.size());
    int clr = acquire_continuation_path_lock({ut}, &cont_unlink_grant);
    if (clr < 0) return clr;
  }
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
  // P57 (N-P0-12): POSIX unlink(2) on a directory MUST return -EISDIR
  // (only rmdir(2) removes directories and returns -ENOTEMPTY when non-empty).
  if (child->is_dir()) {
    return -EISDIR;
  }

  if (is_hdfs_mode()) {
    // HDFS-specific: check permission on the child inode rather than parent
    // directory. HDFS NameNode enforces the real permission on unlink RPC;
    // this pre-check is a fast-path rejection to avoid unnecessary RPCs.
    int r = check_permission(PermOp::Unlink, child, caller_uid, caller_gid);
    if (r < 0) return r;
  }

  // P23 (P0-9) / G71-P0-09: Check if this unlink removes one link of a
  // shared-inode hardlink group (file or symlink) so surviving links stay live
  // with the exact same st_ino.
  bool is_secondary_alias = false;
  bool has_surviving_hardlink = false;
  if (child->is_file() || child->is_symlink()) {
    std::lock_guard<std::mutex> ml(inodes_map_lck_);
    if (parent_inode->has_alias_child(name, child)) {
      is_secondary_alias = true;
      has_surviving_hardlink = true;
    } else if (!child->hardlink_aliases.empty()) {
      has_surviving_hardlink = true;
    }
  }

  auto full_path = ref.parent_path;
  if (full_path.back() != '/') full_path.append("/");
  full_path.append(name.data(), name.size());

  // P29 (P0-5): Zero-RPC detach for `creat() -> unlink()` on an unflushed
  // `pending_create` file! Never call `hide_inode()` (which fails with
  // `-ENOENT` trying to rename a nonexistent remote object!) nor remote DELETE.
  if (!has_surviving_hardlink && child->is_file() &&
      static_cast<FileInode *>(child)->pending_create) {
    auto *cfi = static_cast<FileInode *>(child);
    if (child->open_ref_cnt > 0 || child->lookup_cnt > 0) {
      prepare_retained_detached_meta(child, full_path,
                                     /*local_only=*/child->open_ref_cnt == 0);
    }
    cfi->pending_create = false;
    cfi->is_unlinked_tmpfile = true;
    {
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      child->is_stale = true;
      parent_inode->erase_child_node(name, child->nodeid);
    }
    parent_inode->name_cache.record_remove(name);
    parent_inode->stateless_eof_off.store(-1, std::memory_order_release);
    parent_inode->stateless_eof_ms.store(0, std::memory_order_release);
    evict_stateless_dir_handle(parent);
    const uint64_t detached_nid = child->nodeid;
    sub_->xattr_cache_.invalidate_node(detached_nid);
    {
      struct timespec now {};
      clock_gettime(CLOCK_REALTIME, &now);
      (void)VersionedAttrCacheCoordinator::global()
          .try_update_parent_time_ordered(*parent_inode, now,
                                          /*is_local_mutation=*/true);
      (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.parent_path, 0, &now);
    }
    cl.unlock();
    pl.unlock();
    notify_passthrough_invalidate(detached_nid);
    LOG_INFO("unlink zero-RPC detached pending_create file `, nodeid `",
             full_path, detached_nid);
    return 0;
  }

  if (!has_surviving_hardlink && enable_hide_inode() && child->is_file() &&
      child->open_ref_cnt > 0) {
    int hr = hide_inode(parent_inode, child, ref.parent_path);
    if (hr == 0) {
      // P38-4: Run uniform parent timestamp/coalescer/prefetch/stateless-dir
      // invalidation on the hide_inode() fast path too!
      struct timespec now {};
      clock_gettime(CLOCK_REALTIME, &now);
      (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
          *parent_inode, now, /*is_local_mutation=*/true);
      (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.parent_path, 0, &now);
      parent_inode->stateless_eof_off.store(-1, std::memory_order_release);
      parent_inode->stateless_eof_ms.store(0, std::memory_order_release);
      SharedPrefetchPool::global().invalidate_path(
          SharedPrefetchPool::mount_id_for_ptr(this), full_path);
    } else {
      parent_inode->name_cache.invalidate();
    }
    return hr;
  }

  // P20 (P0-10) / P23 (P0-10) / P36-3: Snapshot RetainedDetachedMeta for open
  // handles (full remote check + cold xattr hydration) AND for O_PATH/cwd
  // pinned inodes (`open_ref_cnt == 0 && lookup_cnt > 0`, zero extra RPCs).
  if (!has_surviving_hardlink &&
      (child->open_ref_cnt > 0 || child->lookup_cnt > 0)) {
    prepare_retained_detached_meta(child, full_path,
                                   /*local_only=*/child->open_ref_cnt == 0);
  }

  // P45-9: Lookup-to-Open / O_PATH retention on unlink() for regular files
  // with `open_ref_cnt == 0 && lookup_cnt > 0`: reserve a slot in
  // overwrite_retention_ BEFORE issuing remote hidden rename; fall back to
  // normal remote delete_object() when the 128-slot cap is full or rename fails.
  bool did_retain_lookup = false;
  bool reserved_retain_slot = false;
  DEFER({
    if (reserved_retain_slot) release_overwrite_retention_slot();
  });
  std::string retained_hpath;
  RetainedReadEntry pending_retain_entry;
  const bool need_retain_lookup = !has_surviving_hardlink &&
                                  enable_hide_inode() && child->is_file() &&
                                  child->open_ref_cnt == 0 &&
                                  child->lookup_cnt > 0;
  if (need_retain_lookup && try_reserve_overwrite_retention_slot()) {
    reserved_retain_slot = true;
    (void)ensure_hidden_namespace_dir_ready();
    std::string hkey = sub_->hidden_ns_.make_hidden_key(
        child->nodeid, hidden_inode_seq_.fetch_add(1));
    std::string hpath =
        (!hkey.empty() && hkey[0] == '/') ? hkey : ("/" + hkey);
    const std::string orig_etag = get_inode_etag(child).to_string();
    (void)sub_->unlink_intent_journal_.record_prepare_v2(
        hpath, sub_->hidden_ns_.mount_id(), orig_etag);
    int hr = rename_file(full_path, hpath, /*dst_exists=*/false);
    if (hr == 0) {
      std::string retained_etag = orig_etag;
      std::string copied_hidden_etag;
      if (sub_->rename_copy_etag_handoff_.consume(hpath, &copied_hidden_etag)) {
        retained_etag = std::move(copied_hidden_etag);
      }
      did_retain_lookup = true;
      retained_hpath = hpath;
      pending_retain_entry.nodeid = child->nodeid;
      pending_retain_entry.binding_epoch =
          child->binding_epoch.load(std::memory_order_acquire);
      pending_retain_entry.original_path = full_path;
      pending_retain_entry.hidden_key = hpath;
      pending_retain_entry.etag = std::move(retained_etag);
      pending_retain_entry.size = child->attr.size;
    } else {
      parent_inode->name_cache.invalidate();
      const bool uncertain_err =
          (hr == -ETIMEDOUT || hr == -ECONNRESET || hr == -EIO ||
           hr == -EAGAIN || hr == -EPIPE);
      if (uncertain_err) {
        // P57 (N-P0-08) + P64 (G63-P0-17): Retain WAL intent, fence child via
        // uncertain_unlink, and FAIL CLOSED — NEVER proceed to delete_object()
        // after an uncertain hidden rename!
        child->uncertain_unlink.store(true, std::memory_order_release);
        sub_->hidden_delete_queue_.enqueue(hpath);
        release_overwrite_retention_slot();
        reserved_retain_slot = false;
        return hr;
      } else {
        (void)sub_->unlink_intent_journal_.record_commit(hpath);
      }
      release_overwrite_retention_slot();
      reserved_retain_slot = false;
    }
  }

  int r = 0;
  if (!did_retain_lookup) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, full_path);
    if (r < 0 && r != -ENOENT) {
      // P46-11a: Invalidate parent DirectoryNameCache on ambiguous remote
      // delete failure so positive/negative snapshots cannot serve stale state.
      parent_inode->name_cache.invalidate();
      child->clear_retained_meta();
      LOG_ERROR("fail to delete ` on the cloud", full_path);
      return r;
    }
  }

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    if (has_surviving_hardlink && (child->is_file() || child->is_symlink())) {
      if (is_secondary_alias) {
        parent_inode->erase_alias_child(name, child);
        auto &als = child->hardlink_aliases;
        als.erase(std::remove_if(als.begin(), als.end(),
                                 [&](const auto &p) {
                                   return p.first == parent && p.second == name;
                                 }),
                  als.end());
      } else {
        // Primary link unlinked: promote the first surviving alias to primary!
        parent_inode->erase_child_node(name, child->nodeid);
        bool promoted = false;
        while (!child->hardlink_aliases.empty() && !promoted) {
          auto next_al = child->hardlink_aliases.front();
          child->hardlink_aliases.erase(child->hardlink_aliases.begin());
          auto pit = global_inodes_map_.find(next_al.first);
          if (pit != global_inodes_map_.end() && pit->second &&
              pit->second->is_dir()) {
            auto *alt_dir = static_cast<DirInode *>(pit->second);
            alt_dir->erase_alias_child(next_al.second, child);
            child->parent_nodeid = next_al.first;
            child->parent = alt_dir;
            child->name = next_al.second;
            alt_dir->add_child_node_directly(child);
            promoted = true;
            if (child->is_file()) {
              auto *cfi = static_cast<FileInode *>(child);
              if (write_mode() == WriteMode::Random && cfi->rw_ctx != nullptr) {
                std::vector<std::string_view> comps;
                for (Inode *cur = cfi; cur && cur->nodeid != kMountPointNodeId;
                     cur = cur->parent) {
                  comps.push_back(cur->name);
                }
                std::string ppath = "/";
                for (auto cit = comps.rbegin(); cit != comps.rend(); ++cit) {
                  if (ppath.size() > 1) ppath.push_back('/');
                  ppath.append(cit->data(), cit->size());
                }
                cfi->rw_ctx->upload_path = std::move(ppath);
              }
            }
          }
        }
        if (!promoted) {
          child->is_stale = true;
        }
      }
      if (child->cached_nlink > 1) child->cached_nlink--;
      child->touch_ctime();
    } else {
      if (did_retain_lookup) {
        if (!commit_overwrite_retention_slot(std::move(pending_retain_entry),
                                             &reserved_retain_slot)) {
          sub_->hidden_delete_queue_.enqueue(retained_hpath);
        }
      }
      child->is_stale = true;
    }
  }
  parent_inode->name_cache.record_remove(name);
  parent_inode->name_mutation_epoch.fetch_add(1, std::memory_order_acq_rel);
  parent_inode->stateless_eof_off.store(-1, std::memory_order_release);
  parent_inode->stateless_eof_ms.store(0, std::memory_order_release);
  {
    struct timespec now {};
    clock_gettime(CLOCK_REALTIME, &now);
    const bool parent_was_future =
        VersionedAttrCacheCoordinator::compare_timespec(
            now, parent_inode->attr.mtime) < 0;
    (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
        *parent_inode, now, /*is_local_mutation=*/true);
    (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.parent_path, 0, &now);
    if (parent_was_future && is_cloud_drive_mode() &&
        !ref.parent_path.empty()) {
      int64_t now_ms = static_cast<int64_t>(now.tv_sec) * 1000LL +
                       static_cast<int64_t>(now.tv_nsec) / 1000000LL;
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, ref.parent_path,
                                           now_ms, -1);
    }
  }
  SharedPrefetchPool::global().invalidate_path(
      SharedPrefetchPool::mount_id_for_ptr(this), full_path);
  if (!child->is_dir()) {
    notify_passthrough_invalidate(child->nodeid);
  }

  return 0;
}

// P27 (P1-7, ByteFuse GetNodeDiagnosticInfo) + P34-6: Strictly read-only,
// non-blocking exact inode diagnostic peek using std::try_to_lock on BOTH
// inodes_map_lck_ and inode_lock, copying fields under locks and formatting
// JSON strictly outside locks with monotonic `runtime_id`.
std::string OssFs::inspect_node_exact(uint64_t nodeid, uint64_t expected_gen) {
  auto esc = [](std::string_view sv) {
    std::string r;
    r.reserve(sv.size());
    for (char c : sv) {
      if (c == '"' || c == '\\') r.push_back('\\');
      if (static_cast<unsigned char>(c) >= 0x20) r.push_back(c);
    }
    return r;
  };

  struct Snap {
    bool busy = false;
    bool found = false;
    bool gen_mismatch = false;
    bool lock_contended = false;
    uint64_t obj_epoch = 0;
    uint64_t bind_epoch = 0;
    uint64_t parent_nodeid = 0;
    uint64_t lookup_cnt = 0;
    uint64_t ref_ctr = 0;
    int open_ref_cnt = 0;
    bool stale = false;
    bool hidden = false;
    bool xattr_empty = false;
    bool sys_xattr_empty = false;
    bool attr_valid = false;
    bool has_retained = false;
    bool is_file = false;
    bool is_dirty = false;
    bool pending_create = false;
    size_t hardlink_alias_count = 0;
    uint64_t size = 0;
    uint32_t mode = 0;
    int64_t mtime_sec = 0;
    std::string type_str;
    std::string name;
    std::string etag;
  } snap;

  {
    std::unique_lock<std::mutex> map_lk(inodes_map_lck_, std::try_to_lock);
    if (!map_lk.owns_lock()) {
      snap.busy = true;
    } else {
      auto it = global_inodes_map_.find(nodeid);
      if (it != global_inodes_map_.end() && it->second) {
        Inode *inode = it->second;
        snap.found = true;
        snap.obj_epoch = inode->object_epoch.load(std::memory_order_acquire);
        snap.bind_epoch = inode->binding_epoch.load(std::memory_order_acquire);
        if (expected_gen != 0 && expected_gen != snap.bind_epoch) {
          snap.gen_mismatch = true;
        } else {
          snap.type_str = Inode::inode_type_to_string(inode->type);
          snap.parent_nodeid = inode->parent_nodeid;
          snap.lookup_cnt = inode->lookup_cnt;
          snap.ref_ctr = inode->ref_ctr;
          snap.stale = inode->is_stale.load(std::memory_order_acquire);
          snap.hidden = inode->is_hidden.load(std::memory_order_acquire);
          snap.xattr_empty =
              inode->xattrs_known_empty.load(std::memory_order_acquire);
          snap.sys_xattr_empty =
              inode->sys_xattrs_known_empty.load(std::memory_order_acquire);
          std::shared_lock<std::shared_mutex> rl(inode->inode_lock,
                                                 std::try_to_lock);
          if (rl.owns_lock()) {
            snap.open_ref_cnt = inode->open_ref_cnt;
            snap.attr_valid = inode->is_attr_valid(options_.attr_timeout);
            snap.has_retained = inode->has_retained_detached_meta();
            snap.name = inode->name;
            snap.size = inode->attr.size;
            snap.mode = static_cast<uint32_t>(inode->get_mode());
            snap.mtime_sec = static_cast<int64_t>(inode->attr.mtime.tv_sec);
            snap.hardlink_alias_count = inode->hardlink_aliases.size();
            if (inode->is_file()) {
              const auto *fi = static_cast<const FileInode *>(inode);
              snap.is_file = true;
              snap.is_dirty = fi->is_dirty;
              snap.pending_create = fi->pending_create;
              snap.etag = fi->etag.to_string();
            }
          } else {
            snap.lock_contended = true;
          }
        }
      }
    }
  }

  if (snap.busy) {
    return "{\"found\":false,\"busy\":true,\"ex_tempfail\":true,\"runtime_id\":" +
           std::to_string(runtime_id_) + ",\"nodeid\":" +
           std::to_string(nodeid) + "}";
  }
  if (!snap.found) {
    return "{\"found\":false,\"runtime_id\":" + std::to_string(runtime_id_) +
           ",\"nodeid\":" + std::to_string(nodeid) + "}";
  }
  if (snap.gen_mismatch) {
    return "{\"found\":false,\"generation_mismatch\":true,\"runtime_id\":" +
           std::to_string(runtime_id_) + ",\"nodeid\":" +
           std::to_string(nodeid) + ",\"expected_gen\":" +
           std::to_string(expected_gen) + ",\"actual_gen\":" +
           std::to_string(snap.bind_epoch) + "}";
  }

  std::string out = "{\"found\":true,\"readonly_peek\":true,\"runtime_id\":" +
                    std::to_string(runtime_id_) + ",\"nodeid\":" +
                    std::to_string(nodeid);
  out += ",\"type\":\"" + snap.type_str + "\"";
  out += ",\"parent_nodeid\":" + std::to_string(snap.parent_nodeid);
  out += ",\"is_stale\":" + std::string(snap.stale ? "true" : "false");
  out += ",\"is_hidden\":" + std::string(snap.hidden ? "true" : "false");
  out += ",\"object_epoch\":" + std::to_string(snap.obj_epoch);
  out += ",\"binding_epoch\":" + std::to_string(snap.bind_epoch);
  out += ",\"lookup_cnt\":" + std::to_string(snap.lookup_cnt);
  out += ",\"ref_ctr\":" + std::to_string(snap.ref_ctr);
  out += ",\"xattrs_known_empty\":" +
         std::string(snap.xattr_empty ? "true" : "false");
  out += ",\"sys_xattrs_known_empty\":" +
         std::string(snap.sys_xattr_empty ? "true" : "false");
  if (!snap.lock_contended) {
    out += ",\"lock_contended\":false";
    out += ",\"open_ref_cnt\":" + std::to_string(snap.open_ref_cnt);
    out += ",\"attr_valid\":" + std::string(snap.attr_valid ? "true" : "false");
    out += ",\"has_retained_meta\":" +
           std::string(snap.has_retained ? "true" : "false");
    out += ",\"name\":\"" + esc(snap.name) + "\"";
    out += ",\"size\":" + std::to_string(snap.size);
    out += ",\"mode\":" + std::to_string(snap.mode);
    out += ",\"mtime_sec\":" + std::to_string(snap.mtime_sec);
    if (snap.is_file) {
      out += ",\"is_dirty\":" + std::string(snap.is_dirty ? "true" : "false");
      out += ",\"pending_create\":" +
             std::string(snap.pending_create ? "true" : "false");
      out += ",\"hardlink_alias_count\":" +
             std::to_string(snap.hardlink_alias_count);
      out += ",\"etag\":\"" + esc(snap.etag) + "\"";
    }
  } else {
    out += ",\"lock_contended\":true";
  }
  out += "}";
  return out;
}

std::string OssFs::inspect_nodetable_paginated(uint64_t start_inode,
                                               size_t limit) {
  if (limit == 0) limit = 64;
  if (limit > 2048) limit = 2048;
  struct Row {
    uint64_t nodeid = 0;
    uint64_t parent_nodeid = 0;
    uint64_t lookup_cnt = 0;
    uint64_t open_ref_cnt = 0;
    uint64_t size = 0;
    bool is_dir = false;
    bool is_stale = false;
    bool lock_contended = false;
  };
  std::vector<uint64_t> keys;
  size_t total_nodes = 0;
  {
    std::unique_lock<std::mutex> map_lk(inodes_map_lck_, std::try_to_lock);
    if (!map_lk.owns_lock()) {
      return "{\"busy\":true,\"ex_tempfail\":true,\"runtime_id\":" +
             std::to_string(runtime_id_) + ",\"total\":0,\"count\":0,\"nodes\":[]}";
    }
    total_nodes = global_inodes_map_.size();
    keys.reserve(total_nodes);
    for (const auto &kv : global_inodes_map_) {
      if (kv.first >= start_inode && kv.second) {
        keys.push_back(kv.first);
      }
    }
  }
  std::sort(keys.begin(), keys.end());
  const size_t want_n = std::min(limit, keys.size());
  const uint64_t next_cursor =
      (want_n < keys.size()) ? keys[want_n] : 0ULL;
  // P38-6 + P69 (G63-P1-25): Strict non-blocking `try_to_lock` time-sliced
  // diagnostic scan (`include_attr`, `deferred_reply_count`) so admin queries
  // NEVER block behind hot metadata writers!
  std::vector<Row> all;
  all.reserve(want_n);
  size_t idx = 0;
  bool slice_busy = false;
  while (idx < want_n) {
    std::unique_lock<std::mutex> map_lk(inodes_map_lck_, std::try_to_lock);
    if (!map_lk.owns_lock()) {
      slice_busy = true;
      break;
    }
    const auto slice_start = std::chrono::steady_clock::now();
    for (; idx < want_n; ++idx) {
      auto it = global_inodes_map_.find(keys[idx]);
      if (it == global_inodes_map_.end() || !it->second) continue;
      Inode *in = it->second;
      Row row;
      row.nodeid = in->nodeid;
      row.parent_nodeid = in->parent_nodeid;
      row.lookup_cnt = static_cast<uint64_t>(in->lookup_cnt);
      row.is_dir = in->is_dir();
      row.is_stale = in->is_stale.load(std::memory_order_acquire);
      std::shared_lock<std::shared_mutex> rl(in->inode_lock, std::try_to_lock);
      if (rl.owns_lock()) {
        row.open_ref_cnt =
            static_cast<uint64_t>(in->open_ref_cnt > 0 ? in->open_ref_cnt : 0);
        row.size = in->attr.size;
      } else {
        row.lock_contended = true;
      }
      all.push_back(row);
      if (((idx + 1) & 31u) == 0) {
        auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                              std::chrono::steady_clock::now() - slice_start)
                              .count();
        if (elapsed_us >= 500) {
          ++idx;
          break;
        }
      }
    }
    map_lk.unlock();
    if (idx < want_n && photon::CURRENT != nullptr) {
      photon::thread_yield();
    }
  }
  const size_t emit_n = all.size();
  const uint64_t eff_next =
      (slice_busy && idx < keys.size()) ? keys[idx] : next_cursor;
  std::string out = "{\"runtime_id\":" + std::to_string(runtime_id_) +
                    ",\"busy\":" + std::string(slice_busy ? "true" : "false") +
                    ",\"total\":" + std::to_string(total_nodes) +
                    ",\"start_inode\":" + std::to_string(start_inode) +
                    ",\"limit\":" + std::to_string(limit) +
                    ",\"count\":" + std::to_string(emit_n) +
                    ",\"next_cursor\":" + std::to_string(eff_next) +
                    ",\"deferred_reply_count\":0,\"nodes\":[";
  for (size_t i = 0; i < emit_n; ++i) {
    if (i > 0) out.push_back(',');
    const auto &r = all[i];
    out += "{\"nodeid\":" + std::to_string(r.nodeid) +
           ",\"parent_nodeid\":" + std::to_string(r.parent_nodeid) +
           ",\"lookup_cnt\":" + std::to_string(r.lookup_cnt) +
           ",\"open_ref_cnt\":" + std::to_string(r.open_ref_cnt) +
           ",\"size\":" + std::to_string(r.size) +
           ",\"is_dir\":" + std::string(r.is_dir ? "true" : "false") +
           ",\"is_stale\":" + std::string(r.is_stale ? "true" : "false") +
           ",\"lock_contended\":" +
           std::string(r.lock_contended ? "true" : "false") + "}";
  }
  out += "]}";
  return out;
}

uint64_t OssFs::allocate_nodeid() {
  if (persistent_nodeid_mgr_) {
    int err = 0;
    uint64_t nid = persistent_nodeid_mgr_->next_id(&err);
    if (err == 0 && nid != PersistentNodeIdManager::kUnknownNodeId) {
      if (id_manager_) {
        id_manager_->advance_to(nid + 1);
      }
      return nid;
    }
    LOG_WARN(
        "PersistentNodeIdManager::next_id failed (err=`), falling back to "
        "in-memory id_manager_",
        err);
  }
  return id_manager_->next_id();
}

int OssFs::open_mmap_node_table(const std::string &table_path,
                                const std::string &wal_path,
                                size_t initial_slots) {
  auto tbl = std::make_unique<MmapNodeTable>();
  int rc = tbl->open_or_recover(table_path, wal_path, initial_slots);
  if (rc != 0) return rc;

  // P47-1: Reset previous PersistentNodeIdManager before replacing
  // global_meta_store_.
  persistent_nodeid_mgr_.reset();

  // P43-2 + P43-3 + P47-1/3/5: Open companion A/B GlobalMetaStore (`meta`),
  // OpLogStore (`oplog.table`), PersistedDirCursorStore (`dir_cursors.mmap`),
  // and checksum-protected PosixLockManager persistence (`posix_locks.bin`)
  // in the same state directory as `table_path`.
  std::string state_dir;
  size_t slash = table_path.rfind('/');
  if (slash != std::string::npos && slash > 0) {
    state_dir = table_path.substr(0, slash);
  }
  uint64_t meta_high_nodeid = 2;
  if (!state_dir.empty()) {
    const uint64_t mid =
        std::max<uint64_t>(1, static_cast<uint64_t>(std::hash<std::string>{}(table_path)));
    auto gm = std::make_unique<GlobalMetaStore>();
    if (gm->open_or_create(state_dir, mid,
                           std::max<uint64_t>(2, tbl->next_nodeid()), 1) == 0) {
      uint64_t cur_epoch = 1;
      (void)gm->advance_epoch(&cur_epoch);
      if (auto mst = gm->get_state()) {
        meta_high_nodeid = std::max<uint64_t>(2, mst->max_nodeid);
      }
      auto opl = std::make_unique<OpLogStore>();
      if (opl->init(state_dir, /*create_file=*/true, mid, cur_epoch, 4096) == 0) {
        oplog_store_ = std::move(opl);
      }
      global_meta_store_ = std::move(gm);
    }
    auto dcs = std::make_unique<PersistedDirCursorStore>();
    if (dcs->open_or_recover(state_dir + "/dir_cursors.mmap", 256) == 0) {
      auto recs = dcs->snapshot_all();
      const uint64_t min_next_fh = dcs->max_fh_id() + 1;
      uint64_t cur_fh = next_dir_fh_id_.load(std::memory_order_acquire);
      while (cur_fh < min_next_fh &&
             !next_dir_fh_id_.compare_exchange_weak(
                 cur_fh, min_next_fh, std::memory_order_acq_rel,
                 std::memory_order_acquire)) {
      }
      {
        std::lock_guard<std::mutex> dlk(dir_handles_mu_);
        sub_->recovered_dir_cursors_ = std::move(recs);
      }
      dir_cursor_store_ = std::move(dcs);
    }
    const std::string lock_path = state_dir + "/posix_locks.bin";
    int lrc = PosixLockManager::global().open_persist_file(
        lock_path, /*recover_existing=*/true);
    if (lrc == 0) {
      posix_lock_persist_path_ = lock_path;
    } else {
      LOG_WARN("Failed to open/recover PosixLockManager persist file `: err=`",
               lock_path, lrc);
    }
  }

  // P38-5 + P43-1: Collect persisted nodes and hydrate in strict ROOT-BFS
  // topological order so renamed directories (whose parent_nodeid > child_nodeid)
  // always hydrate parents before children, preserving kSymlink and open-unlinked
  // files!
  std::unordered_map<uint64_t, MmapNodeTable::NodeRecord> all_recs;
  std::unordered_map<uint64_t, std::vector<uint64_t>> children_by_parent;
  std::vector<MmapNodeTable::NodeRecord> open_unlinked_recs;
  uint64_t max_seen_nodeid = std::max<uint64_t>(2, tbl->next_nodeid());
  max_seen_nodeid = std::max<uint64_t>(max_seen_nodeid, meta_high_nodeid);
  if (id_manager_) {
    max_seen_nodeid =
        std::max<uint64_t>(max_seen_nodeid, id_manager_->peek_next_id());
  }

  tbl->for_each_node([&](const MmapNodeTable::NodeRecord &rec) {
    if (rec.nodeid <= kMountPointNodeId) return;
    if (rec.nodeid + 1 > max_seen_nodeid) max_seen_nodeid = rec.nodeid + 1;
    if (rec.unlinked) {
      if (rec.open_ref_cnt > 0) {
        open_unlinked_recs.push_back(rec);
      }
      return;
    }
    if (rec.name.empty()) return;
    all_recs[rec.nodeid] = rec;
    children_by_parent[rec.parent_nodeid].push_back(rec.nodeid);
  });

  auto to_snap = [](const MmapNodeTable::NodeRecord &rec) {
    UpgradeInodeSnapshot s;
    s.nodeid = rec.nodeid;
    s.parent_nodeid = rec.parent_nodeid;
    s.name = rec.name;
    if (rec.is_symlink || S_ISLNK(rec.mode)) {
      s.type = static_cast<uint8_t>(InodeType::kSymlink);
    } else if (rec.is_dir || S_ISDIR(rec.mode)) {
      s.type = static_cast<uint8_t>(InodeType::kDir);
    } else {
      s.type = static_cast<uint8_t>(InodeType::kFile);
    }
    s.size = rec.size;
    s.mtime_sec = rec.mtime_sec;
    s.mtime_nsec = rec.mtime_nsec;
    s.mode = rec.mode;
    s.uid = rec.uid;
    s.gid = rec.gid;
    s.lookup_cnt = rec.lookup_cnt > 0 ? rec.lookup_cnt : 1;
    s.is_hidden = rec.unlinked;
    s.is_unlinked_tmpfile = rec.unlinked;
    return s;
  };

  std::vector<UpgradeInodeSnapshot> ordered_snaps;
  ordered_snaps.reserve(all_recs.size() + open_unlinked_recs.size());
  std::deque<uint64_t> bfs_q;
  std::unordered_set<uint64_t> visited;
  bfs_q.push_back(kMountPointNodeId);
  visited.insert(kMountPointNodeId);
  while (!bfs_q.empty()) {
    uint64_t pid = bfs_q.front();
    bfs_q.pop_front();
    auto cit = children_by_parent.find(pid);
    if (cit == children_by_parent.end()) continue;
    std::sort(cit->second.begin(), cit->second.end());
    for (uint64_t cid : cit->second) {
      if (!visited.insert(cid).second) continue;
      auto rit = all_recs.find(cid);
      if (rit == all_recs.end()) continue;
      ordered_snaps.push_back(to_snap(rit->second));
      if (rit->second.is_dir || S_ISDIR(rit->second.mode)) {
        bfs_q.push_back(cid);
      }
    }
  }
  for (const auto &urec : open_unlinked_recs) {
    UpgradeInodeSnapshot s = to_snap(urec);
    if (s.parent_nodeid == 0 || visited.count(s.parent_nodeid) == 0) {
      s.parent_nodeid = kMountPointNodeId;
    }
    if (s.name.empty()) {
      s.name = ".ossfs_recovered_unlinked_" + std::to_string(s.nodeid);
    }
    ordered_snaps.push_back(std::move(s));
  }

  if (!ordered_snaps.empty()) {
    // P42-7: Conservatively latch mount_saw_security_capability_xattr_ on
    // crash recovery so pre-crash capability xattrs remain observable.
    mark_mount_saw_security_capability_xattr();
    (void)import_upgrade_inodes(ordered_snaps, max_seen_nodeid);
  } else if (id_manager_ && max_seen_nodeid > 2) {
    id_manager_->advance_to(max_seen_nodeid);
  }
  if (global_meta_store_) {
    (void)global_meta_store_->commit_nodeid_upper_bound(max_seen_nodeid);
    // P47-1: Instantiate batched PersistentNodeIdManager (1024-nodeid high-water
    // batches) restoring strictly above persisted upper bound so hot-path inode
    // allocation eliminates per-inode synchronous msync(MS_SYNC).
    persistent_nodeid_mgr_ = std::make_unique<PersistentNodeIdManager>(
        global_meta_store_.get(), PersistentNodeIdManager::kDefaultBatchSize);
    if (id_manager_) {
      id_manager_->advance_to(persistent_nodeid_mgr_->peek_next_id());
    }
  }
  mmap_node_table_ = std::move(tbl);
  return 0;
}

bool OssFs::dedup_fuse_oplog_lookup(uint64_t fuse_unique, uint32_t opcode,
                                    DoneOplogMap::ResultEntry *out,
                                    uint32_t slot_id) {
  if (fuse_unique == 0) return false;
  if (oplog_store_ && oplog_store_->is_open()) {
    OpLogStore::Record rec;
    if (oplog_store_->lookup(
            OpLogStore::Key{static_cast<int32_t>(slot_id), fuse_unique},
            &rec) &&
        rec.opcode == opcode) {
      if (out) {
        out->fuse_unique = rec.key.unique;
        out->opcode = rec.opcode;
        out->err = rec.result_err;
        out->state = (rec.status == OpLogStore::OpStatus::kReady)
                         ? OplogState::kReady
                         : OplogState::kDone;
        if (rec.payload.size() >= 16) {
          out->nodeid = oplog_le::get_u64(rec.payload.data());
          out->generation = oplog_le::get_u64(rec.payload.data() + 8);
        }
      }
      return true;
    }
  }
  if (!mmap_node_table_) return false;
  return mmap_node_table_->lookup_fuse_done(fuse_unique, opcode, out);
}

int OssFs::record_fuse_oplog_ready(uint64_t fuse_unique, uint32_t opcode,
                                   uint64_t nodeid, uint64_t generation,
                                   uint32_t *slot_out, uint32_t slot_id) {
  if (fuse_unique == 0) return 0;
  if (oplog_store_ && oplog_store_->is_open()) {
    OpLogStore::Record rec;
    rec.opcode = opcode;
    rec.key = OpLogStore::Key{static_cast<int32_t>(slot_id), fuse_unique};
    rec.payload.resize(16);
    oplog_le::put_u64(rec.payload.data(), nodeid);
    oplog_le::put_u64(rec.payload.data() + 8, generation);
    uint32_t slot = 0;
    int rc = oplog_store_->write_ready(rec, &slot);
    if (rc == 0 && slot_out) *slot_out = slot;
    return rc;
  }
  if (!mmap_node_table_) return 0;
  return mmap_node_table_->record_fuse_ready(fuse_unique, opcode, nodeid,
                                             generation, /*sync_wal=*/false);
}

void OssFs::record_fuse_oplog_done(uint64_t fuse_unique, uint32_t opcode,
                                   int32_t err, uint64_t nodeid,
                                   uint64_t generation, uint32_t slot_hint,
                                   uint32_t slot_id) {
  if (fuse_unique == 0) return;
  if (oplog_store_ && oplog_store_->is_open()) {
    OpLogStore::Key key{static_cast<int32_t>(slot_id), fuse_unique};
    uint32_t slot = slot_hint;
    if (slot == UINT32_MAX) {
      OpLogStore::Record existing;
      if (!oplog_store_->lookup(key, &existing, &slot)) {
        OpLogStore::Record r;
        r.opcode = opcode;
        r.key = key;
        if (oplog_store_->write_ready(r, &slot) != 0) slot = UINT32_MAX;
      }
    }
    if (slot != UINT32_MAX) {
      OpLogStore::Payload pl(16);
      oplog_le::put_u64(pl.data(), nodeid);
      oplog_le::put_u64(pl.data() + 8, generation);
      (void)oplog_store_->mark_done(slot, key, err, pl);
    }
  }
  if (!mmap_node_table_) return;
  (void)mmap_node_table_->record_fuse_done(fuse_unique, opcode, err, nodeid,
                                           generation, /*sync_wal=*/false);
}

void OssFs::mark_fuse_oplog_reclaimable(uint64_t fuse_unique, uint32_t opcode,
                                        uint32_t slot_hint, uint32_t slot_id) {
  if (fuse_unique == 0) return;
  if (oplog_store_ && oplog_store_->is_open()) {
    OpLogStore::Key key{static_cast<int32_t>(slot_id), fuse_unique};
    uint32_t slot = slot_hint;
    if (slot == UINT32_MAX) {
      OpLogStore::Record existing;
      if (!oplog_store_->lookup(key, &existing, &slot)) slot = UINT32_MAX;
    }
    if (slot != UINT32_MAX) {
      (void)oplog_store_->mark_reclaimable(slot, key);
    }
  }
  if (mmap_node_table_) {
    (void)mmap_node_table_->mark_fuse_reclaimable(fuse_unique, opcode);
  }
}

AsyncContinuationPathLock::ParentResolver
OssFs::make_continuation_parent_resolver() {
  return [this](uint64_t nid, uint64_t *parent_out,
                std::string *name_out) -> bool {
    std::lock_guard<std::mutex> lk(inodes_map_lck_);
    auto it = global_inodes_map_.find(nid);
    if (it == global_inodes_map_.end() || !it->second) return false;
    if (it->second->is_stale.load(std::memory_order_acquire)) return false;
    if (parent_out) *parent_out = it->second->parent_nodeid;
    if (name_out) *name_out = it->second->name;
    return true;
  };
}

AsyncContinuationPathLock::GenerationResolver
OssFs::make_continuation_gen_resolver() {
  return [this](uint64_t nid, uint64_t *gen_out) -> bool {
    std::lock_guard<std::mutex> lk(inodes_map_lck_);
    auto it = global_inodes_map_.find(nid);
    if (it == global_inodes_map_.end() || !it->second) return false;
    if (it->second->is_stale.load(std::memory_order_acquire)) return false;
    if (gen_out) {
      *gen_out = it->second->binding_epoch.load(std::memory_order_acquire);
    }
    return true;
  };
}

int OssFs::acquire_continuation_path_lock(
    const std::vector<AsyncContinuationPathLock::LockTarget> &targets,
    std::unique_ptr<AsyncContinuationPathLock::ScopedGrant> *grant_out) {
  if (grant_out) grant_out->reset();
  if (targets.empty()) return 0;

  struct WaitState {
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> done{false};
    int err = 0;
    AsyncContinuationPathLock::Grant grant;
  };
  auto st = std::make_shared<WaitState>();
  bool queued = false;
  uint64_t wid = sub_->async_path_lock_.run_with_paths_async(
      targets, make_continuation_parent_resolver(),
      [st](int err, AsyncContinuationPathLock::Grant g) {
        {
          std::lock_guard<std::mutex> lk(st->mu);
          st->err = err;
          st->grant = std::move(g);
          st->done.store(true, std::memory_order_release);
        }
        st->cv.notify_all();
      },
      &queued, make_continuation_gen_resolver());

  if (queued) {
    auto cancel_tok = FuseInterruptRegistry::current_token();
    uint64_t sleep_slice_us = 200;
    while (!st->done.load(std::memory_order_acquire)) {
      if (cancel_tok && cancel_tok->is_cancelled()) {
        (void)sub_->async_path_lock_.cancel_waiter(wid);
      }
      if (photon::CURRENT != nullptr) {
        // P42-8: Cross-vCPU-safe cooperative wait (never signal a Photon CV
        // from a foreign OS thread or vCPU).
        if (!st->done.load(std::memory_order_acquire)) {
          photon::thread_usleep(sleep_slice_us);
          if (sleep_slice_us < 2000) sleep_slice_us = std::min<uint64_t>(sleep_slice_us * 2, 2000);
        }
      } else {
        std::unique_lock<std::mutex> lk(st->mu);
        st->cv.wait_for(lk, std::chrono::milliseconds(5), [&]() {
          return st->done.load(std::memory_order_acquire);
        });
      }
    }
  }
  if (st->err != 0) {
    return st->err;
  }
  if (grant_out) {
    *grant_out = std::make_unique<AsyncContinuationPathLock::ScopedGrant>(
        &sub_->async_path_lock_, std::move(st->grant));
  } else {
    sub_->async_path_lock_.release(st->grant);
  }
  return 0;
}

// P42-5: Out-of-line staging disk usage update with persistent SharedStagingQuota
// tracking (released on truncate/close and ~OssFs()).
void OssFs::staging_disk_usage_update(int64_t old_bytes, int64_t new_bytes) {
  if (old_bytes < 0 || new_bytes < 0 || old_bytes == new_bytes) return;
  auto &sq = MountInstanceManager::global().shared_quota();
  const std::string mount_qid =
      "rw-" + std::to_string(SharedPrefetchPool::mount_id_for_ptr(this));
  if (new_bytes > old_bytes) {
    const uint64_t delta = static_cast<uint64_t>(new_bytes - old_bytes);
    staging_disk_usage_.fetch_add(delta, std::memory_order_relaxed);
    if (sq.snapshot().active_mounts > 0) {
      if (sq.try_acquire(mount_qid, delta, /*enforce_fairness=*/false)) {
        staging_quota_charged_.fetch_add(delta, std::memory_order_relaxed);
      }
    }
  } else {
    uint64_t delta = static_cast<uint64_t>(old_bytes - new_bytes);
    uint64_t cur = staging_disk_usage_.load(std::memory_order_relaxed);
    while (!staging_disk_usage_.compare_exchange_weak(
        cur, cur > delta ? cur - delta : 0, std::memory_order_relaxed)) {
    }
    uint64_t qcur = staging_quota_charged_.load(std::memory_order_relaxed);
    while (qcur > 0) {
      uint64_t rel = std::min(qcur, delta);
      if (staging_quota_charged_.compare_exchange_weak(
              qcur, qcur - rel, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        if (rel > 0) sq.release(mount_qid, rel);
        break;
      }
    }
  }
}

// P42-5: Flush largest non-busy dirty FileInode(s) to reclaim staging bytes
// during SharedStagingQuota EvictPhase::kDirty without risking inode_lock ABBA.
uint64_t OssFs::evict_largest_dirty_staging_bytes(uint64_t target_bytes) {
  if (write_mode_ != WriteMode::Random || target_bytes == 0) return 0;
  std::vector<uint64_t> dirty_ids = get_dirty_nodeids();
  if (dirty_ids.empty()) return 0;

  struct Cand {
    uint64_t nodeid = 0;
    uint64_t bytes = 0;
  };
  std::vector<Cand> cands;
  cands.reserve(dirty_ids.size());
  {
    std::lock_guard<std::mutex> lk(inodes_map_lck_);
    for (uint64_t nid : dirty_ids) {
      auto it = global_inodes_map_.find(nid);
      if (it == global_inodes_map_.end() || !it->second || !it->second->is_file()) {
        continue;
      }
      auto *fi = static_cast<FileInode *>(it->second);
      std::shared_lock<std::shared_mutex> sl(fi->inode_lock, std::try_to_lock);
      if (!sl.owns_lock() || !fi->rw_ctx || !fi->is_dirty || fi->is_stale ||
          fi->is_unlinked_tmpfile || fi->rw_ctx->write_passthrough_active) {
        continue;
      }
      uint64_t sb = fi->rw_ctx->staging_disk_bytes > 0
                        ? static_cast<uint64_t>(fi->rw_ctx->staging_disk_bytes)
                        : 0ULL;
      if (sb > 0) cands.push_back(Cand{nid, sb});
    }
  }
  std::sort(cands.begin(), cands.end(),
            [](const Cand &a, const Cand &b) { return a.bytes > b.bytes; });

  uint64_t freed_total = 0;
  for (const auto &c : cands) {
    if (freed_total >= target_bytes) break;
    auto ref = get_inode_ref(c.nodeid, InodeRefPathType::kPathTypeRead);
    DEFER(return_inode_ref(ref));
    if (!ref.inode || !ref.inode->is_file()) continue;
    auto *fi = static_cast<FileInode *>(ref.inode);
    // Non-blocking try_lock on BOTH flush_mu and inode_lock guarantees we
    // NEVER deadlock with the calling writer's own inode_lock!
    std::unique_lock<std::mutex> fl(fi->flush_mu, std::try_to_lock);
    if (!fl.owns_lock() || fi->flush_in_progress) continue;
    std::unique_lock<std::shared_mutex> wl(fi->inode_lock, std::try_to_lock);
    if (!wl.owns_lock() || !fi->rw_ctx || !fi->is_dirty || fi->is_stale ||
        fi->is_unlinked_tmpfile || fi->rw_ctx->write_passthrough_active) {
      continue;
    }
    const int64_t before = fi->rw_ctx->staging_disk_bytes;
    if (before <= 0) continue;
    fi->flush_in_progress = true;
    fi->flush_in_progress_atomic.store(true, std::memory_order_release);
    fl.unlock();
    auto tmp_writer = create_oss_writer(this, ref.inode_path, fi, O_WRONLY);
    int fr = tmp_writer ? tmp_writer->flush() : -EIO;
    const int64_t after = fi->rw_ctx ? fi->rw_ctx->staging_disk_bytes : 0;
    wl.unlock();
    {
      std::lock_guard<std::mutex> fl2(fi->flush_mu);
      fi->flush_in_progress = false;
      fi->flush_in_progress_atomic.store(false, std::memory_order_release);
      fi->last_flush_err = fr;
      fi->flush_gen++;
    }
    fi->flush_cv.notify_all();
    if (fr == 0 && before > after) {
      freed_total += static_cast<uint64_t>(before - after);
    }
  }
  return freed_total;
}

// ============================================================================
// P2-3: Out-of-line OssFs::Subsystems Pimpl accessors & helpers (isolating 15
// heavy subsystem headers from fs.h).
// ============================================================================

uint64_t OssFs::snapshot_symlink_node_epoch(uint64_t nodeid) const {
  return sub_->symlink_split_epochs_.read_begin(nodeid);
}

uint64_t OssFs::snapshot_symlink_global_epoch() const {
  return sub_->symlink_split_epochs_.read_begin_global();
}

PreMountGuardFs &OssFs::premount_guard() { return sub_->premount_guard_; }

AsyncContinuationPathLock &OssFs::async_path_lock() {
  return sub_->async_path_lock_;
}

XAttrCache &OssFs::xattr_cache() { return sub_->xattr_cache_; }

const XAttrCache &OssFs::xattr_cache() const { return sub_->xattr_cache_; }

const MountHiddenNamespace &OssFs::hidden_namespace() const {
  return sub_->hidden_ns_;
}

OverwriteRetentionTable &OssFs::overwrite_retention() {
  return sub_->overwrite_retention_;
}

UnlinkIntentJournal &OssFs::unlink_intent_journal() {
  return sub_->unlink_intent_journal_;
}

clouddrive::SymlinkSplitEpochFence &OssFs::symlink_split_epochs() {
  return sub_->symlink_split_epochs_;
}

HiddenDeleteQueue &OssFs::hidden_delete_queue() {
  return sub_->hidden_delete_queue_;
}

RenameCopyEtagHandoff &OssFs::rename_copy_etag_handoff() {
  return sub_->rename_copy_etag_handoff_;
}

NodeAdmissionQueue &OssFs::node_admission_queue() {
  return sub_->node_admission_queue_;
}

AsyncPathLockTable &OssFs::async_path_locks() {
  return sub_->async_path_locks_;
}

NodeTableReclaimer &OssFs::node_reclaimer() { return sub_->node_reclaimer_; }

ParentDirMetaCoalescer &OssFs::parent_meta_coalescer() {
  return sub_->parent_meta_coalescer_;
}

clouddrive::DirectoryNlinkTracker &OssFs::dir_nlink_tracker() {
  return sub_->dir_nlink_tracker_;
}

bool OssFs::init_unlink_intent_journal(const std::string &path) {
  return sub_->unlink_intent_journal_.open(path);
}

void OssFs::add_new_inode_to_global_map(Inode *inode,
                                        NodeBudgetReservation *res) {
  bool inserted = global_inodes_map_.emplace(inode->nodeid, inode).second;
  if (inserted) {
    if (res && res->active) {
      sub_->node_budget_account_.commit_pending(res);
    } else {
      const uint64_t est = sizeof(FileInode) + inode->name.size() + 64;
      NodeBudgetReservation auto_res;
      if (sub_->node_budget_account_.reserve_pending(
              1, est, NodeAdmissionClass::kReaddir, &auto_res)) {
        sub_->node_budget_account_.commit_pending(&auto_res);
      } else {
        NodeTableBudget::global().account_added(1, est);
      }
    }
  } else {
    if (res && res->active) {
      sub_->node_budget_account_.cancel_pending(res);
    }
    global_inodes_map_[inode->nodeid] = inode;
  }
}

void OssFs::remove_inode_from_global_map(uint64_t nodeid) {
  auto it = global_inodes_map_.find(nodeid);
  if (it != global_inodes_map_.end()) {
    uint64_t est = sizeof(FileInode) +
                   (it->second ? it->second->name.size() : 0) + 64;
    global_inodes_map_.erase(it);
    sub_->node_budget_account_.release_active(1, est);
    (void)sub_->node_admission_queue_.on_capacity_released();
  }
}

bool OssFs::try_reserve_overwrite_retention_slot() {
  std::lock_guard<std::mutex> lk(overwrite_retention_res_mu_);
  if (sub_->overwrite_retention_.size() + overwrite_retention_reserved_ >=
      OverwriteRetentionTable::kDefaultMaxSlots) {
    return false;
  }
  ++overwrite_retention_reserved_;
  return true;
}

void OssFs::release_overwrite_retention_slot() {
  std::lock_guard<std::mutex> lk(overwrite_retention_res_mu_);
  if (overwrite_retention_reserved_ > 0) {
    --overwrite_retention_reserved_;
  }
}

bool OssFs::commit_overwrite_retention_slot(RetainedReadEntry entry,
                                            bool *reserved_flag) {
  std::lock_guard<std::mutex> lk(overwrite_retention_res_mu_);
  if (reserved_flag && *reserved_flag) {
    if (overwrite_retention_reserved_ > 0) --overwrite_retention_reserved_;
    *reserved_flag = false;
  }
  return sub_->overwrite_retention_.try_retain_no_evict(std::move(entry));
}

}  // namespace OssFileSystem

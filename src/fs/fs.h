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

#include <photon/thread/timer.h>
#include <sys/stat.h>

#include <condition_variable>
#include <deque>
#include <list>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>

#include "async_task.h"
#include "attr_cache.h"
#include "bg_vcpu_env.h"
#include "common/access_log.h"
#include "common/compact_etag.h"
#include "common/fault_injector.h"
#include "common/filesystem.h"
#include "common/op_amplification.h"
#include "common/remote_fast_fail.h"
#include "common/logger.h"
#include "common/lru_map.h"
#include "credentials/creds_provider.h"
#include "dir.h"
#include "fs/id_manager.h"
#include "dir_name_cache.h"
#include "inode.h"
#include "shared_data_pool.h"
#include "test/class_declarations.h"

// Call obj_store's methods in background threads (OSS) or directly in the
// current thread (HDFS, since HDFS SDK manages its own thread pool).
#define PERFORM_BACKGROUND_OBJ_REQUEST(__fs, __func, ...)                   \
  ({                                                                        \
    auto __r = (__fs)->bypass_executor()                                    \
                   ? [&]() {                                                \
                       OssFileSystem::AccessLogStageAccumulator::ScopedTimer \
                           __rpc_t(OssFileSystem::AccessLogStageAccumulator:: \
                                       Stage::kRpc);                        \
                       return (__fs)->get_obj_store_direct()->__func(       \
                           __VA_ARGS__);                                    \
                     }()                                                    \
                   : [&]() {                                                \
                       auto __rpc_slot =                                    \
                           OssFileSystem::OpRpcCounterScope::               \
                               capture_current_slot();                      \
                       auto __alog_slot =                                   \
                           OssFileSystem::AccessLogStageAccumulator::       \
                               capture_current_slot();                      \
                       auto __bg_env_ctx =                                  \
                           (__fs)                                           \
                               ->bg_vcpu_env()                              \
                               .bg_obj_store_env->get_obj_store_env_next(); \
                       return __bg_env_ctx.executor->perform([&]() {        \
                         OssFileSystem::OpRpcCounterScope::InheritedScope   \
                             __rpc_inh(__rpc_slot);                         \
                         OssFileSystem::AccessLogStageAccumulator::         \
                             InheritedScope __alog_inh(__alog_slot);        \
                         OssFileSystem::AccessLogStageAccumulator::         \
                             ScopedTimer __rpc_t(                           \
                                 OssFileSystem::AccessLogStageAccumulator:: \
                                     Stage::kRpc);                          \
                         IObjStore *__c = __bg_env_ctx.obj_store;           \
                         return __c->__func(__VA_ARGS__);                   \
                       });                                                  \
                     }();                                                   \
    __r;                                                                    \
  })

// Call common functions which use obj_store pointer as the first argument
// in background threads (OSS) or directly in the current thread (HDFS).
#define GET_BACKGROUND_OBJ_STORE_AND_PERFORM(__fs, __func, ...)             \
  ({                                                                        \
    auto __r = (__fs)->bypass_executor()                                    \
                   ? [&]() {                                                \
                       OssFileSystem::AccessLogStageAccumulator::ScopedTimer \
                           __rpc_t(OssFileSystem::AccessLogStageAccumulator:: \
                                       Stage::kRpc);                        \
                       return __func((__fs)->get_obj_store_direct(),        \
                                     __VA_ARGS__);                          \
                     }()                                                    \
                   : [&]() {                                                \
                       auto __rpc_slot =                                    \
                           OssFileSystem::OpRpcCounterScope::               \
                               capture_current_slot();                      \
                       auto __alog_slot =                                   \
                           OssFileSystem::AccessLogStageAccumulator::       \
                               capture_current_slot();                      \
                       auto __bg_env_ctx =                                  \
                           (__fs)                                           \
                               ->bg_vcpu_env()                              \
                               .bg_obj_store_env->get_obj_store_env_next(); \
                       return __bg_env_ctx.executor->perform([&]() {        \
                         OssFileSystem::OpRpcCounterScope::InheritedScope   \
                             __rpc_inh(__rpc_slot);                         \
                         OssFileSystem::AccessLogStageAccumulator::         \
                             InheritedScope __alog_inh(__alog_slot);        \
                         OssFileSystem::AccessLogStageAccumulator::         \
                             ScopedTimer __rpc_t(                           \
                                 OssFileSystem::AccessLogStageAccumulator:: \
                                     Stage::kRpc);                          \
                         IObjStore *__c = __bg_env_ctx.obj_store;           \
                         return __func(__c, __VA_ARGS__);                   \
                       });                                                  \
                     }();                                                   \
    __r;                                                                    \
  })

#define AUTO_USLEEP(us)                                           \
  do {                                                            \
    if (photon::CURRENT) {                                        \
      photon::thread_usleep(us);                                  \
    } else {                                                      \
      std::this_thread::sleep_for(std::chrono::microseconds(us)); \
    }                                                             \
  } while (0)

struct fsx_dir_state_info;

namespace OssFileSystem {

namespace clouddrive {
class SymlinkSplitEpochFence;
class DirectoryNlinkTracker;
}  // namespace clouddrive

class HdfsFileHandle;
class IFuseTransport;
class StagedInodeCache;
class NegativeCache;
class MmapNodeTable;
struct DoneOplogResultEntry;
class GlobalMetaStore;
class PersistentNodeIdManager;
class OpLogStore;
class PersistedDirCursorStore;
struct PersistedDirCursorRecord;
class MmapPersistSlotTable;
class PreMountGuardFs;
class AsyncContinuationPathLock;
struct ContinuationLockTarget;
class ContinuationScopedGrant;
class AsyncPathLockTable;
class XAttrCache;
class MountHiddenNamespace;
class OverwriteRetentionTable;
struct RetainedReadEntry;
class UnlinkIntentJournal;
class HiddenDeleteQueue;
class RenameCopyEtagHandoff;
class ParentDirMetaCoalescer;
enum class NodeAdmissionClass : uint8_t;
struct NodeBudgetReservation;
class NodeAdmissionQueue;
class NodeTableReclaimer;

enum class CacheType : uint8_t {
  // kFhCache mode binds memory cache data to file handles.
  kFhCache = 0,
  kDiskCache = 1,
};

// How writes are persisted to OSS. The three modes are mutually exclusive and
// derived from configuration (temp_dir / enable_appendable_object).
enum class WriteMode : uint8_t {
  // Streaming: buffer and upload the whole object (MultipartUpload/PutObject).
  Streaming = 0,
  // Appendable: use AppendObject to append data incrementally.
  Appendable = 1,
  // Random: stage data on local disk (temp_dir) to support random writes.
  Random = 2,
};

struct OssFsOptions {
  static int apply_mem_limit(OssFsOptions *fs_options, uint64_t total_mem_limit,
                             double rw_ratio);

  static int validate_random_write(const OssFsOptions &opts);

  CacheType cache_type = CacheType::kFhCache;
  IObjStore::StorageBackend storage_backend = IObjStore::StorageBackend::kOSS;

  bool share_fd_read_buffer = false;
  uint64_t cache_refill_unit = 1024 * 1024;
  uint64_t cache_block_size = 1048576;
  uint64_t memory_data_cache_size = 0;

  uint64_t attr_timeout = 60;
  bool close_to_open = false;
  bool allow_mark_dir_stale_recursively = false;

  int32_t prefetch_chunks = 0;
  uint64_t prefetch_chunk_size = 8 * 1024 * 1024;
  uint32_t prefetch_concurrency = 256;
  uint32_t prefetch_concurrency_per_file = 64;
  uint64_t min_reserved_buffer_size_per_file = 1048576;
  uint64_t max_total_reserved_buffer_count = 256;
  uint64_t upload_buffer_size = 8 * 1024 * 1024;
  uint32_t upload_concurrency = 64;
  uint32_t upload_copy_concurrency = 64;
  int seq_read_detect_count = 3;

  bool enable_appendable_object = false;
  uint64_t appendable_object_autoswitch_threshold = 128 * 1024 * 1024;

  // ── Random write (disk-staged) ──
  std::string temp_dir;
  std::string log_dir;
  uint64_t random_write_chunk_size = 2 * 1024 * 1024;
  uint64_t random_write_max_file_size = 100ULL * 1024 * 1024 * 1024;  // 100 GiB
  uint64_t temp_dir_free_bytes = 1ULL * 1024 * 1024 * 1024;           // 1 GiB

  uint32_t readdir_remember_count = 100;
  int64_t kernel_readdir_cache_timeout = 0;

  bool allow_rename_dir = true;
  uint64_t rename_dir_limit = 2000000;
  int32_t rename_dir_concurrency = 128;
  bool set_mime_for_rename_dst = false;

  bool rmdir_complete_empty_check = false;

  bool enable_crc64 = true;
  bool enable_transmission_control = false;
  uint64_t tc_max_latency_threshold_us = 2000000;

  gid_t gid = 0;
  uid_t uid = 0;
  mode_t dir_mode = 0755;
  mode_t file_mode = 0644;
  bool has_umask = false;
  mode_t umask = 0;
  // P19 (P2-4): Mountpoint-specific umask, escape_permission, and staging
  // WRITE_THROUGH mode (periodic fdatasync + POSIX_FADV_DONTNEED).
  bool has_mp_umask = false;
  mode_t mp_umask = 0;
  bool escape_permission = false;
  bool staging_write_through = false;
  uint64_t staging_write_through_bytes = 4ULL * 1024 * 1024;
  uint64_t open_cache_sec = 0;
  bool readonly = false;

  uint64_t inode_cache_eviction_threshold = 0;
  uint64_t inode_cache_eviction_interval_ms = 0;
  uint64_t max_inode_cache_count = 0;
  uint32_t async_task_limit = 1000;

  uint64_t oss_negative_cache_timeout = 0;
  uint64_t periodic_sync_interval_sec = 0;
  uint64_t oss_negative_cache_size = 0;

  uint64_t disk_data_cache_max_file_size = UINT64_MAX;

  std::string ram_role;
  std::string credential_process;
  std::string oidc_irsa_token_file;
  uint64_t credential_refresh_interval =
      0;  // 0 means use default expiration-based strategy.
  bool credential_refresh_backoff = false;

  // Skip the mount-time bucket existence validation. This only bypasses the
  // initial mount check; periodic credential revalidation still probes the
  // backend, so refreshed credentials are never accepted unverified.
  bool skip_check_bucket = false;

  bool enable_admin_server = true;
  bool enable_symlink = false;
  bool enable_xattr = true;
  // Explicitly set_owner on HDFS after create/mkdir/mknod. Default off.
  bool hdfs_set_owner_on_create = false;

  // Normalized Mount point path(e.g., "/mnt/ossfs"), used to convert absolute
  // symlink targets to mount-internal relative paths. It could be empty when
  // mount with fuse device fd.
  std::string mountpoint;

  uint64_t mempool_purge_interval_ms = 5000;
  // P45-10: Optional hard cap (in bytes) for SharedDataBufferPool write buffers
  // (0 = unlimited for backwards compatibility).
  uint64_t write_buffer_hard_limit_bytes = 0;
  bool fuse_notify_store = false;
};

// Block budget of the shared data buffer pool, derived purely from the options.
struct DataBufferBudget {
  bool needed = false;
  size_t block_size = 0;
  size_t pool_capacity = 0;
  size_t max_cached_blocks = 0;
  // Upper bound on the read share, in blocks.
  size_t read_quota_blocks = 0;
};

DataBufferBudget compute_data_buffer_budget(const OssFsOptions &opts);

struct LockQueueElement;
class OssFs : public IFileSystemFuseLL {
 public:
  OssFs(const OssFsOptions &options, BackgroundVCpuEnv bg_vcpu_env,
        std::unique_ptr<IIdManager> id_manager = create_heap_id_manager());
  ~OssFs();

  int init();
  void detach_fuse_session() override;
  void set_fuse_transport(IFuseTransport *transport);
  void detach_fuse_transport();
  bool has_virtio_notify_transport() const;
  int lookup(uint64_t parent, std::string_view name, uint64_t *nodeid,
             struct stat *stbuf) override;
  int forget(uint64_t nodeid, uint64_t nlookup) override;
  int getattr(uint64_t nodeid, struct stat *stbuf) override;
  int getattr_statx(uint64_t nodeid, struct stat *stbuf, bool dont_sync,
                    struct timespec *btime_out, bool *has_btime_out) override;
  int setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
              struct fuse_file_info *fi = nullptr, uid_t caller_uid = 0,
              gid_t caller_gid = 0) override;
  int statfs(struct statvfs *stbuf) override;
  int rename(uint64_t old_parent, std::string_view old_name,
             uint64_t new_parent, std::string_view new_name,
             unsigned int flags) override;
  int unlink(uint64_t parent, std::string_view name, uid_t caller_uid = 0,
             gid_t caller_gid = 0) override;

  int open(uint64_t nodeid, int flags, void **fh,
           bool *keep_page_cache) override;
  uint64_t snapshot_symlink_node_epoch(uint64_t nodeid) const override;
  uint64_t snapshot_symlink_global_epoch() const override;
  int open_with_symlink_epoch(uint64_t nodeid, int flags, void **fh,
                              bool *keep_page_cache,
                              uint64_t entry_node_sym_epoch,
                              uint64_t entry_global_sym_epoch) override;
  int creat(uint64_t parent, std::string_view name, int flags, mode_t mode,
            uid_t uid, gid_t gid, mode_t umask, uint64_t *nodeid,
            struct stat *stbuf, void **fh) override;
  int tmpfile(uint64_t parent, int flags, mode_t mode, uid_t uid, gid_t gid,
              mode_t umask, uint64_t *nodeid, struct stat *stbuf,
              void **fh) override;
  off_t lseek(uint64_t nodeid, void *fh, off_t off, int whence) override;
  ssize_t read(uint64_t nodeid, void *fh, size_t size, off_t off,
               std::function<void(void *buf, size_t size)> read_cb) override;
  ssize_t read_into(uint64_t nodeid, void *fh, char *dst_buf, size_t size,
                    off_t off) override;
  ssize_t try_get_read_cache_fd(uint64_t nodeid, void *fh, size_t size,
                                off_t off, int *fd_out,
                                off_t *fd_off_out) override;
  int try_open_passthrough_backing_fd(uint64_t nodeid, void *fh, int *fd_out,
                                      std::string *version_out) override;
  int try_open_write_passthrough_backing_fd(uint64_t nodeid, void *fh,
                                            int flags, int *fd_out,
                                            std::string *version_out) override;
  void disable_write_passthrough(uint64_t nodeid, void *fh) override;
  void maybe_notify_store_on_open(uint64_t nodeid, int flags) override;
  ssize_t write(uint64_t nodeid, void *fh, const char *buf, size_t size,
                off_t off) override;
  ssize_t write_buf(uint64_t nodeid, void *fh, struct fuse_bufvec *bufv,
                    off_t off) override;
  bool handles_write_kill_priv() const override { return true; }
  ssize_t write_with_kill_priv(uint64_t nodeid, void *fh, const char *buf,
                               size_t size, off_t off,
                               bool kill_priv) override;
  ssize_t write_buf_with_kill_priv(uint64_t nodeid, void *fh,
                                   struct fuse_bufvec *bufv, off_t off,
                                   bool kill_priv) override;
  int fsync(uint64_t nodeid, void *fh, bool datasync) override;
  int flush(uint64_t nodeid, void *fh) override;
  int release(uint64_t nodeid, void *fh) override;

  int opendir(uint64_t nodeid, struct fuse_file_info *fi) override;
  int readdir(uint64_t nodeid, off_t off, void *dh,
              int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                            const struct stat *stbuf, off_t off),
              void *filler_ctx, int (*is_interrupted)(void *ctx),
              bool readdirplus, void *interrupted_ctx) override;
  int releasedir(uint64_t nodeid, void *dh) override;

  int mkdir(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
            gid_t gid, mode_t umask, uint64_t *nodeid,
            struct stat *stbuf) override;
  int rmdir(uint64_t parent, std::string_view name) override;

  int symlink(uint64_t parent, std::string_view name, std::string_view link,
              uid_t uid, gid_t gid, uint64_t *nodeid,
              struct stat *stbuf) override;
  ssize_t readlink(uint64_t nodeid, char *buf, size_t size) override;
  int link(uint64_t ino, uint64_t newparent, std::string_view newname,
           uint64_t *nodeid, struct stat *stbuf) override;

  int fallocate(uint64_t nodeid, off_t offset, off_t length, void *fh) override;
  int fallocate_mode(uint64_t nodeid, int mode, off_t offset, off_t length,
                     void *fh) override;

  int mknod(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
            gid_t gid, uint64_t *nodeid, struct stat *stbuf,
            dev_t rdev = 0) override;
  // G71-P1-07: Overload accepting raw FUSE mode + caller umask so default ACL
  // inheritance and conditional umask masking follow POSIX.1e semantics.
  int mknod(uint64_t parent, std::string_view name, mode_t mode, uid_t uid,
            gid_t gid, uint64_t *nodeid, struct stat *stbuf, dev_t rdev,
            mode_t umask, bool apply_umask = true);

  // G71-P0-25: Populate FSX_IOC_GET_DIR_STATE info from live directory inode.
  int get_dir_state(uint64_t nodeid, struct ::fsx_dir_state_info *out);

  int flock(uint64_t nodeid, void *fh, int op, uint64_t lock_owner) override;
  int getlk(uint64_t nodeid, void *fh, struct flock *lock,
            uint64_t lock_owner) override;
  int setlk(uint64_t nodeid, void *fh, const struct flock *lock, bool sleep,
            uint64_t lock_owner) override;

  int setxattr(uint64_t nodeid, const char *name, const char *value,
               size_t size, int flags) override;
  int getxattr(uint64_t nodeid, const char *name, char *value,
               size_t size) override;
  int listxattr(uint64_t nodeid, char *list, size_t size) override;
  int removexattr(uint64_t nodeid, const char *name) override;
  ssize_t copy_file_range(uint64_t nodeid_in, off_t off_in, void *fh_in,
                          uint64_t nodeid_out, off_t off_out, void *fh_out,
                          size_t len, int flags) override;

  int get_one_list_results(std::string_view full_path,
                           std::vector<ObjDirent> &results,
                           std::string &marker);

  CacheType get_cache_type() {
    return options_.cache_type;
  }

  IObjStore::StorageBackend get_backend_type() const {
    return options_.storage_backend;
  }

  bool is_hdfs_mode() const {
    return get_backend_type() == IObjStore::StorageBackend::kHDFS;
  }

  bool is_cloud_drive_mode() const {
    return get_backend_type() == IObjStore::StorageBackend::kCloudDrive;
  }

  bool is_ssec_encrypted() const {
    if (!bg_vcpu_env_.bg_obj_store_env ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores.empty() ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores[0] == nullptr) {
      return false;
    }
    return bg_vcpu_env_.bg_obj_store_env->obj_stores[0]->is_ssec_encrypted();
  }

  bool supports_atomic_excl_create() const {
    if (!bg_vcpu_env_.bg_obj_store_env ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores.empty() ||
        bg_vcpu_env_.bg_obj_store_env->obj_stores[0] == nullptr) {
      return true;
    }
    return bg_vcpu_env_.bg_obj_store_env->obj_stores[0]
        ->supports_atomic_excl_create();
  }

  bool is_parent_mtime_future(const struct timespec &now,
                              const struct timespec &parent_mtime) const {
    if (is_cloud_drive_mode()) {
      // CloudDrive backends persist integer-second (or ms with slight server
      // skew) mtimes, and create_internal() clamps now.tv_nsec = 0. Compare
      // whole seconds so same-second rename/unlink/rmdir/link mutations or
      // remote sub-second timestamps never falsely trigger synchronous remote
      // set_times() RPCs on subsequent parent-mutating operations.
      return now.tv_sec < parent_mtime.tv_sec;
    }
    return VersionedAttrCacheCoordinator::compare_timespec(now, parent_mtime) <
           0;
  }

  bool bypass_executor() const {
    return is_hdfs_mode();
  }

  // Async tasks related.
  int warmup_internal(std::string_view warm_path);
  std::string warmup(std::string_view warm_path);
  std::string dump_status();
  // P16-D: Non-blocking exact node-table inspector (never stalls behind a
  // writer holding inode_lock; validates optional expected binding generation).
  std::string inspect_node_exact(uint64_t nodeid, uint64_t expected_gen = 0);
  // P31: Paginated NodeTable dump (`debug-nodetable [start_inode] [limit]`).
  std::string inspect_nodetable_paginated(uint64_t start_inode = 0,
                                          size_t limit = 128);

  // P32 + P35 + P43-1/2/3: Crash-consistent A/B MmapNodeTable + three-file
  // OpLogStore/GlobalMetaStore + PersistedDirCursorStore + PreMountGuardFs.
  int open_mmap_node_table(const std::string &table_path,
                           const std::string &wal_path,
                           size_t initial_slots = 256);
  MmapNodeTable *mmap_node_table() { return mmap_node_table_.get(); }
  GlobalMetaStore *global_meta_store() { return global_meta_store_.get(); }
  PersistentNodeIdManager *persistent_nodeid_manager() {
    return persistent_nodeid_mgr_.get();
  }
  OpLogStore *oplog_store() { return oplog_store_.get(); }
  PersistedDirCursorStore *dir_cursor_store() { return dir_cursor_store_.get(); }
  // P47-3: Directory cursor persistence & hot-upgrade/crash restore hooks.
  int persist_dir_cursor(const PersistedDirCursorRecord &rec);
  bool export_dir_cursor_for_handle(
      void *dh, PersistedDirCursorRecord *out) const;
  bool restore_dir_cursor_for_handle(
      void *dh, const PersistedDirCursorRecord &rec);
  std::vector<PersistedDirCursorRecord> export_open_dir_cursors()
      const;
  size_t restore_open_dir_cursors(
      const std::vector<PersistedDirCursorRecord> &cursors,
      std::unordered_map<uint64_t, void *> *restored_handles_out = nullptr);
  std::vector<PersistedDirCursorRecord> take_recovered_dir_cursors();
  PreMountGuardFs &premount_guard();
  AsyncContinuationPathLock &async_path_lock();
  bool dedup_fuse_oplog_lookup(uint64_t fuse_unique, uint32_t opcode,
                               DoneOplogResultEntry *out,
                               uint32_t slot_id = 0);
  int record_fuse_oplog_ready(uint64_t fuse_unique, uint32_t opcode,
                              uint64_t nodeid = 0, uint64_t generation = 0,
                              uint32_t *slot_out = nullptr,
                              uint32_t slot_id = 0);
  void record_fuse_oplog_done(uint64_t fuse_unique, uint32_t opcode,
                              int32_t err, uint64_t nodeid,
                              uint64_t generation = 0,
                              uint32_t slot_hint = UINT32_MAX,
                              uint32_t slot_id = 0);
  void mark_fuse_oplog_reclaimable(uint64_t fuse_unique, uint32_t opcode,
                                   uint32_t slot_hint = UINT32_MAX,
                                   uint32_t slot_id = 0);
  void persist_mmap_inode(const Inode *inode, bool unlinked_override = false);
  void persist_mmap_inode_refs(const Inode *inode);
  void persist_mmap_remove_inode(uint64_t nodeid);
  std::function<bool(uint64_t, uint64_t *, std::string *)>
  make_continuation_parent_resolver();
  std::function<bool(uint64_t, uint64_t *)> make_continuation_gen_resolver();
  int acquire_continuation_path_lock(
      const std::vector<ContinuationLockTarget> &targets,
      std::unique_ptr<ContinuationScopedGrant> *grant_out);

  // 3FS-style background periodic flush of dirty open file handles.
  // Uses non-blocking try_to_lock per inode so active foreground writes are
  // never stalled; skips active streaming uploads already pushing chunks.
  size_t run_periodic_sync_dirty_inodes();
  // Blocking flush of all dirty inodes (used before smooth upgrade handoff).
  int flush_all_dirty_inodes();
  // P38-5: Flush coalesced dirty parent-directory mtimes (skips explicit utimens).
  void flush_parent_meta_coalescer(bool force_all = false);
  // P35-3 / P34-6: Bounded single-mount preflush for `mountpoint preflush`.
  int sync_dirty_inodes_bounded(uint64_t budget_ms,
                                uint64_t *flushed_out = nullptr,
                                uint64_t *remaining_out = nullptr);
  uint64_t periodic_sync_flushed_count() const {
    return periodic_sync_flushed_count_.load(std::memory_order_relaxed);
  }

  // Smooth upgrade inode table serialization/restoration (topologically
  // ordered from root nodeid=1 so parent pointers reconstruct cleanly).
  struct UpgradeInodeSnapshot {
    uint64_t nodeid = 0;
    uint64_t parent_nodeid = 0;
    std::string name;
    uint8_t type = 0;  // InodeType
    uint64_t size = 0;
    int64_t mtime_sec = 0;
    int64_t mtime_nsec = 0;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t lookup_cnt = 0;
    std::string etag;
    // P24 (P1-6): Preserve hidden/unlinked/epoch/retained-meta state across
    // live migration & BFSNAP01/BFSNAPZ1 snapshots.
    bool is_hidden = false;
    bool is_unlinked_tmpfile = false;
    uint64_t object_epoch = 0;
    uint64_t binding_epoch = 0;
    bool has_retained_meta = false;
    std::string retained_symlink_target;
    std::vector<std::pair<std::string, std::string>> retained_xattrs;
    // P68 (G63-P1-18): Full inode fidelity across live upgrade/migration.
    uint32_t nlink = 0;
    uint64_t rdev = 0;
    int64_t atime_sec = 0;
    int64_t atime_nsec = 0;
    int64_t ctime_sec = 0;
    int64_t ctime_nsec = 0;
    std::string promoted_hidden_path;
  };
  void export_upgrade_inodes(std::vector<UpgradeInodeSnapshot> *out_inodes,
                             uint64_t *out_next_nodeid);
  size_t import_upgrade_inodes(
      const std::vector<UpgradeInodeSnapshot> &inodes, uint64_t next_nodeid);
  size_t checkpoint_inodes_to_persist_table(MmapPersistSlotTable *table);
  size_t recover_inodes_from_persist_table(const MmapPersistSlotTable &table);
  int refresh_clean_inode_from_remote(FileInode *inode,
                                      std::string_view full_path);
  uint64_t xattr_empty_fastpath_hits() const {
    return xattr_empty_fastpath_hits_.load(std::memory_order_relaxed);
  }
  XAttrCache &xattr_cache();
  const XAttrCache &xattr_cache() const;
  uint64_t dir_name_cache_negative_hits() const {
    return dir_name_cache_negative_hits_.load(std::memory_order_relaxed);
  }
  const MountHiddenNamespace &hidden_namespace() const;
  void set_shutdown_requests_drained(bool drained) override {
    shutdown_caller_requests_drained_.store(drained, std::memory_order_release);
  }
  bool shutdown_requests_drained() const {
    return shutdown_caller_requests_drained_.load(std::memory_order_acquire);
  }
  OverwriteRetentionTable &overwrite_retention();
  UnlinkIntentJournal &unlink_intent_journal();
  uint64_t preupload_mount_id() const { return preupload_mount_id_; }
  int flush_pending_file_metadata_locked(FileInode *fi,
                                         const std::string &path);

  clouddrive::SymlinkSplitEpochFence &symlink_split_epochs();
  HiddenDeleteQueue &hidden_delete_queue();
  RenameCopyEtagHandoff &rename_copy_etag_handoff();
  NodeAdmissionQueue &node_admission_queue();
  AsyncPathLockTable &async_path_locks();
  NodeTableReclaimer &node_reclaimer();
  ParentDirMetaCoalescer &parent_meta_coalescer();
  clouddrive::DirectoryNlinkTracker &dir_nlink_tracker();

  // P30 (P1): OOM-safe pre-allocated release cleanup plan
  // (`PrepareUnclaimedRelease`) reserving fixed storage before taking teardown
  // locks so release() never throws std::bad_alloc during critical cleanup.
  struct UnclaimedReleasePlan {
    uint64_t nodeid = 0;
    std::string hidden_path;
    bool delete_hidden = false;
    bool prepared = false;
  };
  static bool prepare_unclaimed_release(uint64_t nodeid,
                                        std::string_view hidden_path,
                                        bool delete_hidden,
                                        UnclaimedReleasePlan *plan_out) noexcept {
    if (!plan_out) return false;
    try {
      plan_out->nodeid = nodeid;
      plan_out->hidden_path.assign(hidden_path.data(), hidden_path.size());
      plan_out->delete_hidden = delete_hidden;
      plan_out->prepared = true;
      return true;
    } catch (...) {
      plan_out->prepared = false;
      return false;
    }
  }
  bool init_unlink_intent_journal(const std::string &path);
  size_t drain_hidden_deletes_once();
  size_t replay_unlink_intent_journal_once();
  double consume_lookup_negative_ttl_clamp_sec() const override {
    double v = tls_lookup_neg_ttl_clamp_sec();
    tls_lookup_neg_ttl_clamp_sec() = -1.0;
    return v;
  }

  // Invalidates local inode attr/data/readdir caches (including stateless
  // no_opendir EOF & stashed handles) and notifies FUSE kernel for remote
  // changes on the given paths.
  void invalidate_cloud_drive_paths(const std::vector<std::string> &paths);
  // Modern FUSE kernel notification helpers (libfuse 3.18+/3.19+, Linux 6.12+):
  // O(1) full-mount epoch bump, inotify-aware delete, and batch inode prune.
  int notify_kernel_increment_epoch();
  int notify_kernel_inval_inode(uint64_t nodeid, off_t off = 0, off_t len = 0);
  int notify_kernel_delete(uint64_t parent, uint64_t child,
                           std::string_view name);
  int prune_kernel_inodes(size_t max_count = 256);
  // Proactive Linux kernel page cache injection via FUSE_NOTIFY_STORE.
  // Must be invoked from a background thread (never synchronously inside read).
  int notify_kernel_store(uint64_t nodeid, off_t offset, const void *data,
                          size_t len);

  struct NotifyStoreStats {
    uint64_t injected_ops = 0;
    uint64_t injected_bytes = 0;
    uint64_t reused_ops = 0;
    uint64_t unused_fast_closes = 0;
    uint64_t skipped_backoff = 0;
    uint64_t failed_ops = 0;
  };
  NotifyStoreStats get_notify_store_stats() const;
  bool should_skip_notify_store_for_backoff();
  void record_notify_store_release(bool had_read, uint64_t open_duration_us);
  size_t stashed_stateless_dir_handle_count() {
    std::lock_guard<std::mutex> lk(stateless_dh_mu_);
    return stateless_dh_lru_.size();
  }

  // Get objstore pointer for direct calls (HDFS bypasses executor).
  IObjStore *get_obj_store_direct() {
    return bg_vcpu_env_.bg_obj_store_env->obj_stores[0];
  }

  // Create file handle based on storage backend type
  IFileHandleFuseLL *create_file_handle(const std::string &path,
                                        FileInode *inode, int flags,
                                        mode_t mode = 0777);

  int access(uint64_t nodeid, int mask, uid_t caller_uid, gid_t caller_gid);

  // Check permission via store's policy. Returns 0 if permitted.
  int check_permission(PermOp op, Inode *inode, uid_t uid, gid_t gid);

  bool enable_prefetching() {
    return options_.prefetch_concurrency > 0;
  }

  static WriteMode compute_write_mode(const OssFsOptions &opts) {
    if (!opts.temp_dir.empty()) return WriteMode::Random;
    if (opts.enable_appendable_object) return WriteMode::Appendable;
    return WriteMode::Streaming;
  }

  WriteMode write_mode() const {
    return write_mode_;
  }

  // Opened files are renamed to ".fuse_hiddenXXX" on unlink or rename-over
  // instead of being deleted, so open handles keep working until the last
  // release removes the hidden object.
  bool enable_hide_inode() const {
    return write_mode() == WriteMode::Random || is_hdfs_mode();
  }

  std::shared_ptr<FixedBlockMemoryPool> get_data_buffers() {
    return data_buffers_;
  }

  uint64_t write_blocks_used() {
    return data_buffers_ ? data_buffers_->write_used_blocks() : 0;
  }

  const OssFsOptions &get_options() const {
    return options_;
  }

  // Base multipart part size for random-write flush.
  uint64_t random_write_base_part_size() const {
    return random_write_base_part_size_;
  }

  BackgroundVCpuEnv &bg_vcpu_env() {
    return bg_vcpu_env_;
  }

  // P42-7: Mount-wide lock-free latch for `security.capability`. When false,
  // cold getxattr("security.capability") and VDUSE KILL_PRIV removexattr()
  // short-circuit with zero remote RPCs.
  bool mount_saw_security_capability_xattr() const {
    return mount_saw_security_capability_xattr_.load(std::memory_order_acquire);
  }
  void mark_mount_saw_security_capability_xattr() {
    mount_saw_security_capability_xattr_.store(true, std::memory_order_release);
  }

 private:
  uint64_t allocate_nodeid();
  bool reserve_inode_budget(
      NodeAdmissionClass cls, size_t name_len, NodeBudgetReservation *res_out,
      std::unique_lock<std::shared_mutex> *held_parent_lock = nullptr,
      bool *parent_relocked_out = nullptr, bool allow_wait = true);
  bool ensure_hidden_namespace_dir_ready();

  void add_new_inode_to_global_map(Inode *inode,
                                   NodeBudgetReservation *res = nullptr);
  void remove_inode_from_global_map(uint64_t nodeid);

  void increment_inode_lookupcnt(Inode *inode, uint64_t parent_nodeid,
                                 std::string_view name);

  enum class InodeRefPathType : uint8_t {
    kPathTypeNone = 0,
    kPathTypeRead = 1,
    kPathTypeWrite = 2,
  };
  const InodeRef get_inode_ref(uint64_t nodeid, InodeRefPathType path_type);
  // Atomically acquires read path locks for two inodes in a single
  // inodes_map_lck_ critical section via try_get_path2() so concurrent
  // writer-preferring rename/rmdir on a shared ancestor cannot deadlock.
  std::pair<InodeRef, InodeRef> get_inode_ref_pair(uint64_t nodeid1,
                                                   uint64_t nodeid2);
  void return_inode_ref(const InodeRef &ref);

  // parent path wlock and inode path rlock if it presents
  const ParentRef get_inode_ref(uint64_t parent, std::string_view name);
  void return_inode_ref(const ParentRef &ref);

  const ParentRef2 get_inode_ref(uint64_t parent1, std::string_view name1,
                                 uint64_t parent2, std::string_view name2);
  void return_inode_ref(const ParentRef2 &ref);

  // lookup related
  int lookup_try_local_attr_cache(DirInode *parent_inode, std::string_view name,
                                  const std::string &full_path,
                                  struct stat *stbuf,
                                  struct Attribute *old_attr = nullptr,
                                  CompactEtag *old_etag = nullptr);
  // Unified OSS stat boundary: the raw etag text returned by the backend is
  // parsed into CompactEtag exactly once here. Pass etag == nullptr when the
  // caller does not need the etag.
  int stat_remote(std::string_view path, struct stat *stbuf, CompactEtag *etag);
  int stat_remote_for_open(std::string_view path, struct stat *stbuf,
                           CompactEtag *etag, bool *has_posix_mode,
                           bool *has_posix_owner);

  int lookup_get_remote_attr(DirInode *parent_inode, std::string_view name,
                             const std::string &full_path, struct stat *stbuf,
                             CompactEtag *remote_etag, time_t *attr_time);
  int lookup_update_local_cache(DirInode *parent_inode, std::string_view name,
                                bool acquire_write_path_lock,
                                Inode *wlocked_inode,
                                const std::string &full_path,
                                const struct Attribute &old_attr,
                                const CompactEtag &old_etag, int req_status,
                                struct stat *stbuf,
                                const CompactEtag &remote_etag,
                                const AttrFetchToken *fetch_tok = nullptr,
                                uint64_t pre_name_epoch = 0);
  int lookup_create_new_inode(
      DirInode *parent_inode, std::string_view name, const CompactEtag &etag,
      const uint64_t allocated_nodeid, struct stat *stbuf, time_t *attr_time,
      std::unique_lock<std::shared_mutex> *held_parent_lock = nullptr);
  int lookup_with_inode_ref(DirInode *parent_inode, std::string_view name,
                            const std::string &full_path,
                            bool with_write_path_lock, Inode *wlocked_inode,
                            struct stat *stbuf);

  int create_internal(uint64_t parent, std::string_view name, int flags,
                      uint64_t *nodeid, struct stat *stbuf, void **fh,
                      InodeType type, std::string_view link, mode_t mode,
                      uid_t uid, gid_t gid, mode_t umask = 0,
                      bool apply_umask_if_no_acl = false);

  // readdir related
  void construct_inodes_if_needed(DirInode *parent_inode, OssDirHandle *dh);
  // Mark local file children of a dir stale after a from-start listing
  // reaches EOF. When present_names is null, the listing is assumed empty;
  // otherwise any child absent from present_names is marked stale. Caller holds
  // the parent's write lock.
  void mark_ghost_children_stale(
      DirInode *parent_inode,
      const std::unordered_set<std::string> *present_names = nullptr);

  int remember_inode_if_needed_with_fill(
      DirInode *parent_inode, const char *name, off_t offset, OssDirHandle *dh,
      int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                    const struct stat *stbuf, off_t off),
      void *filler_ctx);
  int get_dirty_children(DirInode *parent_inode, std::string_view full_path,
                         std::map<estring, ObjDirent> &dirty_children);
  int refresh_dir_plus(DirInode *parent_inode, OssDirHandle *odh);
  int refresh_dir(DirInode *parent_inode, OssDirHandle *odh);
  int seek_dir_plus(DirInode *parent_inode, OssDirHandle *odh,
                    off_t target_offset, int (*is_interrupted)(void *ctx),
                    void *interrupted_ctx, bool stateless = false);
  int seek_dir(DirInode *parent_inode, OssDirHandle *odh, off_t target_offset,
               int (*is_interrupted)(void *ctx), void *interrupted_ctx,
               bool stateless = false);
  int readdir_fill_plus(DirInode *parent_inode, OssDirHandle *odh,
                        int (*filler)(void *ctx, uint64_t nodeid,
                                      const char *name,
                                      const struct stat *stbuf, off_t off),
                        void *filler_ctx,
                        std::unordered_set<std::string> *filled_names = nullptr);
  int readdir_fill(DirInode *parent_inode, OssDirHandle *odh,
                   int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                                 const struct stat *stbuf, off_t off),
                   void *filler_ctx);
  void release_stateless_dir_handle(std::unique_ptr<OssDirHandle> dh);
  std::unique_ptr<OssDirHandle> pop_stateless_dir_handle(
      uint64_t nodeid, DirInode *inode_ptr, std::string_view full_path,
      bool readdirplus, off_t start, uint64_t now_ms,
      bool *was_readdirplus_out = nullptr);
  void stash_stateless_dir_handle(uint64_t nodeid, DirInode *inode_ptr,
                                  const std::string &full_path,
                                  bool readdirplus, uint64_t stash_ms,
                                  std::unique_ptr<OssDirHandle> dh);
  void evict_stateless_dir_handle(uint64_t nodeid);

  void try_update_inode_attr_from_list(Inode *inode, struct stat *stbuf,
                                       const CompactEtag &remote_etag);

  std::shared_ptr<ICache> create_inode_cache(uint64_t file_size);
  void evict_inode_cache(FileInode *inode, std::string_view path);

  int try_invalidate_inode(uint64_t nodeid, uint64_t nlookup, bool recursive);

  int truncate_inode_data(Inode *inode, std::string_view full_path,
                          size_t to_size);

  int random_write_truncate(FileInode *inode, std::string_view full_path,
                            uint64_t new_size);

  // Requires the inode's wlock.
  void resync_randwrite_remote_size(Inode *inode);

  Inode *create_new_inode(uint64_t file_nodeid, std::string_view file_name,
                          uint64_t file_size, struct timespec file_mtime,
                          struct timespec file_atime, InodeType type,
                          bool is_dirty, uint64_t parent_nodeid,
                          Inode *parent_node, const CompactEtag &remote_etag,
                          mode_t perm = 0, uid_t uid = 0, gid_t gid = 0);

  // Staged cache related
  bool enable_staged_cache() const {
    return options_.max_inode_cache_count > 0 && options_.attr_timeout > 0;
  }

  bool enabled_negative_cache() const {
    return options_.oss_negative_cache_timeout > 0 &&
           options_.oss_negative_cache_size > 0;
  }

  int forget_and_insert_to_staged_cache(uint64_t nodeid, uint64_t nlookup);
  void rm_from_staged_cache_if_needed(uint64_t parent, std::string_view name);
  bool lookup_from_staged_cache_if_enabled(uint64_t parent_nodeid,
                                           std::string_view name,
                                           struct stat *stbuf = nullptr,
                                           CompactEtag *remote_etag = nullptr,
                                           time_t *attr_time = nullptr);
  bool exists_in_staged_cache(uint64_t parent_nodeid, std::string_view name);

  uint64_t get_inode_eviction_threshold() {
    return std::max(options_.max_inode_cache_count,
                    options_.inode_cache_eviction_threshold);
  }

  void init_prefetch_options();

  bool mark_dir_stale_recursively(DirInode *dir_inode, uint64_t &walked_cnt,
                                  uint64_t &marked_cnt);
  void mark_inode_stale_if_needed(Inode *inode, bool recursively);

  int flush_dirty_inodes_for_rename(Inode *src_node, std::string_view src_path);
  // Finish the rename after the caller holds the unique inode_lock of both
  // parents and the unique inode_lock of src_node (and dst_node when
  // dst_already_locked is true, locked in ascending nodeid order).
  int do_rename_locked(DirInode *o_parent, DirInode *n_parent, Inode *src_node,
                       std::string_view old_name, std::string_view new_name,
                       uint64_t new_parent, std::string_view src_parent_path,
                       std::string_view dst_parent_path, unsigned int flags,
                       Inode *dst_node_hint = nullptr,
                       bool dst_already_locked = false,
                       bool is_internal_hide = false);
  // Probe the remote dst before rename, in HDFS mode only. On success sets
  // *dst_exists; returns a negative errno to reject the rename or on request
  // failure.
  int hdfs_probe_rename_dst(Inode *src_node, std::string_view dst_path,
                            unsigned int flags, bool *dst_exists);
  // Caller must hold the unique inode_lock of the parent dir and src_node.
  int hide_inode(DirInode *parent, Inode *src_node,
                 std::string_view parent_path);
  // Delete the object of a hidden inode whose last handle was closed, under
  // the parent's and the inode's write locks, then mark the inode stale.
  void delete_hidden_inode(FileInode *inode, std::string_view inode_path);
  void prepare_retained_detached_meta(Inode *inode,
                                      const std::string &full_path,
                                      bool local_only = false);
  // P45-9: Overlay live backing staging_fd stat onto `stbuf` while an
  // exclusive write-passthrough handle owns staging_fd (including detached
  // open-unlinked inodes). Caller holds at least shared inode_lock.
  bool overlay_write_passthrough_stat(const Inode *inode,
                                      struct stat *stbuf) const {
    if (!inode || !stbuf || !inode->is_file() ||
        write_mode() != WriteMode::Random) {
      return false;
    }
    const auto *fi = static_cast<const FileInode *>(inode);
    if (fi->rw_ctx == nullptr || !fi->rw_ctx->write_passthrough_active ||
        fi->rw_ctx->staging_fd < 0) {
      return false;
    }
    struct stat bst {};
    if (::fstat(fi->rw_ctx->staging_fd, &bst) != 0) {
      return false;
    }
    stbuf->st_size = bst.st_size;
    stbuf->st_blocks = bst.st_blocks;
    stbuf->st_mtim = bst.st_mtim;
    if (bst.st_ctim.tv_sec > stbuf->st_ctim.tv_sec ||
        (bst.st_ctim.tv_sec == stbuf->st_ctim.tv_sec &&
         bst.st_ctim.tv_nsec > stbuf->st_ctim.tv_nsec)) {
      stbuf->st_ctim = bst.st_ctim;
    }
    return true;
  }
  // P45-9: Pre-RPC slot reservation over OverwriteRetentionTable's 128-slot cap
  // so bursty overwrites / lookup-pinned unlinks never waste remote rename +
  // delete RPCs when the retention budget is full.
  bool try_reserve_overwrite_retention_slot();
  void release_overwrite_retention_slot();
  bool commit_overwrite_retention_slot(RetainedReadEntry entry,
                                       bool *reserved_flag);
  // P45-10: Apply optional write_buffer_hard_limit_bytes to data_buffers_.
  void configure_write_buffer_hard_limit() {
    if (!data_buffers_ || options_.write_buffer_hard_limit_bytes == 0 ||
        data_buffers_->block_size() == 0) {
      return;
    }
    const size_t blk_sz = data_buffers_->block_size();
    const size_t limit_blocks = std::max<size_t>(
        1, (options_.write_buffer_hard_limit_bytes + blk_sz - 1) / blk_sz);
    data_buffers_->set_write_hard_limit_blocks(limit_blocks);
  }
  int rename_file(std::string_view oldpath, std::string_view newpath,
                  bool dst_exists);
  int rename_dir(std::string_view oldpath, std::string_view newpath,
                 bool dst_exists);
  int do_rename_dir(std::string_view oldpath, std::string_view newpath,
                    bool dst_exists);
  int rename_dir_copy_delete(std::string_view oldpath,
                             std::string_view newpath);
  static void *do_rename_task(void *arg);

  uint64_t transmission_control();
  void update_max_refill_range_lat(uint64_t latency_us);

  std::vector<uint64_t> get_dirty_nodeids() {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    return {dirty_nodeids_.begin(), dirty_nodeids_.end()};
  }

  void add_dirty_nodeid(uint64_t nodeid) {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    dirty_nodeids_.insert(nodeid);
  }

  void erase_dirty_nodeid(uint64_t nodeid) {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    dirty_nodeids_.erase(nodeid);
  }

  void add_write_passthrough_nodeid(uint64_t nodeid) {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    write_passthrough_nodeids_.insert(nodeid);
  }

  void erase_write_passthrough_nodeid(uint64_t nodeid) {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    write_passthrough_nodeids_.erase(nodeid);
  }

  std::vector<uint64_t> get_dirty_and_write_pt_nodeids() {
    std::lock_guard<std::mutex> l(dirty_nodeids_lock_);
    std::vector<uint64_t> out;
    out.reserve(dirty_nodeids_.size() + write_passthrough_nodeids_.size());
    for (uint64_t id : dirty_nodeids_) {
      out.push_back(id);
    }
    for (uint64_t id : write_passthrough_nodeids_) {
      if (dirty_nodeids_.find(id) == dirty_nodeids_.end()) {
        out.push_back(id);
      }
    }
    return out;
  }

  struct NotifyStoreTask {
    uint64_t nodeid = 0;
    int cfd = -1;
    off_t coff = 0;
    size_t len = 0;
    off_t inval_len = 0;
    uint64_t expected_object_epoch = 0;
    bool is_inval = false;
    bool is_prune = false;
  };
  void enqueue_notify_store_task(uint64_t nodeid, int cfd, off_t coff,
                                 size_t len, uint64_t expected_object_epoch);
  void enqueue_async_notify_inval_inode(uint64_t nodeid, off_t off = 0,
                                        off_t len = 0);
  void enqueue_async_prune_kernel_inodes(size_t max_count);
  void run_notify_store_worker();
  void stop_notify_store_worker();

  void refresh_inode_etag(Inode *inode, const struct stat *stbuf,
                          const CompactEtag &remote_etag) {
    if (!inode->is_file()) return;
    static_cast<FileInode *>(inode)->refresh_etag(stbuf, remote_etag);
  }

  // Adopt a fresh remote stat; stbuf is its only carrier, so callers whose
  // probe reports permission or owner separately must fold them in first.
  // refresh_inode_etag() must run before update_attr() overwrites the size.
  void apply_remote_stat(Inode *inode, const struct stat *stbuf,
                         const CompactEtag &remote_etag) {
    refresh_inode_etag(inode, stbuf, remote_etag);
    // P21 (P1-6): Apply escape_permission at ObjectStatToPosix level so
    // OSS/S3 and `-o default_permissions` honor permissive 0777/0666 mode bits.
    mode_t eff_mode = stbuf->st_mode;
    if (options_.escape_permission) {
      eff_mode = (eff_mode & S_IFMT) | (S_ISDIR(eff_mode) ? 0777 : 0666);
    }
    if (!inode->posix_ext &&
        (eff_mode != Attribute::get_default_full_mode(inode->type) ||
         stbuf->st_uid != Attribute::DEFAULT_UID ||
         stbuf->st_gid != Attribute::DEFAULT_GID ||
         stbuf->st_rdev != 0 ||
         (stbuf->st_atim.tv_sec != 0 &&
          stbuf->st_atim.tv_sec != stbuf->st_mtim.tv_sec))) {
      inode->ensure_posix_ext();
    }
    inode->set_mode(eff_mode);
    inode->set_uid(stbuf->st_uid);
    inode->set_gid(stbuf->st_gid);
    inode->set_rdev(stbuf->st_rdev);
    if (stbuf->st_nlink > 0) {
      inode->cached_nlink = static_cast<uint32_t>(stbuf->st_nlink);
    }
    inode->update_attr(stbuf->st_size, stbuf->st_mtim, stbuf->st_atim);
    resync_randwrite_remote_size(inode);
  }

  void maybe_clear_suid_sgid_after_write(uint64_t nodeid,
                                         IFileHandleFuseLL *file_handle,
                                         bool kill_priv = true);
  void maybe_clear_suid_sgid_after_write_inode(uint64_t nodeid, FileInode *fi,
                                               const std::string *known_path,
                                               bool kill_priv = true);
  const CompactEtag &get_inode_etag(const Inode *inode) {
    static const CompactEtag kEmptyEtag;
    if (!inode->is_file()) return kEmptyEtag;
    return static_cast<const FileInode *>(inode)->etag;
  }

  void run_health_check();
  void run_reverse_invalidate();
  void start_uds_server(std::promise<bool> &fut);
  std::string process_uds_request(std::string_view action,
                                  std::string_view param);

  int for_each_evictable_inodes(uint64_t threshold,
                                std::function<int(const DentryView &)> cb);
  int reverse_invalidate_kernel_entry(const DentryView &dentry,
                                      bool expire_only = false);

  int force_refresh_creds(uint64_t observed_gen);
  void register_creds_refresh_handler();
  uint64_t refresh_creds();
  std::pair<int, uint64_t> do_refresh_creds(bool allow_auto_create = false,
                                            bool skip_validation = false);
  void update_creds(const ObjCredentials &creds, const CredsMeta &meta);
  int validate_creds(const ObjCredentials &creds,
                     bool allow_auto_create = false,
                     bool skip_validation = false);

  void init_hdfs_root_inode();

  // HDFS setattr family.
  int hdfs_setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                   struct fuse_file_info *fi, uid_t caller_uid,
                   gid_t caller_gid);
  int do_hdfs_setattr_mode(uint64_t nodeid, std::string_view path, mode_t mode,
                           Inode *inode, uid_t caller_uid, gid_t caller_gid);
  int do_hdfs_setattr_uid_gid(uint64_t nodeid, std::string_view path,
                              const struct stat *stbuf, int to_set,
                              Inode *inode, uid_t caller_uid, gid_t caller_gid);
  int do_hdfs_setattr_times(Inode *inode, std::string_view path,
                            const struct stat *stbuf, int to_set,
                            uid_t caller_uid, gid_t caller_gid);
  int do_hdfs_setattr_size(uint64_t nodeid, Inode *inode,
                           std::string_view full_path, off_t target_size,
                           uid_t caller_uid, gid_t caller_gid);
  int do_hdfs_ftruncate(uint64_t nodeid, Inode *inode,
                        std::string_view cur_path, off_t target_size,
                        struct fuse_file_info *fi, uid_t caller_uid,
                        gid_t caller_gid);
  int refresh_attr_if_expired(Inode *inode, std::string_view full_path);

  // HDFS-mode only: centralize the fuse fh -> HdfsFileHandle downcast so the
  // cast flavor and the mode precondition are audited in one place.
  HdfsFileHandle *as_hdfs_handle(void *fh);

  // P42-5: Evict dirty staging bytes under SharedStagingQuota EvictPhase::kDirty
  // by flushing the largest non-busy dirty FileInode (strictly try_lock so it
  // can never deadlock against a caller holding its own inode_lock).
  uint64_t evict_largest_dirty_staging_bytes(uint64_t target_bytes);

  void staging_disk_usage_update(int64_t old_bytes, int64_t new_bytes);

  uint64_t staging_reserved_add(uint64_t bytes) {
    return staging_reserved_bytes_.fetch_add(bytes) + bytes;
  }

  void staging_reserved_sub(uint64_t bytes) {
    staging_reserved_bytes_.fetch_sub(bytes);
  }

  // Effective free bytes of the staging filesystem; a real fstatvfs runs at
  // most once per staging_avail_refresh_ns_ to refresh the cache, and a
  // concurrent caller hitting a stale cache runs its own fstatvfs without
  // publishing. Returns 0 or -errno.
  int staging_disk_avail(int staging_fd, uint64_t *avail_out);

  static inline constexpr uint64_t kMaxFsSize =
      std::numeric_limits<uint64_t>::max();  // 16 EB;
  static inline constexpr uint64_t kMaxFsInodes =
      std::numeric_limits<uint64_t>::max() / 1024;

  OssFsOptions options_;

  const WriteMode write_mode_;

  BackgroundVCpuEnv bg_vcpu_env_;

  Inode *mp_inode_ = nullptr;

  std::unique_ptr<StagedInodeCache> staged_inodes_cache_;
  std::unique_ptr<NegativeCache> negative_cache_;

  std::unique_ptr<IIdManager> id_manager_;

  // key: nodeid. Stores all inodes (active and stale) in O(1) hash map (H6).
  std::unordered_map<uint64_t, Inode *> global_inodes_map_;
  // lock the global map and inodes' ref_ctr
  std::mutex inodes_map_lck_;

  LockQueueElement *path_lockq_ = nullptr;

  std::unique_ptr<photon::semaphore> prefetch_sem_;

  // for one file handle
  size_t max_prefetch_size_per_handle_ = 0;
  size_t max_prefetch_window_size_per_handle_ = 0;

  std::atomic<bool> is_stopping_ = {false};

  // for uploading to oss
  std::unique_ptr<photon::semaphore> upload_sem_;
  std::unique_ptr<photon::semaphore> upload_copy_sem_;

  // for renaming directory
  std::unique_ptr<photon::semaphore> rename_sem_;

  std::shared_ptr<SharedDataBufferPool> data_buffers_;

  // Global seq for generating ".fuse_hiddenXXX" names in hide_inode.
  std::atomic<uint32_t> hidden_inode_seq_ = ATOMIC_VAR_INIT(0);

  // Derived from upload_buffer_size at construction, aligned to chunk_size.
  uint64_t random_write_base_part_size_ = 0;

  // tracking all the dirty inodes (and active write-passthrough inodes that
  // may be mutated directly in kernel page cache without calling pwrite()).
  std::unordered_set<uint64_t> dirty_nodeids_;
  std::unordered_set<uint64_t> write_passthrough_nodeids_;
  std::mutex dirty_nodeids_lock_;

  // Dedicated non-Photon OS worker for blocking fuse_lowlevel_notify_store()
  // calls so background Photon vCPU executors never stall and shutdown joins
  // deterministically before fuse_session_destroy().
  static constexpr size_t kMaxNotifyStoreQueue = 64;
  std::mutex notify_store_mu_;
  std::condition_variable notify_store_cv_;
  std::deque<NotifyStoreTask> notify_store_queue_;
  // G71-P1-11: High-priority coalescing non-droppable kernel invalidation queue
  // (separate from speculative notify_store queue so remote-overwrite page
  // cache invalidations are never dropped under saturation).
  struct PendingInvalState {
    off_t off = 0;
    off_t len = 0;
    uint8_t retries = 0;
  };
  std::unordered_map<uint64_t, PendingInvalState> pending_inval_inodes_;
  std::deque<uint64_t> pending_inval_order_;
  bool notify_store_stop_ = false;
  std::atomic<bool> async_prune_pending_{false};
  std::thread *notify_store_th_ = nullptr;

  std::thread *transmission_control_th_ = nullptr;
  photon::spinlock tc_lock_;
  uint64_t max_refill_range_lat_us_ = 0;

  std::thread *health_check_th_ = nullptr;
  std::thread *reverse_invalidate_th_ = nullptr;
  std::thread *uds_server_th_ = nullptr;

  CredentialsProvider *creds_provider_ = nullptr;

  photon::Executor *creds_refresh_executor_ = nullptr;
  photon::Timer *creds_refresh_timer_ = nullptr;
  photon::mutex creds_refresh_mutex_;

  std::atomic<uint64_t> total_create_cnt_ = ATOMIC_VAR_INIT(0);
  std::atomic<uint64_t> active_file_handles_ = ATOMIC_VAR_INIT(0);
  std::atomic<uint64_t> periodic_sync_flushed_count_ = ATOMIC_VAR_INIT(0);

  // Random-write staging disk usage, for health-check log and the avail-cache
  // compensation in staging_disk_avail; memory_order_relaxed is OK.
  std::atomic<uint64_t> staging_disk_usage_ = ATOMIC_VAR_INIT(0);

  // Used for the random-write mode disk space check.
  std::atomic<uint64_t> staging_reserved_bytes_ = ATOMIC_VAR_INIT(0);

  // P1-3 FUSE_NOTIFY_STORE reuse telemetry & auto-backoff against open-only scans.
  std::atomic<uint64_t> notify_store_injected_ops_{0};
  std::atomic<uint64_t> notify_store_injected_bytes_{0};
  std::atomic<uint64_t> notify_store_reused_ops_{0};
  std::atomic<uint64_t> notify_store_unused_fast_closes_{0};
  std::atomic<uint64_t> notify_store_skipped_backoff_{0};
  std::atomic<uint64_t> notify_store_failed_ops_{0};
  std::atomic<uint32_t> notify_store_unused_streak_{0};
  std::atomic<uint64_t> notify_store_backoff_until_us_{0};

  // fstatvfs throttle interval; non-const so unit tests can override it.
  uint64_t staging_avail_refresh_ns_ = 100 * 1000 * 1000;  // 100ms

  // Cached disk-avail snapshot for the staging (temp_dir) filesystem.
  photon::spinlock staging_avail_lock_;
  uint64_t staging_avail_ts_ns_ = 0;  // monotonic time of last refresh
  uint64_t staging_avail_bytes_ =
      std::numeric_limits<uint64_t>::max();  // f_bavail*f_frsize at refresh
  uint64_t staging_avail_usage_snap_ = 0;    // staging_disk_usage_ at refresh
  std::atomic<bool> staging_avail_refreshing_ = ATOMIC_VAR_INIT(false);

  // Bounded LRU of stashed stateless (FUSE_CAP_NO_OPENDIR_SUPPORT) directory
  // handles so multi-page readdir continues in O(1) instead of re-listing from
  // offset 0 on every page (M13).
  struct StashedStatelessDirHandle {
    uint64_t nodeid = 0;
    DirInode *inode_ptr = nullptr;
    std::string full_path;
    bool readdirplus = false;
    uint64_t stash_ms = 0;
    std::unique_ptr<OssDirHandle> dh;
  };
  static constexpr size_t kMaxStashedStatelessDirHandles = 64;
  std::mutex stateless_dh_mu_;
  std::list<StashedStatelessDirHandle> stateless_dh_lru_;
  std::unordered_map<uint64_t, std::list<StashedStatelessDirHandle>::iterator>
      stateless_dh_index_;

  std::atomic<uint64_t> xattr_empty_fastpath_hits_{0};
  std::atomic<uint64_t> dir_name_cache_negative_hits_{0};
  DirectoryNameCacheBudget dir_name_budget_;
  static uint64_t next_runtime_id_() {
    static std::atomic<uint64_t> seq{1};
    return seq.fetch_add(1, std::memory_order_relaxed);
  }
  uint64_t runtime_id_ = next_runtime_id_();
  static double &tls_lookup_neg_ttl_clamp_sec() {
    thread_local double clamp = -1.0;
    return clamp;
  }
  struct Subsystems;
  std::unique_ptr<Subsystems> sub_;
  std::atomic<bool> hidden_ns_dir_ready_{false};
  std::atomic<bool> unlink_journal_replayed_{false};
  // G71-P0-07: Fail-closed default so ungraceful exits or smooth-upgrade
  // handoffs never sweep live hidden objects until caller drains explicitly.
  std::atomic<bool> shutdown_caller_requests_drained_{false};
  std::mutex overwrite_retention_res_mu_;
  size_t overwrite_retention_reserved_ = 0;
  uint64_t preupload_mount_id_ = IdlePreuploadScheduler::next_mount_id();
  std::unique_ptr<MmapNodeTable> mmap_node_table_;
  std::unique_ptr<GlobalMetaStore> global_meta_store_;
  std::unique_ptr<PersistentNodeIdManager> persistent_nodeid_mgr_;
  std::unique_ptr<OpLogStore> oplog_store_;
  std::unique_ptr<PersistedDirCursorStore> dir_cursor_store_;
  std::string posix_lock_persist_path_;
  mutable std::mutex dir_handles_mu_;
  std::atomic<uint64_t> next_dir_fh_id_{1};
  std::unordered_map<uint64_t, OssDirHandle *> dir_handles_by_id_;
  std::unordered_map<uint64_t, OssDirHandle *> dir_handles_by_raw_fh_;
  std::atomic<uint64_t> link_unsupported_log_count_{0};
  std::atomic<bool> mount_saw_security_capability_xattr_{false};
  std::atomic<uint64_t> staging_quota_charged_{0};
  mutable std::shared_mutex fuse_transport_mu_;
  IFuseTransport *fuse_transport_ = nullptr;
  AsyncTaskManager *async_task_manager_ = nullptr;

  friend class OssWriter;
  friend class OssSeqWriter;
  friend class OssStreamingWriter;
  friend class OssAppendableWriter;
  friend class OssRandomWriter;
  friend class OssCachedReader;
  friend class OssDirectReader;
  friend class OssFileHandle;
  friend class HdfsFileHandle;

  template <typename T>
  friend class EnableFilePrefetching;

  DECLARE_TEST_FRIENDS_CLASSES;
};

}  // namespace OssFileSystem

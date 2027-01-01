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

#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "common/compact_etag.h"
#include "common/filesystem.h"
#include "common/utils.h"
#include "oss_patched.h"

namespace OssFileSystem {

namespace clouddrive {
struct CloudDriveShared;
}
namespace tiered_cache {
class TieredCachePipeline;
}

static constexpr int kOssfsMaxFileNameLength = 255;
static constexpr int kOssMaxObjectKeyLength = 1023;

static constexpr std::string_view kOssObjectTypeNormal = "Normal";
static constexpr std::string_view kOssObjectTypeMultipart = "Multipart";
static constexpr std::string_view kOssObjectTypeAppendable = "Appendable";
static constexpr std::string_view kOssObjectTypeSymlink = "Symlink";

using ObjCredentials = photon::objstore_from_photon::CredentialParameters;
using ObjHeaderMeta = photon::objstore_from_photon::ObjectHeaderMeta;
using ObjIPVersion = photon::objstore_from_photon::IPVersion;

// One home for the --enable_ipv6 mapping, so the mount path and the test
// harness cannot drift apart.
inline ObjIPVersion ip_version_for(bool enable_ipv6) {
  return enable_ipv6 ? ObjIPVersion::kBoth : ObjIPVersion::kIPv4Only;
}

// JindoSDK option keys.
constexpr const char kHdfsSdkOptEndpoint[] = "fs.oss.endpoint";
constexpr const char kHdfsSdkOptAccessKeyId[] = "fs.oss.accessKeyId";
constexpr const char kHdfsSdkOptAccessKeySecret[] = "fs.oss.accessKeySecret";
constexpr const char kHdfsSdkOptRandomWriteSyncInterval[] =
    "fs.oss.randomwrite.sync.interval.millisecond";
constexpr const char kHdfsSdkOptLoggerAppender[] = "logger.appender";
constexpr const char kHdfsSdkOptLoggerDir[] = "logger.dir";
constexpr const char kHdfsSdkOptUserAgentModule[] = "fs.oss.user.agent.module";

struct ObjDirent {
  ObjDirent(std::string_view name, uint64_t size, struct timespec mtime,
            unsigned char type, CompactEtag etag, mode_t mode = 0,
            uid_t uid = 0, gid_t gid = 0, struct timespec atime = {})
      : size_(size),
        mtime_(mtime),
        atime_(atime),
        type_(type),
        etag_(std::move(etag)),
        mode_(mode),
        uid_(uid),
        gid_(gid) {
    auto len = std::min(name.size(), sizeof(name_) - 1);
    memcpy(name_, name.data(), len);
    name_[len] = '\0';
    name_size_ = len;
  }

  bool is_dir() const {
    return type_ == DT_DIR;
  }

  std::string_view name() const {
    return {name_, name_size_};
  }

  const char *name_cstr() const {
    return name_;
  }

  uint64_t size() const {
    return size_;
  }

  struct timespec mtime() const {
    return mtime_;
  }

  struct timespec atime() const {
    return atime_;
  }

  unsigned char type() const {
    return type_;
  }

  const CompactEtag &etag() const noexcept {
    return etag_;
  }

  mode_t mode() const {
    return mode_;
  }

  uid_t uid() const {
    return uid_;
  }

  gid_t gid() const {
    return gid_;
  }

 private:
  uint64_t size_ = 0;
  struct timespec mtime_ = {};
  struct timespec atime_ = {};
  unsigned char type_ = 0;  // same as d_type in dirent
  CompactEtag etag_;
  char name_[255 + 1] = {};  // kMaxFileNameLength
  uint16_t name_size_ = 0;

  // Permission fields (only populated by HDFS backend)
  mode_t mode_ = 0;
  uid_t uid_ = 0;
  gid_t gid_ = 0;
};

using ObjectList = std::vector<ObjDirent>;

// Lock type constants (aligned with JDO_LOCK_TYPE_*).
enum class LockType : int16_t {
  RdLock = 0,
  WrLock = 1,
  UnLock = 2,
};

// RawObjHandle: Low-level stream interface for object store IO operations.
// Provides sequential and random access read/write capabilities.
// Caller is responsible for managing the lifecycle (delete when done).
class RawObjHandle {
 public:
  virtual ~RawObjHandle() = default;

  // Sequential read from current position.
  virtual ssize_t read(std::string_view path, void *buffer, size_t length) = 0;

  // Random read from specified offset.
  virtual ssize_t pread(std::string_view path, void *buffer, size_t length,
                        off_t offset) = 0;

  // Sequential write at current position.
  virtual ssize_t write(std::string_view path, const void *buffer,
                        size_t length) = 0;

  // Flush buffered data to storage.
  virtual int flush(std::string_view path) = 0;

  // Close the stream and release resources.
  virtual int close(std::string_view path) = 0;

  // Get file length.
  virtual ssize_t get_length(std::string_view path) = 0;

  // Get current position.
  virtual ssize_t tell(std::string_view path) = 0;

  // Seek to position.
  virtual ssize_t seek(std::string_view path, off_t offset) = 0;

  virtual int fallocate(std::string_view path, off_t offset, off_t length) = 0;
};

bool is_hdfs_endpoint(std::string_view endpoint);

struct OssStoreSharedState;

struct ObjStoreOptions : public photon::objstore_from_photon::ClientOptions {
  std::string prefix;
  bool use_list_obj_v2 = true;
  bool use_auth_cache = false;
  bool enable_symlink = false;
  bool auto_create_bucket = false;
  std::string agentic_bucket;
  std::string hdfs_client_options;
  std::string cloud_drive_config_path;
  std::string cloud_drive_journal_dir;
  uint64_t fast_fail_sec = 0;
  std::shared_ptr<clouddrive::CloudDriveShared> cloud_drive_shared;
  std::shared_ptr<OssStoreSharedState> oss_shared_state;
  std::shared_ptr<tiered_cache::TieredCachePipeline> tiered_cache_pipeline;
  std::string tiered_cache_scope;

  // Append a key=value to hdfs_client_options (comma-separated).
  // If overwrite is false (default) and the key already exists, skip.
  void append_hdfs_client_option(const std::string &key, const std::string &val,
                                 bool overwrite = false) {
    if (!overwrite) {
      auto prefix = key + "=";
      for (auto token : split_string(hdfs_client_options, ",")) {
        if (token.size() >= prefix.size() &&
            token.compare(0, prefix.size(), prefix) == 0)
          return;
      }
    }
    auto kv = key + "=" + val;
    hdfs_client_options =
        hdfs_client_options.empty() ? kv : hdfs_client_options + "," + kv;
  }

  virtual ~ObjStoreOptions();
};

struct CredsMeta {
  time_t expiration = 0;
  uint64_t generation = 0;
};

class IObjStore {
 public:
  enum class StorageBackend {
    kOSS,         // Standard OSS object store
    kHDFS,        // OSS-HDFS via Jindo SDK
    kCloudDrive,  // OneDrive / Google Drive via native C++ REST API
  };

  virtual ~IObjStore() = default;

  // Get storage backend type
  virtual StorageBackend get_backend_type() const = 0;

  // P60 (N-P1-11): True when this mount is scoped to a non-empty bucket prefix
  // (allowing POSIX setattr on mount root `<prefix>/`).
  virtual bool has_bucket_prefix() const { return false; }

  // Preferred number of concurrent Range GET streams when prefetching a small
  // file (<= prefetch_chunk_size) from offset 0. Backends with per-stream rate
  // throttling (e.g. OneDrive CDN) override this > 1 to reduce TTFB and raise
  // aggregate throughput via parallel background sub-ranges.
  virtual size_t preferred_small_file_prefetch_streams() const {
    return 1;
  }

  // Optional adaptive doubling prefetch chunk sizing (rclone
  // --vfs-read-chunk-size style). Disabled by default so OSS/HDFS prefetch
  // behavior stays unchanged.
  struct AdaptivePrefetchOptions {
    bool enabled = false;
    size_t initial_chunk_size = 0;
    size_t max_chunk_size = 0;
  };
  virtual AdaptivePrefetchOptions adaptive_prefetch_options() const {
    return {};
  }

  // Optional smaller refill unit for first-touch / non-sequential random reads
  // (e.g., 64-256 KiB PDF/media header/trailer previews on cloud drives) so
  // sparse previews avoid 1 MiB read amplification while sequential streams
  // ramp smoothly back to full cache_refill_unit. Return 0 to keep default.
  virtual size_t preferred_random_refill_unit() const {
    return 0;
  }

  virtual void set_credentials(ObjCredentials &&creds,
                               const CredsMeta &meta) = 0;

  virtual void set_creds_refresh_handler(std::function<int(uint64_t)>) {}

  // P29 (P0-18): Bind per-mount SharedPrefetchPool spill callbacks cleanly so
  // concurrent mounts never clobber a single global callback slot.
  virtual void set_prefetch_mount_id(uint64_t /*mount_id*/) {}

  // P49 (P0-A18): Returns true when customer-provided client-side encryption
  // (SSE-C) is active so local plaintext read/prefetch caches are bypassed.
  virtual bool is_ssec_encrypted() const { return false; }

  virtual const ObjStoreOptions &get_options() const = 0;

  virtual int head_object(std::string_view path, ObjHeaderMeta &meta) = 0;

  virtual ssize_t get_object_range(std::string_view path,
                                   const struct iovec *iov, int iovcnt,
                                   off_t offset,
                                   std::string *response_etag = nullptr) = 0;

  virtual ssize_t get_object_range_to_fd(
      std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
      size_t count, const std::string *expected_etag = nullptr) {
    return -ENOSYS;
  }

  virtual ssize_t put_object(std::string_view path, const struct iovec *iov,
                             int iovcnt, uint64_t *expected_crc64 = nullptr,
                             mode_t mode = 0755,
                             std::string *etag = nullptr) = 0;

  // P64 (G63-P0-20): Exclusive creation (POSIX O_CREAT|O_EXCL) sending
  // server-side If-None-Match: * where supported by the backend.
  virtual ssize_t put_object_excl(std::string_view path,
                                  const struct iovec *iov, int iovcnt,
                                  uint64_t *expected_crc64 = nullptr,
                                  mode_t mode = 0755,
                                  std::string *etag = nullptr) {
    return put_object(path, iov, iovcnt, expected_crc64, mode, etag);
  }

  // Returns true when O_CREAT|O_EXCL requires an immediate synchronous
  // put_object_excl() during create_internal() (e.g. S3 If-None-Match: *
  // cross-mount locking, or synchronous CloudDrive mounts without
  // async_writeback). Non-S3 CloudDrives with async_writeback enabled return
  // false so writable O_CREAT|O_EXCL defers upload to flush(), allowing
  // short-lived lock/temp files (git *.lock, tmp_pack_*) to coalesce via
  // 0-RTT journal rekey/discard instead of creating remote 0-byte stubs.
  virtual bool supports_atomic_excl_create() const {
    return true;
  }

  virtual ssize_t put_object_from_fd(
      std::string_view path, int fd, off_t offset, size_t count,
      uint64_t *expected_crc64 = nullptr, std::string *etag = nullptr,
      const std::string *expected_etag = nullptr) {
    return -ENOSYS;
  }

  // Open a raw object handle for read/write operations (HDFS stream IO).
  // Caller is responsible for deleting the returned handle.
  // Returns 0 on success (with *out_handle set), negative errno on failure.
  virtual int open_object(std::string_view path, int flags, mode_t mode,
                          RawObjHandle **out_handle) = 0;

  virtual int copy_object(std::string_view src_path, std::string_view dst_path,
                          bool overwrite = false, bool set_mime = false) = 0;

  virtual int rename_object(std::string_view src_path,
                            std::string_view dst_path, bool set_mime = false,
                            bool dst_exists = false) = 0;

  virtual int rename_dir(std::string_view src_path, std::string_view dst_path,
                         bool dst_exists = false) = 0;

  virtual int delete_object(std::string_view path) = 0;

  virtual int stat(std::string_view path, struct stat *buf,
                   std::string *etag) = 0;

  virtual int list_dir(std::string_view path, ObjectList &results,
                       std::string *context = nullptr) = 0;

  // allow_auto_create: when true (mount-time check), a missing bucket is
  // auto-created if auto_create_bucket is enabled. Periodic credential
  // revalidation passes false so it never (re)creates the bucket.
  virtual int check_bucket(bool allow_auto_create = true) = 0;

  // Replay or resume any locally persisted dirty uploads (used by the cloud
  // drive backend on mount and periodic health checks).
  virtual int recover_pending_uploads() {
    return 0;
  }

  // Poll incremental remote changes (OneDrive /delta, Google Drive changes)
  // and update/invalidate cached metadata. Populates *invalidated_paths when
  // non-null so the FS layer can invalidate kernel/inode caches.
  virtual int sync_remote_changes(
      std::vector<std::string> *invalidated_paths = nullptr,
      bool force = false) {
    (void)invalidated_paths;
    (void)force;
    return 0;
  }

  // Recommended wake interval for periodic background maintenance (0 = default
  // 30s health check interval).
  virtual uint64_t recommended_health_check_interval_us() const {
    return 0;
  }

  // Periodic background maintenance / graceful unmount drain (e.g. draining
  // async writeback uploads and flushing persistent metadata snapshots).
  virtual int flush_background_work(bool for_unmount = false) {
    (void)for_unmount;
    return 0;
  }

  // Delete the configured bucket. Mainly used by tests to clean up buckets
  // created via auto_create_bucket. Default: not implemented.
  virtual int delete_bucket() {
    return -ENOSYS;
  }

  virtual int is_dir_empty(std::string_view path, bool &is_empty) = 0;

  virtual int get_symlink(std::string_view path, std::string &target) = 0;
  virtual ssize_t put_symlink(std::string_view path,
                              std::string_view target) = 0;

  // Optional POSIX object hardlink (P5-4: Anchor/Alias server-side link on S3).
  virtual int create_hardlink(std::string_view src_path,
                              std::string_view dst_path,
                              uint32_t *nlink_out = nullptr) {
    (void)src_path;
    (void)dst_path;
    (void)nlink_out;
    return -ENOSYS;
  }

  // P18 (P1-1): Create special file node (FIFO/sock/chr/blk/reg) with rdev.
  virtual int mknod_object(std::string_view path, mode_t mode, dev_t rdev,
                           uid_t uid, gid_t gid) {
    (void)path;
    (void)mode;
    (void)rdev;
    (void)uid;
    (void)gid;
    return -ENOSYS;
  }

  virtual ssize_t append_object(std::string_view path, const struct iovec *iov,
                                int iovcnt, off_t position,
                                uint64_t *expected_crc64 = nullptr,
                                std::string *etag = nullptr) = 0;

  virtual int init_multipart_upload(std::string_view path, void **context) = 0;

  virtual ssize_t upload_part(void *context, const struct iovec *iov,
                              int iovcnt, int part_number,
                              uint64_t *expected_crc64 = nullptr) = 0;

  virtual ssize_t upload_part_from_fd(void *context, int fd, off_t offset,
                                      size_t count, int part_number,
                                      uint64_t *expected_crc64 = nullptr) {
    return -ENOSYS;
  }

  virtual int upload_part_copy(void *context, off_t offset, size_t count,
                               int part_number,
                               uint64_t *crc64_out = nullptr) = 0;

  // P33-5: Associate an expected base object ETag (`CopySourceIfMatch`) with
  // an active multipart upload context so upload_part_copy rejects concurrent
  // external object replacement atomically.
  virtual void set_mpu_copy_source_etag(void *context,
                                        std::string expected_etag) {
    (void)context;
    (void)expected_etag;
  }

  // P33-6: Record/guard part generation for background pre-uploads so a stale
  // pre-upload completion can never overwrite a newer part ETag.
  virtual bool try_commit_multipart_part_etag(void *context, int part_number,
                                              uint64_t expected_gen,
                                              const std::string &etag,
                                              uint64_t size) {
    (void)context;
    (void)part_number;
    (void)expected_gen;
    (void)etag;
    (void)size;
    return true;
  }
  virtual void bump_multipart_part_generation(void *context, int part_number) {
    (void)context;
    (void)part_number;
  }
  virtual uint64_t get_multipart_part_generation(void *context,
                                                 int part_number) const {
    (void)context;
    (void)part_number;
    return 0;
  }

  // P33-10: Synchronously drain any queued async metadata writeback for `path`
  // (required by POSIX fsync(2) metadata durability semantics).
  virtual int drain_metadata_writeback(std::string_view path) {
    (void)path;
    return 0;
  }

  virtual int complete_multipart_upload(void *context, uint64_t *expected_crc64,
                                        std::string *etag = nullptr) = 0;

  virtual int abort_multipart_upload(void *context) = 0;

  // Returns true when this backend supports init/upload_part/upload_part_copy/
  // complete_multipart_upload (e.g. native OSS and S3/RustFS).
  virtual bool supports_multipart_upload_copy() const {
    return true;
  }

  // Optional zero-disk sequential streaming chunked upload hooks (implemented
  // by CloudDriveStore when streaming_upload is enabled). Default stubs leave
  // OSS and HDFS backends untouched.
  virtual bool supports_cloud_streaming_upload(
      uint64_t known_total_size = 0) const {
    (void)known_total_size;
    return false;
  }
  virtual uint64_t cloud_streaming_chunk_size() {
    return 0;
  }
  virtual uint64_t cloud_write_wait_ms() const {
    return 0;
  }
  virtual int begin_cloud_streaming_upload(std::string_view path,
                                           uint64_t known_total_size,
                                           void **stream_ctx) {
    (void)path;
    (void)known_total_size;
    (void)stream_ctx;
    return -ENOTSUP;
  }
  virtual int write_cloud_streaming_chunk(void *stream_ctx, const void *data,
                                          size_t len, bool is_final,
                                          std::string *out_etag = nullptr) {
    (void)stream_ctx;
    (void)data;
    (void)len;
    (void)is_final;
    (void)out_etag;
    return -ENOTSUP;
  }
  virtual int abort_cloud_streaming_upload(void *stream_ctx) {
    (void)stream_ctx;
    return -ENOTSUP;
  }

  virtual int delete_objects_under_dir(
      std::string_view path, const std::vector<std::string_view> &objects) = 0;

  virtual int list_dir_descendants(std::string_view path,
                                   std::vector<std::string> &results,
                                   std::function<bool()> checker = nullptr,
                                   bool *is_dirobj = nullptr) = 0;

  // Truncate object to specified size.
  // Each backend implements its own strategy.
  virtual int truncate_object(std::string_view path, size_t to_size) = 0;

  // Change file permissions.
  // Returns 0 on success, negative error code on failure.
  virtual int set_permission(std::string_view path, mode_t mode) {
    return -ENOSYS;
  };

  // Change file owner and group.
  // to_set flags indicate which fields are explicitly requested:
  //   kSetUid - change uid (uid parameter is the requested value)
  //   kSetGid - change gid (gid parameter is the requested value)
  // When a flag is NOT set, the corresponding parameter is ignored
  // (caller means "don't change").
  // Returns 0 on success, -EINVAL if requested uid/gid cannot be resolved,
  // or other negative error code on failure.
  static constexpr int kSetUid = 1 << 0;
  static constexpr int kSetGid = 1 << 1;
  virtual int set_owner(std::string_view path, uid_t uid, gid_t gid,
                        int to_set) {
    return -ENOSYS;
  };

  // File lock operations.
  // Returns 0 on success, negative error code on failure.
  virtual int set_lock(std::string_view path, int64_t offset, int64_t length,
                       int16_t type, int64_t pid, uint64_t owner) {
    return -ENOSYS;
  };
  virtual int get_lock(std::string_view path, int64_t &offset, int64_t &length,
                       int16_t &type, int64_t &pid, uint64_t owner) {
    return -ENOSYS;
  };

  // Check if an operation is permitted for the given caller.
  // file_stat: the target file/dir's stat (uid/gid/mode).
  //            For dir ops (mkdir/create/etc), this is the *parent* dir's stat.
  // caller_uid/caller_gid: from fuse_context
  // Returns 0 if permitted, negative errno otherwise.
  // Default: return 0 (no-op, for backends that rely on VFS
  // default_permissions).
  virtual int check_permission(PermOp op, const struct stat *file_stat,
                               uid_t caller_uid, gid_t caller_gid) {
    return 0;
  }

  virtual int set_times(std::string_view path, int64_t mtime_ms,
                        int64_t atime_ms) {
    return -ENOSYS;
  }

  // P34-2: Coalesced single-RPC metadata update (mode + owner + times + xattrs)
  // eliminating 5x serial S3 CopyObject self-copies on flush() and setattr().
  struct BatchMetaUpdate {
    bool has_mode = false;
    mode_t mode = 0;
    bool has_owner = false;
    uid_t uid = 0;
    gid_t gid = 0;
    int owner_flags = 0;  // kSetUid | kSetGid
    bool has_times = false;
    int64_t mtime_ms = -1;
    int64_t atime_ms = 0;
    std::vector<std::pair<std::string, std::string>> xattr_sets;
    std::vector<std::string> xattr_removes;
  };
  virtual int batch_set_meta(std::string_view path,
                             const BatchMetaUpdate &upd) {
    (void)path;
    (void)upd;
    return -ENOSYS;
  }

  // Reports remote storage quota into *stbuf (used by cloud drive statfs/df).
  // Default: -ENOSYS (OssFs falls back to synthetic kMaxFsSize).
  virtual int statfs(struct statvfs *stbuf) {
    (void)stbuf;
    return -ENOSYS;
  }

  // Extended attributes.
  virtual int set_xattr(std::string_view path, const char *name,
                        const char *value, size_t size, int flags) {
    return -ENOSYS;
  };
  virtual int get_xattr(std::string_view path, const char *name, char *value,
                        size_t size) {
    return -ENOSYS;
  };
  virtual int list_xattr(std::string_view path, char *list, size_t size) {
    return -ENOSYS;
  };
  virtual int remove_xattr(std::string_view path, const char *name) {
    return -ENOSYS;
  };

  // Forces the backend to drop any local cached metadata for `path` so the next
  // stat() fetches fresh remote attributes/ETag (used on remote-overwrite
  // ETag-mismatch refresh).
  virtual void invalidate_cached_meta(std::string_view path) { (void)path; }

  // Drains pending cache-invalidation paths generated asynchronously by
  // control-plane actions (SIGHUP, cd-forget, cd-refresh) so OssFs can
  // invalidate its inode & FUSE kernel caches. Returns true if any paths were
  // drained.
  virtual bool drain_pending_invalidations(std::vector<std::string> *paths) {
    (void)paths;
    return false;
  }

  // Recursively warms up cached directory listings under path (bounded by
  // max_dirs). Default: -ENOSYS.
  virtual int refresh_dir_recursive(std::string_view path,
                                    size_t max_dirs = 256) {
    (void)path;
    (void)max_dirs;
    return -ENOSYS;
  }

  // Optional zero-copy read cache FD handoff (used by FUSE_BUF_IS_FD splice).
  // Returns >= 0 byte length with a caller-owned O_CLOEXEC *fd_out on cache
  // hit, or -ENOENT / -ENOSYS on miss.
  virtual ssize_t try_get_cached_read_fd(std::string_view path, off_t offset,
                                         size_t size, int *fd_out,
                                         off_t *fd_off_out) {
    (void)path;
    (void)offset;
    (void)size;
    (void)fd_out;
    (void)fd_off_out;
    return -ENOSYS;
  }

  // Optional Linux 6.9+ FUSE_PASSTHROUGH backing-FD handoff: returns 0 with a
  // caller-owned O_CLOEXEC read-only *fd_out and content *version_out only when
  // the ENTIRE file is locally cached and immutable for that version.
  virtual int try_open_full_read_cache_fd(std::string_view path, int *fd_out,
                                          std::string *version_out) {
    (void)path;
    (void)fd_out;
    (void)version_out;
    return -ENOSYS;
  }

  // O(1) thread-safe check (callable from FUSE worker / io_uring ring threads)
  // returning true when reading `path` reached the midpoint of an active
  // small-file sibling prefetch window and should dispatch a fire-and-forget
  // background hint_small_file_prefetch(path) on a Photon vCPU.
  virtual bool should_hint_small_file_prefetch(std::string_view path) {
    (void)path;
    return false;
  }

  // Executed on a background Photon vCPU owning this store's HTTP client to
  // advance the concurrent sibling small-file prefetch window into disk cache.
  virtual void hint_small_file_prefetch(std::string_view path) {
    (void)path;
  }

  // Optional thread-safe, zero-network fast paths for cached xattr reads so
  // FUSE worker / io_uring ring threads avoid cross-thread executor hops on
  // cache hits. Returns -EAGAIN when a background/network lookup is required.
  virtual int try_get_cached_xattr(std::string_view path, const char *name,
                                   char *value, size_t size) {
    (void)path;
    (void)name;
    (void)value;
    (void)size;
    return -EAGAIN;
  }
  virtual int try_list_cached_xattr(std::string_view path, char *list,
                                    size_t size) {
    (void)path;
    (void)list;
    (void)size;
    return -EAGAIN;
  }

  // Optional thread-safe, zero-network fast path returning cached file birth
  // time (creation timestamp) for FUSE_STATX. Returns true if a valid btime
  // (tv_sec > 0) was populated.
  virtual bool try_get_cached_btime(std::string_view path,
                                    struct timespec *btime_out) {
    (void)path;
    (void)btime_out;
    return false;
  }

  // Optional zero-network check used after remote change polling to distinguish
  // remote deletions from in-place updates: returns 1 if path is present in
  // metadata cache/journal, 0 if absent, or -1 if unknown/unsupported.
  virtual int try_is_cached_present(std::string_view path) {
    (void)path;
    return -1;
  }

  // P17 (P0-9): Open-path stat that hydrates cold ListObjectsV2-only metadata
  // (custom x-amz-meta-mtime/mode/uid/gid/hardlink) even when ETag matches.
  virtual int stat_for_open(std::string_view path, struct stat *buf,
                            std::string *etag,
                            bool *has_posix_mode = nullptr,
                            bool *has_posix_owner = nullptr) {
    if (has_posix_mode) *has_posix_mode = false;
    if (has_posix_owner) *has_posix_owner = false;
    return stat(path, buf, etag);
  }

  // P17 (P0-3): Consumes the new ETag produced by a Copy+Delete rename_object
  // fallback so OssFs can publish it into RenameCopyEtagHandoff.
  virtual bool consume_last_rename_etag(std::string_view dst_path,
                                        std::string *etag_out) {
    (void)dst_path;
    (void)etag_out;
    return false;
  }

  // P17 (P0-3): Queries the server ETag recorded for a multipart upload part
  // (used by IdlePreuploadScheduler + OssRandomWriter part reuse).
  virtual bool get_multipart_part_etag(void *context, int part_number,
                                       std::string *etag_out) {
    (void)context;
    (void)part_number;
    (void)etag_out;
    return false;
  }

  // Unified control-plane dispatch for composable tiered cache & SHM
  // commands across Native OSS, S3, and CloudDrive mounts. Returns empty
  // string when `action` is not handled by this store.
  virtual std::string handle_tiered_cache_admin(std::string_view action,
                                                std::string_view param) {
    (void)action;
    (void)param;
    return {};
  }
};

IObjStore *new_obj_store(const char *key, const char *key_secret,
                         const ObjStoreOptions &options);

}  // namespace OssFileSystem

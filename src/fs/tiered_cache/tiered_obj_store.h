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

#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

#include "oss/obj_store.h"
#include "remote_origin_tier.h"
#include "tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {

// Decorator implementing IObjStore that wraps ANY origin IObjStore (native OSS,
// OSS-HDFS, or CloudDriveStore for S3 / OneDrive / Google Drive / Baidu) with a
// unified 5-tier TieredCachePipeline:
//   L1 Local SHM Mem -> L2 Local SSD/File -> L3 P2P Agent -> L4 Root FS
//                    -> L5 Origin IObjStore.
//
// Also delegates zero-copy FUSE splice / FUSE_PASSTHROUGH FD handoff to Tier 2
// LocalSsdTier when present, and automatically invalidates cached blocks across
// all tiers on any write/rename/truncate/delete mutation.
class TieredCacheObjStore : public IObjStore {
 public:
  TieredCacheObjStore(std::unique_ptr<IObjStore> origin,
                      std::shared_ptr<TieredCachePipeline> pipeline,
                      std::string scope, uint64_t meta_ttl_sec = 5);
  ~TieredCacheObjStore() override = default;

  IObjStore *origin() const { return origin_.get(); }
  std::shared_ptr<TieredCachePipeline> pipeline() const { return pipeline_; }

  StorageBackend get_backend_type() const override {
    return origin_->get_backend_type();
  }
  bool has_bucket_prefix() const override {
    return origin_->has_bucket_prefix();
  }
  size_t preferred_small_file_prefetch_streams() const override {
    return origin_->preferred_small_file_prefetch_streams();
  }
  AdaptivePrefetchOptions adaptive_prefetch_options() const override {
    return origin_->adaptive_prefetch_options();
  }
  size_t preferred_random_refill_unit() const override {
    return origin_->preferred_random_refill_unit();
  }
  void set_credentials(ObjCredentials &&creds,
                       const CredsMeta &meta) override {
    origin_->set_credentials(std::move(creds), meta);
  }
  void set_creds_refresh_handler(std::function<int(uint64_t)> fn) override {
    origin_->set_creds_refresh_handler(std::move(fn));
  }
  void set_prefetch_mount_id(uint64_t mount_id) override {
    origin_->set_prefetch_mount_id(mount_id);
  }
  bool is_ssec_encrypted() const override {
    return origin_->is_ssec_encrypted();
  }
  const ObjStoreOptions &get_options() const override {
    return origin_->get_options();
  }

  int head_object(std::string_view path, ObjHeaderMeta &meta) override {
    return origin_->head_object(path, meta);
  }
  ssize_t get_object_range(std::string_view path, const struct iovec *iov,
                           int iovcnt, off_t offset,
                           std::string *response_etag = nullptr) override;
  ssize_t get_object_range_to_fd(
      std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
      size_t count, const std::string *expected_etag = nullptr) override;
  ssize_t put_object(std::string_view path, const struct iovec *iov, int iovcnt,
                     uint64_t *expected_crc64 = nullptr, mode_t mode = 0755,
                     std::string *etag = nullptr) override;
  ssize_t put_object_excl(std::string_view path, const struct iovec *iov,
                          int iovcnt, uint64_t *expected_crc64 = nullptr,
                          mode_t mode = 0755,
                          std::string *etag = nullptr) override;
  bool supports_atomic_excl_create() const override {
    return origin_->supports_atomic_excl_create();
  }
  ssize_t put_object_from_fd(std::string_view path, int fd, off_t offset,
                             size_t count, uint64_t *expected_crc64 = nullptr,
                             std::string *etag = nullptr,
                             const std::string *expected_etag = nullptr) override;
  int open_object(std::string_view path, int flags, mode_t mode,
                  RawObjHandle **out_handle) override {
    return origin_->open_object(path, flags, mode, out_handle);
  }
  int copy_object(std::string_view src_path, std::string_view dst_path,
                  bool overwrite = false, bool set_mime = false) override;
  int rename_object(std::string_view src_path, std::string_view dst_path,
                    bool set_mime = false, bool dst_exists = false) override;
  int rename_dir(std::string_view src_path, std::string_view dst_path,
                 bool dst_exists = false) override;
  int delete_object(std::string_view path) override;
  int stat(std::string_view path, struct stat *buf, std::string *etag) override;
  int list_dir(std::string_view path, ObjectList &results,
               std::string *context = nullptr) override {
    return origin_->list_dir(path, results, context);
  }
  int check_bucket(bool allow_auto_create = true) override {
    return origin_->check_bucket(allow_auto_create);
  }
  int recover_pending_uploads() override {
    return origin_->recover_pending_uploads();
  }
  int sync_remote_changes(std::vector<std::string> *invalidated_paths = nullptr,
                          bool force = false) override;
  uint64_t recommended_health_check_interval_us() const override {
    return origin_->recommended_health_check_interval_us();
  }
  int flush_background_work(bool for_unmount = false) override {
    return origin_->flush_background_work(for_unmount);
  }
  int delete_bucket() override { return origin_->delete_bucket(); }
  int is_dir_empty(std::string_view path, bool &is_empty) override {
    return origin_->is_dir_empty(path, is_empty);
  }
  int get_symlink(std::string_view path, std::string &target) override {
    return origin_->get_symlink(path, target);
  }
  ssize_t put_symlink(std::string_view path, std::string_view target) override;
  int create_hardlink(std::string_view src_path, std::string_view dst_path,
                      uint32_t *nlink_out = nullptr) override {
    return origin_->create_hardlink(src_path, dst_path, nlink_out);
  }
  int mknod_object(std::string_view path, mode_t mode, dev_t rdev, uid_t uid,
                   gid_t gid) override {
    return origin_->mknod_object(path, mode, rdev, uid, gid);
  }
  ssize_t append_object(std::string_view path, const struct iovec *iov,
                        int iovcnt, off_t position,
                        uint64_t *expected_crc64 = nullptr,
                        std::string *etag = nullptr) override;
  int init_multipart_upload(std::string_view path, void **context) override;
  ssize_t upload_part(void *context, const struct iovec *iov, int iovcnt,
                      int part_number,
                      uint64_t *expected_crc64 = nullptr) override {
    return origin_->upload_part(context, iov, iovcnt, part_number,
                                expected_crc64);
  }
  ssize_t upload_part_from_fd(void *context, int fd, off_t offset, size_t count,
                              int part_number,
                              uint64_t *expected_crc64 = nullptr) override {
    return origin_->upload_part_from_fd(context, fd, offset, count, part_number,
                                        expected_crc64);
  }
  int upload_part_copy(void *context, off_t offset, size_t count,
                       int part_number,
                       uint64_t *crc64_out = nullptr) override {
    return origin_->upload_part_copy(context, offset, count, part_number,
                                     crc64_out);
  }
  void set_mpu_copy_source_etag(void *context,
                                std::string expected_etag) override {
    origin_->set_mpu_copy_source_etag(context, std::move(expected_etag));
  }
  bool try_commit_multipart_part_etag(void *context, int part_number,
                                      uint64_t expected_gen,
                                      const std::string &etag,
                                      uint64_t size) override {
    return origin_->try_commit_multipart_part_etag(context, part_number,
                                                   expected_gen, etag, size);
  }
  void bump_multipart_part_generation(void *context, int part_number) override {
    origin_->bump_multipart_part_generation(context, part_number);
  }
  uint64_t get_multipart_part_generation(void *context,
                                         int part_number) const override {
    return origin_->get_multipart_part_generation(context, part_number);
  }
  int drain_metadata_writeback(std::string_view path) override {
    return origin_->drain_metadata_writeback(path);
  }
  int complete_multipart_upload(void *context, uint64_t *expected_crc64,
                                std::string *etag = nullptr) override;
  int abort_multipart_upload(void *context) override;
  bool supports_multipart_upload_copy() const override {
    return origin_->supports_multipart_upload_copy();
  }
  bool supports_cloud_streaming_upload(
      uint64_t known_total_size = 0) const override {
    return origin_->supports_cloud_streaming_upload(known_total_size);
  }
  uint64_t cloud_streaming_chunk_size() override {
    return origin_->cloud_streaming_chunk_size();
  }
  uint64_t cloud_write_wait_ms() const override {
    return origin_->cloud_write_wait_ms();
  }
  int begin_cloud_streaming_upload(std::string_view path,
                                   uint64_t known_total_size,
                                   void **stream_ctx) override {
    return origin_->begin_cloud_streaming_upload(path, known_total_size,
                                                 stream_ctx);
  }
  int write_cloud_streaming_chunk(void *stream_ctx, const void *data,
                                  size_t len, bool is_final,
                                  std::string *out_etag = nullptr) override {
    return origin_->write_cloud_streaming_chunk(stream_ctx, data, len, is_final,
                                                out_etag);
  }
  int abort_cloud_streaming_upload(void *stream_ctx) override {
    return origin_->abort_cloud_streaming_upload(stream_ctx);
  }
  int delete_objects_under_dir(
      std::string_view path,
      const std::vector<std::string_view> &objects) override;
  int list_dir_descendants(std::string_view path,
                           std::vector<std::string> &results,
                           std::function<bool()> checker = nullptr,
                           bool *is_dirobj = nullptr) override {
    return origin_->list_dir_descendants(path, results, std::move(checker),
                                         is_dirobj);
  }
  int truncate_object(std::string_view path, size_t to_size) override;
  int set_permission(std::string_view path, mode_t mode) override {
    return origin_->set_permission(path, mode);
  }
  int set_owner(std::string_view path, uid_t uid, gid_t gid,
                int to_set) override {
    return origin_->set_owner(path, uid, gid, to_set);
  }
  int set_lock(std::string_view path, int64_t offset, int64_t length,
               int16_t type, int64_t pid, uint64_t owner) override {
    return origin_->set_lock(path, offset, length, type, pid, owner);
  }
  int get_lock(std::string_view path, int64_t &offset, int64_t &length,
               int16_t &type, int64_t &pid, uint64_t owner) override {
    return origin_->get_lock(path, offset, length, type, pid, owner);
  }
  int check_permission(PermOp op, const struct stat *file_stat,
                       uid_t caller_uid, gid_t caller_gid) override {
    return origin_->check_permission(op, file_stat, caller_uid, caller_gid);
  }
  int set_times(std::string_view path, int64_t mtime_ms,
                int64_t atime_ms) override {
    return origin_->set_times(path, mtime_ms, atime_ms);
  }
  int batch_set_meta(std::string_view path,
                     const BatchMetaUpdate &upd) override {
    return origin_->batch_set_meta(path, upd);
  }
  int statfs(struct statvfs *stbuf) override { return origin_->statfs(stbuf); }
  int set_xattr(std::string_view path, const char *name, const char *value,
                size_t size, int flags) override {
    return origin_->set_xattr(path, name, value, size, flags);
  }
  int get_xattr(std::string_view path, const char *name, char *value,
                size_t size) override {
    return origin_->get_xattr(path, name, value, size);
  }
  int list_xattr(std::string_view path, char *list, size_t size) override {
    return origin_->list_xattr(path, list, size);
  }
  int remove_xattr(std::string_view path, const char *name) override {
    return origin_->remove_xattr(path, name);
  }
  void invalidate_cached_meta(std::string_view path) override;
  bool drain_pending_invalidations(std::vector<std::string> *paths) override {
    return origin_->drain_pending_invalidations(paths);
  }
  int refresh_dir_recursive(std::string_view path,
                            size_t max_dirs = 256) override {
    return origin_->refresh_dir_recursive(path, max_dirs);
  }
  ssize_t try_get_cached_read_fd(std::string_view path, off_t offset,
                                 size_t size, int *fd_out,
                                 off_t *fd_off_out) override;
  int try_open_full_read_cache_fd(std::string_view path, int *fd_out,
                                  std::string *version_out) override;
  bool should_hint_small_file_prefetch(std::string_view path) override {
    return origin_->should_hint_small_file_prefetch(path);
  }
  void hint_small_file_prefetch(std::string_view path) override {
    origin_->hint_small_file_prefetch(path);
  }
  int try_get_cached_xattr(std::string_view path, const char *name, char *value,
                           size_t size) override {
    return origin_->try_get_cached_xattr(path, name, value, size);
  }
  int try_list_cached_xattr(std::string_view path, char *list,
                            size_t size) override {
    return origin_->try_list_cached_xattr(path, list, size);
  }
  bool try_get_cached_btime(std::string_view path,
                            struct timespec *btime_out) override {
    return origin_->try_get_cached_btime(path, btime_out);
  }
  int try_is_cached_present(std::string_view path) override {
    return origin_->try_is_cached_present(path);
  }
  int stat_for_open(std::string_view path, struct stat *buf, std::string *etag,
                    bool *has_posix_mode = nullptr,
                    bool *has_posix_owner = nullptr) override;
  bool consume_last_rename_etag(std::string_view dst_path,
                                std::string *etag_out) override {
    return origin_->consume_last_rename_etag(dst_path, etag_out);
  }
  bool get_multipart_part_etag(void *context, int part_number,
                               std::string *etag_out) override {
    return origin_->get_multipart_part_etag(context, part_number, etag_out);
  }
  std::string handle_tiered_cache_admin(std::string_view action,
                                        std::string_view param) override {
    if (pipeline_) {
      std::string out = pipeline_->handle_admin_command(action, param);
      if (!out.empty()) return out;
    }
    return origin_->handle_tiered_cache_admin(action, param);
  }

 private:
  struct MetaCacheEntry {
    uint64_t size = 0;
    std::string etag;
    uint64_t expire_us = 0;
  };
  bool resolve_meta(std::string_view path, uint64_t *size_out,
                    std::string *etag_out, bool force_refresh = false);
  void cache_meta(std::string_view path, uint64_t size,
                  const std::string &etag);
  void drop_meta(std::string_view path);

  std::unique_ptr<IObjStore> origin_;
  std::shared_ptr<TieredCachePipeline> pipeline_;
  RemoteObjStoreTier origin_tier_;
  std::string scope_;
  uint64_t meta_ttl_sec_;

  std::mutex meta_mu_;
  std::unordered_map<std::string, MetaCacheEntry> meta_cache_;
  std::mutex mpu_mu_;
  std::unordered_map<void *, std::string> mpu_paths_;
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

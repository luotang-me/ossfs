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
#include <photon/thread/thread.h>
#include <sys/stat.h>

#include <functional>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "common/fast_init_probe.h"
#include "common/hazard_cred.h"
#include "common/remote_fast_fail.h"
#include "obj_store.h"
#include "oss_patched.h"

namespace OssFileSystem {

namespace clouddrive {
class HardlinkRegistry;
}  // namespace clouddrive

using namespace photon::objstore_from_photon;

class RawObjHandle;

// P33-9: Process/mount-shared state across all per-vCPU OssStore instances so
// round-robin RPC dispatch never splits xattrs, hardlink aliases, multipart
// tracking (ambiguous-complete + CopySourceIfMatch), credentials, or circuit
// breaker state across `obj_stores[0..N-1]`.
struct OssStoreSharedState {
  struct MpuTrackInfo {
    std::string path;
    std::string copy_source_if_match_etag;
    std::string previous_etag;
    std::map<int, uint64_t> part_sizes;
    std::map<int, std::string> part_etags;
  };

  explicit OssStoreSharedState(uint64_t fast_fail_sec = 0);
  ~OssStoreSharedState();

  std::mutex mpu_track_mu;
  std::unordered_map<void *, MpuTrackInfo> mpu_tracks;
  RemoteFastFail fast_fail;
  HazardCredentialStore hazard_creds;
  std::unique_ptr<clouddrive::HardlinkRegistry> hardlink_reg;
  mutable std::shared_mutex xattr_mu;
  std::unordered_map<std::string, std::map<std::string, std::string>>
      object_xattrs;
  // P60 (N-P0-12): Tracks keys hydrated from persistent OSS xattr sidecars so
  // native OssStore xattrs survive remounts without redundant remote GETs.
  std::unordered_set<std::string> xattr_hydrated_keys;
  PrefixPreparationDeadlineQueue prefix_deadline_queue;
};

inline std::shared_ptr<OssStoreSharedState> create_oss_store_shared_state(
    uint64_t fast_fail_sec = 0) {
  return std::make_shared<OssStoreSharedState>(fast_fail_sec);
}

//
// OssStore implements IObjStore for OSS object store backend.
// Translates filesystem paths to OSS object paths and manages credentials.
//
// fs path starting with '/', such as /a/b/c, /a/d, a/b/d/
// obj path with no '/' prepended, such as a/b/c, a/d, a/b/d/
//
class OssStore : public IObjStore {
 public:
  OssStore(const ObjStoreOptions &options, Authenticator *auth);

  ~OssStore() override = default;

  StorageBackend get_backend_type() const override {
    return StorageBackend::kOSS;
  }

  // IObjStore interface implementation
  void set_credentials(ObjCredentials &&creds, const CredsMeta &meta) override;

  void set_creds_refresh_handler(
      std::function<int(uint64_t)> handler) override {
    creds_refresh_handler_ = std::move(handler);
  }

  const ObjStoreOptions &get_options() const override {
    return opts_;
  }
  bool has_bucket_prefix() const override {
    return !opts_.prefix.empty();
  }

  int head_object(std::string_view path, ObjHeaderMeta &meta) override;

  ssize_t get_object_range(std::string_view path, const struct iovec *iov,
                           int iovcnt, off_t offset,
                           std::string *response_etag = nullptr) override;

  ssize_t get_object_range_to_fd(
      std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
      size_t count, const std::string *expected_etag = nullptr) override;

  ssize_t put_object(std::string_view path, const struct iovec *iov, int iovcnt,
                     uint64_t *expected_crc64 = nullptr, mode_t mode = 0755,
                     std::string *etag = nullptr) override;

  int open_object(std::string_view path, int flags, mode_t mode,
                  RawObjHandle **out_handle) override {
    return -ENOTSUP;
  }

  ssize_t put_object_from_fd(std::string_view path, int fd, off_t offset,
                             size_t count, uint64_t *expected_crc64 = nullptr,
                             std::string *etag = nullptr,
                             const std::string *expected_etag = nullptr)
      override;

  ssize_t append_object(std::string_view path, const struct iovec *iov,
                        int iovcnt, off_t position,
                        uint64_t *expected_crc64 = nullptr,
                        std::string *etag = nullptr) override;

  int copy_object(std::string_view src_path, std::string_view dst_path,
                  bool overwrite = false, bool set_mime = false) override;

  int rename_object(std::string_view src_path, std::string_view dst_path,
                    bool set_mime = false, bool dst_exists = false) override;

  int rename_dir(std::string_view src_path, std::string_view dst_path,
                 bool dst_exists = false) override;

  int delete_object(std::string_view path) override;

  int stat(std::string_view path, struct stat *buf, std::string *etag) override;

  int list_dir(std::string_view path, ObjectList &results,
               std::string *context = nullptr) override;

  int check_bucket(bool allow_auto_create = true) override;

  int delete_bucket() override;

  int is_dir_empty(std::string_view path, bool &is_empty) override;

  int init_multipart_upload(std::string_view path, void **context) override;

  ssize_t upload_part(void *context, const struct iovec *iov, int iovcnt,
                      int part_number,
                      uint64_t *expected_crc64 = nullptr) override;

  ssize_t upload_part_from_fd(void *context, int fd, off_t offset, size_t count,
                              int part_number,
                              uint64_t *expected_crc64 = nullptr) override;

  int upload_part_copy(void *context, off_t offset, size_t count,
                       int part_number, uint64_t *crc64_out = nullptr) override;

  // P31 + P33-5: Associates an expected source ETag (`CopySourceIfMatch` guard)
  // with an active multipart upload context in shared state across all vCPUs.
  void set_mpu_copy_source_etag(void *context,
                                std::string expected_etag) override;

  // P31: Zero-RAM `/dev/zero` sparse streaming object uploader.
  ssize_t put_zero_object_stream(std::string_view path, size_t size,
                                 uint64_t *expected_crc64 = nullptr,
                                 std::string *etag = nullptr);

  int complete_multipart_upload(void *context, uint64_t *expected_crc64,
                                std::string *etag = nullptr) override;

  int abort_multipart_upload(void *context) override;

  int delete_objects_under_dir(
      std::string_view path,
      const std::vector<std::string_view> &objects) override;

  int list_dir_descendants(std::string_view path,
                           std::vector<std::string> &results,
                           std::function<bool()> checker = nullptr,
                           bool *is_dirobj = nullptr) override;

  int get_symlink(std::string_view path, std::string &target) override;
  ssize_t put_symlink(std::string_view path, std::string_view target) override;

  int truncate_object(std::string_view path, size_t to_size) override;

  int set_permission(std::string_view path, mode_t mode) override;
  int set_owner(std::string_view path, uid_t uid, gid_t gid,
                int to_set) override;

  int set_lock(std::string_view, int64_t, int64_t, int16_t, int64_t,
               uint64_t) override {
    return -ENOTSUP;
  }
  int get_lock(std::string_view, int64_t &, int64_t &, int16_t &, int64_t &,
               uint64_t) override {
    return -ENOTSUP;
  }

  int set_xattr(std::string_view path, const char *name, const char *value,
                size_t size, int flags) override;
  int get_xattr(std::string_view path, const char *name, char *value,
                size_t size) override;
  int list_xattr(std::string_view path, char *list, size_t size) override;
  int remove_xattr(std::string_view path, const char *name) override;

  int create_hardlink(std::string_view src_path, std::string_view dst_path,
                      uint32_t *nlink_out = nullptr) override;

  RemoteFastFail &remote_fast_fail() { return shared_->fast_fail; }
  const HazardCredentialStore &hazard_creds() const {
    return shared_->hazard_creds;
  }
  std::string creds_fingerprint() const;
  clouddrive::HardlinkRegistry &hardlink_registry() {
    return *shared_->hardlink_reg;
  }
  std::shared_ptr<OssStoreSharedState> shared_state() const { return shared_; }

  static constexpr size_t kMaxObjectXattrBudgetBytes = 8192;

 private:
  int oss_stat_file(std::string_view path, struct stat *buf, std::string *etag);

  int oss_stat_dir(std::string_view path, struct stat *buf);

  int oss_list_objects(std::string_view prefix, ListObjectsCallback cb,
                       bool delimiter, int max_keys = 0,
                       std::string *marker = nullptr);

  size_t symlink_size_with_root_backtrack(size_t oss_symlink_target_size,
                                          int symlink_parent_depth);
  bool is_oss_symlink_target_valid(std::string_view target,
                                   bool validate_components);

  void refresh_creds_if_expired();
  int hydrate_xattrs_if_needed(const std::string &key);

  ObjStoreOptions opts_;
  std::unique_ptr<Client> oss_client_;
  std::function<int(uint64_t)> creds_refresh_handler_;
  CredsMeta creds_meta_;
  std::shared_ptr<OssStoreSharedState> shared_;
};

IObjStore *new_oss_store(const char *key, const char *key_secret,
                         const ObjStoreOptions &opts);

}  // namespace OssFileSystem

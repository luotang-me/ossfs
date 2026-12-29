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

#include <errno.h>
#include <strings.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cd_api.h"
#include "cd_id_cache.h"
#include "cd_json.h"

namespace OssFileSystem {
namespace clouddrive {
namespace gdrive_detail {

constexpr const char kBaseFields[] =
    "id,name,mimeType,size,modifiedTime,createdTime,md5Checksum,sha1Checksum,"
    "sha256Checksum,headRevisionId,version,parents,trashed,resourceKey,"
    "webViewLink,description,starred,folderColorRgb,properties,appProperties,"
    "contentRestrictions(readOnly,reason),capabilities(canEdit),"
    "shortcutDetails(targetId,targetMimeType,targetResourceKey)";
constexpr const char kLinkExportMimePrefix[] = "application/x-ossfs-link+";
constexpr const char kFolderMime[] = "application/vnd.google-apps.folder";
constexpr const char kShortcutMime[] = "application/vnd.google-apps.shortcut";
constexpr const char kSymlinkMime[] = "application/x-symlink";
constexpr const char kSymlinkPropKey[] = "ossfs_symlink";
constexpr const char kSymlinkTargetPropKey[] = "ossfs_symlink_target";
constexpr size_t kGdrivePropMaxBytes = 124;
constexpr const char kGoogleAppsPrefix[] = "application/vnd.google-apps.";
constexpr const char kAllDrives[] = "supportsAllDrives=true";
constexpr const char kSharedWithMeRootId[] = "__shared_with_me__";
constexpr const char kTrashedRootId[] = "__trashed__";
constexpr int kMaxChunkRecoveries = 8;
constexpr size_t kMaxExportCacheEntries = 8;
constexpr size_t kMaxExportBytes = 16ULL * 1024 * 1024;
constexpr size_t kMaxExportLinkBytes = 64ULL * 1024 * 1024;
constexpr size_t kMaxExportCacheTotalBytes = 64ULL * 1024 * 1024;
constexpr uint64_t kExportCacheTtlUs = 60ULL * 1000 * 1000;
constexpr uint64_t kShortcutProbeTtlUs = 60ULL * 1000 * 1000;
constexpr size_t kFastListParentsPerBatch = 50;
constexpr size_t kFastListMaxConcurrency = 4;
constexpr size_t kFastListMaxDirs = 500;
constexpr size_t kFastListMaxItems = 50000;
constexpr uint64_t kSimpleUploadLimit = 5ULL * 1024 * 1024;

struct ExportTarget {
  std::string ext;
  std::string export_mime;
};

struct GdriveBatchPartResult {
  int status = -1;
  std::string body;
};

class StringResponseSink : public ResponseSink {
 public:
  explicit StringResponseSink(size_t max_bytes) : max_bytes_(max_bytes) {}
  ssize_t write(const void *buf, size_t n) override {
    if (data_.size() + n > max_bytes_) return -EFBIG;
    data_.append(static_cast<const char *>(buf), n);
    return static_cast<ssize_t>(n);
  }
  void reset() override {
    data_.clear();
  }
  std::string &data() {
    return data_;
  }

 private:
  size_t max_bytes_;
  std::string data_;
};

std::string build_gdrive_fields(const CloudDriveConfig &cfg);
std::string extract_multipart_boundary_ci(std::string_view ct);
std::unordered_map<std::string, std::string> build_import_targets(
    std::string_view spec);
std::unordered_map<std::string, ExportTarget> build_export_targets(
    std::string_view spec);
uint64_t gd_steady_now_us();
std::string derive_gdrive_batch_url(std::string_view api_base_url);
std::string derive_gdrive_api_path_prefix(std::string_view api_base_url);
size_t parse_batch_part_index(std::string_view part, size_t fallback_idx);
void erase_gd_export_cache_locked(CloudProviderShared *ps,
                                  const std::string &id);
std::string random_boundary();
std::string format_gdrive_permissions_array(JsonNode perms);
bool parse_gdrive_multipart_batch_response(
    const HttpResponse &resp, size_t count,
    std::vector<GdriveBatchPartResult> *parts_out,
    bool *saw_inner_throttle);

class GoogleDriveStreamingUpload;

class GoogleDriveApi : public CloudApiBase {
 public:
  GoogleDriveApi(const CloudDriveConfig &cfg,
                 std::shared_ptr<OAuthTokenManager> tokens,
                 std::unique_ptr<IHttpTransport> transport,
                 std::shared_ptr<CloudProviderShared> provider_shared)
      : CloudApiBase(cfg, std::move(tokens), std::move(transport)),
        fields_(build_gdrive_fields(cfg)),
        export_targets_(build_export_targets(cfg.export_formats)),
        import_targets_(build_import_targets(cfg.import_formats)),
        provider_shared_(
            provider_shared ? std::move(provider_shared)
                            : std::make_shared<CloudProviderShared>()) {}

  Provider provider() const override {
    return Provider::kGoogleDrive;
  }

  bool supports_change_polling() const override {
    return true;
  }

  void register_item_context(const DriveItem &item) override {
    if (!item.id.empty() && !item.resource_key.empty()) {
      remember_resource_key(item.id, item.resource_key);
    }
    if (!item.shortcut_target_id.empty() && !item.target_resource_key.empty()) {
      remember_resource_key(item.shortcut_target_id, item.target_resource_key);
    }
  }

  bool last_list_incomplete() const override {
    return last_list_incomplete_;
  }

  int get_root(DriveItem *out) override;
  int get_item(const std::string &id, DriveItem *out) override;
  int revalidate_item(const DriveItem &cached, DriveItem *out) override;
  int revalidate_batch(const std::vector<DriveItem> &items,
                       std::vector<RevalidateResult> *out) override;
  size_t max_revalidate_batch_size() const override {
    return 100;
  }
  int find_children(const std::string &parent_id, std::string_view name,
                    std::vector<DriveItem> *out) override;
  int list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size) override;
  ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) override;
  int create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) override;
  int create_folder_batch(const std::string &parent_id,
                          const std::vector<std::string> &names,
                          std::vector<DriveItem> *out) override;
  bool can_import_update(const DriveItem &item) const override {
    if (item.is_dir || item.export_mime.empty() || import_targets_.empty()) {
      return false;
    }
    static constexpr size_t kLinkPfxLen = sizeof(kLinkExportMimePrefix) - 1;
    if (item.export_mime.size() > kLinkPfxLen &&
        item.export_mime.compare(0, kLinkPfxLen, kLinkExportMimePrefix) == 0) {
      return false;
    }
    std::string rname, mime;
    return resolve_import_upload(item.name, &rname, &mime);
  }
  int create_shortcut(const std::string &parent_id, std::string_view name,
                      const std::string &target_id, DriveItem *out) override;
  int create_symlink(const std::string &parent_id, std::string_view name,
                     std::string_view target, DriveItem *out) override;
  int upload_new(const std::string &parent_id, std::string_view name,
                 UploadSource *src, DriveItem *out,
                 UploadSessionState *state = nullptr) override;
  int upload_replace(const DriveItem &item, UploadSource *src, DriveItem *out,
                     UploadSessionState *state = nullptr,
                     const std::string *expected_version = nullptr) override;
  int move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) override;
  int remove(const DriveItem &item) override;
  int remove_batch(const std::vector<DriveItem> &items) override;
  int resolve_item_size(DriveItem *item) override;
  int get_quota(DriveQuota *out) override;
  int set_mtime(const DriveItem &item, struct timespec mtime,
                DriveItem *out) override;
  int set_mtime_batch(
      const std::vector<std::pair<DriveItem, struct timespec>> &updates,
      std::vector<DriveItem> *out) override;
  int get_permissions_batch(const std::vector<DriveItem> &items,
                            std::vector<std::string> *out) override;
  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override;
  int create_public_link(const DriveItem &item, const ShareLinkOptions &opts,
                         std::string *url_out,
                         std::string *perm_id_out = nullptr) override;
  int revoke_permission(const DriveItem &item,
                        const std::string &permission_id) override;
  int invite_permission(const DriveItem &item,
                        const std::string &recipient_email,
                        const std::string &role, bool send_email,
                        std::string *perm_id_out = nullptr) override;
  int get_item_permissions(const DriveItem &item,
                           std::string *permissions_out) override;
  int list_versions(const DriveItem &item,
                    std::vector<DriveFileVersion> *out) override;
  int restore_version(const DriveItem &item,
                      const std::string &version_id) override;
  int delete_version(const DriveItem &item,
                     const std::string &version_id) override;
  int update_version_keep_forever(const DriveItem &item,
                                  const std::string &version_id,
                                  bool keep_forever) override;
  int update_permission(const DriveItem &item, const std::string &permission_id,
                        const std::string &role,
                        const std::string &expiration_iso = {}) override;
  int modify_labels(const DriveItem &item, const std::string &label_id,
                    bool remove_label = false) override;
  int search_items(const std::string &query,
                   std::vector<DriveItem> *out) override;
  int update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out = nullptr) override;
  int empty_trash() override;
  int untrash_item(const std::string &item_id,
                   DriveItem *out = nullptr) override;
  int list_orphans(std::vector<DriveItem> *out) override;
  int list_shared_drives(
      std::vector<std::pair<std::string, std::string>> *out) override;
  int init_change_token(std::string *token) override;
  int poll_changes(const std::string &token, ChangeFeedResult *out) override;
  int fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                     std::string *change_token_out) override;
  bool supports_streaming_upload(uint64_t known_total_size = 0) const override {
    (void)known_total_size;
    return true;
  }
  uint64_t streaming_chunk_size(uint64_t configured = 0) override;
  int begin_streaming_upload(
      const std::string &parent_id, std::string_view name,
      const DriveItem *replace_item, uint64_t known_total_size,
      uint64_t chunk_size_hint,
      std::unique_ptr<StreamingUploadHandle> *handle_out) override;

 protected:
  friend class GoogleDriveStreamingUpload;
  void apply_auth(HttpRequest &req, const std::string &token) const override;
  bool is_retryable(const HttpResponse &resp) const override;
  bool is_rate_limited(const HttpResponse &resp) const override;
  bool should_abort_retry(const HttpRequest &req,
                          const HttpResponse &resp) const override;
  bool should_rotate_service_account(const HttpRequest &req,
                                     const HttpResponse &resp) const override;
  int error_from_response(const HttpRequest &req,
                          const HttpResponse &resp) const override;

 private:
  int default_page_size() const {
    return static_cast<int>(
        std::clamp<uint64_t>(cfg_.list_chunk, 1ULL, 1000ULL));
  }
  void remember_resource_key(const std::string &id,
                             const std::string &rk) const {
    if (id.empty() || rk.empty()) return;
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    if (provider_shared_->gd_resource_keys.size() >= 16384 &&
        provider_shared_->gd_resource_keys.find(id) ==
            provider_shared_->gd_resource_keys.end()) {
      provider_shared_->gd_resource_keys.clear();
    }
    provider_shared_->gd_resource_keys[id] = rk;
  }
  std::string build_resource_keys_header(
      const std::vector<std::string> &ids) const {
    std::vector<std::string> pairs;
    if (!cfg_.resource_key.empty()) {
      std::string base_rk =
          (cfg_.resource_key.find('/') == std::string::npos &&
           !cfg_.root_folder_id.empty())
              ? (cfg_.root_folder_id + "/" + cfg_.resource_key)
              : cfg_.resource_key;
      pairs.push_back(std::move(base_rk));
    }
    if (!ids.empty()) {
      std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
      for (const auto &id : ids) {
        if (id.empty()) continue;
        auto it = provider_shared_->gd_resource_keys.find(id);
        if (it == provider_shared_->gd_resource_keys.end() ||
            it->second.empty()) {
          continue;
        }
        std::string entry = id + "/" + it->second;
        if (std::find(pairs.begin(), pairs.end(), entry) == pairs.end()) {
          pairs.push_back(std::move(entry));
          if (pairs.size() >= 50) break;  // Google Drive caps header at 50 pairs
        }
      }
    }
    std::string out;
    for (size_t i = 0; i < pairs.size(); i++) {
      if (i > 0) out += ',';
      out += pairs[i];
    }
    return out;
  }
  void attach_resource_keys(HttpRequest &req,
                            const std::vector<std::string> &ids) const {
    std::string header = build_resource_keys_header(ids);
    if (header.empty()) return;
    static constexpr std::string_view kResourceKeysHeader =
        "X-Goog-Drive-Resource-Keys";
    for (auto &h : req.headers) {
      if (h.name.size() == kResourceKeysHeader.size() &&
          strncasecmp(h.name.data(), kResourceKeysHeader.data(),
                      kResourceKeysHeader.size()) == 0) {
        h.value = std::move(header);
        return;
      }
    }
    req.add_header(std::string(kResourceKeysHeader), std::move(header));
  }
  std::string upload_extra_params() const {
    return cfg_.keep_revision_forever ? "&keepRevisionForever=true" : "";
  }
  bool is_dangling_shortcut(const DriveItem &item);
  void hydrate_shortcuts_batch(std::vector<DriveItem> *items);
  std::string files_url(std::string_view id = {}) const {
    std::string url = cfg_.api_base_url + "/files";
    if (!id.empty()) {
      url += '/';
      url += url_encode(id);
    }
    return url;
  }
  std::string to_remote_name(std::string_view local_name) const {
    return cfg_.encode_filenames ? decode_gdrive_name(local_name)
                                 : std::string(local_name);
  }
  std::string from_remote_name(std::string_view remote_name) const {
    return cfg_.encode_filenames ? encode_gdrive_name(remote_name)
                                 : std::string(remote_name);
  }
  bool is_mount_root(const std::string &parent_id) const {
    if (!root_id_.empty()) return parent_id == root_id_;
    if (!cfg_.root_folder_id.empty()) return parent_id == cfg_.root_folder_id;
    if (!cfg_.team_drive_id.empty()) return parent_id == cfg_.team_drive_id;
    return parent_id == "root";
  }
  std::string list_drive_params() const {
    std::string p = "&" + std::string(kAllDrives) +
                    "&includeItemsFromAllDrives=true";
    if (cfg_.use_app_data_folder) {
      p += "&spaces=appDataFolder";
    } else if (!cfg_.team_drive_id.empty() && !cfg_.shared_with_me) {
      p += "&corpora=drive&driveId=" + url_encode(cfg_.team_drive_id);
    }
    if (!cfg_.include_labels.empty()) {
      p += "&includeLabels=" + url_encode(cfg_.include_labels);
    }
    return p;
  }
  std::string label_query_param() const {
    return cfg_.include_labels.empty()
               ? std::string()
               : ("&includeLabels=" + url_encode(cfg_.include_labels));
  }
  std::string acquire_generated_id();
  int verify_upload_hash(std::string_view label, UploadSource *src,
                         const DriveItem &out) const;
  int fetch_export_lro_bytes(const std::string &target_id,
                             std::string_view export_mime,
                             std::string *bytes);
  bool lookup_export_target(std::string_view mime, std::string_view *ext,
                            std::string_view *export_mime) const {
    auto it = export_targets_.find(std::string(mime));
    if (it == export_targets_.end()) return false;
    *ext = it->second.ext;
    *export_mime = it->second.export_mime;
    return true;
  }
  bool strip_configured_export_ext(std::string_view name,
                                   std::string_view *stem) const {
    for (const auto &[mime, target] : export_targets_) {
      const auto &ext = target.ext;
      if (name.size() > ext.size() &&
          name.compare(name.size() - ext.size(), ext.size(), ext) == 0) {
        *stem = name.substr(0, name.size() - ext.size());
        return true;
      }
    }
    if (cfg_.show_all_gdocs) {
      static constexpr std::string_view kLinkHtmlExt = ".link.html";
      if (name.size() > kLinkHtmlExt.size() &&
          name.compare(name.size() - kLinkHtmlExt.size(), kLinkHtmlExt.size(),
                       kLinkHtmlExt) == 0) {
        *stem = name.substr(0, name.size() - kLinkHtmlExt.size());
        return true;
      }
    }
    return false;
  }
  bool resolve_import_upload(std::string_view name, std::string *remote_name,
                             std::string *target_mime) const {
    remote_name->assign(name.data(), name.size());
    target_mime->clear();
    if (import_targets_.empty()) return false;
    size_t dot = name.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= name.size()) {
      return false;
    }
    std::string ext(name.substr(dot + 1));
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    auto it = import_targets_.find(ext);
    if (it == import_targets_.end()) return false;
    *target_mime = it->second;
    if (cfg_.allow_import_name_change) {
      remote_name->assign(name.data(), dot);
    }
    return true;
  }
  int fetch_item(HttpRequest &req, DriveItem *out,
                 bool allow_imported_doc = false, bool allow_retry = true);
  bool parse_item(const JsonNode &n, DriveItem *out,
                  bool allow_imported_doc = false) const;
  int fetch_export_link_bytes(const std::string &target_id,
                              std::string_view export_mime,
                              std::string *bytes);
  int fetch_exported_bytes(const DriveItem &item,
                           std::shared_ptr<const std::string> *bytes);
  int multipart_upload(const std::string &parent_id, std::string_view name,
                       UploadSource *src, DriveItem *out,
                       std::string_view import_mime = {},
                       const CancelTokenPtr &cancel = nullptr,
                       std::string_view mime_name = {},
                       bool *used_idempotent_id_out = nullptr,
                       time_t desired_mtime_sec = 0);
  int media_upload(const std::string &file_id, std::string_view name,
                   UploadSource *src, DriveItem *out,
                   const CancelTokenPtr &cancel = nullptr);
  int try_resume_session(UploadSessionState *state, UploadSource *src,
                         DriveItem *out, bool *handled,
                         bool allow_imported_doc = false);
  int start_session(HttpRequest &req, UploadSource *src, DriveItem *out,
                    UploadSessionState *state, bool allow_imported_doc = false,
                    bool *session_expired_out = nullptr);
  int upload_chunks(const std::string &session_url, UploadSource *src,
                    DriveItem *out, uint64_t initial_offset,
                    UploadSessionState *state, bool allow_imported_doc = false,
                    bool *session_expired_out = nullptr);
  int query_session(const std::string &session_url, uint64_t total,
                    uint64_t *offset, DriveItem *out, bool *done,
                    bool allow_imported_doc = false,
                    const CancelTokenPtr &cancel = nullptr);

  const std::string fields_;
  std::unordered_map<std::string, ExportTarget> export_targets_;
  std::unordered_map<std::string, std::string> import_targets_;
  std::shared_ptr<CloudProviderShared> provider_shared_;
  std::string root_id_;
  bool last_list_incomplete_ = false;
};

}  // namespace gdrive_detail
}  // namespace clouddrive
}  // namespace OssFileSystem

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

// OneDrive (Personal / Business / SharePoint) adapter over Microsoft Graph.
//
// Protocol notes (cross-checked against rclone backend/onedrive and the
// Graph driveItem docs):
// - Everything is addressed as /drives/{drive-id}/items/{item-id}. When no
//   drive_id is configured it is taken from /me/drive/root.
// - Names are unique per folder and compared case-insensitively, so a
//   lookup can return an item whose name differs in case; the store treats
//   that as "not found" to stay consistent with listings.
// - GET .../content answers 302 with a pre-authenticated download URL. The
//   redirect is followed manually so the bearer token is never sent to the
//   download host, and the URL is cached briefly per item version.
// - Files up to 4 MB use a simple PUT; larger ones use an upload session
//   whose uploadUrl is pre-authenticated (no Authorization header) and
//   accepts sequential chunks in multiples of 320 KiB.

#include <errno.h>
#include <photon/thread/thread11.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <memory>
#include <queue>
#include <unordered_map>
#include <unordered_set>

#include "cd_api.h"
#include "cd_id_cache.h"
#include "cd_json.h"
#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr const char kSelect[] =
    "id,name,size,folder,file,package,remoteItem,fileSystemInfo,malware,"
    "publication,retentionLabel,shared,specialFolder,bundle,description,"
    "lastModifiedDateTime,createdDateTime,eTag,cTag,parentReference,deleted,"
    "webUrl,content.downloadUrl";
constexpr uint64_t kSimpleUploadLimit = 250ULL * 1024 * 1024;
constexpr int kMaxChunkRecoveries = 8;
constexpr int kMaxDownloadRedirects = 4;
constexpr const char kOneDriveSharedWithMeRootId[] = "__od_shared_with_me__";
constexpr uint64_t kPostMkdirGraceUs = 5ULL * 1000 * 1000;
constexpr uint64_t kSocketIoSubTtlUs = 30ULL * 60 * 1000000ULL;
constexpr int kMaxFastListPages = 200;
constexpr size_t kMaxFastListItems = 40000;

// Transparent UploadSource wrapper that incrementally computes QuickXorHash
// as bytes are read sequentially during upload, eliminating a second full-file
// read pass for post-upload hash verification.
class QuickXorUploadSource : public UploadSource {
 public:
  explicit QuickXorUploadSource(UploadSource *inner) : inner_(inner) {}
  uint64_t size() const override {
    return inner_->size();
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    ssize_t r = inner_->pread(buf, n, offset);
    if (r > 0 && offset == hashed_up_to_) {
      qxh_.update(buf, static_cast<size_t>(r));
      hashed_up_to_ += static_cast<uint64_t>(r);
    }
    return r;
  }
  int raw_fd() const override {
    // Do not forward inner_->raw_fd(): plaintext HTTP sendfile() would bypass
    // pread() and prevent QuickXorHash from hashing uploaded bytes.
    return -1;
  }
  off_t raw_offset() const override {
    return 0;
  }
  bool complete() const {
    return hashed_up_to_ == inner_->size();
  }
  std::string final_base64() const {
    return qxh_.final_base64();
  }

 private:
  UploadSource *inner_;
  QuickXorHasher qxh_;
  uint64_t hashed_up_to_ = 0;
};

bool parse_uint64_header(std::string_view v, uint64_t *out) {
  while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
    v.remove_prefix(1);
  }
  while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) {
    v.remove_suffix(1);
  }
  if (v.empty()) return false;
  uint64_t val = 0;
  for (char c : v) {
    if (c < '0' || c > '9') return false;
    val = val * 10 + static_cast<uint64_t>(c - '0');
  }
  *out = val;
  return true;
}

std::string to_lower_hex(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool is_office_filename(std::string_view name) {
  size_t dot = name.rfind('.');
  if (dot == std::string_view::npos || dot + 1 >= name.size()) return false;
  std::string ext(name.substr(dot + 1));
  std::transform(ext.begin(), ext.end(), ext.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  // SharePoint property promotion modifies Office, OpenDocument, and web/XML/PDF
  // files server-side, altering their QuickXorHash/size after upload.
  return ext == "docx" || ext == "xlsx" || ext == "pptx" || ext == "docm" ||
         ext == "xlsm" || ext == "pptm" || ext == "dotx" || ext == "xltx" ||
         ext == "potx" || ext == "ppsx" || ext == "vsdx" || ext == "odt" ||
         ext == "ods" || ext == "odp" || ext == "pdf" || ext == "html" ||
         ext == "htm" || ext == "aspx" || ext == "xml";
}

std::string escape_odata_single_quotes(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 4);
  for (char c : s) {
    if (c == '\'') out += "''";
    else out.push_back(c);
  }
  return out;
}

uint64_t od_steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

class OneDriveApi : public CloudApiBase {
 public:
  OneDriveApi(const CloudDriveConfig &cfg,
              std::shared_ptr<OAuthTokenManager> tokens,
              std::unique_ptr<IHttpTransport> transport,
              std::shared_ptr<DownloadUrlCache> download_urls,
              std::shared_ptr<CloudProviderShared> provider_shared)
      : CloudApiBase(cfg, std::move(tokens), std::move(transport)),
        download_urls_(
            download_urls
                ? std::move(download_urls)
                : std::make_shared<DownloadUrlCache>(30ULL * 60 * 1000 * 1000)),
        provider_shared_(
            provider_shared ? std::move(provider_shared)
                            : std::make_shared<CloudProviderShared>()) {}

  Provider provider() const override {
    return Provider::kOneDrive;
  }

  bool supports_atomic_if_match() const override {
    return true;
  }

  bool supports_change_polling() const override {
    // China 21Vianet /delta has known upstream bugs (rclone #6444).
    return !cfg_.shared_with_me && cfg_.region != "cn";
  }

  void register_item_context(const DriveItem &item) override {
    if (!item.id.empty() && !item.remote_drive_id.empty()) {
      remember_remote_drive(item.id, item.remote_drive_id);
    }
  }

  int get_root(DriveItem *out) override;
  int get_item(const std::string &id, DriveItem *out) override;
  int resolve_path_direct(const DriveItem &base, std::string_view rel_path,
                          DriveItem *out) override;
  int revalidate_item(const DriveItem &cached, DriveItem *out) override;
  int revalidate_batch(const std::vector<DriveItem> &items,
                       std::vector<RevalidateResult> *out) override;
  size_t max_revalidate_batch_size() const override {
    return 20;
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
  int get_quota(DriveQuota *out) override;
  int set_mtime(const DriveItem &item, struct timespec mtime,
                DriveItem *out) override;
  int set_mtime_batch(
      const std::vector<std::pair<DriveItem, struct timespec>> &updates,
      std::vector<DriveItem> *out) override;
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
  int list_versions(const DriveItem &item,
                    std::vector<DriveFileVersion> *out) override;
  int restore_version(const DriveItem &item,
                      const std::string &version_id) override;
  int update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out = nullptr) override;
  int untrash_item(const std::string &item_id,
                   DriveItem *out = nullptr) override;
  int checkout_item(const DriveItem &item) override;
  int checkin_item(const DriveItem &item,
                   const std::string &comment = {}) override;
  int search_items(const std::string &query,
                   std::vector<DriveItem> *out) override;
  int get_thumbnails(const DriveItem &item, std::string *json_out) override;
  int export_pdf(const DriveItem &item, std::string *bytes_out) override;
  int get_item_permissions(const DriveItem &item,
                           std::string *permissions_out) override;
  int get_permissions_batch(const std::vector<DriveItem> &items,
                            std::vector<std::string> *out) override;
  int init_change_token(std::string *token) override;
  int poll_changes(const std::string &token, ChangeFeedResult *out) override;
  std::string fetch_push_notification_url() override {
    if (ensure_drive() < 0) return {};
    return ensure_socketio_subscription();
  }
  int fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                     std::string *change_token_out) override;
  bool supports_streaming_upload(uint64_t known_total_size = 0) const override {
    // Microsoft Graph createUploadSession rejects Content-Range bytes/* without
    // a numeric total length, so streaming requires a pre-known file size
    // (e.g. ftruncate pre-allocation).
    return known_total_size > 0;
  }
  uint64_t streaming_chunk_size(uint64_t configured = 0) override;
  int begin_streaming_upload(
      const std::string &parent_id, std::string_view name,
      const DriveItem *replace_item, uint64_t known_total_size,
      uint64_t chunk_size_hint,
      std::unique_ptr<StreamingUploadHandle> *handle_out) override;

 protected:
  friend class OneDriveStreamingUpload;
  bool is_auth_error(const HttpResponse &resp) const override {
    std::string_view www = resp.header("Www-Authenticate");
    if (!www.empty() && www.find("expired_token") != std::string_view::npos) {
      return true;
    }
    if (resp.status != 401) return false;
    // SharePoint / OneDrive transient backend error: do not burn a token
    // refresh, let is_retryable() retry with backoff.
    return resp.body.find("Unable to initialize RPS") == std::string::npos;
  }
  bool is_retryable(const HttpResponse &resp) const override {
    // Retry HTTP 423 Locked (SharePoint AV scan / transient lock),
    // HTTP 509 Bandwidth Limit Exceeded, and transient 401 RPS errors.
    if (CloudApiBase::is_retryable(resp) || resp.status == 423 ||
        resp.status == 509) {
      return true;
    }
    return resp.status == 401 &&
           resp.body.find("Unable to initialize RPS") != std::string::npos;
  }
  bool is_rate_limited(const HttpResponse &resp) const override {
    return CloudApiBase::is_rate_limited(resp) || resp.status == 509;
  }
  void on_response(const HttpRequest &req, const HttpResponse &resp) override {
    (void)req;
    if (!pacer_) return;
    // SharePoint Online / Graph proactive throttling on both 2xx AND non-2xx
    // (429/503/509) responses via RateLimit-Limit / RateLimit-Remaining /
    // RateLimit-Reset headers.
    uint64_t remaining = 0;
    uint64_t reset_sec = 0;
    bool has_rem =
        parse_uint64_header(resp.header("RateLimit-Remaining"), &remaining);
    bool has_reset =
        parse_uint64_header(resp.header("RateLimit-Reset"), &reset_sec);
    if (!has_rem) {
      if (!resp.ok() && has_reset && reset_sec > 0 &&
          (resp.status == 429 || resp.status == 503 || resp.status == 509)) {
        uint64_t cd_us =
            std::clamp<uint64_t>(reset_sec * 1000000ULL, 250000ULL, 30000000ULL);
        pacer_->notify_throttle(cd_us);
      }
      return;
    }
    uint64_t limit = 0;
    parse_uint64_header(resp.header("RateLimit-Limit"), &limit);
    const bool near_exhausted =
        !resp.ok() || (remaining <= 2) ||
        (limit >= 20 && remaining * 20 <= limit);
    if (!near_exhausted) return;
    uint64_t cooldown_us = 250000;  // 250 ms gentle floor
    if (reset_sec > 0) {
      uint64_t spread_us = (reset_sec * 1000000ULL) / (remaining + 1);
      cooldown_us = std::clamp<uint64_t>(spread_us, 100000ULL, 5000000ULL);
    }
    LOG_DEBUG("onedrive proactive throttle: status=` RateLimit-Remaining=`/` reset=`s -> cooldown `ms",
              resp.status, remaining, limit, reset_sec, cooldown_us / 1000);
    pacer_->notify_throttle(cooldown_us);
  }
  int error_from_response(const HttpRequest &req,
                          const HttpResponse &resp) const override;

 private:
  bool is_same_api_origin(std::string_view url) const {
    if (url.size() < cfg_.api_base_url.size()) return false;
    if (url.compare(0, cfg_.api_base_url.size(), cfg_.api_base_url) != 0) {
      return false;
    }
    if (url.size() == cfg_.api_base_url.size()) return true;
    char next = url[cfg_.api_base_url.size()];
    return next == '/' || next == '?';
  }
  bool should_ignore_hash_mismatch(std::string_view name) const {
    return cfg_.skip_hash_check || cfg_.hash_type == "none" ||
           (cfg_.ignore_office_hash && is_office_filename(name));
  }
  int verify_uploaded_hash(std::string_view name, UploadSource *src,
                           const DriveItem &out,
                           const std::string *precomputed_qxh = nullptr) const;
  std::string ensure_socketio_subscription();
  std::string rewrite_download_host(const std::string &url) const {
    if (cfg_.custom_host.empty() || url.empty()) return url;
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) return url;
    size_t auth_start = scheme_end + 3;
    size_t path_start = url.find_first_of("/?#", auth_start);
    std::string suffix =
        (path_start == std::string::npos) ? "" : url.substr(path_start);
    if (cfg_.custom_host.find("://") != std::string::npos) {
      return cfg_.custom_host + suffix;
    }
    return url.substr(0, auth_start) + cfg_.custom_host + suffix;
  }
  int default_page_size() const {
    return static_cast<int>(
        std::clamp<uint64_t>(cfg_.list_chunk, 1ULL, 1000ULL));
  }
  void apply_write_prefer(HttpRequest &req) const {
    if (cfg_.bypass_shared_lock) {
      req.add_header("Prefer", "bypass-shared-lock");
    }
  }
  int ensure_drive();
  void remember_remote_drive(const std::string &id, const std::string &drv) {
    if (id.empty() || drv.empty()) return;
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (provider_shared_->od_remote_drives.size() >= 16384 &&
        provider_shared_->od_remote_drives.find(id) ==
            provider_shared_->od_remote_drives.end()) {
      provider_shared_->od_remote_drives.clear();
    }
    provider_shared_->od_remote_drives[id] = drv;
  }
  std::string drive_for_id(std::string_view id) const {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    auto it = provider_shared_->od_remote_drives.find(std::string(id));
    if (it != provider_shared_->od_remote_drives.end() && !it->second.empty()) {
      return it->second;
    }
    return drive_id_;
  }
  bool is_sharepoint_rest_v2() const {
    return to_lower_ascii(cfg_.api_base_url).find("/_api/v2.0") !=
           std::string::npos;
  }
  void remember_shortcut_mapping(const std::string &local_id,
                                 const std::string &remote_id) const {
    if (local_id.empty() || remote_id.empty() || local_id == remote_id) return;
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (provider_shared_->od_shortcut_local_to_remote.size() >= 16384 &&
        provider_shared_->od_shortcut_local_to_remote.find(local_id) ==
            provider_shared_->od_shortcut_local_to_remote.end()) {
      provider_shared_->od_shortcut_local_to_remote.clear();
    }
    provider_shared_->od_shortcut_local_to_remote[local_id] = remote_id;
  }
  std::string consume_shortcut_remote_id(const std::string &local_id) const {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    auto it = provider_shared_->od_shortcut_local_to_remote.find(local_id);
    if (it == provider_shared_->od_shortcut_local_to_remote.end()) return {};
    std::string rid = std::move(it->second);
    provider_shared_->od_shortcut_local_to_remote.erase(it);
    return rid;
  }
  std::string select_param() const {
    std::string s(kSelect);
    if (cfg_.metadata_owner) {
      s += ",createdBy,lastModifiedBy";
    }
    return s;
  }
  std::string beta_api_base() const {
    const std::string &b = cfg_.api_base_url;
    static constexpr std::string_view kV1 = "/v1.0";
    if (b.size() >= kV1.size() &&
        b.compare(b.size() - kV1.size(), kV1.size(), kV1) == 0) {
      return b.substr(0, b.size() - kV1.size()) + "/beta";
    }
    return b;
  }
  std::string item_url_in_drive(std::string_view drv,
                                std::string_view id) const {
    return cfg_.api_base_url + "/drives/" + url_encode(drv) + "/items/" +
           url_encode(id);
  }
  std::string item_url(std::string_view id) const {
    std::string drv;
    {
      std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
      auto it = provider_shared_->od_remote_drives.find(std::string(id));
      if (it != provider_shared_->od_remote_drives.end()) drv = it->second;
    }
    if (!drv.empty()) {
      return item_url_in_drive(drv, id);
    }
    return drive_base_ + "/items/" + url_encode(id);
  }
  std::string item_url_for(const DriveItem &item) const {
    if (!item.remote_drive_id.empty()) {
      return item_url_in_drive(item.remote_drive_id, item.id);
    }
    return item_url(item.id);
  }
  // URL targeting the local shortcut wrapper in the user's primary drive when
  // deleting or moving a remoteItem mount (protects the sharer's source item).
  std::string local_or_item_url(const DriveItem &item) const {
    if (!item.local_shortcut_id.empty()) {
      return drive_base_ + "/items/" + url_encode(item.local_shortcut_id);
    }
    return item_url_for(item);
  }
  std::string to_remote_name(std::string_view local_name,
                             bool is_root_child = false) const {
    return cfg_.encode_filenames
               ? encode_onedrive_name(local_name, is_root_child)
               : std::string(local_name);
  }
  std::string from_remote_name(std::string_view remote_name) const {
    return cfg_.encode_filenames ? decode_onedrive_name(remote_name)
                                 : std::string(remote_name);
  }
  // Address of a child by name. China 21Vianet requires OData children('...')
  // syntax instead of colon path addressing (rclone onedrive.go).
  std::string child_url(std::string_view parent_id, std::string_view name,
                        std::string_view suffix = {}) const {
    bool is_root_child = (!root_id_.empty() && parent_id == root_id_);
    std::string remote = to_remote_name(name, is_root_child);
    if (cfg_.region == "cn") {
      std::string esc = escape_odata_single_quotes(remote);
      return item_url(parent_id) + "/children('" + url_encode(esc) + "')" +
             std::string(suffix);
    }
    return item_url(parent_id) + ":/" + url_encode(remote) + ":" +
           std::string(suffix);
  }
  bool parse_item(const JsonNode &n, DriveItem *out);
  bool parse_and_cache_item(const JsonNode &n, DriveItem *out);
  int fetch_item(HttpRequest &req, DriveItem *out);
  int create_empty_file_fallback(const std::string &parent_id,
                                 std::string_view name, DriveItem *out);
  void prune_previous_version(const DriveItem &item);
  void record_recent_mkdir(const std::string &folder_id) {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    provider_shared_->od_last_created_folder_id = folder_id;
    provider_shared_->od_last_created_folder_us = od_steady_now_us();
  }
  bool is_recent_mkdir_parent(const std::string &parent_id) const {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    return !provider_shared_->od_last_created_folder_id.empty() &&
           parent_id == provider_shared_->od_last_created_folder_id &&
           od_steady_now_us() - provider_shared_->od_last_created_folder_us <
               kPostMkdirGraceUs;
  }
  int simple_upload(const std::string &url, UploadSource *src, DriveItem *out,
                    const std::string *expected_version = nullptr,
                    bool *payload_too_large = nullptr,
                    const CancelTokenPtr &cancel = nullptr);
  int try_resume_session(UploadSessionState *state, UploadSource *src,
                         DriveItem *out, bool *handled,
                         const std::string &probe_parent_id,
                         std::string_view probe_name,
                         const std::string &probe_item_id);
  int session_upload(const std::string &create_url, UploadSource *src,
                     DriveItem *out, UploadSessionState *state,
                     const std::string *expected_version,
                     const std::string &probe_parent_id,
                     std::string_view probe_name,
                     const std::string &probe_item_id);
  int upload_session_chunks(const std::string &upload_url, UploadSource *src,
                            DriveItem *out, uint64_t initial_offset,
                            UploadSessionState *state, time_t expiration_ts,
                            const std::string &probe_parent_id,
                            std::string_view probe_name,
                            const std::string &probe_item_id,
                            bool used_defer_commit = false);
  int query_session(const std::string &upload_url, uint64_t *offset,
                    DriveItem *out, bool *done,
                    uint64_t *range_end_out = nullptr,
                    time_t *expiration_out = nullptr,
                    const CancelTokenPtr &cancel = nullptr);
  bool probe_final_commit(const std::string &probe_parent_id,
                          std::string_view probe_name,
                          const std::string &probe_item_id, uint64_t total,
                          const std::string &expected_qxh, DriveItem *out);
  int resolve_download_url(const DriveItem &item, uint64_t offset,
                           uint64_t size, ResponseSink *sink,
                           std::string *url, ssize_t *direct_bytes);
  ssize_t ranged_get(const DriveItem &item, std::string url, uint64_t offset,
                     uint64_t size, ResponseSink *sink, int *status);

  std::string drive_id_;
  std::string drive_base_;
  std::string root_id_;
  std::shared_ptr<DownloadUrlCache> download_urls_;
  std::shared_ptr<CloudProviderShared> provider_shared_;
};

// Fills *out from a driveItem. Returns false for items ossfs cannot
// represent (deleted items, OneNote packages unless expose_onenote_files, and
// remoteItem unless enabled).
bool OneDriveApi::parse_item(const JsonNode &n, DriveItem *out) {
  out->id = json_str(n["id"]);
  out->name = from_remote_name(json_str(n["name"]));
  out->remote_drive_id.clear();
  out->local_shortcut_id.clear();
  out->read_only = false;
  out->btime = {};
  out->crc32_hash.clear();
  out->has_malware = false;
  out->malware_desc.clear();
  out->owner.clear();
  if (out->id.empty()) return false;
  if (n["deleted"]) return false;

  const bool is_onenote_pkg = static_cast<bool>(n["package"]);
  if (is_onenote_pkg && !cfg_.expose_onenote_files) return false;

  // Filter OneDrive Personal Vault items (specialFolder.name == "vault" or
  // bundle/vault) to avoid HTTP 400 invalidResourceId: ObjectHandle is Invalid
  // during root listings and fast_list traversals.
  if (cfg_.filter_personal_vault) {
    if (n["specialFolder"] &&
        ascii_equals_ignore_case(json_str(n["specialFolder"]["name"]), "vault")) {
      return false;
    }
    if (n["bundle"] && n["specialFolder"] &&
        !json_str(n["specialFolder"]["name"]).empty() &&
        ascii_equals_ignore_case(json_str(n["specialFolder"]["name"]), "vault")) {
      return false;
    }
  }

  auto parse_extra_facets = [&](const JsonNode &node, const JsonNode &outer) {
    // Prefer fileSystemInfo timestamps (preserves original client mtime/btime).
    std::string lm = json_str(node["fileSystemInfo"]["lastModifiedDateTime"]);
    if (lm.empty()) lm = json_str(node["lastModifiedDateTime"]);
    if (lm.empty() && outer) {
      lm = json_str(outer["fileSystemInfo"]["lastModifiedDateTime"],
                    json_str(outer["lastModifiedDateTime"]));
    }
    out->mtime = {};
    parse_rfc3339(lm, &out->mtime);

    std::string ct = json_str(node["fileSystemInfo"]["createdDateTime"]);
    if (ct.empty()) ct = json_str(node["createdDateTime"]);
    if (ct.empty() && outer) {
      ct = json_str(outer["fileSystemInfo"]["createdDateTime"],
                    json_str(outer["createdDateTime"]));
    }
    out->btime = {};
    parse_rfc3339(ct, &out->btime);

    out->crc32_hash = to_lower_hex(json_str(
        node["file"]["hashes"]["crc32Hash"],
        outer ? json_str(outer["file"]["hashes"]["crc32Hash"]) : std::string()));
    out->description = json_str(
        node["description"],
        outer ? json_str(outer["description"]) : std::string());

    auto mal = node["malware"] ? node["malware"]
                               : (outer ? outer["malware"] : JsonNode());
    if (mal) {
      out->has_malware = true;
      out->malware_desc = json_str(mal["description"]);
    }

    if (cfg_.metadata_owner) {
      auto pick_user = [](const JsonNode &u) -> std::string {
        if (!u) return {};
        std::string email = json_str(u["email"]);
        std::string disp = json_str(u["displayName"]);
        if (!email.empty()) return email;
        return disp;
      };
      std::string own = pick_user(node["createdBy"]["user"]);
      if (own.empty()) own = pick_user(node["lastModifiedBy"]["user"]);
      if (own.empty() && outer) {
        own = pick_user(outer["createdBy"]["user"]);
        if (own.empty()) own = pick_user(outer["lastModifiedBy"]["user"]);
      }
      out->owner = std::move(own);
    }

    // Mark checked-out, retention-locked, OneNote package, or read-only shared
    // items as read_only so FUSE reports accurate mode bits.
    auto pub = node["publication"] ? node["publication"]
                                   : (outer ? outer["publication"] : JsonNode());
    if (pub && ascii_equals_ignore_case(json_str(pub["level"]), "checkout")) {
      out->read_only = true;
    }
    auto ret = node["retentionLabel"]
                   ? node["retentionLabel"]
                   : (outer ? outer["retentionLabel"] : JsonNode());
    if (ret && json_bool(ret["retentionSettings"]["isRecordLocked"], false)) {
      out->read_only = true;
    }
    auto sh = node["shared"] ? node["shared"]
                             : (outer ? outer["shared"] : JsonNode());
    if (sh && ascii_equals_ignore_case(json_str(sh["scope"]), "read")) {
      out->read_only = true;
    }
  };

  if (n["remoteItem"]) {
    if (!cfg_.expose_remote_items && !cfg_.shared_with_me) return false;
    auto ri = n["remoteItem"];
    const bool ri_pkg = static_cast<bool>(ri["package"]);
    if (ri_pkg && !cfg_.expose_onenote_files) return false;
    std::string r_id = json_str(ri["id"]);
    std::string r_drive = json_str(ri["parentReference"]["driveId"]);
    if (r_id.empty() || r_drive.empty()) return false;
    // Preserve the local wrapper shortcut ID in primary drive (if not in
    // sharedWithMe virtual root) so DELETE/move acts on the shortcut itself
    // rather than deleting the sharer's source folder.
    std::string wrapper_id = out->id;
    std::string wrapper_drive = json_str(n["parentReference"]["driveId"]);
    const bool is_distinct_local_wrapper =
        !cfg_.shared_with_me && !wrapper_id.empty() &&
        ((wrapper_id != r_id &&
          (wrapper_drive.empty() || drive_id_.empty() ||
           wrapper_drive == drive_id_)) ||
         (!wrapper_drive.empty() && !drive_id_.empty() &&
          wrapper_drive == drive_id_));
    if (is_distinct_local_wrapper) {
      out->local_shortcut_id = wrapper_id;
      remember_shortcut_mapping(wrapper_id, r_id);
    }
    out->id = r_id;
    out->remote_drive_id = r_drive;
    if (out->name.empty()) {
      out->name = from_remote_name(json_str(ri["name"]));
    }
    out->is_dir = static_cast<bool>(ri["folder"]) && !ri_pkg;
    out->size = out->is_dir ? 0 : json_int(ri["size"], json_int(n["size"], 0));
    parse_extra_facets(ri, n);
    if (ri_pkg) out->read_only = true;
    out->etag = json_str(ri["eTag"], json_str(n["eTag"]));
    out->version = json_str(ri["cTag"], json_str(n["cTag"]));
    if (out->version.empty()) out->version = out->etag;
    out->content_hash =
        json_str(ri["file"]["hashes"]["quickXorHash"],
                 json_str(n["file"]["hashes"]["quickXorHash"]));
    out->sha1_hash = to_lower_hex(json_str(
        ri["file"]["hashes"]["sha1Hash"],
        json_str(n["file"]["hashes"]["sha1Hash"])));
    out->sha256_hash = to_lower_hex(json_str(
        ri["file"]["hashes"]["sha256Hash"],
        json_str(n["file"]["hashes"]["sha256Hash"])));
    out->web_url = json_str(ri["webUrl"], json_str(n["webUrl"]));
    out->parent_id = json_str(n["parentReference"]["id"]);
    remember_remote_drive(out->id, r_drive);
    return true;
  }

  out->is_dir = static_cast<bool>(n["folder"]) && !is_onenote_pkg;
  out->size = out->is_dir ? 0 : json_int(n["size"], 0);
  parse_extra_facets(n, JsonNode());
  if (is_onenote_pkg) out->read_only = true;
  // cTag only changes with content; eTag also changes with metadata.
  out->etag = json_str(n["eTag"]);
  out->version = json_str(n["cTag"]);
  if (out->version.empty()) out->version = out->etag;
  out->content_hash = json_str(n["file"]["hashes"]["quickXorHash"]);
  out->sha1_hash = to_lower_hex(json_str(n["file"]["hashes"]["sha1Hash"]));
  out->sha256_hash = to_lower_hex(json_str(n["file"]["hashes"]["sha256Hash"]));
  out->web_url = json_str(n["webUrl"]);
  out->parent_id = json_str(n["parentReference"]["id"]);
  if (cfg_.expose_remote_items || cfg_.shared_with_me) {
    std::string p_drive = json_str(n["parentReference"]["driveId"]);
    if (!p_drive.empty() && !drive_id_.empty() && p_drive != drive_id_) {
      out->remote_drive_id = p_drive;
      remember_remote_drive(out->id, p_drive);
    }
  }
  return true;
}

int OneDriveApi::error_from_response(const HttpRequest &req,
                                     const HttpResponse &resp) const {
  auto doc = parse_json(resp.body);
  auto err = doc ? doc["error"] : JsonNode();
  std::string code = json_str(err["code"]);
  std::string message = json_str(err["message"]).substr(0, 300);
  int r = http_status_to_errno(resp.status);
  if (resp.status == 412 || code == "preconditionFailed" ||
      code == "resourceModified") {
    r = -ESTALE;
  }
  if (code == "nameAlreadyExists") r = -EEXIST;
  if (code == "itemNotFound") r = -ENOENT;
  if (code == "quotaLimitReached") r = -ENOSPC;
  if (code == "accessDenied") r = -EACCES;
  if (code == "resourceLocked") r = -EBUSY;
  std::string inner_path_err;
  auto inner = err ? err["innerError"] : JsonNode();
  for (int depth = 0; inner && depth < 4; depth++) {
    std::string ic = json_str(inner["code"]);
    if (ic == "pathIsTooLong" || ic == "pathTooLong" || ic == "PathTooLong") {
      inner_path_err = ic;
      break;
    }
    inner = inner["innerError"];
  }
  if (code == "pathTooLong" || code == "PathTooLong" ||
      code == "pathIsTooLong" || !inner_path_err.empty() ||
      (resp.status == 400 &&
       (message.find("400 characters") != std::string::npos ||
        message.find("maximum length") != std::string::npos ||
        message.find("PathTooLong") != std::string::npos))) {
    r = -ENAMETOOLONG;
  }
  if (r == -ENOENT) {
    LOG_DEBUG("onedrive ` ` not found", http_method_name(req.method),
              redact_url(req.url));
  } else {
    std::string_view req_id = resp.header("request-id");
    std::string_view sp_guid = resp.header("SPRequestGuid");
    std::string_view client_req_id = resp.header("client-request-id");
    if (!req_id.empty() || !sp_guid.empty() || !client_req_id.empty()) {
      LOG_ERROR(
          "onedrive ` ` failed: HTTP ` ` ` (request-id=` client-request-id=` SPRequestGuid=`)",
          http_method_name(req.method), redact_url(req.url), resp.status, code,
          message, req_id, client_req_id, sp_guid);
    } else {
      LOG_ERROR("onedrive ` ` failed: HTTP ` ` `", http_method_name(req.method),
                redact_url(req.url), resp.status, code, message);
    }
  }
  return r;
}

bool OneDriveApi::parse_and_cache_item(const JsonNode &n, DriveItem *out) {
  if (!parse_item(n, out)) return false;
  if (!out->is_dir) {
    std::string dl = json_str(n["@microsoft.graph.downloadUrl"]);
    if (!dl.empty()) {
      download_urls_->put(out->id, out->version, std::move(dl));
    }
  }
  return true;
}

int OneDriveApi::fetch_item(HttpRequest &req, DriveItem *out) {
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (!parse_and_cache_item(doc, out)) return -ENOENT;
  return 0;
}

int OneDriveApi::ensure_drive() {
  if (!drive_base_.empty()) return 0;
  if (!cfg_.drive_type.empty()) {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (provider_shared_->od_drive_type.empty()) {
      provider_shared_->od_drive_type = cfg_.drive_type;
    }
  }
  if (!cfg_.drive_id.empty()) {
    drive_id_ = cfg_.drive_id;
    drive_base_ = cfg_.api_base_url + "/drives/" + url_encode(drive_id_);
    return 0;
  }
  HttpRequest req;
  if (!cfg_.site_id.empty()) {
    if (cfg_.site_id.find(":/") != std::string::npos) {
      // Server-relative SharePoint site path: hostname:/sites/team
      req.url = cfg_.api_base_url + "/sites/" + cfg_.site_id +
                ":/drive?$select=id,driveType";
    } else {
      req.url = cfg_.api_base_url + "/sites/" + url_encode(cfg_.site_id) +
                "/drive?$select=id,driveType";
    }
  } else if (!cfg_.user_id.empty()) {
    req.url = cfg_.api_base_url + "/users/" + url_encode(cfg_.user_id) +
              "/drive?$select=id,driveType";
  } else if (is_sharepoint_rest_v2()) {
    req.url = cfg_.api_base_url + "/drive?$select=id,driveType";
  } else {
    req.url = cfg_.api_base_url + "/me/drive?$select=id,driveType";
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  drive_id_ = json_str(doc ? doc["id"] : JsonNode());
  if (drive_id_.empty()) return -EPROTO;
  std::string dtype = json_str(doc ? doc["driveType"] : JsonNode());
  if (!dtype.empty()) {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    provider_shared_->od_drive_type = std::move(dtype);
  }
  drive_base_ = cfg_.api_base_url + "/drives/" + url_encode(drive_id_);
  LOG_INFO("onedrive using drive `", drive_id_);
  return 0;
}

int OneDriveApi::get_root(DriveItem *out) {
  if (!cfg_.share_url.empty()) {
    std::string share_tok = encode_onedrive_share_token(cfg_.share_url);
    HttpRequest req;
    req.url = cfg_.api_base_url + "/shares/" + share_tok +
              "/driveItem?$select=" + select_param();
    req.accept_gzip = true;
    req.add_header("Prefer", "redeemSharingLinkIfNecessary");
    HttpResponse resp;
    int sr = execute(req, resp);
    if (sr < 0) return sr;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    std::string sdrv = json_str(doc["parentReference"]["driveId"]);
    if (!sdrv.empty()) {
      drive_id_ = sdrv;
      drive_base_ = cfg_.api_base_url + "/drives/" + url_encode(drive_id_);
    } else if (doc["remoteItem"] &&
               !json_str(doc["remoteItem"]["parentReference"]["driveId"])
                    .empty()) {
      sdrv = json_str(doc["remoteItem"]["parentReference"]["driveId"]);
      drive_id_ = sdrv;
      drive_base_ = cfg_.api_base_url + "/drives/" + url_encode(drive_id_);
    }
    if (!parse_and_cache_item(doc, out)) return -EPROTO;
    const std::string item_id = out->id;
    if (!out->is_dir) {
      LOG_ERROR("onedrive share_url target ` is not a folder", item_id);
      return -ENOTDIR;
    }
    if (drive_base_.empty()) {
      LOG_ERROR("onedrive share_url response missing driveId for `", item_id);
      return -EPROTO;
    }
    if (!sdrv.empty()) remember_remote_drive(out->id, sdrv);
    root_id_ = out->id;
    return 0;
  }
  int r = ensure_drive();
  if (r < 0) return r;
  if (cfg_.shared_with_me) {
    *out = DriveItem{};
    out->id = kOneDriveSharedWithMeRootId;
    out->name = "/";
    out->is_dir = true;
    return 0;
  }
  HttpRequest req;
  if (!cfg_.root_folder_id.empty()) {
    req.url = item_url(cfg_.root_folder_id) + "?$select=" + select_param();
  } else if (!cfg_.special_folder.empty()) {
    req.url = drive_base_ + "/special/" + url_encode(cfg_.special_folder) +
              "?$select=" + select_param();
  } else {
    req.url = drive_base_ + "/root?$select=" + select_param();
  }
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc || !parse_and_cache_item(doc, out)) return -EPROTO;
  if (!out->is_dir) {
    const std::string root_id = out->id;
    LOG_ERROR("onedrive root ` is not a folder", root_id);
    return -ENOTDIR;
  }
  root_id_ = out->id;
  // Compute server-relative UTF-16 prefix length when mounted at a subfolder
  // (root_folder_id) so SharePoint 400-char path checks include it.
  if (!cfg_.root_folder_id.empty()) {
    std::string ppath = json_str(doc["parentReference"]["path"]);
    size_t colon = ppath.find("root:");
    std::string rel;
    if (colon != std::string::npos) {
      rel = ppath.substr(colon + 5);
    }
    if (!out->name.empty() && out->name != "root") {
      if (rel.empty() || rel.back() != '/') rel += '/';
      rel += out->name;
    }
    if (!rel.empty()) {
      provider_shared_->od_root_prefix_utf16.store(
          utf16_code_unit_length(rel) + 1, std::memory_order_relaxed);
    }
  }
  return 0;
}

int OneDriveApi::get_item(const std::string &id, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  if (id == kOneDriveSharedWithMeRootId) {
    *out = DriveItem{};
    out->id = kOneDriveSharedWithMeRootId;
    out->name = "/";
    out->is_dir = true;
    return 0;
  }
  HttpRequest req;
  req.url = item_url(id) + "?$select=" + select_param();
  req.accept_gzip = true;
  return fetch_item(req, out);
}

int OneDriveApi::resolve_path_direct(const DriveItem &base,
                                     std::string_view rel_path,
                                     DriveItem *out) {
  if (cfg_.shared_with_me || cfg_.region == "cn" || base.id.empty() ||
      rel_path.empty() || rel_path == "/") {
    return -ENOTSUP;
  }
  int r = ensure_drive();
  if (r < 0) return r;

  std::string norm = normalize_path(rel_path);
  if (norm == "/") return -ENOTSUP;
  const bool base_is_root = (!root_id_.empty() && base.id == root_id_);
  std::string encoded_rel;
  size_t pos = 1;
  bool first_seg = true;
  while (pos < norm.size()) {
    size_t slash = norm.find('/', pos);
    std::string_view seg =
        (slash == std::string::npos) ? std::string_view(norm).substr(pos)
                                     : std::string_view(norm).substr(pos, slash - pos);
    if (seg.empty() || seg == "." || seg == "..") return -EINVAL;
    if (!first_seg) encoded_rel += '/';
    encoded_rel +=
        url_encode(to_remote_name(seg, base_is_root && first_seg));
    first_seg = false;
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  if (encoded_rel.empty()) return -ENOTSUP;

  HttpRequest req;
  req.url =
      item_url_for(base) + ":/" + encoded_rel + ":?$select=" + select_param();
  req.accept_gzip = true;
  return fetch_item(req, out);
}

int OneDriveApi::revalidate_item(const DriveItem &cached, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.url = item_url_for(cached) + "?$select=" + select_param();
  req.follow_redirects = false;  // 304 Not Modified has no Location header
  req.accept_gzip = true;
  if (!cached.etag.empty()) {
    req.add_header("If-None-Match", cached.etag);
  }
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 304) {
    *out = cached;
    return 0;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (!parse_and_cache_item(doc, out)) return -ENOENT;
  return 0;
}

int OneDriveApi::revalidate_batch(const std::vector<DriveItem> &items,
                                  std::vector<RevalidateResult> *out) {
  out->clear();
  if (items.empty()) return 0;
  out->resize(items.size());
  if (items.size() == 1 || is_sharepoint_rest_v2()) {
    for (size_t i = 0; i < items.size(); i++) {
      (*out)[i].err = revalidate_item(items[i], &(*out)[i].item);
    }
    return 0;
  }
  int r = ensure_drive();
  if (r < 0) {
    for (auto &res : *out) res.err = r;
    return r;
  }

  const std::string sel = select_param();
  constexpr size_t kGraphBatchMax = 20;
  for (size_t off = 0; off < items.size(); off += kGraphBatchMax) {
    size_t end = std::min(items.size(), off + kGraphBatchMax);
    std::string body = "{\"requests\":[";
    for (size_t i = off; i < end; i++) {
      if (i > off) body += ',';
      const std::string drv = items[i].remote_drive_id.empty()
                                  ? drive_for_id(items[i].id)
                                  : items[i].remote_drive_id;
      std::string rel = "/drives/" + url_encode(drv) + "/items/" +
                        url_encode(items[i].id) + "?$select=" + sel;
      body += "{\"id\":\"" + std::to_string(i - off) +
              "\",\"method\":\"GET\",\"url\":\"" + json_escape(rel) + "\"";
      if (!items[i].etag.empty()) {
        body += ",\"headers\":{\"If-None-Match\":\"" +
                json_escape(items[i].etag) + "\"}";
      }
      body += "}";
    }
    body += "]}";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = cfg_.api_base_url + "/$batch";
    req.add_header("Content-Type", "application/json");
    req.accept_gzip = true;
    req.body = std::move(body);

    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        (*out)[i].err = revalidate_item(items[i], &(*out)[i].item);
      }
      continue;
    }

    auto doc = parse_json(resp.body);
    auto responses = doc ? doc["responses"] : JsonNode();
    if (!responses) {
      for (size_t i = off; i < end; i++) {
        (*out)[i].err = revalidate_item(items[i], &(*out)[i].item);
      }
      continue;
    }

    std::vector<bool> seen(end - off, false);
    uint64_t batch_cooldown_us = 0;
    for (size_t i = 0; i < responses.num_children(); i++) {
      auto entry = responses[i];
      std::string rid = json_str(entry["id"]);
      if (rid.empty()) continue;
      char *ep = nullptr;
      unsigned long idx = strtoul(rid.c_str(), &ep, 10);
      if (!ep || *ep != '\0' || idx >= end - off) continue;
      seen[idx] = true;

      RevalidateResult &dst = (*out)[off + idx];
      int st = static_cast<int>(json_int(entry["status"], -1));
      auto hdrs = entry["headers"];
      std::string hdr_etag =
          hdrs ? json_str(hdrs["ETag"], json_str(hdrs["etag"])) : std::string();
      if (st == 429 || st == 503 || st == 509) {
        std::string ra =
            hdrs ? json_str(hdrs["Retry-After"], json_str(hdrs["retry-after"]))
                 : std::string();
        uint64_t cd = retry_.delay_us(1, ra);
        if (cd > batch_cooldown_us) batch_cooldown_us = cd;
      }
      if (st == 304) {
        dst.err = 0;
        dst.not_modified = true;
        dst.item = items[off + idx];
        if (!hdr_etag.empty()) dst.item.etag = std::move(hdr_etag);
      } else if (st == 200) {
        auto bnode = entry["body"];
        if (!bnode) {
          dst.err = -EPROTO;
        } else if (!parse_and_cache_item(bnode, &dst.item)) {
          dst.err = -ENOENT;
        } else {
          dst.err = 0;
          if (dst.item.etag.empty() && !hdr_etag.empty()) {
            dst.item.etag = std::move(hdr_etag);
          }
          if (!items[off + idx].remote_drive_id.empty() &&
              dst.item.remote_drive_id.empty()) {
            dst.item.remote_drive_id = items[off + idx].remote_drive_id;
            register_item_context(dst.item);
          }
        }
      } else if (st == 404 || st == 410) {
        dst.err = -ENOENT;
      } else if (st == -1 || RetryPolicy::is_retryable_status(st) ||
                 st == 423) {
        dst.err = -EAGAIN;
      } else {
        dst.err = http_status_to_errno(st);
      }
    }

    for (size_t k = 0; k < seen.size(); k++) {
      if (!seen[k]) (*out)[off + k].err = -EAGAIN;
    }
    if (batch_cooldown_us > 0 && pacer_) {
      pacer_->notify_throttle(batch_cooldown_us);
    }
    LOG_INFO("onedrive batch revalidated ` items via /$batch", end - off);
  }
  return 0;
}

int OneDriveApi::find_children(const std::string &parent_id,
                               std::string_view name,
                               std::vector<DriveItem> *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  if (parent_id == kOneDriveSharedWithMeRootId) {
    std::string tok;
    do {
      std::vector<DriveItem> page;
      r = list_children(parent_id, &page, &tok, default_page_size());
      if (r < 0) return r;
      for (auto &it : page) {
        if (utf8_names_equivalent_nfc(it.name, name)) {
          out->push_back(std::move(it));
          return 0;
        }
      }
    } while (!tok.empty());
    return 0;
  }
  HttpRequest req;
  req.url = child_url(parent_id, name) + "?$select=" + select_param();
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 404) return 0;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  DriveItem item;
  // Names match case-insensitively on the server; keep exact (or NFC-equivalent
  // for macOS NFD inputs) matches.
  if (parse_and_cache_item(doc, &item) &&
      utf8_names_equivalent_nfc(item.name, name)) {
    out->push_back(std::move(item));
  }
  return 0;
}

int OneDriveApi::list_children(const std::string &parent_id,
                               std::vector<DriveItem> *out,
                               std::string *page_token, int page_size) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.accept_gzip = true;
  if (page_token->empty()) {
    if (parent_id == kOneDriveSharedWithMeRootId) {
      std::string base = cfg_.user_id.empty()
                             ? (cfg_.api_base_url + "/me/drive/sharedWithMe")
                             : (cfg_.api_base_url + "/users/" +
                                url_encode(cfg_.user_id) +
                                "/drive/sharedWithMe");
      req.url = base + "?allowExternal=true&$select=" + select_param() +
                "&$top=" +
                std::to_string(page_size > 0 ? page_size : default_page_size());
    } else {
      req.url = item_url(parent_id) + "/children?$select=" + select_param() +
                "&$top=" +
                std::to_string(page_size > 0 ? page_size : default_page_size());
    }
  } else {
    // @odata.nextLink is a full URL; never send the token anywhere else.
    if (!is_same_api_origin(*page_token)) {
      LOG_ERROR("onedrive nextLink points outside the API base: `",
                redact_url(*page_token));
      return -EPROTO;
    }
    req.url = *page_token;
  }

  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) {
    // Microsoft Search API fallback for tenants/accounts where legacy
    // /me/drive/sharedWithMe is deprecated/disabled (404/410/501).
    if (parent_id == kOneDriveSharedWithMeRootId && page_token->empty() &&
        (resp.status == 404 || resp.status == 410 || resp.status == 501)) {
      HttpRequest sreq;
      sreq.method = HttpMethod::kPost;
      sreq.idempotent_post = true;
      sreq.url = cfg_.api_base_url + "/search/query";
      sreq.add_header("Content-Type", "application/json");
      sreq.accept_gzip = true;
      int sz = std::clamp<int>(page_size > 0 ? page_size : default_page_size(),
                               1, 500);
      sreq.body =
          "{\"requests\":[{\"entityTypes\":[\"driveItem\"],\"query\":{"
          "\"queryString\":\"SharedWithUsersOWSUSER:* OR "
          "ViewableByExternalUsers:true\"},\"from\":0,\"size\":" +
          std::to_string(sz) + "}]}";
      HttpResponse sresp;
      int sr = execute(sreq, sresp);
      if (sr == 0 && sresp.ok()) {
        auto sdoc = parse_json(sresp.body);
        auto sval = sdoc ? sdoc["value"] : JsonNode();
        for (size_t i = 0; sval && i < sval.num_children(); i++) {
          auto hc = sval[i]["hitsContainers"];
          for (size_t j = 0; hc && j < hc.num_children(); j++) {
            auto hits = hc[j]["hits"];
            for (size_t k = 0; hits && k < hits.num_children(); k++) {
              auto res = hits[k]["resource"];
              DriveItem item;
              if (res && parse_and_cache_item(res, &item)) {
                out->push_back(std::move(item));
              }
            }
          }
        }
        page_token->clear();
        return 0;
      }
    }
    return error_from_response(req, resp);
  }
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  auto value = doc["value"];
  for (size_t i = 0; value && i < value.num_children(); i++) {
    DriveItem item;
    if (parse_and_cache_item(value[i], &item)) out->push_back(std::move(item));
  }
  std::string next = json_str(doc["@odata.nextLink"]);
  if (!next.empty() && !is_same_api_origin(next)) {
    LOG_ERROR("onedrive nextLink points outside the API base: `",
              redact_url(next));
    return -EPROTO;
  }
  *page_token = std::move(next);
  return 0;
}

ssize_t OneDriveApi::ranged_get(const DriveItem &item, std::string url,
                                uint64_t offset, uint64_t size,
                                ResponseSink *sink, int *status) {
  for (int hop = 0; hop <= kMaxDownloadRedirects; hop++) {
    HttpRequest req;
    req.url = rewrite_download_host(url);
    req.authenticated = false;  // pre-authenticated download URL
    req.follow_redirects = false;
    req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                                std::to_string(offset + size - 1));
    if (cfg_.av_override) {
      req.add_header("Prefer", "forceInfectedDownload");
    }
    req.sink = sink;
    HttpResponse resp;
    uint64_t t0 = od_steady_now_us();
    int r = execute(req, resp);
    uint64_t dt = od_steady_now_us() - t0;
    if (r < 0) return r;
    *status = resp.status;
    if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
        resp.status == 307 || resp.status == 308) {
      if (pacer_) pacer_->record_dlink_redirect_us(dt);
      std::string loc(resp.header("Location"));
      if (loc.empty() || hop == kMaxDownloadRedirects) return -EPROTO;
      // Cache the final storage redirect target (e.g. *.sharepoint.com) so
      // subsequent Range GETs skip the intermediate 302 hop (~250 ms/req).
      download_urls_->put(item.id, item.version, loc);
      url = std::move(loc);
      continue;
    }
    if (resp.status == 416) return 0;
    if (!resp.ok()) return error_from_response(req, resp);
    if (pacer_) pacer_->record_http_transfer_us(dt);
    uint64_t drift_total = 0;
    std::string bad_reason;
    int vr = validate_range_response(resp, offset, size, item.size,
                                     &drift_total, &bad_reason,
                                     /*require_content_range_on_206=*/false);
    if (vr < 0) {
      LOG_ERROR("onedrive invalid Range response for `: ` (status=`, off=`, len=`)",
                item.id, bad_reason, resp.status, offset, size);
      return vr;
    }
    if (drift_total > 0) {
      if (pacer_) pacer_->record_range_size_drift();
      LOG_WARN(
          "onedrive CDN Content-Range total (`) differs from cached size (`) for ` (possible SharePoint property promotion)",
          drift_total, item.size, item.id);
    }
    return static_cast<ssize_t>(resp.sink_bytes);
  }
  return -EPROTO;
}

// Gets the pre-authenticated download URL for item. The request carries the
// Range header too, so a server that serves the bytes directly (no
// redirect) is handled: *direct_bytes is then >= 0.
int OneDriveApi::resolve_download_url(const DriveItem &item, uint64_t offset,
                                      uint64_t size, ResponseSink *sink,
                                      std::string *url,
                                      ssize_t *direct_bytes) {
  *direct_bytes = -1;
  auto append_av_override = [](const std::string &u) -> std::string {
    if (u.find("AVOverride=") != std::string::npos) return u;
    return u + (u.find('?') == std::string::npos ? "?AVOverride=1"
                                                 : "&AVOverride=1");
  };
  auto try_beta_content_stream = [&]() -> int {
    std::string drv =
        item.remote_drive_id.empty() ? drive_for_id(item.id) : item.remote_drive_id;
    HttpRequest breq;
    breq.url = beta_api_base() + "/drives/" + url_encode(drv) + "/items/" +
               url_encode(item.id) + "/contentStream?AVOverride=1";
    breq.follow_redirects = false;
    breq.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                                 std::to_string(offset + size - 1));
    breq.add_header("Prefer", "forceInfectedDownload");
    breq.sink = sink;
    HttpResponse bresp;
    int br = execute(breq, bresp);
    if (br < 0) return br;
    if (bresp.status == 301 || bresp.status == 302 || bresp.status == 303 ||
        bresp.status == 307) {
      std::string loc(bresp.header("Location"));
      if (loc.empty()) return -EPROTO;
      *url = append_av_override(loc);
      download_urls_->put(item.id, item.version, *url);
      return 0;
    }
    if (bresp.status == 416) {
      *direct_bytes = 0;
      return 0;
    }
    if (!bresp.ok()) return error_from_response(breq, bresp);
    uint64_t bdrift = 0;
    std::string breason;
    int bvr = validate_range_response(bresp, offset, size, item.size, &bdrift,
                                      &breason,
                                      /*require_content_range_on_206=*/false);
    if (bvr < 0) {
      LOG_ERROR("onedrive contentStream invalid Range response for `: `",
                item.id, breason);
      return bvr;
    }
    if (bdrift > 0 && pacer_) pacer_->record_range_size_drift();
    *direct_bytes = static_cast<ssize_t>(bresp.sink_bytes);
    return 0;
  };

  // When malware facet is already known and av_override is enabled, go directly
  // to the modern Graph /beta/.../contentStream?AVOverride=1 endpoint.
  if (cfg_.av_override && item.has_malware) {
    return try_beta_content_stream();
  }

  HttpRequest req;
  req.url = item_url_for(item) + "/content";
  req.follow_redirects = false;
  req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                              std::to_string(offset + size - 1));
  if (cfg_.av_override) {
    req.url = append_av_override(req.url);
    req.add_header("Prefer", "forceInfectedDownload");
  }
  req.sink = sink;
  HttpResponse resp;
  uint64_t t0 = od_steady_now_us();
  int r = execute(req, resp);
  uint64_t dt = od_steady_now_us() - t0;
  if (r < 0) return r;
  if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
      resp.status == 307) {
    if (pacer_) pacer_->record_dlink_redirect_us(dt);
    *url = std::string(resp.header("Location"));
    if (url->empty()) return -EPROTO;
    download_urls_->put(item.id, item.version, *url);
    return 0;
  }
  if (resp.status == 416) {
    *direct_bytes = 0;
    return 0;
  }
  if (!resp.ok()) {
    if (cfg_.av_override &&
        (resp.status == 403 || resp.status == 423 ||
         resp.body.find("malware") != std::string::npos ||
         resp.body.find("infected") != std::string::npos)) {
      return try_beta_content_stream();
    }
    return error_from_response(req, resp);
  }
  uint64_t ddrift = 0;
  std::string dreason;
  int dvr = validate_range_response(resp, offset, size, item.size, &ddrift,
                                    &dreason,
                                    /*require_content_range_on_206=*/false);
  if (dvr < 0) {
    LOG_ERROR("onedrive direct content invalid Range response for `: `",
              item.id, dreason);
    return dvr;
  }
  if (ddrift > 0 && pacer_) pacer_->record_range_size_drift();
  *direct_bytes = static_cast<ssize_t>(resp.sink_bytes);
  return 0;
}

ssize_t OneDriveApi::download(const DriveItem &item, uint64_t offset,
                              uint64_t size, ResponseSink *sink) {
  if (size == 0) return 0;
  int r = ensure_drive();
  if (r < 0) return r;

  auto try_cached = [&]() -> std::pair<bool, ssize_t> {
    std::string cached;
    if (!download_urls_->get(item.id, item.version, &cached)) {
      return {false, 0};
    }
    int status = 0;
    ssize_t n = ranged_get(item, cached, offset, size, sink, &status);
    const bool av_blocked = (cfg_.av_override && status == 423);
    if (n >= 0 || (!av_blocked && status != 401 && status != 403 &&
                   status != 404 && status != 410)) {
      return {true, n};
    }
    download_urls_->erase(item.id);
    return {false, 0};
  };

  auto hit = try_cached();
  if (hit.first) return hit.second;

  // Single-flight coalescing so concurrent cold readers on the same OneDrive
  // file only trigger one GET /items/{id}/content 302 resolution.
  bool owns_resolve = false;
  uint64_t waited_us = 0;
  constexpr uint64_t kMaxSingleFlightWaitUs = 15ULL * 1000 * 1000;
  while (waited_us < kMaxSingleFlightWaitUs) {
    if (download_urls_->try_begin_resolve(item.id)) {
      owns_resolve = true;
      break;
    }
    uint64_t step_us = (waited_us < 2ULL * 1000 * 1000) ? (20ULL * 1000)
                                                       : (50ULL * 1000);
    sleep_us(step_us);
    waited_us += step_us;
    hit = try_cached();
    if (hit.first) return hit.second;
  }

  struct ResolveGuard {
    DownloadUrlCache *cache;
    std::string id;
    bool active;
    ~ResolveGuard() {
      if (active) cache->end_resolve(id);
    }
  } guard{download_urls_.get(), item.id, owns_resolve};

  hit = try_cached();
  if (hit.first) return hit.second;

  std::string url;
  ssize_t direct = -1;
  r = resolve_download_url(item, offset, size, sink, &url, &direct);
  if (guard.active) {
    download_urls_->end_resolve(item.id);
    guard.active = false;
  }
  if (r < 0) return r;
  if (direct >= 0) return direct;
  int status = 0;
  ssize_t got = ranged_get(item, url, offset, size, sink, &status);
  if (got < 0 && cfg_.av_override && !item.has_malware &&
      (status == 403 || status == 423)) {
    // SharePoint may have asynchronously flagged the file as malware after
    // metadata was cached; evict the stale URL and retry via /beta contentStream.
    download_urls_->erase(item.id);
    DriveItem malware_item = item;
    malware_item.has_malware = true;
    std::string beta_url;
    ssize_t beta_direct = -1;
    int br = resolve_download_url(malware_item, offset, size, sink, &beta_url,
                                  &beta_direct);
    if (br < 0) return br;
    if (beta_direct >= 0) return beta_direct;
    int bstatus = 0;
    return ranged_get(malware_item, beta_url, offset, size, sink, &bstatus);
  }
  return got;
}

int OneDriveApi::create_folder(const std::string &parent_id,
                               std::string_view name, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  const bool is_root_child = (!root_id_.empty() && parent_id == root_id_);
  std::string remote_name = to_remote_name(name, is_root_child);
  const int max_tries = is_recent_mkdir_parent(parent_id) ? 3 : 1;
  for (int attempt = 1; attempt <= max_tries; attempt++) {
    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = item_url(parent_id) + "/children?$select=" + select_param();
    req.add_header("Content-Type", "application/json");
    apply_write_prefer(req);
    req.body = "{\"name\":\"" + json_escape(remote_name) +
               "\",\"folder\":{},\"@microsoft.graph.conflictBehavior\":\"fail\"}";
    r = fetch_item(req, out);
    if (r == 0) {
      record_recent_mkdir(out->id);
      return 0;
    }
    if (r != -ENOENT || attempt == max_tries) return r;
    LOG_WARN("onedrive post-mkdir 404 for parent `, retrying (`/`)", parent_id,
             attempt, max_tries - 1);
    sleep_us(retry_.delay_us(attempt));
  }
  return r;
}

int OneDriveApi::create_folder_batch(const std::string &parent_id,
                                     const std::vector<std::string> &names,
                                     std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(names.size());
  }
  if (names.empty()) return 0;
  if (names.size() == 1 || is_sharepoint_rest_v2()) {
    return ICloudDriveApi::create_folder_batch(parent_id, names, out);
  }
  int r = ensure_drive();
  if (r < 0) return r;

  constexpr size_t kGraphBatchMax = 20;
  const bool is_root_child = (!root_id_.empty() && parent_id == root_id_);
  const std::string d_id = drive_for_id(parent_id);
  const std::string rel = "/drives/" + url_encode(d_id) + "/items/" +
                          url_encode(parent_id) + "/children?$select=" +
                          select_param();
  int first_err = 0;

  for (size_t off = 0; off < names.size(); off += kGraphBatchMax) {
    size_t end = std::min(names.size(), off + kGraphBatchMax);
    std::string body = "{\"requests\":[";
    for (size_t i = off; i < end; i++) {
      if (i > off) body += ',';
      std::string remote_name = to_remote_name(names[i], is_root_child);
      body += "{\"id\":\"" + std::to_string(i - off) +
              "\",\"method\":\"POST\",\"url\":\"" + json_escape(rel) +
              "\",\"headers\":{\"Content-Type\":\"application/json\"";
      if (cfg_.bypass_shared_lock) {
        body += ",\"Prefer\":\"bypass-shared-lock\"";
      }
      body += "},\"body\":{\"name\":\"" + json_escape(remote_name) +
              "\",\"folder\":{},\"@microsoft.graph.conflictBehavior\":\"fail\"}}";
    }
    body += "]}";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = cfg_.api_base_url + "/$batch";
    req.add_header("Content-Type", "application/json");
    req.accept_gzip = true;
    req.body = std::move(body);
    HttpResponse resp;
    int br = execute(req, resp, /*allow_retry=*/false);
    if (br < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        DriveItem created;
        int sr = create_folder(parent_id, names[i], &created);
        if (sr == 0 && out) (*out)[i] = std::move(created);
        else if (sr < 0 && first_err == 0) first_err = sr;
      }
      continue;
    }

    auto doc = parse_json(resp.body);
    auto responses = doc ? doc["responses"] : JsonNode();
    std::vector<bool> done(end - off, false);
    uint64_t batch_cooldown_us = 0;
    for (size_t k = 0; responses && k < responses.num_children(); k++) {
      auto sub = responses[k];
      std::string sid = json_str(sub["id"]);
      int st = static_cast<int>(json_int(sub["status"], -1));
      if (sid.empty()) continue;
      char *ep = nullptr;
      unsigned long idx = std::strtoul(sid.c_str(), &ep, 10);
      if (!ep || *ep != '\0' || idx >= end - off) continue;
      done[idx] = true;
      if (st >= 200 && st < 300) {
        DriveItem parsed;
        if (parse_and_cache_item(sub["body"], &parsed)) {
          if (!parsed.id.empty()) record_recent_mkdir(parsed.id);
          if (out) (*out)[off + idx] = std::move(parsed);
        }
      } else {
        if (st == 429 || st == 503 || st == 509) {
          auto hdrs = sub["headers"];
          std::string ra =
              hdrs ? json_str(hdrs["Retry-After"], json_str(hdrs["retry-after"]))
                   : std::string();
          uint64_t cd = retry_.delay_us(1, ra);
          if (cd > batch_cooldown_us) batch_cooldown_us = cd;
        }
        if (RetryPolicy::is_retryable_status(st) || st == 423 || st == 509) {
          DriveItem created;
          int sr = create_folder(parent_id, names[off + idx], &created);
          if (sr == 0 && out) (*out)[off + idx] = std::move(created);
          else if (sr < 0 && first_err == 0) first_err = sr;
        } else {
          int se = http_status_to_errno(st);
          if (first_err == 0) first_err = se;
        }
      }
    }
    if (batch_cooldown_us > 0 && pacer_) {
      pacer_->notify_throttle(batch_cooldown_us);
    }
    for (size_t k = 0; k < done.size(); k++) {
      if (!done[k]) {
        DriveItem created;
        int sr = create_folder(parent_id, names[off + k], &created);
        if (sr == 0 && out) (*out)[off + k] = std::move(created);
        else if (sr < 0 && first_err == 0) first_err = sr;
      }
    }
  }
  return first_err;
}

int OneDriveApi::create_empty_file_fallback(const std::string &parent_id,
                                            std::string_view name,
                                            DriveItem *out) {
  const bool is_root_child = (!root_id_.empty() && parent_id == root_id_);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url(parent_id) + "/children?$select=" + select_param();
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"name\":\"" + json_escape(to_remote_name(name, is_root_child)) +
             "\",\"file\":{},\"@microsoft.graph.conflictBehavior\":\"replace\"}";
  return fetch_item(req, out);
}

void OneDriveApi::prune_previous_version(const DriveItem &item) {
  // Consumer OneDrive Personal does not support DELETE /versions/{id}; skip to
  // avoid wasting 1-2 RTTs on every overwrite.
  {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (ascii_equals_ignore_case(cfg_.drive_type, "personal") ||
        ascii_equals_ignore_case(provider_shared_->od_drive_type, "personal")) {
      return;
    }
  }
  HttpRequest list_req;
  list_req.url = item_url_for(item) + "/versions?$select=id&$top=5";
  list_req.accept_gzip = true;
  HttpResponse list_resp;
  if (execute(list_req, list_resp) != 0 || !list_resp.ok()) return;
  auto doc = parse_json(list_resp.body);
  auto val = doc ? doc["value"] : JsonNode();
  if (!val) return;
  bool skipped_current = false;
  for (size_t i = 0; i < val.num_children(); i++) {
    std::string vid = json_str(val[i]["id"]);
    if (vid.empty() || vid == "current") {
      skipped_current = true;
      continue;
    }
    // Microsoft Graph returns versions newest-first; skip the live current
    // version and prune ONLY the immediately preceding version (matching rclone
    // --onedrive-no-versions instead of issuing up to 500 serial DELETEs on
    // SharePoint document libraries).
    if (!skipped_current) {
      skipped_current = true;
      continue;
    }
    HttpRequest del_req;
    del_req.method = HttpMethod::kDelete;
    del_req.url = item_url_for(item) + "/versions/" + url_encode(vid);
    HttpResponse del_resp;
    execute(del_req, del_resp);
    return;
  }
}

int OneDriveApi::simple_upload(const std::string &url, UploadSource *src,
                               DriveItem *out,
                               const std::string *expected_version,
                               bool *payload_too_large,
                               const CancelTokenPtr &cancel) {
  if (payload_too_large) *payload_too_large = false;
  HttpRequest req;
  req.method = HttpMethod::kPut;
  req.url = url;
  req.cancel_token = cancel;
  req.add_header("Content-Type", "application/octet-stream");
  apply_write_prefer(req);
  if (expected_version && !expected_version->empty()) {
    req.add_header("If-Match", *expected_version);
  }
  req.body_source = src;
  req.body_offset = 0;
  req.body_size = src->size();
  req.send_empty_body = true;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 413 && payload_too_large) {
    *payload_too_large = true;
    return -EFBIG;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (!parse_and_cache_item(doc, out)) return -ENOENT;
  return 0;
}

bool OneDriveApi::probe_final_commit(const std::string &probe_parent_id,
                                     std::string_view probe_name,
                                     const std::string &probe_item_id,
                                     uint64_t total,
                                     const std::string &expected_qxh,
                                     DriveItem *out) {
  DriveItem probed;
  int pr = -ENOENT;
  if (!probe_item_id.empty()) {
    pr = get_item(probe_item_id, &probed);
  } else if (!probe_parent_id.empty() && !probe_name.empty()) {
    std::vector<DriveItem> matches;
    pr = find_children(probe_parent_id, probe_name, &matches);
    if (pr == 0 && matches.size() == 1) {
      probed = std::move(matches[0]);
    } else {
      pr = -ENOENT;
    }
  }
  if (pr != 0 || probed.is_dir || probed.size != total) return false;
  if (!expected_qxh.empty() && is_quick_xor_hash(probed.content_hash) &&
      !should_ignore_hash_mismatch(probe_name)) {
    if (probed.content_hash != expected_qxh) return false;
  }
  *out = std::move(probed);
  return true;
}

int OneDriveApi::try_resume_session(UploadSessionState *state,
                                    UploadSource *src, DriveItem *out,
                                    bool *handled,
                                    const std::string &probe_parent_id,
                                    std::string_view probe_name,
                                    const std::string &probe_item_id) {
  *handled = false;
  if (!state || state->session_url.empty()) return 0;

  uint64_t offset = 0;
  bool done = false;
  time_t expiration_ts = 0;
  int qr = query_session(state->session_url, &offset, out, &done, nullptr,
                         &expiration_ts, state->cancel_token);
  if (qr == 0) {
    *handled = true;
    if (done) return 0;
    state->committed_offset = offset;
    state->emit_checkpoint();
    return upload_session_chunks(state->session_url, src, out, offset, state,
                                 expiration_ts, probe_parent_id, probe_name,
                                 probe_item_id);
  }
  if (qr == -ENOENT) {
    LOG_WARN("onedrive saved upload session expired, starting a new session");
    state->session_url.clear();
    state->committed_offset = 0;
    state->emit_checkpoint();
    return 0;
  }
  *handled = true;
  return qr;
}

int OneDriveApi::verify_uploaded_hash(
    std::string_view name, UploadSource *src, const DriveItem &out,
    const std::string *precomputed_qxh) const {
  if (cfg_.skip_hash_check || cfg_.hash_type == "none") return 0;

  auto check_match = [&](const char *alg, const std::string &local,
                         const std::string &remote) -> int {
    if (local == remote) return 0;
    if (should_ignore_hash_mismatch(name)) {
      LOG_WARN("onedrive ignoring Office ` drift after upload of `: local `, remote `",
               alg, name, local, remote);
      return 0;
    }
    LOG_ERROR("onedrive ` mismatch after upload of `: local `, remote `", alg,
              name, local, remote);
    return -EIO;
  };

  if (cfg_.hash_type == "quickxor" ||
      (cfg_.hash_type == "auto" && is_quick_xor_hash(out.content_hash))) {
    if (!is_quick_xor_hash(out.content_hash)) return 0;
    if (precomputed_qxh && !precomputed_qxh->empty()) {
      return check_match("QuickXorHash", *precomputed_qxh, out.content_hash);
    }
    std::string local_qxh;
    if (compute_quick_xor_hash(src, &local_qxh) == 0) {
      return check_match("QuickXorHash", local_qxh, out.content_hash);
    }
    return 0;
  }
  if (cfg_.hash_type == "sha256" ||
      (cfg_.hash_type == "auto" && is_hex_sha256(out.sha256_hash))) {
    if (!is_hex_sha256(out.sha256_hash)) return 0;
    std::string local_sha256;
    if (compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0) {
      return check_match("SHA256", local_sha256, out.sha256_hash);
    }
    return 0;
  }
  if (cfg_.hash_type == "sha1" ||
      (cfg_.hash_type == "auto" && is_hex_sha1(out.sha1_hash))) {
    if (!is_hex_sha1(out.sha1_hash)) return 0;
    std::string local_sha1;
    if (compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0) {
      return check_match("SHA1", local_sha1, out.sha1_hash);
    }
    return 0;
  }
  if (cfg_.hash_type == "crc32" ||
      (cfg_.hash_type == "auto" && is_hex_crc32(out.crc32_hash))) {
    if (!is_hex_crc32(out.crc32_hash)) return 0;
    std::string local_crc32;
    if (compute_crc32_hex(src, 0, src->size(), &local_crc32) == 0) {
      return check_match("CRC32", local_crc32, out.crc32_hash);
    }
    return 0;
  }
  return 0;
}

int OneDriveApi::upload_new(const std::string &parent_id,
                            std::string_view name, UploadSource *src,
                            DriveItem *out, UploadSessionState *state) {
  int r = ensure_drive();
  if (r < 0) return r;
  CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  QuickXorUploadSource qxh_src(src);
  UploadSource *eff_src =
      (!cfg_.skip_hash_check &&
       (cfg_.hash_type == "auto" || cfg_.hash_type == "quickxor"))
          ? static_cast<UploadSource *>(&qxh_src)
          : src;
  bool handled = false;
  int rr =
      try_resume_session(state, eff_src, out, &handled, parent_id, name, "");
  if (!handled) {
    const uint64_t cutoff = std::min<uint64_t>(cfg_.upload_cutoff,
                                               kSimpleUploadLimit);
    const bool use_simple =
        (eff_src->size() == 0) || (cutoff > 0 && eff_src->size() <= cutoff);
    const int max_tries = is_recent_mkdir_parent(parent_id) ? 3 : 1;
    for (int attempt = 1; attempt <= max_tries; attempt++) {
      handled = false;
      // The store already decided to (over)write this path; "replace" also
      // covers a concurrent creation by another client.
      if (use_simple) {
        bool too_large = false;
        int sr = simple_upload(
            child_url(parent_id, name,
                      "/content?@microsoft.graph.conflictBehavior=replace"
                      "&$select=" +
                          select_param()),
            eff_src, out, nullptr, &too_large, cancel);
        if (sr < 0 && eff_src->size() == 0 && (sr == -EINVAL || sr == -EIO)) {
          // SharePoint quirk: 0-byte PUT /content may fail; fall back to
          // POST /children with {"file":{}}.
          LOG_WARN("onedrive 0-byte PUT failed (`), falling back to POST /children for `",
                   sr, name);
          sr = create_empty_file_fallback(parent_id, name, out);
        }
        if (!too_large) {
          rr = sr;
          handled = true;
        } else {
          LOG_WARN("onedrive simple upload rejected with HTTP 413 for size `, falling back to upload session",
                   eff_src->size());
        }
      }
      if (!handled) {
        rr = session_upload(
            child_url(parent_id, name, "/createUploadSession"), eff_src, out,
            state, nullptr, parent_id, name, "");
      }
      if (rr != -ENOENT || attempt == max_tries) break;
      LOG_WARN("onedrive post-mkdir 404 uploading under `, retrying (`/`)",
               parent_id, attempt, max_tries - 1);
      if (!sleep_us_cancelable(retry_.delay_us(attempt), cancel)) {
        return -ECANCELED;
      }
    }
  }
  if (rr == 0) {
    std::string pre_qxh = qxh_src.complete() ? qxh_src.final_base64() : "";
    int vr = verify_uploaded_hash(
        name, src, *out, pre_qxh.empty() ? nullptr : &pre_qxh);
    if (vr < 0) return vr;
  }
  return rr;
}

int OneDriveApi::upload_replace(const DriveItem &item, UploadSource *src,
                                DriveItem *out, UploadSessionState *state,
                                const std::string *expected_version) {
  int r = ensure_drive();
  if (r < 0) return r;
  CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  QuickXorUploadSource qxh_src(src);
  UploadSource *eff_src =
      (!cfg_.skip_hash_check &&
       (cfg_.hash_type == "auto" || cfg_.hash_type == "quickxor"))
          ? static_cast<UploadSource *>(&qxh_src)
          : src;
  bool handled = false;
  int rr = try_resume_session(state, eff_src, out, &handled, item.parent_id,
                              item.name, item.id);
  if (!handled) {
    const uint64_t cutoff = std::min<uint64_t>(cfg_.upload_cutoff,
                                               kSimpleUploadLimit);
    const bool use_simple =
        (eff_src->size() == 0) || (cutoff > 0 && eff_src->size() <= cutoff);
    // Microsoft Graph If-Match expects the item's eTag (not cTag/version).
    // When caller passes item.version (cTag) for CAS, map it to item.etag.
    std::string if_match_val;
    const std::string *if_match_ptr = expected_version;
    if (expected_version && !expected_version->empty() && !item.etag.empty() &&
        *expected_version == item.version) {
      if_match_val = item.etag;
      if_match_ptr = &if_match_val;
    }
    if (use_simple) {
      bool too_large = false;
      int sr = simple_upload(
          item_url_for(item) + "/content?$select=" + select_param(), eff_src,
          out, if_match_ptr, &too_large, cancel);
      if (sr < 0 && eff_src->size() == 0 && (sr == -EINVAL || sr == -EIO) &&
          !item.parent_id.empty() && !item.name.empty() &&
          (!expected_version || expected_version->empty())) {
        // SharePoint quirk: 0-byte PUT /items/{id}/content can fail; fall back
        // to POST /children with conflictBehavior=replace.
        LOG_WARN("onedrive 0-byte replace PUT failed (`), falling back to POST /children for `",
                 sr, item.name);
        sr = create_empty_file_fallback(item.parent_id, item.name, out);
      }
      if (!too_large) {
        rr = sr;
        handled = true;
      } else {
        LOG_WARN("onedrive simple upload rejected with HTTP 413 for size `, falling back to upload session",
                 eff_src->size());
      }
    }
    if (!handled) {
      rr = session_upload(item_url_for(item) + "/createUploadSession", eff_src,
                          out, state, if_match_ptr, item.parent_id,
                          item.name, item.id);
    }
  }
  if (rr == 0) {
    const std::string &check_name = out->name.empty() ? item.name : out->name;
    std::string pre_qxh = qxh_src.complete() ? qxh_src.final_base64() : "";
    int vr = verify_uploaded_hash(
        check_name, src, *out, pre_qxh.empty() ? nullptr : &pre_qxh);
    if (vr < 0) return vr;
  }
  if (rr == 0 && cfg_.no_versions) {
    prune_previous_version(*out);
  }
  return rr;
}

int OneDriveApi::query_session(const std::string &upload_url, uint64_t *offset,
                               DriveItem *out, bool *done,
                               uint64_t *range_end_out, time_t *expiration_out,
                               const CancelTokenPtr &cancel) {
  if (range_end_out) *range_end_out = UINT64_MAX;
  HttpRequest req;
  req.url = upload_url;
  req.authenticated = false;
  req.cancel_token = cancel;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (expiration_out) {
    struct timespec exp_ts {};
    if (parse_rfc3339(json_str(doc["expirationDateTime"]), &exp_ts)) {
      *expiration_out = exp_ts.tv_sec;
    }
  }
  auto ranges = doc["nextExpectedRanges"];
  if (ranges && ranges.num_children() > 0) {
    if (!parse_next_expected_range(json_str(ranges[(size_t)0]), offset,
                                   range_end_out)) {
      return -EPROTO;
    }
    *done = false;
    return 0;
  }
  // No ranges left: the session holds the full file.
  if (parse_and_cache_item(doc, out)) {
    *done = true;
    return 0;
  }
  return -EPROTO;
}

int OneDriveApi::session_upload(const std::string &create_url,
                                UploadSource *src, DriveItem *out,
                                UploadSessionState *state,
                                const std::string *expected_version,
                                const std::string &probe_parent_id,
                                std::string_view probe_name,
                                const std::string &probe_item_id) {
  HttpRequest create;
  create.method = HttpMethod::kPost;
  create.url = create_url;
  create.cancel_token = state ? state->cancel_token : nullptr;
  create.add_header("Content-Type", "application/json");
  apply_write_prefer(create);
  if (expected_version && !expected_version->empty()) {
    create.add_header("If-Match", *expected_version);
  }
  time_t now_ts = time(nullptr);
  std::string now_iso = format_rfc3339_utc(now_ts);
  bool is_personal = false;
  {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    is_personal = (cfg_.drive_type == "personal" ||
                   provider_shared_->od_drive_type == "personal");
  }
  const std::string conflict = cfg_.upload_conflict_behavior.empty()
                                   ? std::string("replace")
                                   : cfg_.upload_conflict_behavior;
  const std::string minimal_body =
      "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"" +
      json_escape(conflict) +
      "\",\"fileSystemInfo\":{\"createdDateTime\":\"" +
      now_iso + "\",\"lastModifiedDateTime\":\"" + now_iso + "\"}}}";
  bool sent_extended = !is_personal;
  bool used_defer_commit = (sent_extended && cfg_.od_defer_commit);
  if (sent_extended) {
    create.body =
        "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"" +
        json_escape(conflict) +
        "\",\"fileSize\":" +
        std::to_string(src->size()) +
        ",\"fileSystemInfo\":{\"createdDateTime\":\"" + now_iso +
        "\",\"lastModifiedDateTime\":\"" + now_iso + "\"}}";
    if (used_defer_commit) {
      create.body += ",\"deferCommit\":true";
    }
    create.body += "}";
  } else {
    create.body = minimal_body;
  }
  HttpResponse cresp;
  int r = execute(create, cresp);
  if (r < 0) return r;
  if (!cresp.ok() && cresp.status == 400 && sent_extended) {
    LOG_WARN("onedrive createUploadSession rejected extended options (HTTP 400); retrying with minimal session body");
    create.body = minimal_body;
    used_defer_commit = false;
    cresp.clear();
    r = execute(create, cresp);
    if (r < 0) return r;
  }
  if (!cresp.ok()) return error_from_response(create, cresp);
  auto cdoc = parse_json(cresp.body);
  std::string upload_url = json_str(cdoc ? cdoc["uploadUrl"] : JsonNode());
  if (upload_url.empty()) {
    LOG_ERROR("onedrive createUploadSession returned no uploadUrl");
    return -EPROTO;
  }
  time_t expiration_ts = 0;
  struct timespec exp_ts {};
  if (cdoc && parse_rfc3339(json_str(cdoc["expirationDateTime"]), &exp_ts)) {
    expiration_ts = exp_ts.tv_sec;
  }
  if (state) {
    state->session_url = upload_url;
    state->committed_offset = 0;
    state->emit_checkpoint();
  }
  return upload_session_chunks(upload_url, src, out, 0, state, expiration_ts,
                               probe_parent_id, probe_name, probe_item_id,
                               used_defer_commit);
}

int OneDriveApi::upload_session_chunks(const std::string &upload_url,
                                       UploadSource *src, DriveItem *out,
                                       uint64_t initial_offset,
                                       UploadSessionState *state,
                                       time_t expiration_ts,
                                       const std::string &probe_parent_id,
                                       std::string_view probe_name,
                                       const std::string &probe_item_id,
                                       bool used_defer_commit) {
  CancelTokenPtr cancel_tok = state ? state->cancel_token : nullptr;
  auto cancel = [&]() {
    HttpRequest del;
    del.method = HttpMethod::kDelete;
    del.url = upload_url;
    del.authenticated = false;
    HttpResponse dresp;
    execute(del, dresp);
  };

  const uint64_t total = src->size();
  uint64_t offset = initial_offset;
  uint64_t range_end = UINT64_MAX;
  int recoveries = 0;
  while (true) {
    if (cancel_tok && cancel_tok->is_cancelled()) {
      cancel();
      return -ECANCELED;
    }
    if (expiration_ts > 0 && time(nullptr) >= expiration_ts) {
      LOG_WARN("onedrive upload session passed expirationDateTime; aborting session");
      if (state) {
        state->session_url.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      return -EIO;
    }
    if (offset >= total) {
      bool done = false;
      int qr = query_session(upload_url, &offset, out, &done, &range_end,
                             &expiration_ts, cancel_tok);
      if (qr == 0 && done) return 0;
      if (qr < 0) return qr;
      if (offset >= total) return -EPROTO;
    }
    uint64_t len = std::min<uint64_t>(cfg_.upload_chunk_size, total - offset);
    if (range_end != UINT64_MAX && range_end >= offset) {
      uint64_t max_allowed = range_end - offset + 1;
      if (max_allowed < len) len = max_allowed;
    }
    const bool sent_final_chunk = (offset + len >= total);

    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = upload_url;
    req.authenticated = false;  // the uploadUrl is pre-authenticated
    req.cancel_token = cancel_tok;
    req.body_source = src;
    req.body_offset = offset;
    req.body_size = len;
    req.add_header("Content-Range", "bytes " + std::to_string(offset) + "-" +
                                        std::to_string(offset + len - 1) + "/" +
                                        std::to_string(total));
    HttpResponse resp;
    int r = execute(req, resp, false /*resume instead of blind retry*/);
    if (r == -ECANCELED) {
      cancel();
      return -ECANCELED;
    }
    bool transient = r < 0 || (r == 0 && (is_retryable(resp) ||
                                          resp.status == 416));
    if (!transient) {
      if (resp.status == 202) {
        auto doc = parse_json(resp.body);
        if (doc) {
          struct timespec exp_ts {};
          if (parse_rfc3339(json_str(doc["expirationDateTime"]), &exp_ts)) {
            expiration_ts = exp_ts.tv_sec;
          }
        }
        auto ranges = doc ? doc["nextExpectedRanges"] : JsonNode();
        uint64_t next = offset + len;
        range_end = UINT64_MAX;
        if (ranges && ranges.num_children() > 0) {
          parse_next_expected_range(json_str(ranges[(size_t)0]), &next,
                                    &range_end);
        }
        offset = next;
        if (state) {
          state->committed_offset = offset;
          state->emit_checkpoint();
        }
        recoveries = 0;
        if (used_defer_commit && offset >= total) {
          // Commit a deferCommit:true upload session via zero-length POST.
          HttpRequest commit_req;
          commit_req.method = HttpMethod::kPost;
          commit_req.url = upload_url;
          commit_req.authenticated = false;
          commit_req.cancel_token = cancel_tok;
          commit_req.send_empty_body = true;
          HttpResponse commit_resp;
          int cr = execute(commit_req, commit_resp);
          if (cr < 0) return cr;
          if (!commit_resp.ok()) {
            return error_from_response(commit_req, commit_resp);
          }
          auto cdoc = parse_json(commit_resp.body);
          if (!cdoc || !parse_and_cache_item(cdoc, out)) return -EPROTO;
          return 0;
        }
        continue;
      }
      if (resp.ok()) {
        auto doc = parse_json(resp.body);
        if (!doc || !parse_and_cache_item(doc, out)) return -EPROTO;
        return 0;
      }
      if (sent_final_chunk && resp.status == 404) {
        std::string local_qxh;
        compute_quick_xor_hash(src, &local_qxh);
        if (probe_final_commit(probe_parent_id, probe_name, probe_item_id,
                               total, local_qxh, out)) {
          LOG_WARN("onedrive final upload chunk returned 404 but target item committed");
          return 0;
        }
      }
      int e = error_from_response(req, resp);
      cancel();
      if (state) {
        state->session_url.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      return e;
    }

    if (++recoveries > kMaxChunkRecoveries) {
      LOG_ERROR("onedrive upload gave up after ` recoveries", recoveries - 1);
      // Keep the remote upload session alive when a journaled caller is
      // tracking state so a subsequent retry or restart can resume it.
      if (!state) cancel();
      return r < 0 ? r : error_from_response(req, resp);
    }
    if (!sleep_us_cancelable(
            retry_.delay_us(recoveries, r == 0 ? resp.header("Retry-After")
                                               : std::string_view()),
            cancel_tok)) {
      cancel();
      return -ECANCELED;
    }
    bool done = false;
    int qr = query_session(upload_url, &offset, out, &done, &range_end,
                           &expiration_ts, cancel_tok);
    if (qr == 0 && !done && state) {
      state->committed_offset = offset;
      state->emit_checkpoint();
    }
    if (qr == -ENOENT) {
      // If TCP dropped after Graph committed the final fragment, Graph deletes
      // the session and returns 404. Probe the destination item by size +
      // QuickXorHash before declaring failure!
      if (sent_final_chunk) {
        std::string local_qxh;
        compute_quick_xor_hash(src, &local_qxh);
        if (probe_final_commit(probe_parent_id, probe_name, probe_item_id,
                               total, local_qxh, out)) {
          LOG_INFO("onedrive confirmed final-chunk commit via destination probe after 404 session close");
          return 0;
        }
      }
      LOG_ERROR("onedrive upload session expired");
      if (state) {
        state->session_url.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      return -EIO;
    }
    if (qr < 0 && qr != -EAGAIN && qr != -EIO) return qr;
    if (done) return 0;
  }
}

int OneDriveApi::move(const DriveItem &item, const std::string &new_parent_id,
                      std::string_view new_name, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  const bool acting_on_shortcut = !item.local_shortcut_id.empty();
  if (!new_parent_id.empty()) {
    std::string src_drive =
        acting_on_shortcut
            ? drive_id_
            : (item.remote_drive_id.empty() ? drive_for_id(item.id)
                                            : item.remote_drive_id);
    std::string dst_drive = drive_for_id(new_parent_id);
    if (!src_drive.empty() && !dst_drive.empty() && src_drive != dst_drive) {
      LOG_WARN("onedrive cross-drive move not supported: ` (`) -> ` (`)",
               item.id, src_drive, new_parent_id, dst_drive);
      return -EXDEV;
    }
  }
  const std::string target_url =
      local_or_item_url(item) + "?$select=" + select_param();
  const bool same_parent =
      new_parent_id.empty() || new_parent_id == item.parent_id;
  const bool case_only = same_parent &&
                         !item.name.empty() &&
                         item.name != new_name &&
                         ascii_equals_ignore_case(item.name, new_name);
  const bool is_root_dst =
      !root_id_.empty() &&
      ((!new_parent_id.empty() && new_parent_id == root_id_) ||
       (new_parent_id.empty() && item.parent_id == root_id_));

  if (case_only) {
    // OneDrive treats filenames case-insensitively and rejects foo.txt ->
    // FOO.txt with 409 nameAlreadyExists; perform a 2-step temp-name PATCH.
    std::string tmp_name =
        ".ossfs2_case_" + (acting_on_shortcut ? item.local_shortcut_id : item.id);
    HttpRequest tmp_req;
    tmp_req.method = HttpMethod::kPatch;
    tmp_req.url = target_url;
    tmp_req.add_header("Content-Type", "application/json");
    apply_write_prefer(tmp_req);
    tmp_req.body = "{\"name\":\"" + json_escape(tmp_name) + "\"}";
    DriveItem mid;
    int tr = fetch_item(tmp_req, &mid);
    if (tr < 0) return tr;
  }

  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = target_url;
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"name\":\"" + json_escape(to_remote_name(new_name, is_root_dst)) +
             "\"";
  if (!new_parent_id.empty()) {
    req.body += ",\"parentReference\":{\"id\":\"" + json_escape(new_parent_id) +
                "\"}";
  }
  if (item.mtime.tv_sec > 0 || item.btime.tv_sec > 0) {
    req.body += ",\"fileSystemInfo\":{";
    bool first_fsi = true;
    if (item.mtime.tv_sec > 0) {
      req.body += "\"lastModifiedDateTime\":\"" +
                  format_rfc3339_utc(item.mtime.tv_sec) + "\"";
      first_fsi = false;
    }
    if (item.btime.tv_sec > 0) {
      if (!first_fsi) req.body += ',';
      req.body += "\"createdDateTime\":\"" +
                  format_rfc3339_utc(item.btime.tv_sec) + "\"";
    }
    req.body += "}";
  }
  req.body += "}";
  return fetch_item(req, out);
}

int OneDriveApi::remove(const DriveItem &item) {
  int r = ensure_drive();
  if (r < 0) return r;
  // For remoteItem shortcuts, always delete the user's local shortcut pointer
  // instead of deleting the sharer's source item in another drive!
  const std::string target_url = local_or_item_url(item);
  HttpRequest req;
  if (cfg_.hard_delete && item.local_shortcut_id.empty()) {
    req.method = HttpMethod::kPost;
    req.url = target_url + "/permanentDelete";
  } else {
    req.method = HttpMethod::kDelete;
    req.url = target_url;
  }
  apply_write_prefer(req);
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  download_urls_->erase(item.id);
  return 0;
}

int OneDriveApi::remove_batch(const std::vector<DriveItem> &items) {
  if (items.empty()) return 0;
  if (items.size() == 1 || is_sharepoint_rest_v2()) {
    int first_err = 0;
    for (const auto &it : items) {
      int r = remove(it);
      if (r < 0 && r != -ENOENT && first_err == 0) first_err = r;
    }
    return first_err;
  }
  int r = ensure_drive();
  if (r < 0) return r;

  constexpr size_t kGraphBatchMax = 20;
  int first_err = 0;

  for (size_t off = 0; off < items.size(); off += kGraphBatchMax) {
    size_t end = std::min(items.size(), off + kGraphBatchMax);
    std::string body = "{\"requests\":[";
    for (size_t i = off; i < end; i++) {
      if (i > off) body += ',';
      const bool is_shortcut = !items[i].local_shortcut_id.empty();
      const std::string drv =
          is_shortcut ? drive_id_
                      : (items[i].remote_drive_id.empty()
                             ? drive_for_id(items[i].id)
                             : items[i].remote_drive_id);
      const std::string &target_id =
          is_shortcut ? items[i].local_shortcut_id : items[i].id;
      const bool do_hard = cfg_.hard_delete && !is_shortcut;
      std::string rel = "/drives/" + url_encode(drv) + "/items/" +
                        url_encode(target_id);
      if (do_hard) rel += "/permanentDelete";
      body += "{\"id\":\"" + std::to_string(i - off) + "\",\"method\":\"" +
              std::string(do_hard ? "POST" : "DELETE") + "\",\"url\":\"" +
              json_escape(rel) + "\"";
      if (cfg_.bypass_shared_lock) {
        body += ",\"headers\":{\"Prefer\":\"bypass-shared-lock\"}";
      }
      body += "}";
    }
    body += "]}";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = cfg_.api_base_url + "/$batch";
    req.add_header("Content-Type", "application/json");
    req.body = std::move(body);

    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0 || !resp.ok()) {
      // Fall back to sequential deletes if $batch endpoint is unavailable.
      for (size_t i = off; i < end; i++) {
        int sr = remove(items[i]);
        if (sr < 0 && sr != -ENOENT && first_err == 0) first_err = sr;
      }
      continue;
    }

    auto doc = parse_json(resp.body);
    auto responses = doc ? doc["responses"] : JsonNode();
    std::vector<int> statuses(end - off, -1);
    uint64_t batch_cooldown_us = 0;
    for (size_t i = 0; responses && i < responses.num_children(); i++) {
      auto entry = responses[i];
      std::string rid = json_str(entry["id"]);
      int st = static_cast<int>(json_int(entry["status"], -1));
      if (st == 429 || st == 503 || st == 509) {
        auto hdrs = entry["headers"];
        std::string ra =
            hdrs ? json_str(hdrs["Retry-After"], json_str(hdrs["retry-after"]))
                 : std::string();
        uint64_t cd = retry_.delay_us(1, ra);
        if (cd > batch_cooldown_us) batch_cooldown_us = cd;
      }
      if (!rid.empty()) {
        char *ep = nullptr;
        unsigned long idx = strtoul(rid.c_str(), &ep, 10);
        if (ep && *ep == '\0' && idx < statuses.size()) {
          statuses[idx] = st;
        }
      }
    }
    if (batch_cooldown_us > 0 && pacer_) {
      pacer_->notify_throttle(batch_cooldown_us);
    }

    for (size_t k = 0; k < statuses.size(); k++) {
      int st = statuses[k];
      if ((st >= 200 && st < 300) || st == 404) {
        download_urls_->erase(items[off + k].id);
      } else if (st == -1 || RetryPolicy::is_retryable_status(st) ||
                 st == 423 || st == 509) {
        int sr = remove(items[off + k]);
        if (sr < 0 && sr != -ENOENT && first_err == 0) first_err = sr;
      } else {
        int se = http_status_to_errno(st);
        if (first_err == 0) first_err = se;
      }
    }
  }
  return first_err;
}

int OneDriveApi::get_quota(DriveQuota *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.url = drive_base_ + "?$select=quota";
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc || !doc["quota"]) return -EPROTO;
  auto q = doc["quota"];
  int64_t total = json_int(q["total"], 0);
  int64_t used = json_int(q["used"], 0);
  int64_t remaining = json_int(q["remaining"], -1);
  if (total <= 0) return -ENOTSUP;
  out->total_bytes = static_cast<uint64_t>(total);
  out->used_bytes = used > 0 ? static_cast<uint64_t>(used) : 0;
  if (remaining >= 0) {
    out->free_bytes = static_cast<uint64_t>(remaining);
  } else {
    out->free_bytes = out->total_bytes > out->used_bytes
                          ? (out->total_bytes - out->used_bytes)
                          : 0;
  }
  out->has_limit = true;
  return 0;
}

int OneDriveApi::set_mtime(const DriveItem &item, struct timespec mtime,
                           DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = item_url_for(item) + "?$select=" + select_param();
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"fileSystemInfo\":{\"lastModifiedDateTime\":\"" +
             format_rfc3339_utc(mtime.tv_sec) + "\"";
  if (item.btime.tv_sec > 0) {
    req.body += ",\"createdDateTime\":\"" +
                format_rfc3339_utc(item.btime.tv_sec) + "\"";
  }
  req.body += "}}";
  r = fetch_item(req, out);
  if (r == 0 && cfg_.no_versions && !out->is_dir) {
    // SharePoint Online creates a new document version on metadata PATCH.
    prune_previous_version(*out);
  }
  return r;
}

int OneDriveApi::set_mtime_batch(
    const std::vector<std::pair<DriveItem, struct timespec>> &updates,
    std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(updates.size());
  }
  if (updates.empty()) return 0;
  if (updates.size() == 1 || is_sharepoint_rest_v2()) {
    return ICloudDriveApi::set_mtime_batch(updates, out);
  }
  int r = ensure_drive();
  if (r < 0) return r;

  const std::string sel = select_param();
  constexpr size_t kGraphBatchMax = 20;
  int first_err = 0;
  for (size_t off = 0; off < updates.size(); off += kGraphBatchMax) {
    size_t end = std::min(updates.size(), off + kGraphBatchMax);
    std::string body = "{\"requests\":[";
    for (size_t i = off; i < end; i++) {
      if (i > off) body += ',';
      const DriveItem &it = updates[i].first;
      std::string d_id =
          it.remote_drive_id.empty() ? drive_for_id(it.id) : it.remote_drive_id;
      std::string rel = "/drives/" + url_encode(d_id) + "/items/" +
                        url_encode(it.id) + "?$select=" + sel;
      body += "{\"id\":\"" + std::to_string(i - off) +
              "\",\"method\":\"PATCH\",\"url\":\"" + json_escape(rel) +
              "\",\"headers\":{\"Content-Type\":\"application/json\"";
      if (cfg_.bypass_shared_lock) {
        body += ",\"Prefer\":\"bypass-shared-lock\"";
      }
      body += "},\"body\":{\"fileSystemInfo\":{\"lastModifiedDateTime\":\"" +
              format_rfc3339_utc(updates[i].second.tv_sec) + "\"";
      if (it.btime.tv_sec > 0) {
        body += ",\"createdDateTime\":\"" +
                format_rfc3339_utc(it.btime.tv_sec) + "\"";
      }
      body += "}}}";
    }
    body += "]}";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = true;
    req.url = cfg_.api_base_url + "/$batch";
    req.add_header("Content-Type", "application/json");
    req.accept_gzip = true;
    req.body = std::move(body);
    HttpResponse resp;
    int br = execute(req, resp);
    if (br < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        DriveItem updated;
        int sr = set_mtime(updates[i].first, updates[i].second, &updated);
        if (sr == 0 && out) (*out)[i] = std::move(updated);
        else if (sr < 0 && first_err == 0) first_err = sr;
      }
      continue;
    }
    auto doc = parse_json(resp.body);
    auto responses = doc ? doc["responses"] : JsonNode();
    std::vector<bool> done(end - off, false);
    uint64_t batch_cooldown_us = 0;
    for (size_t k = 0; responses && k < responses.num_children(); k++) {
      auto sub = responses[k];
      std::string sid = json_str(sub["id"]);
      int st = static_cast<int>(json_int(sub["status"], -1));
      if (sid.empty()) continue;
      char *ep = nullptr;
      unsigned long idx = std::strtoul(sid.c_str(), &ep, 10);
      if (!ep || *ep != '\0' || idx >= end - off) continue;
      done[idx] = true;
      if (st >= 200 && st < 300) {
        DriveItem parsed;
        if (parse_and_cache_item(sub["body"], &parsed)) {
          if (cfg_.no_versions && !parsed.is_dir) {
            prune_previous_version(parsed);
          }
          if (out) (*out)[off + idx] = std::move(parsed);
        }
      } else {
        if (st == 429 || st == 503 || st == 509) {
          auto hdrs = sub["headers"];
          std::string ra =
              hdrs ? json_str(hdrs["Retry-After"], json_str(hdrs["retry-after"]))
                   : std::string();
          uint64_t cd = retry_.delay_us(1, ra);
          if (cd > batch_cooldown_us) batch_cooldown_us = cd;
        }
        if (RetryPolicy::is_retryable_status(st) || st == 423 || st == 509) {
          DriveItem updated;
          int sr = set_mtime(updates[off + idx].first,
                             updates[off + idx].second, &updated);
          if (sr == 0 && out) (*out)[off + idx] = std::move(updated);
          else if (sr < 0 && first_err == 0) first_err = sr;
        } else {
          int se = http_status_to_errno(st);
          if (first_err == 0) first_err = se;
        }
      }
    }
    if (batch_cooldown_us > 0 && pacer_) {
      pacer_->notify_throttle(batch_cooldown_us);
    }
    for (size_t k = 0; k < done.size(); k++) {
      if (!done[k]) {
        DriveItem updated;
        int sr =
            set_mtime(updates[off + k].first, updates[off + k].second, &updated);
        if (sr == 0 && out) (*out)[off + k] = std::move(updated);
        else if (sr < 0 && first_err == 0) first_err = sr;
      }
    }
  }
  return first_err;
}

int OneDriveApi::copy(const DriveItem &src, const std::string &dst_parent_id,
                      std::string_view dst_name, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  std::string src_drive =
      src.remote_drive_id.empty() ? drive_for_id(src.id) : src.remote_drive_id;
  std::string dst_drive = drive_for_id(dst_parent_id);
  {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (!src_drive.empty() && !dst_drive.empty() && src_drive != dst_drive &&
        provider_shared_->od_drive_type == "personal") {
      LOG_WARN("onedrive personal cross-drive copy not supported: ` -> `",
               src_drive, dst_drive);
      return -EXDEV;
    }
  }
  const bool is_root_dst = !root_id_.empty() && dst_parent_id == root_id_;
  HttpRequest req;
  req.method = HttpMethod::kPost;
  // Pass conflictBehavior=replace and Prefer: respond-async so OneDrive for
  // Business / SharePoint overwrites cleanly (rclone #4590).
  req.url = item_url_for(src) + "/copy?@microsoft.graph.conflictBehavior=replace";
  req.add_header("Content-Type", "application/json");
  req.add_header("Prefer", cfg_.bypass_shared_lock
                               ? "respond-async, bypass-shared-lock"
                               : "respond-async");
  req.body = "{\"name\":\"" +
             json_escape(to_remote_name(dst_name, is_root_dst)) +
             "\",\"parentReference\":{\"driveId\":\"" + json_escape(dst_drive) +
             "\",\"id\":\"" + json_escape(dst_parent_id) + "\"}}";
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;

  if (resp.status == 200 || resp.status == 201) {
    auto doc = parse_json(resp.body);
    if (!doc || !parse_and_cache_item(doc, out)) return -EPROTO;
    return 0;
  }
  if (resp.status != 202) return error_from_response(req, resp);

  std::string monitor_url(resp.header("Location"));
  if (monitor_url.empty()) return -EPROTO;

  // Poll pre-authenticated monitorUrl without sending Authorization.
  uint64_t delay_ms = 100;
  uint64_t elapsed_ms = 0;
  constexpr uint64_t kMaxPollMs = 300000;  // 5 min for large cross-library copies
  while (elapsed_ms < kMaxPollMs) {
    sleep_us(delay_ms * 1000);
    elapsed_ms += delay_ms;
    if (delay_ms < 2000) delay_ms = std::min<uint64_t>(delay_ms * 2, 2000);

    HttpRequest poll_req;
    poll_req.url = monitor_url;
    poll_req.authenticated = false;
    HttpResponse poll_resp;
    r = execute(poll_req, poll_resp);
    if (r < 0) return r;
    if (!poll_resp.ok()) return error_from_response(poll_req, poll_resp);
    std::string_view ra = poll_resp.header("Retry-After");
    if (!ra.empty()) {
      int ra_sec = std::atoi(std::string(ra).c_str());
      if (ra_sec > 0 && ra_sec <= 10) {
        delay_ms = static_cast<uint64_t>(ra_sec) * 1000ULL;
      }
    }

    auto doc = parse_json(poll_resp.body);
    if (!doc) return -EPROTO;
    std::string status = json_str(doc["status"]);
    if (status == "completed") {
      std::string res_id = json_str(doc["resourceId"]);
      if (res_id.empty()) return -EPROTO;
      // Query dst_drive (not primary drive_base_) so copying into a remoteItem
      // folder resolves the new item instead of 404ing.
      if (!dst_drive.empty() && dst_drive != drive_id_) {
        remember_remote_drive(res_id, dst_drive);
        HttpRequest get_req;
        get_req.url =
            item_url_in_drive(dst_drive, res_id) + "?$select=" + select_param();
        get_req.accept_gzip = true;
        int gr = fetch_item(get_req, out);
        if (gr == 0 && out->remote_drive_id.empty()) {
          out->remote_drive_id = dst_drive;
        }
        return gr;
      }
      return get_item(res_id, out);
    }
    if (status == "failed" || status == "deleteFailed") {
      std::string err_code = json_str(doc["error"]["code"]);
      std::string err_msg = json_str(doc["error"]["message"]);
      LOG_ERROR("onedrive server-side copy failed for `: status=` code=` msg=`",
                src.id, status, err_code, err_msg);
      if (err_code.rfind("AccessDenied", 0) == 0 ||
          err_code == "accessDenied") {
        return -EACCES;
      }
      return -EIO;
    }
    // If monitor endpoint directly returned a driveItem without status wrapper.
    if (status.empty() && !json_str(doc["id"]).empty()) {
      if (!parse_and_cache_item(doc, out)) return -EPROTO;
      return 0;
    }
  }
  LOG_ERROR("onedrive server-side copy timed out for `", src.id);
  return -ETIMEDOUT;
}

int OneDriveApi::create_public_link(const DriveItem &item,
                                    const ShareLinkOptions &opts,
                                    std::string *url_out,
                                    std::string *perm_id_out) {
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  std::string ltype = opts.role.empty() ? cfg_.link_type : opts.role;
  if (ltype == "reader") ltype = "view";
  else if (ltype == "writer") ltype = "edit";
  std::string lscope = opts.scope.empty() ? cfg_.link_scope : opts.scope;
  if (lscope == "anyone") lscope = "anonymous";
  std::string lpass = opts.password.empty() ? cfg_.link_password : opts.password;
  std::string lexp =
      opts.expiration_iso.empty() ? cfg_.link_expiration : opts.expiration_iso;

  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/createLink";
  req.add_header("Content-Type", "application/json");
  req.body = "{\"type\":\"" + json_escape(ltype) + "\",\"scope\":\"" +
             json_escape(lscope) + "\"";
  if (!lpass.empty()) {
    req.body += ",\"password\":\"" + json_escape(lpass) + "\"";
  }
  if (!lexp.empty()) {
    req.body += ",\"expirationDateTime\":\"" + json_escape(lexp) + "\"";
  }
  req.body += "}";
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  std::string link = json_str(doc["link"]["webUrl"]);
  if (link.empty()) link = json_str(doc["webUrl"]);
  if (link.empty()) return -EPROTO;
  if (opts.direct_download) {
    link = convert_onedrive_direct_download_url(link);
  }
  if (perm_id_out) *perm_id_out = json_str(doc["id"]);
  *url_out = std::move(link);
  return 0;
}

int OneDriveApi::revoke_permission(const DriveItem &item,
                                   const std::string &permission_id) {
  if (permission_id.empty()) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.method = HttpMethod::kDelete;
  req.url = item_url_for(item) + "/permissions/" + url_encode(permission_id);
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int OneDriveApi::invite_permission(const DriveItem &item,
                                   const std::string &recipient_email,
                                   const std::string &role, bool send_email,
                                   std::string *perm_id_out) {
  if (recipient_email.empty()) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  std::string rval = role.empty() ? "read" : role;
  if (rval == "reader" || rval == "view") rval = "read";
  else if (rval == "writer" || rval == "edit") rval = "write";
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/invite";
  req.add_header("Content-Type", "application/json");
  req.body = "{\"requireSignIn\":true,\"sendInvitation\":" +
             std::string(send_email ? "true" : "false") + ",\"roles\":[\"" +
             json_escape(rval) + "\"],\"recipients\":[{\"email\":\"" +
             json_escape(recipient_email) + "\"}]}";
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  if (perm_id_out) {
    auto doc = parse_json(resp.body);
    auto vals = doc ? doc["value"] : JsonNode();
    if (vals && vals.num_children() > 0) {
      *perm_id_out = json_str(vals[(size_t)0]["id"]);
    }
  }
  return 0;
}

int OneDriveApi::list_versions(const DriveItem &item,
                               std::vector<DriveFileVersion> *out) {
  if (!out) return -EINVAL;
  out->clear();
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  std::string url = item_url_for(item) + "/versions";
  constexpr int kMaxPages = 10;
  for (int page = 0; page < kMaxPages && !url.empty(); page++) {
    if (!is_same_api_origin(url)) break;
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto vals = doc["value"];
    for (size_t i = 0; vals && i < vals.num_children(); i++) {
      auto v = vals[i];
      DriveFileVersion ver;
      ver.id = json_str(v["id"]);
      if (ver.id.empty()) continue;
      ver.size = static_cast<uint64_t>(json_int(v["size"], 0));
      parse_rfc3339(json_str(v["lastModifiedDateTime"]), &ver.mtime);
      out->push_back(std::move(ver));
    }
    url = json_str(doc["@odata.nextLink"]);
  }
  return 0;
}

int OneDriveApi::restore_version(const DriveItem &item,
                                 const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/versions/" + url_encode(version_id) +
            "/restoreVersion";
  req.send_empty_body = true;
  apply_write_prefer(req);
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  download_urls_->erase(item.id);
  return 0;
}

static std::string format_onedrive_permissions_values(JsonNode values) {
  std::string out;
  for (size_t i = 0; values && i < values.num_children(); i++) {
    auto p = values[i];
    std::string pid = json_str(p["id"]);
    std::string roles_str;
    auto roles = p["roles"];
    for (size_t j = 0; roles && j < roles.num_children(); j++) {
      std::string rv = json_str(roles[j]);
      if (rv.empty()) continue;
      if (!roles_str.empty()) roles_str += '+';
      roles_str += rv;
    }
    std::string target = json_str(p["link"]["scope"]);
    if (target.empty()) {
      target = json_str(p["grantedToV2"]["user"]["email"]);
    }
    if (target.empty()) {
      target = json_str(p["grantedTo"]["user"]["displayName"]);
    }
    if (pid.empty() && roles_str.empty() && target.empty()) continue;
    if (!out.empty()) out += ',';
    out += pid + ":" + roles_str;
    if (!target.empty()) out += ":" + target;
  }
  return out;
}

int OneDriveApi::update_metadata(const DriveItem &item,
                                 const DriveMetadataPatch &patch,
                                 DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  DriveItem updated = item;
  if (patch.has_description) {
    HttpRequest req;
    req.method = HttpMethod::kPatch;
    req.url = item_url_for(item) + "?$select=" + select_param();
    req.add_header("Content-Type", "application/json");
    apply_write_prefer(req);
    req.body = "{\"description\":\"" + json_escape(patch.description) + "\"}";
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (doc) parse_and_cache_item(doc, &updated);
  }
  if (!patch.properties.empty() || !patch.delete_properties.empty()) {
    std::string body = "{";
    bool first = true;
    for (const auto &[k, v] : patch.properties) {
      if (!first) body += ',';
      first = false;
      body += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
    }
    for (const auto &k : patch.delete_properties) {
      if (!first) body += ',';
      first = false;
      body += "\"" + json_escape(k) + "\":null";
    }
    body += "}";
    HttpRequest freq;
    freq.method = HttpMethod::kPatch;
    freq.url = item_url_for(item) + "/listItem/fields";
    freq.add_header("Content-Type", "application/json");
    apply_write_prefer(freq);
    freq.body = std::move(body);
    HttpResponse fresp;
    r = execute(freq, fresp);
    if (r < 0) return r;
    if (!fresp.ok()) return error_from_response(freq, fresp);
    for (const auto &[k, v] : patch.properties) updated.properties[k] = v;
    for (const auto &k : patch.delete_properties) updated.properties.erase(k);
  }
  if (out) *out = std::move(updated);
  return 0;
}

int OneDriveApi::untrash_item(const std::string &item_id, DriveItem *out) {
  if (item_id.empty()) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url(item_id) + "/restore";
  req.add_header("Content-Type", "application/json");
  req.body = "{}";
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  if (out) {
    auto doc = parse_json(resp.body);
    if (doc) parse_and_cache_item(doc, out);
  }
  return 0;
}

int OneDriveApi::checkout_item(const DriveItem &item) {
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/checkout";
  req.send_empty_body = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int OneDriveApi::checkin_item(const DriveItem &item,
                              const std::string &comment) {
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/checkin";
  req.add_header("Content-Type", "application/json");
  req.body = comment.empty()
                 ? std::string("{}")
                 : ("{\"comment\":\"" + json_escape(comment) + "\"}");
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int OneDriveApi::search_items(const std::string &query,
                              std::vector<DriveItem> *out) {
  if (!out) return -EINVAL;
  out->clear();
  int r = ensure_drive();
  if (r < 0) return r;
  std::string escaped;
  for (char c : query) {
    if (c == '\'') escaped += "''";
    else escaped += c;
  }
  HttpRequest req;
  req.url = drive_base_ + "/root/search(q='" + url_encode(escaped) +
            "')?$select=" + select_param() + "&$top=" +
            std::to_string(default_page_size());
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  auto vals = doc["value"];
  for (size_t i = 0; vals && i < vals.num_children(); i++) {
    DriveItem it;
    if (parse_and_cache_item(vals[i], &it)) out->push_back(std::move(it));
  }
  return 0;
}

int OneDriveApi::get_thumbnails(const DriveItem &item, std::string *json_out) {
  if (!json_out) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.url = item_url_for(item) + "/thumbnails";
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  *json_out = std::move(resp.body);
  return 0;
}

int OneDriveApi::export_pdf(const DriveItem &item, std::string *bytes_out) {
  if (!bytes_out) return -EINVAL;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  std::string url = item_url_for(item) + "/content?format=pdf";
  bool auth = true;
  for (int hop = 0; hop <= kMaxDownloadRedirects; hop++) {
    HttpRequest req;
    req.url = url;
    req.authenticated = auth;
    req.follow_redirects = false;
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
        resp.status == 307 || resp.status == 308) {
      std::string loc(resp.header("Location"));
      if (loc.empty()) return -EPROTO;
      auth = is_same_api_origin(loc);
      url = std::move(loc);
      continue;
    }
    if (!resp.ok()) return error_from_response(req, resp);
    *bytes_out = std::move(resp.body);
    return 0;
  }
  return -ELOOP;
}

int OneDriveApi::get_item_permissions(const DriveItem &item,
                                      std::string *permissions_out) {
  if (!cfg_.metadata_permissions) return -ENODATA;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  std::string url = item_url_for(item) + "/permissions";
  std::string out;
  constexpr int kMaxPages = 10;
  for (int page = 0; page < kMaxPages && !url.empty(); page++) {
    if (!is_same_api_origin(url)) break;
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;

    std::string chunk = format_onedrive_permissions_values(doc["value"]);
    if (!chunk.empty()) {
      if (!out.empty()) out += ',';
      out += chunk;
    }
    url = json_str(doc["@odata.nextLink"]);
  }
  if (out.empty()) return -ENODATA;
  *permissions_out = std::move(out);
  return 0;
}

int OneDriveApi::get_permissions_batch(const std::vector<DriveItem> &items,
                                       std::vector<std::string> *out) {
  if (out) {
    out->clear();
    out->resize(items.size());
  }
  if (!cfg_.metadata_permissions) return -ENODATA;
  if (items.empty()) return 0;
  if (items.size() == 1 || is_sharepoint_rest_v2()) {
    return ICloudDriveApi::get_permissions_batch(items, out);
  }
  int r = ensure_drive();
  if (r < 0) return r;

  constexpr size_t kGraphBatchMax = 20;
  int first_err = 0;

  for (size_t off = 0; off < items.size(); off += kGraphBatchMax) {
    size_t end = std::min(items.size(), off + kGraphBatchMax);
    std::string body = "{\"requests\":[";
    for (size_t i = off; i < end; i++) {
      if (i > off) body += ',';
      register_item_context(items[i]);
      const std::string drv = items[i].remote_drive_id.empty()
                                  ? drive_for_id(items[i].id)
                                  : items[i].remote_drive_id;
      std::string rel = "/drives/" + url_encode(drv) + "/items/" +
                        url_encode(items[i].id) + "/permissions";
      body += "{\"id\":\"" + std::to_string(i - off) +
              "\",\"method\":\"GET\",\"url\":\"" + json_escape(rel) + "\"}";
    }
    body += "]}";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = true;
    req.url = cfg_.api_base_url + "/$batch";
    req.add_header("Content-Type", "application/json");
    req.accept_gzip = true;
    req.body = std::move(body);
    HttpResponse resp;
    int br = execute(req, resp);
    if (br < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        std::string p;
        int sr = get_item_permissions(items[i], &p);
        if (sr == 0 && out) (*out)[i] = std::move(p);
        else if (sr < 0 && sr != -ENODATA && first_err == 0) first_err = sr;
      }
      continue;
    }

    auto doc = parse_json(resp.body);
    auto responses = doc ? doc["responses"] : JsonNode();
    std::vector<bool> done(end - off, false);
    uint64_t batch_cooldown_us = 0;
    for (size_t k = 0; responses && k < responses.num_children(); k++) {
      auto sub = responses[k];
      std::string sid = json_str(sub["id"]);
      int st = static_cast<int>(json_int(sub["status"], -1));
      if (sid.empty()) continue;
      char *ep = nullptr;
      unsigned long idx = std::strtoul(sid.c_str(), &ep, 10);
      if (!ep || *ep != '\0' || idx >= end - off) continue;
      done[idx] = true;
      if (st >= 200 && st < 300) {
        auto sub_body = sub["body"];
        std::string formatted =
            format_onedrive_permissions_values(sub_body["value"]);
        if (!json_str(sub_body["@odata.nextLink"]).empty()) {
          std::string full_p;
          if (get_item_permissions(items[off + idx], &full_p) == 0) {
            formatted = std::move(full_p);
          }
        }
        if (out) (*out)[off + idx] = std::move(formatted);
      } else {
        if (st == 429 || st == 503 || st == 509) {
          auto hdrs = sub["headers"];
          std::string ra =
              hdrs ? json_str(hdrs["Retry-After"], json_str(hdrs["retry-after"]))
                   : std::string();
          uint64_t cd = retry_.delay_us(1, ra);
          if (cd > batch_cooldown_us) batch_cooldown_us = cd;
        }
        if (RetryPolicy::is_retryable_status(st) || st == 509) {
          std::string p;
          int sr = get_item_permissions(items[off + idx], &p);
          if (sr == 0 && out) (*out)[off + idx] = std::move(p);
          else if (sr < 0 && sr != -ENODATA && first_err == 0) first_err = sr;
        }
      }
    }
    if (batch_cooldown_us > 0 && pacer_) {
      pacer_->notify_throttle(batch_cooldown_us);
    }
    for (size_t k = 0; k < done.size(); k++) {
      if (!done[k]) {
        std::string p;
        int sr = get_item_permissions(items[off + k], &p);
        if (sr == 0 && out) (*out)[off + k] = std::move(p);
        else if (sr < 0 && sr != -ENODATA && first_err == 0) first_err = sr;
      }
    }
  }
  return first_err;
}

int OneDriveApi::init_change_token(std::string *token) {
  if (cfg_.shared_with_me || cfg_.region == "cn") return -ENOTSUP;
  int r = ensure_drive();
  if (r < 0) return r;
  bool tried_scoped = !cfg_.root_folder_id.empty();
  std::string url =
      (tried_scoped ? item_url(cfg_.root_folder_id) : (drive_base_ + "/root")) +
      "/delta?token=latest&$select=" + select_param();
  constexpr int kMaxPages = 50;
  for (int page = 0; page < kMaxPages; page++) {
    if (!is_same_api_origin(url)) {
      LOG_ERROR("onedrive delta URL points outside API base: `",
                redact_url(url));
      return -EPROTO;
    }
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    req.add_header("Prefer",
                   cfg_.metadata_permissions
                       ? "deltashowremovedasdeleted, hierarchicalsharing, "
                         "deltashowsharingchanges, deltatraversepermissiongaps"
                       : "deltashowremovedasdeleted");
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (tried_scoped && page == 0 &&
        (resp.status == 400 || resp.status == 404 || resp.status == 405 ||
         resp.status == 501)) {
      LOG_WARN("onedrive scoped delta for ` rejected (HTTP `); falling back to /root/delta",
               cfg_.root_folder_id, resp.status);
      tried_scoped = false;
      url = drive_base_ + "/root/delta?token=latest&$select=" + select_param();
      page--;
      continue;
    }
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    std::string delta = json_str(doc["@odata.deltaLink"]);
    if (!delta.empty()) {
      if (!is_same_api_origin(delta)) {
        LOG_ERROR("onedrive deltaLink points outside API base: `",
                  redact_url(delta));
        return -EPROTO;
      }
      *token = std::move(delta);
      return 0;
    }
    std::string next = json_str(doc["@odata.nextLink"]);
    if (next.empty()) return -EPROTO;
    if (!is_same_api_origin(next)) {
      LOG_ERROR("onedrive delta nextLink points outside API base: `",
                redact_url(next));
      return -EPROTO;
    }
    url = std::move(next);
  }
  *token = std::move(url);
  return 0;
}

int OneDriveApi::fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                                std::string *change_token_out) {
  if (!id_cache || root.id.empty() || cfg_.shared_with_me ||
      cfg_.region == "cn") {
    return -ENOTSUP;
  }
  int r = ensure_drive();
  if (r < 0) return r;

  bool tried_scoped = !cfg_.root_folder_id.empty();
  const std::string sel = select_param();
  std::string url =
      (tried_scoped ? item_url(cfg_.root_folder_id) : (drive_base_ + "/root")) +
      "/delta?$select=" + sel + "&$top=" + std::to_string(default_page_size());

  std::unordered_map<std::string, DriveItem> items_by_id;
  std::unordered_set<std::string> deleted_ids;
  std::string delta_link;
  bool completed = false;

  const size_t max_fast_items =
      cfg_.fast_list_max_items > 0
          ? static_cast<size_t>(cfg_.fast_list_max_items)
          : kMaxFastListItems;
  for (int page = 0; page < kMaxFastListPages; page++) {
    if (!is_same_api_origin(url)) {
      LOG_ERROR("onedrive fast_list URL points outside API base: `",
                redact_url(url));
      return -EPROTO;
    }
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    req.add_header("Prefer",
                   cfg_.metadata_permissions
                       ? "deltashowremovedasdeleted, hierarchicalsharing, "
                         "deltashowsharingchanges, deltatraversepermissiongaps"
                       : "deltashowremovedasdeleted");
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (tried_scoped && page == 0 &&
        (resp.status == 400 || resp.status == 404 || resp.status == 405 ||
         resp.status == 501)) {
      tried_scoped = false;
      url = drive_base_ + "/root/delta?$select=" + sel + "&$top=" +
            std::to_string(default_page_size());
      page--;
      continue;
    }
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;

    auto values = doc["value"];
    for (size_t i = 0; values && i < values.num_children(); i++) {
      auto n = values[i];
      std::string id = json_str(n["id"]);
      if (id.empty()) continue;
      if (n["deleted"]) {
        items_by_id.erase(id);
        deleted_ids.insert(id);
        std::string mapped_remote = consume_shortcut_remote_id(id);
        if (!mapped_remote.empty()) {
          items_by_id.erase(mapped_remote);
          deleted_ids.insert(std::move(mapped_remote));
        }
        continue;
      }
      DriveItem item;
      if (parse_and_cache_item(n, &item)) {
        deleted_ids.erase(item.id);
        items_by_id[item.id] = std::move(item);
      }
    }
    if (items_by_id.size() > max_fast_items) {
      LOG_WARN("onedrive fast_list reached cap (` items); aborting bulk warm",
               max_fast_items);
      return -E2BIG;
    }

    delta_link = json_str(doc["@odata.deltaLink"]);
    if (!delta_link.empty()) {
      if (!is_same_api_origin(delta_link)) {
        LOG_ERROR("onedrive fast_list deltaLink points outside API base: `",
                  redact_url(delta_link));
        return -EPROTO;
      }
      completed = true;
      break;
    }
    std::string next = json_str(doc["@odata.nextLink"]);
    if (next.empty()) {
      completed = true;
      break;
    }
    if (!is_same_api_origin(next)) {
      LOG_ERROR("onedrive fast_list nextLink points outside API base: `",
                redact_url(next));
      return -EPROTO;
    }
    url = std::move(next);
  }
  if (!completed) return -E2BIG;

  std::unordered_map<std::string, std::vector<DriveItem>> children_by_parent;
  for (auto &[id, item] : items_by_id) {
    if (id == root.id || item.parent_id.empty()) continue;
    if (!is_valid_posix_name(item.name)) continue;
    children_by_parent[item.parent_id].push_back(item);
  }

  id_cache->put("/", root);
  std::queue<std::pair<std::string, std::string>> q;
  q.push({root.id, "/"});
  size_t dirs_loaded = 0;
  size_t entries_loaded = 0;
  std::vector<std::pair<DriveItem, std::string>> remote_roots;
  while (!q.empty()) {
    auto [dir_id, dir_path] = std::move(q.front());
    q.pop();
    auto it = children_by_parent.find(dir_id);
    std::vector<DriveItem> empty_vec;
    const auto &children = (it != children_by_parent.end()) ? it->second : empty_vec;
    id_cache->sync_dir_children(dir_path, children);
    dirs_loaded++;
    entries_loaded += children.size();
    for (const auto &ch : children) {
      if (!ch.is_dir) continue;
      if (ch.remote_drive_id.empty()) {
        q.push({ch.id, join_path(dir_path, ch.name)});
      } else if (cfg_.expose_remote_items &&
                 entries_loaded < max_fast_items) {
        remote_roots.emplace_back(ch, join_path(dir_path, ch.name));
      }
    }
  }

  // Hydrate cross-drive remoteItem shared folders via bounded parallel BFS
  // (up to 4 concurrent Photon coroutines; sequential fallback off-Photon).
  if (!remote_roots.empty() && entries_loaded < max_fast_items) {
    std::atomic<size_t> next_root{0};
    std::atomic<size_t> shared_entries{entries_loaded};
    std::atomic<size_t> shared_dirs{dirs_loaded};
    auto walk_remote_root = [&](const DriveItem &root_ch,
                                const std::string &root_path) {
      std::queue<std::pair<DriveItem, std::string>> rq;
      rq.push({root_ch, root_path});
      size_t remote_dirs = 0;
      while (!rq.empty() && remote_dirs < 64 &&
             shared_entries.load(std::memory_order_relaxed) < max_fast_items) {
        auto [rdir, rpath] = std::move(rq.front());
        rq.pop();
        register_item_context(rdir);
        std::vector<DriveItem> rchildren;
        std::string rtok;
        int lr = 0;
        do {
          lr = list_children(rdir.id, &rchildren, &rtok, default_page_size());
        } while (lr == 0 && !rtok.empty() &&
                 rchildren.size() +
                         shared_entries.load(std::memory_order_relaxed) <
                     max_fast_items);
        if (lr < 0) continue;
        id_cache->sync_dir_children(rpath, rchildren);
        shared_dirs.fetch_add(1, std::memory_order_relaxed);
        remote_dirs++;
        shared_entries.fetch_add(rchildren.size(), std::memory_order_relaxed);
        for (const auto &rc : rchildren) {
          if (rc.is_dir) rq.push({rc, join_path(rpath, rc.name)});
        }
      }
    };
    if (remote_roots.size() == 1 || photon::CURRENT == nullptr) {
      for (const auto &rr : remote_roots) {
        walk_remote_root(rr.first, rr.second);
      }
    } else {
      constexpr size_t kMaxRemoteWorkers = 4;
      size_t nw = std::min(kMaxRemoteWorkers, remote_roots.size());
      std::vector<photon::join_handle *> jhs;
      jhs.reserve(nw);
      for (size_t w = 0; w < nw; w++) {
        jhs.push_back(photon::thread_enable_join(photon::thread_create11([&]() {
          while (true) {
            size_t idx = next_root.fetch_add(1, std::memory_order_relaxed);
            if (idx >= remote_roots.size()) break;
            walk_remote_root(remote_roots[idx].first, remote_roots[idx].second);
          }
        })));
      }
      for (auto *jh : jhs) photon::thread_join(jh);
    }
    dirs_loaded = shared_dirs.load(std::memory_order_relaxed);
    entries_loaded = shared_entries.load(std::memory_order_relaxed);
  }
  if (change_token_out && !delta_link.empty()) {
    *change_token_out = std::move(delta_link);
  }
  LOG_INFO("onedrive fast_list hydrated ` dirs, ` entries", dirs_loaded,
           entries_loaded);
  return 0;
}

std::string OneDriveApi::ensure_socketio_subscription() {
  if (!cfg_.use_socketio_changes || cfg_.shared_with_me || cfg_.region == "cn") {
    return {};
  }
  uint64_t now = od_steady_now_us();
  {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    if (provider_shared_->od_socketio_expire_us > now) {
      return provider_shared_->od_socketio_url;
    }
  }
  HttpRequest req;
  req.url = drive_base_ + "/root/subscriptions/socketIo";
  req.accept_gzip = true;
  req.is_background = true;
  HttpResponse resp;
  int r = execute(req, resp, false);
  std::string notif_url;
  uint64_t ttl = 60ULL * 1000000ULL;
  if (r == 0 && resp.ok()) {
    auto doc = parse_json(resp.body);
    notif_url = json_str(doc ? doc["notificationUrl"] : JsonNode());
    if (!notif_url.empty()) {
      ttl = kSocketIoSubTtlUs;
      struct timespec exp_ts {};
      if (parse_rfc3339(json_str(doc["expirationDateTime"]), &exp_ts)) {
        time_t now_s = time(nullptr);
        if (exp_ts.tv_sec > now_s + 60) {
          uint64_t avail_s =
              static_cast<uint64_t>(exp_ts.tv_sec - now_s);
          uint64_t margin_s = avail_s > 360 ? (avail_s - 300) : avail_s / 2;
          ttl = std::clamp<uint64_t>(margin_s * 1000000ULL,
                                     60ULL * 1000000ULL, kSocketIoSubTtlUs);
        }
      }
      LOG_INFO("onedrive discovered Socket.IO notification endpoint `",
               redact_url(notif_url));
    }
  } else {
    if (r == 0 && (resp.status == 400 || resp.status == 404 ||
                   resp.status == 405 || resp.status == 501)) {
      // Tenant does not support Socket.IO push; cache negative result for 30m
      // instead of re-probing every 60s.
      ttl = kSocketIoSubTtlUs;
    }
    LOG_DEBUG("onedrive /subscriptions/socketIo unavailable (r=`, HTTP `); using /delta polling",
              r, resp.status);
  }
  std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
  provider_shared_->od_socketio_url = notif_url;
  provider_shared_->od_socketio_expire_us = od_steady_now_us() + ttl;
  return notif_url;
}

int OneDriveApi::poll_changes(const std::string &token, ChangeFeedResult *out) {
  if (cfg_.shared_with_me || cfg_.region == "cn") return -ENOTSUP;
  int r = ensure_drive();
  if (r < 0) return r;
  if (cfg_.use_socketio_changes &&
      !provider_shared_->od_socketio_managed_by_client.load(
          std::memory_order_acquire)) {
    (void)ensure_socketio_subscription();
  }
  out->next_token.clear();
  out->reset = false;
  out->changes.clear();
  if (token.empty()) {
    return init_change_token(&out->next_token);
  }
  if (!is_same_api_origin(token)) {
    LOG_ERROR("onedrive delta token points outside API base: `",
              redact_url(token));
    return -EPROTO;
  }

  std::string url = token;
  constexpr int kMaxPages = 50;
  for (int page = 0; page < kMaxPages; page++) {
    if (!is_same_api_origin(url)) {
      LOG_ERROR("onedrive delta URL points outside API base: `",
                redact_url(url));
      return -EPROTO;
    }
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    req.add_header("Prefer",
                   cfg_.metadata_permissions
                       ? "deltashowremovedasdeleted, hierarchicalsharing, "
                         "deltashowsharingchanges, deltatraversepermissiongaps"
                       : "deltashowremovedasdeleted");
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    const bool delta_resync_400 =
        resp.status == 400 &&
        (resp.body.find("resyncRequired") != std::string::npos ||
         resp.body.find("syncStateNotFound") != std::string::npos);
    if (resp.status == 410 || delta_resync_400) {
      // Delta token expired (resyncRequired / syncStateNotFound): reset cache.
      LOG_WARN("onedrive delta token expired (HTTP `); resetting cache",
               resp.status);
      out->reset = true;
      out->changes.clear();
      return init_change_token(&out->next_token);
    }
    if (!resp.ok()) return error_from_response(req, resp);

    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto values = doc["value"];
    if (values) {
      for (size_t i = 0; i < values.num_children(); i++) {
        auto n = values[i];
        std::string id = json_str(n["id"]);
        if (id.empty()) continue;
        std::string parent_id = json_str(n["parentReference"]["id"]);
        if (n["deleted"]) {
          std::string mapped_remote = consume_shortcut_remote_id(id);
          DriveChange ch;
          ch.item_id = std::move(id);
          ch.parent_id = parent_id;
          ch.deleted = true;
          out->changes.push_back(std::move(ch));
          if (!mapped_remote.empty()) {
            DriveChange rch;
            rch.item_id = std::move(mapped_remote);
            rch.parent_id = std::move(parent_id);
            rch.deleted = true;
            out->changes.push_back(std::move(rch));
          }
          continue;
        }
        DriveItem item;
        if (parse_and_cache_item(n, &item)) {
          DriveChange ch;
          ch.item_id = item.id;
          ch.parent_id = item.parent_id;
          ch.has_item = true;
          ch.item = std::move(item);
          out->changes.push_back(std::move(ch));
        }
      }
    }

    std::string delta = json_str(doc["@odata.deltaLink"]);
    if (!delta.empty()) {
      if (!is_same_api_origin(delta)) {
        LOG_ERROR("onedrive deltaLink points outside API base: `",
                  redact_url(delta));
        return -EPROTO;
      }
      out->next_token = std::move(delta);
      return 0;
    }
    std::string next = json_str(doc["@odata.nextLink"]);
    if (next.empty()) {
      out->next_token = token;
      return 0;
    }
    if (!is_same_api_origin(next)) {
      LOG_ERROR("onedrive delta nextLink points outside API base: `",
                redact_url(next));
      return -EPROTO;
    }
    url = std::move(next);
  }
  out->next_token = std::move(url);
  return 0;
}

class OneDriveStreamingUpload final : public StreamingUploadHandle {
 public:
  OneDriveStreamingUpload(OneDriveApi *api, std::string upload_url,
                          std::string parent_id, std::string name,
                          std::string replace_item_id, bool is_replace,
                          uint64_t total_size, uint64_t chunk_size,
                          time_t expiration_ts, bool used_defer_commit = false)
      : api_(api),
        upload_url_(std::move(upload_url)),
        parent_id_(std::move(parent_id)),
        name_(std::move(name)),
        replace_item_id_(std::move(replace_item_id)),
        is_replace_(is_replace),
        total_size_(total_size),
        chunk_size_(chunk_size),
        expiration_ts_(expiration_ts),
        used_defer_commit_(used_defer_commit) {}

  ~OneDriveStreamingUpload() override {
    if (!finished_ && !aborted_) abort();
  }

  uint64_t chunk_size() const override {
    return chunk_size_;
  }
  uint64_t uploaded_bytes() const override {
    return offset_;
  }

  int write_chunk(const void *data, size_t len, bool is_final,
                  DriveItem *out) override {
    if (finished_ || aborted_) return -EINVAL;
    if (len > 0 && !data) return -EINVAL;
    if (offset_ + len > total_size_) return -EINVAL;

    if (len > 0) {
      int r = send_fragment(data, len, out);
      if (r < 0) return r;
    }

    if (is_final && !finished_) {
      // If caller pre-allocated total_size_ via ftruncate and closed early,
      // stream zero-filled tail chunks to preserve POSIX ftruncate semantics.
      if (offset_ < total_size_) {
        size_t zero_buf_sz =
            static_cast<size_t>(std::min<uint64_t>(chunk_size_,
                                                   total_size_ - offset_));
        std::vector<char> zeros(zero_buf_sz, 0);
        while (offset_ < total_size_) {
          size_t step = static_cast<size_t>(
              std::min<uint64_t>(zeros.size(), total_size_ - offset_));
          int r = send_fragment(zeros.data(), step, out);
          if (r < 0) return r;
        }
      }
      if (!finished_ && used_defer_commit_ && offset_ >= total_size_) {
        HttpRequest commit_req;
        commit_req.method = HttpMethod::kPost;
        commit_req.url = upload_url_;
        commit_req.authenticated = false;
        commit_req.send_empty_body = true;
        HttpResponse commit_resp;
        int cr = api_->execute(commit_req, commit_resp);
        if (cr < 0) return cr;
        if (!commit_resp.ok()) {
          return api_->error_from_response(commit_req, commit_resp);
        }
        auto cdoc = parse_json(commit_resp.body);
        if (!cdoc || !api_->parse_and_cache_item(cdoc, out)) return -EPROTO;
        finished_ = true;
      }
      if (!finished_) return -EPROTO;
    }

    if (finished_) {
      if (!api_->cfg_.skip_hash_check && api_->cfg_.hash_type != "none" &&
          (api_->cfg_.hash_type == "auto" ||
           api_->cfg_.hash_type == "quickxor") &&
          is_quick_xor_hash(out->content_hash)) {
        std::string local_qxh = qxh_.final_base64();
        if (local_qxh != out->content_hash) {
          const std::string remote_hash = out->content_hash;
          if (api_->should_ignore_hash_mismatch(name_)) {
            LOG_WARN("onedrive streaming ignoring Office QuickXorHash drift for `: local `, remote `",
                     name_, local_qxh, remote_hash);
          } else {
            LOG_ERROR("onedrive streaming QuickXorHash mismatch for `: local `, remote `",
                      name_, local_qxh, remote_hash);
            return -EIO;
          }
        }
      }
      if (is_replace_ && api_->cfg_.no_versions) {
        api_->prune_previous_version(*out);
      }
    }
    return 0;
  }

  void abort() override {
    if (finished_ || aborted_ || upload_url_.empty()) return;
    aborted_ = true;
    HttpRequest del;
    del.method = HttpMethod::kDelete;
    del.url = upload_url_;
    del.authenticated = false;
    HttpResponse resp;
    api_->execute(del, resp, false);
  }

 private:
  int send_fragment(const void *data, size_t len, DriveItem *out) {
    qxh_.update(data, len);
    const uint64_t frag_start = offset_;
    const uint64_t frag_end = frag_start + len;

    struct iovec iov {
      const_cast<void *>(data), len
    };
    IovecUploadSource src(&iov, 1);

    uint64_t cur = frag_start;
    uint64_t range_end = UINT64_MAX;
    int recoveries = 0;
    while (cur < frag_end) {
      if (expiration_ts_ > 0 && time(nullptr) >= expiration_ts_) {
        LOG_WARN("onedrive streaming session expired for `", name_);
        return -EIO;
      }
      uint64_t sub_off = cur - frag_start;
      uint64_t sub_len = frag_end - cur;
      if (range_end != UINT64_MAX && range_end >= cur) {
        uint64_t max_allowed = range_end - cur + 1;
        if (max_allowed < sub_len) sub_len = max_allowed;
      }
      const bool sent_final_chunk = (cur + sub_len >= total_size_);
      HttpRequest req;
      req.method = HttpMethod::kPut;
      req.url = upload_url_;
      req.authenticated = false;
      req.follow_redirects = false;
      req.body_source = &src;
      req.body_offset = sub_off;
      req.body_size = sub_len;
      req.add_header("Content-Range",
                     "bytes " + std::to_string(cur) + "-" +
                         std::to_string(cur + sub_len - 1) + "/" +
                         std::to_string(total_size_));

      HttpResponse resp;
      int r = api_->execute(req, resp, false);
      bool transient =
          r < 0 || (r == 0 && (api_->is_retryable(resp) || resp.status == 416));
      if (!transient) {
        if (resp.status == 202) {
          auto doc = parse_json(resp.body);
          if (doc) {
            struct timespec exp_ts {};
            if (parse_rfc3339(json_str(doc["expirationDateTime"]), &exp_ts)) {
              expiration_ts_ = exp_ts.tv_sec;
            }
          }
          auto ranges = doc ? doc["nextExpectedRanges"] : JsonNode();
          uint64_t next = cur + sub_len;
          range_end = UINT64_MAX;
          if (ranges && ranges.num_children() > 0) {
            parse_next_expected_range(json_str(ranges[(size_t)0]), &next,
                                      &range_end);
          }
          if (next < frag_start) return -EIO;
          cur = std::min(next, frag_end);
          recoveries = 0;
          continue;
        }
        if (resp.ok()) {
          auto doc = parse_json(resp.body);
          if (!doc || !api_->parse_and_cache_item(doc, out)) return -EPROTO;
          offset_ = frag_end;
          finished_ = true;
          return 0;
        }
        int e = api_->error_from_response(req, resp);
        abort();
        return e;
      }

      if (++recoveries > kMaxChunkRecoveries) {
        LOG_ERROR("onedrive streaming upload gave up after ` recoveries",
                  recoveries - 1);
        abort();
        return r < 0 ? r : api_->error_from_response(req, resp);
      }
      sleep_us(api_->retry_.delay_us(
          recoveries, r == 0 ? resp.header("Retry-After") : std::string_view()));
      bool done = false;
      uint64_t qoff = cur;
      int qr = api_->query_session(upload_url_, &qoff, out, &done, &range_end,
                                   &expiration_ts_);
      if (qr == 0 && done) {
        offset_ = frag_end;
        finished_ = true;
        return 0;
      }
      if (qr == 0) {
        if (qoff < frag_start) return -EIO;
        cur = std::min(qoff, frag_end);
      } else if (qr == -ENOENT) {
        if (sent_final_chunk &&
            api_->probe_final_commit(parent_id_, name_, replace_item_id_,
                                     total_size_, qxh_.final_base64(), out)) {
          LOG_INFO("onedrive streaming confirmed final-chunk commit via destination probe after 404");
          offset_ = frag_end;
          finished_ = true;
          return 0;
        }
        return -EIO;
      }
    }
    offset_ = frag_end;
    return 0;
  }

  OneDriveApi *api_;
  std::string upload_url_;
  std::string parent_id_;
  std::string name_;
  std::string replace_item_id_;
  bool is_replace_ = false;
  uint64_t total_size_ = 0;
  uint64_t chunk_size_ = 0;
  time_t expiration_ts_ = 0;
  uint64_t offset_ = 0;
  QuickXorHasher qxh_;
  bool used_defer_commit_ = false;
  bool finished_ = false;
  bool aborted_ = false;
};

uint64_t OneDriveApi::streaming_chunk_size(uint64_t configured) {
  constexpr uint64_t kAlign = 320ULL * 1024;
  constexpr uint64_t kMaxChunk = 250ULL * 1024 * 1024;
  uint64_t sz = configured > 0 ? configured : cfg_.upload_chunk_size;
  if (sz == 0) sz = 10ULL * 1024 * 1024;
  sz = std::min<uint64_t>(sz, kMaxChunk);
  sz = (sz / kAlign) * kAlign;
  return sz > 0 ? sz : kAlign;
}

int OneDriveApi::begin_streaming_upload(
    const std::string &parent_id, std::string_view name,
    const DriveItem *replace_item, uint64_t known_total_size,
    uint64_t chunk_size_hint,
    std::unique_ptr<StreamingUploadHandle> *handle_out) {
  if (!handle_out) return -EINVAL;
  if (known_total_size == 0) return -EOPNOTSUPP;
  int r = ensure_drive();
  if (r < 0) return r;

  std::string create_url =
      replace_item != nullptr
          ? (item_url_for(*replace_item) + "/createUploadSession")
          : child_url(parent_id, name, "/createUploadSession");

  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = create_url;
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  if (replace_item != nullptr && !replace_item->etag.empty()) {
    req.add_header("If-Match", replace_item->etag);
  }
  time_t now_ts = time(nullptr);
  std::string now_iso = format_rfc3339_utc(now_ts);
  bool is_personal = false;
  {
    std::lock_guard<std::mutex> lk(provider_shared_->od_mu);
    is_personal = (cfg_.drive_type == "personal" ||
                   provider_shared_->od_drive_type == "personal");
  }
  const std::string conflict = cfg_.upload_conflict_behavior.empty()
                                   ? std::string("replace")
                                   : cfg_.upload_conflict_behavior;
  const std::string minimal_body =
      "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"" +
      json_escape(conflict) +
      "\",\"fileSystemInfo\":{\"createdDateTime\":\"" +
      now_iso + "\",\"lastModifiedDateTime\":\"" + now_iso + "\"}}}";
  const bool sent_extended = !is_personal;
  bool used_defer_commit = (sent_extended && cfg_.od_defer_commit);
  if (sent_extended) {
    req.body =
        "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"" +
        json_escape(conflict) +
        "\",\"fileSize\":" +
        std::to_string(known_total_size) +
        ",\"fileSystemInfo\":{\"createdDateTime\":\"" + now_iso +
        "\",\"lastModifiedDateTime\":\"" + now_iso + "\"}}";
    if (used_defer_commit) {
      req.body += ",\"deferCommit\":true";
    }
    req.body += "}";
  } else {
    req.body = minimal_body;
  }
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok() && resp.status == 400 && sent_extended) {
    LOG_WARN("onedrive streaming createUploadSession rejected extended options (HTTP 400); retrying with minimal session body");
    req.body = minimal_body;
    used_defer_commit = false;
    resp.clear();
    r = execute(req, resp);
    if (r < 0) return r;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  std::string upload_url = json_str(doc ? doc["uploadUrl"] : JsonNode());
  if (upload_url.empty()) {
    LOG_ERROR("onedrive streaming createUploadSession returned no uploadUrl");
    return -EPROTO;
  }
  time_t expiration_ts = 0;
  struct timespec exp_ts {};
  if (doc && parse_rfc3339(json_str(doc["expirationDateTime"]), &exp_ts)) {
    expiration_ts = exp_ts.tv_sec;
  }

  uint64_t chunk_sz = streaming_chunk_size(chunk_size_hint);
  *handle_out = std::make_unique<OneDriveStreamingUpload>(
      this, std::move(upload_url), parent_id, std::string(name),
      replace_item ? replace_item->id : std::string(), replace_item != nullptr,
      known_total_size, chunk_sz, expiration_ts, used_defer_commit);
  return 0;
}

}  // namespace

std::unique_ptr<ICloudDriveApi> new_onedrive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<DownloadUrlCache> download_urls,
    std::shared_ptr<CloudProviderShared> provider_shared) {
  return std::make_unique<OneDriveApi>(cfg, std::move(tokens),
                                       std::move(transport),
                                       std::move(download_urls),
                                       std::move(provider_shared));
}

}  // namespace clouddrive
}  // namespace OssFileSystem

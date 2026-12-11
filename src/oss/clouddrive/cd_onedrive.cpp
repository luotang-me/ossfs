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
    "id,name,size,folder,file,package,remoteItem,lastModifiedDateTime,eTag,"
    "cTag,parentReference,deleted,webUrl,content.downloadUrl";
constexpr uint64_t kSimpleUploadLimit = 4ULL * 1024 * 1024;
constexpr int kMaxChunkRecoveries = 8;
constexpr int kMaxDownloadRedirects = 4;
constexpr const char kOneDriveSharedWithMeRootId[] = "__od_shared_with_me__";
constexpr uint64_t kPostMkdirGraceUs = 5ULL * 1000 * 1000;
constexpr int kMaxFastListPages = 200;
constexpr size_t kMaxFastListItems = 40000;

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
  return ext == "docx" || ext == "xlsx" || ext == "pptx" || ext == "docm" ||
         ext == "xlsm" || ext == "pptm" || ext == "odt" || ext == "ods" ||
         ext == "odp";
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
              std::shared_ptr<DownloadUrlCache> download_urls)
      : CloudApiBase(cfg, std::move(tokens), std::move(transport)),
        download_urls_(download_urls ? std::move(download_urls)
                                     : std::make_shared<DownloadUrlCache>()) {}

  Provider provider() const override {
    return Provider::kOneDrive;
  }

  bool supports_atomic_if_match() const override {
    return true;
  }

  bool supports_change_polling() const override {
    return !cfg_.shared_with_me;
  }

  void register_item_context(const DriveItem &item) override {
    if (!item.id.empty() && !item.remote_drive_id.empty()) {
      remote_drives_[item.id] = item.remote_drive_id;
    }
  }

  int get_root(DriveItem *out) override;
  int get_item(const std::string &id, DriveItem *out) override;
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
  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override;
  int create_public_link(const DriveItem &item, std::string *url_out) override;
  int get_item_permissions(const DriveItem &item,
                           std::string *permissions_out) override;
  int init_change_token(std::string *token) override;
  int poll_changes(const std::string &token, ChangeFeedResult *out) override;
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
                           const DriveItem &out) const;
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
  std::string drive_for_id(std::string_view id) const {
    auto it = remote_drives_.find(std::string(id));
    if (it != remote_drives_.end() && !it->second.empty()) {
      return it->second;
    }
    return drive_id_;
  }
  std::string item_url_in_drive(std::string_view drv,
                                std::string_view id) const {
    return cfg_.api_base_url + "/drives/" + url_encode(drv) + "/items/" +
           url_encode(id);
  }
  std::string item_url(std::string_view id) const {
    auto it = remote_drives_.find(std::string(id));
    if (it != remote_drives_.end() && !it->second.empty()) {
      return item_url_in_drive(it->second, id);
    }
    return drive_base_ + "/items/" + url_encode(id);
  }
  std::string item_url_for(const DriveItem &item) const {
    if (!item.remote_drive_id.empty()) {
      return item_url_in_drive(item.remote_drive_id, item.id);
    }
    return item_url(item.id);
  }
  std::string to_remote_name(std::string_view local_name) const {
    return cfg_.encode_filenames ? encode_onedrive_name(local_name)
                                 : std::string(local_name);
  }
  std::string from_remote_name(std::string_view remote_name) const {
    return cfg_.encode_filenames ? decode_onedrive_name(remote_name)
                                 : std::string(remote_name);
  }
  // Address of a child by name: /items/{parent}:/{name}:
  std::string child_url(std::string_view parent_id,
                        std::string_view name) const {
    return item_url(parent_id) + ":/" + url_encode(to_remote_name(name)) + ":";
  }
  bool parse_item(const JsonNode &n, DriveItem *out);
  bool parse_and_cache_item(const JsonNode &n, DriveItem *out);
  int fetch_item(HttpRequest &req, DriveItem *out);
  int create_empty_file_fallback(const std::string &parent_id,
                                 std::string_view name, DriveItem *out);
  void prune_previous_version(const DriveItem &item);
  bool is_recent_mkdir_parent(const std::string &parent_id) const {
    return !last_created_folder_id_.empty() &&
           parent_id == last_created_folder_id_ &&
           od_steady_now_us() - last_created_folder_us_ < kPostMkdirGraceUs;
  }
  int simple_upload(const std::string &url, UploadSource *src, DriveItem *out,
                    const std::string *expected_version = nullptr,
                    bool *payload_too_large = nullptr);
  int try_resume_session(UploadSessionState *state, UploadSource *src,
                         DriveItem *out, bool *handled);
  int session_upload(const std::string &create_url, UploadSource *src,
                     DriveItem *out, UploadSessionState *state,
                     const std::string *expected_version = nullptr);
  int upload_session_chunks(const std::string &upload_url, UploadSource *src,
                            DriveItem *out, uint64_t initial_offset,
                            UploadSessionState *state);
  int query_session(const std::string &upload_url, uint64_t *offset,
                    DriveItem *out, bool *done);
  int resolve_download_url(const DriveItem &item, uint64_t offset,
                           uint64_t size, ResponseSink *sink,
                           std::string *url, ssize_t *direct_bytes);
  ssize_t ranged_get(const DriveItem &item, std::string url, uint64_t offset,
                     uint64_t size, ResponseSink *sink, int *status);

  std::string drive_id_;
  std::string drive_base_;
  std::shared_ptr<DownloadUrlCache> download_urls_;
  std::unordered_map<std::string, std::string> remote_drives_;
  std::string last_created_folder_id_;
  uint64_t last_created_folder_us_ = 0;
};

// Fills *out from a driveItem. Returns false for items ossfs cannot
// represent (OneNote packages, deleted items, and remoteItem unless enabled).
bool OneDriveApi::parse_item(const JsonNode &n, DriveItem *out) {
  out->id = json_str(n["id"]);
  out->name = from_remote_name(json_str(n["name"]));
  out->remote_drive_id.clear();
  out->read_only = false;
  if (out->id.empty()) return false;
  if (n["package"] || n["deleted"]) return false;

  if (n["remoteItem"]) {
    if (!cfg_.expose_remote_items && !cfg_.shared_with_me) return false;
    auto ri = n["remoteItem"];
    std::string r_id = json_str(ri["id"]);
    std::string r_drive = json_str(ri["parentReference"]["driveId"]);
    if (r_id.empty() || r_drive.empty()) return false;
    out->id = r_id;
    out->remote_drive_id = r_drive;
    if (out->name.empty()) {
      out->name = from_remote_name(json_str(ri["name"]));
    }
    out->is_dir = static_cast<bool>(ri["folder"]);
    out->size = out->is_dir ? 0 : json_int(ri["size"], json_int(n["size"], 0));
    out->mtime = {};
    std::string lm = json_str(ri["lastModifiedDateTime"],
                              json_str(n["lastModifiedDateTime"]));
    parse_rfc3339(lm, &out->mtime);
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
    out->parent_id = json_str(n["parentReference"]["id"]);
    remote_drives_[out->id] = r_drive;
    return true;
  }

  out->is_dir = static_cast<bool>(n["folder"]);
  out->size = out->is_dir ? 0 : json_int(n["size"], 0);
  out->mtime = {};
  parse_rfc3339(json_str(n["lastModifiedDateTime"]), &out->mtime);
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
      remote_drives_[out->id] = p_drive;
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
    LOG_ERROR("onedrive ` ` failed: HTTP ` ` `", http_method_name(req.method),
              redact_url(req.url), resp.status, code, message);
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
                ":/drive?$select=id";
    } else {
      req.url = cfg_.api_base_url + "/sites/" + url_encode(cfg_.site_id) +
                "/drive?$select=id";
    }
  } else if (!cfg_.user_id.empty()) {
    req.url = cfg_.api_base_url + "/users/" + url_encode(cfg_.user_id) +
              "/drive?$select=id";
  } else {
    req.url = cfg_.api_base_url + "/me/drive?$select=id";
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  drive_id_ = json_str(doc ? doc["id"] : JsonNode());
  if (drive_id_.empty()) return -EPROTO;
  drive_base_ = cfg_.api_base_url + "/drives/" + url_encode(drive_id_);
  LOG_INFO("onedrive using drive `", drive_id_);
  return 0;
}

int OneDriveApi::get_root(DriveItem *out) {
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
  req.url = (cfg_.root_folder_id.empty() ? drive_base_ + "/root"
                                         : item_url(cfg_.root_folder_id)) +
            "?$select=" + kSelect;
  req.accept_gzip = true;
  r = fetch_item(req, out);
  if (r == 0 && !out->is_dir) {
    const std::string root_id = out->id;
    LOG_ERROR("onedrive root ` is not a folder", root_id);
    return -ENOTDIR;
  }
  return r;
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
  req.url = item_url(id) + "?$select=" + kSelect;
  req.accept_gzip = true;
  return fetch_item(req, out);
}

int OneDriveApi::revalidate_item(const DriveItem &cached, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  req.url = item_url_for(cached) + "?$select=" + kSelect;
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
  if (items.size() == 1) {
    (*out)[0].err = revalidate_item(items[0], &(*out)[0].item);
    return 0;
  }
  int r = ensure_drive();
  if (r < 0) {
    for (auto &res : *out) res.err = r;
    return r;
  }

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
                        url_encode(items[i].id) + "?$select=" + kSelect;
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
        if (it.name == name) {
          out->push_back(std::move(it));
          return 0;
        }
      }
    } while (!tok.empty());
    return 0;
  }
  HttpRequest req;
  req.url = child_url(parent_id, name) + "?$select=" + kSelect;
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 404) return 0;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  DriveItem item;
  // Names match case-insensitively on the server; keep only exact matches.
  if (parse_and_cache_item(doc, &item) && item.name == name) {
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
      req.url = base + "?$select=" + kSelect + "&$top=" +
                std::to_string(page_size > 0 ? page_size : default_page_size());
    } else {
      req.url = item_url(parent_id) + "/children?$select=" + kSelect + "&$top=" +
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
  if (!resp.ok()) return error_from_response(req, resp);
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
    int r = execute(req, resp);
    if (r < 0) return r;
    *status = resp.status;
    if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
        resp.status == 307 || resp.status == 308) {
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
    if (resp.status == 200 && offset > 0) return -EIO;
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
  HttpRequest req;
  req.url = item_url_for(item) + "/content";
  req.follow_redirects = false;
  req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                              std::to_string(offset + size - 1));
  if (cfg_.av_override) {
    req.add_header("Prefer", "forceInfectedDownload");
  }
  req.sink = sink;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
      resp.status == 307) {
    *url = std::string(resp.header("Location"));
    if (url->empty()) return -EPROTO;
    download_urls_->put(item.id, item.version, *url);
    return 0;
  }
  if (resp.status == 416) {
    *direct_bytes = 0;
    return 0;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  if (resp.status == 200 && offset > 0) return -EIO;
  *direct_bytes = static_cast<ssize_t>(resp.sink_bytes);
  return 0;
}

ssize_t OneDriveApi::download(const DriveItem &item, uint64_t offset,
                              uint64_t size, ResponseSink *sink) {
  if (size == 0) return 0;
  int r = ensure_drive();
  if (r < 0) return r;

  std::string url;
  if (download_urls_->get(item.id, item.version, &url)) {
    int status = 0;
    ssize_t n = ranged_get(item, url, offset, size, sink, &status);
    // An expired or revoked URL: drop it and resolve a fresh one.
    if (n >= 0 || (status != 401 && status != 403 && status != 404 &&
                   status != 410)) {
      return n;
    }
    download_urls_->erase(item.id);
    url.clear();
  }

  ssize_t direct = -1;
  r = resolve_download_url(item, offset, size, sink, &url, &direct);
  if (r < 0) return r;
  if (direct >= 0) return direct;
  int status = 0;
  return ranged_get(item, url, offset, size, sink, &status);
}

int OneDriveApi::create_folder(const std::string &parent_id,
                               std::string_view name, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  std::string remote_name = to_remote_name(name);
  const int max_tries = is_recent_mkdir_parent(parent_id) ? 3 : 1;
  for (int attempt = 1; attempt <= max_tries; attempt++) {
    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = item_url(parent_id) + "/children?$select=" + kSelect;
    req.add_header("Content-Type", "application/json");
    req.body = "{\"name\":\"" + json_escape(remote_name) +
               "\",\"folder\":{},\"@microsoft.graph.conflictBehavior\":\"fail\"}";
    r = fetch_item(req, out);
    if (r == 0) {
      last_created_folder_id_ = out->id;
      last_created_folder_us_ = od_steady_now_us();
      return 0;
    }
    if (r != -ENOENT || attempt == max_tries) return r;
    LOG_WARN("onedrive post-mkdir 404 for parent `, retrying (`/`)", parent_id,
             attempt, max_tries - 1);
    sleep_us(retry_.delay_us(attempt));
  }
  return r;
}

int OneDriveApi::create_empty_file_fallback(const std::string &parent_id,
                                            std::string_view name,
                                            DriveItem *out) {
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url(parent_id) + "/children?$select=" + kSelect;
  req.add_header("Content-Type", "application/json");
  req.body = "{\"name\":\"" + json_escape(to_remote_name(name)) +
             "\",\"file\":{},\"@microsoft.graph.conflictBehavior\":\"replace\"}";
  return fetch_item(req, out);
}

void OneDriveApi::prune_previous_version(const DriveItem &item) {
  HttpRequest list_req;
  list_req.url = item_url_for(item) + "/versions?$select=id";
  HttpResponse list_resp;
  if (execute(list_req, list_resp) != 0 || !list_resp.ok()) return;
  auto doc = parse_json(list_resp.body);
  auto val = doc ? doc["value"] : JsonNode();
  if (!val || val.num_children() < 2) return;
  // Microsoft Graph returns versions newest-first; value[0] is the live
  // current version, so delete value[1] (the immediately superseded version).
  for (size_t i = 1; i < val.num_children(); i++) {
    std::string vid = json_str(val[i]["id"]);
    if (vid.empty() || vid == "current") continue;
    HttpRequest del_req;
    del_req.method = HttpMethod::kDelete;
    del_req.url = item_url_for(item) + "/versions/" + url_encode(vid);
    HttpResponse del_resp;
    execute(del_req, del_resp);
    break;
  }
}

int OneDriveApi::simple_upload(const std::string &url, UploadSource *src,
                               DriveItem *out,
                               const std::string *expected_version,
                               bool *payload_too_large) {
  if (payload_too_large) *payload_too_large = false;
  HttpRequest req;
  req.method = HttpMethod::kPut;
  req.url = url;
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

int OneDriveApi::try_resume_session(UploadSessionState *state,
                                    UploadSource *src, DriveItem *out,
                                    bool *handled) {
  *handled = false;
  if (!state || state->session_url.empty()) return 0;

  uint64_t offset = 0;
  bool done = false;
  int qr = query_session(state->session_url, &offset, out, &done);
  if (qr == 0) {
    *handled = true;
    if (done) return 0;
    state->committed_offset = offset;
    state->emit_checkpoint();
    return upload_session_chunks(state->session_url, src, out, offset, state);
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

int OneDriveApi::verify_uploaded_hash(std::string_view name, UploadSource *src,
                                      const DriveItem &out) const {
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
  return 0;
}

int OneDriveApi::upload_new(const std::string &parent_id,
                            std::string_view name, UploadSource *src,
                            DriveItem *out, UploadSessionState *state) {
  int r = ensure_drive();
  if (r < 0) return r;
  bool handled = false;
  int rr = try_resume_session(state, src, out, &handled);
  if (!handled) {
    const uint64_t cutoff = std::min<uint64_t>(cfg_.upload_cutoff,
                                               kSimpleUploadLimit);
    const bool use_simple =
        (src->size() == 0) || (cutoff > 0 && src->size() <= cutoff);
    const int max_tries = is_recent_mkdir_parent(parent_id) ? 3 : 1;
    for (int attempt = 1; attempt <= max_tries; attempt++) {
      handled = false;
      // The store already decided to (over)write this path; "replace" also
      // covers a concurrent creation by another client.
      if (use_simple) {
        bool too_large = false;
        int sr = simple_upload(child_url(parent_id, name) +
                                   "/content?@microsoft.graph.conflictBehavior="
                                   "replace&$select=" +
                                   kSelect,
                               src, out, nullptr, &too_large);
        if (sr < 0 && src->size() == 0 && (sr == -EINVAL || sr == -EIO)) {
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
                   src->size());
        }
      }
      if (!handled) {
        rr = session_upload(child_url(parent_id, name) + "/createUploadSession",
                            src, out, state);
      }
      if (rr != -ENOENT || attempt == max_tries) break;
      LOG_WARN("onedrive post-mkdir 404 uploading under `, retrying (`/`)",
               parent_id, attempt, max_tries - 1);
      sleep_us(retry_.delay_us(attempt));
    }
  }
  if (rr == 0) {
    int vr = verify_uploaded_hash(name, src, *out);
    if (vr < 0) return vr;
  }
  return rr;
}

int OneDriveApi::upload_replace(const DriveItem &item, UploadSource *src,
                                DriveItem *out, UploadSessionState *state,
                                const std::string *expected_version) {
  int r = ensure_drive();
  if (r < 0) return r;
  bool handled = false;
  int rr = try_resume_session(state, src, out, &handled);
  if (!handled) {
    const uint64_t cutoff = std::min<uint64_t>(cfg_.upload_cutoff,
                                               kSimpleUploadLimit);
    const bool use_simple =
        (src->size() == 0) || (cutoff > 0 && src->size() <= cutoff);
    if (use_simple) {
      bool too_large = false;
      int sr = simple_upload(item_url_for(item) + "/content?$select=" + kSelect,
                             src, out, expected_version, &too_large);
      if (!too_large) {
        rr = sr;
        handled = true;
      } else {
        LOG_WARN("onedrive simple upload rejected with HTTP 413 for size `, falling back to upload session",
                 src->size());
      }
    }
    if (!handled) {
      rr = session_upload(item_url_for(item) + "/createUploadSession", src, out,
                          state, expected_version);
    }
  }
  if (rr == 0) {
    const std::string &check_name = out->name.empty() ? item.name : out->name;
    int vr = verify_uploaded_hash(check_name, src, *out);
    if (vr < 0) return vr;
  }
  if (rr == 0 && cfg_.no_versions) {
    prune_previous_version(*out);
  }
  return rr;
}

int OneDriveApi::query_session(const std::string &upload_url, uint64_t *offset,
                               DriveItem *out, bool *done) {
  HttpRequest req;
  req.url = upload_url;
  req.authenticated = false;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  auto ranges = doc["nextExpectedRanges"];
  if (ranges && ranges.num_children() > 0) {
    if (!parse_next_expected_range(json_str(ranges[(size_t)0]), offset)) {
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
                                const std::string *expected_version) {
  HttpRequest create;
  create.method = HttpMethod::kPost;
  create.url = create_url;
  create.add_header("Content-Type", "application/json");
  apply_write_prefer(create);
  if (expected_version && !expected_version->empty()) {
    create.add_header("If-Match", *expected_version);
  }
  create.body =
      "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"replace\","
      "\"fileSystemInfo\":{\"lastModifiedDateTime\":\"" +
      format_rfc3339_utc(time(nullptr)) + "\"}}}";
  HttpResponse cresp;
  int r = execute(create, cresp);
  if (r < 0) return r;
  if (!cresp.ok()) return error_from_response(create, cresp);
  auto cdoc = parse_json(cresp.body);
  std::string upload_url = json_str(cdoc ? cdoc["uploadUrl"] : JsonNode());
  if (upload_url.empty()) {
    LOG_ERROR("onedrive createUploadSession returned no uploadUrl");
    return -EPROTO;
  }
  if (state) {
    state->session_url = upload_url;
    state->committed_offset = 0;
    state->emit_checkpoint();
  }
  return upload_session_chunks(upload_url, src, out, 0, state);
}

int OneDriveApi::upload_session_chunks(const std::string &upload_url,
                                       UploadSource *src, DriveItem *out,
                                       uint64_t initial_offset,
                                       UploadSessionState *state) {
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
  int recoveries = 0;
  while (true) {
    if (offset >= total) {
      bool done = false;
      int qr = query_session(upload_url, &offset, out, &done);
      if (qr == 0 && done) return 0;
      if (qr < 0) return qr;
      if (offset >= total) return -EPROTO;
    }
    uint64_t len = std::min<uint64_t>(cfg_.upload_chunk_size, total - offset);
    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = upload_url;
    req.authenticated = false;  // the uploadUrl is pre-authenticated
    req.body_source = src;
    req.body_offset = offset;
    req.body_size = len;
    req.add_header("Content-Range", "bytes " + std::to_string(offset) + "-" +
                                        std::to_string(offset + len - 1) + "/" +
                                        std::to_string(total));
    HttpResponse resp;
    int r = execute(req, resp, false /*resume instead of blind retry*/);
    bool transient = r < 0 || (r == 0 && (is_retryable(resp) ||
                                          resp.status == 416));
    if (!transient) {
      if (resp.status == 202) {
        auto doc = parse_json(resp.body);
        auto ranges = doc ? doc["nextExpectedRanges"] : JsonNode();
        uint64_t next = offset + len;
        if (ranges && ranges.num_children() > 0) {
          parse_next_expected_range(json_str(ranges[(size_t)0]), &next);
        }
        offset = next;
        if (state) {
          state->committed_offset = offset;
          state->emit_checkpoint();
        }
        recoveries = 0;
        continue;
      }
      if (resp.ok()) {
        auto doc = parse_json(resp.body);
        if (!doc || !parse_and_cache_item(doc, out)) return -EPROTO;
        return 0;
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
    sleep_us(retry_.delay_us(recoveries, r == 0 ? resp.header("Retry-After")
                                                : std::string_view()));
    bool done = false;
    int qr = query_session(upload_url, &offset, out, &done);
    if (qr == 0 && !done && state) {
      state->committed_offset = offset;
      state->emit_checkpoint();
    }
    if (qr == -ENOENT) {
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
  if (!new_parent_id.empty()) {
    std::string src_drive = item.remote_drive_id.empty()
                                ? drive_for_id(item.id)
                                : item.remote_drive_id;
    std::string dst_drive = drive_for_id(new_parent_id);
    if (!src_drive.empty() && !dst_drive.empty() && src_drive != dst_drive) {
      LOG_WARN("onedrive cross-drive move not supported: ` (`) -> ` (`)",
               item.id, src_drive, new_parent_id, dst_drive);
      return -EXDEV;
    }
  }
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = item_url_for(item) + "?$select=" + kSelect;
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"name\":\"" + json_escape(to_remote_name(new_name)) + "\"";
  if (!new_parent_id.empty()) {
    req.body += ",\"parentReference\":{\"id\":\"" + json_escape(new_parent_id) +
                "\"}";
  }
  req.body += "}";
  return fetch_item(req, out);
}

int OneDriveApi::remove(const DriveItem &item) {
  int r = ensure_drive();
  if (r < 0) return r;
  HttpRequest req;
  if (cfg_.hard_delete) {
    req.method = HttpMethod::kPost;
    req.url = item_url_for(item) + "/permanentDelete";
  } else {
    req.method = HttpMethod::kDelete;
    req.url = item_url_for(item);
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
  if (items.size() == 1) {
    int r = remove(items[0]);
    return (r == -ENOENT) ? 0 : r;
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
      const std::string drv = items[i].remote_drive_id.empty()
                                  ? drive_for_id(items[i].id)
                                  : items[i].remote_drive_id;
      std::string rel = "/drives/" + url_encode(drv) + "/items/" +
                        url_encode(items[i].id);
      if (cfg_.hard_delete) rel += "/permanentDelete";
      body += "{\"id\":\"" + std::to_string(i - off) + "\",\"method\":\"" +
              std::string(cfg_.hard_delete ? "POST" : "DELETE") +
              "\",\"url\":\"" + json_escape(rel) + "\"";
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
    for (size_t i = 0; responses && i < responses.num_children(); i++) {
      std::string rid = json_str(responses[i]["id"]);
      int st = static_cast<int>(json_int(responses[i]["status"], -1));
      if (!rid.empty()) {
        char *ep = nullptr;
        unsigned long idx = strtoul(rid.c_str(), &ep, 10);
        if (ep && *ep == '\0' && idx < statuses.size()) {
          statuses[idx] = st;
        }
      }
    }

    for (size_t k = 0; k < statuses.size(); k++) {
      int st = statuses[k];
      if ((st >= 200 && st < 300) || st == 404) {
        download_urls_->erase(items[off + k].id);
      } else if (st == -1 || RetryPolicy::is_retryable_status(st)) {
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
  req.url = item_url_for(item) + "?$select=" + kSelect;
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"fileSystemInfo\":{\"lastModifiedDateTime\":\"" +
             format_rfc3339_utc(mtime.tv_sec) + "\"}}";
  return fetch_item(req, out);
}

int OneDriveApi::copy(const DriveItem &src, const std::string &dst_parent_id,
                      std::string_view dst_name, DriveItem *out) {
  int r = ensure_drive();
  if (r < 0) return r;
  std::string dst_drive = drive_for_id(dst_parent_id);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  // Pass conflictBehavior=replace and Prefer: respond-async so OneDrive for
  // Business / SharePoint overwrites cleanly (rclone #4590).
  req.url = item_url_for(src) + "/copy?@microsoft.graph.conflictBehavior=replace";
  req.add_header("Content-Type", "application/json");
  req.add_header("Prefer", cfg_.bypass_shared_lock
                               ? "respond-async, bypass-shared-lock"
                               : "respond-async");
  req.body = "{\"name\":\"" + json_escape(to_remote_name(dst_name)) +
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
  constexpr uint64_t kMaxPollMs = 60000;
  while (elapsed_ms < kMaxPollMs) {
    sleep_us(delay_ms * 1000);
    elapsed_ms += delay_ms;
    if (delay_ms < 1000) delay_ms = std::min<uint64_t>(delay_ms * 2, 1000);

    HttpRequest poll_req;
    poll_req.url = monitor_url;
    poll_req.authenticated = false;
    HttpResponse poll_resp;
    r = execute(poll_req, poll_resp);
    if (r < 0) return r;
    if (!poll_resp.ok()) return error_from_response(poll_req, poll_resp);

    auto doc = parse_json(poll_resp.body);
    if (!doc) return -EPROTO;
    std::string status = json_str(doc["status"]);
    if (status == "completed") {
      std::string res_id = json_str(doc["resourceId"]);
      if (res_id.empty()) return -EPROTO;
      return get_item(res_id, out);
    }
    if (status == "failed") {
      LOG_ERROR("onedrive server-side copy failed for `", src.id);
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
                                    std::string *url_out) {
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = item_url_for(item) + "/createLink";
  req.add_header("Content-Type", "application/json");
  req.body = "{\"type\":\"" + json_escape(cfg_.link_type) +
             "\",\"scope\":\"" + json_escape(cfg_.link_scope) + "\"";
  if (!cfg_.link_password.empty()) {
    req.body += ",\"password\":\"" + json_escape(cfg_.link_password) + "\"";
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
  *url_out = std::move(link);
  return 0;
}

int OneDriveApi::get_item_permissions(const DriveItem &item,
                                      std::string *permissions_out) {
  if (!cfg_.metadata_permissions) return -ENODATA;
  int r = ensure_drive();
  if (r < 0) return r;
  register_item_context(item);
  HttpRequest req;
  req.url = item_url_for(item) + "/permissions";
  req.accept_gzip = true;
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;

  std::string out;
  auto values = doc["value"];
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
  if (out.empty()) return -ENODATA;
  *permissions_out = std::move(out);
  return 0;
}

int OneDriveApi::init_change_token(std::string *token) {
  if (cfg_.shared_with_me) return -ENOTSUP;
  int r = ensure_drive();
  if (r < 0) return r;
  bool tried_scoped = !cfg_.root_folder_id.empty();
  std::string url = tried_scoped
                        ? (item_url(cfg_.root_folder_id) + "/delta?token=latest")
                        : (drive_base_ + "/root/delta?token=latest");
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
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (tried_scoped && page == 0 &&
        (resp.status == 400 || resp.status == 404 || resp.status == 405 ||
         resp.status == 501)) {
      LOG_WARN("onedrive scoped delta for ` rejected (HTTP `); falling back to /root/delta",
               cfg_.root_folder_id, resp.status);
      tried_scoped = false;
      url = drive_base_ + "/root/delta?token=latest";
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
  if (!id_cache || root.id.empty() || cfg_.shared_with_me) return -ENOTSUP;
  int r = ensure_drive();
  if (r < 0) return r;

  bool tried_scoped = !cfg_.root_folder_id.empty();
  std::string url =
      (tried_scoped ? item_url(cfg_.root_folder_id) : (drive_base_ + "/root")) +
      "/delta?$select=" + kSelect + "&$top=" +
      std::to_string(default_page_size());

  std::unordered_map<std::string, DriveItem> items_by_id;
  std::unordered_set<std::string> deleted_ids;
  std::string delta_link;
  bool completed = false;

  for (int page = 0; page < kMaxFastListPages; page++) {
    if (!is_same_api_origin(url)) {
      LOG_ERROR("onedrive fast_list URL points outside API base: `",
                redact_url(url));
      return -EPROTO;
    }
    HttpRequest req;
    req.url = url;
    req.accept_gzip = true;
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (tried_scoped && page == 0 &&
        (resp.status == 400 || resp.status == 404 || resp.status == 405 ||
         resp.status == 501)) {
      tried_scoped = false;
      url = drive_base_ + "/root/delta?$select=" + kSelect + "&$top=" +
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
        continue;
      }
      DriveItem item;
      if (parse_and_cache_item(n, &item)) {
        deleted_ids.erase(item.id);
        items_by_id[item.id] = std::move(item);
      }
    }
    if (items_by_id.size() > kMaxFastListItems) {
      LOG_WARN("onedrive fast_list reached cap (` items); aborting bulk warm",
               kMaxFastListItems);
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
      if (ch.is_dir && ch.remote_drive_id.empty()) {
        q.push({ch.id, join_path(dir_path, ch.name)});
      }
    }
  }
  if (change_token_out && !delta_link.empty()) {
    *change_token_out = std::move(delta_link);
  }
  LOG_INFO("onedrive fast_list hydrated ` dirs, ` entries", dirs_loaded,
           entries_loaded);
  return 0;
}

int OneDriveApi::poll_changes(const std::string &token, ChangeFeedResult *out) {
  if (cfg_.shared_with_me) return -ENOTSUP;
  int r = ensure_drive();
  if (r < 0) return r;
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
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (resp.status == 410) {
      // Delta token expired (resyncRequired): signal cache reset & re-init.
      LOG_WARN("onedrive delta token expired (HTTP 410); resetting cache");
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
          DriveChange ch;
          ch.item_id = std::move(id);
          ch.parent_id = std::move(parent_id);
          ch.deleted = true;
          out->changes.push_back(std::move(ch));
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
                          std::string name, bool is_replace,
                          uint64_t total_size, uint64_t chunk_size)
      : api_(api),
        upload_url_(std::move(upload_url)),
        name_(std::move(name)),
        is_replace_(is_replace),
        total_size_(total_size),
        chunk_size_(chunk_size) {}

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
    int recoveries = 0;
    while (cur < frag_end) {
      uint64_t sub_off = cur - frag_start;
      uint64_t sub_len = frag_end - cur;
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
          auto ranges = doc ? doc["nextExpectedRanges"] : JsonNode();
          uint64_t next = cur + sub_len;
          if (ranges && ranges.num_children() > 0) {
            parse_next_expected_range(json_str(ranges[(size_t)0]), &next);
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
      int qr = api_->query_session(upload_url_, &qoff, out, &done);
      if (qr == 0 && done) {
        offset_ = frag_end;
        finished_ = true;
        return 0;
      }
      if (qr == 0) {
        if (qoff < frag_start) return -EIO;
        cur = std::min(qoff, frag_end);
      } else if (qr == -ENOENT) {
        return -EIO;
      }
    }
    offset_ = frag_end;
    return 0;
  }

  OneDriveApi *api_;
  std::string upload_url_;
  std::string name_;
  bool is_replace_ = false;
  uint64_t total_size_ = 0;
  uint64_t chunk_size_ = 0;
  uint64_t offset_ = 0;
  QuickXorHasher qxh_;
  bool finished_ = false;
  bool aborted_ = false;
};

uint64_t OneDriveApi::streaming_chunk_size(uint64_t configured) {
  constexpr uint64_t kAlign = 320ULL * 1024;
  constexpr uint64_t kMaxChunk = 60ULL * 1024 * 1024;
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
          : (child_url(parent_id, name) + "/createUploadSession");

  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = create_url;
  req.add_header("Content-Type", "application/json");
  apply_write_prefer(req);
  req.body = "{\"item\":{\"@microsoft.graph.conflictBehavior\":\"replace\"}}";
  HttpResponse resp;
  r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  std::string upload_url = json_str(doc ? doc["uploadUrl"] : JsonNode());
  if (upload_url.empty()) {
    LOG_ERROR("onedrive streaming createUploadSession returned no uploadUrl");
    return -EPROTO;
  }

  uint64_t chunk_sz = streaming_chunk_size(chunk_size_hint);
  *handle_out = std::make_unique<OneDriveStreamingUpload>(
      this, std::move(upload_url), std::string(name), replace_item != nullptr,
      known_total_size, chunk_sz);
  return 0;
}

}  // namespace

std::unique_ptr<ICloudDriveApi> new_onedrive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<DownloadUrlCache> download_urls) {
  return std::make_unique<OneDriveApi>(cfg, std::move(tokens),
                                       std::move(transport),
                                       std::move(download_urls));
}

}  // namespace clouddrive
}  // namespace OssFileSystem

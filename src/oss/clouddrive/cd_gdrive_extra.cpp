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

// Google Drive API v3 adapter.
//
// Protocol notes (cross-checked against rclone backend/drive):
// - Items are addressed by ID; a folder may hold several same-named items.
// - Google Docs/Sheets/... and shortcuts have no downloadable bytes
//   (alt=media fails); they are hidden from listings.
// - Uploads use resumable sessions: POST/PATCH with uploadType=resumable
//   returns a session URL in Location; chunks are PUT with Content-Range and
//   answered with 308 + "Range: bytes=0-N" until the final 200/201.
// - Quota and rate limiting may come back as HTTP 403 with reason
//   rateLimitExceeded / userRateLimitExceeded.

#include <errno.h>
#include <photon/thread/thread11.h>
#include <strings.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <mutex>
#include <queue>
#include <random>
#include <unordered_map>
#include <unordered_set>

#include "cd_api.h"
#include "cd_id_cache.h"
#include "cd_json.h"
#include "common/logger.h"

#include "cd_gdrive_internal.h"

namespace OssFileSystem {
namespace clouddrive {
namespace gdrive_detail {

int GoogleDriveApi::remove_batch(const std::vector<DriveItem> &items) {
  if (items.empty()) return 0;
  if (items.size() == 1) {
    int r = remove(items[0]);
    return (r == -ENOENT) ? 0 : r;
  }
  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (batch_url.empty()) return ICloudDriveApi::remove_batch(items);

  const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
  const std::string qu_param =
      cfg_.quota_user.empty() ? std::string()
                              : ("&quotaUser=" + url_encode(cfg_.quota_user));

  constexpr size_t kGoogleBatchMax = 100;
  int first_err = 0;

  for (size_t off = 0; off < items.size(); off += kGoogleBatchMax) {
    size_t end = std::min(items.size(), off + kGoogleBatchMax);
    std::string boundary = random_boundary();
    std::string body;
    for (size_t i = off; i < end; i++) {
      register_item_context(items[i]);
      std::string item_rk =
          build_resource_keys_header({items[i].id, items[i].parent_id});
      body += "--" + boundary + "\r\n";
      body += "Content-Type: application/http\r\n";
      body += "Content-ID: <" + std::to_string(i - off) + ">\r\n\r\n";
      if (items[i].all_parents.size() > 1 && !items[i].parent_id.empty()) {
        static constexpr const char kUnlinkBody[] = "{}";
        body += "PATCH " + api_pfx + "/files/" + url_encode(items[i].id) +
                "?fields=id&" + kAllDrives +
                "&removeParents=" + url_encode(items[i].parent_id) + qu_param +
                " HTTP/1.1\r\n";
        body += "Content-Type: application/json; charset=UTF-8\r\n";
        if (!item_rk.empty()) {
          body += "X-Goog-Drive-Resource-Keys: " + item_rk + "\r\n";
        }
        body += "Content-Length: " + std::to_string(sizeof(kUnlinkBody) - 1) +
                "\r\n\r\n";
        body += kUnlinkBody;
        body += "\r\n";
      } else if (cfg_.use_trash) {
        static constexpr const char kTrashBody[] = "{\"trashed\":true}";
        body += "PATCH " + api_pfx + "/files/" + url_encode(items[i].id) +
                "?fields=id&" + kAllDrives + qu_param + " HTTP/1.1\r\n";
        body += "Content-Type: application/json; charset=UTF-8\r\n";
        if (!item_rk.empty()) {
          body += "X-Goog-Drive-Resource-Keys: " + item_rk + "\r\n";
        }
        body += "Content-Length: " + std::to_string(sizeof(kTrashBody) - 1) +
                "\r\n\r\n";
        body += kTrashBody;
        body += "\r\n";
      } else {
        body += "DELETE " + api_pfx + "/files/" + url_encode(items[i].id) +
                "?" + kAllDrives + qu_param + " HTTP/1.1\r\n";
        if (!item_rk.empty()) {
          body += "X-Goog-Drive-Resource-Keys: " + item_rk + "\r\n";
        }
        body += "\r\n";
      }
    }
    body += "--" + boundary + "--\r\n";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = true;
    req.url = batch_url;
    req.add_header("Content-Type", "multipart/mixed; boundary=" + boundary);
    req.accept_gzip = true;
    req.batch_cost = static_cast<uint32_t>(end - off);
    req.body = std::move(body);

    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        int sr = remove(items[i]);
        if (sr < 0 && sr != -ENOENT && first_err == 0) first_err = sr;
      }
      continue;
    }

    // Parse multipart/mixed response parts for Content-ID + inner HTTP status.
    std::string_view ct = resp.header("Content-Type");
    std::string resp_boundary = extract_multipart_boundary_ci(ct);

    std::vector<int> statuses(end - off, -1);
    bool saw_inner_throttle = false;
    if (!resp_boundary.empty()) {
      std::string delim = "--" + resp_boundary;
      size_t pos = resp.body.find(delim);
      size_t seq_idx = 0;
      while (pos != std::string::npos) {
        pos += delim.size();
        if (pos + 1 < resp.body.size() && resp.body[pos] == '-' &&
            resp.body[pos + 1] == '-') {
          break;
        }
        size_t next = resp.body.find(delim, pos);
        std::string_view part =
            (next == std::string::npos)
                ? std::string_view(resp.body).substr(pos)
                : std::string_view(resp.body).substr(pos, next - pos);
        size_t part_idx = parse_batch_part_index(part, seq_idx++);
        size_t http_pos = part.find("HTTP/1.");
        if (http_pos != std::string_view::npos && part_idx < statuses.size()) {
          size_t sp = part.find(' ', http_pos);
          if (sp != std::string_view::npos && sp + 4 <= part.size()) {
            int code = atoi(std::string(part.substr(sp + 1, 3)).c_str());
            if (code >= 100 && code < 600) {
              statuses[part_idx] = code;
              if (code == 429 ||
                  (code == 403 &&
                   (part.find("ateLimitExceeded") != std::string_view::npos ||
                    part.find("quotaExceeded") != std::string_view::npos ||
                    part.find("Quota exceeded") != std::string_view::npos))) {
                saw_inner_throttle = true;
              }
            }
          }
        }
        pos = next;
      }
    }
    if (saw_inner_throttle && pacer_) {
      pacer_->notify_throttle(1000000);
    }

    for (size_t k = 0; k < statuses.size(); k++) {
      int st = statuses[k];
      if ((st >= 200 && st < 300) || st == 404) {
        std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
        erase_gd_export_cache_locked(provider_shared_.get(), items[off + k].id);
        erase_gd_export_cache_locked(provider_shared_.get(),
                                     items[off + k].effective_id());
        provider_shared_->gd_shortcut_ok.erase(items[off + k].id);
      } else if (st == -1 || RetryPolicy::is_retryable_status(st) || st == 403) {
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

int GoogleDriveApi::get_quota(DriveQuota *out) {
  if (!cfg_.team_drive_id.empty()) {
    // Verify Shared Drive accessibility first (drives.get).
    HttpRequest dreq;
    dreq.url = cfg_.api_base_url + "/drives/" + url_encode(cfg_.team_drive_id) +
               "?fields=id,name";
    if (cfg_.use_domain_admin_access) {
      dreq.url += "&useDomainAdminAccess=true";
    }
    dreq.accept_gzip = true;
    HttpResponse dresp;
    int dr = execute(dreq, dresp, false);
    if (dr == 0 && !dresp.ok() && (dresp.status == 403 || dresp.status == 404)) {
      return error_from_response(dreq, dresp);
    }
  }
  HttpRequest req;
  req.url = cfg_.api_base_url + "/about?fields=storageQuota";
  req.accept_gzip = true;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc || !doc["storageQuota"]) return -EPROTO;
  auto q = doc["storageQuota"];
  int64_t limit = json_int(q["limit"], 0);
  int64_t usage = json_int(q["usage"], 0);
  if (limit <= 0) return -ENOTSUP;
  out->total_bytes = static_cast<uint64_t>(limit);
  out->used_bytes = usage > 0 ? static_cast<uint64_t>(usage) : 0;
  out->free_bytes = out->total_bytes > out->used_bytes
                        ? (out->total_bytes - out->used_bytes)
                        : 0;
  out->has_limit = true;
  return 0;
}

int GoogleDriveApi::list_shared_drives(
    std::vector<std::pair<std::string, std::string>> *out) {
  if (!out) return -EINVAL;
  out->clear();
  std::string page_token;
  for (int page = 0; page < 20; page++) {
    HttpRequest req;
    req.url = cfg_.api_base_url + "/drives?pageSize=100";
    if (cfg_.use_domain_admin_access) {
      req.url += "&useDomainAdminAccess=true";
    }
    if (!page_token.empty()) {
      req.url += "&pageToken=" + url_encode(page_token);
    }
    req.accept_gzip = true;
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto drives = doc["drives"];
    for (size_t i = 0; drives && i < drives.num_children(); i++) {
      std::string id = json_str(drives[i]["id"]);
      std::string name = json_str(drives[i]["name"]);
      if (!id.empty()) out->emplace_back(std::move(id), std::move(name));
    }
    page_token = json_str(doc["nextPageToken"]);
    if (page_token.empty()) break;
  }
  return 0;
}

int GoogleDriveApi::set_mtime(const DriveItem &item, struct timespec mtime,
                              DriveItem *out) {
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  if (target_id.empty()) return -ESTALE;
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(target_id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, target_id});
  req.body = "{\"modifiedTime\":\"" + format_rfc3339_utc(mtime.tv_sec) + "\"}";
  return fetch_item(req, out);
}

int GoogleDriveApi::set_mtime_batch(
    const std::vector<std::pair<DriveItem, struct timespec>> &updates,
    std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(updates.size());
  }
  if (updates.empty()) return 0;
  if (updates.size() == 1) {
    DriveItem updated;
    int r = set_mtime(updates[0].first, updates[0].second, &updated);
    if (r == 0 && out) (*out)[0] = std::move(updated);
    return r;
  }
  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (batch_url.empty()) {
    return ICloudDriveApi::set_mtime_batch(updates, out);
  }

  const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
  const std::string qu_param =
      cfg_.quota_user.empty() ? std::string()
                              : ("&quotaUser=" + url_encode(cfg_.quota_user));
  constexpr size_t kGoogleBatchMax = 100;
  int first_err = 0;

  for (size_t off = 0; off < updates.size(); off += kGoogleBatchMax) {
    size_t end = std::min(updates.size(), off + kGoogleBatchMax);
    std::string boundary = random_boundary();
    std::string body;
    for (size_t i = off; i < end; i++) {
      const DriveItem &it = updates[i].first;
      register_item_context(it);
      const std::string &target_id = it.effective_id();
      std::string rk = build_resource_keys_header({it.id, target_id});
      std::string json_body = "{\"modifiedTime\":\"" +
                              format_rfc3339_utc(updates[i].second.tv_sec) +
                              "\"}";
      body += "--" + boundary + "\r\n";
      body += "Content-Type: application/http\r\n";
      body += "Content-ID: <" + std::to_string(i - off) + ">\r\n\r\n";
      body += "PATCH " + api_pfx + "/files/" + url_encode(target_id) +
              "?fields=" + url_encode(fields_) + "&" + kAllDrives + qu_param +
              " HTTP/1.1\r\n";
      body += "Content-Type: application/json; charset=UTF-8\r\n";
      if (!rk.empty()) body += "X-Goog-Drive-Resource-Keys: " + rk + "\r\n";
      body += "Content-Length: " + std::to_string(json_body.size()) +
              "\r\n\r\n";
      body += json_body + "\r\n";
    }
    body += "--" + boundary + "--\r\n";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = true;
    req.url = batch_url;
    req.add_header("Content-Type", "multipart/mixed; boundary=" + boundary);
    req.accept_gzip = true;
    req.batch_cost = static_cast<uint32_t>(end - off);
    req.body = std::move(body);
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        DriveItem updated;
        int sr = set_mtime(updates[i].first, updates[i].second, &updated);
        if (sr == 0 && out) (*out)[i] = std::move(updated);
        else if (sr < 0 && first_err == 0) first_err = sr;
      }
      continue;
    }

    std::vector<GdriveBatchPartResult> parts;
    bool saw_throttle = false;
    parse_gdrive_multipart_batch_response(resp, end - off, &parts,
                                          &saw_throttle);
    if (saw_throttle && pacer_) pacer_->notify_throttle(1000000);

    for (size_t k = 0; k < parts.size(); k++) {
      int st = parts[k].status;
      if (st >= 200 && st < 300) {
        auto doc = parse_json(parts[k].body);
        DriveItem parsed;
        if (doc && parse_item(doc, &parsed)) {
          if (out) (*out)[off + k] = std::move(parsed);
          continue;
        }
      }
      DriveItem updated;
      int sr = set_mtime(updates[off + k].first, updates[off + k].second,
                         &updated);
      if (sr == 0 && out) (*out)[off + k] = std::move(updated);
      else if (sr < 0 && first_err == 0) first_err = sr;
    }
  }
  return first_err;
}

int GoogleDriveApi::get_permissions_batch(const std::vector<DriveItem> &items,
                                          std::vector<std::string> *out) {
  if (out) {
    out->clear();
    out->resize(items.size());
  }
  if (!cfg_.metadata_permissions) return -ENODATA;
  if (items.empty()) return 0;

  std::vector<size_t> missing_idx;
  for (size_t i = 0; i < items.size(); i++) {
    if (!items[i].permissions.empty()) {
      if (out) (*out)[i] = items[i].permissions;
    } else {
      missing_idx.push_back(i);
    }
  }
  if (missing_idx.empty()) return 0;

  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (batch_url.empty()) {
    return ICloudDriveApi::get_permissions_batch(items, out);
  }
  const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
  const std::string qu_param =
      cfg_.quota_user.empty() ? std::string()
                              : ("&quotaUser=" + url_encode(cfg_.quota_user));
  constexpr size_t kGoogleBatchMax = 100;
  int first_err = 0;

  for (size_t off = 0; off < missing_idx.size(); off += kGoogleBatchMax) {
    size_t end = std::min(missing_idx.size(), off + kGoogleBatchMax);
    std::string boundary = random_boundary();
    std::string body;
    for (size_t i = off; i < end; i++) {
      const DriveItem &it = items[missing_idx[i]];
      register_item_context(it);
      const std::string &target_id = it.effective_id();
      std::string rk = build_resource_keys_header({it.id, target_id});
      body += "--" + boundary + "\r\n";
      body += "Content-Type: application/http\r\n";
      body += "Content-ID: <" + std::to_string(i - off) + ">\r\n\r\n";
      body += "GET " + api_pfx + "/files/" + url_encode(target_id) +
              "/permissions?fields=" +
              url_encode("permissions(id,type,role,emailAddress,domain,permissionDetails)") +
              "&" + kAllDrives + qu_param + " HTTP/1.1\r\n";
      if (!rk.empty()) body += "X-Goog-Drive-Resource-Keys: " + rk + "\r\n";
      body += "\r\n";
    }
    body += "--" + boundary + "--\r\n";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = true;
    req.url = batch_url;
    req.add_header("Content-Type", "multipart/mixed; boundary=" + boundary);
    req.accept_gzip = true;
    req.batch_cost = static_cast<uint32_t>(end - off);
    req.body = std::move(body);
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        std::string p;
        int sr = get_item_permissions(items[missing_idx[i]], &p);
        if (sr == 0 && out) (*out)[missing_idx[i]] = std::move(p);
        else if (sr < 0 && sr != -ENODATA && first_err == 0) first_err = sr;
      }
      continue;
    }

    std::vector<GdriveBatchPartResult> parts;
    bool saw_throttle = false;
    parse_gdrive_multipart_batch_response(resp, end - off, &parts,
                                          &saw_throttle);
    if (saw_throttle && pacer_) pacer_->notify_throttle(1000000);

    for (size_t k = 0; k < parts.size(); k++) {
      int st = parts[k].status;
      if (st >= 200 && st < 300) {
        auto doc = parse_json(parts[k].body);
        if (doc && out) {
          (*out)[missing_idx[off + k]] =
              format_gdrive_permissions_array(doc["permissions"]);
        }
      } else if (st == -1 || RetryPolicy::is_retryable_status(st)) {
        std::string p;
        int sr = get_item_permissions(items[missing_idx[off + k]], &p);
        if (sr == 0 && out) (*out)[missing_idx[off + k]] = std::move(p);
        else if (sr < 0 && sr != -ENODATA && first_err == 0) first_err = sr;
      }
    }
  }
  return first_err;
}

int GoogleDriveApi::copy(const DriveItem &src, const std::string &dst_parent_id,
                         std::string_view dst_name, DriveItem *out) {
  register_item_context(src);
  const std::string &copy_id =
      (cfg_.copy_shortcut_content && !src.shortcut_target_id.empty())
          ? src.shortcut_target_id
          : src.id;
  std::string_view effective_name = dst_name;
  if (!src.export_mime.empty()) {
    std::string_view stem;
    if (strip_configured_export_ext(dst_name, &stem)) {
      effective_name = stem;
    }
  }
  std::string remote_name = to_remote_name(effective_name);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = files_url(copy_id) + "/copy?fields=" + url_encode(fields_) + "&" +
            kAllDrives + upload_extra_params();
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {src.id, copy_id, dst_parent_id});
  req.body = "{\"name\":\"" + json_escape(remote_name) + "\",\"parents\":[\"" +
             json_escape(dst_parent_id) + "\"]";
  if (src.mtime.tv_sec > 0) {
    req.body += ",\"modifiedTime\":\"" + format_rfc3339_utc(src.mtime.tv_sec) +
                "\"";
  }
  req.body += "}";
  int r = fetch_item(req, out);
  if (r == 0 && src.mtime.tv_sec > 0 && out->mtime.tv_sec != src.mtime.tv_sec) {
    // Google Drive files.copy can silently ignore modifiedTime in the POST body
    // (rclone #4517); best-effort follow-up PATCH to preserve source mtime.
    DriveItem patched;
    if (set_mtime(*out, src.mtime, &patched) == 0) {
      *out = std::move(patched);
    }
  }
  return r;
}

int GoogleDriveApi::create_public_link(const DriveItem &item,
                                       const ShareLinkOptions &opts,
                                       std::string *url_out,
                                       std::string *perm_id_out) {
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  if (target_id.empty()) return -EINVAL;

  std::string role = opts.role.empty() ? "reader" : opts.role;
  if (role == "view") role = "reader";
  else if (role == "edit") role = "writer";
  std::string ptype = opts.scope.empty() ? "anyone" : opts.scope;
  if (ptype == "anonymous") ptype = "anyone";
  else if (ptype == "organization") ptype = "domain";
  else if (ptype == "users") ptype = "user";

  std::string qparams = "fields=id&" + std::string(kAllDrives);
  if (ptype == "user" && !opts.send_notification) {
    qparams += "&sendNotificationEmail=false";
  }
  if (opts.enforce_expansive_access) {
    qparams += "&enforceExpansiveAccess=true";
  }

  HttpRequest perm_req;
  perm_req.method = HttpMethod::kPost;
  perm_req.url = files_url(target_id) + "/permissions?" + qparams;
  perm_req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(perm_req, {item.id, target_id});
  perm_req.body = "{\"role\":\"" + json_escape(role) + "\",\"type\":\"" +
                  json_escape(ptype) + "\"";
  if ((ptype == "anyone" || ptype == "domain") && !opts.allow_discovery) {
    perm_req.body += ",\"allowFileDiscovery\":false";
  }
  if (!opts.domain.empty()) {
    perm_req.body += ",\"domain\":\"" + json_escape(opts.domain) + "\"";
  }
  if (!opts.email.empty()) {
    perm_req.body += ",\"emailAddress\":\"" + json_escape(opts.email) + "\"";
  }
  if (!opts.expiration_iso.empty()) {
    perm_req.body +=
        ",\"expirationTime\":\"" + json_escape(opts.expiration_iso) + "\"";
  }
  perm_req.body += "}";
  HttpResponse perm_resp;
  int r = execute(perm_req, perm_resp);
  if (r < 0) return r;
  if (!perm_resp.ok()) return error_from_response(perm_req, perm_resp);
  if (perm_id_out) {
    auto pdoc = parse_json(perm_resp.body);
    if (pdoc) *perm_id_out = json_str(pdoc["id"]);
  }

  if (!item.web_url.empty()) {
    *url_out = item.web_url;
    return 0;
  }
  HttpRequest get_req;
  get_req.url = files_url(target_id) + "?fields=webViewLink&" + kAllDrives;
  get_req.accept_gzip = true;
  attach_resource_keys(get_req, {item.id, target_id});
  HttpResponse get_resp;
  r = execute(get_req, get_resp);
  if (r < 0) return r;
  if (!get_resp.ok()) return error_from_response(get_req, get_resp);
  auto doc = parse_json(get_resp.body);
  std::string link = doc ? json_str(doc["webViewLink"]) : std::string();
  if (link.empty()) return -EPROTO;
  *url_out = std::move(link);
  return 0;
}

int GoogleDriveApi::revoke_permission(const DriveItem &item,
                                      const std::string &permission_id) {
  if (permission_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  HttpRequest req;
  req.method = HttpMethod::kDelete;
  req.url = files_url(target_id) + "/permissions/" + url_encode(permission_id) +
            "?" + kAllDrives;
  attach_resource_keys(req, {item.id, target_id});
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::invite_permission(const DriveItem &item,
                                      const std::string &recipient_email,
                                      const std::string &role, bool send_email,
                                      std::string *perm_id_out) {
  if (recipient_email.empty()) return -EINVAL;
  ShareLinkOptions opts;
  opts.scope = "user";
  opts.role = role.empty() ? "reader" : role;
  opts.email = recipient_email;
  opts.send_notification = send_email;
  std::string dummy_url;
  int r = create_public_link(item, opts, &dummy_url, perm_id_out);
  return (r == -EPROTO && perm_id_out && !perm_id_out->empty()) ? 0 : r;
}

int GoogleDriveApi::get_item_permissions(const DriveItem &item,
                                         std::string *permissions_out) {
  if (!cfg_.metadata_permissions) return -ENODATA;
  if (!item.permissions.empty() && !item.has_augmented_permissions) {
    *permissions_out = item.permissions;
    return 0;
  }
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  std::string direct_out;
  std::string all_out;
  std::string page_token;
  for (int page = 0; page < 10; page++) {
    HttpRequest req;
    req.url =
        files_url(target_id) +
        "/permissions?fields=nextPageToken,permissions(id,type,role,"
        "emailAddress,domain,permissionDetails)&" +
        kAllDrives;
    if (!page_token.empty()) {
      req.url += "&pageToken=" + url_encode(page_token);
    }
    req.accept_gzip = true;
    attach_resource_keys(req, {item.id, target_id});
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    auto perms = doc ? doc["permissions"] : JsonNode();
    for (size_t i = 0; perms && i < perms.num_children(); i++) {
      auto p = perms[i];
      std::string pid = json_str(p["id"]);
      std::string ptype = json_str(p["type"]);
      std::string prole = json_str(p["role"]);
      if (pid.empty() && ptype.empty() && prole.empty()) continue;
      bool inherited = false;
      auto details = p["permissionDetails"];
      for (size_t d = 0; details && d < details.num_children(); d++) {
        if (json_bool(details[d]["inherited"], false)) {
          inherited = true;
          break;
        }
      }
      std::string entry = pid + ":" + ptype + ":" + prole;
      std::string email = json_str(p["emailAddress"]);
      std::string domain = json_str(p["domain"]);
      if (!email.empty()) entry += ":" + email;
      else if (!domain.empty()) entry += ":" + domain;
      if (!all_out.empty()) all_out += ',';
      all_out += entry;
      if (!inherited) {
        if (!direct_out.empty()) direct_out += ',';
        direct_out += entry;
      }
    }
    page_token = doc ? json_str(doc["nextPageToken"]) : std::string();
    if (page_token.empty()) break;
  }
  const std::string &chosen = !direct_out.empty() ? direct_out : all_out;
  if (chosen.empty()) return -ENODATA;
  *permissions_out = chosen;
  return 0;
}

int GoogleDriveApi::list_versions(const DriveItem &item,
                                  std::vector<DriveFileVersion> *out) {
  if (!out) return -EINVAL;
  out->clear();
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  std::string page_token;
  for (int page = 0; page < 10; page++) {
    HttpRequest req;
    req.url = files_url(target_id) +
              "/revisions?fields=nextPageToken,revisions(id,modifiedTime,size,"
              "keepForever,mimeType,md5Checksum)";
    if (!page_token.empty()) {
      req.url += "&pageToken=" + url_encode(page_token);
    }
    req.accept_gzip = true;
    attach_resource_keys(req, {item.id, target_id});
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto revs = doc["revisions"];
    for (size_t i = 0; revs && i < revs.num_children(); i++) {
      auto rv = revs[i];
      DriveFileVersion v;
      v.id = json_str(rv["id"]);
      if (v.id.empty()) continue;
      v.size = static_cast<uint64_t>(json_int(rv["size"], 0));
      parse_rfc3339(json_str(rv["modifiedTime"]), &v.mtime);
      v.keep_forever = json_bool(rv["keepForever"], false);
      v.mime_type = json_str(rv["mimeType"]);
      v.content_hash = json_str(rv["md5Checksum"]);
      out->push_back(std::move(v));
    }
    page_token = json_str(doc["nextPageToken"]);
    if (page_token.empty()) break;
  }
  return 0;
}

int GoogleDriveApi::restore_version(const DriveItem &item,
                                    const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  StringResponseSink sink(kMaxExportLinkBytes);
  HttpRequest req;
  req.url = files_url(target_id) + "/revisions/" + url_encode(version_id) +
            "?alt=media";
  if (cfg_.acknowledge_abuse) req.url += "&acknowledgeAbuse=true";
  attach_resource_keys(req, {item.id, target_id});
  req.sink = &sink;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);

  std::string &bytes = sink.data();

  struct iovec iov {
    const_cast<char *>(bytes.data()), bytes.size()
  };
  IovecUploadSource src(&iov, bytes.empty() ? 0 : 1);
  DriveItem updated;
  return upload_replace(item, &src, &updated);
}

int GoogleDriveApi::delete_version(const DriveItem &item,
                                   const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  HttpRequest req;
  req.method = HttpMethod::kDelete;
  req.url = files_url(target_id) + "/revisions/" + url_encode(version_id);
  attach_resource_keys(req, {item.id, target_id});
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::update_version_keep_forever(const DriveItem &item,
                                                const std::string &version_id,
                                                bool keep_forever) {
  if (version_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(target_id) + "/revisions/" + url_encode(version_id);
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, target_id});
  req.body = std::string("{\"keepForever\":") +
             (keep_forever ? "true}" : "false}");
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::update_permission(const DriveItem &item,
                                      const std::string &permission_id,
                                      const std::string &role,
                                      const std::string &expiration_iso) {
  if (permission_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  std::string body = "{";
  bool first = true;
  if (!role.empty()) {
    std::string rval = role;
    if (rval == "view") rval = "reader";
    else if (rval == "edit") rval = "writer";
    body += "\"role\":\"" + json_escape(rval) + "\"";
    first = false;
  }
  if (!expiration_iso.empty()) {
    if (!first) body += ',';
    body += "\"expirationTime\":\"" + json_escape(expiration_iso) + "\"";
    first = false;
  }
  body += "}";
  if (first) return 0;

  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(target_id) + "/permissions/" + url_encode(permission_id) +
            "?" + kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, target_id});
  req.body = std::move(body);
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::modify_labels(const DriveItem &item,
                                  const std::string &label_id,
                                  bool remove_label) {
  if (label_id.empty()) return -EINVAL;
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = files_url(target_id) + "/modifyLabels";
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, target_id});
  req.body = "{\"labelModifications\":[{\"labelId\":\"" +
             json_escape(label_id) + "\",\"removeLabel\":" +
             (remove_label ? "true" : "false") + "}]}";
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::search_items(const std::string &query,
                                 std::vector<DriveItem> *out) {
  if (!out) return -EINVAL;
  out->clear();
  std::string q =
      "name contains '" + gdrive_query_escape(query) + "' and trashed = false";
  HttpRequest req;
  req.url = files_url() + "?q=" + url_encode(q) + "&fields=" +
            url_encode(std::string("files(") + fields_ + ")") +
            "&pageSize=" + std::to_string(default_page_size()) +
            list_drive_params();
  req.accept_gzip = true;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  auto files = doc["files"];
  for (size_t i = 0; files && i < files.num_children(); i++) {
    DriveItem it;
    if (parse_item(files[i], &it)) out->push_back(std::move(it));
  }
  return 0;
}

int GoogleDriveApi::update_metadata(const DriveItem &item,
                                    const DriveMetadataPatch &patch,
                                    DriveItem *out) {
  register_item_context(item);
  const std::string &target_id = item.effective_id();
  std::string body = "{";
  bool first = true;
  auto add_comma = [&]() {
    if (!first) body += ',';
    first = false;
  };
  if (patch.has_description) {
    add_comma();
    body += "\"description\":\"" + json_escape(patch.description) + "\"";
  }
  if (patch.has_starred) {
    add_comma();
    body += std::string("\"starred\":") + (patch.starred ? "true" : "false");
  }
  if (patch.has_folder_color) {
    add_comma();
    body += "\"folderColorRgb\":\"" + json_escape(patch.folder_color_rgb) + "\"";
  }
  if (patch.has_copy_requires_writer && !item.is_dir) {
    add_comma();
    body += std::string("\"copyRequiresWriterPermission\":") +
            (patch.copy_requires_writer ? "true" : "false");
  }
  if (patch.has_writers_can_share) {
    add_comma();
    body += std::string("\"writersCanShare\":") +
            (patch.writers_can_share ? "true" : "false");
  }
  if (!patch.properties.empty() || !patch.delete_properties.empty()) {
    add_comma();
    body += "\"properties\":{";
    bool pf = true;
    for (const auto &[k, v] : patch.properties) {
      if (!pf) body += ',';
      pf = false;
      body += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
    }
    for (const auto &k : patch.delete_properties) {
      if (!pf) body += ',';
      pf = false;
      body += "\"" + json_escape(k) + "\":null";
    }
    body += "}";
  }
  if (!patch.app_properties.empty() || !patch.delete_app_properties.empty()) {
    add_comma();
    body += "\"appProperties\":{";
    bool pf = true;
    for (const auto &[k, v] : patch.app_properties) {
      if (!pf) body += ',';
      pf = false;
      body += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
    }
    for (const auto &k : patch.delete_app_properties) {
      if (!pf) body += ',';
      pf = false;
      body += "\"" + json_escape(k) + "\":null";
    }
    body += "}";
  }
  if (patch.has_content_restriction) {
    add_comma();
    body += "\"contentRestrictions\":[{\"readOnly\":";
    body += patch.content_restriction_read_only ? "true" : "false";
    if (!patch.content_restriction_reason.empty()) {
      body += ",\"reason\":\"" + json_escape(patch.content_restriction_reason) +
              "\"";
    }
    body += "}]";
  }
  body += "}";
  if (first) return 0;

  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(target_id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, target_id});
  req.body = std::move(body);
  DriveItem updated;
  int r = fetch_item(req, &updated);
  if (r == 0 && out) *out = std::move(updated);
  return r;
}

int GoogleDriveApi::empty_trash() {
  HttpRequest req;
  req.method = HttpMethod::kDelete;
  req.url = files_url() + "/trash?" + kAllDrives;
  if (!cfg_.team_drive_id.empty()) {
    req.url += "&driveId=" + url_encode(cfg_.team_drive_id);
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  return 0;
}

int GoogleDriveApi::untrash_item(const std::string &item_id, DriveItem *out) {
  if (item_id.empty()) return -EINVAL;
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(item_id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item_id});
  req.body = "{\"trashed\":false}";
  DriveItem restored;
  int r = fetch_item(req, &restored);
  if (r == 0 && out) *out = std::move(restored);
  return r;
}

int GoogleDriveApi::list_orphans(std::vector<DriveItem> *out) {
  if (!out) return -EINVAL;
  out->clear();
  const uint64_t now = gd_steady_now_us();
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    if (provider_shared_->gd_orphans_expire_us > now) {
      *out = provider_shared_->gd_orphans_cache;
      return 0;
    }
  }
  static constexpr const char kOrphanFields[] =
      "nextPageToken,files(id,name,mimeType,size,modifiedTime,version,"
      "md5Checksum,parents,resourceKey,capabilities(canEdit))";
  std::string page_token;
  const std::string q = cfg_.team_drive_id.empty()
                            ? "'me' in owners and trashed = false"
                            : "trashed = false";
  for (int page = 0; page < 100; page++) {
    HttpRequest req;
    req.url = files_url() + "?q=" + url_encode(q) + "&fields=" +
              url_encode(kOrphanFields) +
              "&pageSize=" + std::to_string(default_page_size()) +
              list_drive_params();
    if (!page_token.empty()) {
      req.url += "&pageToken=" + url_encode(page_token);
    }
    req.accept_gzip = true;
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto files = doc["files"];
    for (size_t i = 0; files && i < files.num_children(); i++) {
      DriveItem item;
      if (parse_item(files[i], &item) && item.all_parents.empty() &&
          item.parent_id.empty()) {
        out->push_back(std::move(item));
      }
    }
    page_token = json_str(doc["nextPageToken"]);
    if (page_token.empty()) break;
  }
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    provider_shared_->gd_orphans_cache = *out;
    provider_shared_->gd_orphans_expire_us = gd_steady_now_us() + 30ULL * 1000 * 1000;
  }
  return 0;
}

int GoogleDriveApi::init_change_token(std::string *token) {
  HttpRequest req;
  req.url = cfg_.api_base_url + "/changes/startPageToken?" + kAllDrives;
  if (!cfg_.team_drive_id.empty()) {
    req.url += "&driveId=" + url_encode(cfg_.team_drive_id);
  }
  req.accept_gzip = true;
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  std::string tok = json_str(doc["startPageToken"]);
  if (tok.empty()) return -EPROTO;
  *token = std::move(tok);
  return 0;
}

int GoogleDriveApi::poll_changes(const std::string &token,
                                 ChangeFeedResult *out) {
  out->next_token.clear();
  out->reset = false;
  out->changes.clear();
  if (token.empty()) {
    return init_change_token(&out->next_token);
  }

  const std::string change_fields =
      "nextPageToken,newStartPageToken,changes(fileId,removed,file(" +
      fields_ + "))";
  std::string cur = token;
  constexpr int kMaxPages = 50;
  for (int page = 0; page < kMaxPages; page++) {
    HttpRequest req;
    req.url = cfg_.api_base_url + "/changes?pageToken=" + url_encode(cur) +
              "&" + kAllDrives +
              "&includeItemsFromAllDrives=true&includeCorpusRemovals=true"
              "&pageSize=" +
              std::to_string(default_page_size()) +
              "&fields=" + url_encode(change_fields) + label_query_param();
    if (cfg_.use_app_data_folder) {
      req.url += "&spaces=appDataFolder";
    } else if (!cfg_.team_drive_id.empty()) {
      req.url += "&driveId=" + url_encode(cfg_.team_drive_id);
    } else if (!cfg_.shared_with_me && cfg_.root_folder_id.empty()) {
      req.url += "&restrictToMyDrive=true";
    }
    req.accept_gzip = true;
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (resp.status == 400 || resp.status == 410) {
      LOG_WARN("gdrive changes pageToken invalid (HTTP `); resetting cache",
               resp.status);
      out->reset = true;
      out->changes.clear();
      return init_change_token(&out->next_token);
    }
    if (!resp.ok()) return error_from_response(req, resp);

    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto changes = doc["changes"];
    if (changes) {
      for (size_t i = 0; i < changes.num_children(); i++) {
        auto c = changes[i];
        std::string fid = json_str(c["fileId"]);
        bool removed = json_bool(c["removed"], false);
        auto f = c["file"];
        if (!fid.empty()) {
          std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
          provider_shared_->gd_shortcut_ok.erase(fid);
          erase_gd_export_cache_locked(provider_shared_.get(), fid);
        }
        const bool is_trashed = f && json_bool(f["trashed"], false);
        const bool is_deleted =
            removed || !f || (cfg_.trashed_only ? !is_trashed : is_trashed);
        if (is_deleted) {
          if (!fid.empty()) {
            DriveChange ch;
            ch.item_id = fid;
            if (f && f["parents"] && f["parents"].num_children() > 0) {
              ch.parent_id = json_str(f["parents"][(size_t)0]);
            }
            ch.deleted = true;
            out->changes.push_back(std::move(ch));
            if (f && f["parents"] && f["parents"].num_children() > 1) {
              for (size_t p = 1; p < f["parents"].num_children(); p++) {
                DriveChange extra;
                extra.item_id = fid;
                extra.parent_id = json_str(f["parents"][p]);
                extra.deleted = true;
                out->changes.push_back(std::move(extra));
              }
            }
          }
          continue;
        }
        DriveItem item;
        if (parse_item(f, &item)) {
          std::vector<std::string> extra_parents = item.all_parents;
          DriveChange ch;
          ch.item_id = item.id;
          ch.parent_id = item.parent_id;
          ch.has_item = true;
          ch.item = item;
          out->changes.push_back(std::move(ch));
          for (size_t p = 1; p < extra_parents.size(); p++) {
            if (extra_parents[p] == item.parent_id) continue;
            DriveChange extra;
            extra.item_id = item.id;
            extra.parent_id = extra_parents[p];
            extra.has_item = true;
            extra.item = item;
            extra.item.parent_id = extra_parents[p];
            out->changes.push_back(std::move(extra));
          }
        }
      }
    }

    std::string new_start = json_str(doc["newStartPageToken"]);
    if (!new_start.empty()) {
      out->next_token = std::move(new_start);
      return 0;
    }
    std::string next = json_str(doc["nextPageToken"]);
    if (next.empty()) {
      out->next_token = cur;
      return 0;
    }
    cur = std::move(next);
  }
  out->next_token = std::move(cur);
  return 0;
}

int GoogleDriveApi::fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                                   std::string *change_token_out) {
  if (!id_cache || root.id.empty() || cfg_.trashed_only || cfg_.starred_only) {
    return -ENOTSUP;
  }
  register_item_context(root);

  // Capture startPageToken BEFORE tree walk so concurrent remote mutations
  // during BFS are replayed by the very next delta poll (zero missed changes).
  std::string captured_token;
  if (change_token_out != nullptr) {
    init_change_token(&captured_token);
  }

  const size_t max_dirs =
      cfg_.fast_list_max_dirs > 0
          ? static_cast<size_t>(cfg_.fast_list_max_dirs)
          : kFastListMaxDirs;
  const size_t max_items =
      cfg_.fast_list_max_items > 0
          ? static_cast<size_t>(cfg_.fast_list_max_items)
          : kFastListMaxItems;

  id_cache->put("/", root);

  constexpr size_t kMaxFastListPages = 500;
  // Flat single-query fast_list (rclone ListR / plexdrive style) when
  // fast_list_flat=true on a full Shared Drive or full My Drive mount.
  const bool use_flat_list =
      cfg_.fast_list_flat && cfg_.root_folder_id.empty() &&
      !cfg_.shared_with_me && !cfg_.trashed_only && !cfg_.use_app_data_folder;
  if (use_flat_list) {
    std::string q = "trashed = false";
    if (cfg_.auth_owner_only && cfg_.team_drive_id.empty()) {
      q += " and (mimeType = 'application/vnd.google-apps.folder' or 'me' in owners)";
    }
    std::string page_token;
    std::vector<DriveItem> all_items;
    bool incomplete = false;
    bool exceeded_cap = false;
    size_t pages = 0;
    do {
      if (pages >= kMaxFastListPages) {
        exceeded_cap = true;
        break;
      }
      pages++;
      HttpRequest req;
      req.url = files_url() + "?q=" + url_encode(q) + "&fields=" +
                url_encode(std::string("nextPageToken,incompleteSearch,files(") +
                           fields_ + ")") +
                "&pageSize=" + std::to_string(default_page_size()) +
                list_drive_params();
      if (cfg_.team_drive_id.empty()) {
        req.url += "&corpora=user";
      }
      if (!page_token.empty()) {
        req.url += "&pageToken=" + url_encode(page_token);
      }
      req.accept_gzip = true;
      HttpResponse resp;
      int r = execute(req, resp);
      if (r < 0) return r;
      if (!resp.ok()) return error_from_response(req, resp);
      auto doc = parse_json(resp.body);
      if (!doc) return -EPROTO;
      if (json_bool(doc["incompleteSearch"], false)) incomplete = true;
      auto files = doc["files"];
      for (size_t i = 0; files && i < files.num_children(); i++) {
        DriveItem item;
        if (parse_item(files[i], &item)) {
          all_items.push_back(std::move(item));
        }
      }
      if (all_items.size() >= max_items) {
        exceeded_cap = true;
        break;
      }
      page_token = json_str(doc["nextPageToken"]);
    } while (!page_token.empty());

    hydrate_shortcuts_batch(&all_items);
    std::unordered_map<std::string, std::vector<DriveItem>> by_parent;
    for (auto &it : all_items) {
      if (!it.all_parents.empty()) {
        for (const auto &pid : it.all_parents) {
          DriveItem copy = it;
          copy.parent_id = pid;
          by_parent[pid].push_back(std::move(copy));
        }
      } else if (!it.parent_id.empty()) {
        by_parent[it.parent_id].push_back(std::move(it));
      }
    }

    std::queue<std::pair<std::string, std::string>> fq;
    std::unordered_set<std::string> fvis;
    fq.push({root.id, "/"});
    fvis.insert(root.id);
    size_t fdirs = 0;
    size_t fitems = 0;
    while (!fq.empty() && fdirs < max_dirs) {
      auto [dir_id, dir_path] = std::move(fq.front());
      fq.pop();
      auto pit = by_parent.find(dir_id);
      std::vector<DriveItem> children;
      if (pit != by_parent.end()) {
        children = std::move(pit->second);
      }
      disambiguate_duplicate_names(children);
      if (!incomplete && !exceeded_cap) {
        id_cache->sync_dir_children(dir_path, children);
      } else {
        for (const auto &ch : children) {
          if (is_valid_posix_name(ch.name)) {
            id_cache->put(join_path(dir_path, ch.name), ch);
          }
        }
      }
      fdirs++;
      fitems += children.size();
      for (const auto &ch : children) {
        if (ch.is_dir && ch.shortcut_target_id.empty() &&
            fvis.insert(ch.id).second) {
          fq.push({ch.id, join_path(dir_path, ch.name)});
        }
      }
    }
    if (change_token_out && !captured_token.empty()) {
      *change_token_out = std::move(captured_token);
    }
    LOG_INFO("gdrive flat fast_list hydrated ` dirs, ` entries", fdirs, fitems);
    return 0;
  }

  std::queue<std::pair<std::string, std::string>> q;
  std::unordered_set<std::string> visited;
  visited.insert(root.id);
  size_t dirs_loaded = 0;
  size_t items_loaded = 0;

  if (cfg_.shared_with_me) {
    std::vector<DriveItem> swm_root_children;
    std::string ptok;
    size_t swm_pages = 0;
    bool swm_capped = false;
    do {
      if (swm_pages >= kMaxFastListPages ||
          swm_root_children.size() >= max_items) {
        swm_capped = true;
        break;
      }
      swm_pages++;
      int lr = list_children(kSharedWithMeRootId, &swm_root_children, &ptok,
                             default_page_size());
      if (lr < 0) return lr;
    } while (!ptok.empty());
    disambiguate_duplicate_names(swm_root_children);
    if (!last_list_incomplete_ && !swm_capped) {
      id_cache->sync_dir_children("/", swm_root_children);
    } else {
      for (const auto &ch : swm_root_children) {
        if (is_valid_posix_name(ch.name)) {
          id_cache->put(join_path("/", ch.name), ch);
        }
      }
    }
    dirs_loaded++;
    items_loaded += swm_root_children.size();
    for (const auto &ch : swm_root_children) {
      if (ch.is_dir && ch.shortcut_target_id.empty() &&
          visited.insert(ch.id).second) {
        q.push({ch.id, join_path("/", ch.name)});
      }
    }
  } else {
    q.push({root.id, "/"});
  }

  struct BatchWork {
    std::vector<std::pair<std::string, std::string>> dirs;
    std::vector<std::vector<DriveItem>> grouped;
    size_t total_items = 0;
    bool incomplete = false;
    int err = 0;
  };

  // M8: Shared item & per-batch page hard caps across concurrent run_batch
  // coroutines so giant directories cannot OOM small-RAM VPS hosts.
  std::atomic<size_t> budget_items{items_loaded};
  auto run_batch = [&](BatchWork *bw) {
    bw->grouped.assign(bw->dirs.size(), {});
    bw->total_items = 0;
    bw->incomplete = false;
    bw->err = 0;
    if (bw->dirs.empty()) return;

    std::unordered_map<std::string, size_t> id_to_idx;
    std::vector<std::string> parent_ids;
    parent_ids.reserve(bw->dirs.size());
    std::string query = "(";
    for (size_t i = 0; i < bw->dirs.size(); i++) {
      id_to_idx[bw->dirs[i].first] = i;
      parent_ids.push_back(bw->dirs[i].first);
      if (i > 0) query += " or ";
      query += "'" + gdrive_query_escape(bw->dirs[i].first) + "' in parents";
    }
    query += ") and trashed = false";
    if (cfg_.auth_owner_only && cfg_.team_drive_id.empty()) {
      query +=
          " and (mimeType = 'application/vnd.google-apps.folder' or 'me' in owners)";
    }

    std::string page_token;
    size_t batch_pages = 0;
    do {
      if (batch_pages >= kMaxFastListPages ||
          budget_items.load(std::memory_order_relaxed) >= max_items) {
        bw->incomplete = true;
        break;
      }
      batch_pages++;
      HttpRequest req;
      req.url = files_url() + "?q=" + url_encode(query) + "&fields=" +
                url_encode(std::string("nextPageToken,incompleteSearch,files(") +
                           fields_ + ")") +
                "&pageSize=" + std::to_string(default_page_size()) +
                list_drive_params();
      if (!page_token.empty()) {
        req.url += "&pageToken=" + url_encode(page_token);
      }
      req.accept_gzip = true;
      attach_resource_keys(req, parent_ids);

      HttpResponse resp;
      int r = execute(req, resp);
      if (r < 0) {
        bw->err = r;
        return;
      }
      if (!resp.ok()) {
        bw->err = error_from_response(req, resp);
        return;
      }
      auto doc = parse_json(resp.body);
      if (!doc) {
        bw->err = -EPROTO;
        return;
      }
      if (json_bool(doc["incompleteSearch"], false)) {
        bw->incomplete = true;
        LOG_WARN("gdrive fast_list returned incompleteSearch=true for `-parent batch",
                 bw->dirs.size());
      }

      auto files = doc["files"];
      size_t page_added = 0;
      for (size_t i = 0; files && i < files.num_children(); i++) {
        DriveItem item;
        if (!parse_item(files[i], &item)) continue;
        auto parents = files[i]["parents"];
        bool matched = false;
        for (size_t p = 0; parents && p < parents.num_children(); p++) {
          std::string pid = json_str(parents[p]);
          auto mit = id_to_idx.find(pid);
          if (mit != id_to_idx.end()) {
            DriveItem copy = item;
            copy.parent_id = pid;
            bw->grouped[mit->second].push_back(std::move(copy));
            bw->total_items++;
            page_added++;
            matched = true;
          }
        }
        if (!matched && !item.parent_id.empty()) {
          auto mit = id_to_idx.find(item.parent_id);
          if (mit != id_to_idx.end()) {
            bw->grouped[mit->second].push_back(std::move(item));
            bw->total_items++;
            page_added++;
          }
        }
      }
      if (budget_items.fetch_add(page_added, std::memory_order_relaxed) +
              page_added >=
          max_items) {
        page_token = json_str(doc["nextPageToken"]);
        if (!page_token.empty()) {
          bw->incomplete = true;
        }
        break;
      }
      page_token = json_str(doc["nextPageToken"]);
    } while (!page_token.empty());
  };

  auto run_wave = [&](std::vector<BatchWork> &wave) {
    if (wave.size() <= 1 || photon::CURRENT == nullptr) {
      for (auto &bw : wave) run_batch(&bw);
      return;
    }
    std::vector<photon::join_handle *> handles;
    handles.reserve(wave.size());
    for (auto &bw : wave) {
      auto *h = photon::thread_enable_join(
          photon::thread_create11([&run_batch, &bw]() { run_batch(&bw); }));
      handles.push_back(h);
    }
    for (auto *h : handles) {
      photon::thread_join(h);
    }
  };

  size_t grouping = kFastListParentsPerBatch;

  while (!q.empty() && dirs_loaded < max_dirs && items_loaded < max_items) {
    const size_t max_batches =
        (photon::CURRENT != nullptr) ? kFastListMaxConcurrency : 1;
    std::vector<BatchWork> wave;
    size_t queued_dirs = 0;
    while (!q.empty() && wave.size() < max_batches &&
           dirs_loaded + queued_dirs < max_dirs) {
      BatchWork bw;
      while (!q.empty() && bw.dirs.size() < grouping &&
             dirs_loaded + queued_dirs < max_dirs) {
        bw.dirs.push_back(std::move(q.front()));
        q.pop();
        queued_dirs++;
      }
      if (!bw.dirs.empty()) wave.push_back(std::move(bw));
    }
    if (wave.empty()) break;

    run_wave(wave);

    for (auto &bw : wave) {
      if (bw.err < 0) return bw.err;

      // Google Drive bug #149522397 (rclone #3114/#4289): multi-parent OR
      // queries can spuriously return 0 items. Retry those directories
      // individually; if any retry returns items, shrink grouping to 1.
      if (cfg_.fast_list_bug_fix && bw.dirs.size() > 1 &&
          bw.total_items == 0) {
        LOG_WARN("gdrive fast_list `-parent batch returned 0 items; retrying individually (FastListBugFix)",
                 bw.dirs.size());
        bool bug_confirmed = false;
        size_t pos = 0;
        while (pos < bw.dirs.size()) {
          size_t step = std::min<size_t>(
              bw.dirs.size() - pos,
              photon::CURRENT != nullptr ? kFastListMaxConcurrency : 1);
          std::vector<BatchWork> retries(step);
          for (size_t k = 0; k < step; k++) {
            retries[k].dirs.push_back(bw.dirs[pos + k]);
          }
          run_wave(retries);
          for (size_t k = 0; k < step; k++) {
            if (retries[k].err < 0) return retries[k].err;
            if (retries[k].incomplete) bw.incomplete = true;
            if (retries[k].total_items > 0) bug_confirmed = true;
            bw.grouped[pos + k] = std::move(retries[k].grouped[0]);
            bw.total_items += retries[k].total_items;
          }
          pos += step;
        }
        if (bug_confirmed && grouping != 1) {
          LOG_WARN("gdrive FastListBugFix confirmed empty-batch bug; shrinking parent grouping from ` to 1",
                   grouping);
          grouping = 1;
        }
      }

      // Wave-level shortcut batch hydration: aggregate shortcuts across all
      // directories in this batch so even 1-shortcut directories coalesce into
      // a single /batch/drive/v3 call instead of serial per-shortcut GETs.
      std::vector<DriveItem> wave_shortcuts;
      for (size_t i = 0; i < bw.dirs.size(); i++) {
        for (const auto &ch : bw.grouped[i]) {
          if (!ch.shortcut_target_id.empty()) {
            wave_shortcuts.push_back(ch);
          }
        }
      }
      if (!wave_shortcuts.empty()) {
        std::unordered_map<std::string, DriveItem> hydrated_by_id;
        hydrate_shortcuts_batch(&wave_shortcuts);
        for (auto &sc : wave_shortcuts) {
          hydrated_by_id[sc.id] = std::move(sc);
        }
        for (size_t i = 0; i < bw.dirs.size(); i++) {
          auto &children = bw.grouped[i];
          std::vector<DriveItem> kept;
          kept.reserve(children.size());
          for (auto &ch : children) {
            if (ch.shortcut_target_id.empty()) {
              kept.push_back(std::move(ch));
            } else {
              auto hit = hydrated_by_id.find(ch.id);
              if (hit != hydrated_by_id.end()) {
                kept.push_back(hit->second);
              }
            }
          }
          children = std::move(kept);
        }
      }

      for (size_t i = 0; i < bw.dirs.size(); i++) {
        auto &children = bw.grouped[i];
        disambiguate_duplicate_names(children);
        if (!bw.incomplete) {
          id_cache->sync_dir_children(bw.dirs[i].second, children);
        } else {
          for (const auto &ch : children) {
            if (is_valid_posix_name(ch.name)) {
              id_cache->put(join_path(bw.dirs[i].second, ch.name), ch);
            }
          }
        }
        dirs_loaded++;
        items_loaded += children.size();
        for (const auto &ch : children) {
          if (ch.is_dir && ch.shortcut_target_id.empty() &&
              visited.insert(ch.id).second) {
            q.push({ch.id, join_path(bw.dirs[i].second, ch.name)});
          }
        }
      }
    }
  }

  if (change_token_out && !captured_token.empty()) {
    *change_token_out = std::move(captured_token);
  }
  LOG_INFO("gdrive fast_list hydrated ` dirs, ` entries", dirs_loaded,
           items_loaded);
  return 0;
}

class GoogleDriveStreamingUpload final : public StreamingUploadHandle {
 public:
  GoogleDriveStreamingUpload(GoogleDriveApi *api, std::string session_url,
                             std::string name, uint64_t known_total_size,
                             uint64_t chunk_size, bool is_import = false)
      : api_(api),
        session_url_(std::move(session_url)),
        name_(std::move(name)),
        known_total_size_(known_total_size),
        chunk_size_(chunk_size),
        is_import_(is_import) {}

  ~GoogleDriveStreamingUpload() override {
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
    if (len > 0 && md5_.ok()) md5_.update(data, len);

    const uint64_t chunk_start = offset_;
    const uint64_t chunk_end = chunk_start + len;
    const uint64_t total_for_header =
        is_final ? chunk_end : known_total_size_;

    struct iovec iov {
      const_cast<void *>(data), len
    };
    IovecUploadSource src(&iov, len > 0 ? 1 : 0);

    uint64_t cur = chunk_start;
    int recoveries = 0;
    while (true) {
      HttpRequest req;
      req.method = HttpMethod::kPut;
      req.url = session_url_;
      req.follow_redirects = false;
      req.allow_sa_rotation = false;

      if (cur >= chunk_end) {
        if (!is_final) {
          offset_ = chunk_end;
          return 0;
        }
        req.send_empty_body = true;
        req.add_header("Content-Range",
                       "bytes */" + std::to_string(chunk_end));
      } else {
        uint64_t sub_off = cur - chunk_start;
        uint64_t sub_len = chunk_end - cur;
        req.body_source = &src;
        req.body_offset = sub_off;
        req.body_size = sub_len;
        std::string total_str =
            total_for_header > 0 ? std::to_string(total_for_header) : "*";
        req.add_header("Content-Range",
                       "bytes " + std::to_string(cur) + "-" +
                           std::to_string(cur + sub_len - 1) + "/" + total_str);
      }

      HttpResponse resp;
      int r = api_->execute(req, resp, false);
      if (r == 0 && api_->should_abort_retry(req, resp)) {
        return api_->error_from_response(req, resp);
      }
      bool transient = r < 0 || (r == 0 && api_->is_retryable(resp));
      if (!transient) {
        if (resp.status == 308) {
          std::string_view range_hdr = resp.header("Range");
          uint64_t committed = parse_committed_range(range_hdr);
          if (committed >= chunk_end && !range_hdr.empty()) {
            cur = chunk_end;
            if (!is_final) {
              offset_ = chunk_end;
              return 0;
            }
            // Final chunk bytes committed, send empty finalize query next.
            recoveries = 0;
            continue;
          }
          if (committed < chunk_start) {
            LOG_ERROR("gdrive streaming chunk offset regressed: ` < `",
                      committed, chunk_start);
            return -EIO;
          }
          if (range_hdr.empty() || committed <= cur) {
            if (++recoveries > kMaxChunkRecoveries) {
              LOG_ERROR("gdrive streaming upload stalled on 308 at offset ` (Range='`')",
                        cur, range_hdr);
              return -EIO;
            }
            sleep_us(api_->retry_.delay_us(recoveries,
                                           resp.header("Retry-After")));
            continue;
          }
          cur = committed;
          recoveries = 0;
          continue;
        }
        if (resp.ok()) {
          auto doc = parse_json(resp.body);
          if (!doc || !api_->parse_item(doc, out, is_import_)) return -EPROTO;
          offset_ = chunk_end;
          finished_ = true;
          const bool check_md5 =
              !is_import_ && !api_->cfg_.skip_hash_check &&
              api_->cfg_.hash_type != "none" &&
              (api_->cfg_.hash_type.empty() || api_->cfg_.hash_type == "auto" ||
               api_->cfg_.hash_type == "md5");
          if (check_md5 && !out->skip_checksum &&
              is_hex_md5(out->content_hash) && md5_.ok()) {
            std::string local_md5 = md5_.final_hex();
            if (!local_md5.empty() &&
                !ascii_equals_ignore_case(local_md5, out->content_hash)) {
              const std::string remote_hash = out->content_hash;
              LOG_ERROR(
                  "gdrive streaming MD5 mismatch for `: local `, remote `",
                  name_, local_md5, remote_hash);
              return -EIO;
            }
          }
          return 0;
        }
        if (resp.status == 404 || resp.status == 410) {
          LOG_WARN("gdrive streaming upload session expired (HTTP `) for `",
                   resp.status, name_);
          return -EIO;
        }
        return api_->error_from_response(req, resp);
      }

      if (++recoveries > kMaxChunkRecoveries) {
        LOG_ERROR("gdrive streaming upload gave up after ` recoveries",
                  recoveries - 1);
        return r < 0 ? r : api_->error_from_response(req, resp);
      }
      sleep_us(api_->retry_.delay_us(
          recoveries, r == 0 ? resp.header("Retry-After") : std::string_view()));

      HttpRequest qreq;
      qreq.method = HttpMethod::kPut;
      qreq.url = session_url_;
      qreq.follow_redirects = false;
      qreq.allow_sa_rotation = false;
      qreq.send_empty_body = true;
      qreq.add_header("Content-Range",
                      "bytes */" + (total_for_header > 0
                                        ? std::to_string(total_for_header)
                                        : std::string("*")));
      HttpResponse qresp;
      int qr = api_->execute(qreq, qresp, false);
      if (qr == 0 && qresp.ok()) {
        auto doc = parse_json(qresp.body);
        if (!doc || !api_->parse_item(doc, out, is_import_)) return -EPROTO;
        offset_ = chunk_end;
        finished_ = true;
        const bool check_md5 =
            !is_import_ && !api_->cfg_.skip_hash_check &&
            api_->cfg_.hash_type != "none" &&
            (api_->cfg_.hash_type.empty() || api_->cfg_.hash_type == "auto" ||
             api_->cfg_.hash_type == "md5");
        if (check_md5 && !out->skip_checksum &&
            is_hex_md5(out->content_hash) && md5_.ok()) {
          std::string local_md5 = md5_.final_hex();
          if (!local_md5.empty() &&
              !ascii_equals_ignore_case(local_md5, out->content_hash)) {
            const std::string remote_hash = out->content_hash;
            LOG_ERROR(
                "gdrive streaming recovery MD5 mismatch for `: local `, remote `",
                name_, local_md5, remote_hash);
            return -EIO;
          }
        }
        return 0;
      }
      if (qr == 0 && qresp.status == 308) {
        uint64_t committed = parse_committed_range(qresp.header("Range"));
        if (committed < chunk_start) {
          LOG_ERROR("gdrive streaming recovery offset ` < chunk_start `",
                    committed, chunk_start);
          return -EIO;
        }
        cur = std::min(committed, chunk_end);
        if (!is_final && cur >= chunk_end) {
          offset_ = chunk_end;
          return 0;
        }
      } else if (qr == 0 && (qresp.status == 404 || qresp.status == 410)) {
        return -EIO;
      }
    }
  }

  void abort() override {
    if (finished_ || aborted_ || session_url_.empty()) return;
    aborted_ = true;
    HttpRequest del;
    del.method = HttpMethod::kDelete;
    del.url = session_url_;
    del.follow_redirects = false;
    del.allow_sa_rotation = false;
    HttpResponse resp;
    api_->execute(del, resp, false);
  }

 private:
  GoogleDriveApi *api_;
  std::string session_url_;
  std::string name_;
  uint64_t known_total_size_ = 0;
  uint64_t chunk_size_ = 0;
  uint64_t offset_ = 0;
  StreamingMd5Hasher md5_;
  bool is_import_ = false;
  bool finished_ = false;
  bool aborted_ = false;
};

uint64_t GoogleDriveApi::streaming_chunk_size(uint64_t configured) {
  constexpr uint64_t kAlign = 256ULL * 1024;
  constexpr uint64_t kMaxChunk = 256ULL * 1024 * 1024;
  uint64_t sz = configured > 0 ? configured : cfg_.upload_chunk_size;
  if (sz == 0) sz = 10ULL * 1024 * 1024;
  sz = std::min<uint64_t>(sz, kMaxChunk);
  sz = (sz / kAlign) * kAlign;
  return sz > 0 ? sz : kAlign;
}

int GoogleDriveApi::begin_streaming_upload(
    const std::string &parent_id, std::string_view name,
    const DriveItem *replace_item, uint64_t known_total_size,
    uint64_t chunk_size_hint,
    std::unique_ptr<StreamingUploadHandle> *handle_out) {
  if (!handle_out) return -EINVAL;
  HttpRequest req;
  if (replace_item != nullptr && !replace_item->shortcut_target_id.empty()) {
    int dr = remove(*replace_item);
    if (dr < 0 && dr != -ENOENT) return dr;
    replace_item = nullptr;
  }
  std::string remote_name;
  std::string import_mime;
  const bool is_import = resolve_import_upload(name, &remote_name, &import_mime);
  if (replace_item != nullptr) {
    register_item_context(*replace_item);
    req.method = HttpMethod::kPatch;
    req.url = cfg_.upload_base_url + "/files/" + url_encode(replace_item->id) +
              "?uploadType=resumable&fields=" + url_encode(fields_) + "&" +
              kAllDrives + upload_extra_params();
    attach_resource_keys(req, {replace_item->id});
    req.body = is_import
                   ? ("{\"mimeType\":\"" + json_escape(import_mime) + "\"}")
                   : "{}";
  } else {
    std::string rname = to_remote_name(remote_name);
    std::string gen_id = acquire_generated_id();
    req.method = HttpMethod::kPost;
    req.url = cfg_.upload_base_url + "/files?uploadType=resumable&fields=" +
              url_encode(fields_) + "&" + kAllDrives + upload_extra_params();
    attach_resource_keys(req, {parent_id});
    req.body = "{\"name\":\"" + json_escape(rname) + "\",\"parents\":[\"" +
               json_escape(parent_id) + "\"";
    req.body += "]";
    if (!gen_id.empty()) {
      req.body += ",\"id\":\"" + json_escape(gen_id) + "\"";
    }
    if (is_import) {
      req.body += ",\"mimeType\":\"" + json_escape(import_mime) + "\"";
    }
    req.body += "}";
  }
  req.follow_redirects = false;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  req.add_header("X-Upload-Content-Type", infer_mime_type(name));
  if (known_total_size > 0) {
    req.add_header("X-Upload-Content-Length",
                   std::to_string(known_total_size));
  }

  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  std::string session(resp.header("Location"));
  if (session.empty()) {
    LOG_ERROR("gdrive streaming resumable upload returned no session URL");
    return -EPROTO;
  }

  uint64_t chunk_sz = streaming_chunk_size(chunk_size_hint);
  *handle_out = std::make_unique<GoogleDriveStreamingUpload>(
      this, std::move(session), std::string(name), known_total_size, chunk_sz,
      is_import);
  return 0;
}

}  // namespace gdrive_detail
}  // namespace clouddrive
}  // namespace OssFileSystem

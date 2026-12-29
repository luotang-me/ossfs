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

#include "common/utils.h"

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

namespace {

std::string default_import_mime_for_ext(std::string_view ext) {
  if (ext == "docx" || ext == "doc" || ext == "odt" || ext == "rtf" ||
      ext == "txt" || ext == "html" || ext == "htm" || ext == "md") {
    return "application/vnd.google-apps.document";
  }
  if (ext == "xlsx" || ext == "xls" || ext == "ods" || ext == "csv" ||
      ext == "tsv") {
    return "application/vnd.google-apps.spreadsheet";
  }
  if (ext == "pptx" || ext == "ppt" || ext == "odp") {
    return "application/vnd.google-apps.presentation";
  }
  if (ext == "svg") {
    return "application/vnd.google-apps.drawing";
  }
  return {};
}

std::string gd_to_lower_hex(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

std::string gd_percent_decode(std::string_view s) {
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hex_val(s[i + 1]);
      int lo = hex_val(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

bool resolve_export_ext_mime(std::string_view doc_type, std::string_view ext,
                             std::string *mime_out) {
  std::string e(ext);
  std::transform(e.begin(), e.end(), e.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (!e.empty() && e[0] == '.') e.erase(e.begin());

  if (doc_type == "document") {
    if (e == "docx") {
      *mime_out = "application/vnd.openxmlformats-officedocument."
                  "wordprocessingml.document";
      return true;
    }
    if (e == "pdf") {
      *mime_out = "application/pdf";
      return true;
    }
    if (e == "txt") {
      *mime_out = "text/plain";
      return true;
    }
    if (e == "html") {
      *mime_out = "text/html";
      return true;
    }
    if (e == "odt") {
      *mime_out = "application/vnd.oasis.opendocument.text";
      return true;
    }
    if (e == "rtf") {
      *mime_out = "application/rtf";
      return true;
    }
    if (e == "md") {
      *mime_out = "text/markdown";
      return true;
    }
    return false;
  }
  if (doc_type == "spreadsheet") {
    if (e == "xlsx") {
      *mime_out = "application/vnd.openxmlformats-officedocument."
                  "spreadsheetml.sheet";
      return true;
    }
    if (e == "csv") {
      *mime_out = "text/csv";
      return true;
    }
    if (e == "tsv") {
      *mime_out = "text/tab-separated-values";
      return true;
    }
    if (e == "pdf") {
      *mime_out = "application/pdf";
      return true;
    }
    if (e == "ods") {
      *mime_out = "application/x-vnd.oasis.opendocument.spreadsheet";
      return true;
    }
    return false;
  }
  if (doc_type == "presentation") {
    if (e == "pptx") {
      *mime_out = "application/vnd.openxmlformats-officedocument."
                  "presentationml.presentation";
      return true;
    }
    if (e == "pdf") {
      *mime_out = "application/pdf";
      return true;
    }
    if (e == "odp") {
      *mime_out = "application/vnd.oasis.opendocument.presentation";
      return true;
    }
    if (e == "txt") {
      *mime_out = "text/plain";
      return true;
    }
    return false;
  }
  if (doc_type == "drawing") {
    if (e == "png") {
      *mime_out = "image/png";
      return true;
    }
    if (e == "svg") {
      *mime_out = "image/svg+xml";
      return true;
    }
    if (e == "pdf") {
      *mime_out = "application/pdf";
      return true;
    }
    if (e == "jpg" || e == "jpeg") {
      *mime_out = "image/jpeg";
      return true;
    }
    return false;
  }
  if (doc_type == "script") {
    if (e == "json") {
      *mime_out = "application/vnd.google-apps.script+json";
      return true;
    }
    return false;
  }
  return false;
}

// Streams a multipart/related body (prefix + UploadSource + suffix) without
// copying the payload into memory. Safe to re-read on HTTP retries.
class MultipartRelatedSource : public UploadSource {
 public:
  MultipartRelatedSource(std::string prefix, UploadSource *inner,
                         std::string suffix)
      : prefix_(std::move(prefix)),
        inner_(inner),
        inner_size_(inner ? inner->size() : 0),
        suffix_(std::move(suffix)) {}

  uint64_t size() const override {
    return prefix_.size() + inner_size_ + suffix_.size();
  }

  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset + n > size()) return -EINVAL;
    char *dst = static_cast<char *>(buf);
    size_t done = 0;
    uint64_t pos = offset;

    if (pos < prefix_.size()) {
      size_t take = std::min<uint64_t>(n - done, prefix_.size() - pos);
      memcpy(dst + done, prefix_.data() + pos, take);
      done += take;
      pos += take;
    }

    uint64_t body_end = prefix_.size() + inner_size_;
    if (done < n && pos < body_end) {
      uint64_t in_off = pos - prefix_.size();
      size_t take = std::min<uint64_t>(n - done, body_end - pos);
      ssize_t r = inner_->pread(dst + done, take, in_off);
      if (r != static_cast<ssize_t>(take)) {
        return r < 0 ? r : -EIO;
      }
      done += take;
      pos += take;
    }

    if (done < n && pos >= body_end) {
      uint64_t suf_off = pos - body_end;
      size_t take = std::min<uint64_t>(n - done, suffix_.size() - suf_off);
      memcpy(dst + done, suffix_.data() + suf_off, take);
      done += take;
    }
    return static_cast<ssize_t>(done);
  }

 private:
  std::string prefix_;
  UploadSource *inner_;
  uint64_t inner_size_;
  std::string suffix_;
};

}  // namespace

std::string build_gdrive_fields(const CloudDriveConfig &cfg) {
  std::string f = kBaseFields;
  if (cfg.use_shared_date) f += ",sharedWithMeTime";
  if (cfg.size_as_quota) f += ",quotaBytesUsed";
  if (cfg.skip_checksum_gphotos) f += ",spaces";
  if (cfg.auth_owner_only) f += ",ownedByMe";
  if (cfg.metadata_owner) f += ",owners(emailAddress,displayName)";
  if (cfg.metadata_permissions) {
    f += ",permissions(id,type,role,emailAddress,domain),permissionIds,"
         "hasAugmentedPermissions";
  }
  if (cfg.metadata_labels) f += ",labelInfo";
  return f;
}

std::string extract_multipart_boundary_ci(std::string_view ct) {
  std::string lower(ct);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  size_t bpos = lower.find("boundary=");
  if (bpos == std::string::npos) return {};
  std::string_view bv = ct.substr(bpos + 9);
  size_t semi = bv.find(';');
  if (semi != std::string_view::npos) bv = bv.substr(0, semi);
  while (!bv.empty() && (bv.front() == '"' || bv.front() == ' ')) {
    bv.remove_prefix(1);
  }
  while (!bv.empty() && (bv.back() == '"' || bv.back() == ' ')) {
    bv.remove_suffix(1);
  }
  return std::string(bv);
}

std::unordered_map<std::string, std::string> build_import_targets(
    std::string_view spec) {
  std::unordered_map<std::string, std::string> targets;
  auto trim = [](std::string_view v) {
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) {
      v.remove_prefix(1);
    }
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) {
      v.remove_suffix(1);
    }
    return v;
  };
  auto lower = [](std::string_view v) {
    std::string s(v);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
  };

  size_t pos = 0;
  while (pos < spec.size()) {
    size_t comma = spec.find(',', pos);
    std::string_view tok = trim(
        comma == std::string_view::npos ? spec.substr(pos)
                                        : spec.substr(pos, comma - pos));
    pos = (comma == std::string_view::npos) ? spec.size() : comma + 1;
    if (tok.empty()) continue;
    size_t colon = tok.find(':');
    if (colon == std::string_view::npos) {
      std::string ext = lower(tok);
      if (!ext.empty() && ext[0] == '.') ext.erase(ext.begin());
      std::string mime = default_import_mime_for_ext(ext);
      if (!ext.empty() && !mime.empty()) {
        targets[std::move(ext)] = std::move(mime);
      }
    } else {
      std::string ext = lower(trim(tok.substr(0, colon)));
      if (!ext.empty() && ext[0] == '.') ext.erase(ext.begin());
      std::string target = lower(trim(tok.substr(colon + 1)));
      if (ext.empty() || target.empty()) continue;
      if (target.compare(0, sizeof(kGoogleAppsPrefix) - 1,
                         kGoogleAppsPrefix) == 0) {
        targets[std::move(ext)] = std::move(target);
      } else if (target == "document" || target == "spreadsheet" ||
                 target == "presentation" || target == "drawing") {
        targets[std::move(ext)] = std::string(kGoogleAppsPrefix) + target;
      }
    }
  }
  return targets;
}

std::unordered_map<std::string, ExportTarget> build_export_targets(
    std::string_view spec) {
  std::unordered_map<std::string, ExportTarget> targets;
  targets["application/vnd.google-apps.document"] = {
      ".docx",
      "application/vnd.openxmlformats-officedocument."
      "wordprocessingml.document"};
  targets["application/vnd.google-apps.spreadsheet"] = {
      ".xlsx",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"};
  targets["application/vnd.google-apps.presentation"] = {
      ".pptx",
      "application/vnd.openxmlformats-officedocument."
      "presentationml.presentation"};
  targets["application/vnd.google-apps.drawing"] = {".png", "image/png"};
  targets["application/vnd.google-apps.script"] = {
      ".json", "application/vnd.google-apps.script+json"};

  auto trim = [](std::string_view v) {
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) {
      v.remove_prefix(1);
    }
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) {
      v.remove_suffix(1);
    }
    return v;
  };

  size_t pos = 0;
  while (pos < spec.size()) {
    size_t comma = spec.find(',', pos);
    std::string_view tok = trim(
        comma == std::string_view::npos ? spec.substr(pos)
                                        : spec.substr(pos, comma - pos));
    pos = (comma == std::string_view::npos) ? spec.size() : comma + 1;
    if (tok.empty()) continue;
    size_t colon = tok.find(':');
    if (colon == std::string_view::npos) continue;
    std::string dtype(trim(tok.substr(0, colon)));
    std::transform(dtype.begin(), dtype.end(), dtype.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string ext(trim(tok.substr(colon + 1)));
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!ext.empty() && ext[0] == '.') ext.erase(ext.begin());
    std::string mime;
    if (is_link_export_extension(ext)) {
      targets[std::string(kGoogleAppsPrefix) + dtype] = {
          "." + ext, std::string(kLinkExportMimePrefix) + ext};
    } else if (resolve_export_ext_mime(dtype, ext, &mime)) {
      targets[std::string(kGoogleAppsPrefix) + dtype] = {"." + ext, mime};
    }
  }
  return targets;
}

uint64_t gd_steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string derive_gdrive_batch_url(std::string_view api_base_url) {
  size_t scheme = api_base_url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t path_start = api_base_url.find('/', scheme + 3);
  std::string_view origin = (path_start == std::string_view::npos)
                                ? api_base_url
                                : api_base_url.substr(0, path_start);
  return std::string(origin) + "/batch/drive/v3";
}

std::string derive_gdrive_api_path_prefix(std::string_view api_base_url) {
  size_t scheme = api_base_url.find("://");
  if (scheme == std::string_view::npos) return "/drive/v3";
  size_t path_start = api_base_url.find('/', scheme + 3);
  if (path_start == std::string_view::npos) return "/drive/v3";
  std::string p(api_base_url.substr(path_start));
  while (p.size() > 1 && p.back() == '/') p.pop_back();
  return p.empty() || p == "/" ? std::string("/drive/v3") : p;
}

size_t parse_batch_part_index(std::string_view part, size_t fallback_idx) {
  static constexpr std::string_view kCid = "content-id:";
  size_t cid_pos = std::string_view::npos;
  if (part.size() >= kCid.size()) {
    for (size_t i = 0; i + kCid.size() <= part.size(); i++) {
      if (strncasecmp(part.data() + i, kCid.data(), kCid.size()) == 0) {
        cid_pos = i;
        break;
      }
    }
  }
  if (cid_pos == std::string_view::npos) return fallback_idx;
  size_t line_end = part.find('\n', cid_pos);
  std::string_view line =
      part.substr(cid_pos + kCid.size(),
                  line_end == std::string_view::npos
                      ? std::string_view::npos
                      : line_end - (cid_pos + kCid.size()));
  size_t dstart = line.find_last_not_of("0123456789>\r \t");
  size_t num_pos = (dstart == std::string_view::npos) ? 0 : dstart + 1;
  while (num_pos < line.size() && (line[num_pos] < '0' || line[num_pos] > '9')) {
    num_pos++;
  }
  size_t num_end = num_pos;
  while (num_end < line.size() && line[num_end] >= '0' && line[num_end] <= '9') {
    num_end++;
  }
  if (num_end <= num_pos) return fallback_idx;
  std::string digits(line.substr(num_pos, num_end - num_pos));
  char *endptr = nullptr;
  errno = 0;
  unsigned long long v = std::strtoull(digits.c_str(), &endptr, 10);
  if (errno != 0 || endptr == digits.c_str() || *endptr != '\0') {
    return fallback_idx;
  }
  return static_cast<size_t>(v);
}

void erase_gd_export_cache_locked(CloudProviderShared *ps,
                                  const std::string &id) {
  if (!ps || id.empty()) return;
  auto &cache = ps->gd_export_cache;
  std::string pfx = id + "|";
  for (auto it = cache.begin(); it != cache.end();) {
    if (it->first == id || it->first.rfind(pfx, 0) == 0) {
      it = cache.erase(it);
    } else {
      ++it;
    }
  }
}

std::string random_boundary() {
  // P29 (NEW-P0-8): Avoid raw std::random_device (throws on EMFILE).
  thread_local std::mt19937_64 rng(safe_random_seed());
  static const char kHex[] = "0123456789abcdef";
  uint64_t a = rng();
  uint64_t b = rng();
  std::string out = "ossfs2_gd_";
  out.reserve(out.size() + 32);
  for (int i = 0; i < 16; i++) {
    out += kHex[(a >> ((15 - i) * 4)) & 0xf];
  }
  for (int i = 0; i < 16; i++) {
    out += kHex[(b >> ((15 - i) * 4)) & 0xf];
  }
  return out;
}

std::string format_gdrive_permissions_array(JsonNode perms) {
  std::string out;
  for (size_t i = 0; perms && i < perms.num_children(); i++) {
    auto p = perms[i];
    std::string pid = json_str(p["id"]);
    std::string ptype = json_str(p["type"]);
    std::string prole = json_str(p["role"]);
    if (pid.empty() && ptype.empty() && prole.empty()) continue;
    std::string entry = pid + ":" + ptype + ":" + prole;
    std::string email = json_str(p["emailAddress"]);
    std::string domain = json_str(p["domain"]);
    if (!email.empty()) {
      entry += ":" + email;
    } else if (!domain.empty()) {
      entry += ":" + domain;
    }
    if (!out.empty()) out += ',';
    out += entry;
  }
  return out;
}

bool parse_gdrive_multipart_batch_response(
    const HttpResponse &resp, size_t count,
    std::vector<GdriveBatchPartResult> *parts_out,
    bool *saw_inner_throttle) {
  parts_out->assign(count, GdriveBatchPartResult{});
  *saw_inner_throttle = false;
  std::string resp_boundary =
      extract_multipart_boundary_ci(resp.header("Content-Type"));
  if (resp_boundary.empty()) return false;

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
    if (http_pos != std::string_view::npos && part_idx < count) {
      size_t sp = part.find(' ', http_pos);
      if (sp != std::string_view::npos && sp + 4 <= part.size()) {
        int code = std::atoi(std::string(part.substr(sp + 1, 3)).c_str());
        if (code >= 100 && code < 600) {
          (*parts_out)[part_idx].status = code;
          if (code == 429 ||
              (code == 403 &&
               (part.find("ateLimitExceeded") != std::string_view::npos ||
                part.find("quotaExceeded") != std::string_view::npos))) {
            *saw_inner_throttle = true;
          }
        }
      }
      size_t body_sep = part.find("\r\n\r\n", http_pos);
      size_t sep_len = 4;
      if (body_sep == std::string_view::npos) {
        body_sep = part.find("\n\n", http_pos);
        sep_len = 2;
      }
      if (body_sep != std::string_view::npos) {
        std::string_view b = part.substr(body_sep + sep_len);
        while (!b.empty() && (b.back() == '\r' || b.back() == '\n')) {
          b.remove_suffix(1);
        }
        (*parts_out)[part_idx].body.assign(b.data(), b.size());
      }
    }
    pos = next;
  }
  return true;
}

void GoogleDriveApi::apply_auth(HttpRequest &req,
                                const std::string &token) const {
  CloudApiBase::apply_auth(req, token);
  if (!cfg_.resource_key.empty()) {
    static constexpr std::string_view kResourceKeysHeader =
        "X-Goog-Drive-Resource-Keys";
    bool has_rk = false;
    for (const auto &h : req.headers) {
      if (h.name.size() == kResourceKeysHeader.size() &&
          strncasecmp(h.name.data(), kResourceKeysHeader.data(),
                      kResourceKeysHeader.size()) == 0) {
        has_rk = true;
        break;
      }
    }
    if (!has_rk) {
      std::string rk =
          (cfg_.resource_key.find('/') == std::string::npos &&
           !cfg_.root_folder_id.empty())
              ? (cfg_.root_folder_id + "/" + cfg_.resource_key)
              : cfg_.resource_key;
      req.add_header(std::string(kResourceKeysHeader), std::move(rk));
    }
  }
  if (!cfg_.quota_user.empty() &&
      (req.url.rfind(cfg_.api_base_url, 0) == 0 ||
       req.url.rfind(cfg_.upload_base_url, 0) == 0 ||
       req.url.find("/batch/drive/") != std::string::npos) &&
      req.url.find("quotaUser=") == std::string::npos) {
    req.url += (req.url.find('?') == std::string::npos ? "?quotaUser="
                                                       : "&quotaUser=") +
               url_encode(cfg_.quota_user);
  }
}

bool GoogleDriveApi::is_dangling_shortcut(const DriveItem &item) {
  if (!cfg_.skip_dangling_shortcuts || item.shortcut_target_id.empty()) {
    return false;
  }
  uint64_t now = gd_steady_now_us();
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    auto it = provider_shared_->gd_shortcut_ok.find(item.shortcut_target_id);
    if (it != provider_shared_->gd_shortcut_ok.end() &&
        it->second.expire_at_us > now) {
      return !it->second.ok;
    }
  }
  DriveItem target;
  int r = get_item(item.shortcut_target_id, &target);
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    if (provider_shared_->gd_shortcut_ok.size() >= 4096) {
      provider_shared_->gd_shortcut_ok.clear();
    }
    if (r == -ENOENT || r == -EACCES) {
      provider_shared_->gd_shortcut_ok[item.shortcut_target_id] = {
          false, now + kShortcutProbeTtlUs};
      return true;
    }
    if (r == 0) {
      provider_shared_->gd_shortcut_ok[item.shortcut_target_id] = {
          true, now + kShortcutProbeTtlUs};
    }
  }
  return false;
}

// Fills *out from a files resource. Returns false for items that cannot be
// represented as a regular file or folder.
bool GoogleDriveApi::parse_item(const JsonNode &n, DriveItem *out,
                                bool allow_imported_doc) const {
  out->id = json_str(n["id"]);
  out->name = from_remote_name(json_str(n["name"]));
  if (out->id.empty()) return false;
  if (json_bool(n["trashed"]) && !cfg_.trashed_only) return false;

  out->export_mime.clear();
  out->shortcut_target_id.clear();
  out->target_resource_key.clear();
  out->is_symlink = false;
  out->symlink_target.clear();
  out->properties.clear();
  out->app_properties.clear();
  out->all_parents.clear();
  out->owner.clear();
  out->permissions.clear();
  out->labels.clear();
  out->web_url = json_str(n["webViewLink"]);
  out->resource_key = json_str(n["resourceKey"]);
  if (!out->resource_key.empty()) {
    remember_resource_key(out->id, out->resource_key);
  }
  out->sha1_hash = gd_to_lower_hex(json_str(n["sha1Checksum"]));
  out->sha256_hash = gd_to_lower_hex(json_str(n["sha256Checksum"]));
  out->skip_checksum = false;
  if (cfg_.skip_checksum_gphotos) {
    auto spaces = n["spaces"];
    for (size_t i = 0; spaces && i < spaces.num_children(); i++) {
      if (json_str(spaces[i]) == "photos") {
        out->skip_checksum = true;
        break;
      }
    }
  }
  if (cfg_.metadata_owner) {
    auto owners = n["owners"];
    for (size_t i = 0; owners && i < owners.num_children(); i++) {
      std::string entry = json_str(owners[i]["emailAddress"]);
      if (entry.empty()) entry = json_str(owners[i]["displayName"]);
      if (entry.empty()) continue;
      if (!out->owner.empty()) out->owner += ',';
      out->owner += entry;
    }
  }
    if (cfg_.metadata_permissions) {
    out->has_augmented_permissions =
        json_bool(n["hasAugmentedPermissions"], false);
    auto perms = n["permissions"];
    for (size_t i = 0; perms && i < perms.num_children(); i++) {
      auto p = perms[i];
      std::string pid = json_str(p["id"]);
      std::string ptype = json_str(p["type"]);
      std::string prole = json_str(p["role"]);
      if (pid.empty() && ptype.empty() && prole.empty()) continue;
      std::string entry = pid + ":" + ptype + ":" + prole;
      std::string email = json_str(p["emailAddress"]);
      std::string domain = json_str(p["domain"]);
      if (!email.empty()) {
        entry += ":" + email;
      } else if (!domain.empty()) {
        entry += ":" + domain;
      }
      if (!out->permissions.empty()) out->permissions += ',';
      out->permissions += entry;
    }
  }
  out->description = json_str(n["description"]);
  out->starred = json_bool(n["starred"], false);
  out->folder_color_rgb = json_str(n["folderColorRgb"]);
  out->btime = {};
  parse_rfc3339(json_str(n["createdTime"]), &out->btime);
  if (cfg_.metadata_labels) {
    auto li = n["labelInfo"];
    auto lbls = li ? li["labels"] : JsonNode();
    for (size_t i = 0; lbls && i < lbls.num_children(); i++) {
      std::string lid = json_str(lbls[i]["id"]);
      if (lid.empty()) continue;
      std::string rev = json_str(lbls[i]["revisionId"]);
      if (!out->labels.empty()) out->labels += ',';
      out->labels += lid;
      if (!rev.empty()) out->labels += "@" + rev;
    }
  }
  out->read_only = cfg_.trashed_only;

  std::string mime = json_str(n["mimeType"]);
  out->is_dir = mime == kFolderMime;
  if (mime == kShortcutMime) {
    if (!cfg_.expose_shortcuts) return false;
    auto sd = n["shortcutDetails"];
    std::string tid = sd ? json_str(sd["targetId"]) : std::string();
    std::string tmime = sd ? json_str(sd["targetMimeType"]) : std::string();
    std::string trk = sd ? json_str(sd["targetResourceKey"]) : std::string();
    if (tid.empty()) return false;
    if (!trk.empty()) {
      remember_resource_key(tid, trk);
      out->target_resource_key = std::move(trk);
    }
    out->shortcut_target_id = std::move(tid);
    out->is_dir = (tmime == kFolderMime);
    if (!out->is_dir && tmime.compare(0, sizeof(kGoogleAppsPrefix) - 1,
                                      kGoogleAppsPrefix) == 0) {
      std::string_view ext, emime;
      if (cfg_.export_google_docs &&
          lookup_export_target(tmime, &ext, &emime)) {
        out->export_mime = std::string(emime);
        out->read_only = true;
        if (out->name.size() < ext.size() ||
            out->name.compare(out->name.size() - ext.size(), ext.size(), ext) !=
                0) {
          out->name.append(ext);
        }
      } else {
        return false;
      }
    }
  } else if (!out->is_dir &&
             mime.compare(0, sizeof(kGoogleAppsPrefix) - 1,
                          kGoogleAppsPrefix) == 0) {
    std::string_view ext, emime;
    if (cfg_.export_google_docs && lookup_export_target(mime, &ext, &emime)) {
      out->export_mime = std::string(emime);
      if (out->name.size() < ext.size() ||
          out->name.compare(out->name.size() - ext.size(), ext.size(), ext) !=
              0) {
        out->name.append(ext);
      }
      if (!can_import_update(*out)) {
        out->read_only = true;
      }
    } else if (cfg_.show_all_gdocs) {
      out->export_mime = std::string(kLinkExportMimePrefix) + "link.html";
      out->read_only = true;
      static constexpr std::string_view kLinkExt = ".link.html";
      if (out->name.size() < kLinkExt.size() ||
          out->name.compare(out->name.size() - kLinkExt.size(),
                            kLinkExt.size(), kLinkExt) != 0) {
        out->name.append(kLinkExt);
      }
    } else if (allow_imported_doc) {
      out->read_only = true;
      out->skip_checksum = true;
    } else {
      return false;
    }
  }

  if (cfg_.auth_owner_only && cfg_.team_drive_id.empty() && !out->is_dir &&
      n["ownedByMe"] && !json_bool(n["ownedByMe"], true)) {
    return false;
  }

  auto caps = n["capabilities"];
  if (caps && caps["canEdit"] && !json_bool(caps["canEdit"], true)) {
    out->read_only = true;
  }
  auto props = n["properties"];
  for (size_t i = 0; props && i < props.num_children(); i++) {
    auto ch = props[i];
    auto kv = ch.key();
    if (!kv.empty()) {
      out->properties[std::string(kv.data(), kv.size())] = json_str(ch);
    }
  }
  auto app_props = n["appProperties"];
  for (size_t i = 0; app_props && i < app_props.num_children(); i++) {
    auto ch = app_props[i];
    auto kv = ch.key();
    if (!kv.empty()) {
      out->app_properties[std::string(kv.data(), kv.size())] = json_str(ch);
    }
  }
  auto cr = n["contentRestrictions"];
  for (size_t i = 0; cr && i < cr.num_children(); i++) {
    if (json_bool(cr[i]["readOnly"], false)) {
      out->content_restricted = true;
      out->read_only = true;
      std::string reason = json_str(cr[i]["reason"]);
      if (!reason.empty() && out->content_restriction_reason.empty()) {
        out->content_restriction_reason = std::move(reason);
      }
    }
  }

  int64_t parsed_size = json_int(n["size"], 0);
  if (cfg_.size_as_quota && n["quotaBytesUsed"]) {
    int64_t qsz = json_int(n["quotaBytesUsed"], -1);
    if (qsz >= 0) parsed_size = qsz;
  }
  out->size = out->is_dir ? 0 : static_cast<uint64_t>(std::max<int64_t>(0, parsed_size));
  if (!out->is_dir && out->shortcut_target_id.empty()) {
    bool is_posix_symlink = (mime == kSymlinkMime);
    if (!is_posix_symlink) {
      auto pit = out->properties.find(kSymlinkPropKey);
      if (pit != out->properties.end() && pit->second == "1") {
        is_posix_symlink = true;
      } else {
        auto ait = out->app_properties.find(kSymlinkPropKey);
        if (ait != out->app_properties.end() && ait->second == "1") {
          is_posix_symlink = true;
        }
      }
    }
    if (is_posix_symlink) {
      out->is_symlink = true;
      auto tit = out->properties.find(kSymlinkTargetPropKey);
      if (tit != out->properties.end() && !tit->second.empty()) {
        out->symlink_target = gd_percent_decode(tit->second);
      } else {
        auto atit = out->app_properties.find(kSymlinkTargetPropKey);
        if (atit != out->app_properties.end() && !atit->second.empty()) {
          out->symlink_target = gd_percent_decode(atit->second);
        }
      }
      if (out->size == 0 && !out->symlink_target.empty()) {
        out->size = out->symlink_target.size();
      }
    }
  }
  out->mtime = {};
  std::string ts_str;
  if (cfg_.use_created_date) {
    ts_str = json_str(n["createdTime"]);
  } else if (cfg_.use_shared_date) {
    ts_str = json_str(n["sharedWithMeTime"]);
  }
  if (ts_str.empty()) ts_str = json_str(n["modifiedTime"]);
  parse_rfc3339(ts_str, &out->mtime);

  out->content_hash = json_str(n["md5Checksum"]);
  out->version = out->content_hash;
  if (out->version.empty()) out->version = json_str(n["headRevisionId"]);
  if (out->version.empty()) out->version = json_str(n["version"]);

  auto parents = n["parents"];
  out->parent_id = parents ? json_str(parents[(size_t)0]) : std::string();
  for (size_t i = 0; parents && i < parents.num_children(); i++) {
    std::string pid = json_str(parents[i]);
    if (!pid.empty()) out->all_parents.push_back(std::move(pid));
  }
  return true;
}

bool GoogleDriveApi::should_abort_retry(const HttpRequest &req,
                                        const HttpResponse &resp) const {
  if (resp.status != 403) return false;
  if (resp.body.find("teamDriveFileLimitExceeded") != std::string::npos) {
    return true;
  }
  if (resp.body.find("sharingRateLimitExceeded") != std::string::npos) {
    return true;
  }
  if (cfg_.stop_on_download_limit && req.method == HttpMethod::kGet &&
      resp.body.find("downloadQuotaExceeded") != std::string::npos) {
    return true;
  }
  if (!cfg_.stop_on_upload_limit) return false;
  if (req.method == HttpMethod::kGet) return false;
  const bool is_upload_or_copy =
      req.url.find("/upload/") != std::string::npos ||
      req.url.find("/copy") != std::string::npos;
  if (!is_upload_or_copy) return false;
  // Distinguish transient per-100s QPS throttling from the 750 GiB/day hard
  // upload/copy limit (rclone drive.go shouldRetry).
  const bool transient_qps =
      resp.body.find("Rate of requests") != std::string::npos ||
      resp.body.find("Queries per") != std::string::npos ||
      resp.body.find("Quota exceeded for quota metric") != std::string::npos ||
      resp.body.find("exceed configured project quota") != std::string::npos;
  if (transient_qps) return false;
  return resp.body.find("userRateLimitExceeded") != std::string::npos ||
         resp.body.find("quotaExceeded") != std::string::npos ||
         (resp.body.find("rateLimitExceeded") != std::string::npos &&
          resp.body.find("User rate limit exceeded.") != std::string::npos);
}

bool GoogleDriveApi::should_rotate_service_account(
    const HttpRequest & /*req*/, const HttpResponse &resp) const {
  if (resp.status != 403) return false;
  return resp.body.find("userRateLimitExceeded") != std::string::npos ||
         resp.body.find("rateLimitExceeded") != std::string::npos ||
         resp.body.find("dailyLimitExceeded") != std::string::npos;
}

bool GoogleDriveApi::is_rate_limited(const HttpResponse &resp) const {
  if (resp.status == 429) return true;
  if (resp.status != 403) return false;
  if (resp.body.find("storageQuotaExceeded") != std::string::npos ||
      resp.body.find("teamDriveFileLimitExceeded") != std::string::npos ||
      resp.body.find("exportSizeLimitExceeded") != std::string::npos ||
      resp.body.find("sharingRateLimitExceeded") != std::string::npos) {
    return false;
  }
  return resp.body.find("ateLimitExceeded") != std::string::npos ||
         resp.body.find("quotaExceeded") != std::string::npos ||
         resp.body.find("downloadQuotaExceeded") != std::string::npos ||
         resp.body.find("Quota exceeded for quota metric") != std::string::npos;
}

bool GoogleDriveApi::is_retryable(const HttpResponse &resp) const {
  return CloudApiBase::is_retryable(resp) || is_rate_limited(resp);
}

int GoogleDriveApi::error_from_response(const HttpRequest &req,
                                        const HttpResponse &resp) const {
  auto doc = parse_json(resp.body);
  auto err = doc ? doc["error"] : JsonNode();
  std::string message = json_str(err["message"]).substr(0, 300);
  int r = http_status_to_errno(resp.status);
  if (resp.status == 403) {
    if (resp.body.find("exportSizeLimitExceeded") != std::string::npos ||
        resp.body.find("fileNotDownloadable") != std::string::npos) {
      if (pacer_) pacer_->record_err_native_export();
      if (resp.body.find("exportSizeLimitExceeded") != std::string::npos) {
        r = -EFBIG;
      }
    } else if (resp.body.find("teamDriveFileLimitExceeded") !=
               std::string::npos) {
      if (pacer_) pacer_->record_err_rate_limit_403();
      r = -ENOSPC;
    } else if (resp.body.find("sharingRateLimitExceeded") !=
               std::string::npos) {
      if (pacer_) pacer_->record_err_rate_limit_403();
      r = -EDQUOT;
    } else if (resp.body.find("downloadQuotaExceeded") != std::string::npos) {
      if (pacer_) pacer_->record_err_download_quota_403();
      if (cfg_.stop_on_download_limit && req.method == HttpMethod::kGet) {
        r = -EDQUOT;
      }
    } else if (resp.body.find("storageQuotaExceeded") != std::string::npos ||
               should_abort_retry(req, resp)) {
      if (pacer_) pacer_->record_err_rate_limit_403();
      r = -ENOSPC;
    } else if (is_rate_limited(resp)) {
      if (pacer_) pacer_->record_err_rate_limit_403();
    } else if (resp.body.find("cannotDownloadAbusiveFile") !=
               std::string::npos) {
      if (pacer_) pacer_->record_err_auth_perm_403();
      LOG_WARN("gdrive file flagged as abusive; set acknowledge_abuse=true to allow download");
    } else if (resp.body.find("cannotDownloadFile") != std::string::npos ||
               resp.body.find("domainPolicy") != std::string::npos) {
      if (pacer_) pacer_->record_err_auth_perm_403();
      LOG_WARN("gdrive download blocked by owner or domain policy: `", message);
    } else {
      if (pacer_) pacer_->record_err_auth_perm_403();
    }
  }
  if (r == -ENOENT) {
    LOG_DEBUG("gdrive ` ` not found", http_method_name(req.method),
              redact_url(req.url));
  } else {
    LOG_ERROR("gdrive ` ` failed: HTTP ` `", http_method_name(req.method),
              redact_url(req.url), resp.status, message);
  }
  return r;
}

int GoogleDriveApi::fetch_item(HttpRequest &req, DriveItem *out,
                               bool allow_imported_doc, bool allow_retry) {
  HttpResponse resp;
  int r = execute(req, resp, allow_retry);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (!parse_item(doc, out, allow_imported_doc)) return -ENOENT;
  std::string_view et = resp.header("ETag");
  if (!et.empty()) out->etag = std::string(et);
  return 0;
}

int GoogleDriveApi::get_root(DriveItem *out) {
  if (cfg_.trashed_only) {
    *out = DriveItem{};
    out->id = kTrashedRootId;
    out->name = "/";
    out->is_dir = true;
    out->read_only = true;
    root_id_ = out->id;
    return 0;
  }
  if (cfg_.shared_with_me) {
    *out = DriveItem{};
    out->id = kSharedWithMeRootId;
    out->name = "/";
    out->is_dir = true;
    root_id_ = out->id;
    return 0;
  }
  // Support path-style root_folder_id (e.g. "/Team/Data") resolved from My Drive
  // or Shared Drive root.
  if (!cfg_.root_folder_id.empty() && cfg_.root_folder_id[0] == '/') {
    std::string cur_id =
        !cfg_.team_drive_id.empty() ? cfg_.team_drive_id : std::string("root");
    DriveItem cur_item;
    int r = get_item(cur_id, &cur_item);
    if ((r == -ENOENT || r == -EACCES) && cur_id == "root") {
      cur_item = DriveItem{};
      cur_item.id = "root";
      cur_item.name = "/";
      cur_item.is_dir = true;
      r = 0;
    }
    if (r < 0) return r;
    std::string norm = normalize_path(cfg_.root_folder_id);
    if (norm != "/") {
      size_t pos = 1;
      while (pos < norm.size()) {
        size_t slash = norm.find('/', pos);
        std::string_view seg = (slash == std::string::npos)
                                   ? std::string_view(norm).substr(pos)
                                   : std::string_view(norm).substr(pos, slash - pos);
        if (!seg.empty()) {
          std::vector<DriveItem> matches;
          r = find_children(cur_item.id, seg, &matches);
          if (r < 0) return r;
          bool found = false;
          for (auto &m : matches) {
            if (m.is_dir) {
              cur_item = std::move(m);
              found = true;
              break;
            }
          }
          if (!found) {
            LOG_ERROR("gdrive path root_folder_id ` missing segment `",
                      cfg_.root_folder_id, seg);
            return -ENOENT;
          }
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
      }
    }
    *out = std::move(cur_item);
    root_id_ = out->id;
    return 0;
  }
  std::string id = !cfg_.root_folder_id.empty()
                       ? cfg_.root_folder_id
                       : (!cfg_.team_drive_id.empty() ? cfg_.team_drive_id
                                                      : std::string("root"));
  int r = get_item(id, out);
  if ((r == -ENOENT || r == -EACCES) && id == "root") {
    // Restricted OAuth scopes (drive.file / drive.appfolder) cannot stat
    // "root" directly even though "root" works as a parent alias.
    *out = DriveItem{};
    out->id = "root";
    out->name = "/";
    out->is_dir = true;
    root_id_ = "root";
    return 0;
  }
  if (r == 0 && !out->is_dir) {
    LOG_ERROR("gdrive root ` is not a folder", id);
    return -ENOTDIR;
  }
  if (r == 0) root_id_ = out->id;
  return r;
}

int GoogleDriveApi::get_item(const std::string &id, DriveItem *out) {
  HttpRequest req;
  req.url = files_url(id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives + label_query_param();
  req.accept_gzip = true;
  attach_resource_keys(req, {id});
  int r = fetch_item(req, out);
  if (r == 0 && cfg_.metadata_labels && out->labels.empty()) {
    HttpRequest lreq;
    lreq.url = files_url(out->effective_id()) + "/listLabels";
    lreq.accept_gzip = true;
    attach_resource_keys(lreq, {out->id, out->effective_id()});
    HttpResponse lresp;
    if (execute(lreq, lresp, false) == 0 && lresp.ok()) {
      auto ldoc = parse_json(lresp.body);
      auto lbls = ldoc ? ldoc["labels"] : JsonNode();
      for (size_t i = 0; lbls && i < lbls.num_children(); i++) {
        std::string lid = json_str(lbls[i]["id"]);
        if (lid.empty()) continue;
        std::string rev = json_str(lbls[i]["revisionId"]);
        if (!out->labels.empty()) out->labels += ',';
        out->labels += lid;
        if (!rev.empty()) out->labels += "@" + rev;
      }
    }
  }
  return r;
}

int GoogleDriveApi::revalidate_item(const DriveItem &cached, DriveItem *out) {
  register_item_context(cached);
  HttpRequest req;
  req.url = files_url(cached.id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives + label_query_param();
  req.follow_redirects = false;  // 304 Not Modified has no Location header
  req.accept_gzip = true;
  attach_resource_keys(req, {cached.id});
  if (!cached.etag.empty()) {
    req.add_header("If-None-Match", cached.etag);
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 304) {
    *out = cached;
    return 0;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (!parse_item(doc, out)) return -ENOENT;
  std::string_view et = resp.header("ETag");
  if (!et.empty()) out->etag = std::string(et);
  return 0;
}

int GoogleDriveApi::revalidate_batch(const std::vector<DriveItem> &items,
                                     std::vector<RevalidateResult> *out) {
  out->clear();
  if (items.empty()) return 0;
  out->resize(items.size());
  if (items.size() == 1) {
    (*out)[0].err = revalidate_item(items[0], &(*out)[0].item);
    return 0;
  }
  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (batch_url.empty()) {
    return ICloudDriveApi::revalidate_batch(items, out);
  }

  const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
  const std::string fields_enc = url_encode(fields_);
  const std::string lbl_param = label_query_param();
  const std::string qu_param =
      cfg_.quota_user.empty() ? std::string()
                              : ("&quotaUser=" + url_encode(cfg_.quota_user));

  constexpr size_t kGoogleBatchMax = 100;
  for (size_t off = 0; off < items.size(); off += kGoogleBatchMax) {
    size_t end = std::min(items.size(), off + kGoogleBatchMax);
    std::string boundary = random_boundary();
    std::string body;
    for (size_t i = off; i < end; i++) {
      register_item_context(items[i]);
      std::string item_rk = build_resource_keys_header({items[i].id});
      body += "--" + boundary + "\r\n";
      body += "Content-Type: application/http\r\n";
      body += "Content-ID: <" + std::to_string(i - off) + ">\r\n\r\n";
      body += "GET " + api_pfx + "/files/" + url_encode(items[i].id) +
              "?fields=" + fields_enc + "&" + kAllDrives + lbl_param +
              qu_param + " HTTP/1.1\r\n";
      if (!items[i].etag.empty()) {
        body += "If-None-Match: " + items[i].etag + "\r\n";
      }
      if (!item_rk.empty()) {
        body += "X-Goog-Drive-Resource-Keys: " + item_rk + "\r\n";
      }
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
        (*out)[i].err = revalidate_item(items[i], &(*out)[i].item);
      }
      continue;
    }

    std::string_view ct = resp.header("Content-Type");
    std::string resp_boundary = extract_multipart_boundary_ci(ct);

    if (resp_boundary.empty()) {
      for (size_t i = off; i < end; i++) {
        (*out)[i].err = revalidate_item(items[i], &(*out)[i].item);
      }
      continue;
    }

    std::vector<bool> seen(end - off, false);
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
      if (http_pos != std::string_view::npos && part_idx < end - off) {
        seen[part_idx] = true;
        RevalidateResult &dst = (*out)[off + part_idx];
        int st = -1;
        size_t sp = part.find(' ', http_pos);
        if (sp != std::string_view::npos && sp + 4 <= part.size()) {
          st = std::atoi(std::string(part.substr(sp + 1, 3)).c_str());
        }

        // Split inner HTTP headers and body.
        size_t hdr_end = part.find("\r\n\r\n", http_pos);
        size_t sep_len = 4;
        if (hdr_end == std::string_view::npos) {
          hdr_end = part.find("\n\n", http_pos);
          sep_len = 2;
        }
        std::string_view inner_hdrs =
            (hdr_end == std::string_view::npos)
                ? part.substr(http_pos)
                : part.substr(http_pos, hdr_end - http_pos);
        std::string_view inner_body =
            (hdr_end == std::string_view::npos)
                ? std::string_view()
                : part.substr(hdr_end + sep_len);
        while (!inner_body.empty() &&
               (inner_body.back() == '\r' || inner_body.back() == '\n' ||
                inner_body.back() == ' ')) {
          inner_body.remove_suffix(1);
        }

        // Extract inner ETag header (case-insensitive).
        std::string inner_etag;
        size_t hcur = 0;
        while (hcur < inner_hdrs.size()) {
          size_t nl = inner_hdrs.find('\n', hcur);
          std::string_view hline =
              (nl == std::string_view::npos)
                  ? inner_hdrs.substr(hcur)
                  : inner_hdrs.substr(hcur, nl - hcur);
          if (!hline.empty() && hline.back() == '\r') hline.remove_suffix(1);
          if (hline.size() > 5 &&
              strncasecmp(hline.data(), "etag:", 5) == 0) {
            std::string_view ev = hline.substr(5);
            while (!ev.empty() && (ev.front() == ' ' || ev.front() == '\t')) {
              ev.remove_prefix(1);
            }
            inner_etag = std::string(ev);
          }
          if (nl == std::string_view::npos) break;
          hcur = nl + 1;
        }

        if (st == 304) {
          dst.err = 0;
          dst.not_modified = true;
          dst.item = items[off + part_idx];
          if (!inner_etag.empty()) dst.item.etag = std::move(inner_etag);
        } else if (st == 200) {
          auto doc = parse_json(inner_body);
          if (!doc) {
            dst.err = -EPROTO;
          } else if (!parse_item(doc, &dst.item)) {
            dst.err = -ENOENT;
          } else {
            dst.err = 0;
            if (!inner_etag.empty()) dst.item.etag = std::move(inner_etag);
          }
        } else if (st == 404 || st == 410) {
          dst.err = -ENOENT;
        } else if (st == -1 || RetryPolicy::is_retryable_status(st) ||
                   (st == 403 &&
                    (inner_body.find("ateLimitExceeded") !=
                         std::string_view::npos ||
                     inner_body.find("quotaExceeded") !=
                         std::string_view::npos ||
                     inner_body.find("Quota exceeded") !=
                         std::string_view::npos))) {
          if (pacer_ && (st == 429 || st == 403)) {
            pacer_->notify_throttle(1000000);
          }
          dst.err = -EAGAIN;
        } else {
          dst.err = http_status_to_errno(st);
        }
      }
      pos = next;
    }

    for (size_t k = 0; k < seen.size(); k++) {
      if (!seen[k]) (*out)[off + k].err = -EAGAIN;
    }
    LOG_INFO("gdrive batch revalidated ` items via /batch/drive/v3", end - off);
  }
  return 0;
}

int GoogleDriveApi::find_children(const std::string &parent_id,
                                  std::string_view name,
                                  std::vector<DriveItem> *out) {
  std::vector<std::string> remote_names;
  remote_names.push_back(to_remote_name(name));
  if (cfg_.export_google_docs || cfg_.show_all_gdocs) {
    std::string_view stem;
    if (strip_configured_export_ext(name, &stem)) {
      std::string rstem = to_remote_name(stem);
      if (rstem != remote_names[0]) {
        remote_names.push_back(std::move(rstem));
      }
    }
  }

  std::string name_pred;
  if (remote_names.size() == 1) {
    name_pred = "name = '" + gdrive_query_escape(remote_names[0]) + "'";
  } else {
    name_pred = "(name = '" + gdrive_query_escape(remote_names[0]) +
                "' or name = '" + gdrive_query_escape(remote_names[1]) + "')";
  }

  std::string q;
  if (parent_id == kSharedWithMeRootId) {
    q = name_pred + " and sharedWithMe = true and trashed = false";
  } else if (parent_id == kTrashedRootId) {
    q = name_pred + " and trashed = true";
  } else if (cfg_.starred_only && is_mount_root(parent_id)) {
    q = name_pred + " and starred = true and trashed = false";
  } else {
    q = name_pred + " and '" + gdrive_query_escape(parent_id) +
        "' in parents and trashed = " +
        std::string(cfg_.trashed_only ? "true" : "false");
  }
  if (cfg_.starred_only &&
      (parent_id == kSharedWithMeRootId || parent_id == kTrashedRootId)) {
    q += " and starred = true";
  }
  if (cfg_.auth_owner_only && cfg_.team_drive_id.empty()) {
    q += " and (mimeType = 'application/vnd.google-apps.folder' or 'me' in owners)";
  }

  std::string page_token;
  constexpr int kMaxFindPages = 20;
  for (int page = 0; page < kMaxFindPages; page++) {
    HttpRequest req;
    req.url = files_url() + "?q=" + url_encode(q) + "&fields=" +
              url_encode(std::string("nextPageToken,files(") + fields_ + ")") +
              "&pageSize=100" + list_drive_params();
    if (!page_token.empty()) {
      req.url += "&pageToken=" + url_encode(page_token);
    }
    req.accept_gzip = true;
    attach_resource_keys(req, {parent_id});
    HttpResponse resp;
    int r = execute(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return error_from_response(req, resp);
    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    auto files = doc["files"];
    for (size_t i = 0; files && i < files.num_children(); i++) {
      DriveItem item;
      // The query match is not guaranteed to be byte exact.
      if (parse_item(files[i], &item) && item.name == name) {
        out->push_back(std::move(item));
      }
    }
    page_token = json_str(doc["nextPageToken"]);
    if (page_token.empty()) break;
  }
  if (out->size() > 1) {
    hydrate_shortcuts_batch(out);
  } else if (out->size() == 1 && is_dangling_shortcut((*out)[0])) {
    out->clear();
  }
  return 0;
}

void GoogleDriveApi::hydrate_shortcuts_batch(std::vector<DriveItem> *items) {
  if (!items || items->empty()) return;
  std::vector<size_t> sc_indices;
  std::vector<std::string> unique_targets;
  std::unordered_map<std::string, std::vector<size_t>> target_to_indices;
  uint64_t now = gd_steady_now_us();

  for (size_t i = 0; i < items->size(); i++) {
    const DriveItem &it = (*items)[i];
    if (it.shortcut_target_id.empty()) continue;
    bool need_hydration = (!it.is_dir && it.size == 0 && it.export_mime.empty());
    bool need_probe = cfg_.skip_dangling_shortcuts;
    if (!need_hydration && !need_probe) continue;
    if (!need_hydration && need_probe) {
      std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
      auto pit = provider_shared_->gd_shortcut_ok.find(it.shortcut_target_id);
      if (pit != provider_shared_->gd_shortcut_ok.end() &&
          pit->second.expire_at_us > now) {
        continue;
      }
    }
    sc_indices.push_back(i);
    auto &vec = target_to_indices[it.shortcut_target_id];
    if (vec.empty()) unique_targets.push_back(it.shortcut_target_id);
    vec.push_back(i);
  }

  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (unique_targets.size() >= 2 && !batch_url.empty()) {
    const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
    const std::string fields_enc = url_encode(fields_);
    const std::string qu_param =
        cfg_.quota_user.empty() ? std::string()
                                : ("&quotaUser=" + url_encode(cfg_.quota_user));
    constexpr size_t kGoogleBatchMax = 100;
    for (size_t off = 0; off < unique_targets.size(); off += kGoogleBatchMax) {
      size_t end = std::min(unique_targets.size(), off + kGoogleBatchMax);
      std::string boundary = random_boundary();
      std::string body;
      for (size_t k = off; k < end; k++) {
        const std::string &tid = unique_targets[k];
        std::string rk = build_resource_keys_header({tid});
        body += "--" + boundary + "\r\n";
        body += "Content-Type: application/http\r\n";
        body += "Content-ID: <" + std::to_string(k - off) + ">\r\n\r\n";
        body += "GET " + api_pfx + "/files/" + url_encode(tid) + "?fields=" +
                fields_enc + "&" + kAllDrives + qu_param + " HTTP/1.1\r\n";
        if (!rk.empty()) {
          body += "X-Goog-Drive-Resource-Keys: " + rk + "\r\n";
        }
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
      if (r < 0 || !resp.ok()) continue;

      std::string resp_boundary =
          extract_multipart_boundary_ci(resp.header("Content-Type"));
      if (resp_boundary.empty()) continue;

      std::string delim = "--" + resp_boundary;
      size_t pos = resp.body.find(delim);
      size_t seq_idx = 0;
      uint64_t done_now = gd_steady_now_us();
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
        if (http_pos != std::string_view::npos && part_idx < end - off) {
          int st = -1;
          size_t sp = part.find(' ', http_pos);
          if (sp != std::string_view::npos && sp + 4 <= part.size()) {
            st = std::atoi(std::string(part.substr(sp + 1, 3)).c_str());
          }
          const std::string &tid = unique_targets[off + part_idx];
          if (st == 200) {
            size_t hdr_end = part.find("\r\n\r\n", http_pos);
            size_t sep_len = 4;
            if (hdr_end == std::string_view::npos) {
              hdr_end = part.find("\n\n", http_pos);
              sep_len = 2;
            }
            if (hdr_end != std::string_view::npos) {
              auto doc = parse_json(part.substr(hdr_end + sep_len));
              DriveItem target;
              if (doc && parse_item(doc, &target)) {
                {
                  std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
                  provider_shared_->gd_shortcut_ok[tid] = {
                      true, done_now + kShortcutProbeTtlUs};
                }
                auto mit = target_to_indices.find(tid);
                if (mit != target_to_indices.end()) {
                  for (size_t idx : mit->second) {
                    DriveItem &sc = (*items)[idx];
                    if (!sc.is_dir) {
                      sc.size = target.size;
                      sc.mtime = target.mtime;
                      sc.version = target.version;
                      sc.content_hash = target.content_hash;
                      sc.sha1_hash = target.sha1_hash;
                      sc.sha256_hash = target.sha256_hash;
                      sc.skip_checksum = target.skip_checksum;
                      if (sc.export_mime.empty()) {
                        sc.export_mime = target.export_mime;
                      }
                    }
                    if (!target.resource_key.empty() &&
                        sc.target_resource_key.empty()) {
                      sc.target_resource_key = target.resource_key;
                    }
                  }
                }
              }
            }
          } else if (st == 404 || st == 403 || st == 410) {
            std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
            provider_shared_->gd_shortcut_ok[tid] = {
                false, done_now + kShortcutProbeTtlUs};
          } else if (st == 429 && pacer_) {
            pacer_->notify_throttle(1000000);
          }
        }
        pos = next;
      }
      LOG_INFO("gdrive batch hydrated ` shortcut targets via /batch/drive/v3",
               end - off);
    }
  }

  if (cfg_.skip_dangling_shortcuts) {
    items->erase(
        std::remove_if(items->begin(), items->end(),
                       [&](const DriveItem &it) {
                         return is_dangling_shortcut(it);
                       }),
        items->end());
  }
}

int GoogleDriveApi::list_children(const std::string &parent_id,
                                  std::vector<DriveItem> *out,
                                  std::string *page_token, int page_size) {
  if (page_token->empty()) {
    last_list_incomplete_ = false;
  }
  std::string q;
  if (parent_id == kSharedWithMeRootId) {
    q = "sharedWithMe = true and trashed = false";
  } else if (parent_id == kTrashedRootId) {
    q = "trashed = true";
  } else if (cfg_.starred_only && is_mount_root(parent_id)) {
    q = "starred = true and trashed = false";
  } else {
    q = "'" + gdrive_query_escape(parent_id) + "' in parents and trashed = " +
        std::string(cfg_.trashed_only ? "true" : "false");
  }
  if (cfg_.starred_only &&
      (parent_id == kSharedWithMeRootId || parent_id == kTrashedRootId)) {
    q += " and starred = true";
  }
  if (cfg_.auth_owner_only && cfg_.team_drive_id.empty()) {
    q += " and (mimeType = 'application/vnd.google-apps.folder' or 'me' in owners)";
  }
  HttpRequest req;
  req.url = files_url() + "?q=" + url_encode(q) + "&fields=" +
            url_encode(std::string("nextPageToken,incompleteSearch,files(") +
                       fields_ + ")") +
            "&pageSize=" +
            std::to_string(page_size > 0 ? page_size : default_page_size()) +
            list_drive_params();
  if (!page_token->empty()) req.url += "&pageToken=" + url_encode(*page_token);
  req.accept_gzip = true;
  attach_resource_keys(req, {parent_id});

  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  if (json_bool(doc["incompleteSearch"], false)) {
    last_list_incomplete_ = true;
    LOG_WARN("gdrive files.list returned incompleteSearch=true for parent `",
             parent_id);
  }
  auto files = doc["files"];
  std::vector<DriveItem> page_items;
  for (size_t i = 0; files && i < files.num_children(); i++) {
    DriveItem item;
    if (parse_item(files[i], &item)) {
      page_items.push_back(std::move(item));
    }
  }
  hydrate_shortcuts_batch(&page_items);
  for (auto &it : page_items) {
    out->push_back(std::move(it));
  }
  *page_token = json_str(doc["nextPageToken"]);
  return 0;
}

namespace {

std::string extract_url_origin(std::string_view url) {
  size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t host_start = scheme + 3;
  size_t host_end = url.find('/', host_start);
  if (host_end == std::string_view::npos) host_end = url.size();
  std::string origin(url.substr(0, host_end));
  std::transform(origin.begin(), origin.end(), origin.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return origin;
}

std::string extract_url_host_lower(std::string_view url) {
  size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t host_start = scheme + 3;
  size_t host_end = url.find_first_of("/?:", host_start);
  if (host_end == std::string_view::npos) host_end = url.size();
  std::string host(url.substr(host_start, host_end - host_start));
  std::transform(host.begin(), host.end(), host.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return host;
}

bool host_matches_domain(std::string_view host, std::string_view domain) {
  if (host == domain) return true;
  if (host.size() <= domain.size() + 1) return false;
  return host[host.size() - domain.size() - 1] == '.' &&
         host.compare(host.size() - domain.size(), domain.size(), domain) == 0;
}

bool is_same_origin(std::string_view url, std::string_view base_url) {
  std::string uo = extract_url_origin(url);
  std::string bo = extract_url_origin(base_url);
  return !uo.empty() && uo == bo;
}

bool is_trusted_google_export_url(std::string_view url,
                                  std::string_view api_base_url) {
  if (is_same_origin(url, api_base_url)) return true;
  if (url.rfind("https://", 0) != 0) return false;
  std::string host = extract_url_host_lower(url);
  return host_matches_domain(host, "google.com") ||
         host_matches_domain(host, "googleapis.com") ||
         host_matches_domain(host, "googleusercontent.com");
}

bool should_send_auth_to_export_url(std::string_view url,
                                    std::string_view api_base_url) {
  if (is_same_origin(url, api_base_url)) return true;
  if (url.rfind("https://", 0) != 0) return false;
  std::string host = extract_url_host_lower(url);
  return host_matches_domain(host, "google.com") ||
         host_matches_domain(host, "googleapis.com");
}

}  // namespace

int GoogleDriveApi::fetch_export_link_bytes(const std::string &target_id,
                                            std::string_view export_mime,
                                            std::string *bytes) {
  HttpRequest meta_req;
  meta_req.url = files_url(target_id) + "?fields=exportLinks&" + kAllDrives;
  meta_req.accept_gzip = true;
  attach_resource_keys(meta_req, {target_id});
  HttpResponse meta_resp;
  int r = execute(meta_req, meta_resp);
  if (r < 0) return r;
  if (!meta_resp.ok()) {
    LOG_WARN("gdrive exportLinks lookup failed (HTTP `) for `; preserving -EFBIG",
             meta_resp.status, target_id);
    return -EFBIG;
  }

  auto doc = parse_json(meta_resp.body);
  auto links = doc ? doc["exportLinks"] : JsonNode();
  if (!links) return -EFBIG;
  std::string mime_key(export_mime);
  std::string cur_url = json_str(links[mime_key.c_str()]);
  if (cur_url.empty()) {
    LOG_WARN("gdrive exportLinks has no entry for mime ` on `", export_mime,
             target_id);
    return -EFBIG;
  }
  if (!is_trusted_google_export_url(cur_url, cfg_.api_base_url)) {
    LOG_ERROR("gdrive refusing untrusted exportLinks URL `",
              redact_url(cur_url));
    return -EPROTO;
  }

  constexpr int kMaxRedirects = 6;
  for (int hop = 0; hop <= kMaxRedirects; hop++) {
    StringResponseSink str_sink(kMaxExportLinkBytes);
    HttpRequest req;
    req.url = cur_url;
    req.authenticated =
        should_send_auth_to_export_url(cur_url, cfg_.api_base_url);
    req.follow_redirects = false;
    req.sink = &str_sink;
    HttpResponse resp;
    r = execute(req, resp);
    if (r < 0) return r;
    if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
        resp.status == 307 || resp.status == 308) {
      std::string loc(resp.header("Location"));
      if (loc.empty()) return -EPROTO;
      if (loc[0] == '/') {
        std::string orig = extract_url_origin(cur_url);
        if (orig.empty()) return -EPROTO;
        loc = orig + loc;
      }
      if (!is_trusted_google_export_url(loc, cfg_.api_base_url)) {
        LOG_ERROR("gdrive refusing untrusted exportLinks redirect `",
                  redact_url(loc));
        return -EPROTO;
      }
      cur_url = std::move(loc);
      continue;
    }
    if (!resp.ok()) return error_from_response(req, resp);
    *bytes = std::move(str_sink.data());
    return 0;
  }
  return -ELOOP;
}

int GoogleDriveApi::fetch_export_lro_bytes(const std::string &target_id,
                                           std::string_view export_mime,
                                           std::string *bytes) {
  // Official Google Drive v3 async download LRO for large Google Workspace docs
  // (>10 MB where /export returns exportSizeLimitExceeded).
  HttpRequest init_req;
  init_req.method = HttpMethod::kPost;
  init_req.url = files_url(target_id) + "/download?mimeType=" +
                 url_encode(export_mime) + "&" + kAllDrives;
  init_req.send_empty_body = true;
  attach_resource_keys(init_req, {target_id});
  HttpResponse init_resp;
  int r = execute(init_req, init_resp, false);
  if (r < 0) return r;
  if (init_resp.status == 404 || init_resp.status == 405 ||
      init_resp.status == 501) {
    return -ENOTSUP;
  }
  if (!init_resp.ok()) return error_from_response(init_req, init_resp);
  auto doc = parse_json(init_resp.body);
  if (!doc) return -EPROTO;

  std::string op_name = json_str(doc["name"]);
  bool done = json_bool(doc["done"], false);
  std::string dl_uri = json_str(doc["response"]["downloadUri"]);

  uint64_t delay_ms = 100;
  for (int poll = 0; !done && !op_name.empty() && poll < 60; poll++) {
    sleep_us(delay_ms * 1000);
    if (delay_ms < 1000) delay_ms = std::min<uint64_t>(delay_ms * 2, 1000);
    HttpRequest preq;
    if (op_name.rfind("operations/", 0) == 0) {
      preq.url = cfg_.api_base_url + "/" + op_name;
    } else {
      preq.url = cfg_.api_base_url + "/operations/" + url_encode(op_name);
    }
    preq.accept_gzip = true;
    HttpResponse presp;
    r = execute(preq, presp);
    if (r < 0) return r;
    if (!presp.ok()) return error_from_response(preq, presp);
    auto pdoc = parse_json(presp.body);
    if (!pdoc) return -EPROTO;
    if (pdoc["error"]) {
      LOG_ERROR("gdrive async download LRO failed for `: `", target_id,
                json_str(pdoc["error"]["message"]));
      return -EIO;
    }
    done = json_bool(pdoc["done"], false);
    if (done) {
      dl_uri = json_str(pdoc["response"]["downloadUri"]);
    }
  }
  if (!done || dl_uri.empty()) return -ETIMEDOUT;
  if (!is_trusted_google_export_url(dl_uri, cfg_.api_base_url)) {
    LOG_ERROR("gdrive refusing untrusted LRO downloadUri `", redact_url(dl_uri));
    return -EPROTO;
  }

  std::string cur_url = std::move(dl_uri);
  constexpr int kMaxRedirects = 6;
  for (int hop = 0; hop <= kMaxRedirects; hop++) {
    StringResponseSink str_sink(kMaxExportLinkBytes);
    HttpRequest dreq;
    dreq.url = cur_url;
    dreq.authenticated =
        should_send_auth_to_export_url(cur_url, cfg_.api_base_url);
    dreq.follow_redirects = false;
    dreq.sink = &str_sink;
    HttpResponse dresp;
    r = execute(dreq, dresp);
    if (r < 0) return r;
    if (dresp.status == 301 || dresp.status == 302 || dresp.status == 303 ||
        dresp.status == 307 || dresp.status == 308) {
      std::string loc(dresp.header("Location"));
      if (loc.empty()) return -EPROTO;
      if (loc[0] == '/') {
        std::string orig = extract_url_origin(cur_url);
        if (orig.empty()) return -EPROTO;
        loc = orig + loc;
      }
      if (!is_trusted_google_export_url(loc, cfg_.api_base_url)) {
        LOG_ERROR("gdrive refusing untrusted LRO redirect `", redact_url(loc));
        return -EPROTO;
      }
      cur_url = std::move(loc);
      continue;
    }
    if (!dresp.ok()) return error_from_response(dreq, dresp);
    *bytes = std::move(str_sink.data());
    return 0;
  }
  return -ELOOP;
}

int GoogleDriveApi::fetch_exported_bytes(
    const DriveItem &item, std::shared_ptr<const std::string> *bytes) {
  static constexpr size_t kLinkPfxLen = sizeof(kLinkExportMimePrefix) - 1;
  if (item.export_mime.size() > kLinkPfxLen &&
      item.export_mime.compare(0, kLinkPfxLen, kLinkExportMimePrefix) == 0) {
    std::string_view ext = std::string_view(item.export_mime).substr(kLinkPfxLen);
    std::string url = item.web_url;
    if (url.empty()) {
      url = "https://drive.google.com/open?id=" + item.effective_id();
    }
    *bytes = std::make_shared<const std::string>(
        generate_cloud_link_file_content(ext, item.name, url));
    return 0;
  }

  const std::string &target_id = item.effective_id();
  const std::string cache_key = target_id + "|" + item.export_mime;
  uint64_t now = gd_steady_now_us();
  if (!item.version.empty()) {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    auto it = provider_shared_->gd_export_cache.find(cache_key);
    if (it != provider_shared_->gd_export_cache.end() &&
        it->second.expire_at_us > now && it->second.version == item.version &&
        it->second.bytes) {
      *bytes = it->second.bytes;
      return 0;
    }
  }

  std::string fetched;
  StringResponseSink str_sink(kMaxExportBytes);
  HttpRequest req;
  req.url = files_url(target_id) + "/export?mimeType=" +
            url_encode(item.export_mime);
  req.sink = &str_sink;
  attach_resource_keys(req, {item.id, target_id});
  HttpResponse resp;
  int r = execute(req, resp);
  bool try_large_fallback = false;
  if (r == -EFBIG) {
    try_large_fallback = true;
  } else if (r < 0) {
    return r;
  } else if (!resp.ok()) {
    if (resp.status == 403 &&
        resp.body.find("exportSizeLimitExceeded") != std::string::npos) {
      try_large_fallback = true;
    } else {
      return error_from_response(req, resp);
    }
  }
  if (try_large_fallback) {
    LOG_WARN("gdrive /export exceeded direct export limit for `, trying async download LRO then exportLinks (mime=`)",
             target_id, item.export_mime);
    int lro_r = fetch_export_lro_bytes(target_id, item.export_mime, &fetched);
    if (lro_r != 0) {
      int fr = fetch_export_link_bytes(target_id, item.export_mime, &fetched);
      if (fr < 0) return fr;
    }
  } else {
    fetched = std::move(str_sink.data());
  }

  auto shared_bytes = std::make_shared<const std::string>(std::move(fetched));
  // Bound process-wide export cache by both entry count and total buffered RAM.
  if (!item.version.empty()) {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    auto &cache = provider_shared_->gd_export_cache;
    size_t total_cached = 0;
    for (auto cit = cache.begin(); cit != cache.end();) {
      if (cit->second.expire_at_us <= now || !cit->second.bytes) {
        cit = cache.erase(cit);
      } else {
        total_cached += cit->second.bytes->size();
        ++cit;
      }
    }
    if (shared_bytes->size() <= kMaxExportCacheTotalBytes) {
      while (!cache.empty() &&
             (cache.size() >= kMaxExportCacheEntries ||
              total_cached + shared_bytes->size() > kMaxExportCacheTotalBytes)) {
        auto oldest = cache.begin();
        for (auto cit = cache.begin(); cit != cache.end(); ++cit) {
          if (cit->second.expire_at_us < oldest->second.expire_at_us) {
            oldest = cit;
          }
        }
        if (oldest->second.bytes) total_cached -= oldest->second.bytes->size();
        cache.erase(oldest);
      }
      cache[cache_key] = CloudProviderShared::ExportCacheEntry{
          item.version, shared_bytes, now + kExportCacheTtlUs};
    }
  }
  *bytes = std::move(shared_bytes);
  return 0;
}

int GoogleDriveApi::resolve_item_size(DriveItem *item) {
  if (!item || item->is_dir) return 0;
  if (!item->shortcut_target_id.empty() && item->size == 0 &&
      item->export_mime.empty()) {
    DriveItem target;
    int r = get_item(item->shortcut_target_id, &target);
    if (r < 0) return r;
    item->size = target.size;
    item->mtime = target.mtime;
    item->version = target.version;
    item->content_hash = target.content_hash;
    item->sha1_hash = target.sha1_hash;
    item->sha256_hash = target.sha256_hash;
    item->skip_checksum = target.skip_checksum;
    item->export_mime = target.export_mime;
  }
  if (!item->export_mime.empty() && item->size == 0) {
    std::shared_ptr<const std::string> exported;
    int r = fetch_exported_bytes(*item, &exported);
    if (r < 0) return r;
    item->size = exported ? exported->size() : 0;
  }
  return 0;
}

ssize_t GoogleDriveApi::download(const DriveItem &item, uint64_t offset,
                                 uint64_t size, ResponseSink *sink) {
  if (size == 0) return 0;
  if (item.size == 0 && item.export_mime.empty() &&
      item.shortcut_target_id.empty()) {
    // Short-circuit known 0-byte regular files to avoid an HTTP 416 RTT.
    return 0;
  }
  register_item_context(item);
  if (!item.export_mime.empty()) {
    std::shared_ptr<const std::string> exported;
    int r = fetch_exported_bytes(item, &exported);
    if (r < 0) return r;
    if (!exported || offset >= exported->size()) return 0;
    size_t take = std::min<uint64_t>(size, exported->size() - offset);
    sink->reset();
    return sink->write(exported->data() + offset, take);
  }
  HttpRequest req;
  req.url = files_url(item.effective_id()) + "?alt=media&" + kAllDrives;
  if (cfg_.v2_download_min_size > 0 && item.size >= cfg_.v2_download_min_size) {
    size_t v3pos = req.url.find("/drive/v3/files/");
    if (v3pos != std::string::npos) {
      req.url.replace(v3pos, 16, "/drive/v2/files/");
    }
  }
  if (cfg_.acknowledge_abuse) {
    req.url += "&acknowledgeAbuse=true";
  }
  req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                              std::to_string(offset + size - 1));
  attach_resource_keys(req, {item.id, item.effective_id()});
  req.sink = sink;
  HttpResponse resp;
  auto t0 = std::chrono::steady_clock::now();
  int r = execute(req, resp);
  auto dt_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  if (r < 0) return r;
  if (resp.status == 416) return 0;  // offset at or beyond EOF
  if (!resp.ok()) return error_from_response(req, resp);
  if (pacer_) pacer_->record_http_transfer_us(dt_us);
  uint64_t drift_total = 0;
  std::string bad_reason;
  int vr = validate_range_response(resp, offset, size, item.size, &drift_total,
                                   &bad_reason,
                                   /*require_content_range_on_206=*/false);
  if (vr < 0) {
    LOG_ERROR("gdrive invalid Range response for `: ` (status=`, off=`, len=`)",
              item.effective_id(), bad_reason, resp.status, offset, size);
    return vr;
  }
  if (drift_total > 0) {
    if (pacer_) pacer_->record_range_size_drift();
    LOG_WARN("gdrive Content-Range total (`) differs from cached size (`) for `",
             drift_total, item.size, item.effective_id());
  }
  return static_cast<ssize_t>(resp.sink_bytes);
}

int GoogleDriveApi::create_folder(const std::string &parent_id,
                                  std::string_view name, DriveItem *out) {
  std::string rname = to_remote_name(name);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = files_url() + "?fields=" + url_encode(fields_) + "&" + kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {parent_id});
  req.body = "{\"name\":\"" + json_escape(rname) + "\",\"mimeType\":\"" +
             kFolderMime + "\",\"parents\":[\"" + json_escape(parent_id) +
             "\"]}";
  return fetch_item(req, out);
}


int GoogleDriveApi::create_folder_batch(const std::string &parent_id,
                                        const std::vector<std::string> &names,
                                        std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(names.size());
  }
  if (names.empty()) return 0;
  if (names.size() == 1) {
    DriveItem created;
    int r = create_folder(parent_id, names[0], &created);
    if (r == 0 && out) (*out)[0] = std::move(created);
    return r;
  }
  std::string batch_url = derive_gdrive_batch_url(cfg_.api_base_url);
  if (batch_url.empty()) {
    return ICloudDriveApi::create_folder_batch(parent_id, names, out);
  }

  const std::string api_pfx = derive_gdrive_api_path_prefix(cfg_.api_base_url);
  const std::string qu_param =
      cfg_.quota_user.empty() ? std::string()
                              : ("&quotaUser=" + url_encode(cfg_.quota_user));
  const std::string rk = build_resource_keys_header({parent_id});
  constexpr size_t kGoogleBatchMax = 100;
  int first_err = 0;

  auto find_or_create_folder = [&](const std::string &fname,
                                   DriveItem *dst) -> int {
    std::vector<DriveItem> existing;
    if (find_children(parent_id, fname, &existing) == 0) {
      for (auto &ex : existing) {
        if (ex.is_dir) {
          if (dst) *dst = std::move(ex);
          return 0;
        }
      }
    }
    DriveItem created;
    int sr = create_folder(parent_id, fname, &created);
    if (sr == 0 && dst) *dst = std::move(created);
    return sr;
  };

  for (size_t off = 0; off < names.size(); off += kGoogleBatchMax) {
    size_t end = std::min(names.size(), off + kGoogleBatchMax);
    std::string boundary = random_boundary();
    std::string body;
    for (size_t i = off; i < end; i++) {
      std::string rname = to_remote_name(names[i]);
      std::string json_body =
          "{\"name\":\"" + json_escape(rname) + "\",\"mimeType\":\"" +
          kFolderMime + "\",\"parents\":[\"" + json_escape(parent_id) + "\"]}";
      body += "--" + boundary + "\r\n";
      body += "Content-Type: application/http\r\n";
      body += "Content-ID: <" + std::to_string(i - off) + ">\r\n\r\n";
      body += "POST " + api_pfx + "/files?fields=" + url_encode(fields_) + "&" +
              kAllDrives + qu_param + " HTTP/1.1\r\n";
      body += "Content-Type: application/json; charset=UTF-8\r\n";
      if (!rk.empty()) body += "X-Goog-Drive-Resource-Keys: " + rk + "\r\n";
      body += "Content-Length: " + std::to_string(json_body.size()) +
              "\r\n\r\n";
      body += json_body + "\r\n";
    }
    body += "--" + boundary + "--\r\n";

    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = batch_url;
    req.add_header("Content-Type", "multipart/mixed; boundary=" + boundary);
    req.accept_gzip = true;
    req.batch_cost = static_cast<uint32_t>(end - off);
    req.body = std::move(body);
    HttpResponse resp;
    int r = execute(req, resp, /*allow_retry=*/false);
    if (r < 0 || !resp.ok()) {
      for (size_t i = off; i < end; i++) {
        int sr = find_or_create_folder(names[i], out ? &(*out)[i] : nullptr);
        if (sr < 0 && first_err == 0) first_err = sr;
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
      const bool retryable_part =
          (st == -1 || RetryPolicy::is_retryable_status(st) ||
           (st == 403 &&
            (parts[k].body.find("ateLimitExceeded") != std::string::npos ||
             parts[k].body.find("quotaExceeded") != std::string::npos)));
      if (!retryable_part) {
        int se = http_status_to_errno(st);
        if (first_err == 0) first_err = se;
        continue;
      }
      int sr = find_or_create_folder(names[off + k],
                                     out ? &(*out)[off + k] : nullptr);
      if (sr < 0 && first_err == 0) first_err = sr;
    }
  }
  return first_err;
}

int GoogleDriveApi::create_shortcut(const std::string &parent_id,
                                    std::string_view name,
                                    const std::string &target_id,
                                    DriveItem *out) {
  if (!cfg_.expose_shortcuts) return -EOPNOTSUPP;
  if (target_id.empty()) return -EINVAL;
  std::string rname = to_remote_name(name);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = files_url() + "?fields=" + url_encode(fields_) + "&" + kAllDrives;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {parent_id, target_id});
  req.body = "{\"name\":\"" + json_escape(rname) + "\",\"mimeType\":\"" +
             kShortcutMime + "\",\"parents\":[\"" + json_escape(parent_id) +
             "\"],\"shortcutDetails\":{\"targetId\":\"" +
             json_escape(target_id) + "\"}}";
  return fetch_item(req, out);
}

int GoogleDriveApi::create_symlink(const std::string &parent_id,
                                   std::string_view name,
                                   std::string_view target, DriveItem *out) {
  if (name.empty() || target.empty()) return -EINVAL;
  if (target.size() > 4096) return -ENAMETOOLONG;

  std::string rname = to_remote_name(name);
  std::string boundary = random_boundary();
  std::string now_iso = format_rfc3339_utc(time(nullptr));
  std::string gen_id = acquire_generated_id();
  std::string encoded_target = url_encode(target, /*keep_slash=*/true);
  const bool target_in_prop =
      (std::strlen(kSymlinkTargetPropKey) + encoded_target.size() <=
       kGdrivePropMaxBytes);

  std::string meta = "{\"name\":\"" + json_escape(rname) + "\",\"mimeType\":\"" +
                     kSymlinkMime + "\",\"parents\":[\"" +
                     json_escape(parent_id) + "\"],\"modifiedTime\":\"" +
                     now_iso + "\",\"createdTime\":\"" + now_iso +
                     "\",\"properties\":{\"" + kSymlinkPropKey + "\":\"1\"";
  if (target_in_prop) {
    meta += ",\"";
    meta += kSymlinkTargetPropKey;
    meta += "\":\"";
    meta += json_escape(encoded_target);
    meta += "\"";
  }
  meta += "}";
  if (!gen_id.empty()) {
    meta += ",\"id\":\"" + json_escape(gen_id) + "\"";
  }
  meta += "}";

  std::string prefix = "--" + boundary +
                       "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" +
                       meta + "\r\n--" + boundary + "\r\nContent-Type: " +
                       kSymlinkMime + "\r\n\r\n";
  std::string suffix = "\r\n--" + boundary + "--";

  struct iovec iov {
    const_cast<char *>(target.data()), target.size()
  };
  IovecUploadSource body_src(&iov, 1);
  MultipartRelatedSource multi(std::move(prefix), &body_src, std::move(suffix));

  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.idempotent_post = !gen_id.empty();
  req.url = cfg_.upload_base_url + "/files?uploadType=multipart&fields=" +
            url_encode(fields_) + "&" + kAllDrives + upload_extra_params();
  req.add_header("Content-Type", "multipart/related; boundary=" + boundary);
  attach_resource_keys(req, {parent_id});
  req.body_source = &multi;
  req.body_offset = 0;
  req.body_size = multi.size();

  DriveItem local_out;
  DriveItem *dst = out ? out : &local_out;
  int r = fetch_item(req, dst, /*allow_imported_doc=*/false, !gen_id.empty());
  if (r == -EEXIST && !gen_id.empty()) {
    DriveItem existing;
    if (get_item(gen_id, &existing) == 0 && !existing.is_dir) {
      *dst = std::move(existing);
      r = 0;
    }
  }
  if (r == 0) {
    dst->is_symlink = true;
    dst->symlink_target.assign(target.data(), target.size());
    dst->size = target.size();
  }
  return r;
}

int GoogleDriveApi::try_resume_session(UploadSessionState *state,
                                       UploadSource *src, DriveItem *out,
                                       bool *handled,
                                       bool allow_imported_doc) {
  *handled = false;
  if (!state || state->session_url.empty()) return 0;

  uint64_t offset = 0;
  bool done = false;
  int qr = query_session(state->session_url, src->size(), &offset, out, &done,
                         allow_imported_doc, state->cancel_token);
  if (qr == 0) {
    *handled = true;
    if (done) return 0;
    state->committed_offset = offset;
    state->emit_checkpoint();
    bool session_expired = false;
    int ur = upload_chunks(state->session_url, src, out, offset, state,
                           allow_imported_doc, &session_expired);
    if (session_expired) {
      // Mid-resume session expired (404/410); allow caller to restart cleanly.
      *handled = false;
      return 0;
    }
    return ur;
  }
  if (qr == -ENOENT) {
    // Saved session expired (404/410); clear it so caller starts a fresh one.
    LOG_WARN("gdrive saved upload session expired, starting a new session");
    state->session_url.clear();
    state->committed_offset = 0;
    state->emit_checkpoint();
    return 0;
  }
  *handled = true;
  return qr;
}

std::string GoogleDriveApi::acquire_generated_id() {
  if (!cfg_.use_generate_ids) return {};
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    if (!provider_shared_->gd_generated_ids.empty()) {
      std::string id = std::move(provider_shared_->gd_generated_ids.front());
      provider_shared_->gd_generated_ids.pop_front();
      return id;
    }
  }
  HttpRequest req;
  req.url = files_url() + "/generateIds?count=1000&space=" +
            std::string(cfg_.use_app_data_folder ? "appDataFolder" : "drive");
  req.accept_gzip = true;
  HttpResponse resp;
  if (execute(req, resp, false) != 0 || !resp.ok()) return {};
  auto doc = parse_json(resp.body);
  auto ids = doc ? doc["ids"] : JsonNode();
  if (!ids || ids.num_children() == 0) return {};
  std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
  for (size_t i = 0; i < ids.num_children(); i++) {
    std::string id = json_str(ids[i]);
    if (!id.empty()) provider_shared_->gd_generated_ids.push_back(std::move(id));
  }
  if (provider_shared_->gd_generated_ids.empty()) return {};
  std::string out = std::move(provider_shared_->gd_generated_ids.front());
  provider_shared_->gd_generated_ids.pop_front();
  return out;
}

int GoogleDriveApi::verify_upload_hash(std::string_view label,
                                       UploadSource *src,
                                       const DriveItem &item) const {
  if (cfg_.skip_hash_check || item.skip_checksum || cfg_.hash_type == "none") {
    return 0;
  }
  if (cfg_.hash_type == "sha256" ||
      (cfg_.hash_type == "auto" && !is_hex_md5(item.content_hash) &&
       is_hex_sha256(item.sha256_hash))) {
    if (!is_hex_sha256(item.sha256_hash)) return 0;
    std::string local_sha256;
    if (compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0 &&
        !ascii_equals_ignore_case(local_sha256, item.sha256_hash)) {
      LOG_ERROR("gdrive SHA256 mismatch after upload of `: local `, remote `",
                label, local_sha256, item.sha256_hash);
      return -EIO;
    }
    return 0;
  }
  if (cfg_.hash_type == "sha1" ||
      (cfg_.hash_type == "auto" && !is_hex_md5(item.content_hash) &&
       is_hex_sha1(item.sha1_hash))) {
    if (!is_hex_sha1(item.sha1_hash)) return 0;
    std::string local_sha1;
    if (compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0 &&
        !ascii_equals_ignore_case(local_sha1, item.sha1_hash)) {
      LOG_ERROR("gdrive SHA1 mismatch after upload of `: local `, remote `",
                label, local_sha1, item.sha1_hash);
      return -EIO;
    }
    return 0;
  }
  if (is_hex_md5(item.content_hash)) {
    std::string local_md5;
    if (compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
        !ascii_equals_ignore_case(local_md5, item.content_hash)) {
      LOG_ERROR("gdrive MD5 mismatch after upload of `: local `, remote `",
                label, local_md5, item.content_hash);
      return -EIO;
    }
  }
  return 0;
}

int GoogleDriveApi::multipart_upload(const std::string &parent_id,
                                     std::string_view name, UploadSource *src,
                                     DriveItem *out,
                                     std::string_view import_mime,
                                     const CancelTokenPtr &cancel,
                                     std::string_view mime_name,
                                     bool *used_idempotent_id_out,
                                     time_t desired_mtime_sec) {
  std::string rname = to_remote_name(name);
  std::string boundary = random_boundary();
  std::string inferred =
      infer_mime_type(mime_name.empty() ? name : mime_name);
  std::string now_iso = format_rfc3339_utc(time(nullptr));
  std::string mtime_iso = (desired_mtime_sec > 0)
                              ? format_rfc3339_utc(desired_mtime_sec)
                              : now_iso;
  std::string gen_id = acquire_generated_id();
  if (used_idempotent_id_out) *used_idempotent_id_out = !gen_id.empty();
  std::string meta = "{\"name\":\"" + json_escape(rname) + "\",\"parents\":[\"" +
                     json_escape(parent_id) + "\"],\"modifiedTime\":\"" +
                     mtime_iso + "\",\"createdTime\":\"" + now_iso + "\"";
  if (!gen_id.empty()) {
    meta += ",\"id\":\"" + json_escape(gen_id) + "\"";
  }
  if (!import_mime.empty()) {
    meta += ",\"mimeType\":\"" + json_escape(import_mime) + "\"";
  }
  meta += "}";
  std::string prefix = "--" + boundary +
                       "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" +
                       meta + "\r\n--" + boundary + "\r\nContent-Type: " +
                       inferred + "\r\n\r\n";
  std::string suffix = "\r\n--" + boundary + "--";

  MultipartRelatedSource multi(std::move(prefix), src, std::move(suffix));
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.idempotent_post = !gen_id.empty();
  req.url = cfg_.upload_base_url + "/files?uploadType=multipart&fields=" +
            url_encode(fields_) + "&" + kAllDrives + upload_extra_params();
  req.add_header("Content-Type", "multipart/related; boundary=" + boundary);
  attach_resource_keys(req, {parent_id});
  req.body_source = &multi;
  req.body_offset = 0;
  req.body_size = multi.size();
  req.cancel_token = cancel;
  int r = fetch_item(req, out, !import_mime.empty(), !gen_id.empty());
  if (r == -EEXIST && !gen_id.empty()) {
    // Idempotent recovery: a retried POST with the same pre-generated ID hit
    // 409 Conflict because the first attempt actually committed on Google Drive.
    DriveItem existing;
    if (get_item(gen_id, &existing) == 0 && !existing.is_dir) {
      *out = std::move(existing);
      return 0;
    }
  }
  return r;
}

int GoogleDriveApi::media_upload(const std::string &file_id,
                                 std::string_view name, UploadSource *src,
                                 DriveItem *out,
                                 const CancelTokenPtr &cancel) {
  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = cfg_.upload_base_url + "/files/" + url_encode(file_id) +
            "?uploadType=media&fields=" + url_encode(fields_) + "&" +
            kAllDrives + upload_extra_params();
  req.add_header("Content-Type", name.empty() ? "application/octet-stream"
                                              : infer_mime_type(name));
  attach_resource_keys(req, {file_id});
  req.body_source = src;
  req.body_offset = 0;
  req.body_size = src->size();
  req.send_empty_body = true;
  req.cancel_token = cancel;
  return fetch_item(req, out);
}

int GoogleDriveApi::upload_new(const std::string &parent_id,
                               std::string_view name, UploadSource *src,
                               DriveItem *out, UploadSessionState *state) {
  std::string remote_name;
  std::string import_mime;
  const bool is_import = resolve_import_upload(name, &remote_name, &import_mime);
  const CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  const std::string_view lookup_name =
      (is_import && cfg_.export_google_docs) ? name
                                             : std::string_view(remote_name);

  const bool had_session = state && !state->session_url.empty();
  const time_t desired_mtime_sec = state ? state->desired_mtime_sec : 0;
  bool sent_desired_mtime = false;
  bool handled = false;
  int rr = try_resume_session(state, src, out, &handled, is_import);
  if (!handled) {
    if (is_import && cfg_.export_google_docs && remote_name != name &&
        !had_session) {
      // In-place Google Docs import update: find_children queries both the full
      // exported name and the stripped stem and returns parse_item()'s exported
      // name (e.g. "Report.docx"), so pass original `name` to match it.
      std::vector<DriveItem> matches;
      if (find_children(parent_id, name, &matches) == 0 &&
          matches.size() == 1 && !matches[0].is_dir &&
          !matches[0].export_mime.empty()) {
        DriveItem target = matches[0];
        target.name.assign(name.data(), name.size());
        return upload_replace(target, src, out, state);
      }
    }
    if (had_session) {
      // Saved session expired (404/410); check if the file already materialized
      // before issuing POST so we never create a duplicate entry on Google Drive.
      std::vector<DriveItem> matches;
      if (find_children(parent_id, lookup_name, &matches) == 0 &&
          matches.size() == 1 && !matches[0].is_dir) {
        return upload_replace(matches[0], src, out, state);
      }
    }

    const uint64_t simple_limit = std::min<uint64_t>(
        std::min<uint64_t>(kSimpleUploadLimit, cfg_.upload_cutoff),
        cfg_.upload_chunk_size);
    if (src->size() <= simple_limit) {
      auto is_transient_upload_net_error = [](int e) {
        return e == -ECONNRESET || e == -EPIPE || e == -ECONNABORTED ||
               e == -ETIMEDOUT || e == -ECONNREFUSED;
      };
      bool used_idempotent_id = false;
      sent_desired_mtime = (desired_mtime_sec > 0);
      rr = multipart_upload(parent_id, remote_name, src, out, import_mime,
                            cancel, name, &used_idempotent_id,
                            desired_mtime_sec);
      if (!used_idempotent_id && is_transient_upload_net_error(rr)) {
        // Non-idempotent POST multipart_upload (when use_generate_ids is false)
        // cannot be blindly retried inside CloudApiBase without risking
        // duplicate files on Google Drive. Disambiguate against remote state
        // before retrying: if absent, retry safely; if already committed,
        // verify size/hash and adopt (or replace in-place if mismatched).
        for (int retry = 0; retry < 2 && is_transient_upload_net_error(rr);
             retry++) {
          if (cancel && cancel->is_cancelled()) {
            rr = -ECANCELED;
            break;
          }
          const uint64_t delay_us = (retry == 0 ? 150ULL : 500ULL) * 1000ULL;
          if (!sleep_us_cancelable(delay_us, cancel)) {
            rr = -ECANCELED;
            break;
          }
          std::vector<DriveItem> matches;
          int fr = find_children(parent_id, lookup_name, &matches);
          if (fr != 0) {
            break;
          }
          std::vector<DriveItem> file_matches;
          for (auto &m : matches) {
            if (!m.is_dir) file_matches.push_back(std::move(m));
          }
          if (file_matches.size() == 1) {
            const DriveItem &existing = file_matches[0];
            const bool has_remote_hash =
                !existing.skip_checksum &&
                (is_hex_md5(existing.content_hash) ||
                 is_hex_sha1(existing.sha1_hash) ||
                 is_hex_sha256(existing.sha256_hash));
            const bool can_adopt =
                !is_import && existing.size == src->size() &&
                (src->size() == 0 ||
                 (has_remote_hash && !cfg_.skip_hash_check &&
                  cfg_.hash_type != "none" &&
                  verify_upload_hash(name, src, existing) == 0));
            if (can_adopt) {
              LOG_INFO("gdrive multipart_upload recovered already-committed file ` (id=`) after transient net error `",
                       name, existing.id, -rr);
              *out = existing;
              sent_desired_mtime = false;
              rr = 0;
              break;
            }
            LOG_WARN("gdrive multipart_upload found existing/partial file ` (id=`) after transient net error `; replacing in-place",
                     name, existing.id, -rr);
            return upload_replace(existing, src, out, state);
          }
          if (!file_matches.empty()) {
            // Multiple pre-existing duplicates in parent folder: do not guess.
            break;
          }
          LOG_WARN("gdrive multipart_upload for ` failed with errno ` and remote check confirmed absent; retrying (attempt `)",
                   name, -rr, retry + 1);
          sent_desired_mtime = (desired_mtime_sec > 0);
          rr = multipart_upload(parent_id, remote_name, src, out, import_mime,
                                cancel, name, &used_idempotent_id,
                                desired_mtime_sec);
        }
      }
    } else {
      for (int session_try = 0; session_try < 2; session_try++) {
        HttpRequest req;
        req.method = HttpMethod::kPost;
        // Initiating a resumable upload session allocates no visible Drive file
        // until chunk PUTs complete, so transport/API retry is duplicate-free.
        req.idempotent_post = true;
        req.url = cfg_.upload_base_url + "/files?uploadType=resumable&fields=" +
                  url_encode(fields_) + "&" + kAllDrives + upload_extra_params();
        attach_resource_keys(req, {parent_id});
        std::string encoded_name = to_remote_name(remote_name);
        std::string now_iso = format_rfc3339_utc(time(nullptr));
        std::string mtime_iso = (desired_mtime_sec > 0)
                                    ? format_rfc3339_utc(desired_mtime_sec)
                                    : now_iso;
        std::string gen_id = (session_try == 0) ? acquire_generated_id() : "";
        req.body = "{\"name\":\"" + json_escape(encoded_name) +
                   "\",\"parents\":[\"" + json_escape(parent_id) +
                   "\"],\"modifiedTime\":\"" + mtime_iso +
                   "\",\"createdTime\":\"" + now_iso + "\"";
        if (!gen_id.empty()) {
          req.body += ",\"id\":\"" + json_escape(gen_id) + "\"";
        }
        if (is_import) {
          req.body += ",\"mimeType\":\"" + json_escape(import_mime) + "\"";
        }
        req.body += "}";
        req.add_header("X-Upload-Content-Type", infer_mime_type(name));
        req.cancel_token = cancel;
        bool session_expired = false;
        sent_desired_mtime = (desired_mtime_sec > 0);
        rr = start_session(req, src, out, state, is_import, &session_expired);
        if (rr == -EEXIST && !gen_id.empty()) {
          DriveItem existing;
          if (get_item(gen_id, &existing) == 0 && !existing.is_dir) {
            *out = std::move(existing);
            rr = 0;
          }
        }
        if (!session_expired) break;
        LOG_WARN("gdrive upload session expired mid-upload for `; restarting once",
                 remote_name);
        std::vector<DriveItem> matches;
        if (find_children(parent_id, lookup_name, &matches) == 0 &&
            matches.size() == 1 && !matches[0].is_dir) {
          return upload_replace(matches[0], src, out, state);
        }
      }
    }
  }
  if (rr == 0 && !is_import) {
    int vr = verify_upload_hash(name, src, *out);
    if (vr < 0) return vr;
  }
  if (rr == 0 && sent_desired_mtime && state && !cfg_.use_created_date &&
      !cfg_.use_shared_date && out &&
      out->mtime.tv_sec == state->desired_mtime_sec) {
    state->applied_mtime_sec = state->desired_mtime_sec;
  }
  return rr;
}

int GoogleDriveApi::upload_replace(const DriveItem &item, UploadSource *src,
                                   DriveItem *out, UploadSessionState *state,
                                   const std::string * /*expected_version*/) {
  register_item_context(item);
  // Google Drive forbids uploading content onto a shortcut object itself;
  // replace the shortcut with a regular file in the same parent folder.
  if (!item.shortcut_target_id.empty()) {
    std::string pid = item.parent_id;
    if (pid.empty()) {
      DriveItem fresh;
      int gr = get_item(item.id, &fresh);
      if (gr < 0) return gr;
      pid = fresh.parent_id;
    }
    if (pid.empty()) return -EINVAL;
    int dr = remove(item);
    if (dr < 0 && dr != -ENOENT) return dr;
    if (state) {
      state->session_url.clear();
      state->committed_offset = 0;
      state->emit_checkpoint();
    }
    return upload_new(pid, item.name, src, out, state);
  }
  std::string dummy_rname, import_mime;
  const bool is_import =
      resolve_import_upload(item.name, &dummy_rname, &import_mime);
  const CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  const time_t desired_mtime_sec = state ? state->desired_mtime_sec : 0;
  bool sent_desired_mtime = false;
  bool handled = false;
  int rr = try_resume_session(state, src, out, &handled, is_import);
  if (!handled) {
    const uint64_t simple_limit = std::min<uint64_t>(
        std::min<uint64_t>(kSimpleUploadLimit, cfg_.upload_cutoff),
        cfg_.upload_chunk_size);
    if (src->size() <= simple_limit && !is_import && desired_mtime_sec <= 0) {
      rr = media_upload(item.id, item.name, src, out, cancel);
    } else if (src->size() <= simple_limit) {
      std::string boundary = random_boundary();
      std::string mtime_iso = format_rfc3339_utc(
          desired_mtime_sec > 0 ? desired_mtime_sec : time(nullptr));
      std::string meta = "{";
      if (is_import) {
        meta += "\"mimeType\":\"" + json_escape(import_mime) + "\",";
      }
      meta += "\"modifiedTime\":\"" + mtime_iso + "\"}";
      std::string prefix =
          "--" + boundary +
          "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + meta +
          "\r\n--" + boundary + "\r\nContent-Type: " +
          (item.name.empty() ? std::string("application/octet-stream")
                             : infer_mime_type(item.name)) +
          "\r\n\r\n";
      std::string suffix = "\r\n--" + boundary + "--";
      MultipartRelatedSource multi(std::move(prefix), src, std::move(suffix));
      HttpRequest req;
      req.method = HttpMethod::kPatch;
      req.url = cfg_.upload_base_url + "/files/" + url_encode(item.id) +
                "?uploadType=multipart&fields=" + url_encode(fields_) + "&" +
                kAllDrives + upload_extra_params();
      req.add_header("Content-Type", "multipart/related; boundary=" + boundary);
      attach_resource_keys(req, {item.id});
      req.body_source = &multi;
      req.body_offset = 0;
      req.body_size = multi.size();
      req.cancel_token = cancel;
      sent_desired_mtime = (desired_mtime_sec > 0);
      rr = fetch_item(req, out, is_import);
    } else {
      for (int session_try = 0; session_try < 2; session_try++) {
        HttpRequest req;
        req.method = HttpMethod::kPatch;
        req.url = cfg_.upload_base_url + "/files/" + url_encode(item.id) +
                  "?uploadType=resumable&fields=" + url_encode(fields_) + "&" +
                  kAllDrives + upload_extra_params();
        attach_resource_keys(req, {item.id});
        std::string mtime_iso = format_rfc3339_utc(
            desired_mtime_sec > 0 ? desired_mtime_sec : time(nullptr));
        req.body = "{\"modifiedTime\":\"" + mtime_iso + "\"";
        if (is_import) {
          req.body += ",\"mimeType\":\"" + json_escape(import_mime) + "\"";
        }
        req.body += "}";
        req.add_header("X-Upload-Content-Type", infer_mime_type(item.name));
        req.cancel_token = cancel;
        bool session_expired = false;
        sent_desired_mtime = (desired_mtime_sec > 0);
        rr = start_session(req, src, out, state, is_import, &session_expired);
        if (!session_expired) break;
        LOG_WARN("gdrive replace session expired mid-upload for `; restarting once",
                 item.id);
      }
    }
  }
  if (rr == 0) {
    if (is_import && !item.export_mime.empty()) {
      std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
      erase_gd_export_cache_locked(provider_shared_.get(), item.id);
      erase_gd_export_cache_locked(provider_shared_.get(), item.effective_id());
    } else if (!is_import) {
      int vr = verify_upload_hash(item.id, src, *out);
      if (vr < 0) return vr;
    }
    if (sent_desired_mtime && state && !cfg_.use_created_date &&
        !cfg_.use_shared_date && out &&
        out->mtime.tv_sec == state->desired_mtime_sec) {
      state->applied_mtime_sec = state->desired_mtime_sec;
    }
  }
  return rr;
}

int GoogleDriveApi::start_session(HttpRequest &req, UploadSource *src,
                                  DriveItem *out, UploadSessionState *state,
                                  bool allow_imported_doc,
                                  bool *session_expired_out) {
  req.follow_redirects = false;
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  bool has_uct = false;
  for (const auto &h : req.headers) {
    if (ascii_equals_ignore_case(h.name, "X-Upload-Content-Type")) {
      has_uct = true;
      break;
    }
  }
  if (!has_uct) {
    req.add_header("X-Upload-Content-Type", "application/octet-stream");
  }
  req.add_header("X-Upload-Content-Length", std::to_string(src->size()));
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  std::string session(resp.header("Location"));
  if (session.empty()) {
    LOG_ERROR("gdrive resumable upload returned no session URL");
    return -EPROTO;
  }
  if (state) {
    state->session_url = session;
    state->committed_offset = 0;
    state->emit_checkpoint();
  }
  return upload_chunks(session, src, out, 0, state, allow_imported_doc,
                       session_expired_out);
}

// Asks the session how much it has committed. Sets *done and *out when the
// upload turns out to be complete already.
int GoogleDriveApi::query_session(const std::string &session_url,
                                  uint64_t total, uint64_t *offset,
                                  DriveItem *out, bool *done,
                                  bool allow_imported_doc,
                                  const CancelTokenPtr &cancel) {
  HttpRequest req;
  req.method = HttpMethod::kPut;
  req.url = session_url;
  req.follow_redirects = false;  // 308 Resume Incomplete has no Location header
  req.allow_sa_rotation = false;
  req.send_empty_body = true;
  req.cancel_token = cancel;
  req.add_header("Content-Range", "bytes */" + std::to_string(total));
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (resp.status == 308) {
    *offset = parse_committed_range(resp.header("Range"));
    *done = false;
    return 0;
  }
  if (resp.ok()) {
    auto doc = parse_json(resp.body);
    if (!doc || !parse_item(doc, out, allow_imported_doc)) return -EPROTO;
    *done = true;
    return 0;
  }
  return error_from_response(req, resp);
}

int GoogleDriveApi::upload_chunks(const std::string &session_url,
                                  UploadSource *src, DriveItem *out,
                                  uint64_t initial_offset,
                                  UploadSessionState *state,
                                  bool allow_imported_doc,
                                  bool *session_expired_out) {
  const uint64_t total = src->size();
  const CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  uint64_t offset = initial_offset;
  int recoveries = 0;

  while (true) {
    if (cancel && cancel->is_cancelled()) return -ECANCELED;
    const uint64_t prev_offset = offset;
    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = session_url;
    req.follow_redirects = false;  // 308 Resume Incomplete has no Location header
    req.allow_sa_rotation = false;
    req.cancel_token = cancel;
    if (total == 0) {
      req.send_empty_body = true;
      req.add_header("Content-Range", "bytes */0");
    } else if (offset >= total) {
      req.send_empty_body = true;
      req.add_header("Content-Range", "bytes */" + std::to_string(total));
    } else {
      uint64_t len = std::min<uint64_t>(cfg_.upload_chunk_size, total - offset);
      req.body_source = src;
      req.body_offset = offset;
      req.body_size = len;
      req.add_header("Content-Range", "bytes " + std::to_string(offset) + "-" +
                                          std::to_string(offset + len - 1) +
                                          "/" + std::to_string(total));
    }

    HttpResponse resp;
    int r = execute(req, resp, false /*resume instead of blind retry*/);
    if (r == -ECANCELED) return -ECANCELED;
    if (r == 0 && should_abort_retry(req, resp)) {
      return error_from_response(req, resp);
    }
    bool transient = r < 0 || (r == 0 && is_retryable(resp));
    if (!transient) {
      if (resp.status == 308) {
        std::string_view range_hdr = resp.header("Range");
        uint64_t committed = parse_committed_range(range_hdr);
        if (range_hdr.empty() || committed <= prev_offset) {
          if (++recoveries > kMaxChunkRecoveries) {
            LOG_ERROR("gdrive upload stalled with non-advancing 308 at offset ` (Range='`')",
                      prev_offset,
                      range_hdr.empty() ? std::string_view("") : range_hdr);
            return -EIO;
          }
          if (!sleep_us_cancelable(
                  retry_.delay_us(recoveries, resp.header("Retry-After")),
                  cancel)) {
            return -ECANCELED;
          }
          continue;
        }
        offset = committed;
        if (state) {
          state->committed_offset = offset;
          state->emit_checkpoint();
        }
        recoveries = 0;
        continue;
      }
      if (resp.ok()) {
        auto doc = parse_json(resp.body);
        if (!doc || !parse_item(doc, out, allow_imported_doc)) return -EPROTO;
        return 0;
      }
      if (resp.status == 404 || resp.status == 410) {
        if (state) {
          state->session_url.clear();
          state->committed_offset = 0;
          state->emit_checkpoint();
        }
        if (session_expired_out) *session_expired_out = true;
        LOG_WARN("gdrive resumable upload session expired (HTTP `) during chunk transfer",
                 resp.status);
        return -EIO;
      }
      return error_from_response(req, resp);
    }

    if (++recoveries > kMaxChunkRecoveries) {
      LOG_ERROR("gdrive upload gave up after ` recoveries", recoveries - 1);
      return r < 0 ? r : error_from_response(req, resp);
    }
    if (!sleep_us_cancelable(
            retry_.delay_us(recoveries, r == 0 ? resp.header("Retry-After")
                                               : std::string_view()),
            cancel)) {
      return -ECANCELED;
    }
    bool done = false;
    int qr = query_session(session_url, total, &offset, out, &done,
                           allow_imported_doc, cancel);
    if (qr == -ECANCELED) return -ECANCELED;
    if (qr == 0 && !done && state) {
      state->committed_offset = offset;
      state->emit_checkpoint();
    }
    if (qr == -ENOENT) {
      if (state) {
        state->session_url.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      if (session_expired_out) *session_expired_out = true;
      return -EIO;
    }
    if (qr < 0 && qr != -EAGAIN && qr != -EIO) return qr;
    if (done) return 0;
  }
}

int GoogleDriveApi::move(const DriveItem &item, const std::string &new_parent_id,
                         std::string_view new_name, DriveItem *out) {
  register_item_context(item);
  std::string old_parent = item.parent_id;
  if (!new_parent_id.empty() && old_parent.empty()) {
    DriveItem fresh;
    int r = get_item(item.id, &fresh);
    if (r < 0) return r;
    old_parent = fresh.parent_id;
  }

  std::string_view effective_name = new_name;
  if (!item.export_mime.empty()) {
    std::string_view stem;
    if (strip_configured_export_ext(new_name, &stem)) {
      effective_name = stem;
    }
  }
  std::string remote_name = to_remote_name(effective_name);

  HttpRequest req;
  req.method = HttpMethod::kPatch;
  req.url = files_url(item.id) + "?fields=" + url_encode(fields_) + "&" +
            kAllDrives;
  if (!new_parent_id.empty() && new_parent_id != old_parent) {
    req.url += "&addParents=" + url_encode(new_parent_id);
    if (!old_parent.empty()) {
      req.url += "&removeParents=" + url_encode(old_parent);
    }
  }
  req.add_header("Content-Type", "application/json; charset=UTF-8");
  attach_resource_keys(req, {item.id, old_parent, new_parent_id});
  req.body = "{\"name\":\"" + json_escape(remote_name) + "\"}";
  return fetch_item(req, out);
}

int GoogleDriveApi::remove(const DriveItem &item) {
  register_item_context(item);
  HttpRequest req;
  if (item.all_parents.size() > 1 && !item.parent_id.empty()) {
    // Legacy multi-parent file: unlink only from this folder instead of
    // deleting/trashing the file across all other parent folders.
    req.method = HttpMethod::kPatch;
    req.url = files_url(item.id) + "?fields=id&" + kAllDrives +
              "&removeParents=" + url_encode(item.parent_id);
    req.add_header("Content-Type", "application/json; charset=UTF-8");
    req.body = "{}";
  } else if (cfg_.use_trash) {
    req.method = HttpMethod::kPatch;
    req.url = files_url(item.id) + "?fields=id&" + kAllDrives;
    req.add_header("Content-Type", "application/json; charset=UTF-8");
    req.body = "{\"trashed\":true}";
  } else {
    req.method = HttpMethod::kDelete;
    req.url = files_url(item.id) + "?" + kAllDrives;
  }
  attach_resource_keys(req, {item.id, item.parent_id});
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  {
    std::lock_guard<std::mutex> lk(provider_shared_->gd_mu);
    erase_gd_export_cache_locked(provider_shared_.get(), item.id);
    erase_gd_export_cache_locked(provider_shared_.get(), item.effective_id());
    provider_shared_->gd_shortcut_ok.erase(item.id);
  }
  return 0;
}


}  // namespace gdrive_detail

std::unique_ptr<ICloudDriveApi> new_google_drive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<CloudProviderShared> provider_shared) {
  return std::make_unique<gdrive_detail::GoogleDriveApi>(
      cfg, std::move(tokens), std::move(transport), std::move(provider_shared));
}

}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include <sys/types.h>
#include <time.h>

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

// Shared types and pure helpers for the cloud drive (OneDrive / Google Drive /
// Baidu Netdisk) backend. Everything in this header is free of I/O so it can be
// unit tested without network access or a photon environment.

namespace OssFileSystem {
namespace clouddrive {

enum class Provider {
  kUnknown = 0,
  kGoogleDrive,
  kOneDrive,
  kBaidu,
  kS3,
};

const char *provider_name(Provider p);

// Accepts "gdrive", "googledrive", "google_drive", "onedrive", "baidu",
// "baidupan", "baidunetdisk", "baidu_netdisk", "baidu_pan", "s3", "rustfs",
// "minio", "s3_compatible", "s3-compatible", "aws_s3", "aws-s3".
Provider parse_provider(std::string_view s);

// Whether a provider allows several children with the same name in one
// folder. Google Drive does; OneDrive does not.
inline bool provider_allows_duplicate_names(Provider p) {
  return p == Provider::kGoogleDrive;
}

// A file or folder on a cloud drive, addressed by its immutable ID.
struct DriveItem {
  std::string id;
  std::string name;
  std::string parent_id;
  bool is_dir = false;
  uint64_t size = 0;
  struct timespec mtime = {};
  // Opaque content version used as the ossfs etag. Changes when the file
  // content changes (OneDrive cTag/eTag, Google md5Checksum/headRevisionId).
  std::string version;
  // Numeric item ID when the provider needs both path and numeric ID
  // (Baidu Netdisk fs_id).
  uint64_t fs_id = 0;
  // Provider-reported content hash used for upload integrity verification,
  // same-content dedup skip, and read-only xattr reporting:
  // OneDrive: Base64 QuickXorHash; Google Drive / Baidu: lowercase hex MD5.
  std::string content_hash;
  // Non-empty for read-only exported Google Workspace docs (Docs/Sheets/Slides/
  // Drawings); holds the target MIME type for GET /files/{id}/export.
  std::string export_mime;
  // Non-empty for Google Drive shortcuts; holds shortcutDetails.targetId while
  // id remains the shortcut's own ID (so rename/delete affects the shortcut).
  std::string shortcut_target_id;
  // HTTP entity tag (OneDrive eTag, Google Drive response ETag) used for
  // conditional GET (If-None-Match -> 304 Not Modified) metadata revalidation.
  std::string etag;
  // For OneDrive remoteItem (shared folders/files mounted across drives):
  // holds remoteItem.parentReference.driveId so item requests target
  // /drives/{remote_drive_id}/items/{id}. Empty means the mount's primary drive.
  std::string remote_drive_id;
  // For OneDrive remoteItem shortcuts mounted in the user's primary drive:
  // preserves the local wrapper item ID so DELETE/move acts on the user's
  // shortcut pointer rather than deleting or moving the sharer's source item.
  std::string local_shortcut_id;
  // For Google Drive shortcuts: targetResourceKey propagated across vCPUs.
  std::string target_resource_key;
  // For Google Drive legacy multi-parent items: full parents[] list so moves
  // and deletes can guard against teamDrivesParentLimit and cross-folder loss.
  std::vector<std::string> all_parents;
  // Baidu Netdisk: populated from xpan/file?method=list&showempty=1 (`empty`,
  // NOT `dir_empty` which only indicates no subdirectories) so truly empty
  // subdirectories can be marked complete immediately in IdPathCache.
  bool is_empty_dir = false;
  // True when remote item cannot be modified (e.g. Google Drive
  // capabilities.canEdit == false, trashed_only, or exported virtual docs).
  bool read_only = false;
  // True lowercase hex full-file MD5 computed locally when ossfs2 uploaded this
  // item. Enables Baidu Netdisk multi-slice (>4 MiB) same-content dedup skip
  // even when the server returns an obfuscated non-hex md5 string.
  std::string local_content_md5;
  // Per-item Google Drive resourceKey returned by Drive v3 listings/gets and
  // propagated automatically in X-Goog-Drive-Resource-Keys headers.
  std::string resource_key;
  // Optional SHA-1 / SHA-256 hex checksums reported by cloud providers
  // (Google Drive sha1Checksum/sha256Checksum, OneDrive sha1Hash/sha256Hash).
  std::string sha1_hash;
  std::string sha256_hash;
  // True when provider checksum verification should be skipped for this item
  // (e.g. Google Photos transcoded media when skip_checksum_gphotos is enabled).
  bool skip_checksum = false;
  // Client-side encryption format version (0 = unknown/plaintext, 1 = enc. v1,
  // 2 = en2. v2), carried on DriveItem through IdPathCache so mixed v1/v2
  // mounts never lose legacy v1 format metadata when LRU caches evict (H21).
  uint8_t crypt_version = 0;
  // Optional extended metadata populated when metadata_owner /
  // metadata_permissions / metadata_labels are enabled (exposed via xattrs).
  std::string owner;
  std::string permissions;
  std::string labels;
  // Provider web view URL (Google Drive webViewLink, OneDrive webUrl).
  std::string web_url;
  // P2 extended item fields (kept after existing fields for aggregate init compat):
  // Creation / birth time (OneDrive fileSystemInfo.createdDateTime, Google Drive createdTime).
  struct timespec btime = {};
  std::string crc32_hash;
  // OneDrive / SharePoint malware facet (infected item detection + AVOverride).
  bool has_malware = false;
  std::string malware_desc;
  bool has_augmented_permissions = false;
  // Google Drive extra writable/readable metadata (exposed via xattrs).
  std::string description;
  bool starred = false;
  std::string folder_color_rgb;
  // Round-2 P2: custom key-value properties & contentRestrictions locking.
  std::map<std::string, std::string> properties;
  std::map<std::string, std::string> app_properties;
  bool content_restricted = false;
  std::string content_restriction_reason;
  // P6-2 / P16-C1: POSIX object hardlink metadata parsed from S3 HEAD headers
  // (supporting both legacy full-copy and zero-copy Anchor/Alias modes).
  std::string hardlink_group;
  std::string hardlink_role;
  std::string hardlink_anchor;
  std::vector<std::string> hardlink_refs;
  // P16-D: Arbitrary writable `user.*` xattrs persisted on S3/RustFS as
  // `x-amz-meta-user-*` object metadata headers.
  std::map<std::string, std::string> user_xattrs;
  bool user_xattrs_loaded = false;
  // P17: Optional persisted POSIX mode/uid/gid headers parsed from S3 HEAD.
  bool has_posix_mode = false;
  uint32_t posix_mode = 0;
  bool has_posix_uid = false;
  uint32_t posix_uid = 0;
  bool has_posix_gid = false;
  uint32_t posix_gid = 0;
  // P18 (P1-1 / P1-9): S3 native/compat symlinks, special files (rdev),
  // persisted atime, POSIX ACL xattrs, and object storage class.
  bool is_symlink = false;
  std::string symlink_target;
  bool has_posix_atime = false;
  struct timespec posix_atime = {};
  bool has_posix_ctime = false;
  struct timespec posix_ctime = {};
  bool has_posix_rdev = false;
  uint64_t posix_rdev = 0;
  std::string storage_class;

  const std::string &effective_id() const {
    return shortcut_target_id.empty() ? id : shortcut_target_id;
  }
};

// Pure-C++ Microsoft OneDrive QuickXorHash (160-bit XOR-rotate-by-11 + length).
class QuickXorHasher {
 public:
  void update(const void *data, size_t len);
  std::string final_base64() const;

 private:
  uint8_t data_[20] = {};
  uint64_t total_len_ = 0;
  size_t shift_ = 0;
};

// Standard Base64 encoding (with '=' padding).
std::string base64_encode(const uint8_t *data, size_t len);
// RFC 4648 URL-safe Base64 encoding without '=' padding (for JWTs).
std::string base64url_encode(const uint8_t *data, size_t len);
// True when s is a 32-character hexadecimal MD5 string.
bool is_hex_md5(std::string_view s);
// True when s is a 40-character hexadecimal SHA-1 string.
bool is_hex_sha1(std::string_view s);
// True when s is a 64-character hexadecimal SHA-256 string.
bool is_hex_sha256(std::string_view s);
// True when s is an 8-character hexadecimal CRC32 string.
bool is_hex_crc32(std::string_view s);
// True when s looks like a 28-character standard Base64 QuickXorHash.
bool is_quick_xor_hash(std::string_view s);
// Case-insensitive ASCII string comparison.
bool ascii_equals_ignore_case(std::string_view a, std::string_view b);
// Returns an ASCII-lowercased copy of s.
std::string to_lower_ascii(std::string_view s);

// Infers a standard MIME type from a filename extension (defaulting to
// "application/octet-stream").
std::string infer_mime_type(std::string_view filename);

// Encodes a OneDrive/SharePoint sharing URL into the Graph /shares/{token}
// format ("u!<base64url-without-padding>").
std::string encode_onedrive_share_token(std::string_view share_url);

// Converts a OneDrive/SharePoint web sharing URL into a direct-download URL.
std::string convert_onedrive_direct_download_url(std::string_view share_url);

// Link-file export helpers for Google Docs (.desktop, .url, .webloc, .link.html).
bool is_link_export_extension(std::string_view ext);
std::string generate_cloud_link_file_content(std::string_view ext,
                                             std::string_view name,
                                             std::string_view web_url);

// Checks whether a Baidu Netdisk filename segment violates Baidu server rules
// (illegal chars \ : * ? " < > |, control chars, or >255 UTF-8 bytes) before
// hitting errno 31062. Returns 0 when valid or -EINVAL / -ENAMETOOLONG.
int validate_baidu_filename(std::string_view name);

// Reversible rclone-compatible filename encoding for OneDrive / SharePoint:
// maps illegal Windows/SharePoint characters (\ : * ? " < > |), control chars
// (0x00-0x1F, 0x7F), leading/trailing spaces, trailing '.', leading '~',
// SharePoint reserved names (_vti_, .lock, CLOCK$, root forms), and Windows
// reserved names (CON/PRN/AUX/NUL/COM0-9/LPT0-9/desktop.ini) to Unicode
// equivalents.
std::string encode_onedrive_name(std::string_view name,
                                 bool is_root_child = false);
std::string decode_onedrive_name(std::string_view name);

// Reversible filename encoding for Google Drive / Baidu Netdisk (escapes '/'
// and control chars / Baidu illegal chars to fullwidth/symbol equivalents so
// files containing '/' are not silently dropped from POSIX listings).
std::string encode_gdrive_name(std::string_view name);
std::string decode_gdrive_name(std::string_view name);
std::string encode_baidu_name(std::string_view name);
std::string decode_baidu_name(std::string_view name);

// Full UAX #15 Unicode NFC normalization (zero external dependencies; covers
// Latin, Greek, Cyrillic, Japanese Hiragana/Katakana Dakuten/Handakuten,
// algorithmic Korean Hangul Jamo L+V+T, Vietnamese stacked accents, etc.) so
// macOS NFD filenames match cloud NFC names.
bool utf8_names_equivalent_nfc(std::string_view a, std::string_view b);
std::string normalize_utf8_nfc(std::string_view s);
std::string normalize_utf8_nfc_basic(std::string_view s);

// Returns the number of UTF-16 code units required to represent a UTF-8 string
// (SharePoint Online / OneDrive path limits are measured in UTF-16 code units).
size_t utf16_code_unit_length(std::string_view utf8);

// Computes the decoded SharePoint / OneDrive relative path length in UTF-16
// code units for a normalized mount path (applying encode_onedrive_name per
// path segment when encode_filenames is true).
size_t onedrive_effective_path_len(std::string_view norm_path,
                                   bool encode_filenames);

// Escapes a string for use inside a JSON string literal (without the
// surrounding quotes).
std::string json_escape(std::string_view s);

// Percent-encodes everything except RFC 3986 unreserved characters. When
// keep_slash is true, '/' is left as is.
std::string url_encode(std::string_view s, bool keep_slash = false);

// Escapes a value for a Google Drive query string literal ('...').
std::string gdrive_query_escape(std::string_view s);

// Parses an RFC 3339 timestamp such as "2024-01-02T03:04:05.678Z" or
// "2024-01-02T03:04:05+08:00". Returns false on malformed input.
bool parse_rfc3339(std::string_view s, struct timespec *out);

// Formats a UTC Unix timestamp as RFC 3339 ("YYYY-MM-DDTHH:MM:SSZ").
std::string format_rfc3339_utc(time_t t);

// Normalizes an ossfs path: guarantees a leading '/', collapses repeated
// slashes and strips the trailing '/'. The root is "/". When
// had_trailing_slash is not null it reports whether the input ended with '/'
// (ossfs uses a trailing slash to address directory objects).
std::string normalize_path(std::string_view path,
                           bool *had_trailing_slash = nullptr);

// Splits a normalized path into parent and last component. For "/" both are
// empty; for "/a" the parent is "/".
void split_path(std::string_view normalized, std::string_view *parent,
                std::string_view *name);

// Joins a normalized parent path and a child name.
std::string join_path(std::string_view parent, std::string_view name);

// Whether a remote name can be shown as a POSIX directory entry.
bool is_valid_posix_name(std::string_view name);

// The local name used for one of several same-named items in a folder.
// The suffix comes from the immutable item ID, so the mapping survives
// refreshes and remounts: "report.pdf" + "1AbCdEfGhIjKlMn" ->
// "report~1AbCdEfGhIjK.pdf". full_id uses the whole ID as the suffix.
std::string disambiguated_name(std::string_view name, std::string_view id,
                               bool full_id = false);

// Whether a local name could have been produced by disambiguated_name().
bool looks_disambiguated(std::string_view name);

// Renames every member of a same-name group in place so all names in the
// listing are unique. Items whose names are not valid POSIX names are
// removed. Unique names are left untouched.
void disambiguate_duplicate_names(std::vector<DriveItem> &items);

// Parses a Retry-After header holding delta-seconds. Returns 0 when the
// header is absent or not a non-negative integer (HTTP-date is ignored).
uint64_t parse_retry_after_us(std::string_view value);

// Retry/backoff policy for throttled or transiently failing requests.
struct RetryPolicy {
  int max_attempts = 6;
  uint64_t base_delay_us = 200 * 1000;
  uint64_t max_delay_us = 32 * 1000 * 1000;
  // Extended attempt limit for rate-limit / quota throttling (HTTP 429,
  // Google Drive 403 quota/rateLimitExceeded, Baidu 31034). When 0, defaults
  // to 9 if max_attempts >= 6 (spanning ~50s of exponential backoff) or
  // max_attempts otherwise (keeping unit tests with reduced retries fast).
  int rate_limit_max_attempts = 0;

  int effective_max_attempts(bool rate_limited) const {
    if (!rate_limited) return max_attempts;
    if (rate_limit_max_attempts > 0) {
      return rate_limit_max_attempts > max_attempts ? rate_limit_max_attempts
                                                    : max_attempts;
    }
    return max_attempts >= 6 ? 9 : max_attempts;
  }

  // 408, 429, 500, 502, 503 and 504 are worth retrying.
  static bool is_retryable_status(int status);

  // Delay before the next attempt. attempt is the 1-based number of the
  // attempt that just failed. A valid Retry-After wins over the computed
  // exponential backoff (capped at max_delay_us).
  uint64_t delay_us(int attempt, std::string_view retry_after = {}) const;
};

// Maps an HTTP status code to a negative errno.
int http_status_to_errno(int status);

}  // namespace clouddrive
}  // namespace OssFileSystem

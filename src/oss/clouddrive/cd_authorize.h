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

#include <time.h>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "cd_http.h"
#include "cd_oauth.h"
#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

enum class AuthorizeFlow {
  kAuto = 0,    // Local loopback server with optional stdin fallback
  kManual,      // Print URL and read callback URL or code from stdin / --code
  kDeviceCode,  // OAuth 2.0 Device Authorization Grant (OneDrive)
};

enum class AuthorizeOutputFormat {
  kBoth = 0,  // Print rclone paste block + ossfs2 usage hint
  kRclone,    // Print only rclone-compatible paste block / token JSON
  kOssfs2,    // Print / write ossfs2 cloud_drive_config JSON
};

// Caller options for `ossfs2 authorize` / rclone-compatible token acquisition.
struct AuthorizeOptions {
  // "onedrive", "drive", "gdrive", "googledrive", "google_drive"
  std::string backend;

  std::string client_id;
  std::string client_secret;
  std::string scope;

  bool disable_site_permission = false;
  bool disable_site_permission_set = false;

  // OneDrive region: "global" (default), "cn", "us", "de"
  std::string region;
  // OneDrive Azure AD tenant: "common" (default), "consumers", "organizations",
  // or a tenant GUID/domain.
  std::string tenant;

  std::string auth_url;
  std::string token_url;
  std::string device_code_url;
  std::string api_base_url;
  std::string upload_base_url;

  std::string redirect_uri;
  std::string listen_host = "127.0.0.1";
  uint16_t listen_port = 53682;

  AuthorizeFlow flow = AuthorizeFlow::kAuto;
  bool no_browser = false;
  std::string manual_code;
  std::string template_config_path;

  std::string output_path;
  AuthorizeOutputFormat format = AuthorizeOutputFormat::kBoth;
  bool fetch_drive_id = false;
  // Query OneDrive /me/drives and SharePoint /sites?search=* to enumerate
  // available personal, OneDrive for Business, and SharePoint document library
  // drives (and interactively select one when TTY).
  bool list_drives = false;
  // Reuse an existing -c/--config OneDrive config to discover drives/sites
  // without starting a new OAuth browser login flow.
  bool discover_only = false;
  std::string site_search = "*";
  // Optional SharePoint site URL (e.g. "https://contoso.sharepoint.com/sites/team")
  // resolved directly via Graph GET /sites/{host}:{path} to discover site_id &
  // document library drives.
  std::string site_url;
  // Optional 1-based drive index for non-interactive selection when
  // list_drives / discover_only returns multiple drives (0 = prompt or default).
  int select_drive_index = 0;
  bool tls_verify = true;
  std::string ca_file;
  uint64_t timeout_sec = 300;
  bool allow_no_refresh_token = false;
  // Google Drive: pass useDomainAdminAccess=true when enumerating Shared Drives.
  bool use_domain_admin_access = false;
};

struct ResolvedAuthorizeParams {
  Provider provider = Provider::kUnknown;
  std::string client_id;
  std::string client_secret;
  std::string scope;
  std::string region = "global";
  std::string tenant = "common";
  std::string auth_url;
  std::string token_url;
  std::string device_code_url;
  std::string api_base_url;
  std::string upload_base_url;
  std::string redirect_uri;
  std::string listen_host = "127.0.0.1";
  uint16_t listen_port = 53682;
  bool use_pkce = true;
};

struct OAuthTokenResult {
  std::string access_token;
  std::string token_type = "Bearer";
  std::string refresh_token;
  std::string scope;
  time_t expires_at = 0;
  int64_t expires_in = 0;
  std::string drive_id;
  std::string drive_type;
  std::string site_id;
  std::string team_drive_id;
};

struct DiscoveredGoogleDrive {
  std::string drive_id;
  std::string name;
};

struct BaiduAccountInfo {
  uint64_t uk = 0;
  std::string netdisk_name;
  int64_t vip_type = -1;
  uint64_t total_bytes = 0;
  uint64_t used_bytes = 0;
  bool can_list_root = false;
};

struct DiscoveredSharePointSite {
  std::string site_id;
  std::string name;
  std::string display_name;
  std::string web_url;
};

struct DiscoveredOneDrive {
  std::string drive_id;
  std::string drive_type;
  std::string name;
  std::string owner_name;
  std::string web_url;
  std::string site_id;
  std::string site_name;
};

// Accepts "onedrive", "drive", "gdrive", "googledrive", "google_drive".
Provider parse_authorize_provider(std::string_view s);

// RFC 4648 URL-safe Base64 encoding without '=' padding.
std::string base64url_encode(std::string_view data);

// Generates `num_bytes` cryptographically random bytes encoded as base64url.
std::string random_base64url(size_t num_bytes);

// Computes RFC 7636 PKCE S256 challenge: BASE64URL(SHA256(code_verifier)).
std::string pkce_s256_challenge(std::string_view code_verifier);

// Percent-decodes application/x-www-form-urlencoded or query strings.
std::string url_decode(std::string_view s, bool plus_as_space = true);

// Formats a UTC Unix timestamp as RFC 3339 ("YYYY-MM-DDTHH:MM:SSZ").
std::string format_rfc3339_utc(time_t t);

// Resolves options + rclone/ossfs2 environment variables + provider defaults.
// `getenv_fn` can be overridden in unit tests; defaults to ::getenv.
int resolve_authorize_params(
    const AuthorizeOptions &opts, ResolvedAuthorizeParams *out,
    std::string *error,
    std::function<const char *(const char *)> getenv_fn = nullptr);

// Builds the interactive OAuth2 authorization URL with state & PKCE params.
std::string build_authorize_url(const ResolvedAuthorizeParams &params,
                                std::string_view state,
                                std::string_view code_challenge);

// Parses either a callback request target ("/?code=...&state=..."), a full
// pasted redirect URL ("http://localhost:53682/?code=...&state=..."), or a raw
// authorization code. Rejects state mismatch or OAuth error responses.
int parse_oauth_callback_input(std::string_view input,
                               std::string_view expected_state,
                               std::string *code, std::string *error);

// Exchanges an authorization code (with PKCE verifier) at `params.token_url`.
int exchange_authorization_code(IHttpTransport *transport,
                                const ResolvedAuthorizeParams &params,
                                std::string_view code,
                                std::string_view code_verifier,
                                OAuthTokenResult *out, std::string *error);

// Runs RFC 8628 OAuth 2.0 Device Authorization Grant (used for OneDrive).
int run_device_code_flow(
    IHttpTransport *transport, const ResolvedAuthorizeParams &params,
    uint64_t timeout_sec,
    const std::function<void(std::string_view user_code,
                             std::string_view verification_uri,
                             std::string_view message)> &prompt_cb,
    OAuthTokenResult *out, std::string *error,
    uint64_t min_poll_interval_ms = 0);

// Queries OneDrive `/me/drive` to discover drive_id and driveType.
int fetch_onedrive_drive_info(IHttpTransport *transport,
                              std::string_view api_base_url,
                              std::string_view access_token,
                              std::string *drive_id, std::string *drive_type,
                              std::string *error);

// Enumerates drives from `/me/drives` (falling back to `/me/drive`).
int discover_onedrive_drives(IHttpTransport *transport,
                             std::string_view api_base_url,
                             std::string_view access_token,
                             std::vector<DiscoveredOneDrive> *out,
                             std::string *error);

// Searches accessible SharePoint sites via `/sites?search=<query>`.
int discover_sharepoint_sites(IHttpTransport *transport,
                              std::string_view api_base_url,
                              std::string_view access_token,
                              std::string_view search_query,
                              std::vector<DiscoveredSharePointSite> *out,
                              std::string *error);

// Enumerates document library drives belonging to a SharePoint site via
// `/sites/{site_id}/drives`.
int discover_sharepoint_site_drives(IHttpTransport *transport,
                                    std::string_view api_base_url,
                                    std::string_view access_token,
                                    const DiscoveredSharePointSite &site,
                                    std::vector<DiscoveredOneDrive> *out,
                                    std::string *error);

// Parses a SharePoint site URL (e.g. "https://contoso.sharepoint.com/sites/team"
// or "contoso.sharepoint.com:/sites/team") into hostname and server-relative
// path (empty for root site).
bool parse_sharepoint_site_url(std::string_view site_url, std::string *host_out,
                               std::string *path_out);

// Resolves a SharePoint site URL via GET /sites/{host}:{path} and lists its
// document library drives via GET /sites/{site_id}/drives.
int resolve_sharepoint_site_by_url(IHttpTransport *transport,
                                   std::string_view api_base_url,
                                   std::string_view access_token,
                                   std::string_view site_url,
                                   DiscoveredSharePointSite *site_out,
                                   std::vector<DiscoveredOneDrive> *drives_out,
                                   std::string *error);

// Discovers all accessible OneDrive personal/business drives and (optionally)
// SharePoint sites + document libraries, deduplicated by drive_id.
// SharePoint access errors on personal accounts are recorded in *warning
// without failing the overall discovery.
int discover_all_onedrive_targets(IHttpTransport *transport,
                                  std::string_view api_base_url,
                                  std::string_view access_token,
                                  bool include_sharepoint_sites,
                                  std::string_view site_search,
                                  std::vector<DiscoveredOneDrive> *out,
                                  std::string *warning);

// Formats a human-readable numbered table of discovered OneDrive / SharePoint
// drives.
std::string format_discovered_onedrives(
    const std::vector<DiscoveredOneDrive> &drives);

// Enumerates accessible Google Shared Drives via GET /drive/v3/drives.
int discover_google_shared_drives(IHttpTransport *transport,
                                  std::string_view api_base_url,
                                  std::string_view access_token,
                                  bool use_domain_admin_access,
                                  std::vector<DiscoveredGoogleDrive> *out,
                                  std::string *error);

std::string format_discovered_google_drives(
    const std::vector<DiscoveredGoogleDrive> &drives);

// Probes Baidu Netdisk account metadata (uk, vip_type, quota, root scope).
int discover_baidu_account_info(IHttpTransport *transport,
                                std::string_view api_base_url,
                                std::string_view access_token,
                                BaiduAccountInfo *out, std::string *error);

std::string format_baidu_account_info(const BaiduAccountInfo &info);

// Formats token JSON matching rclone's token output format.
std::string format_rclone_token_json(const OAuthTokenResult &tok);

// Builds a CloudDriveConfig ready for `ossfs2 mount --cloud_drive_config=...`.
CloudDriveConfig build_ossfs_config_from_token(
    const ResolvedAuthorizeParams &params, const AuthorizeOptions &opts,
    const OAuthTokenResult &tok);

// Atomically writes `content` to `path` with mode 0600.
int write_secret_file_atomic(const std::string &path, std::string_view content,
                             std::string *error);

// Runs the complete authorization CLI workflow (must be invoked after
// photon::init()).
int run_authorize_command(const AuthorizeOptions &opts);

}  // namespace clouddrive
}  // namespace OssFileSystem

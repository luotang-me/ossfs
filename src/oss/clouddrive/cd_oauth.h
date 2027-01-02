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
#include <mutex>
#include <string>
#include <string_view>

#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

class IHttpTransport;

// Mount configuration, read from the JSON file given by
// --cloud_drive_config. The file holds secrets and should be mode 0600.
//
// {
//   "provider": "onedrive" | "gdrive",
//   "client_id": "...", "client_secret": "...",
//   "refresh_token": "...",            // or rclone style {"token": {...}}
//   "drive_id": "...",                 // OneDrive Business / SharePoint
//   "root_folder_id": "...",           // mount a sub folder
//   ...
// }
struct CloudDriveConfig {
  Provider provider = Provider::kUnknown;

  std::string client_id;
  std::string client_secret;
  std::string refresh_token;
  // Optional cached access token (e.g. from `rclone authorize`).
  std::string access_token;
  time_t access_token_expiry = 0;

  std::string token_url;
  std::string scope;
  // True when scope was explicitly configured in JSON (prevents injecting a
  // default scope on refresh_token grants, which breaks narrow/imported tokens).
  bool scope_explicit = false;
  std::string api_base_url;
  std::string upload_base_url;

  std::string drive_id;
  std::string drive_type;  // OneDrive: "personal", "business", "documentLibrary"
  std::string root_folder_id;

  // OneDrive / SharePoint enterprise & national cloud options:
  // region: "" / "global", "cn" (21Vianet), "us" (US Gov L4), "us_dod" (L5),
  // "de" (Germany). Automatically selects token_url & api_base_url when unset.
  std::string region;
  std::string tenant_id;
  std::string site_id;
  std::string user_id;
  // "oauth" (default delegated refresh_token) or "client_credentials" (app-only).
  std::string auth_mode;
  // OneDrive: expose remoteItem (shared folders/files from other drives) using
  // cross-drive routing (/drives/{remote_drive_id}/items/{id}).
  bool expose_remote_items = false;
  // OneDrive: bypass recycle bin via POST /items/{id}/permanentDelete.
  bool hard_delete = false;
  // OneDrive: prune the immediately preceding file version after an overwrite.
  bool no_versions = false;
  // OneDrive: reversible rclone-compatible encoding for illegal Windows /
  // SharePoint filename characters and reserved names.
  bool encode_filenames = false;
  // OneDrive / SharePoint: ignore QuickXorHash mismatch for Microsoft Office
  // / OpenDocument files modified server-side by SharePoint property promotion.
  bool ignore_office_hash = false;
  // Skip post-upload content hash verification globally (OneDrive / Google Drive).
  bool skip_hash_check = false;
  // OneDrive / SharePoint: send Prefer: forceInfectedDownload on downloads so
  // false-positive AV-flagged files remain readable when explicitly allowed.
  bool av_override = false;
  // OneDrive / SharePoint: send Prefer: bypass-shared-lock on write/move/
  // delete/mtime mutations to bypass Office co-authoring shared locks (423).
  bool bypass_shared_lock = false;
  // SharePoint / OneDrive decoded relative path limit in UTF-16 code units
  // (Microsoft SharePoint Online enforces 400 characters; 0 disables check).
  uint64_t sharepoint_max_path_len = 400;
  // When true (or automatically when site_id is configured), reject OneDrive
  // mutations exceeding sharepoint_max_path_len upfront with -ENAMETOOLONG;
  // when false, log an actionable warning before issuing the remote request.
  bool strict_sharepoint_path_check = false;
  // OneDrive / Google Drive: simple single-request upload cutoff in bytes
  // (default 4 MiB on OneDrive up to 250 MiB cap, 5 MiB on Google Drive; set 0
  // to force resumable upload sessions for all non-empty files).
  uint64_t upload_cutoff = 4ULL * 1024 * 1024;
  bool upload_cutoff_explicit = false;
  // OneDrive: opt-in real-time Socket.IO change notifications via
  // /subscriptions/socketIo (automatically falls back to /delta if unavailable).
  bool use_socketio_changes = false;
  // OneDrive: hash verification algorithm ("auto", "quickxor", "sha1",
  // "sha256", or "none").
  std::string hash_type = "auto";
  // OneDrive: optional custom reverse-proxy host for download URLs (e.g.
  // "https://proxy.example.com" or "proxy.example.com").
  std::string custom_host;
  // OneDrive / SharePoint: optional custom Graph/SharePoint tenant base URL
  // and API version override (used when api_base_url is not explicitly set).
  std::string tenant_url;
  std::string tenant_api_version;
  // OneDrive: public share link defaults for `ossfs2 link` / createLink API.
  // link_scope: "anonymous" (default), "organization", "users".
  // link_type: "view" (default), "edit", "embed".
  std::string link_scope = "anonymous";
  std::string link_type = "view";
  std::string link_password;
  std::string link_expiration;  // Optional ISO-8601 expirationDateTime
  // OneDrive: expose OneNote notebook packages (read-only) instead of hiding.
  bool expose_onenote_files = false;
  // OneDrive: mount a shared folder/file URL directly via /shares/u!.../driveItem.
  std::string share_url;
  // OneDrive: pass deferCommit:true in createUploadSession and commit via final POST.
  bool od_defer_commit = false;
  // Azure AD X.509 certificate JWT client_assertion for client_credentials auth.
  std::string client_cert_file;
  std::string client_cert_key_file;

  // Google Drive: move deleted items to the trash instead of deleting them.
  bool use_trash = true;
  // Google Drive: expose native Google Docs/Sheets/Slides/Drawings as read-only
  // exported files (.docx/.xlsx/.pptx/.png via GET /files/{id}/export).
  bool export_google_docs = false;
  // Google Drive: custom export format overrides, comma-separated
  // "type:ext" pairs (e.g. "document:pdf,spreadsheet:csv,presentation:pdf,drawing:svg").
  std::string export_formats;
  // Google Drive: comma-separated source file extensions (or "ext:type" pairs,
  // e.g. "docx,xlsx,pptx,csv,md:document") to convert into native Google
  // Workspace Docs/Sheets/Slides/Drawings on upload.
  std::string import_formats;
  // Google Drive: strip the source file extension when importing via
  // import_formats (matches rclone --drive-allow-import-name-change).
  bool allow_import_name_change = false;
  // Google Drive: expose shortcut items (application/vnd.google-apps.shortcut)
  // transparently resolving to their target files/folders.
  bool expose_shortcuts = false;
  // Google Drive: symlink creation mode ("auto"|"posix"|"shortcut"):
  //   - "auto" (default): create native Drive shortcut when expose_shortcuts is
  //     true and a relative in-mount target resolves to an existing item, else
  //     store an arbitrary POSIX symlink file (application/x-symlink + properties).
  //   - "posix": always create POSIX symlink files (except explicit gdrive-id://
  //     targets) so symlinks remain S_IFLNK/DT_LNK across refreshes and remounts.
  //   - "shortcut": legacy native-shortcut-only mode.
  std::string gdrive_symlink_mode = "auto";
  // Google Drive: Shared Drive (Team Drive) ID. Routes root, listing, and
  // changes polling with corpora=drive&driveId=<team_drive_id>.
  std::string team_drive_id;
  // Google Drive: pass acknowledgeAbuse=true when downloading flagged files.
  bool acknowledge_abuse = false;
  // Google Drive: fast-fail (return -ENOSPC immediately instead of retrying)
  // when hitting the 750 GiB/day userRateLimitExceeded upload quota.
  bool stop_on_upload_limit = false;
  // Google Drive: fast-fail (return -EDQUOT immediately instead of retrying)
  // when hitting downloadQuotaExceeded on GET downloads.
  bool stop_on_download_limit = false;
  // Google Drive: pin uploaded file revisions forever (keepRevisionForever=true).
  bool keep_revision_forever = false;
  // Google Drive: restrict listings and lookups to starred items (starred = true).
  bool starred_only = false;
  // Google Drive: hide shortcuts whose target cannot be resolved (404/403).
  bool skip_dangling_shortcuts = false;
  // Google Drive: X-Goog-Drive-Resource-Keys header value ("<id>/<key>" or bare
  // key paired with root_folder_id) for link-shared items requiring resource keys.
  std::string resource_key;
  // Google Drive: per-user quota attribution parameter (?quotaUser=...).
  std::string quota_user;
  // Google Drive: Service Account JSON key file, inline JSON string, or
  // directory of *.json Service Account files (multi-SA rotation pool) for
  // RS256 JWT authentication (plus optional Workspace user email to impersonate
  // via JWT "sub"), and env_auth for Google Application Default Credentials
  // ($GOOGLE_APPLICATION_CREDENTIALS, gcloud ADC, impersonated_service_account,
  // external_account, or GCP Metadata Server).
  std::string service_account_file;
  std::string service_account_credentials;
  std::string service_account_dir;
  bool env_auth = false;
  std::string gcp_metadata_url;
  std::string impersonate;
  // Google Drive: mount hidden application data space (&spaces=appDataFolder).
  bool use_app_data_folder = false;
  // Google Drive: useDomainAdminAccess=true for Shared Drive admin discovery.
  bool use_domain_admin_access = false;
  // Google Drive: comma-separated Workspace label IDs for includeLabels=.
  std::string include_labels;
  // Google Drive: expose Google Docs without a standard export format as link
  // files (.link.html) instead of hiding them.
  bool show_all_gdocs = false;
  // Google Drive: pre-allocate file IDs via files.generateIds for idempotent uploads.
  bool use_generate_ids = false;
  // Google Drive: expose orphaned items (no parents) under virtual /lost+found.
  bool expose_lost_and_found = false;
  // Extended metadata opt-ins exposed as read-only xattrs
  // (user.clouddrive.owner / permissions / labels / web_url).
  bool metadata_owner = false;
  bool metadata_permissions = false;
  bool metadata_labels = false;
  // Mount virtual "Shared with me" root (Google Drive sharedWithMe = true,
  // OneDrive /me/drive/sharedWithMe).
  bool shared_with_me = false;
  // Google Drive: mount read-only view of trashed files (trashed = true).
  bool trashed_only = false;
  // Google Drive: copy the target file's content instead of the shortcut entry
  // itself on server-side copy_object().
  bool copy_shortcut_content = false;
  // Google Drive: skip MD5 checksum verification for items in the Google Photos
  // space (which Google may re-encode server-side).
  bool skip_checksum_gphotos = false;
  // Google Drive: restrict listings and lookups to items owned by "me".
  bool auth_owner_only = false;
  // Google Drive: expose createdTime or sharedWithMeTime instead of modifiedTime.
  bool use_created_date = false;
  bool use_shared_date = false;
  // Google Drive: report quotaBytesUsed instead of file size when available.
  bool size_as_quota = false;
  // Google Drive: guard fast_list multi-parent queries against the known Google
  // Drive empty-batch bug (#149522397) by retrying empty batches individually.
  bool fast_list_bug_fix = true;

  // OneDrive / Google Drive listing page size (1..1000, default 1000).
  uint64_t list_chunk = 1000;

  // Baidu Netdisk: concurrent superfile2 upload coroutines (1..16, default 4),
  // low-bandwidth adaptive slice sizing, per-slice superfile2 HTTP timeout
  // (seconds, 0 = inherit global timeout), and dynamic locateupload server
  // selection (false sends superfile2 directly to upload_base_url).
  uint64_t upload_concurrency = 4;
  bool low_bandwidth_upload_mode = false;
  uint64_t upload_slice_timeout_sec = 0;
  bool use_dynamic_upload_api = true;
  // Baidu Netdisk: parallel 302 warm-up / prefetch streams (1..8, default 4)
  // and lean placeholder block_list slots for unknown-size streaming precreate
  // (default 256, max 2048).
  uint64_t baidu_prefetch_streams = 4;
  uint64_t baidu_stream_precreate_slots = 256;
  // Baidu Netdisk: download API mode ("official", "crack", "crack_video"),
  // custom User-Agent for crack modes, opt-in search-assisted cold lookup, and
  // external OAuth refresh proxy (use_online_api / api_url_address).
  std::string download_api = "official";
  std::string custom_crack_ua;
  bool baidu_search_lookup = false;
  bool use_online_api = false;
  std::string api_url_address;

  // Native S3 / RustFS / MinIO (AWS Signature V4) backend options:
  // s3_endpoint accepts a single URL or comma-separated active-active endpoint
  // URLs for round-robin load distribution & automatic failover
  // (e.g. "http://rustfs-1:9000,http://rustfs-2:9000,http://rustfs-3:9000,http://rustfs-4:9000").
  std::string s3_endpoint;
  std::string s3_bucket;
  std::string s3_prefix;
  // P78 (G71-P2-17): When true, s3_prefix is strictly single-pass %HH decoded
  // in finalize() (preserving '+' literally and rejecting %00 / malformed escapes).
  bool s3_prefix_url_encoded = false;
  bool s3_prefix_decoded_ = false;
  std::string s3_region;
  std::string s3_access_key;
  std::string s3_secret_key;
  std::string s3_session_token;
  bool s3_path_style = true;
  bool s3_unsigned_payload = true;
  bool s3_auto_create_bucket = false;
  // P0-1 (TosFuse): Send If-Match on S3 range reads and self-refresh clean
  // local cache on 412/416 external overwrite (404 -> ENOENT).
  bool s3_conditional_read = true;
  // P0-1 (TosFuse): Verify ambiguous CompleteMultipartUpload failures (500/408/
  // transport error) via a single authoritative HEAD checking size + upload token/ETag.
  bool s3_verify_ambiguous_complete = true;
  // P0-2 (TosFuse): Opt-in native atomic rename probe guarded by
  // RenameCapabilityCache (auto-caches unsupported 405/501 and 403 backoff).
  bool s3_try_native_rename = false;
  // P1-1 (TosFuse): Preserve HTTP object metadata (Content-Type, Cache-Control,
  // StorageClass, user x-amz-meta-*) across truncate/overwrite replacements.
  bool s3_preserve_http_meta_on_replace = true;
  // P4-3 / P17 (P0-7): Optional JSON credentials file, background auto-reload
  // interval, Kubernetes/OIDC AssumeRoleWithWebIdentity, and AWS IMDSv2
  // instance-profile dynamic credential providers.
  std::string s3_credentials_file;
  uint64_t s3_cred_reload_interval_sec = 0;
  std::string s3_web_identity_token_file;
  std::string s3_role_arn;
  std::string s3_role_session_name;
  std::string s3_sts_endpoint;
  bool s3_use_imdsv2 = false;
  std::string s3_imds_endpoint;
  std::string s3_imds_role_name;
  // P4-4: Coalescing async metadata writeback for setattr/utimens (opt-in).
  bool async_meta_writeback = false;
  // P4-2: Allow serving complete directory listings from IdPathCache within
  // dir_cache_ttl_sec on S3/RustFS (eliminates repeated ListObjectsV2 RPCs).
  bool s3_complete_dir_cache = false;
  // P16-A2: S3 end-to-end payload integrity checksum mode: "none", "crc32c",
  // or "crc64nvme" (attached to PutObject / UploadPart / CompleteMultipartUpload
  // and verified on GetObject when echoed by server).
  std::string s3_checksum_mode = "none";
  // P16-B1: Send `If-None-Match: *` on new S3 single-PUT creates (maps HTTP 412
  // to -EEXIST with zero pre-create HEAD probe).
  bool s3_conditional_create = false;
  // P16-C1: Zero-copy Anchor/Alias S3 hardlinks (0-byte alias objects pointing
  // to data-bearing anchor, with anchor promotion on anchor unlink).
  bool s3_hardlink_anchor_alias = false;
  // P16-D: Native S3 Server-Side Encryption ("none", "sse-s3", "sse-kms",
  // "sse-c") with frozen retry snapshots and file-backed SSE-C key hot-reload.
  std::string s3_sse_mode = "none";
  std::string s3_sse_kms_key_id;
  std::string s3_sse_c_key;       // Inline 32B raw or Base64(32B) (redacted in to_json)
  std::string s3_sse_c_key_file;  // File-backed SSE-C key with hot reload
  std::string s3_sse_c_key_md5;   // Optional expected Base64(MD5(raw_key))
  // P37-13: SSE-C refuses plaintext http:// endpoints by default so raw AES-256
  // customer keys are never transmitted unencrypted; opt-in for local testing.
  bool s3_allow_insecure_ssec_http = false;
  // P18 (P1-1 / P1-9 / P1-10): S3 storage class, bucket versioning guard,
  // symlink encoding ("compat"|"native"), and RemoteFastFail window (seconds).
  std::string s3_storage_class;
  bool s3_reject_versioned_bucket = false;
  std::string s3_symlink_mode = "compat";
  uint64_t s3_fast_fail_sec = 0;
  // P72 (G71-P0-13): Enable TOS FNS in-place PartUpdateProtocol on EOF appends.
  bool s3_part_update_enabled = false;
  // P75 (G71-P1-03): Optional mount default uid/gid used as fallback in
  // chown/chgrp instead of raw ::geteuid()/::getegid() (preventing accidental
  // root ownership escalation on chgrp-only calls).
  bool has_default_uid = false;
  uint32_t default_uid = 0;
  bool has_default_gid = false;
  uint32_t default_gid = 0;

  bool tls_verify = true;
  std::string ca_file;

  uint64_t dir_cache_ttl_sec = 300;
  uint64_t file_cache_ttl_sec = 10;
  uint64_t upload_chunk_size = 10 * 1024 * 1024;
  // True when upload_chunk_size was explicitly set in config JSON (disables
  // automatic Baidu VIP/SVIP uinfo slice-size scaling).
  bool upload_chunk_size_explicit = false;
  // Opt-in cold-mount bulk tree hydration (OneDrive /delta full enumeration,
  // Google Drive batched multi-parent listing).
  bool fast_list = false;
  // Run initial cold-mount fast_list asynchronously in background so mount()
  // returns immediately without blocking on large remote directory trees.
  bool async_fast_list = false;
  // Configurable fast_list traversal caps (0 = provider defaults).
  uint64_t fast_list_max_dirs = 0;
  uint64_t fast_list_max_items = 0;
  // Stale-while-revalidate for directory listings: serve slightly stale
  // complete cached listings immediately while refreshing in background.
  bool stale_while_revalidate = false;

  // Optional background delta change polling interval in seconds (OneDrive
  // /root/delta, Google Drive changes.list). 0 disables background polling.
  // When > 0 and file_cache_ttl_sec is omitted in JSON, file_cache_ttl_sec
  // defaults to 300 s (5 minutes).
  uint64_t change_poll_interval_sec = 0;

  // Optional persistent journal directory for crash recovery & resumable
  // uploads. When empty in writable mounts, derived from --temp_dir.
  std::string journal_dir;
  // Replay pending journal entries automatically on mount.
  bool recover_on_mount = true;
  // Minimum free local disk bytes required on the journal filesystem before
  // persisting new upload payloads (returns -ENOSPC instead of filling disk).
  // 0 disables the free-space watermark check.
  uint64_t journal_min_free_bytes = 64ULL * 1024 * 1024;
  // Maximum number of retained kConflict / kFailed journal entries before
  // oldest entries are pruned automatically. 0 = unlimited.
  uint64_t journal_max_failed_entries = 100;

  // Opt-in async writeback mode (comparable to rclone --vfs-cache-mode=writes):
  // fsync/close commits durably to UploadJournal (0600 + fsync + SHA-256) and
  // returns immediately while background workers upload concurrently.
  bool async_writeback = false;
  uint64_t async_writeback_concurrency = 4;
  uint64_t async_writeback_max_pending_bytes = 512ULL * 1024 * 1024;
  uint64_t async_writeback_flush_on_unmount_sec = 30;
  // Optional debounce window (seconds) before queued async uploads start so
  // rapid repeated writes to the same file coalesce into one upload.
  uint64_t async_writeback_delay_sec = 0;

  // Opt-in persistent local sparse-block disk read cache (comparable to rclone
  // --vfs-cache-mode=full). Keyed by provider + item ID + remote version so
  // remote updates auto-invalidate stale blocks and hits survive remounts.
  bool read_cache = false;
  std::string read_cache_dir;
  uint64_t read_cache_max_bytes = 2ULL * 1024 * 1024 * 1024;
  uint64_t read_cache_block_size = 1024ULL * 1024;
  // Optional idle TTL (seconds) for SparseReadCache entries (0 = unlimited).
  uint64_t read_cache_max_age_sec = 0;
  // Optional async sequential read-ahead bytes for SparseReadCache (0 = off).
  uint64_t read_cache_read_ahead = 0;
  // Parallel chunked download streams into SparseReadCache (1..8, default 1).
  uint64_t read_cache_download_streams = 1;
  // gcsfuse-style background Parallel Downloads into SparseReadCache: when a
  // cold sequential read begins on a file >= parallel_download_threshold (and
  // <= parallel_download_max_bytes), launch parallel_download_concurrency
  // background Range workers to stream remaining chunks directly into
  // SparseReadCache, accelerating cold scans and unlocking FUSE_PASSTHROUGH /
  // libossfs2_bypass.so on subsequent opens.
  bool parallel_download = true;
  uint64_t parallel_download_threshold = 16ULL * 1024 * 1024;
  uint32_t parallel_download_concurrency = 4;
  bool parallel_download_concurrency_explicit = false;
  uint64_t parallel_download_chunk_size = 4ULL * 1024 * 1024;
  bool parallel_download_chunk_size_explicit = false;
  uint64_t parallel_download_max_bytes = 256ULL * 1024 * 1024;
  // ossfs2/CubeFS-style concurrent sibling small-file prefetch into
  // SparseReadCache: after >= 2 consecutive lexicographical small-file reads
  // in the same directory (each <= small_file_prefetch_max_size), prefetch the
  // next small_file_prefetch_count uncached siblings in parallel so subsequent
  // opens hit FUSE_PASSTHROUGH / libossfs2_bypass.so with zero cloud RTT.
  bool small_file_prefetch = true;
  uint64_t small_file_prefetch_max_size = 4ULL * 1024 * 1024;
  uint32_t small_file_prefetch_count = 8;
  uint32_t small_file_prefetch_concurrency = 4;
  // Out-of-order sequential read/write wait window in milliseconds (0 = off).
  uint64_t read_wait_ms = 0;
  uint64_t write_wait_ms = 0;

  // Opt-in persistent local metadata index (atomic binary snapshot + CRC32,
  // mode 0600) so cold restarts reuse cached directory/file trees (and resume
  // delta tokens when change_poll_interval_sec > 0) without re-listing.
  bool persist_meta_cache = false;
  std::string meta_cache_path;
  uint64_t meta_cache_max_age_sec = 3600;

  // Optional client-side token-bucket TPS pacer (requests/sec; 0 = unlimited).
  // Smooths bursty concurrent directory scans and uploads to avoid 429/31034.
  uint64_t tps_limit = 0;
  uint64_t tps_burst = 0;

  // Adaptive doubling prefetch chunk size (rclone --vfs-read-chunk-size style):
  // starts small on random/short reads and doubles on sustained sequential
  // streams up to adaptive_prefetch_max_size (resetting on random seeks).
  bool adaptive_prefetch = true;
  uint64_t adaptive_prefetch_initial_size = 2ULL * 1024 * 1024;
  uint64_t adaptive_prefetch_max_size = 64ULL * 1024 * 1024;
  // Optional override (bytes) for OssCachedReader's initial/random refill unit
  // (0 = auto, derived from read_cache_block_size clamped to 64 KiB–1 MiB).
  // Setting 1048576 (1 MiB) on high-TTFB cloud CDNs (e.g. OneDrive Personal)
  // eliminates 256 KiB -> 512 KiB serial refill staircases on cold video seeks
  // without changing SparseReadCache's on-disk block size.
  uint64_t random_refill_unit = 0;

  // Batch metadata refresh / concurrent stat revalidation: piggybacks expired
  // directory siblings and coalesces concurrent stale stat calls into native
  // provider batch requests (OneDrive /$batch up to 20, Google Drive
  // /batch/drive/v3 up to 100, Baidu filemetas up to 100 fs_ids).
  bool batch_meta_refresh = true;
  uint64_t batch_meta_refresh_max_size = 20;
  uint64_t batch_meta_refresh_coalesce_ms = 0;
  // When true, single foreground stat/open revalidations issue a single fast
  // GET instead of blocking on unrequested expired siblings in /$batch, and
  // offload sibling batch revalidation to a background coroutine. Prevents
  // multi-second foreground stalls on slow provider batch endpoints (e.g.
  // OneDrive Personal /$batch).
  bool batch_meta_refresh_async_siblings = false;

  // Opt-in zero-disk sequential streaming chunked upload for newly created or
  // O_TRUNC-cleared large files. Streams chunks directly to the remote upload
  // session without writing the file to temp_dir. Non-sequential writes or
  // providers requiring upfront total length without pre-truncation fall back
  // transparently to local random-write staging.
  bool streaming_upload = false;
  // Streaming upload chunk size in bytes. 0 = auto (provider upload_chunk_size
  // / Baidu VIP slice size, aligned to provider granularity).
  uint64_t streaming_upload_chunk_size = 0;
  // Optional minimum file size threshold (bytes) to use zero-disk streaming
  // upload when known upfront (0 = no minimum; files smaller than this stay on
  // fast local staging / single-shot put_object).
  uint64_t streaming_upload_min_size = 0;
  // P0-3 (TosFuse): Defer CreateMultipartUpload until N consecutive full parts
  // are buffered (0 = legacy immediate, 3 = 3-part deferred mode so <3-part
  // files commit in 1 single PUT with zero Create/CompleteMultipartUpload RTTs).
  uint32_t streaming_upload_min_parts = 0;
  // P0-2 (ByteFuse): Dedicated TTL (seconds) for CompleteNameSet on newly
  // created directories to eliminate 404 HEAD storms during mkdir+batch create.
  uint64_t new_dir_complete_cache_ttl_sec = 60;
  // P0-3 (ByteFuse): Automatically size connection pool & concurrency from
  // effective cgroup/affinity CPU count.
  bool auto_resource_budget = false;

  // HTTP transport backend: "photon" (default, HTTP/1.1 keep-alive pool) or
  // "curl" (libcurl multi bridged onto Photon epoll with HTTP/2 multiplexing).
  // Setting enable_http2 = true automatically selects "curl" with HTTP/2.
  std::string http_transport = "photon";
  bool enable_http2 = false;
  // Optional global and per-host in-flight HTTP request concurrency caps
  // (0 = unlimited).
  uint64_t max_http_inflight = 0;
  uint64_t max_host_inflight = 0;

  // Cross-cloud VFS operational controls:
  // Unix domain socket for live `ossfs2 admin ...` control plane.
  std::string admin_socket_path;
  // Opt-in degraded read-only offline fallback (mount/serve from meta_cache.bin
  // + SparseReadCache when network/cloud is unreachable).
  bool offline_fallback = false;
  // Process-wide byte-rate bandwidth caps (bytes/sec, 0 = unlimited).
  uint64_t bwlimit_up = 0;
  uint64_t bwlimit_down = 0;
  // Path matching & write guards:
  bool normalize_unicode_nfc = false;
  bool case_insensitive = false;
  bool vfs_block_norm_dupes = false;
  uint64_t negative_cache_ttl_sec = 0;
  bool read_cache_fsync = false;
  uint64_t read_stall_timeout_sec = 0;
  bool random_pick_sa = false;
  bool rolling_sa = false;
  bool fast_list_flat = false;
  bool filter_personal_vault = true;
  // Round-2 P2 options:
  bool mv_keep_target = false;
  uint64_t v2_download_min_size = 0;
  std::string special_folder;
  std::string upload_conflict_behavior = "replace";
  std::string cookie_bduss;
  std::string cookie_stoken;
  bool enable_http3 = false;
  bool vfs_used_is_size = false;
  bool fast_fingerprint = false;
  std::string crypt_password;
  std::string crypt_salt;
  std::string crypt_filename_encryption = "standard";
  // "v2" (default: scrypt KDF + per-file key + 64 KiB chunked AES-256-GCM AEAD,
  // transparently reads legacy v1 files) or "v1" (legacy AES-256-CTR).
  std::string crypt_format = "v2";
  // P76 (G71-P1-28): EnvelopeCryptManager cleanup-only mode & logical
  // AccessPointAuth CIDR / UID-GID squash policy configuration.
  bool crypt_envelope_cleanup_only = false;
  std::string access_point_allowed_cidrs;
  bool access_point_root_squash = false;
  bool access_point_all_squash = false;
  uint32_t access_point_anon_uid = 65534;
  uint32_t access_point_anon_gid = 65534;
  bool access_point_readonly = false;
  uint64_t large_file_read_only = 0;
  std::string ignore_patterns;
  uint64_t disk_space_total_size = 0;
  bool no_modtime = false;

  // High-speed intranet / transport tuning (P0/P1/P2):
  // network_profile: "default" (WAN-safe defaults) or "intranet" (10GbE-100GbE
  // preset raising buffer/connection/shard/parallel_download defaults and
  // routing bulk streams over parallel HTTP/1.1 TCP flows).
  std::string network_profile = "default";
  // Reusable HTTP I/O buffer size in bytes (0 = auto: 256 KiB default, 512 KiB
  // intranet; clamped to 64 KiB..4 MiB).
  uint64_t http_io_buffer_size = 0;
  // libcurl max connections per host & total cache (0 = auto: 16/64 default,
  // 64/256 intranet; max 512/1024).
  uint32_t http_max_host_connections = 0;
  uint32_t http_max_cached_connections = 0;
  // Number of native-epoll CURLM shard threads per CurlHttpTransport (0 = auto:
  // 1 default, 2 intranet; max 16).
  uint32_t curl_multi_shards = 0;
  // Socket options: TCP_NODELAY (default true), optional SO_RCVBUF/SO_SNDBUF
  // overrides in bytes (0 = OS auto-tune; max 64 MiB).
  bool http_tcp_nodelay = true;
  uint32_t http_sock_rcvbuf = 0;
  uint32_t http_sock_sndbuf = 0;
  // Optional comma-separated local source IPs for multi-NIC striping (overrides
  // CLI --bind_ips when non-empty).
  std::string bind_ips;
  // Route bulk data transfers (>= 1 MiB or ResponseSink) over parallel HTTP/1.1
  // flows instead of single-connection HTTP/2 multiplexing (auto-enabled in
  // "intranet" profile unless explicitly set).
  bool http_bulk_use_http1 = false;
  bool http_bulk_use_http1_explicit = false;
  // Opt-in Linux kernel TLS (kTLS) offload (OpenSSL 3 / GnuTLS + CONFIG_TLS).
  bool enable_ktls = false;
  // Enable kernel zero-copy sendfile() (upload) & splice() (FdSink download) on
  // plaintext HTTP transfers >= 256 KiB.
  bool enable_zero_copy = true;
  // P2-1: Enable SO_ZEROCOPY / MSG_ZEROCOPY on bulk plaintext HTTP memory
  // uploads (>= 256 KiB) with MSG_ERRQUEUE completion draining.
  bool enable_net_zerocopy_tx = false;
  // Enable client-side TLS session ticket resumption in PhotonHttpTransport.
  bool tls_session_cache = true;

  // Tail-latency Hedged/Speculative GET Reads (P0-2): when an idempotent GET
  // exceeds hedged_read_delay_ms (0 = auto max(2*EWMA_P90, 800ms)), issue a
  // second speculative GET capped at hedged_read_max_ratio of eligible traffic
  // and immediately cancel the slower attempt (disabled during 429 cooldown).
  bool hedged_read_enabled = false;
  uint64_t hedged_read_delay_ms = 0;
  double hedged_read_max_ratio = 0.05;

  // AIMD / Vegas Adaptive Concurrency Controller (P0-2): dynamically scales
  // in-flight HTTP / prefetch concurrency between [min, max], ramping up on
  // healthy RTT, gently backing off (0.85x) on Vegas queueing delay, and
  // halving (0.5x) on 429/503 throttle signals.
  bool adaptive_concurrency = false;
  uint32_t adaptive_concurrency_min = 2;
  uint32_t adaptive_concurrency_max = 0;

  // P1-1: Parquet/SafeTensors/HDF5 footer prefetch & LRU pinning + nearby
  // small-range coalescing on the same file.
  uint64_t footer_prefetch_size = 0;
  uint64_t range_coalesce_gap_bytes = 0;
  uint64_t range_coalesce_window_ms = 5;

  // P1-2: SparseReadCache block compression ("off", "auto", "lz4").
  // "auto" probes 4 KiB entropy and skips media/encrypted data to keep
  // FUSE_PASSTHROUGH / libossfs2_bypass.so intact for uncompressible blobs.
  std::string read_cache_compress = "off";

  // P1-3: Happy Eyeballs v2 dual-stack connect racing, opt-in HTTP/3 0-RTT
  // Early Data on idempotent GET/HEAD, and Slow-Op Breakdown logging (ms).
  bool happy_eyeballs = true;
  bool http3_early_data = false;
  uint64_t slow_op_threshold_ms = 0;

  // P1-4: 3FS USRBIO-style shared-memory SQ/CQ ring Unix socket & arena bytes.
  std::string shm_ring_socket_path;
  uint64_t shm_ring_arena_bytes = 8ULL * 1024 * 1024;

  // P1-5: Active-dir async 1-level metadata prefetch, IdPathCache byte budget,
  // and multi-node LAN Peer Cache cluster (CityHash64 Rendezvous + sendfile).
  bool metadata_prefetch = false;
  uint64_t meta_cache_max_bytes = 0;
  std::string peer_cache_listen_addr;
  std::string peer_cache_peers;
  uint64_t peer_cache_timeout_ms = 150;
  std::string peer_cache_secret;
  // P0-4 (ByteFuse): Sliding-window progressive bypass slow threshold (ms) for
  // LAN Peer Cache circuit breaking.
  uint64_t peer_cache_bypass_slow_ms = 80;
  // P12-2: Optional RoCEv2/IB HCA device (e.g. "mlx5_0" or "auto") for zero-CPU
  // one-sided hardware IBV_WR_RDMA_READ Peer Cache block fetches (automatically
  // falls back to HTTP/TCP sendfile on non-RDMA peers or congestion errors).
  std::string peer_cache_rdma_dev;
  uint64_t peer_cache_rdma_mr_mb = 64;
  uint32_t peer_cache_rdma_qps = 4;
  uint32_t peer_cache_rdma_tos = 0;
  // P1-2 (TosFuse): Allow SparseReadCache to spill transient prefetch blocks
  // into anonymous O_TMPFILE descriptors (zero persistent ledger overhead).
  bool prefetch_otmpfile_spill = false;
  // P2-1 (ByteFuse): Optional tmpfs mmap A/B persistent node state file path
  // for SIGKILL crash recovery and monotonic next_nodeid preservation.
  std::string persist_node_state_path;

  // Unified Composable Multi-Tier File Cache Abstraction:
  //   Local FS (independently toggleable mem [SHM] & ssd/file)
  //   -> P2P FS (Agent) -> Root FS (Root: Local mem & ssd/file)
  //   -> Remote FS (S3 / OneDrive / Google Drive / Baidu / OSS).
  // Supports arbitrary topologies via `tiered_cache_chain`, e.g.:
  //   "auto" | "local(mem,ssd)->p2p->root->remote" | "local(mem,ssd)->remote" |
  //   "local(ssd)->remote" | "local(mem)->remote" | "local->root->remote" |
  //   "p2p->root->remote" | "remote".
  bool tiered_cache_enabled = false;
  std::string tiered_cache_chain = "auto";
  uint64_t tiered_cache_block_size = 1024ULL * 1024;
  bool shm_cache_enabled = false;
  std::string shm_cache_dir = "/dev/shm/ossfs2_shm";
  std::string shm_cache_name;
  uint64_t shm_cache_max_bytes = 256ULL * 1024 * 1024;
  uint64_t shm_cache_segment_bytes = 64ULL * 1024 * 1024;
  uint64_t shm_cache_slab_bytes = 4ULL * 1024 * 1024;
  uint32_t shm_cache_shards = 8;
  std::string shm_cache_backend = "posix_shm";  // "posix_shm" or "dram"
  std::string shm_cache_evict_policy = "2q";    // "2q", "lru", or "fifo"
  bool shm_cache_reattach = true;
  bool shm_cache_read_only = false;
  uint64_t shm_cache_reattach_wait_ms = 0;
  bool shm_cache_crc32c = true;
  bool shm_cache_hugepages = false;
  bool shm_cache_mlock = false;
  bool shm_cache_async_mlock = true;
  bool shm_cache_async_page_scanner = true;
  uint32_t shm_cache_ttl_sec = 0;
  uint32_t shm_cache_idle_ttl_sec = 0;
  uint64_t shm_cache_scope_quota_bytes = 0;
  uint64_t shm_cache_min_free_bytes = 32ULL * 1024 * 1024;
  bool shm_cgroup_auto_shrink = false;
  uint32_t shm_cgroup_high_watermark_pct = 85;
  bool shm_cache_demote_to_ssd = false;
  bool ssd_cache_crc32c = true;
  bool p2p_enabled = false;
  bool root_fs_enabled = false;
  std::string p2p_listen_addr;
  std::string p2p_advertise_addr;
  std::string p2p_root_addrs;
  std::string p2p_root_discovery_dns;
  uint32_t p2p_root_discovery_interval_sec = 15;
  std::string p2p_auth_secret;
  bool p2p_auth_require_hmac = false;
  bool p2p_tls_enabled = false;
  std::string p2p_tls_cert;
  std::string p2p_tls_key;
  std::string p2p_tls_ca;
  bool p2p_tls_require_client_cert = false;
  bool p2p_tls_insecure_skip_verify = false;
  std::string p2p_wire_compress = "auto";  // "off", "auto", "lz4", "zstd"
  uint64_t p2p_timeout_ms = 500;
  uint64_t p2p_peer_soft_timeout_ms = 400;
  uint64_t p2p_peer_hedge_delay_ms = 120;
  uint32_t p2p_peer_slow_consecutive_eject = 3;
  uint64_t p2p_root_stripe_bytes = 256ULL * 1024 * 1024;
  uint32_t p2p_ttl = 8;
  uint32_t p2p_max_redirects = 8;
  uint64_t p2p_blacklist_ttl_sec = 15;
  uint64_t p2p_bypass_slow_ms = 150;
  uint32_t p2p_agent_max_children = 16;
  bool p2p_fallback_to_remote = true;
  std::string p2p_rdma_dev;
  uint64_t p2p_rdma_mr_mb = 16;
  uint32_t p2p_rdma_tos = 0;
  uint32_t p2p_rdma_qps = 8;
  int32_t p2p_rdma_gid_idx = -1;
  std::string p2p_root_backup_file;
  std::string p2p_root_prefix_groups;
  std::string p2p_domain;
  uint32_t p2p_heartbeat_interval_sec = 0;
  bool p2p_async_root_invalidate = true;
  uint32_t tiered_cache_parallel_fetch = 4;
  uint32_t tiered_cache_prefetch_ahead = 0;
  bool ssd_async_writeback = true;
  uint32_t ssd_admit_min_hits = 1;
  uint32_t ssd_backpressure_high_watermark_pct = 75;
  bool tiered_cache_adaptive_batch_prefetch = true;
  std::string ssd_cache_engine = "sparse_file";  // "sparse_file" | "chunk_block"
  std::string ssd_io_engine = "posix";           // "auto"|"posix"|"posix_direct"|"libaio"|"io_uring"|"spdk"|"memory"
  std::string ssd_device_path;
  uint32_t ssd_io_depth = 64;
  uint32_t ssd_io_queues = 4;
  bool ssd_io_uring_sqpoll = false;
  bool ssd_io_uring_iopoll = false;
  std::string ssd_spdk_poll_mode = "hybrid";  // "hybrid" | "polling" | "interrupt"
  uint32_t ssd_spdk_reactors = 1;
  uint32_t ssd_spdk_mem_mb = 512;
  uint64_t ssd_spdk_io_timeout_ms = 5000;
  bool ssd_spdk_enable_wrr = false;
  std::string ssd_admission_policy = "always";   // "always" | "tinylfu"
  uint32_t ssd_watermark_l1_pct = 75;
  uint32_t ssd_watermark_l2_pct = 90;
  uint64_t ssd_qos_fg_read_mbps = 0;
  uint64_t ssd_qos_bg_write_mbps = 0;
  bool ssd_enable_discard = false;

  // Fills provider defaults for endpoints and validates required fields.
  // Returns 0 or a negative errno with *error describing the problem.
  int finalize(std::string *error);

  // Serializes the config (used to persist a rotated refresh token).
  std::string to_json() const;
};

// Parses a config file body. Returns 0 or a negative errno.
int parse_cloud_drive_config(std::string_view text, CloudDriveConfig *cfg,
                             std::string *error);

// Reads and parses a config file, warning when it is readable by others.
int load_cloud_drive_config(const std::string &path, CloudDriveConfig *cfg,
                            std::string *error);

// Process-wide OAuth 2.0 access token holder shared by every per-vCPU store
// instance. Refreshes use the refresh_token grant.
//
// Thread safety: callers run on different photon vCPUs (OS threads). The
// mutex only guards in-memory state and is never held across network I/O,
// because blocking a vCPU while another photon thread on it needs the lock
// would deadlock. A single caller performs the refresh while others poll.
class OAuthTokenManager {
 public:
  OAuthTokenManager(const CloudDriveConfig &cfg, std::string config_path);

  // Returns 0 and sets *token / *generation. Pass force_refresh with the
  // generation of a token the server rejected (HTTP 401); if another caller
  // already refreshed since, the new token is returned without a refresh.
  int get_access_token(IHttpTransport *transport, std::string *token,
                       uint64_t *generation, bool force_refresh = false,
                       uint64_t rejected_generation = 0);

  // Advances to the next Service Account in service_account_dir pool (e.g. on
  // Google Drive 403 userRateLimitExceeded). When expected_generation != 0 and
  // another coroutine has already rotated since, returns true without skipping
  // an extra SA.
  bool rotate_service_account(uint64_t expected_generation = 0);
  size_t service_account_pool_size() const {
    return sa_pool_.size();
  }
  size_t current_service_account_index() {
    std::lock_guard<std::mutex> lk(mu_);
    return sa_pool_index_;
  }

  struct TokenStatus {
    bool has_expiry = false;
    time_t expires_at = 0;
    int last_error = 0;
  };
  TokenStatus token_status() {
    std::lock_guard<std::mutex> lk(mu_);
    TokenStatus st;
    if (expires_at_ > 0) {
      st.has_expiry = true;
      st.expires_at = expires_at_;
    } else if (use_service_account_ && !sa_pool_.empty()) {
      const time_t exp =
          sa_pool_[sa_pool_index_ % sa_pool_.size()].cached_expires_at;
      if (exp > 0) {
        st.has_expiry = true;
        st.expires_at = exp;
      }
    }
    st.last_error = last_error_;
    return st;
  }

  // Overrides the cross-process .lock contention wait ceiling (primarily for
  // unit tests; defaults to 30 seconds).
  void set_lock_wait_timeout_us(uint64_t us) {
    std::lock_guard<std::mutex> lk(mu_);
    lock_wait_timeout_us_ = us;
  }

  // Seconds before expiry at which a token is treated as expired.
  static constexpr time_t kExpiryMarginSec = 120;
  // A failed refresh is not retried by other callers for this long, so a
  // revoked refresh token does not flood the token endpoint.
  static constexpr time_t kFailureBackoffSec = 5;

 private:
  int refresh(IHttpTransport *transport, const std::string &refresh_token,
              std::string *access_token, time_t *expires_at,
              std::string *new_refresh_token);
  int build_service_account_jwt(std::string *assertion_out);
  int build_azure_cert_jwt(std::string *assertion_out);
  int refresh_gcp_metadata(IHttpTransport *transport,
                           std::string *access_token, time_t *expires_at);
  int refresh_impersonated_adc(IHttpTransport *transport,
                               std::string *access_token, time_t *expires_at);
  int refresh_external_account_adc(IHttpTransport *transport,
                                   std::string *access_token,
                                   time_t *expires_at);
  int refresh_baidu_online_api(IHttpTransport *transport,
                               const std::string &refresh_token,
                               std::string *access_token, time_t *expires_at,
                               std::string *new_refresh_token);
  bool persist_tokens(const std::string &refresh_token,
                      const std::string &access_token, time_t expires_at);

  CloudDriveConfig cfg_;
  const std::string config_path_;

  struct ServiceAccountCred {
    std::string client_email;
    std::string private_key_pem;
    std::string private_key_id;
    std::string token_uri;
    std::string cached_token;
    time_t cached_expires_at = 0;
    time_t cooldown_until = 0;
  };
  // Loaded once from service_account_file, service_account_credentials,
  // service_account_dir, or Google Application Default Credentials (env_auth).
  std::vector<ServiceAccountCred> sa_pool_;
  size_t sa_pool_index_ = 0;
  size_t refreshing_sa_index_ = 0;
  uint64_t sa_rotation_epoch_ = 0;
  bool use_service_account_ = false;
  bool use_gcp_metadata_ = false;
  bool use_impersonated_adc_ = false;
  bool use_external_account_adc_ = false;
  std::string adc_raw_json_;
  std::string azure_cert_pem_;
  std::string azure_key_pem_;
  bool use_azure_cert_ = false;

  std::mutex mu_;
  std::string access_token_;
  time_t expires_at_ = 0;
  uint64_t generation_ = 0;
  std::string refresh_token_;
  bool refreshing_ = false;
  bool pending_persist_ = false;
  bool warned_ro_lock_ = false;
  uint64_t lock_wait_timeout_us_ = 30ULL * 1000 * 1000;
  time_t last_failure_ = 0;
  int last_error_ = 0;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

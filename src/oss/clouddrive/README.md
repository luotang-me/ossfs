# Cloud drive backend (OneDrive / Google Drive / Baidu Netdisk)

Experimental. Mounts a personal cloud drive with the regular ossfs2 FUSE
layer, implemented natively in C++ inside the ossfs2 process (no helper
process). Protocol details were cross-checked against rclone
(`backend/drive`, `backend/onedrive`) and AList drivers.

## Usage

```bash
# 1. Get a refresh token once (loopback browser flow; --device_code for headless;
#    add --list_drives on OneDrive to discover Business/SharePoint drives & sites,
#    --site_url <https://tenant.sharepoint.com/sites/team> to resolve a specific
#    SharePoint site directly, --use_domain_admin_access on Google Workspace
#    Shared Drives, or --discover_only -c <existing.json> to inspect drives/account
#    using a saved token)
ossfs2 authorize onedrive <CLIENT_ID> --list_drives -o /etc/ossfs2/onedrive.json
ossfs2 authorize onedrive --discover_only -c /etc/ossfs2/onedrive.json --site_url https://contoso.sharepoint.com/sites/eng -o /etc/ossfs2/sp.json
ossfs2 authorize gdrive <CLIENT_ID> <CLIENT_SECRET> --use_domain_admin_access -o /etc/ossfs2/gdrive.json
ossfs2 authorize baidu <CLIENT_ID> <CLIENT_SECRET> --device_code -o /etc/ossfs2/baidu.json
ossfs2 authorize baidu --discover_only -c /etc/ossfs2/baidu.json

# 2. Mount. --oss_endpoint / --oss_bucket are not needed in this mode.
ossfs2 mount /mnt/onedrive --cloud_drive_config=/etc/ossfs2/onedrive.json

# 3. Optional: create / invite / revoke share links (Google Drive / OneDrive)
ossfs2 link -c /etc/ossfs2/gdrive.json /reports/q4.pdf --role reader --expire 2026-12-31T23:59:59Z
ossfs2 link -c /etc/ossfs2/gdrive.json /reports/q4.pdf --invite alice@example.com --role writer --notify
ossfs2 link -c /etc/ossfs2/gdrive.json /reports/q4.pdf --revoke
ossfs2 link -c /etc/ossfs2/onedrive.json /reports/q4.pdf --scope anonymous --type view --direct

# 4. Optional: manage remote file versions (OneDrive) and trash (Google Drive)
ossfs2 versions -c /etc/ossfs2/onedrive.json /reports/q4.pdf --json
ossfs2 versions -c /etc/ossfs2/onedrive.json /reports/q4.pdf --restore 1.0
ossfs2 trash -c /etc/ossfs2/gdrive.json --untrash <item_id>
ossfs2 trash -c /etc/ossfs2/gdrive.json --empty

# 5. Optional: live UDS admin control plane (requires admin_socket_path in config) & SIGHUP
ossfs2 admin --socket /run/ossfs2/cd.sock cd-status
ossfs2 admin --socket /run/ossfs2/cd.sock cd-forget /reports
ossfs2 admin --socket /run/ossfs2/cd.sock cd-poll-now
ossfs2 admin --socket /run/ossfs2/cd.sock cd-queue
ossfs2 admin --socket /run/ossfs2/cd.sock cd-resolve-conflict <entry_id> <discard|retry>
ossfs2 admin --socket /run/ossfs2/cd.sock cd-read-cache-purge
ossfs2 admin --socket /run/ossfs2/cd.sock cd-versions /reports/q4.pdf
ossfs2 admin --socket /run/ossfs2/cd.sock cd-restore-version /reports/q4.pdf 1.0
ossfs2 admin --socket /run/ossfs2/cd.sock cd-delete-version /reports/q4.pdf 1.0
ossfs2 admin --socket /run/ossfs2/cd.sock cd-keep-version /reports/q4.pdf 1.0 true
ossfs2 admin --socket /run/ossfs2/cd.sock cd-modify-label /reports/q4.pdf <label_id> [remove]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-update-perm /reports/q4.pdf <perm_id> writer [2030-01-01T00:00:00Z]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-checkout /reports/q4.docx
ossfs2 admin --socket /run/ossfs2/cd.sock cd-checkin /reports/q4.docx "finalized"
ossfs2 admin --socket /run/ossfs2/cd.sock cd-rapid-upload /fast.iso <md5> <slice_md5> <size>
ossfs2 admin --socket /run/ossfs2/cd.sock cd-cloud-dl add <source_url> [/save_dir]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-search "quarterly"
ossfs2 admin --socket /run/ossfs2/cd.sock cd-thumbnails /photos/cover.jpg
ossfs2 admin --socket /run/ossfs2/cd.sock cd-export-pdf /reports/q4.docx [/tmp/q4.pdf]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-transfer-share <share_id> <from_uk> <randsk|-> <fs_ids_csv> <dst_dir>
ossfs2 admin --socket /run/ossfs2/cd.sock cd-streaming-url /videos/demo.mp4 [M3U8_AUTO_1080]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-category-list <1-7|video|audio|image|doc|app|other|bt> [limit]
ossfs2 admin --socket /run/ossfs2/cd.sock cd-shared-drives
ossfs2 admin --socket /run/ossfs2/cd.sock cd-untrash <item_id>
ossfs2 admin --socket /run/ossfs2/cd.sock cd-empty-trash
kill -HUP <ossfs2_pid>   # forgets metadata/download URL caches and bumps kernel FUSE epoch (O(1)) without unmounting

# 6. Optional: inspect Linux FUSE/kernel capabilities & export EROFS-over-fscache dataset manifest
ossfs2 sys-probe [--json]
ossfs2 erofs-export /mnt/onedrive/dataset --manifest dataset.manifest.json [--output dataset.erofs] [--fscache]
```

The config file holds OAuth secrets and should be mode `0600`. Refreshed
`access_token` / `expiry` and rotated `refresh_token` values are persisted back
to it (atomically, normalized JSON) so remounts reuse cached access tokens
without unnecessarily burning single-use rotating refresh tokens (e.g. Baidu
Netdisk). An rclone token (`{"token": {...}}`) is accepted as well. `ossfs2
authorize` automatically probes system CA bundles (`SSLProbe::setup_ssl_env()`).

| Key | Meaning |
| --- | --- |
| `provider` | `onedrive`, `gdrive` or `baidu` (required) |
| `client_id`, `client_secret` | OAuth client used to obtain the token (secret required for Google) |
| `refresh_token` | Required |
| `drive_id`, `drive_type` | OneDrive Business / SharePoint drive ID and type (`personal` / `business` / `documentLibrary`; default `/me/drive`) |
| `region`, `tenant_id`, `site_id`, `user_id` | OneDrive / SharePoint enterprise & national clouds (`region`: `global`, `cn` 21Vianet, `us`, `us_dod`, `de`; auto-resolves `token_url` / `api_base_url` / SharePoint `/sites/{site_id}/drive` / `/users/{user_id}/drive`) |
| `auth_mode`, `client_cert_file`, `client_cert_key_file` | OneDrive: `oauth` (default delegated `refresh_token`) or `client_credentials` (app-only OAuth2 with `tenant_id` + `client_id` + `client_secret`, or Azure AD X.509 certificate RS256 `client_assertion` via `client_cert_file` + `client_cert_key_file`, plus `drive_id`/`site_id`/`user_id`) |
| `expose_remote_items`, `hard_delete`, `no_versions`, `encode_filenames` | Opt-in provider features (all default `false`): OneDrive cross-drive `remoteItem` shared folder/file routing, `POST /permanentDelete`, post-overwrite previous version pruning; reversible `rclone`-compatible filename encoding on OneDrive (`\ : * ? " < > \|`, reserved names/spaces/dots) and Baidu Netdisk (`< > \| * ? : \`, control chars, trailing space/dot) |
| `expose_onenote_files`, `share_url`, `od_defer_commit`, `use_socketio_changes` | OneDrive opt-in protocol features (default `false`/`""`): expose OneNote notebook packages read-only; mount a shared link directly via `/shares/u!.../driveItem`; pass `deferCommit: true` + `fileSize` on Business/SharePoint upload sessions with final empty POST commit (automatically omitted on OneDrive Personal and falls back on HTTP 400); real-time RFC 6455 WebSocket + Engine.IO v4 / Socket.IO v4 push client (`cd_socketio`) subscribing to `/subscriptions/socketIo` (wakes `/delta` sync immediately on event, automatically falls back to `/delta` polling if unavailable) |
| `ignore_office_hash`, `skip_hash_check`, `av_override`, `bypass_shared_lock` | OneDrive / SharePoint (and global `skip_hash_check` on OneDrive + Google Drive; all default `false`): ignore SharePoint server-side property-promotion `QuickXorHash` drift on Office/ODF extensions (`.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm`/`.odt`/`.ods`/`.odp`), bypass post-upload hash check globally, send `Prefer: forceInfectedDownload` (and `?AVOverride=1` for malware-flagged items) on downloads, or send `Prefer: bypass-shared-lock` on write/move/delete/mtime/`$batch` mutations to bypass Office co-authoring locks (`423`) |
| `sharepoint_max_path_len`, `strict_sharepoint_path_check` | OneDrive / SharePoint decoded relative path guard in UTF-16 code units (default `400` / `false`; `0` disables): automatically rejects paths exceeding the limit upfront with `-ENAMETOOLONG` when `strict_sharepoint_path_check=true` or `site_id` is configured, and emits an actionable warning otherwise (server HTTP 400 `pathTooLong` and nested `error.innerError.code == "pathIsTooLong"` also map to `-ENAMETOOLONG`) |
| `upload_cutoff`, `hash_type`, `custom_host` | OneDrive / Google Drive: simple single-request upload cutoff in bytes (default `4 MiB` up to `250 MiB` cap on OneDrive, `5 MiB` on Google Drive; `0` forces resumable upload sessions for all non-empty files while keeping 0-byte simple uploads); OneDrive hash verification algorithm (`auto`/`quickxor`/`sha1`/`sha256`/`crc32`/`none`) and optional download CDN reverse-proxy host rewrite (`custom_host`, without leaking `Authorization`) |
| `tenant_url`, `tenant_api_version`, `link_scope`, `link_type`, `link_password`, `link_expiration` | OneDrive / SharePoint: custom Graph/SharePoint tenant base URL & API version override (used when `api_base_url` is unset; host-only `tenant_url` defaults to `/v1.0`), plus `ossfs2 link` / `POST /createLink` defaults (`link_scope`: `anonymous`/`organization`/`users`; `link_type`: `view`/`edit`/`embed`; optional `link_password` and ISO-8601 `link_expiration`) |
| `root_folder_id`, `special_folder` | Mount a sub-folder instead of the drive root (Google Drive accepts raw folder IDs, pasted `https://drive.google.com/drive/folders/<id>?resourcekey=<rk>` URLs, or path-style `/Team/Data` resolved under root); OneDrive `special_folder` mounts `/special/{approot,documents,photos,cameraroll,music}` |
| `filter_personal_vault`, `upload_conflict_behavior` | OneDrive: skip Personal Vault (`specialFolder.name == "vault"` / `bundle`, default `true`) to avoid HTTP 400 traversal errors; configurable `createUploadSession` `@microsoft.graph.conflictBehavior` (`replace` default, `rename`, `fail`) |
| `mv_keep_target`, `v2_download_min_size`, `fast_list_flat`, `random_pick_sa`, `rolling_sa` | Google Drive: preserve destination File ID / permissions / version history on overwriting rename via `upload_replace` + source removal (`mv_keep_target`, default `false`); switch large downloads `>= v2_download_min_size` to `/drive/v2/files/{id}?alt=media` (`0` disabled); single-query flat `q="trashed = false"` full-drive hydration (`fast_list_flat`, default `false`); multi-SA per-account token cache + random initial pick (`random_pick_sa`) and proactive load distribution (`rolling_sa`) |
| `cookie_bduss`, `cookie_stoken` | Baidu Netdisk: optional Cookie authentication (`Cookie: BDUSS=...; STOKEN=...`, standalone or paired with OAuth) enabling recycle bin (`/api/recycle/{list,restore,clear}`), share links (`/share/{set,cancel,transfer}`), offline downloads (`services/cloud_dl`), and standalone `rapidupload` |
| `team_drive_id`, `use_domain_admin_access`, `use_app_data_folder` | Google Drive: Shared Drive (Team Drive) ID (`corpora=drive&driveId=...` on listings & changes), `useDomainAdminAccess=true` for Workspace Shared Drive admin listing/access, and `use_app_data_folder=true` (`spaces=appDataFolder`) |
| `service_account_file`, `service_account_credentials`, `service_account_dir`, `env_auth`, `gcp_metadata_url`, `impersonate` | Google Drive: Service Account JSON key file, inline JSON string, or multi-SA directory rotation pool (`service_account_dir`, auto-rotates on 403 `userRateLimitExceeded`) for OpenSSL RS256 JWT auth + optional Workspace Domain-Wide Delegation `sub` email (`impersonate`), and `env_auth=true` for Google ADC (`$GOOGLE_APPLICATION_CREDENTIALS`, gcloud ADC, `impersonated_service_account`, `external_account`, or GCP Metadata Server override via `gcp_metadata_url`) |
| `use_trash` | Google: trash instead of permanent delete (default `true`) |
| `export_google_docs`, `export_formats`, `show_all_gdocs`, `import_formats`, `allow_import_name_change` | Google: expose native Google Docs/Sheets/Slides/Drawings as exported files (default `.docx`/`.xlsx`/`.pptx`/`.png`; customizable via e.g. `document:pdf,spreadsheet:csv,presentation:pdf,drawing:svg`, or link files `.url`/`.desktop`/`.webloc`/`.link.html`; `show_all_gdocs=true` exposes non-exportable Docs as `.link.html`; supports async `files.download` LRO + authenticated `exportLinks` fallback up to `64 MiB` when `/export` hits `10 MiB`), and convert uploaded office/text extensions via `import_formats` (e.g. `docx,xlsx,pptx,csv,md:document`) into native Google Workspace files (stripping the source extension when `allow_import_name_change=true` and updating existing matching Google Docs in-place via `PATCH` to preserve file ID, comments, and sharing permissions) |
| `metadata_owner`, `metadata_permissions`, `metadata_labels`, `include_labels` | Extended metadata opt-ins (all default `false`/`""`): Google Drive requests `owners`, `permissions`, `labelInfo` (with optional Workspace `includeLabels=<id,...>`) alongside `webViewLink`; OneDrive lazily queries `GET /items/{id}/permissions` alongside `webUrl`, exposed via `xattr`s `user.clouddrive.{owner,permissions,labels,web_url}` |
| `expose_shortcuts`, `skip_dangling_shortcuts`, `use_generate_ids`, `expose_lost_and_found` | Google: transparently resolve `application/vnd.google-apps.shortcut` entries (with cycle/hop-limit `-ELOOP` guard; with `--enable_symlink=true`, POSIX `symlink()` creates native Drive shortcuts via `put_symlink`), optionally hide dangling shortcuts (`404`/`403`), pre-allocate batches of 1,000 file IDs via `files.generateIds` for protocol-level idempotent retries + `409 Conflict` recovery on My Drive / `appDataFolder` (`use_generate_ids`, default `false` because Shared Drives do not support pre-generated IDs), and expose orphaned no-parent items under virtual `/lost+found` (`expose_lost_and_found`) |
| `acknowledge_abuse`, `stop_on_upload_limit`, `stop_on_download_limit` | Google: pass `acknowledgeAbuse=true` on downloads; fast-fail upload 403 `userRateLimitExceeded` (750 GiB/day) with `-ENOSPC` and GET 403 `downloadQuotaExceeded` with `-EDQUOT` immediately instead of retrying (all default `false`) |
| `keep_revision_forever`, `starred_only`, `resource_key`, `quota_user` | Google: pin uploaded revisions (`keepRevisionForever=true`), filter listings/lookups to `starred = true`, send `X-Goog-Drive-Resource-Keys` (both static config and dynamically tracked per-item `resourceKey` / `targetResourceKey`), and pass per-user `?quotaUser=...` attribution |
| `copy_shortcut_content`, `skip_checksum_gphotos`, `auth_owner_only`, `use_created_date`, `use_shared_date`, `size_as_quota`, `fast_list_bug_fix` | Google Drive protocol & edge options: copy shortcut target content on `copy_object` (default `false`), skip MD5 verification for Google Photos space items (default `false`), filter listings to `'me' in owners` (default `false`), expose `createdTime` / `sharedWithMeTime` instead of `modifiedTime` (default `false`), report `quotaBytesUsed` as file size (default `false`), and guard `fast_list` multi-parent OR queries against Google Drive `#149522397` empty-batch bug by retrying empty batches individually and shrinking grouping to `1` (default `true`) |
| `list_chunk` | OneDrive / Google Drive listing page size (`1–1000`, default `1000`) |
| `upload_concurrency`, `low_bandwidth_upload_mode`, `upload_slice_timeout_sec`, `use_dynamic_upload_api`, `baidu_prefetch_streams`, `baidu_stream_precreate_slots` | Baidu Netdisk: concurrent `superfile2` upload coroutines (`1–16`, default `4`), low-bandwidth slice sizing (starts at `4 MiB` and steps `+1 MiB` only when file size exceeds `2048 × slice` up to the VIP/SVIP cap, default `false`), per-slice `superfile2` HTTP timeout override in seconds (`0` = inherit global timeout, max `3600`), dynamic `locateupload` routing (`false` sends `superfile2` directly to `upload_base_url`, default `true`), parallel `dlink -> 302` warm-up / prefetch streams (`1–8`, default `4`), and lean unknown-size streaming `precreate` placeholder slots (default `256`, max `2048`) |
| `download_api`, `custom_crack_ua`, `baidu_search_lookup`, `use_online_api`, `api_url_address` | Baidu Netdisk opt-in protocol extensions: `download_api` (`official` default / `crack` using OpenList-compatible `api/filemetas?dlink=1&web=5&origin=dlna` / `crack_video` using `api/mediainfo`, each falling back to `pcs/file?method=locatedownload` and then official `filemetas` with `crack:` cache-key isolation), optional `custom_crack_ua`, opt-in `xpan/file?method=search` cold lookup (`baidu_search_lookup`, with authoritative `list` fallback), and external OAuth token refresh proxy (`use_online_api` + `api_url_address`) |
| `shared_with_me`, `trashed_only` | Virtual roots (all default `false`): `shared_with_me` mounts Google Drive `sharedWithMe = true` or OneDrive `/me/drive/sharedWithMe` (or `/users/{user_id}/drive/sharedWithMe`); `trashed_only` mounts a read-only (`-EROFS`) Google Drive trash browser (`trashed = true`, mutually exclusive with `shared_with_me`) |
| `token_url`, `api_base_url`, `upload_base_url` | Endpoint overrides (sovereign clouds, tests) |
| `tls_verify`, `ca_file` | TLS certificate chain + strict hostname/IP SAN verification (default on; probes `ca_file` → `$SSL_CERT_FILE` → standard Linux system CA bundles automatically and enforces OpenSSL `SSL_set1_host()` / `X509_VERIFY_PARAM_set1_ip_asc()` via patched Photon TLS) |
| `dir_cache_ttl_sec`, `file_cache_ttl_sec` | Path→ID cache TTLs (default 300 / 10; `file_cache_ttl_sec` auto-defaults to 300 when `change_poll_interval_sec > 0`) |
| `upload_chunk_size` | Resumable chunk size: OneDrive 1280 KiB aligned (max 60 MiB); Google Drive 256 KiB aligned (max 256 MiB); Baidu auto-scales via `uinfo` (`vip_type`: 0→4 MiB, 1→16 MiB, 2→32 MiB) when omitted |
| `fast_list`, `async_fast_list`, `fast_list_max_dirs`, `fast_list_max_items`, `stale_while_revalidate` | Opt-in cold-mount bulk tree hydration (`fast_list`, default `false`): OneDrive `/delta`, Google Drive 50-parent parallel BFS (4 coroutines, protected by `fast_list_bug_fix` and `incompleteSearch`), Baidu `listall` with parallel BFS fallback; `async_fast_list=true` runs initial hydration asynchronously without blocking `mount()`; optional traversal caps (`fast_list_max_dirs`, `fast_list_max_items`, `0` = provider defaults); `stale_while_revalidate=true` serves slightly stale complete cached listings immediately while refreshing in background |
| `tps_limit`, `tps_burst` | Process-wide client-side token-bucket TPS pacer + global throttle cooldown coordinator (requests/sec, default `0` = unlimited; `tps_burst` defaults to `tps_limit`; HTTP 429/503/509/31034 and RFC 7231 `Retry-After` seconds/HTTP-Date always broadcast cooldown across all vCPUs via `cd_pacer_cooldown`) |
| `adaptive_prefetch`, `adaptive_prefetch_initial_size`, `adaptive_prefetch_max_size`, `random_refill_unit` | Adaptive doubling prefetch chunk sizing for files `> prefetch_chunk_size` (default `true`, initial `2 MiB`, max `64 MiB`, clamped to `1 MiB–128 MiB`; starts small on random/short reads, doubles on sustained sequential streams with dual-wave overlap past Wave 2, and resets to initial on random seeks); optional `random_refill_unit` (bytes, default `0` = auto from `read_cache_block_size`, clamped `64 KiB–1 MiB`) overrides initial/random `OssCachedReader` refill granularity (e.g. `1 MiB` on high-TTFB CDNs without altering `read_cache_block_size`) |
| `batch_meta_refresh`, `batch_meta_refresh_max_size`, `batch_meta_refresh_coalesce_ms`, `batch_meta_refresh_async_siblings` | Batch metadata revalidation & concurrent `stat` coalescing (default `true`, max batch `20` on OneDrive / up to `100` on Google Drive & Baidu, optional cross-dir coalesce window default `0 ms`): packs expired directory siblings and concurrent stale `stat` calls into OneDrive `POST /$batch` (with `If-None-Match`), Google Drive `POST /batch/drive/v3`, or Baidu `filemetas`; setting `batch_meta_refresh_async_siblings=true` keeps single foreground `stat`/`open` on a fast single-item GET while offloading expired sibling batch refresh to a background coroutine |
| `change_poll_interval_sec` | Opt-in background delta change polling interval in seconds (`0` disabled; OneDrive `/root/delta` or `/subscriptions/socketIo`, Google Drive `changes.list`, Baidu `pcs/file?method=diff` under `/apps/`) |
| `journal_dir`, `journal_min_free_bytes`, `journal_max_failed_entries` | Persistent upload journal directory (default `<temp_dir>/.cd_journal/<scope_hash>`, mode `0700`, `lstat` symlink-free & owner-checked), local free-space watermark before staging (default `64 MiB`, returns `-ENOSPC`; `0` disables), and max retained `failed` entries before oldest-first pruning (default `100`; `0` unlimited; user `conflict` copies are never auto-pruned) |
| `recover_on_mount` | Automatically resume pending journal uploads at mount and periodic health check (default `true`) |
| `async_writeback` | Opt-in async writeback mode (default `false`): `fsync`/`close` commits durably to `UploadJournal` (`0600` + `fsync` + SHA-256) and returns immediately while background workers upload concurrently |
| `async_writeback_concurrency`, `async_writeback_max_pending_bytes`, `async_writeback_flush_on_unmount_sec`, `async_writeback_delay_sec` | Background upload worker count (default `4`, range `1–16`), queue backpressure cap (default `512 MiB`), graceful unmount drain timeout (default `30 s`), and optional writeback debounce window in seconds (default `0`; rapid repeated overwrites coalesce into one remote upload, promoted immediately on clean unmount) |
| `read_cache`, `read_cache_dir`, `read_cache_max_bytes`, `read_cache_block_size`, `read_cache_max_age_sec`, `read_cache_read_ahead`, `read_cache_download_streams`, `read_wait_ms`, `write_wait_ms` | Opt-in persistent local sparse-block disk read cache (comparable to `rclone --vfs-cache-mode=full`; default `read_cache=false`, dir `<journal_dir>/read_cache` mode `0700`, max `2 GiB`, power-of-2 block size default `1 MiB` clamped to `64 KiB–16 MiB`, optional idle TTL `read_cache_max_age_sec`, async sequential read-ahead `read_cache_read_ahead` up to `64 MiB`, parallel multi-stream chunk downloads `read_cache_download_streams` `1–8`, and out-of-order sequential wait windows `read_wait_ms` on both `SparseReadCache` and direct reads + `write_wait_ms` on both async writeback backpressure and out-of-order concurrent `pwrite` in `streaming_upload` mode). Uses direct-fd interval clipping and version rekeying across writes/moves so cached blocks survive remounts and stay consistent |
| `persist_meta_cache`, `meta_cache_path`, `meta_cache_max_age_sec` | Opt-in persistent local metadata index (atomic binary snapshot + CRC32, mode `0600`, default `<journal_dir>/meta_cache.bin`, max offline age `3600 s` without delta resume) |
| `streaming_upload`, `streaming_upload_chunk_size`, `streaming_upload_min_size` | Opt-in zero-disk sequential streaming chunked upload for new (`O_CREAT`) / truncated (`O_TRUNC`) large files (default `false`, chunk size `0` = provider auto, optional `streaming_upload_min_size` threshold in bytes buffering smaller writes in memory before opening a resumable session; Google Drive & Baidu support unknown-length streaming, OneDrive supports `ftruncate` pre-allocated streaming with seamless staging fallback on unknown length) |
| `http_transport`, `enable_http2`, `enable_http3`, `read_stall_timeout_sec`, `max_http_inflight`, `max_host_inflight` | HTTP transport backend: `"photon"` (default HTTP/1.1) or `"curl"` / `"http2"` / `"http3"` (`libcurl` `CURLM` HTTP/2 & opt-in HTTP/3 QUIC with automatic HTTP/2 fallback, 256 KiB I/O buffers, TCP keepalive, process-wide `CURLSH` DNS/TLS-session cache, and dynamic mid-stream `read_stall_timeout_sec` abort → `-ETIMEDOUT`), plus optional global and per-host in-flight HTTP concurrency caps (`0` = unlimited) |
| `crypt_password`, `crypt_salt`, `crypt_filename_encryption`, `crypt_format` | Zero-dependency OpenSSL transparent client-side encryption layer (`cd_crypt`): default `crypt_format="v2"` uses memory-hard `scrypt` KDF (`N=16384, r=8, p=1`), per-file random-nonce subkeys, 24-byte `OSSCDEN2` header + authenticated 64 KiB chunked AES-256-GCM AEAD (detecting bit-flips, chunk swaps, and truncation via `is_final` AAD while preserving O(1) random-access range reads and resumable upload headers), and scrypt-derived HMAC-SHA256 SIV Base64URL filenames (`standard` default, `en2.<b64url>`) or content-only (`off`); transparently reads legacy `"v1"` (`OSSCDENC` AES-256-CTR + `enc.<b64url>` PBKDF2-10k) objects and blocks unencrypted `rapid_upload`/`transfer_share`/`cloud_dl` bypasses across all 3 clouds |
| `vfs_block_norm_dupes`, `negative_cache_ttl_sec`, `read_cache_fsync`, `vfs_used_is_size`, `fast_fingerprint` | Cross-cloud VFS & cache tuning: hide NFC/case-folded duplicate siblings in `sync_dir_children` (`vfs_block_norm_dupes`), configurable `IdPathCache` negative TTL (`negative_cache_ttl_sec`, default 2 s), opt-in `SparseReadCache` `fdatasync` (`read_cache_fsync`, default `false`), report cached subtree bytes in `statfs` (`vfs_used_is_size`), and skip full SHA-256 disk re-hash in `UploadJournal` (`fast_fingerprint`) |
| Mount CLI flags (`--direct_io`, `--writeback_cache`, `--umask`, `--open_cache_sec`, `--fuse_bdi_*`, `--fuse_atomic_o_trunc`, `--fuse_skip_access`, `--fuse_passthrough_backing_pool_size`, `--fuse_notify_store`, `--fuse_io_uring_sqpoll`, `--fuse_ignore_open_flags`, `--fuse_io_uring_kmbuf`, `--fuse_iomap`, `--fuse_deny_names`) | FUSE3 & VFS mount flags: bypass kernel page cache (`--direct_io`), enable `FUSE_CAP_WRITEBACK_CACHE` (`--writeback_cache`), octal file/dir creation mask (`--umask=0022`, also negotiates `FUSE_CAP_DONT_MASK`), JuiceFS-style short-TTL open cache (`--open_cache_sec`), post-init BDI sysfs auto-tuning (`--fuse_bdi_read_ahead_kb=-1` auto up to `4096` KiB, `--fuse_bdi_max_ratio=-1` auto `25` under writeback, `--fuse_bdi_strict_limit`), `FUSE_CAP_ATOMIC_O_TRUNC` (`--fuse_atomic_o_trunc=true`), skipping redundant `FUSE_ACCESS` in non-HDFS modes (`--fuse_skip_access=true`), bounded RO `FUSE_PASSTHROUGH` `backing_id` LRU reuse pool (`--fuse_passthrough_backing_pool_size=128`), opt-in async `FUSE_NOTIFY_STORE` first-256 KiB cache injection (`--fuse_notify_store=false`), `FUSE_IO_URING` SQPOLL/kmbuf (`--fuse_io_uring_sqpoll`, `--fuse_io_uring_kmbuf=auto`), ignoring conflicting open flags (`--fuse_ignore_open_flags`, strips `O_DIRECT` under writeback & `O_APPEND` under write-passthrough), `FUSE_IOMAP` negotiation (`--fuse_iomap=auto`), and lock-free local deny-name metadata filter (`--fuse_deny_names=".DS_Store,._*"` returning instant `-ENOENT` with 0 remote RPCs) |
| `admin_socket_path`, `offline_fallback`, `bwlimit_up`, `bwlimit_down` | Cross-cloud operational controls: Unix Domain Socket (`0600`) for `ossfs2 admin`, opt-in degraded read-only offline fallback (`offline_fallback=true`: serves cached metadata + `SparseReadCache` reads, returns `-EROFS` on mutations, auto-recovers when network returns), and process-wide GCRA + libcurl byte-rate caps (`bwlimit_up` / `bwlimit_down` in bytes/sec, `0` = unlimited) |
| `normalize_unicode_nfc`, `case_insensitive`, `large_file_read_only`, `ignore_patterns`, `disk_space_total_size`, `no_modtime` | Cross-cloud VFS guards: full zero-dependency Unicode 14.0 UAX #15 NFC normalization (`cd_unicode_nfc.h`: Latin, Greek, Cyrillic, Japanese Dakuten/Handakuten, algorithmic Korean Hangul Jamo L+V+T, CCC canonical reordering), case-insensitive path matching (including inside `IdPathCache`), size-threshold read-only guard (`large_file_read_only` bytes → `-EROFS`), comma-separated `fnmatch` write/create exclusion globs (`ignore_patterns`, returns `-EACCES`), fixed `statfs` total size override (`disk_space_total_size`), and skipping remote `set_times` (`no_modtime`) |

## Design

| File | Role |
| --- | --- |
| `cd_util` | Pure helpers: escaping, RFC 3339, path normalization, duplicate-name rule, pure-C++ `QuickXorHasher`, RFC 4648 `base64url_encode`, reversible OneDrive/SharePoint filename codec, retry policy |
| `cd_http` | `IHttpTransport` + photon HTTP implementation (coroutine friendly, automatic system CA bundle probe + strict OpenSSL `SSL_set1_host` / IP SAN hostname verification, process-wide `SharedEndpointResolver` sharing single-flight DNS & RTT/failure-aware multi-IP `EndpointSelector` across vCPUs, zlib `Accept-Encoding: gzip` decompression with bomb cap), upload sources (with `raw_fd()`/`raw_offset()` for zero-copy journal handoff) / download sinks |
| `cd_oauth` | Config parsing, national-cloud presets, and process-wide `OAuthTokenManager` (delegated `refresh_token`, OneDrive `client_credentials`, Google Service Account RS256 JWT + Domain-Wide Delegation) |
| `cd_id_cache` | Process-wide path → item ID cache with progressive ~20% capacity eviction (never clearing `/`), subtree erase/move, reverse ID index, short-TTL negative cache, stale-entry retention (`etag` / `fs_id` / `version`) + `list_stale_dir_children()` for batch revalidation, complete-directory snapshots, and `CDMC` v5 binary persistence (backward-compatible v1–v4, persisting `resource_key`, `sha1_hash`, `sha256_hash`, and `skip_checksum`) |
| `cd_read_cache` | Persistent local sparse-block disk read cache (`SparseReadCache`, mode `0700`/`0600`, `<sha256>.sparse` + CRC32-protected `CDRC` v1 `<sha256>.meta` bitmap, version-keyed auto-invalidation, open-fd POSIX safety, LRU + idle TTL `evict_expired()`, single-flight async sequential read-ahead) |
| `cd_journal` | Persistent upload journal (`<entry_id>.json` + `<entry_id>.data`, atomic `0600`) with `statvfs` free-space watermark, terminal `conflict`/`failed` cap pruning, zero-copy `FICLONE` / `copy_file_range()` staging handoff, writeback debounce coalescing (`async_writeback_delay_sec`), small-file (`<= 4 MiB`) anti-starvation scheduling, crash recovery, and conflict preservation |
| `cd_api`, `cd_gdrive`, `cd_onedrive`, `cd_baidu` | Provider adapters in ID space; progressive-eviction shared `DownloadUrlCache` (4h custom TTL for Baidu `raw:` `dlink`s), `TpsPacer`, `Accept-Encoding: gzip` on metadata GETs, 401-refresh / extended rate-limit / `423 Locked` retry, atomic `If-Match`, conditional `If-None-Match` (`304`), `fast_list` tree hydration across all 3 clouds, single-RTT small uploads, hash integrity & multi-slice true-MD5 dedup, server-side copy, real quota, batch delete; Google Shared Drives/Docs export/shortcuts (`create_shortcut`, `skip_dangling_shortcuts`)/`resource_key`/`quota_user`/`stop_on_download_limit`/`keep_revision_forever`/`starred_only`/virtual views/`canEdit`; OneDrive strict same-origin `@odata.nextLink`/`deltaLink` enforcement, `NONISV` Graph UA, SharePoint/national clouds/`remoteItem` (with cross-drive move `-EXDEV`)/`sharedWithMe`/`ignore_office_hash`/`av_override`/`hard_delete`/`no_versions`/filename codec/0-byte & post-`mkdir` fallbacks; Baidu `listall` + parallel BFS `fast_list`, `uinfo` VIP/SVIP 4/16/32 MiB slice + 1024-slice guard + `async=2`/`share/taskquery` + `locateupload` host allowlist & multi-server `superfile2` failover + full error-code mapping (`31045`/`12`/`31296`/`20020`/`31064`/`31326`/`31362`) + batch `filemetas` + 4-coroutine parallel `dlink -> 302` warm-up |
| `cd_store` | `CloudDriveStore`, the `IObjStore` facade (path resolution with shortcut cycle/hop-limit `-ELOOP`, leader-follower batch metadata revalidation & sibling piggybacking, adaptive prefetch options hook, `SparseReadCache` read/invalidation wiring, writes, non-zero `truncate_object` shrink/zero-extend, renames, `list_dir_descendants` BFS in lexicographical order with cancellation & shortcut cycle protection, `create_public_link`, `statfs`, `set_times`, `copy_object`, `delete_objects_under_dir`, read-only `get_xattr`/`list_xattr` including extended `owner`/`permissions`/`labels`/`web_url`, `get_symlink` & `put_symlink`) |
| `cd_crypt` | Zero-dependency OpenSSL transparent client-side encryption decorator (`CryptCloudDriveApi`): default `v2` (`scrypt` memory-hard KDF, per-file HMAC subkeys, 24-byte `OSSCDEN2` header + 64 KiB chunked AES-256-GCM AEAD with `is_final` truncation protection, `en2.*` SIV filenames) with seamless legacy `v1` (`OSSCDENC` / `enc.*`) read compatibility and plaintext shortcut blocking (`rapid_upload`/`transfer_share`/`cloud_dl` → `-ENOTSUP`) |
| `cd_admin` | Lightweight `AF_UNIX` (`0600`) live admin control plane with `SO_PEERCRED` UID enforcement, non-blocking busy rejection above 8 concurrent clients, and hardened `cd-export-pdf` (`O_NOFOLLOW | O_NONBLOCK`, `0600`, path traversal & system-prefix rejection) (`ossfs2 admin`: `cd-status`, `cd-forget`, `cd-refresh`, `cd-poll-now`, `cd-queue`, `cd-resolve-conflict`, `cd-read-cache-purge`, `cd-versions`, `cd-restore-version`, `cd-delete-version`, `cd-keep-version`, `cd-modify-label`, `cd-update-perm`, `cd-checkout`, `cd-checkin`, `cd-rapid-upload`, `cd-cloud-dl`, `cd-search`, `cd-thumbnails`, `cd-export-pdf`, `cd-transfer-share`, `cd-streaming-url`, `cd-category-list`, `cd-shared-drives`, `cd-empty-trash`, `cd-untrash`, `help`) and async-signal-safe `SIGHUP` cache-forget epoch counter |
| `cd_socketio` | Zero-dependency RFC 6455 WebSocket + Engine.IO v4 / Socket.IO v4 push notification client (TLS SNI + strict hostname verification, stop-pipe instant shutdown, exponential backoff reconnect) driving Microsoft Graph `/root/subscriptions/socketIo` delta wakeups |
| `cd_unicode_nfc.h` | Auto-generated Unicode 14.0 UAX #15 CCC / canonical decomposition / primary composition tables paired with algorithmic Hangul Jamo L+V+T composition in `cd_util.cpp` |
| `cd_authorize` | `ossfs2 authorize` (PKCE loopback, manual, device code, plus `--list_drives` / `--discover_only` / `--site_url` / `--use_domain_admin_access` discovery across OneDrive, Google Shared Drives, and Baidu Netdisk) |
| `MetricsCollector` (`ossfs2 stats`) | CloudDrive observability integrated into `ossfs2 stats set -p <pid> -f oss\|internal\|all` / `ossfs2 stats show`: backend `cd_api_request`, `cd_{onedrive,gdrive,baidu}_api`, `cd_api_{retry,rate_limit,locked_retry,auth_refresh,error}`, `oss_{read,read_to_disk,write,write_from_disk}`, `cd_{stat,list_dir,batch_revalidate,rename,delete,copy,stream_write}`, `cd_http{1,2,3}_request`, `cd_http_stale_conn_retry`, `cd_id_cache_{hit,neg_hit,miss}`, `cd_read_cache_{hit,miss}`, and `cd_journal_{enqueue,complete,retry,conflict,failed,pending,conflicts}` |

Points worth knowing before changing this code:

- **One store per background vCPU.** ossfs2 creates an `IObjStore` per vCPU.
  The token manager, ID cache (including short-TTL negative lookups),
  pre-authenticated `DownloadUrlCache`, and upload journal are shared across
  them (`CloudDriveShared`); their mutexes are never held across network I/O,
  because blocking a vCPU while another photon thread on it waits for the lock
  would deadlock. Transports and API objects are per vCPU.
- **Hot-path latency optimizations.**
  - Missing leaf lookups do not invalidate cached parent directories or trigger
    root re-walks; short-lived negative entries (capped at 2s) and
    complete-directory snapshots (`sync_dir_children` and `mkdir`, bounded by
    `file_cache_ttl_sec`) collapse `LOOKUP` + `CREATE` + `FSYNC` probes in
    listed/created directories to **0 remote RTTs** (`< 1 ms`).
  - OneDrive requests `content.downloadUrl` in `$select` to pre-populate the
    shared `DownloadUrlCache`, and both OneDrive and Baidu `ranged_get` follow
    and cache the final storage 302 target (e.g. `*.sharepoint.com`,
    `nd4/nd7.baidupcs.com`, saving 250–2,000 ms per subsequent Range GET) while
    still never sending `Authorization` to CDN and falling back automatically on
    401/403/404/410 expiry. Baidu `download()` also performs per-item
    single-flight `dlink` coalescing on `DownloadUrlCache`, and `resolve_child()`
    warms all siblings returned by Baidu `list_children()` so subsequent
    `open()`/`stat()` calls take `< 1 ms`.
  - Small-to-medium files (`1 MiB < size <= prefetch_chunk_size`) fan out
    asynchronous parallel background Range GET streams (4 streams on OneDrive,
    2 on Google Drive, 1 on Baidu SVIP where single-stream 4 MiB is 2.4× faster
    than 4×1 MiB and avoids concurrent `d.pcs.baidu.com` 302 stampedes) while
    foreground `do_pread` fetches only the first `1 MiB` block, cutting TTFB
    and multiplying aggregate throughput.
  - OneDrive enforces optimistic concurrency server-side via atomic HTTP
    `If-Match` (`412 Precondition Failed` → `-ESTALE`, skipping the extra
    pre-upload `get_item()` RTT) and uses single-RTT simple `PUT /content` up
    to `4 MiB` (`4,194,304 B`) with automatic HTTP `413` fallback to
    `createUploadSession`.
  - Google Drive uses single-RTT `uploadType=multipart` (`upload_new`) and
    `uploadType=media` (`upload_replace`) for payloads `<= min(5 MiB,
    upload_chunk_size)`, keeping resumable chunked sessions for larger uploads
    and crash recovery.
  - Rate-limit/quota responses (HTTP 429, Google Drive 403
    `rateLimitExceeded`/`quotaExceeded`, Baidu `31034`) receive an extended
    backoff budget (`rate_limit_max_attempts = 9`, ~50s total with jitter)
    while generic 5xx failures stay bounded at 6 attempts.
  - **Extended POSIX & cloud-native interfaces (P0 + P1).**
    - Real storage quota via `statfs` / `df -h` (OneDrive `drive?$select=quota`,
      Google Drive `/about?fields=storageQuota`, Baidu `/api/quota`, 60s cache).
    - Remote timestamp preservation via `set_times` (`utimensat` / `cp -p` on
      OneDrive `fileSystemInfo.lastModifiedDateTime` and Google Drive
      `modifiedTime`; Baidu `local_mtime` on `precreate`/`create` with graceful
      `-ENOTSUP` ignore on standalone `utimensat`).
    - Zero-traffic server-side copy via `copy_object` + FUSE `copy_file_range`
      (OneDrive `POST /copy` + unauthenticated `monitorUrl` polling, Google
      Drive `POST /files/{id}/copy`, Baidu `filemanager?opera=copy`; partial
      ranges return `-EOPNOTSUPP` for clean kernel fallback).
    - End-to-end upload hash verification & same-content upload dedup skip:
      pure-C++ `QuickXorHash` on OneDrive and OpenSSL `MD5` on Google Drive /
      Baidu verify returned hashes and skip redundant overwrites (`0` bytes
      transferred when size and hash match).
    - Baidu upload & download acceleration: single-pass `content-md5` +
      `slice-md5` (first 256 KiB) rapid-upload fields, `locateupload` dynamic
      PCS server selection (5-min cache), 4-coroutine parallel `superfile2`
      slice uploads (`> 4 MiB`), and lazy sibling batch `filemetas` warm-up (up
      to 100 `fs_id`s per RPC on first cold download in a directory).
    - Native batch delete (`delete_objects_under_dir`): Baidu `filemanager`
      (100/call), OneDrive `POST /$batch` (20/call), Google Drive
      `POST /batch/drive/v3` `multipart/mixed` (100/call) with per-item retry
      fallback.
    - Cloud metadata `xattr` (`getxattr` / `listxattr` / `setxattr`): read-only
      `user.clouddrive.{provider,id,version,hash,sha1,sha256,crc32,resource_key,fs_id,journal_state,export_mime,shortcut_target_id,remote_drive_id,read_only,malware,btime,owner,permissions,labels,web_url}`
      plus writable `user.clouddrive.{description,starred,folder_color}` (routed
      via `set_xattr` to `update_metadata()`, e.g. Google Drive `PATCH /files/{id}`
      and OneDrive description update).
    - Deferred `futimens`/`utimensat` across dirty open handles: `OssFs::setattr()`
      records `pending_mtime_ms` on dirty `FileInode`s and persists
      `desired_mtime_sec` in `UploadJournal`, applying remote `set_times()`
      immediately after upload commit so `write() + futimens() + close()`
      preserves timestamps without extra pre-commit failures.
    - Opt-in Google Docs/Sheets/Slides/Drawings read-only export
      (`export_google_docs=true`, configurable `export_formats`,
      `exportSizeLimitExceeded` → `-EFBIG`, lazy size resolution + 60s
      `export_cache_`, writes return `-EROFS`) and transparent Google Drive
      Shortcuts (`expose_shortcuts=true`, plus relative-path `get_symlink`).
    - Client-side token-bucket TPS pacer (`tps_limit`/`tps_burst`), multi-IP
      RTT & failure-cooldown `EndpointSelector` in `cd_http.cpp`, and
      conditional GET (`If-None-Match` → `304 Not Modified`, with
      `follow_redirects=false` for Photon compatibility) for expired metadata
      revalidation.
  - **Enterprise, large-file, deep perf & production edge-case upgrades (P2 + Phase 2–4).**
    - *Baidu Netdisk*: `uinfo` VIP/SVIP dynamic slice sizing (`vip_type` 0/1/2 →
      4/16/32 MiB unless `upload_chunk_size` is explicitly set, or adaptive
      `4 MiB + 1 MiB` steps under `low_bandwidth_upload_mode`), upfront
      `2048`-slice `-EFBIG` guard (SVIP up to `64 GiB`), `locateupload`
      `servers[]` + `bak_servers[]` failover, mid-upload `uploadid` expiry
      (`31299` / message match) automatic full restart, submitted `local_mtime`
      preservation on `create`/`precreate`, `filemanager` `async=2` +
      `/share/taskquery` polling, 4-hour TTL for `raw:` `dlink`s, 4-coroutine
      parallel `HEAD` `dlink -> 302 CDN` warm-up (with `GET Range: bytes=0-0`
      fallback on 400/405/501), configurable `upload_concurrency` (`1–16`), and
      multi-slice (`> 4 MiB`) true full-file MD5 tracking (`local_content_md5`,
      persisted in `CDMC` v5).
    - *OneDrive / SharePoint*: `HTTP 423 Locked`, `HTTP 509` Bandwidth Limit,
      and transient `401 "Unable to initialize RPS"` retries (without burning
      token refresh), nested `error.innerError.code == "pathIsTooLong"` mapping
      to `-ENAMETOOLONG`, Business `POST /copy?@microsoft.graph.conflictBehavior=replace`
      + `Prefer: respond-async` (`#4590`), configurable `upload_cutoff` /
      `list_chunk` / `hash_type` / `custom_host`, `authorize --site_url` direct
      SharePoint site resolution, national cloud `region` presets,
      `site_id`/`user_id` drive resolution, `client_credentials` app-only OAuth2,
      scoped `/items/{root}/delta` with automatic `/root/delta` fallback,
      `expose_remote_items`, inline `fileSystemInfo.lastModifiedDateTime` in
      `createUploadSession`, `hard_delete`, `no_versions`, reversible
      `encode_filenames` codec, SharePoint 0-byte `POST /children` fallback,
      post-`mkdir` 404 short-backoff retry, and cold-mount `fast_list` `/delta`
      tree hydration.
    - *Google Drive*: 50-parent parallel BFS `fast_list` (up to 4 Photon
      coroutines) guarded by `fast_list_bug_fix` (Google `#149522397` empty-batch
      individual retry & grouping shrink to `1`), per-item dynamic `resourceKey`
      / `targetResourceKey` tracking across vCPUs, `teamDriveFileLimitExceeded`
      fast-fail (`-ENOSPC`), `incompleteSearch: true` cache-freeze protection,
      `copy_shortcut_content`, `skip_checksum_gphotos`, `auth_owner_only`,
      `use_created_date`, `use_shared_date`, `size_as_quota`, `list_chunk`,
      `sha1Checksum`/`sha256Checksum` xattrs, Shared Drives (`team_drive_id`),
      Service Account RS256 JWT + Domain-Wide Delegation, `acknowledge_abuse`,
      `stop_on_upload_limit` / `stop_on_download_limit`, `256 MiB` upload chunk
      ceiling, `capabilities(canEdit)` → `0444`/`0555`, and `shared_with_me` /
      `trashed_only` virtual roots.
    - *Core Engine*: zero-copy `FICLONE` / Linux `copy_file_range()` handoff in
      `UploadJournal`, progressive ~20% eviction in `IdPathCache` and
      `DownloadUrlCache`, small-file (`<= 4 MiB`) anti-starvation worker lane in
      `UploadJournal` async writeback, automatic system CA bundle probing +
      strict OpenSSL `SSL_set1_host()` / IP SAN hostname verification in patched
      Photon TLS, process-wide `SharedEndpointResolver` (deduplicating DNS and
      sharing IP RTT/cooldown scores across vCPUs), zlib HTTP `Accept-Encoding:
      gzip` decompression (with decompression-bomb cap) on metadata GETs,
      non-zero `truncate_object` (shrink and zero-extend), journal disk
      free-space watermark (`-ENOSPC`) and terminal entry cap pruning, and
      strict same-origin pagination / `locateupload` host allowlist guards.
- **Architecture-level opt-in accelerators.**
  - *Persistent local sparse-block disk read cache (`read_cache = true`)*:
    comparable to `rclone --vfs-cache-mode=full`. Caches downloaded blocks
    sparsely on disk (`<read_cache_dir>/<sha256>.sparse` + CRC32-verified
    `CDRC` v1 `.meta` bitmap, mode `0700`/`0600`) keyed by
    `provider|effective_id|version`. Random/partial reads fill only touched
    aligned blocks (`read_cache_block_size`, default `1 MiB`), remote writes /
    renames / deletes / delta updates auto-invalidate stale keys, LRU eviction
    enforces `read_cache_max_bytes` (default `2 GiB`), and cached blocks survive
    process restarts and remounts (turning 1–14.5 s cloud cold reads into ~4.6 ms
    local hits).
  - *Background delta change polling (`change_poll_interval_sec > 0`)*: polls
    OneDrive `/root/delta` (`@odata.deltaLink`, with `410 resyncRequired` reset)
    and Google Drive `changes.list` (`startPageToken` → `newStartPageToken`) via
    `OssFs::run_health_check()`, updating/invalidating `IdPathCache` by item ID
    reverse index, evicting `DownloadUrlCache` and `SparseReadCache`, and
    invalidating affected FUSE inodes/dentries. Automatically relaxes default
    `file_cache_ttl_sec` to 300 s and enables cached `list_dir` serving from
    complete-directory snapshots.
  - *Opt-in async writeback (`async_writeback = true`)*: durably persists dirty
    payloads to `UploadJournal` (`0600` + `fsync` + SHA-256) in `~15–25 ms`,
    returns immediately to FUSE, serves 100% POSIX read-your-own-writes
    (`stat`, `head_object`, `list_dir`, `pread`) directly from pending journal
    files, supports optional debounce coalescing (`async_writeback_delay_sec`)
    so rapid repeated overwrites collapse into a single remote upload (promoted
    immediately on clean unmount), uploads concurrently across
    `async_writeback_concurrency` Photon worker threads (serialized per path,
    parallel across files), and drains gracefully on clean unmount.
  - *Persistent local metadata index (`persist_meta_cache = true`)*: atomically
    persists `IdPathCache` entries, `complete_dirs_`, and the delta change token
    to a zero-dependency binary snapshot with IEEE CRC32 (`0600`). On cold
    restart, loads the tree in milliseconds and (when paired with
    `change_poll_interval_sec > 0`) catches up all offline cloud changes in one
    incremental delta RTT.
  - *Sequential new large-file zero-disk streaming upload (`streaming_upload = true`)*:
    optional streaming chunked upload fast path inside `OssRandomWriter` for
    newly created (`O_CREAT`) or truncated (`O_TRUNC`) sequential writes.
    Bypasses local `temp_dir` staging (0 bytes written to disk) by buffering at
    most one chunk in RAM (`streaming_upload_chunk_size`, `0` = provider auto):
    small files (`<= 1 chunk`) upload directly from memory in 1 RTT; large
    files stream chunks directly to remote sessions:
    - **Google Drive**: true unknown-length streaming (`POST uploadType=resumable`
      without `X-Upload-Content-Length`, intermediate `Content-Range: bytes
      start-end/*` → `308`, final `bytes start-end/total` → `200` + incremental
      MD5 check, `DELETE session_url` on abort).
    - **Baidu Netdisk**: true unknown-length streaming (`precreate` with
      `size=0` and up to `1024` placeholder slots → `locateupload` → sequential
      `superfile2` slices with per-slice MD5 verification → final `create` with
      exact total size and real `block_list` MD5s).
    - **OneDrive**: true zero-disk streaming when total size is pre-allocated
      via `ftruncate(fd, N)` before sequential writes (`Content-Range: bytes
      start-end/N` + incremental `QuickXorHash` check + `DELETE uploadUrl` on
      abort; early close zero-fills the remaining tail); unknown-length writes
      fall back seamlessly to local `OssRandomWriter` staging because Microsoft
      Graph rejects `Content-Range: bytes start-end/*` with HTTP 400.
    Random seeks before chunk 1 materialize transparently into `staging_fd`;
    non-sequential writes or `truncate` after chunk 1 has streamed remotely
    return `-ESPIPE` and abort the remote session cleanly (preventing partial
    commit on `close()`).
  - *Optional `libcurl` HTTP/2 & HTTP/3 transport (`http_transport = "curl"` /
    `enable_http2 = true` / `enable_http3 = true`)*: drives each per-vCPU
    `CURLM` (`CURLPIPE_MULTIPLEX`, `CURL_HTTP_VERSION_2TLS` / `CURL_HTTP_VERSION_3`)
    on a native level-triggered `epoll` `ShardRunner` (running inline on the
    Photon vCPU via `photon::wait_for_fd_readable(epoll_fd)` when
    `curl_multi_shards = 1` for zero cross-thread hops and zero `ONE_SHOT`
    `epoll_ctl` re-arming, or scaling across `2..16` dedicated OS shard threads
    when `curl_multi_shards > 1`), with shared DNS/TLS session cache (`CURLSH`),
    `CURLOPT_TCP_NODELAY`, optional `SO_RCVBUF`/`SO_SNDBUF`, strict TLS
    verification, automatic CA bundle probing, `Accept-Encoding: gzip`
    inflation with decompression-bomb protection (`-EFBIG`), and cross-origin
    redirect `Authorization` stripping. Default remains `"photon"` (HTTP/1.1).
  - *High-Speed Intranet P0/P1/P2 Transport Optimizations*:
    - **Zero-extra-copy I/O & buffer pooling (`PhotonHttpTransport`)**:
      direct reads into caller `IovecSink` (`next_writable_span()` with O(1)
      cursor), `writev()` uploads from `IovecUploadSource`, and a coroutine-safe
      reusable `IoBufferPool` (`http_io_buffer_size`, default `256 KiB`, range
      `64 KiB..4 MiB`) avoiding per-request 128 KiB glibc `mmap`/`munmap`
      churn. Photon HTTPS uses `TLSVersion::SSL23` (TLS 1.2 min, negotiating
      TLS 1.3) with a 256-entry client-side `SSL_SESSION*` ticket resumption
      cache (`tls_session_cache = true`).
    - **Multi-NIC striping & intranet preset**: `--bind_ips` / JSON `bind_ips`
      (comma-separated local IPv4/IPv6 addresses) distributes outbound sockets
      via `Client::set_bind_ips()` (Photon) and round-robin `CURLOPT_INTERFACE`
      (libcurl). Setting `network_profile = "intranet"` raises defaults for
      10GbE–100GbE LAN/VPC links (`http_io_buffer_size = 512 KiB`,
      `http_max_host_connections = 64`, `http_max_cached_connections = 256`,
      `parallel_download_concurrency = 16` up to `32`,
      `parallel_download_chunk_size = 16 MiB` up to `64 MiB`, and
      `http_bulk_use_http1 = true` so bulk streams fan out across multiple TCP
      flows & NIC RSS queues while small metadata stays HTTP/2 multiplexed).
    - **Linux kTLS & kernel zero-copy `sendfile`/`splice`**: opt-in
      `enable_ktls = true` probes kernel `TCP_ULP "tls"` and enables OpenSSL
      3.x `SSL_OP_ENABLE_KTLS` (or GnuTLS kTLS priority config; build with
      `-DOSSFS_USE_SYSTEM_OPENSSL=ON` to link system OpenSSL 3.x). On plaintext
      `http://` transfers `>= 256 KiB` (`enable_zero_copy = true`),
      `PhotonHttpTransport` uses cooperative `sock->sendfile()` for
      `FdUploadSource` uploads and a coroutine-safe 1 MiB `PipePool` +
      `splice(sock_fd -> pipe -> cache_fd)` for `FdSink` (`SparseReadCache`)
      downloads with automatic buffered fallback on non-splice filesystems.
      Pair with `scripts/tune_intranet_net.sh --check | --apply` to audit and
      tune Linux TCP windows, BBR/DCTCP, MTU, and backlog.
- **Writes are staged locally and journaled.** Every writable open uses
  random-write mode (`temp_dir`), with `ignore_fsync=false` so `fsync` success
  means remote commit confirmation. Before uploading, `UploadJournal` writes a
  durable `<entry_id>.data` snapshot + SHA-256 and atomic `<entry_id>.json`
  metadata (`0600`) under `journal_dir` (`0700`), and checkpoints resumable
  session state (`session_url` / `uploadid`, `committed_offset`,
  `uploaded_parts`) after session creation and every chunk/slice. Multipart and
  append APIs return `-ENOTSUP`.
- **Crash recovery & conflict preservation.** On remount (`OssFs::init()`) and
  periodic health checks (`OssFs::run_health_check()`), when `recover_on_mount`
  is true, `CloudDriveStore::recover_pending_uploads()` automatically resumes
  interrupted uploads from their saved resumable sessions (Google Drive `308`/
  `200` probe, OneDrive `GET uploadUrl` `nextExpectedRanges`, Baidu Netdisk
  `uploadid` + remaining `partseq` slices) with expired-session fallback and
  duplicate-name avoidance. The previously seen version is passed as
  `expected_etag` (and persisted in the journal); if the remote changed or was
  deleted meanwhile (live or across a restart), live `fsync` returns `-ESTALE`,
  remote data is never silently overwritten, and local dirty bytes are
  preserved on disk as a deduplicated `conflict` journal entry.
- **Directory rename is native** (`rename_dir` → one move request) instead of
  ossfs's copy-and-delete of every descendant.
- **Google Drive duplicate names.** Same-named siblings are all shown as
  `stem~<first 12 chars of ID>.ext` (full ID on clash). The suffix comes from
  the immutable ID, so names survive refreshes and remounts. The plain name
  of a duplicated item is not resolvable.
- **OneDrive is case-insensitive.** A lookup returning a different case is
  treated as not found, consistent with listings.
- **No bearer token leaks.** OneDrive download redirects are followed by hand
  and upload-session URLs are called without `Authorization`; pre-authenticated
  URLs are stripped from logs.
- Google Docs/Sheets/shortcuts are hidden by default unless opted in via
  `export_google_docs` / `expose_shortcuts`; OneDrive shared `remoteItem`
  entries are hidden unless `expose_remote_items` is enabled; OneNote packages
  remain hidden.

### HTTP/3 QUIC `ERR_DRAINING` & Stale-Connection Zero-Duplicate Retry

Under sustained HTTP/3 (QUIC) upload traffic to Google Drive, Google's edge
(GFE) periodically closes long-lived QUIC connections (~240 s lifetime or ~30 s
idle) via `CONNECTION_CLOSE`, placing `ngtcp2` in RFC 9000 `DRAINING` state.
Subsequent multiplexed requests reusing that pooled connection fail locally in
`ngtcp2_conn_writev_stream` with `ERR_DRAINING` (`CURLE_SEND_ERROR` →
`-ECONNRESET` / `-104`). Because Google Drive permits duplicate same-named
siblings (`provider_allows_dups`), blindly retrying non-idempotent `POST`
uploads in `OssRandomWriter::flush_no_multipart` would risk duplicate files if
a reset occurred after remote commit.

Instead, ossfs2 enforces a four-layer zero-duplicate architecture across
`cd_http.h`, `cd_curl_http.cpp`, `cd_api.cpp`, `cd_gdrive.cpp`, and
`cd_gdrive_extra.cpp`:

1. **Proactive QUIC connection hygiene (`CurlHttpTransport::build_easy`)**:
   wires `connection_idle_expiration_us` into `CURLOPT_MAXAGE_CONN`, caps HTTP/3
   idle age at `25 s` (below typical `30 s` QUIC idle timeouts), and sets
   `CURLOPT_MAXLIFETIME_CONN = 180 s` (below GFE's ~240 s drain window) so
   `libcurl` gracefully stops attaching new streams to aging QUIC connections
   while allowing in-flight streams to complete cleanly.
2. **Stale reused-connection classification, fresh-connect retry, & anti-rewind
   guard (`cd_http.h`, `cd_curl_http.cpp`)**:
   - Captures `CURLINFO_NUM_CONNECTS`, `CURLINFO_REQUEST_SIZE`,
     `CURLINFO_SIZE_UPLOAD_T`, and `CURLINFO_SIZE_DOWNLOAD_T` on `CURLMSG_DONE`
     in both `ShardRunner` and fallback paths into `TransportErrorDisposition`.
   - Idempotent requests (`GET`/`HEAD`/`PUT`/`PATCH`/`DELETE` and `POST` with
     `idempotent_post=true`) hitting a reset/draining reused connection before
     any HTTP response (`is_retryable_stale_reused_conn_error`) immediately
     retry once with `CURLOPT_FRESH_CONNECT = 1` (zero backoff sleep; tracked
     via `HttpTransportStats::stale_conn_retries` and metric
     `cd_http_stale_conn_retry`).
   - Non-idempotent `POST` requests retry directly in the transport **only**
     when `is_unambiguous_pre_send_stale_conn_error` proves zero remote commit
     (reused connection, `http_status == 0`, `download_bytes_recv == 0`, and
     either zero request/body bytes sent or `ngtcp2_conn_writev_stream`
     `ERR_DRAINING`/`ERR_CLOSING`/`ERR_IDLE_CLOSE` before the full body was
     read).
   - `curl_seek_cb` refuses `libcurl`'s internal stream rewind
     (`CURL_SEEKFUNC_CANTSEEK`, mapped from `CURLE_SEND_FAIL_REWIND` to
     `-ECONNRESET`) on non-idempotent `POST` once `body_read_pos > 0`, closing
     a subtle `libcurl` hazard where an HTTP/1.1 connection reset after body
     transmission could otherwise silently duplicate a committed `POST`.
3. **API-layer pre-send retry & idempotent Google Drive `POST` flags
   (`cd_api.cpp`, `cd_gdrive.cpp`, `cd_gdrive_extra.cpp`)**:
   - `CloudApiBase::execute` treats `HttpResponse::transport_pre_send_error`
     symmetrically with HTTP `429` rate-limit rejections (zero server-side
     effect proven), allowing safe retry while preserving H20 non-duplication on
     ambiguous `POST` resets.
   - Marks inherently idempotent Google Drive `POST` endpoints with
     `idempotent_post = true`: `revalidate_batch`, `resolve_shortcuts_batch`,
     `remove_batch`, and resumable session initiation (`POST ?uploadType=resumable`).
4. **Google Drive `multipart_upload` remote disambiguation & `use_generate_ids`
   (`cd_gdrive.cpp`)**:
   - When `use_generate_ids` is enabled (recommended for personal My Drive and
     `appDataFolder`; not supported on Google Shared Drives), `acquire_generated_id()`
     pre-fetches 1,000 IDs per `files.generateIds` RPC, embeds `"id"` in
     `multipart_upload` / resumable uploads, sets `idempotent_post = true`, and
     recovers already-committed uploads on `409 Conflict` (`-EEXIST`) via
     `get_item(gen_id)` with zero duplicates and zero extra directory queries.
   - When `use_generate_ids` is disabled and `multipart_upload` encounters an
     ambiguous transient network error (`-ECONNRESET`, `-EPIPE`, `-ECONNABORTED`,
     `-ETIMEDOUT`, `-ECONNREFUSED`), `GoogleDriveApi::upload_new` queries
     `find_children()` before retrying (up to 2 attempts): retries only if the
     file is confirmed absent; adopts the committed object directly if one file
     matches exact size and MD5/SHA1/SHA256; or replaces in-place via idempotent
     `PATCH` (`upload_replace`) if partial/mismatched.

### FUSE Remote-Change Invalidation & `READDIRPLUS` Mode Safety

- **No `S_DEAD` (`IS_DEADDIR`) directory bricking on remote change eviction
  (`src/fs/fs_maintenance.cpp`)**: `invalidate_cloud_drive_paths()` emits
  `FUSE_NOTIFY_INVAL_ENTRY` (`inval_entry`) instead of `FUSE_NOTIFY_DELETE`
  (`notify_kernel_delete`) when evicting cached paths from `IdPathCache`.
  `FUSE_NOTIFY_DELETE` unconditionally marks a live directory inode `S_DEAD` in
  the Linux VFS dcache, causing subsequent `mkdir`/`create` inside existing
  directories to fail with `-ENOENT` until unmount.
- **Preserve POSIX mode bits during `READDIRPLUS` (`src/fs/fs_internal.cpp`)**:
  `construct_inodes_if_needed()` initializes directory/file permissions from
  `options_.dir_mode` / `options_.file_mode` rather than leaving `st_mode`
  permission bits zeroed (`0000` / `d---------`) when CloudDrive entries are
  hydrated through `READDIRPLUS`.

## Tests

`test/test_clouddrive.cpp` (`--gtest_filter='CloudDrive*'`): unit tests
(utilities, ID cache, config/OAuth, `UploadJournal`), fake transport tests per
provider (chunk recovery, redirect/token safety, resumable checkpoint resume
and expired-session fallback), and end-to-end tests that run the real `OssFs`
layer against a local photon mock server (duplicate names, range reads, remote
moves, 4 KiB overwrite, editor temp-file replace, upload failure and retry,
live and cross-restart concurrent-modification conflict preservation, and full
multi-chunk crash/restart resumable upload recovery for Google Drive, OneDrive,
and Baidu Netdisk). The test binary needs a flagfile with dummy
`--oss_endpoint` / `--oss_bucket` values.

## Not done yet

- Real-service verification completed for OneDrive Personal (T1–T11 including
  live `SIGKILL` crash/restart resumable upload and cross-restart `cTag`
  conflict preservation), Google Drive, and Baidu Netdisk SVIP (`ossfs2
  authorize baidu --device_code`, full 4K–1M cold/random read & write
  benchmarks, Baidu optimization re-benchmarks, live 3-cloud verification of
  delta change polling, async writeback 4K–1M + RYOW + unmount drain,
  persistent metadata cache cold-restart tree walks, plus live 3-cloud P0+P1
  verification of `statfs`, `set_times`, zero-traffic `copy_file_range`,
  `QuickXorHash`/MD5 dedup skip, read-only cloud `xattr`, Baidu `locateupload`
  + parallel `superfile2` + rapid-upload fields, TPS pacer, and conditional GET
  `304`, as well as P2/Phase 2–4 live verification of auto-CA detection, Baidu
  SVIP `uinfo` 32 MiB slice + >4 MiB `local_content_md5` dedup + 4-coroutine
  parallel `dlink -> 302` warm-up + `/share/taskquery` async delete, OneDrive
  `encode_filenames` + `fast_list` + `hard_delete`, and Google Drive 64 MiB
  chunk + `fast_list` + `trashed_only` `-EROFS`, plus Batch 1 + Batch 2 live
  3-cloud verification with strict `tls_verify=true` (`SSL_set1_host` +
  `Accept-Encoding: gzip` active and `$SSL_CERT_FILE` unset): Baidu `fast_list`
  (`1.83 ms` cold 4-dir `listdir`) + non-zero `truncate` + `SparseReadCache`
  (`14,488.5 ms` → `4.64 ms`, `3,124×`), OneDrive `async_writeback_delay_sec=3`
  debounce (5 rapid writes → 1 remote commit) + `SparseReadCache` (`3,581.6 ms`
  → `4.62 ms`, `775×`) + `shared_with_me`, and Google Drive native `put_symlink`
  shortcut creation/read/xattr/unlink (`--enable_symlink=true`) + non-zero
  `truncate` + `SparseReadCache` (`1,002.7 ms` → `4.86 ms`, `206.5×`), plus
  live 3-cloud A/B verification of adaptive doubling prefetch (`2 MiB` Wave-1
  short-read low amplification + `2→4→5→4 MiB` 16 MiB SHA-256 verified streams:
  Google Drive `4.87 MiB/s`, Baidu SVIP `7.18 MiB/s`, OneDrive `2.10 MiB/s`)
  and 16-file expired `stat` batch metadata refresh (Google Drive `/batch/drive/v3`
  `4,953.9 ms → 172.4 ms` `28.74×`, OneDrive `/$batch` `18,864.8 ms → 1,349.6 ms`
  `13.98×`, Baidu `filemetas` `9,372.8 ms → 562.7 ms` `16.66×`, each in `1` batch
  RPC), plus live 3-cloud verification of zero-disk sequential streaming upload
  (`streaming_upload=true`: Google Drive 16 MiB `0 B` staging / `fsync+close`
  `2,128.6 → 1,188.2 ms` `−44.2%`, Baidu SVIP 16 MiB `0 B` staging / `fsync+close`
  `4,897.0 → 1,541.5 ms` `−68.5%`, OneDrive Personal `ftruncate` pre-allocated
  16 MiB `0 B` staging / `fsync+close` `6,536.5 → 786.8 ms` `−88.0%` and
  unknown-size 10 MiB graceful staging fallback, all cold-remount SHA-256
  verified) and optional `libcurl` HTTP/2 multiplexing (`enable_http2=true`:
  real TLS ALPN HTTP/2 negotiated on all 3 clouds with `$SSL_CERT_FILE` unset,
  12-file concurrent cold `stat+read` speedup `2.11×` on Baidu SVIP
  `12,923.5 → 6,133.9 ms` and `1.14×` on Google Drive `2,034.2 → 1,792.0 ms`,
  plus `+9.6%` / `+10.6%` faster 16 MiB cold reads on Google Drive / OneDrive)),
  plus live verification of `ossfs2 authorize onedrive --discover_only`
  (enumerating 5 deduplicated drives with primary `OneDrive` promoted to `[1]`,
  graceful MSA `/sites` skip, mode `0600` output), upfront SharePoint 400-char
  `-ENAMETOOLONG` guard (`0.65 ms`, 0 RPCs), and live `ossfs2 stats set -f all`
  / `stats show` backend metrics (`cd_api_request`, `cd_onedrive_api`,
  `cd_http2_request`, `cd_id_cache_*`, `cd_journal_*`, `oss_read`/`oss_write_from_disk`),
  plus live 3-cloud verification of Batch 1 + Batch 2 production edge fixes &
  protocol options (`$SSL_CERT_FILE` unset, `tls_verify=true`): OneDrive
  Personal `upload_cutoff=0` session upload + `POST /copy?@microsoft.graph.conflictBehavior=replace`
  overwrite + `SparseReadCache` async `read_cache_read_ahead` (`0.8 ms` hit on
  pre-warmed `512 KiB` sequential tail), Google Drive 50-parent parallel BFS
  `fast_list` (`7 dirs, 11 entries`) + `auth_owner_only` + `list_chunk=100` +
  verified real `user.clouddrive.sha1`/`sha256` xattrs + `copy_shortcut_content`,
  and Baidu Netdisk SVIP `low_bandwidth_upload_mode` 6 MiB upload + `local_mtime`
  preservation (`0.14 s` drift) + 4-coroutine `HEAD` 302 warm-up (`5/5 ok, 0 fail`),
  plus Category 3 live 3-cloud verification (`$SSL_CERT_FILE` unset,
  `tls_verify=true`): Google Drive `upload_cutoff=0` resumable upload +
  `metadata_owner`/`permissions`/`labels` & `web_url` xattrs + `ossfs2 link`
  public share link CLI, OneDrive Personal `webUrl` + `ossfs2 link` (`POST
  /createLink`) + lazy `user.clouddrive.permissions` xattr, and Baidu Netdisk
  SVIP `use_dynamic_upload_api=false` (0 `locateupload` RPCs) +
  `upload_slice_timeout_sec=60` 5 MiB direct upload (`4.97 s`, SHA-256
  verified), plus live 3-cloud verification of Batch 1 + Batch 2 + Batch 3
  (P0/P1/P2 open-source audit implementation, `$SSL_CERT_FILE` unset,
  `tls_verify=true`): Google Drive (`admin cd-status`/`cd-forget`,
  `ignore_patterns="*.tmp"` `-EACCES`, deferred `futimens` before `close`
  preserved after `cd-forget`, live writable
  `setxattr("user.clouddrive.description")` round-trip, virtual `/lost+found`,
  `SIGHUP` cache forget, SHA-256 readback), OneDrive Personal (`admin
  cd-status`/`cd-forget`/`cd-read-cache-purge`, `od_defer_commit` with automatic
  Personal fallback + SHA-256 readback, `user.clouddrive.btime` xattr,
  `SIGHUP`), and Baidu Netdisk SVIP (`ossfs2 authorize baidu --discover_only`,
  `admin cd-status`/`cd-forget`, `statfs` `12399.0 GB`, reversible
  `encode_filenames` `p2_col:on.bin` upload + `cd-forget` + SHA-256 readback),
  plus live verification of `ossfs2 versions --json` & `admin cd-versions`
  (2 real historical versions on OneDrive Personal), Japanese NFD→NFC dakuten
  round-trip (`test_が.txt` → `test_が.txt`), `cd-status` Socket.IO push
  fields, and Google Drive live `admin cd-untrash` & `ossfs2 trash --untrash`
  round-trips, plus Round-2 P0/P1/P2 live 3-cloud verification (`$SSL_CERT_FILE`
  unset, `tls_verify=true`, `--enable_ipv6=false`, HTTP/2 active): Google Drive
  (`fast_list_flat=true`, `user.clouddrive.prop.*` set/get/`removexattr` JSON
  `null` delete, `mv_keep_target=true` preserving File ID across atomic rename,
  `SparseReadCache` + `FUSE_BUF_IS_FD` splice read, Prometheus `/metrics`
  exporting `ossfs2_cd_*`, live `cd-refresh` recursive warm-up, plus a separate
  live `crypt_password` transparent client-side encryption upload/unaligned-CTR
  read/rename round-trip), OneDrive Personal (`filter_personal_vault=true`,
  HTTP/2, splice read, `/metrics`, `cd-refresh`), and Baidu Netdisk SVIP
  (`streaming_upload=true`, HTTP/2, splice read, `/metrics`, `cd-refresh`),
  plus live verification of **HTTP/3 (QUIC)** (out-of-the-box default build via
  `-DOSSFS_CURL_PREFIX=/opt/curl-h3` with production `libcurl 8.24.0` +
  `ngtcp2 1.26.0` + `nghttp3 1.19.0` + `GnuTLS 3.7.9` embedded in `RUNPATH`,
  after fixing `PhotonRunner::run_loop()` `timer_cb(0)` QUIC socket-starvation
  livelock, `ONE_SHOT` `EPOLL_CTL_DEL`, `CURLE_HTTP3` retry mapping, and
  upgrading past `curl 7.88.1`'s experimental `cf_ngtcp2_send` upload spin bug:
  OneDrive CDN direct 16 MiB **+26.1%** `6.33 vs 5.02 MB/s` & 4×4 MiB parallel
  **+20.1%** `6.46 vs 5.38 MB/s`, FUSE 16 MiB avg **+25.2%** `3.97 vs 3.17 MB/s`;
  Google Drive 100% QUIC cold handshake **−16% to −29%**, FUSE 16 MiB TTFB
  **−15.9%** `839.8 vs 998.4 ms` & 4 MiB upload **+18.3%** `2.98 vs 2.52 MB/s`
  with single-stream bulk parity `~23 MB/s`; Baidu `<0.9 s` graceful HTTP/2
  fallback; `cd_http3_request` metric) and **Baidu Netdisk Cookie mode** (paired OAuth+Cookie `cd-category-list`, `cd-search`,
  `cd-cloud-dl list`, `ossfs2 link` + `--revoke`, `trashed_only` + `cd-untrash`;
  standalone Cookie-only zero-OAuth list, `/api/categorylist`, `mkdir`, upload,
  `rename`, cold `locatedownload` CDN SHA-256 readback, recursive delete),
  alongside **237/237** full offline unit & accelerated soak tests (`130`
  CloudDrive + `107` non-CloudDrive core OSSFS suites, `0` failures / `0` skips)
  and **231/231** ASan + LSan (`detect_leaks=1`) + UBSan (`halt_on_error=1`)
  clean pass with `0` memory errors, `0` leaks, and `0` UB, plus P0/P1/P2 FUSE
  layer optimizations: P0 (`--fuse_clone_fd=true` per-worker
  `FUSE_DEV_IOC_CLONE` channels via `fuse_session_loop_mt` cutting idle threads
  `83→21` and RSS `−29%`, mapping positive signal returns `mt_res > 0` to clean
  `rc=0` on `SIGTERM`/`SIGINT`, `--fuse_splice_write=true` with `16 KiB`
  adaptive threshold lifting `SparseReadCache` 1 MiB hot reads
  `781.5 → 2,217.6 MB/s` (`+183.8%`, peak `2,595.7 MB/s`) and 8-thread 64 KiB
  reads `+34.6%` without 4 KiB `pipe2` regression, `--fuse_explicit_inval_data`
  properly clearing `FUSE_CAP_AUTO_INVAL_DATA` when `change_poll_interval_sec > 0`,
  `FUSE_CAP_ASYNC_DIO`, `FOPEN_PARALLEL_DIRECT_WRITES`, tunable
  `max_background=256`/`congestion_threshold`/`max_readahead`/`max_write`, and
  thread-local `readdir`/`xattr` buffers — verified end-to-end under ASan +
  UBSan local-mock FUSE mounts), P1 **Linux 6.9+ Kernel `FUSE_PASSTHROUGH`**
  (`--fuse_passthrough=true` + optional `-DOSSFS_LIBFUSE_PREFIX=/opt/libfuse-3.18`
  with `libfuse 3.18.3` + `FusePassthroughTracker` enforcing shared per-inode
  `backing_id`, non-passthrough mutual exclusion, version invalidation, and
  `FUSE_BACKING_STACKED_OVER`: verified live on `Linux 6.12.118` `proto=7.41` &
  `Linux 7.3.5` `proto=7.46` reaching `10,570 MB/s` avg / `12,594 MB/s` peak
  1 MiB reads, `117.8k–131.0k IOPS` 8-thread 64 KiB, and `125.7k–135.5k IOPS`
  8-thread 4 KiB), and P2 **`FUSE_CAP_DIRECT_IO_ALLOW_MMAP`** (Linux 6.2+,
  live-verified fixing `MAP_SHARED` `mmap()` `-ENODEV` under `--direct_io=true`),
  **`FUSE_IO_URING`** (Linux 6.14+ / `libfuse 3.18.3` `HAVE_URING` + `SQE128`
  via `--fuse_io_uring={off|auto|on}` & `--fuse_io_uring_q_depth=16`,
  auto-probing `/sys/module/fuse/parameters/enable_uring`: verified live on
  `Linux 7.3.5` `proto=7.46` after eliminating cross-thread Photon executor
  hops on local `try_get_read_cache_fd`/`try_open_passthrough_backing_fd`/cached
  `xattr` fast paths — unlocking `libfuse 3.18.3` CQE batching and outperforming
  P0 `clone_fd` by **+57.1%** 8-thread 4 KiB IOPS `35.9k → 56.4k` with **−69.6%**
  P99 latency `1,075 → 327 µs`, **+45.2%** 8-thread 64 KiB IOPS `27.8k → 40.4k`
  with **−74.4%** P99 `1,497 → 384 µs`, **+22.6%** 8-thread `getxattr` IOPS
  `50.1k → 61.4k`, **+39.6%** 8-thread RAM 4 KiB IOPS `46.2k → 64.6k`, and
  **−38.9%** loaded thread count `36 → 22`, with `q_depth=16` hitting peak
  `72.3k IOPS` / `243 µs` P99 and passing 16-thread mixed passthrough + write +
  `SIGHUP` + `SIGTERM` stress with `rc=0`), **asynchronous `FUSE_IO_URING`
  slow-path offload & zero-copy ring-buffer reads**
  (`--fuse_io_uring_async_workers={-1|0|1..256}` backed by
  `FuseUringAsyncPool` offloading cache-miss `read`, zero-copy `write_buf`,
  `flush`, and `fsync` off per-CPU ring threads, direct `pread()` into
  `fuse_req_get_payload()` lifting `SparseReadCache` 1 MiB io_uring reads
  `1,521 → 2,768.9 MB/s` avg / `3,115.1 MB/s` peak `+82.0%`, eliminating 2-vCPU
  slow-cloud-RPC HOL stalls `5.41×` on 16-thread cold reads, `2.46×` on
  8-thread slow `flush`, and `1,318×` `getxattr` / `1,903×` hot 4 KiB IOPS
  during slow-RPC saturation — beating P0 `clone_fd` by `+45.1%`..`+71.9%` IOPS
  and `−40.0%`..`−54.2%` P99 — paired with a zero-UAF signal-drain coordinator
  and `ScopedFuseCallbackGuard` deferring `pthread_cancel` across C++ FUSE
  callbacks to eliminate upstream `libfuse 3.18` `fuse_uring_thread` shutdown
  `SIGABRT`, verified across 3/3 in-flight `SIGTERM` drain iterations with
  `rc=0`, plus full-path `OssFs::read_into()` zero-copy cold/RAM reads directly
  into `ring_ent->op_payload` and upstream `libfuse 3.18.3` SQ submission lock
  patch `patches/libfuse-3.18.3-uring-sq-lock.patch` eliminating concurrent
  `io_uring_submit_and_wait()` `commit_id not found` races under high-rate
  async replies with `DMESG_COMMIT_ID_ERRS_DELTA=0`), **workload profiles,
  3FS-style `periodic_sync`, and `SCM_RIGHTS` Smooth Upgrade**
  (`--profile={general|ai-training|checkpoint|streaming|low-mem}` respecting
  explicit CLI overrides — verified on Linux 7.3.5 FUSE Large Folios at
  `10,330 MB/s` avg / `12,847 MB/s` peak Page Cache reads and `11,362–13,688
  MB/s` avg / `14,730–16,176 MB/s` peak `FUSE_PASSTHROUGH` reads;
  `--periodic_sync_interval_sec` non-blocking background flush of dirty open
  write handles verified flushing 64 KiB in `~901 ms` while keeping the open
  fd writable for continued SHA-256-verified writes; and `ossfs2 upgrade`
  passing live `/dev/fuse` fd via `SCM_RIGHTS` + quiescent inode/handle
  snapshot + legacy `fh` remap + synthetic `FUSE_INIT` replay verified live
  with zero `ENOTCONN` across pre-upgrade open 16 MiB file fds, open dirfds,
  and post-upgrade writes in `~1.1 s`), and **zero-copy
  `FUSE_CAP_SPLICE_READ` write staging** (`fuse_bufvec_to_fd()` eliminating
  per-write `1 MiB` heap allocations and splicing pipe buffers straight into
  `staging_fd`: `508–538 MB/s` 1 MiB writes with `--writeback_cache=false`, plus
  `2.78×` 512 B / `1.74×` 4 KiB small-write coalescing when
  `--writeback_cache=true`), **older-kernel DAOS `libioil`-style `LD_PRELOAD`
  read bypass (`libossfs2_bypass.so`)** (34 KB pure C11 shared library with zero
  `libstdc++` dependency, installed to `/usr/local/lib64/ossfs2/libossfs2_bypass.so`
  and activated via `LD_PRELOAD=... OSSFS2_BYPASS_MOUNT=/mnt/drive[:...]`,
  supporting `OSSFS2_BYPASS_DISABLE=1` and `OSSFS2_BYPASS_LOG=1`; intercepts
  pure read-only `open`/`open64`/`openat`/`openat64`/`__open*_2`/`fopen`/`fopen64`
  and queries the hidden coherent xattr `user.clouddrive.local_cache_path` —
  never exposed in `listxattr` and automatically rejected for dirty, open-write,
  unlinked-hidden, or journal-pending files — opening the immutable
  content-addressed `SparseReadCache` `.sparse` file directly so Linux
  3.10/4.19/5.4/5.15 hosts without `FUSE_PASSTHROUGH`/`FUSE_IO_URING` gain
  native Page Cache reads: verified on simulated old-kernel `/dev/fuse` at
  `10.74×` 8-thread 64 KiB parallel read `2,462 → 26,443 MB/s`, `32.88×`
  8-thread 4 KiB random IOPS `49.7k → 1,635k IOPS` with `824×` lower P99
  `1,153.6 → 1.4 µs`, `2.60×` `open+4K+close` `7.2k → 18.7k ops/s` (`53.6 µs`),
  and `7.80×` `mmap()` `1,141 → 8,900 MB/s`, matching/exceeding Linux 6.9+
  `FUSE_PASSTHROUGH`), **`libfuse 3.19.0-rc0` & Linux 7.3+ `FUSE_IO_URING`
  Buffer Pools / Conn Flags & Smooth Upgrade dir-handle hardening**
  (`--fuse_io_uring_bufpool={auto|on|off}` negotiating `FUSE_CAP_IO_URING_BUFPOOL`
  + `FUSE_IO_URING_CMD_ADD_BUFPOOL` + `IORING_REGISTER_BUFFERS` fixed buffers on
  Linux 7.3.5, automatic `FUSE_CONN_FLAG_SINGLE_ISSUER` when
  `--fuse_io_uring_async_workers=0` lifting 8T `getxattr` to `82,114 IOPS` and
  cutting 1024×4 KiB write latency by `44.0%`, `--fuse_no_interrupt` setting
  `FUSE_CONN_FLAG_NO_INTERRUPT` — enabled by default in `--profile=ai-training` —
  lifting `/dev/fuse` 8T 4 KiB / 64 KiB / `getxattr` by `+19.3% / +25.9% / +12.3%`,
  upstream Issue #1443 SQ-lock fix & `eventfd` drain documented in
  `patches/README.md`, `open_dir_handles` snapshot/remapping eliminating
  post-upgrade `FUSE_RELEASEDIR` stale-pointer `SIGSEGV` with
  `DMESG_SEGFAULT_DELTA=0`, 3-way `libfuse 3.19.0-rc0 / 3.18.3 / 3.16.2`
  `-Wall -Werror` clean, and 3/3 live OneDrive / Google Drive / Baidu Netdisk
  regression smoke PASS with `uring_bufpool=1` + `passthrough=1` + live
  `libossfs2_bypass.so` `hits=1`), **gcsfuse-style Parallel Downloads + Write-Path
  `FUSE_PASSTHROUGH` (`HANDLE_KILLPRIV_V2`) + Read-Only Stateless
  `FUSE_NO_OPEN_SUPPORT`** (`parallel_download=true` with
  `parallel_download_threshold=16MiB`, `parallel_download_concurrency=4`,
  `parallel_download_chunk_size=4MiB`, `parallel_download_max_bytes=256MiB`
  streaming work-stealing Range chunks directly into `SparseReadCache` via
  `DirectWriteHandle` + `FdSink` — verified `2.32×` faster 16 MiB cold read
  `1.910 s → 0.824 s` / `8.38 → 19.41 MB/s`, `−54.5%` HTTP requests `11 → 5`,
  and immediate 100% cache readiness for `FUSE_PASSTHROUGH`; opt-in
  `--fuse_passthrough_write=true` attaching Linux 6.9+ `FUSE_PASSTHROUGH` to
  exclusive newly created/truncated `RandomWriteContext::staging_fd` handles
  with live `fstat(staging_fd)` `getattr`, `ftruncate`, `fsync` + post-`fsync`
  continued-write reconciliation, plus `FUSE_CAP_HANDLE_KILLPRIV_V2` (`SB_NOSEC`)
  for non-HDFS mounts eliminating per-write `FUSE_GETXATTR("security.capability")`
  round-trips (`8,192 → 1`) — verified `10.50×` 4 KiB staging write
  `66.8 → 701.5 MB/s` (`5.37 µs/op`, matching native ext4 `707.4 MB/s`) and
  `2.24×` 1 MiB write `1,513.2 → 3,388.4 MB/s` with 100% SHA-256 cloud
  coherence; and opt-in `--ro=true --fuse_no_open=true` negotiating
  `FUSE_CAP_NO_OPEN_SUPPORT` and omitting `open`/`flush`/`release` FUSE hooks
  with stateless `OssFs::read(fh == nullptr)` support — verified `9.09×`
  warm 2,500×4 KiB small-file scan `11,470 → 104,226 files/s` (`9.6 µs/file`)
  and `2.35×` uncached `FADV_DONTNEED` 1,000×4 KiB `FUSE_READ`-only scan
  `5,694 → 13,400 files/s`; plus **Small-File Sibling Prefetch**
  (`small_file_prefetch=true`, `small_file_prefetch_max_size=4MiB`,
  `small_file_prefetch_count=8`, `small_file_prefetch_concurrency=4`, sliding
  midpoint `async_perform` hints from `FUSE_PASSTHROUGH`/`try_get_cached_read_fd`/
  `libossfs2_bypass.so` with isolated single-file non-speculation guard —
  verified `2.31×` faster 80-file cold 32 KiB scan `2.665 s → 1.156 s` /
  `30.0 → 69.2 files/s` under 30 ms RTT with `46/80` cold files hitting
  `FUSE_PASSTHROUGH` on first open and zero duplicate downloads) and opt-in
  **Read-Only Stateless `FUSE_NO_OPENDIR_SUPPORT`** (`--ro=true --fuse_no_opendir=true`
  with lock-free `DirInode::stateless_eof_off` fast path, multi-page
  `readdir`/`readdirplus` pagination and zero `lookup_cnt` leak — verified
  `7.97×` faster 600-dir scan `12,740 → 101,506 dirs/s` / `78.5 → 9.9 µs/dir`
  even vs `--kernel_readdir_cache_timeout=60` with `0` `OPENDIR`/`RELEASEDIR`
  ops and 600-entry multi-page coherence, with `DMESG_SEGFAULT_DELTA=0` and
  3-way `libfuse 3.19 / 3.18 / 3.16` `-Wall -Werror` clean), **High-Speed
  Intranet P0/P1/P2 Transport Optimizations** (`IovecSink` zero-extra-copy
  direct read + `IovecUploadSource::writev()` + coroutine-safe `IoBufferPool`
  lifting 1 MiB loopback reads `+26.7%` to `1,252.8 MB/s` with `−20%..−30%` CPU
  and 4 KiB high-PPS to `2,568.6 rps` with `−27.6%` kernel `sys` CPU; native
  level-triggered `epoll` `ShardRunner` in `CurlHttpTransport` lifting 1 MiB
  streams `+13.0%` to `1,082.6 MB/s` and cutting live OneDrive `libcurl` CPU
  `−17.5%` / `sys` `−21.4%`; Photon TLS 1.3 + client session ticket resumption
  cutting reconnect handshake `3×–4×` `2.13 → 0.54–0.72 ms`; `--bind_ips`
  multi-NIC striping, `network_profile="intranet"`, `http_bulk_use_http1`,
  `enable_ktls` + `-DOSSFS_USE_SYSTEM_OPENSSL=ON` verified with OpenSSL 3.0.22;
  plaintext HTTP `sendfile()` `+19.2%` to `334.9 MB/s` `−14.3%` CPU and
  `PipePool` + `splice()` into `SparseReadCache` up to `487.7 MB/s` `−11.1%`
  CPU; `scripts/tune_intranet_net.sh`), **4-Batch Full Code-Review Security &
  Correctness Hardening** (38/38 findings fixed across `ed9fa47`, `a0ff594`,
  `63cdab2`, `dfbebbb`: `FUSE_PASSTHROUGH` write-conflict drain, `SCM_RIGHTS`
  smooth-upgrade dead-handle tombstones & write-PT freeze, stateless `readdir`
  `READDIRPLUS_AUTO` mid-page consistency & `SIGHUP` root `/` invalidation,
  `v2` chunked AES-256-GCM AEAD + `scrypt` KDF with seamless `v1` read compat,
  `SO_PEERCRED` admin auth & `cd-export-pdf` symlink/FIFO/path hardening,
  `UploadJournal` `fast_fingerprint` real-SHA-256 conflict dedup & non-pruning
  of `kConflict`, bounded `SparseReadCache` free-space eviction & `parse_meta`
  overflow guard, `IdPathCache` O(log N) >4096 sibling prefetch seek, bucketed
  `IoBufferPool`, `libossfs2_bypass.so` `pthread_rwlock_t` config sync, plus
  explicit rate-limit retry on non-idempotent POST & Baidu paired OAuth+Cookie
  `/api/filemanager` sandbox fallback — verified with **172/172** offline
  CloudDrive + OptionModes tests passing under both regular and ASan+LSan+UBSan
  (`0` errors, `0` leaks) and **4/4 live real-cloud regression PASS** across
  OneDrive Personal, Google Drive, Baidu Netdisk SVIP, and Google Drive `v2`
  AEAD encryption with `dmesg_segfault_delta=0` and `stray_mounts=0`), plus
  **Public WAN & High-Speed Intranet Next-Gen Roadmap (P0 / P1 / P2)**
  (`7bf37ff`, `e5aca81`, `6bd7f29`):
  - **P0**: cgroup v1/v2 hierarchical memory-budget detection & runtime
    backpressure (`--memory_target`, `MemoryPressureMonitor` scaling adaptive
    prefetch `0.5×`/`0×`, trimming `IoBufferPool` & `IdPathCache`),
    Hedged/Speculative GET Reads (`hedged_read_enabled`, `hedged_read_delay_ms`,
    `hedged_read_max_ratio`, suspended during 429 cooldown) + AIMD/Vegas
    adaptive concurrency (`adaptive_concurrency`, `adaptive_concurrency_min`,
    `adaptive_concurrency_max`), and **Photon HTTPS kTLS `SSL_sendfile()` /
    `splice()`** zero-copy (`photon_injections.patch` OpenSSL 3 `BIO_new_socket`
    + `64 KiB` chunk-cap eliminating Linux 7.3.5 `tls_sw` Delayed-ACK stall:
    verified live on Linux 7.3.5 + OpenSSL 3.0.22 256 MiB HTTPS at
    `492.4–635.3 MiB/s` up **`+11.9%..+30.3%`** with **`−72.8%` user CPU**,
    `521.4 MiB/s` down **`+14.2%`** with **`−39.7%..−73.7%` user CPU**, exact
    `256 MiB` `sendfile`/`splice` bytes);
  - **P1**: Parquet/SafeTensors footer prefetch & LRU pinning
    (`footer_prefetch_size`) + arrival-order-independent nearby small-range
    coalescing (`range_coalesce_gap_bytes`, `range_coalesce_window_ms`, merging
    4 concurrent scattered reads into 1 Range GET), zero-dependency pure-C++
    LZ4 `SparseReadCache` compression (`read_cache_compress="off|auto|lz4"` +
    4 KiB entropy probe + `.meta` v2 + `FALLOC_FL_PUNCH_HOLE` + auto-exclusion
    from `FUSE_PASSTHROUGH`/`libossfs2_bypass.so`: verified on 32 MiB JSON at
    `32 MiB → 1.74 MiB` **`18.42×` disk savings**, read `2,866–4,036 MiB/s`,
    16/16 random blocks auto-skipped), Happy Eyeballs v2 (`happy_eyeballs`),
    HTTP/3 0-RTT Early Data on idempotent GET/HEAD (`http3_early_data`),
    Slow-Op Breakdown logging & latency histogram (`slow_op_threshold_ms`),
    **3FS `USRBIO`-style Shared-Memory SQ/CQ Ring** (`shm_ring_socket_path`,
    `shm_ring_arena_bytes`, `memfd` + `SCM_RIGHTS` + `ossfs2_usrbio_*` C API in
    `libossfs2_bypass.so`: verified live at **`12.23–18.78 GiB/s`** /
    **`200k–308k ops/s`** across 4,096×64 KiB batched reads), and active-dir
    1-level async metadata prefetch (`metadata_prefetch`), `IdPathCache` byte
    budget (`meta_cache_max_bytes`), & multi-node **LAN Peer Cache**
    (`CityHash64` Rendezvous + `sendfile()` + 150 ms fallback: verified 2-node
    loopback at **`1,810 MiB/s`** with `0` cloud downloads);
  - **P2**: `SO_ZEROCOPY`/`MSG_ZEROCOPY` bulk TX (`enable_net_zerocopy_tx`)
    with `MSG_ERRQUEUE` `SO_EE_ORIGIN_ZEROCOPY` completion draining + Linux
    6.15+ `IORING_REGISTER_ZCRX_IFQ`/NIC HDS runtime capability probe (verified
    4 MiB loopback + 512 KiB `PhotonHttpTransport` PUT on Linux 7.3.5),
    zero-dependency sysfs NUMA 1:1 pinning scheduler
    (`--numa_pinning=off|auto|on`), and Linux 6.18+/7.x FUSE `kmbuf`/`FUSE_IOMAP`
    probe (`kernel=7.3 kmbuf_ready=1 iomap_ready=1`) + pluggable custom
    `IHttpTransport` factory registry (`register_custom_http_transport_factory()`
    for RDMA/GDS gateways) — verified with **187/187** CloudDrive + OptionModes
    tests passing under both Release and full ASan + LSan (`detect_leaks=1`) +
    UBSan (`halt_on_error=1`) with `0` memory errors, `0` leaks, and `0` UB),
  and **FUSE Kernel & Ecosystem Evolution (P0 / P1 / P2 / P3)**
  (`5b3cf04`, `4d93e01`, `2429612`, `9fec409`, `80a9d10`, `d88b185`):
  - **P0**: Post-init BDI sysfs auto-tuner (`src/common/fuse_bdi.*`,
    `/proc/self/mountinfo` lookup avoiding FUSE init deadlock; raises
    `read_ahead_kb` `128 → 4096 KiB` and writeback `max_ratio` `1 → 25`,
    verified live on Linux `7.3.5` lifting 64 MiB `128K` writeback `fio`
    **`2.06×`** `633.66 → 1,306.12 MiB/s` and cutting p99 **`4.19×`**
    `2,867 → 684 µs`), `FUSE_CAP_ATOMIC_O_TRUNC` (auto-disabled under
    `writeback_cache`), `FUSE_CAP_EXPIRE_ONLY` + O(1)
    `FUSE_NOTIFY_INCREMENT_EPOCH` on `SIGHUP`/`cd-forget` (≤200 ms drain) +
    inotify-aware `FUSE_NOTIFY_DELETE` + memory-pressure
    `FUSE_NOTIFY_PRUNE` (`libfuse 3.19+`), native `FUSE_STATX` (`AT_STATX_DONT_SYNC`
    0-RPC + zero-RPC CloudDrive `stx_btime`), and `--fuse_skip_access=true`
    (`1000× access(2)` **`6.68×` faster** `21.03 → 3.15 ms`) + `FUSE_CAP_DONT_MASK`
    + `FUSE_CAP_ALLOW_IDMAP` (gated on `-o default_permissions` to satisfy
    Linux 7.3 `process_init_reply()`).
  - **P1**: Bounded RO `FUSE_PASSTHROUGH` `backing_id` LRU pool
    (`--fuse_passthrough_backing_pool_size=128`, verified `500× open+4K+close`
    **`1.61×` faster** `42.19 → 26.14 ms`), cached existing-file `O_RDWR`
    write-passthrough via `FICLONE`/`copy_file_range` + mtime preservation
    (verified live `fio` `randrw 70/30 4K` on 32 MiB cached file jumping
    **`33.5×`** read `31.98 → 1,071.21 MiB/s` / p99 `292.9 → 2.99 µs` and
    **`33.6×`** write `13.67 → 459.14 MiB/s` / p99 `333.8 → 5.79 µs`), opt-in
    async `FUSE_NOTIFY_STORE` (`--fuse_notify_store=true`), native `FUSE_TMPFILE`
    (`O_TMPFILE`, `st_nlink=0`, strictly local-only across `flush`/`fsync`/`release`
    with `0` cloud uploads) + `FUSE_LSEEK` (`SEEK_HOLE`/`SEEK_DATA`), and
    `4 MiB` `max_write` (`1024` pages) + `--fuse_io_uring_sqpoll` +
    `--fuse_ignore_open_flags` + `streaming_upload_min_size`.
  - **P2 & P3**: `FUSE_IOMAP` + `FS_IOC_FIEMAP` (`src/common/fuse_iomap.*`),
    `FUSE_IO_URING` `kmbuf` (`--fuse_io_uring_kmbuf`, `uring_kmbuf=1` live on
    Linux `7.3.5` proto `7.46`), `FUSE-BPF` probe + lock-free
    `IFuseMetadataFilter` (`--fuse_deny_names=".DS_Store,._*"`, verified
    `200× stat(".DS_Store")` **`3.33×` faster** `18.59 → 5.58 ms` with `0` HTTP
    hits), `ossfs2 erofs-export` (`src/common/erofs_export.*`), and
    `ossfs2 sys-probe [--json]` (`src/common/fuse_sys_probe.*`) +
    `scripts/setup_vduse_virtiofs.sh` — verified with **41/41** unit tests
    (Release), **26/26** (`FuseEvolutionTest.*` + `OptionModes.*`) under full
    ASan + LSan (`detect_leaks=1`) + UBSan (`halt_on_error=1`) with `0` errors
    and `0` leaks, dual `libfuse 3.19 / 3.18` `-Wall -Werror` clean, and full
    live Linux `7.3.5` real-mount + `fio 3.33` A/B verification; plus **Ch 20
    Observability, Verify-Before-Publish Download Checksum & 3-Cloud Phased
    Real-WAN Verification** (`85e5af5`): `cd-status` & Prometheus metrics for
    `app_read_bytes` vs `http_download_bytes` (`read_amplification`),
    `http_redirects`, `dlink_{hits,misses,refreshes,invalidations}`,
    `rate_limit_{wait_ms,retries}`, `download_verify_{pass,fail,skipped}`, and
    per-request `fuse_uring_ops` / `fuse_dev_fuse_ops` (`fuse_uring_ratio`),
    `fuse_uring_async_offloaded`, & `fuse_pt_peak_{backing_ids,handles}`;
    ModelScope-style end-to-end checksum verification (`SHA-256`/`MD5`/`QuickXorHash`/`SHA-1`/`CRC32`,
    skipping Baidu >4 MiB composite MD5) on 100%-populated `SparseReadCache`
    entries before publishing to `FUSE_PASSTHROUGH` / `libossfs2_bypass.so`
    (auto-evicting corrupted entries with `-EIO`) — verified with **202/202**
    CloudDrive/FuseEvolution/OptionModes unit tests, 5/5 isolated fault-recovery
    scenarios (disconnect 503 recovery, `SIGKILL` crash remount recovery,
    concurrent version conflict preservation, `ENOSPC` disk-full guard), and
    live 3-cloud A/B/C verification across Google Drive, OneDrive Personal, and
    Baidu Netdisk SVIP (`fuse_uring_ratio=1.0`, `98–99%` `backing_id` LRU pool
    reuse, `100%` independent second-client SHA-256 write readback, and `0`
    extra traffic amplification from `read_ahead_kb=4096` vs `128 KiB`),
  - **Baidu Netdisk two-stage non-speculative/async sibling `dlink -> 302` warm-up**
    (`cd_api.h`, `cd_baidu.cpp`, `cd_crypt.cpp`, `cd_store.cpp`): split
    `prefetch_download_urls(items, bool warmup_cdn_redirects = true)` so cold
    single-file reads execute only the cheap 1-RPC batch `filemetas`
    (`warmup_cdn_redirects=false`, preserving `filemetas_calls == 1` across
    directory scans without stalling on 12× sibling `HEAD -> 302` redirects),
    while multi-file directory traversals (2nd distinct file in the same
    directory under Photon) asynchronously warm up to 12 sibling `dlink -> 302`
    CDN locations in a detached background coroutine with zero foreground block —
    verified with **36/36** Baidu/FuseEvolution/SmallFilePrefetch unit tests and
    live Baidu SVIP Exp A/B/C verification (`http_redirects`: `12 -> 1` `-91.7%`,
    `dlink_refreshes`: `31 -> 20` `-35.5%`, cold 64 KiB first-read TTFB
    `4,403–14,648 ms -> 1,631–2,424 ms` `-54.6% ~ -83.4%` / `2.2×–6.0×` faster,
    `conc_1` batch throughput `+40.5%`, `fg_open_p95` `0.60 ms -> 0.34 ms`,
    `SHA-256` independent readback `100%`),
  - **Ch 20 Batch 1 & Batch 2 cloud-drive & FUSE hardening**
    (`e17590c`, `2a29616`): unified strict HTTP `206 Content-Range` start/end/span
    validation + `200` partial-range full-body guard across all three providers
    (`validate_range_response()`), adaptive first-touch/random-preview refill
    sizing in `OssCachedReader` (`preferred_random_refill_unit()`, cutting Exp A
    random-preview HTTP read amplification **4.0×** across all 3 clouds from
    `9.60×` (`3,145,728 B`) down to **`2.40×`** (`786,432 B`)), Photon-coroutine-safe
    `ScopedBackgroundIo` + foreground slot reservation & `+2` express metadata
    headroom in `HttpConcurrencyLimiter`/`AdaptiveConcurrencyController` (cutting
    `conc=4` foreground `open` P95 on Google Drive from `428.3 ms -> 61.6 ms`
    `-85.6%` and Baidu from `6,391 ms -> 0.30 ms`), on-demand background
    `cd-warmup <path|status|cancel> [max_mb]` (verified live on Google Drive:
    `2.13 ms` post-warmup read, `0` extra HTTP downloads, `download_verify_pass=2`),
    per-stage download timing (`dlink_meta_ms`/`dlink_redirect_ms`/`http_transfer_ms`)
    & desensitized error-reason counters, `UploadJournal` stage breakdown
    (`staged_bytes`/`uploading_bytes`/`confirmed_uploads`/`retries`), and
    `FUSE_NOTIFY_STORE` reuse + 4-fast-close 30s auto-backoff telemetry —
    verified with **78/78** unit tests plus live Google Drive 4-step
    cold/warm/bypass/remote-overwrite (`0` HTTP 403, `100%` V2 SHA-256 match)
    and OneDrive `5 MiB` vs `10 MiB` chunk A/B (`10.74 s -> 8.15 s`, `+31.4%`)
    + cross-directory rename/delete Delta rebuild acceptance,
  - **Ch 20 Final Hardening, `FUSE_IO_URING` Metadata Lane, Production Cutover
    & 1,500-Sample 3-Cloud Cold-Read P50/P95/P99 Baseline** (`7664d42`,
    `bb4a40a`):
    - Multi-account `SparseReadCache` isolation via non-secret 16-hex
      `derive_read_cache_account_scope()` key prefix + per-scope lock file +
      strict foreign-scope preservation in shared `read_cache_dir`;
    - OneDrive dynamic small-file prefetch & parallel-download stream
      convergence (`4 -> 2 -> 1` under multi-file load) + `ScopedBackgroundIo`
      on `EnableFilePrefetching::do_prefetch_range()` + dedicated
      `g_uring_meta_pool` in `src/fuse_adapter_ll.cpp` offloading
      `lookup`/`getattr`/`statx`/`open` off `FUSE_IO_URING` ring threads
      (eliminating 2-vCPU ring head-of-line blocking and dropping OneDrive
      `conc=4` foreground `open` P95 from `1,292 ms -> 0.46 ms`, **`-99.96%`**
      / `2,809×`, while keeping single-file `conc=1` at `2.60 MiB/s` and
      `conc=4` at `2.83 MiB/s`);
    - Explicit userspace observability scope in `cd-status` & Prometheus
      (`read_amplification_scope="userspace_fuse_only"`, `read_cache_misses`,
      `userspace_cache_hit_ratio`, `read_cache_account_scope`,
      `fuse_pt_bypass_active`), plus `OssFs` defense-in-depth `-EROFS`
      read-only guards on mutating entry points and `--umask` propagation to
      non-HDFS default file/dir modes (**198/198** Release CloudDrive &
      `FuseEvolutionTest` unit tests plus **39/39** `FuseEvolutionTest.*` &
      `OptionModes.*` passing under full ASan + LSan `detect_leaks=1` + UBSan
      `halt_on_error=1` with `0` errors and `0` leaks);
    - Live host production cutover on all 3 systemd mounts (`read_cache_block_size=262144`,
      `offline_fallback=true`, OneDrive `upload_chunk_size=10485760`,
      `fuse_uring_ratio=1.0`) and **1,500-sample** (`3 clouds × 5 block tiers ×
      100` shuffled disjoint cold Range GETs, `0` retries, `0` drifts, `100%`
      byte verification, peak host RAM `42.7%`) P50/P95/P99 baseline across
      `4 KiB / 64 KiB / 128 KiB / 512 KiB / 1 MiB` (`read_amplification`
      `64.0× / 4.0× / 2.0× / 1.01× / 1.00×`; Baidu SVIP `64K–1M` P50
      `21.4–27.5 ms` / P95 `75.9–92.4 ms`, `1 MiB` single-stream `21.12 MiB/s`;
      OneDrive P50 `308.7–442.5 ms` / P95 `855.8–1,291.5 ms`; Google Drive flat
      `alt=media` TTFB floor P50 `1,447.8–1,560.6 ms` / P95
      `1,838.6–2,281.9 ms`),
    - Frontier kernel feature readiness status (audited via `ossfs2 sys-probe`):
      `FUSE_IOMAP` has CLI/capability negotiation + `FS_IOC_FIEMAP` extent
      probing ready (awaiting frozen upstream kernel/libfuse `iomap_begin/end`
      callbacks); `FUSE-BPF` is replaced in production by lock-free userspace
      `IFuseMetadataFilter` (`--fuse_deny_names`, no kernel `.bpf.o` loader
      since mainline Linux lacks FUSE-BPF); `io_uring_zcrx` has TX
      `MSG_ZEROCOPY` fully implemented while RX currently implements capability
      probing only (no `IORING_REGISTER_ZCRX_IFQ` ring yet); `virtio-fs` /
      `EROFS` are ready via external host `virtiofsd` (`setup_vduse_virtiofs.sh`)
      and `ossfs2 erofs-export` (no in-process VDUSE block daemon),
  - **Ch 20.12 Deep-Dive: OpenSSL 3.x kTLS Empirical A/B, `FUSE_IO_URING`
    Chained Smooth Hot Upgrade, & P1-5 / `FUSE_NOTIFY_STORE` Isolated Live A/B**:
    - **OpenSSL `3.0.22` + Linux `7.3.5` (`CONFIG_TLS=y`) Photon HTTPS kTLS
      verification** (`-DOSSFS_USE_SYSTEM_OPENSSL=ON`, plus OpenSSL 3.0
      `EVP_RSA_gen(2048)` compatibility in `test_clouddrive.cpp`, `13/13`
      kTLS/TLS/ZeroCopy unit tests passing): verified-CA keep-alive loopback
      A/B (`4 × 32 MiB = 128 MiB` per direction, `0` errors, `100%` SHA-256)
      proved **TLS 1.3 (`TLS_AES_256_GCM_SHA384`)** `SSL_sendfile()` TX
      offloads `128/128 MiB` (`100%`) zero-copy with **`+28.3%` throughput
      (`430.68 -> 552.38 MiB/s`)** and **`-40.5%` client CPU (`223.35 ->
      132.87 ms`)** (OpenSSL `3.0` disables TLS 1.3 kTLS RX; falls back cleanly
      to `SSL_read` at `600.21 MiB/s`), while **TLS 1.2
      (`ECDHE-RSA-AES256-GCM-SHA384`)** activates **both** TX `SSL_sendfile()`
      (`128 MiB`, `-22.0%` CPU) and RX `splice(ktls_sock -> pipe -> file)`
      (`160 MiB`, `99.97%` zero-copy; without NIC TLS offload hardware,
      software `tls_sw` RX `splice` trails userspace AES-NI `534.7 vs 753.7
      MiB/s`);
    - **`FUSE_IO_URING` zero-downtime chained smooth hot upgrade**
      (`src/fuse_upgrade.h`, `src/fuse_adapter_ll.{h,cpp}`, `src/main.cpp`):
      fixed `replay_fuse_init_for_upgrade()` `flags2` kernel wire bits
      (`FUSE_PASSTHROUGH` bit 37 = `1U << 5`, `FUSE_OVER_IO_URING` bit 41 =
      `1U << 9`), persisted `io_uring` / `io_uring_q_depth` / `io_uring_bufpool`
      in `FuseUpgradeState`, drained `g_uring_meta_pool` + `g_uring_async_pool`
      inside `request_fuse_loop_handoff()` before `fuse_session_exit()`, seeded
      passthrough & loop-thread hints prior to `_do_init() -> fuse_uring_start()`
      (zero race window), and added a pre-handoff guard rejecting
      `caps.io_uring && caps.io_uring_bufpool` (Linux `7.3.5` `dev_uring.c`
      rejects a second bufpool registration on an existing `fuse_conn` with
      `-EEXIST / -EOPNOTSUPP`, whereas `--fuse_io_uring_bufpool=off` re-attaches
      cleanly). Verified live on Linux `7.3.5` + `libfuse 3.19` with a chained
      double upgrade (`PID1 -> PID2 (2.23 s) -> PID3 (2.36 s)`): `100%` SHA-256
      continuity on a held-open external file fd across both swaps, `fuse_uring_ratio=1.0`,
      and `fuse_uring_async_workers=48`;
    - **P1-5 & `FUSE_NOTIFY_STORE` 4 independent live A/B benchmarks** (isolated
      Google Drive mounts, peak host RAM `38.5%`, `0` stray mounts):
      - `--fuse_max_write=1MiB vs 4MiB`: Linux `7.3.5` `FUSE_MAX_MAX_PAGES=256`
        caps kernel write requests at `1 MiB` (`41` ops in both), while `4 MiB`
        quadruples `FUSE_IO_URING` ring buffers (`+111 MiB` RSS: `82 -> 193 MiB`,
        write phase `29.3 -> 991.2 ms`) — **keep default `1 MiB`**;
      - `--fuse_io_uring_sqpoll=false vs true`: `libfuse 3.19.0` does not yet
        implement `IORING_SETUP_SQPOLL` (`iou-sqp` threads `= 0`), settled idle
        CPU is `0.5%` in both, warm 4K direct-IO `42.3k–50.9k IOPS` (P50 `16–20 µs`);
      - `streaming_upload_min_size=0 vs 8 MiB`: `8 MiB` cuts `256 KiB` small-file
        median upload latency **`-9.8%` (`1,364.5 -> 1,230.6 ms`)** by avoiding
        a resumable session RTT, while `0` keeps `16 MiB` large-file streaming
        faster (`2.84 s / 5.63 MiB/s` vs `3.81 s / 4.20 MiB/s`) — recommend
        `1–4 MiB` for mixed workloads;
      - `--fuse_notify_store=false vs true` (non-passthrough cold page cache,
        warm `SparseReadCache`): first-256 KiB read drops **`856.1 -> 41.7 µs`
        (`-95.1%`, `20.5×` faster)** with `injected_bytes=262,144`, `failed_ops=0`;
        20 consecutive `<2 ms` open-without-read closes trip the 4-fast-close
        circuit breaker (`unused_fast_closes=4`, `skipped_backoff=16/16`); plus
        wired `notify_store_read_seen` on the `try_get_read_cache_fd()` splice
        fast path in `src/fs/fs.cpp`,
    - **Ch 20.12.5 Full Local Test Closure, `meta_cache_scope` Crypt-Isolation Fix,
      & Full ASan+LSan+UBSan Regression**:
      - **All pure-local offline unit suites** (`16/16` remaining non-OSS/HDFS
        suites = `114/114`, plus `CloudDrive*` `174/174` + `FuseEvolutionTest.*`
        `25/25` = **`313/313`** unique local offline tests PASS; only
        `FixedMemoryPoolTest.*` requires an external Alibaba OSS bucket via
        `ossutil` / `/etc/ossfs2-gtest.conf`);
      - **Multi-cloud `FUSE_IO_URING` smooth hot upgrade**: verified zero-downtime
        `PID1 -> PID2` live upgrades on isolated **OneDrive** (`4.74 s`,
        `held_fd_sha_match=true`, `fuse_uring_ratio=1.0`, `dev_fuse_ops=0`) and
        **Baidu Netdisk** (`1.89 s`, `held_fd_sha_match=true`,
        `fuse_uring_ratio=1.0`, `dev_fuse_ops=0`) alongside Google Drive;
      - **`meta_cache_scope` crypt-isolation fix (`src/oss/clouddrive/cd_store.cpp`)**:
        appended a non-secret 16-hex SHA-256 scope fingerprint of
        `format_version / crypt_filename_encryption / crypt_password / crypt_salt`
        (zeroed with `OPENSSL_cleanse`) to `meta_cache_scope` when client-side
        encryption is enabled so encrypted and unencrypted mounts (or mounts
        with different keys/formats/filename-encryption modes) never cross-load
        each other's `meta_cache.bin` snapshot (`CloudDriveCryptTest.MetaCacheScopeIsolatesCryptFromPlainAndDifferentKeys`);
      - **Google Drive `crypt` v2 AEAD + `--fuse_notify_store` & `FUSE_PASSTHROUGH`
        live A/B**: verified `1 MiB` plaintext write/readback (`en2.*` ciphertext
        name, `OSSCDEN2` magic, `1,048,856 B` ciphertext), live rejection of a
        plain `meta_cache.bin` snapshot (`live_meta_cache_scope_isolated=true`),
        warm `SparseReadCache` non-passthrough first-256 KiB latency drop
        **`1,069.18 -> 200.89 µs` (`-81.2%`, `5.32×` faster, `reused_ops=1`,
        backoff `4/16`, `failed_ops=0`)**, and warm decrypted `FUSE_PASSTHROUGH`
        (`pt_bypass_active=true`, `199.24 µs`, `head_sha_ok=true`);
      - **Full `CloudDrive*` ASan + LSan (`detect_leaks=1`) + UBSan
        (`halt_on_error=1`) regression**: **`174/174` PASSED** across all `19`
        test suites (including `P1_4_ShmRingServerAndUsrbioClientE2E` with
        `libossfs2_bypass.so` and `MetaCacheScopeIsolatesCryptFromPlainAndDifferentKeys`)
        with **0 ASan errors, 0 memory leaks, and 0 UBSan errors** (combined with
        `39/39` `FuseEvolutionTest.*:OptionModes.*` = **`213/213`** sanitizer-clean),
  alongside
  self-contained HTTP/3 + custom
  `libfuse3.so.4` (`3.19.0-rc0`) + `libossfs2_bypass.so` `DESTDIR`
  `cmake --install` packaging (verified `ZERO_OPT_LEAK_OK` under empty
  `LD_LIBRARY_PATH`); not yet verified against live OneDrive for Business /
  SharePoint, Google Workspace Shared Drives / Service Accounts, or a standing
  24-hour wall-clock soak (covered by offline unit, mock-server, and accelerated
  multi-thread soak tests).
- OneNote packages remain read-only when `expose_onenote_files=true` (hidden by default).

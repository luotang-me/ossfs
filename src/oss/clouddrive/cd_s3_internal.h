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
// Native S3-compatible / RustFS / MinIO backend implementing ICloudDriveApi
// with AWS Signature Version 4 (AWS4-HMAC-SHA256), multi-endpoint active-active
// round-robin & failover, parallel S3 Multipart Upload, zero-disk streaming
// uploads, native server-side CopyObject, and 1000-key multi-object Delete.

#include "cd_part_update.h"
#include "cd_photon_http.h"
#include "cd_s3.h"
#include "common/fast_init_probe.h"
#include "common/idle_preupload.h"
#include "common/init_error.h"
#include "common/op_amplification.h"
#include "common/utils.h"

#include <errno.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <photon/thread/thread.h>
#include <photon/thread/thread11.h>
#include <strings.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cd_hardlink.h"
#include "cd_json.h"
#include "cd_meta_writeback.h"
#include "common/crc64_combine.h"
#include "common/diagnostic_log.h"
#include "common/logger.h"
#include "common/op_hang_monitor.h"
#include "common/pool_monitor.h"
#include "common/posix_acl_inherit.h"
#include "common/s3_checksum.h"
#include "common/s3_sse.h"
#include "common/s3_zero_head.h"

namespace OssFileSystem {
namespace clouddrive {

namespace s3_detail {

inline bool is_valid_st_mode(uint32_t m) {
  const uint32_t ft = m & S_IFMT;
  return ft == 0 || ft == S_IFREG || ft == S_IFDIR || ft == S_IFLNK ||
         ft == S_IFIFO || ft == S_IFSOCK || ft == S_IFCHR || ft == S_IFBLK;
}

inline bool is_synthetic_hash_etag(std::string_view et) {
  return !et.empty() && et.front() == '#';
}

inline uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

constexpr const char kEmptySha256Hex[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
constexpr const char kUnsignedPayload[] = "UNSIGNED-PAYLOAD";
constexpr uint64_t kS3MinPartBytes = 5ULL * 1024 * 1024;
constexpr uint64_t kS3MaxPartBytes = 512ULL * 1024 * 1024;
constexpr uint64_t kS3MaxSinglePutBytes = 5ULL * 1024 * 1024 * 1024;
constexpr uint64_t kS3MaxParts = 10000ULL;
constexpr size_t kS3DeleteBatchMax = 1000;
constexpr uint64_t kZeroCopyMsgTxMinBytes = 256ULL * 1024;
constexpr uint64_t kZeroCopyMsgTxMaxBytes = 64ULL * 1024 * 1024;
constexpr uint64_t kS3VirtualQuotaBytes = 100ULL * 1024 * 1024 * 1024 * 1024;


std::string bytes_to_hex_lower(const uint8_t *data, size_t len);
bool hmac_sha256_raw(const void *key, size_t key_len, std::string_view msg,
                     uint8_t out[32]);
std::string format_amz_date_utc(time_t t);
std::string trim_and_collapse_ws(std::string_view s);
bool parse_u64_sv(std::string_view sv, uint64_t *out);
std::string strip_etag_quotes(std::string_view raw);
// P49 (P0-A22): Strict strong-ETag validator rejecting weak (`W/`/`w/`),
// empty, whitespace-only, or control-byte ETags.
bool parse_strong_etag(std::string_view raw, std::string *unquoted_out);
std::string quote_etag(std::string_view unquoted_or_quoted);
enum class XmlSingletonStatus : uint8_t {
  kOk = 0,
  kMissing = 1,
  kDuplicate = 2,
  kMalformed = 3,
};

bool find_next_xml_element(std::string_view xml, std::string_view tag,
                           size_t *cursor, std::string_view *body_out);
bool s3_xml_extract_text(std::string_view inner, std::string *out);
XmlSingletonStatus extract_singleton_xml_tag(std::string_view xml,
                                             std::string_view tag,
                                             std::string *out);
// P49 (P0-A21): Strict `<Error><Code>` extractor that distinguishes missing
// `<Error>` from duplicate/malformed `<Error>` or `<Code>` so HTTP 200 XML
// errors can NEVER fail open into success.
bool s3_extract_error_code_strict(std::string_view xml, std::string *code_out,
                                  bool *malformed_out);
uint64_t jitter_us(uint64_t us);
bool is_retryable_s3_errno(int r);
bool is_retryable_s3_200_error_code(std::string_view code);
bool is_ambiguous_complete_error(int r);
int hex_nibble(char c);
bool has_header_ci(const std::vector<HttpHeader> &hdrs, std::string_view name);

}  // namespace s3_detail

using namespace s3_detail;

class S3Api final : public CloudApiBase {
 public:
  S3Api(const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
        std::unique_ptr<IHttpTransport> transport,
        std::shared_ptr<CloudProviderShared> provider_shared)
      : CloudApiBase(cfg, std::move(tokens), std::move(transport)),
        provider_shared_(std::move(provider_shared)),
        endpoints_(parse_s3_endpoints(cfg.s3_endpoint)),
        prefix_slash_(cfg.s3_prefix.empty() ? "" : (cfg.s3_prefix + "/")) {
    auto init_store = [&]() -> std::shared_ptr<HazardCredentialStore> {
      auto st = std::make_shared<HazardCredentialStore>(S3CredentialsSnapshot{
          cfg.s3_access_key, cfg.s3_secret_key, cfg.s3_session_token, 1});
      if (!cfg.s3_credentials_file.empty()) {
        std::string err;
        if (!st->reload_from_json_file(cfg.s3_credentials_file, &err)) {
          LOG_WARN("s3 initial credentials file reload failed (`): `",
                   log_escaped(cfg.s3_credentials_file), log_escaped(err));
          // P33-18 (TosFuse credential-file-initial-validation): When the
          // credential file is the sole active auth source, fail fast with
          // -EINVAL before issuing HeadBucket instead of sending unauthenticated
          // requests that produce misleading remote 403/400 errors!
          if (cfg.s3_access_key.empty() &&
              cfg.s3_web_identity_token_file.empty() && !cfg.s3_use_imdsv2) {
            init_cred_error_ = -EINVAL;
            init_cred_error_msg_ =
                "invalid credential file '" + cfg.s3_credentials_file +
                "': " + err;
          }
        }
        // P17 (P0-7): Periodic safe background file polling when configured.
        if (init_cred_error_ == 0 && cfg.s3_cred_reload_interval_sec > 0 &&
            cfg.s3_web_identity_token_file.empty() && !cfg.s3_use_imdsv2) {
          st->start_auto_reload(
              cfg.s3_credentials_file,
              static_cast<uint32_t>(cfg.s3_cred_reload_interval_sec));
        }
      }
      return st;
    };
    if (provider_shared_) {
      std::lock_guard<std::mutex> lk(provider_shared_->s3_creds_init_mu);
      if (!provider_shared_->s3_creds) {
        provider_shared_->s3_creds = init_store();
      }
      if (!provider_shared_->s3_dyn_cred_state) {
        provider_shared_->s3_dyn_cred_state =
            std::make_shared<CloudProviderShared::S3DynamicCredState>();
      }
      creds_ = provider_shared_->s3_creds;
      dyn_cred_state_ = provider_shared_->s3_dyn_cred_state;
    } else {
      creds_ = init_store();
      dyn_cred_state_ =
          std::make_shared<CloudProviderShared::S3DynamicCredState>();
    }
    auto init_sse = [&]() -> std::shared_ptr<S3SseManager> {
      auto mgr = std::make_shared<S3SseManager>();
      std::string sse_err;
      if (!mgr->configure(parse_s3_sse_mode(cfg.s3_sse_mode),
                          cfg.s3_sse_kms_key_id, cfg.s3_sse_c_key,
                          cfg.s3_sse_c_key_file, cfg.s3_sse_c_key_md5,
                          &sse_err)) {
        LOG_ERROR("s3 SSE configuration failed: `", log_escaped(sse_err));
      }
      return mgr;
    };
    if (provider_shared_) {
      std::lock_guard<std::mutex> lk(provider_shared_->s3_sse_init_mu);
      if (!provider_shared_->s3_sse_mgr) {
        provider_shared_->s3_sse_mgr = init_sse();
      }
      sse_mgr_ = provider_shared_->s3_sse_mgr;
    } else {
      sse_mgr_ = init_sse();
    }
    if (!cfg.s3_endpoint.empty() && endpoints_.empty()) {
      init_cred_error_ = -EINVAL;
      init_cred_error_msg_ = "invalid s3_endpoint configuration";
    }
    ssec_probe_ctx_ = std::make_shared<SsecProbeContext>();
    fast_fail().configure(cfg.s3_fast_fail_sec * 1000ULL);
    if (!cfg.s3_storage_class.empty() &&
        !is_known_s3_storage_class(cfg.s3_storage_class)) {
      LOG_WARN("s3 unrecognized s3_storage_class='`' (passing through to server)",
               cfg.s3_storage_class);
    }
    // P42-3 + P46-6: Attach to single shared CloudProviderShared dynamic
    // credential refresher (never spawning N_vcpu duplicate OS threads, and
    // always using a cancelable thread-safe transport).
    if (init_cred_error_ == 0 && (has_oidc_creds() || cfg_.s3_use_imdsv2)) {
      start_dynamic_cred_refresher();
    }
    // P24 (P1-10): Verify libcurl async c-ares DNS capability at startup so
    // non-blocking DNS timeout isolation is visible in daemon logs.
    std::string ares_ver;
    if (curl_cares_dns_supported(&ares_ver)) {
      LOG_INFO("s3 async DNS resolver active: c-ares `", ares_ver);
    } else {
      LOG_WARN("s3 libcurl built without c-ares async DNS; DNS timeouts rely on threaded resolver");
    }
  }

  ~S3Api() override {
    stop_ssec_async_recovery();
    stop_dynamic_cred_refresher();
  }

  void start_dynamic_cred_refresher();
  void stop_dynamic_cred_refresher();

  // P47-6: Bounded 4s async SSE-C recovery probe (5s backoff) wired through a
  // weak/shared state handle so ~S3Api() cancels & exits immediately with zero
  // unmount hang even if a HeadBucket probe is stalled.
  bool trigger_ssec_async_recovery();
  void stop_ssec_async_recovery();

  static bool is_known_s3_storage_class(std::string_view sc);

  RemoteFastFail &fast_fail() const {
    return provider_shared_ ? provider_shared_->s3_fast_fail : local_fast_fail_;
  }

  void maybe_add_storage_class(std::vector<HttpHeader> &hdrs) const {
    if (!cfg_.s3_storage_class.empty() &&
        !has_header_ci(hdrs, "x-amz-storage-class")) {
      hdrs.push_back({"x-amz-storage-class", cfg_.s3_storage_class});
    }
  }

  Provider provider() const override {
    return Provider::kS3;
  }

  void set_min_part_size_for_test(uint64_t bytes) {
    if (bytes > 0) {
      min_part_size_ = bytes;
      test_part_size_override_ = bytes;
    }
  }

  void set_multipart_copy_threshold_for_test(uint64_t bytes) {
    multipart_copy_threshold_ = bytes > 0 ? bytes : kS3MaxSinglePutBytes;
  }

  // P17 (P0-7): Dynamic S3 credential providers (Kubernetes/OIDC
  // AssumeRoleWithWebIdentity, AWS IMDSv2 instance profile, and file reload).
  bool has_oidc_creds() const {
    return !cfg_.s3_web_identity_token_file.empty() &&
           !cfg_.s3_role_arn.empty();
  }

  bool has_dynamic_creds() const {
    return has_oidc_creds() || cfg_.s3_use_imdsv2 ||
           !cfg_.s3_credentials_file.empty();
  }

  bool refresh_via_oidc(std::string *err_out,
                        const CancelTokenPtr &cancel = nullptr);

  bool refresh_via_imdsv2(std::string *err_out,
                          const CancelTokenPtr &cancel = nullptr);

  static void update_next_cred_refresh_state(
      const CloudDriveConfig &cfg,
      CloudProviderShared::S3DynamicCredState &state, std::string_view exp_iso);

  void update_next_cred_refresh(std::string_view exp_iso) {
    if (dyn_cred_state_) {
      update_next_cred_refresh_state(cfg_, *dyn_cred_state_, exp_iso);
    }
  }

  // P42-3 + P46-6: Mount-wide singleflight lock-free-I/O credential refresh.
  bool refresh_dynamic_credentials(bool force, std::string *err_out = nullptr,
                                   const CancelTokenPtr &cancel = nullptr);

  static bool is_expired_cred_error(const HttpResponse &resp) {
    if (resp.status != 403 && resp.status != 400) return false;
    if (resp.body.empty()) return resp.status == 403;
    std::string code = s3_extract_error_code(resp.body);
    return code == "ExpiredToken" || code == "InvalidToken" ||
           code == "TokenRefreshRequired" || code == "InvalidAccessKeyId" ||
           code == "SignatureDoesNotMatch";
  }

  int get_root(DriveItem *out) override;

  int get_item(const std::string &id, DriveItem *out) override;

  int revalidate_item(const DriveItem &cached, DriveItem *out) override {
    if (!out) return -EINVAL;
    // P28 live-matrix fix: S3 HEAD has zero response body, so conditional
    // `If-None-Match` saves zero payload while returning headerless 304 on
    // metadata-only `CopyObject REPLACE` mutations (chmod/chown/utime/xattr)
    // whose content MD5 ETag is unchanged — permanently blinding peer mounts.
    // Always issue an unconditional HEAD so `x-amz-meta-*` stays fresh after TTL.
    return get_item(cached.id, out);
  }

  int resolve_path_direct(const DriveItem &base, std::string_view rel_path,
                          DriveItem *out) override {
    if (!out || !base.is_dir) return -ENOTSUP;
    std::string target_id = join_item_id(base.id, rel_path);
    return get_item(target_id, out);
  }

  int find_children(const std::string &parent_id, std::string_view name,
                    std::vector<DriveItem> *out) override;

  int list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size = 0) override;

  ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) override;

  int create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) override;

  // P18 (P1-9) + P46-3: Strict fail-closed S3 GetBucketVersioning check.
  int check_bucket_versioning(std::string *status_out) override;

  // P18 (P1-1) / P20 (P0-8): S3 POSIX symlink object creation with conditional
  // `If-None-Match: *` cold-overwrite protection, >1 KiB long-target body
  // fallback (avoiding S3 2 KiB user-metadata ceiling), and uid/gid persistence.
  int create_symlink(const std::string &parent_id, std::string_view name,
                     std::string_view target, DriveItem *out) override;

  // P18 (P1-1) / P20 (P0-8): S3 POSIX special file (FIFO/socket/char/block)
  // with conditional `If-None-Match: *` preventing silent cold-object overwrite.
  int create_special_file(const std::string &parent_id, std::string_view name,
                          mode_t mode, dev_t rdev, uid_t uid, gid_t gid,
                          DriveItem *out) override;

  int get_dir_metadata(const std::string &dir_id, DriveItem *out) override;

  // P67 (G63-P0-19 / G63-P1-02): Native TOS/S3 AppendObject, PartUpdate,
  // native ?symlink, in-place ?metadata, and HNS bucket primitives.
  ssize_t append_object(const std::string &id, uint64_t position,
                        UploadSource *src,
                        uint64_t *next_position_out = nullptr,
                        uint64_t *crc64_out = nullptr,
                        std::string *etag_out = nullptr) override;
  int get_symlink_target_native(const std::string &id,
                                std::string *target_out) override;
  bool is_hns_bucket() const override {
    return bucket_type_.load(std::memory_order_acquire) ==
           static_cast<uint8_t>(S3BucketType::kHns);
  }
  S3BucketType bucket_type() const {
    return static_cast<S3BucketType>(
        bucket_type_.load(std::memory_order_acquire));
  }
  int delete_directory_native(const std::string &dir_id,
                              bool recursive) override;
  int get_file_status_native(const std::string &id, DriveItem *out) override;
  int patch_object_metadata(const std::string &key,
                            const std::vector<HttpHeader> &meta,
                            std::string *etag_out = nullptr,
                            std::string_view expected_etag = {});
  int modify_object_tail(
      const PartUpdateSpec &spec, const void *data, size_t len,
      PartUpdateResponse *resp_out = nullptr,
      PartUpdateFailureClass *fail_class_out = nullptr) override;
  int complete_multipart_conditional(
      const std::string &key, const std::string &upload_id,
      const std::vector<ConditionalCompletePart> &parts,
      std::string_view expected_if_match_etag,
      const CancelTokenPtr &cancel_token = nullptr,
      std::string *final_etag_out = nullptr) override;
  bool is_prefix_ready() const {
    return cfg_.s3_prefix.empty() ||
           prefix_ready_state_.load(std::memory_order_acquire) == 1;
  }

  int upload_new(const std::string &parent_id, std::string_view name,
                 UploadSource *src, DriveItem *out,
                 UploadSessionState *state = nullptr) override {
    if (name.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::vector<HttpHeader> extra_hdrs;
    if (cfg_.s3_conditional_create) {
      extra_hdrs.push_back({"If-None-Match", "*"});
    }
    return upload_object(child_id, norm_parent, name, src, out, state,
                         extra_hdrs);
  }

  int upload_replace(const DriveItem &item, UploadSource *src, DriveItem *out,
                     UploadSessionState *state = nullptr,
                     const std::string * /*expected_version*/ = nullptr)
      override;

  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override;

  int create_hardlink(const DriveItem &src, const std::string &dst_parent_id,
                      std::string_view dst_name, const std::string &group_id,
                      const std::vector<std::string> &refs, DriveItem *out,
                      bool fail_if_exists = false) override;

  int move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) override;

  int move_with_evidence(const DriveItem &item,
                         const std::string &new_parent_id,
                         std::string_view new_name, DriveItem *out,
                         RenameCopyEvidence *evidence_out,
                         bool no_replace = false) override;

  bool last_rename_copy_evidence(RenameCopyEvidence *out) const override {
    if (!out) return false;
    std::lock_guard<std::mutex> lk(rename_ev_mu_);
    if (!has_last_rename_ev_) return false;
    *out = last_rename_ev_;
    return true;
  }

  int remove(const DriveItem &item) override {
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EBUSY;
    std::string key = item_id_to_key(norm_id);
    if (item.is_dir) {
      // P75 (G71-P1-04): Wire native atomic HNS directory removal first.
      if (is_hns_bucket()) {
        int nr = delete_directory_native(norm_id, /*recursive=*/false);
        if (nr != -EOPNOTSUPP && nr != -ENOTSUP) {
          return nr;
        }
      }
      std::string slash_key = key + "/";
      int r = delete_single_key(slash_key);
      // P60 (N-P1-14): Also delete bare legacy `application/x-directory`
      // marker (key without trailing '/') if present so rmdir never leaves
      // an undeletable bare directory object behind!
      HttpResponse hresp;
      if (send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                  nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                  /*allow_unsigned=*/false, nullptr, &hresp, 0, 0, nullptr, 0,
                  S3SseScope::kObjectData) == 0 &&
          hresp.ok()) {
        std::string_view ct = hresp.header("Content-Type");
        if (ascii_equals_ignore_case(ct, "application/x-directory") ||
            ascii_equals_ignore_case(ct, "httpd/unix-directory")) {
          (void)delete_single_key(key);
        }
      }
      return r;
    }
    return delete_single_key(key);
  }

  int remove_batch(const std::vector<DriveItem> &items) override {
    if (items.empty()) return 0;
    std::vector<std::string> keys;
    keys.reserve(items.size());
    for (const auto &it : items) {
      std::string norm_id = normalize_item_id(it.id);
      if (norm_id == "/") continue;
      std::string k = item_id_to_key(norm_id);
      if (it.is_dir) k.push_back('/');
      keys.push_back(std::move(k));
    }
    if (keys.empty()) return 0;
    return delete_keys_batch(keys);
  }

  int set_mtime(const DriveItem &item, struct timespec mtime,
                DriveItem *out) override;

  int update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out = nullptr) override;

  int get_quota(DriveQuota *out) override {
    if (!out) return -EINVAL;
    DriveItem root;
    int r = get_root(&root);
    if (r < 0) return r;
    out->total_bytes = kS3VirtualQuotaBytes;
    out->used_bytes = 0;
    out->free_bytes = kS3VirtualQuotaBytes;
    out->has_limit = false;
    return 0;
  }

  bool supports_streaming_upload(
      uint64_t /*known_total_size*/ = 0) const override {
    return true;
  }

  uint64_t streaming_chunk_size(uint64_t configured = 0) override {
    if (test_part_size_override_ > 0) {
      return configured > 0 ? configured : test_part_size_override_;
    }
    uint64_t sz = configured > 0 ? configured : cfg_.upload_chunk_size;
    return std::clamp<uint64_t>(sz, min_part_size_, kS3MaxPartBytes);
  }

  int begin_streaming_upload(
      const std::string &parent_id, std::string_view name,
      const DriveItem *replace_item, uint64_t /*known_total_size*/,
      uint64_t chunk_size_hint,
      std::unique_ptr<StreamingUploadHandle> *handle_out) override;

 private:
  friend class S3StreamingUploadHandle;

  static std::string normalize_item_id(std::string_view id) {
    if (id.empty() || id == "/") return "/";
    return normalize_path(id);
  }

  static std::string join_item_id(std::string_view parent_id,
                                  std::string_view name) {
    return normalize_path(join_path(normalize_item_id(parent_id), name));
  }

  std::string item_id_to_key(std::string_view norm_id) const {
    if (norm_id.empty() || norm_id == "/") return prefix_slash_;
    if (norm_id.front() == '/') norm_id.remove_prefix(1);
    return prefix_slash_ + std::string(norm_id);
  }

  std::string dir_id_to_prefix(std::string_view norm_id) const {
    if (norm_id.empty() || norm_id == "/") return prefix_slash_;
    return item_id_to_key(norm_id) + "/";
  }

  uint64_t pick_start_endpoint_index() {
    if (endpoints_.size() <= 1) return 0;
    if (provider_shared_) {
      return provider_shared_->s3_endpoint_cursor.fetch_add(
          1, std::memory_order_relaxed);
    }
    return local_cursor_.fetch_add(1, std::memory_order_relaxed);
  }

  // Returns a cached daily AWS SigV4 derived signing key (32 bytes) using a
  // lock-free thread-local fast path (zero mutex contention on hot path).
  bool get_signing_key(std::string_view date_stamp,
                       std::string_view secret_key, uint8_t out[32]);

  void build_endpoint_target(const S3ParsedEndpoint &ep,
                             std::string_view object_key, bool bucket_only,
                             std::string *base_url_out,
                             std::string *host_hdr_out,
                             std::string *canonical_uri_out) const;

  int send_s3(HttpMethod method, std::string_view object_key, bool bucket_only,
              const std::vector<std::pair<std::string, std::string>> &query,
              const std::vector<HttpHeader> &extra_headers,
              const std::string &inline_body, UploadSource *body_source,
              uint64_t body_offset, uint64_t body_size, ResponseSink *sink,
              bool allow_retry, bool allow_unsigned_payload,
              const CancelTokenPtr &cancel_token, HttpResponse *resp_out,
              uint64_t timeout_override_us = 0,
              uint64_t connect_timeout_override_us = 0,
              const std::string *precomputed_payload_sha = nullptr,
              uint64_t shared_deadline_steady_us = 0,
              S3SseScope sse_scope = S3SseScope::kNone,
              const S3SseSnapshot *frozen_sse = nullptr);

  DriveItem item_from_head(const std::string &id, const std::string &parent_id,
                           const std::string &name,
                           const HttpResponse &resp,
                           bool *hdr_err_out = nullptr,
                           bool allow_missing_dir_cl = false) const;

  int probe_folder(const std::string &norm_id, const std::string &parent_id,
                   const std::string &name, const std::string &dir_prefix,
                   DriveItem *out);

  std::string next_upload_token();

  static std::vector<EarlyHttpPropertiesCache::HeaderPair>
  extract_preserved_pairs(const std::vector<HttpHeader> &hdrs);

  // P23 (P0-5) + P49 (P1-03): Fail-closed preserved HTTP header fetcher backed by
  // TruncateRewriteContext (9 HTTP properties + user metadata). Returns 0 with
  // empty `*out` ONLY when remote confirms HTTP 404 (and sets `*exists_out=false`
  // when requested); propagates transient 5xx/429/403/network errors so callers
  // NEVER wipe existing xattrs/POSIX meta!
  int fetch_preserved_http_headers(
      const std::string &key, const CancelTokenPtr &cancel_token,
      std::vector<HttpHeader> *out, std::string_view expected_etag = {},
      bool keep_mtime = false, bool bypass_cache = false,
      bool *exists_out = nullptr) {
    if (!out) return -EINVAL;
    out->clear();
    if (exists_out) *exists_out = false;
    auto materialize_from_pairs =
        [keep_mtime, out](
            const std::vector<EarlyHttpPropertiesCache::HeaderPair> &pairs) {
          TruncateRewriteContext ctx =
              TruncateRewriteContext::from_headers(pairs);
          auto hdrs = ctx.to_headers(keep_mtime);
          out->reserve(hdrs.size());
          for (auto &kv : hdrs) {
            out->push_back(HttpHeader{std::move(kv.first), std::move(kv.second)});
          }
        };
    if (!bypass_cache) {
      std::vector<EarlyHttpPropertiesCache::HeaderPair> cached;
      if (early_http_props_.get(key, expected_etag, &cached)) {
        materialize_from_pairs(cached);
        if (exists_out) *exists_out = true;
        return 0;
      }
    }
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, cancel_token, &resp, 0, 0,
                    nullptr, 0, S3SseScope::kObjectData);
    if (r < 0) return r;
    if (resp.status == 404) {
      if (exists_out) *exists_out = false;
      return 0;
    }
    if (!resp.ok()) {
      return map_s3_error("HEAD", key, resp);
    }
    if (exists_out) *exists_out = true;
    auto pairs = extract_preserved_pairs(resp.headers);
    record_early_props(
        key, strip_etag_quotes(resp.header("ETag")), pairs,
        response_is_versioned_object(resp) ? EarlyPropOrigin::kSynthetic
                                           : EarlyPropOrigin::kHead);
    materialize_from_pairs(pairs);
    return 0;
  }

  static bool response_is_versioned_object(const HttpResponse &resp) {
    auto is_real_ver = [](std::string_view v) {
      return !v.empty() && !ascii_equals_ignore_case(v, "null");
    };
    return is_real_ver(resp.header("x-amz-version-id")) ||
           is_real_ver(resp.header("x-tos-version-id")) ||
           is_real_ver(resp.header("x-oss-version-id"));
  }

  // P75 (G71-P1-03): Origin tagging for EarlyHttpPropertiesCache entries so
  // try_cached_baseline in update_metadata() only trusts authoritative kHead
  // baselines (never kPut / kSynthetic guesses).
  enum class EarlyPropOrigin : uint8_t {
    kUnknown = 0,
    kHead = 1,
    kPut = 2,
    kSynthetic = 3,
  };

  void record_early_props(
      const std::string &key, std::string_view etag,
      std::vector<EarlyHttpPropertiesCache::HeaderPair> pairs,
      EarlyPropOrigin origin) {
    early_http_props_.put(key, etag, std::move(pairs));
    if (!key.empty() && !etag.empty()) {
      std::lock_guard<std::mutex> lk(early_prop_origin_mu_);
      if (early_prop_origins_.size() >=
              EarlyHttpPropertiesCache::kDefaultCapacity &&
          early_prop_origins_.find(key) == early_prop_origins_.end()) {
        early_prop_origins_.erase(early_prop_origins_.begin());
      }
      early_prop_origins_[key] = origin;
    }
  }

  void invalidate_early_props(const std::string &key) {
    early_http_props_.invalidate(key);
    if (!key.empty()) {
      std::lock_guard<std::mutex> lk(early_prop_origin_mu_);
      early_prop_origins_.erase(key);
    }
  }

  void confirm_early_props(const std::string &upload_id,
                           const std::string &key,
                           std::string_view etag) {
    early_http_props_.confirm_upload(upload_id, key, etag);
    if (!key.empty()) {
      std::lock_guard<std::mutex> lk(early_prop_origin_mu_);
      early_prop_origins_[key] = EarlyPropOrigin::kPut;
    }
  }

  bool is_early_props_head_origin(const std::string &key) const {
    std::lock_guard<std::mutex> lk(early_prop_origin_mu_);
    auto it = early_prop_origins_.find(key);
    return it != early_prop_origins_.end() &&
           it->second == EarlyPropOrigin::kHead;
  }

  // P75 (G71-P1-01): Freeze and bind one immutable S3SseSnapshot per
  // multipart upload_id across CreateMultipartUpload / UploadPart / UploadPartCopy.
  void bind_mpu_sse_snapshot(const std::string &upload_id,
                             std::shared_ptr<const S3SseSnapshot> snap) {
    if (upload_id.empty() || !snap) return;
    std::lock_guard<std::mutex> lk(mpu_sse_mu_);
    mpu_sse_snapshots_[upload_id] = std::move(snap);
  }

  std::shared_ptr<const S3SseSnapshot> lookup_mpu_sse_snapshot(
      const std::string &upload_id) {
    if (upload_id.empty()) return nullptr;
    std::lock_guard<std::mutex> lk(mpu_sse_mu_);
    auto it = mpu_sse_snapshots_.find(upload_id);
    return (it == mpu_sse_snapshots_.end()) ? nullptr : it->second;
  }

  void erase_mpu_sse_snapshot(const std::string &upload_id) {
    if (upload_id.empty()) return;
    std::lock_guard<std::mutex> lk(mpu_sse_mu_);
    mpu_sse_snapshots_.erase(upload_id);
  }

  bool verify_ambiguous_complete(const std::string &key, uint64_t expected_size,
                                 const std::string &upload_token,
                                 const std::vector<std::string> &part_etags,
                                 const CancelTokenPtr &cancel_token,
                                 std::string *final_etag_out,
                                 const std::string &previous_etag = {});

  int upload_object(const std::string &item_id, const std::string &parent_id,
                    std::string_view name, UploadSource *src, DriveItem *out,
                    UploadSessionState *state,
                    const std::vector<HttpHeader> &preserved_hdrs);

  struct PartChecksumInfo {
    std::string b64;
    uint32_t crc32c = 0;
    uint64_t crc64nvme = 0;
    uint64_t crc64ecma = 0;
    bool has_crc64ecma = false;
    uint64_t len = 0;
  };

  // P34-1 (TosFuse 2c2a3ba0f): Single-pass digest computation for BOTH S3
  // checksum AND SigV4 payload SHA-256 (eliminating redundant disk pre-reads),
  // using zero-copy `raw_iov()` directly when the UploadSource is in RAM.
  static int compute_payload_digests(S3ChecksumMode mode, bool need_sha256,
                                     const std::string &inline_body,
                                     UploadSource *src, uint64_t offset,
                                     uint64_t len, PartChecksumInfo *out,
                                     std::string *sha256_out);

  static int compute_payload_checksum(S3ChecksumMode mode,
                                      const std::string &inline_body,
                                      UploadSource *src, uint64_t offset,
                                      uint64_t len, PartChecksumInfo *out) {
    return compute_payload_digests(mode, /*need_sha256=*/false, inline_body,
                                   src, offset, len, out, nullptr);
  }

  static bool verify_echoed_checksum(S3ChecksumMode mode,
                                     const HttpResponse &resp,
                                     const std::string &expected_b64,
                                     std::string_view op,
                                     std::string_view key,
                                     bool require_echo = false);

  // P46-4: Shared single-PUT helper unifying single-pass SHA-256 + checksum,
  // StorageClass, mtime/btime, singleton ETag validation, and early_http_props_.
  int execute_single_put_object(const std::string &item_id,
                                const std::string &parent_id,
                                std::string_view name, const std::string &key,
                                const std::string &inline_body,
                                UploadSource *src, uint64_t total,
                                time_t ts_now,
                                const CancelTokenPtr &cancel_token,
                                const std::vector<HttpHeader> &preserved_hdrs,
                                DriveItem *out);

  int upload_single_put(const std::string &item_id,
                        const std::string &parent_id, std::string_view name,
                        const std::string &key, UploadSource *src,
                        uint64_t total, DriveItem *out,
                        const CancelTokenPtr &cancel_token,
                        const std::vector<HttpHeader> &preserved_hdrs = {});

  int initiate_multipart(const std::string &key, std::string_view name,
                         time_t now, const std::string &upload_token,
                         const std::vector<HttpHeader> &preserved_hdrs,
                         const CancelTokenPtr &cancel_token,
                         std::string *upload_id_out);

  int upload_multipart_part(const std::string &key,
                            const std::string &upload_id, uint32_t part_num,
                            const std::string &inline_body, UploadSource *src,
                            uint64_t offset, uint64_t len,
                            const CancelTokenPtr &cancel_token,
                            std::string *etag_out,
                            PartChecksumInfo *csum_out = nullptr);

  int validate_complete_multipart_response(
      const std::string &key, const std::string &upload_id,
      const HttpResponse &resp, bool if_none_match,
      bool conditional_complete, S3ChecksumMode csum_mode,
      const std::string &combined_b64,
      const std::vector<PartChecksumInfo> *part_csums,
      size_t expected_part_count, std::string *final_etag_out);

  int complete_multipart(
      const std::string &key, const std::string &upload_id,
      const std::vector<std::string> &part_etags,
      const CancelTokenPtr &cancel_token, std::string *final_etag_out,
      const std::vector<PartChecksumInfo> *part_csums = nullptr,
      bool if_none_match = false);

  void abort_multipart(const std::string &key, const std::string &upload_id) {
    if (upload_id.empty()) return;
    erase_mpu_sse_snapshot(upload_id);
    early_http_props_.abort_upload(upload_id, key);
    invalidate_early_props(key);
    SdkStageGuard stage(SdkRequestStage::kUploadAbort);
    HttpResponse resp;
    (void)send_s3(HttpMethod::kDelete, key, /*bucket_only=*/false,
                  {{"uploadId", upload_id}}, {}, {}, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/false, /*allow_unsigned=*/false, nullptr,
                  &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
  }

  int upload_multipart(const std::string &item_id, const std::string &parent_id,
                       std::string_view name, const std::string &key,
                       UploadSource *src, uint64_t total, DriveItem *out,
                       UploadSessionState *state,
                       const std::vector<HttpHeader> &preserved_hdrs = {});

  void apply_preserved_headers_to_item(const std::vector<HttpHeader> &hdrs,
                                       DriveItem *it,
                                       bool fill_only_missing = false) const;

  DriveItem build_uploaded_item(
      const std::string &item_id, const std::string &parent_id,
      std::string_view name, uint64_t total, const std::string &unquoted_etag,
      time_t now,
      const std::vector<HttpHeader> *preserved_hdrs = nullptr) const;

  int upload_part_copy_range(const std::string &src_key,
                             const std::string &dst_key,
                             const std::string &upload_id, uint32_t part_num,
                             uint64_t range_start, uint64_t range_end_inclusive,
                             const CancelTokenPtr &cancel,
                             std::string *etag_out,
                             std::string_view src_etag = {},
                             PartChecksumInfo *csum_out = nullptr);

  int copy_key_multipart(
      const std::string &src_key, const std::string &dst_key,
      uint64_t total_size, std::string_view dst_name, std::string *etag_out,
      struct timespec *mtime_out,
      const std::vector<HttpHeader> *override_preserved = nullptr,
      std::string_view src_etag = {}, bool if_none_match = false,
      RenameCopyEvidence *evidence_out = nullptr);

  // ICloudDriveApi low-level S3 MPU + UploadPartCopy hooks (P3-3).
  bool supports_multipart_copy() const override {
    return true;
  }

  int s3_init_multipart(const std::string &path, std::string *upload_id_out,
                        std::string *key_out,
                        std::string *upload_token_out) override;

  int s3_upload_part_source(const std::string &key,
                            const std::string &upload_id, uint32_t part_num,
                            UploadSource *src, uint64_t offset, uint64_t len,
                            std::string *etag_out) override {
    if (!src || len == 0) return -EINVAL;
    PartChecksumInfo pcsum;
    int r = upload_multipart_part(key, upload_id, part_num, {}, src, offset,
                                  len, nullptr, etag_out, &pcsum);
    if (r == 0 && (!pcsum.b64.empty() || pcsum.has_crc64ecma)) {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_[upload_id][part_num] = std::move(pcsum);
    }
    return r;
  }

  int s3_upload_part_copy(
      const std::string &src_key, const std::string &dst_key,
      const std::string &upload_id, uint32_t part_num, uint64_t range_start,
      uint64_t range_end_inclusive, std::string *etag_out,
      const std::string &copy_source_if_match = {}) override;

  int s3_complete_multipart(const std::string &key,
                            const std::string &upload_id,
                            const std::string &upload_token,
                            uint64_t total_size,
                            const std::vector<std::string> &part_etags,
                            std::string *final_etag_out) override;

  int s3_abort_multipart(const std::string &key,
                         const std::string &upload_id) override {
    {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_.erase(upload_id);
    }
    abort_multipart(key, upload_id);
    return 0;
  }

  int copy_single_key(const std::string &src_key, const std::string &dst_key,
                      bool replace_metadata,
                      const std::vector<HttpHeader> &extra_meta,
                      std::string *etag_out, struct timespec *mtime_out,
                      std::string_view src_etag = {},
                      bool if_none_match = false,
                      RenameCopyEvidence *evidence_out = nullptr);

  int delete_single_key(const std::string &key,
                        uint64_t shared_deadline_steady_us = 0);

  int delete_keys_batch(const std::vector<std::string> &keys,
                        uint64_t shared_deadline_steady_us = 0);

  int list_all_objects_under_prefix(const std::string &prefix,
                                    std::vector<S3ListObjectEntry> *objs_out);

  int list_all_keys_under_prefix(const std::string &prefix,
                                 std::vector<std::string> *keys_out) {
    keys_out->clear();
    std::vector<S3ListObjectEntry> objs;
    int r = list_all_objects_under_prefix(prefix, &objs);
    if (r < 0) return r;
    keys_out->reserve(objs.size());
    for (auto &o : objs) {
      keys_out->push_back(std::move(o.key));
    }
    return 0;
  }

  bool is_auth_error(const HttpResponse & /*resp*/) const override {
    // S3 uses static AWS4-HMAC-SHA256 credentials (no OAuth token refresh).
    return false;
  }

  // P26 (P0-13): Retry transient S3 HTTP 200 XML `<Error>` bodies (e.g.
  // InternalError / SlowDown / ServiceUnavailable returned mid-stream by
  // CopyObject / UploadPartCopy). Non-idempotent CompleteMultipartUpload passes
  // `allow_retry = false` so it is never retried.
  bool is_retryable(const HttpResponse &resp) const override {
    if (CloudApiBase::is_retryable(resp)) return true;
    if (resp.status == 200 && !resp.body.empty() &&
        resp.body.find("<Error>") != std::string::npos) {
      std::string code = s3_extract_error_code(resp.body);
      return is_retryable_s3_200_error_code(code);
    }
    return false;
  }

  bool is_rate_limited(const HttpResponse &resp) const override {
    if (resp.status == 429) return true;
    if (resp.status == 503 && !resp.body.empty()) {
      std::string code = s3_extract_error_code(resp.body);
      return code == "SlowDown" || code == "Throttling";
    }
    return false;
  }

  bool should_abort_retry(const HttpRequest & /*req*/,
                          const HttpResponse &resp) const override {
    // In multi-endpoint mode, send_s3() owns the retry/failover loop so each
    // retry rotates to the next endpoint and re-signs with its Host header.
    return endpoints_.size() > 1 &&
           (is_rate_limited(resp) || is_retryable(resp));
  }

  int map_s3_error_code(std::string_view code, int http_status) const;

  int map_s3_error(const char *verb, std::string_view key,
                   const HttpResponse &resp) const;

  int error_from_response(const HttpRequest &req,
                          const HttpResponse &resp) const override {
    return map_s3_error(http_method_name(req.method), redact_url(req.url),
                        resp);
  }

  std::atomic<int64_t> &clock_skew_atomic() {
    return provider_shared_ ? provider_shared_->s3_clock_skew_sec
                            : local_clock_skew_sec_;
  }

  std::shared_ptr<CloudProviderShared> provider_shared_;
  std::vector<S3ParsedEndpoint> endpoints_;
  std::string prefix_slash_;
  std::atomic<uint64_t> local_cursor_{0};
  std::atomic<uint64_t> local_token_seq_{0};
  std::atomic<int64_t> local_clock_skew_sec_{0};
  mutable RemoteFastFail local_fast_fail_;
  uint64_t min_part_size_ = kS3MinPartBytes;
  uint64_t test_part_size_override_ = 0;

  std::mutex key_mu_;
  std::mutex mpu_csum_mu_;
  std::unordered_map<std::string, std::map<uint32_t, PartChecksumInfo>>
      mpu_part_csums_;
  std::mutex mpu_sse_mu_;
  std::unordered_map<std::string, std::shared_ptr<const S3SseSnapshot>>
      mpu_sse_snapshots_;
  mutable std::mutex early_prop_origin_mu_;
  std::unordered_map<std::string, EarlyPropOrigin> early_prop_origins_;
  std::string cached_date_stamp_;
  uint64_t cached_cred_hash_ = 0;
  uint8_t cached_signing_key_[32] = {};
  bool cached_key_valid_ = false;
  uint64_t multipart_copy_threshold_ = kS3MaxSinglePutBytes;
  std::shared_ptr<HazardCredentialStore> creds_;
  std::shared_ptr<CloudProviderShared::S3DynamicCredState> dyn_cred_state_;
  bool dyn_cred_registered_ = false;
  mutable std::mutex rename_ev_mu_;
  bool has_last_rename_ev_ = false;
  RenameCopyEvidence last_rename_ev_;
  EarlyHttpPropertiesCache early_http_props_;
  struct SsecProbeContext {
    std::mutex mu;
    bool closed = false;
    CancelTokenPtr cancel = std::make_shared<CancelToken>();
    std::shared_ptr<IHttpTransport> transport;
    CloudDriveConfig cfg;
    std::vector<S3ParsedEndpoint> endpoints;
    std::shared_ptr<HazardCredentialStore> creds;
    std::shared_ptr<S3SseManager> sse_mgr;
  };
  std::shared_ptr<SsecProbeContext> ssec_probe_ctx_;
  std::atomic<bool> ssec_recovery_owned_{false};
  std::shared_ptr<S3SseManager> sse_mgr_;
  std::atomic<int> versioning_check_result_{0};
  std::atomic<bool> root_probed_once_{false};
  std::atomic<uint8_t> prefix_ready_state_{0};       // 0=unknown, 1=ready, 2=failed
  std::atomic<uint8_t> bucket_type_{static_cast<uint8_t>(S3BucketType::kUnknown)};
  std::atomic<int8_t> inplace_metadata_support_{0};  // 0=unknown, 1=supported, -1=unsupported
  std::atomic<int8_t> native_symlink_support_{0};    // 0=unknown, 1=supported, -1=unsupported
  std::atomic<int8_t> part_update_support_{0};       // 0=unknown, 1=supported, -1=unsupported
  int init_cred_error_ = 0;
  std::string init_cred_error_msg_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

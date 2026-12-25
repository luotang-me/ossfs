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


#include "cd_s3_internal.h"
#include "cd_part_update.h"
#include "credentials/creds_provider.h"

namespace OssFileSystem {
namespace clouddrive {


int S3Api::upload_object(const std::string &item_id, const std::string &parent_id,
                    std::string_view name, UploadSource *src, DriveItem *out,
                    UploadSessionState *state,
                    const std::vector<HttpHeader> &preserved_hdrs) {
    const uint64_t total = src ? src->size() : 0;
    const std::string key = item_id_to_key(item_id);
    if (total == 0 ||
        (total <= cfg_.upload_cutoff && total <= kS3MaxSinglePutBytes)) {
      return upload_single_put(item_id, parent_id, name, key, src, total, out,
                               state ? state->cancel_token : nullptr,
                               preserved_hdrs);
    }
    return upload_multipart(item_id, parent_id, name, key, src, total, out,
                            state, preserved_hdrs);
  }



  // P34-1 (TosFuse 2c2a3ba0f): Single-pass digest computation for BOTH S3
  // checksum AND SigV4 payload SHA-256 (eliminating redundant disk pre-reads),
  // using zero-copy `raw_iov()` directly when the UploadSource is in RAM.
int S3Api::compute_payload_digests(S3ChecksumMode mode, bool need_sha256,
                                     const std::string &inline_body,
                                     UploadSource *src, uint64_t offset,
                                     uint64_t len, PartChecksumInfo *out,
                                     std::string *sha256_out) {
    if (out) *out = PartChecksumInfo{};
    if (sha256_out) sha256_out->clear();
    const bool need_csum = (mode != S3ChecksumMode::kNone && out != nullptr);
    const bool need_ecma = (out != nullptr);
    const bool do_sha = (need_sha256 && sha256_out != nullptr);
    if (!need_csum && !need_ecma && !do_sha) return 0;

    S3IncrementalChecksum hasher(mode);
    uint64_t ecma_acc = 0;
    uint64_t total_fed = 0;
    EVP_MD_CTX *sha_ctx = nullptr;
    if (do_sha) {
      sha_ctx = EVP_MD_CTX_new();
      if (!sha_ctx || EVP_DigestInit_ex(sha_ctx, EVP_sha256(), nullptr) != 1) {
        if (sha_ctx) EVP_MD_CTX_free(sha_ctx);
        return -ENOMEM;
      }
    }
    DEFER({
      if (sha_ctx) EVP_MD_CTX_free(sha_ctx);
    });
    auto feed = [&](const void *p, size_t n) -> bool {
      if (n == 0) return true;
      if (need_csum) hasher.update(p, n);
      if (need_ecma) ecma_acc = crc64ecma(p, n, ecma_acc);
      total_fed += static_cast<uint64_t>(n);
      if (sha_ctx && EVP_DigestUpdate(sha_ctx, p, n) != 1) return false;
      return true;
    };

    if (src != nullptr && len > 0) {
      int vc = 0;
      const struct iovec *vi = src->raw_iov(&vc);
      if (vi != nullptr && vc > 0) {
        uint64_t skip = offset;
        uint64_t rem = len;
        for (int i = 0; i < vc && rem > 0; ++i) {
          if (skip >= vi[i].iov_len) {
            skip -= vi[i].iov_len;
            continue;
          }
          const size_t avail = vi[i].iov_len - static_cast<size_t>(skip);
          const size_t take = static_cast<size_t>(std::min<uint64_t>(avail, rem));
          const char *base =
              static_cast<const char *>(vi[i].iov_base) + static_cast<size_t>(skip);
          if (!feed(base, take)) return -EIO;
          skip = 0;
          rem -= take;
        }
        if (rem != 0) return -EIO;
      } else {
        constexpr size_t kBuf = 256 * 1024;
        std::vector<char> tmp(static_cast<size_t>(std::min<uint64_t>(kBuf, len)));
        uint64_t pos = 0;
        while (pos < len) {
          size_t chunk =
              static_cast<size_t>(std::min<uint64_t>(tmp.size(), len - pos));
          ssize_t rd = src->pread(tmp.data(), chunk, offset + pos);
          if (rd <= 0) return rd < 0 ? static_cast<int>(rd) : -EIO;
          if (!feed(tmp.data(), static_cast<size_t>(rd))) return -EIO;
          pos += static_cast<uint64_t>(rd);
        }
      }
    } else if (!inline_body.empty()) {
      if (!feed(inline_body.data(), inline_body.size())) return -EIO;
    }

    if (need_csum) {
      out->b64 = hasher.finalize_base64();
      out->crc32c = hasher.crc32c();
      out->crc64nvme = hasher.crc64nvme();
      out->len = hasher.bytes();
    }
    if (need_ecma) {
      out->crc64ecma = ecma_acc;
      out->has_crc64ecma = true;
      if (out->len == 0) out->len = total_fed;
    }
    if (do_sha) {
      uint8_t digest[EVP_MAX_MD_SIZE];
      unsigned int dlen = 0;
      if (EVP_DigestFinal_ex(sha_ctx, digest, &dlen) != 1 || dlen != 32) {
        return -EIO;
      }
      *sha256_out = bytes_to_hex_lower(digest, dlen);
    }
    return 0;
  }



bool S3Api::verify_echoed_checksum(S3ChecksumMode mode,
                                     const HttpResponse &resp,
                                     const std::string &expected_b64,
                                     std::string_view op,
                                     std::string_view key,
                                     bool require_echo) {
    if (mode == S3ChecksumMode::kNone || expected_b64.empty()) return true;
    std::string_view echoed;
    if (!resp.singleton_header(s3_checksum_header_name(mode), &echoed)) {
      LOG_ERROR("s3 ` duplicate checksum header ` for `", op,
                s3_checksum_header_name(mode), key);
      return false;
    }
    if (echoed.empty()) {
      std::string xml_echo =
          s3_extract_xml_tag(resp.body, s3_checksum_xml_tag(mode));
      if (!xml_echo.empty()) {
        if (xml_echo != expected_b64) {
          LOG_ERROR("s3 ` XML checksum mismatch for `: sent=` echoed=`", op, key,
                    expected_b64, xml_echo);
          return false;
        }
        return true;
      }
      if (require_echo) {
        LOG_ERROR("s3 ` missing echoed checksum header ` for `", op,
                  s3_checksum_header_name(mode), key);
        return false;
      }
      return true;
    }
    if (echoed != expected_b64) {
      LOG_ERROR("s3 ` checksum mismatch for `: sent=` echoed=`", op, key,
                expected_b64, echoed);
      return false;
    }
    return true;
  }



int S3Api::execute_single_put_object(
    const std::string &item_id, const std::string &parent_id,
    std::string_view name, const std::string &key,
    const std::string &inline_body, UploadSource *src, uint64_t total,
    time_t ts_now, const CancelTokenPtr &cancel_token,
    const std::vector<HttpHeader> &preserved_hdrs, DriveItem *out) {
    SdkStageGuard stage(SdkRequestStage::kUploadPart);
    std::vector<HttpHeader> hdrs = preserved_hdrs;
    if (!has_header_ci(hdrs, "Content-Type")) {
      hdrs.push_back({"Content-Type", infer_mime_type(name)});
    }
    if (!has_header_ci(hdrs, "x-amz-meta-mtime")) {
      hdrs.push_back({"x-amz-meta-mtime", std::to_string(ts_now)});
    }
    if (!has_header_ci(hdrs, "x-amz-meta-btime")) {
      hdrs.push_back({"x-amz-meta-btime", std::to_string(ts_now)});
    }
    maybe_add_storage_class(hdrs);

    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const uint64_t src_len = (src != nullptr) ? total : 0;
    const bool has_payload = (src != nullptr && src_len > 0) || !inline_body.empty();
    const bool need_signed_sha = !cfg_.s3_unsigned_payload && has_payload;
    PartChecksumInfo csum_info;
    std::string precomputed_sha;
    if (csum_mode != S3ChecksumMode::kNone || need_signed_sha ||
        (has_payload && src_len <= 64ULL * 1024 * 1024)) {
      int cr = compute_payload_digests(csum_mode, need_signed_sha, inline_body,
                                       src, 0, src_len, &csum_info,
                                       &precomputed_sha);
      if (cr < 0) return cr;
      if (csum_mode != S3ChecksumMode::kNone) {
        hdrs.push_back({"x-amz-checksum-algorithm",
                        s3_checksum_algorithm_header_value(csum_mode)});
        hdrs.push_back({s3_checksum_header_name(csum_mode), csum_info.b64});
      }
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, hdrs,
                    inline_body, src, 0, src_len, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/true, cancel_token,
                    &resp, 0, 0,
                    precomputed_sha.empty() ? nullptr : &precomputed_sha, 0,
                    S3SseScope::kWriteOrInit);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412 && has_header_ci(hdrs, "If-None-Match")) {
        return -EEXIST;
      }
      return map_s3_error("PUT", key, resp);
    }
    if (!verify_echoed_checksum(csum_mode, resp, csum_info.b64, "PUT", key)) {
      return -EIO;
    }
    // P52 (P1-15): Verify server-echoed x-oss/x-tos-hash-crc64ecma on PUT.
    if (csum_info.has_crc64ecma) {
      for (const char *chdr : {"x-oss-hash-crc64ecma", "x-tos-hash-crc64ecma"}) {
        std::string_view sv;
        if (!resp.singleton_header(chdr, &sv)) {
          LOG_ERROR("s3 PUT duplicate ` header for `", chdr, key);
          return -EIO;
        }
        if (!sv.empty()) {
          uint64_t srv = 0;
          if (!parse_u64_sv(sv, &srv) || srv != csum_info.crc64ecma) {
            LOG_ERROR("s3 PUT ` mismatch for `: local=` server='`'", chdr, key,
                      csum_info.crc64ecma, sv);
            return -EIO;
          }
        }
      }
    }
    std::string_view put_etag_sv;
    if (!resp.singleton_header("ETag", &put_etag_sv)) {
      LOG_ERROR("s3 PUT duplicate ETag header for `", key);
      return -EIO;
    }
    // P49 (P0-A22): Reject weak (`W/"..."`), empty, or malformed ETags on PUT.
    std::string put_etag;
    if (!parse_strong_etag(put_etag_sv, &put_etag)) {
      LOG_ERROR("s3 PUT missing or weak ETag '`' for `",
                diagnostic_log::sanitize(put_etag_sv), key);
      return -EIO;
    }
    record_early_props(key, put_etag, extract_preserved_pairs(hdrs),
                       EarlyPropOrigin::kPut);
    if (out) {
      *out = build_uploaded_item(item_id, parent_id, name, total, put_etag,
                                 ts_now, &hdrs);
    }
    return 0;
  }

int S3Api::upload_single_put(const std::string &item_id,
                        const std::string &parent_id, std::string_view name,
                        const std::string &key, UploadSource *src,
                        uint64_t total, DriveItem *out,
                        const CancelTokenPtr &cancel_token,
                        const std::vector<HttpHeader> &preserved_hdrs) {
    const time_t now = time(nullptr);
    // P58 (N-P1-01): Pass UploadSource directly (ZERO 64 MiB copy/alloc!).
    // PhotonHttpTransport inspects req.body_source->raw_iov() / raw_fd() to
    // engage SO_ZEROCOPY / MSG_ZEROCOPY or sendfile directly from source memory.
    return execute_single_put_object(item_id, parent_id, name, key,
                                     std::string{}, src, total, now,
                                     cancel_token, preserved_hdrs, out);
  }



int S3Api::initiate_multipart(const std::string &key, std::string_view name,
                         time_t now, const std::string &upload_token,
                         const std::vector<HttpHeader> &preserved_hdrs,
                         const CancelTokenPtr &cancel_token,
                         std::string *upload_id_out) {
    SdkStageGuard stage(SdkRequestStage::kUploadInitiate);
    std::vector<HttpHeader> hdrs = preserved_hdrs;
    if (!has_header_ci(hdrs, "Content-Type")) {
      hdrs.push_back({"Content-Type", infer_mime_type(name)});
    }
    if (!has_header_ci(hdrs, "x-amz-meta-mtime")) {
      hdrs.push_back({"x-amz-meta-mtime", std::to_string(now)});
    }
    if (!has_header_ci(hdrs, "x-amz-meta-btime")) {
      hdrs.push_back({"x-amz-meta-btime", std::to_string(now)});
    }
    maybe_add_storage_class(hdrs);
    if (!upload_token.empty()) {
      hdrs.push_back({"x-amz-meta-ossfs-upload-token", upload_token});
    }
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    if (csum_mode != S3ChecksumMode::kNone) {
      hdrs.push_back({"x-amz-checksum-algorithm",
                      s3_checksum_algorithm_header_value(csum_mode)});
      if (csum_mode == S3ChecksumMode::kCrc64Nvme) {
        hdrs.push_back({"x-amz-checksum-type", "FULL_OBJECT"});
      }
    }
    // P75 (G71-P1-01): Freeze one immutable SSE snapshot for this multipart
    // session and bind it to upload_id so every UploadPart / UploadPartCopy
    // uses the exact same SSE/SSE-C key even if key files rotate mid-upload.
    if (sse_mgr_ && sse_mgr_->is_failed_closed() &&
        !cfg_.s3_sse_c_key_file.empty()) {
      std::string rec_err;
      (void)sse_mgr_->maybe_reload_if_changed(&rec_err);
    }
    auto frozen_sse = sse_mgr_ ? sse_mgr_->freeze_snapshot() : nullptr;
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                    {{"uploads", ""}}, hdrs, {}, nullptr, 0, 0, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/false,
                    cancel_token, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kWriteOrInit, frozen_sse.get());
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("POST", key, resp);
    std::string uid = s3_extract_xml_tag(resp.body, "UploadId");
    if (uid.empty()) {
      LOG_ERROR("s3: InitiateMultipartUpload missing <UploadId> for `", key);
      return -EIO;
    }
    *upload_id_out = std::move(uid);
    bind_mpu_sse_snapshot(*upload_id_out, std::move(frozen_sse));
    // P33-1 (TosFuse 58c97957e / 75ddc33b0): Stage multipart HTTP headers by
    // upload_id only — never publish into confirmed cache until CompleteUpload
    // commits a non-empty final ETag.
    early_http_props_.put_pending(*upload_id_out, key,
                                  extract_preserved_pairs(hdrs));
    return 0;
  }



int S3Api::upload_multipart_part(const std::string &key,
                            const std::string &upload_id, uint32_t part_num,
                            const std::string &inline_body, UploadSource *src,
                            uint64_t offset, uint64_t len,
                            const CancelTokenPtr &cancel_token,
                            std::string *etag_out,
                            PartChecksumInfo *csum_out) {
    SdkStageGuard stage(SdkRequestStage::kUploadPart);
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool need_signed_sha =
        !cfg_.s3_unsigned_payload &&
        ((src != nullptr && len > 0) || !inline_body.empty());
    std::vector<HttpHeader> hdrs;
    PartChecksumInfo csum_info;
    std::string precomputed_sha;
    // P60 (N-P1-12): Always compute per-part CRC64-ECMA when csum_out is
    // requested (regardless of s3_checksum_mode=none and without arbitrary
    // 64 MiB skip) so CompleteMultipartUpload CRC64 verification is live!
    if (csum_mode != S3ChecksumMode::kNone || need_signed_sha ||
        csum_out != nullptr) {
      int cr = compute_payload_digests(csum_mode, need_signed_sha, inline_body,
                                       src, offset, len, &csum_info,
                                       &precomputed_sha);
      if (cr < 0) return cr;
      if (csum_mode != S3ChecksumMode::kNone) {
        hdrs.push_back({"x-amz-checksum-algorithm",
                        s3_checksum_algorithm_header_value(csum_mode)});
        hdrs.push_back({s3_checksum_header_name(csum_mode), csum_info.b64});
      }
    }
    auto frozen_sse = lookup_mpu_sse_snapshot(upload_id);
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false,
                    {{"partNumber", std::to_string(part_num)},
                     {"uploadId", upload_id}},
                    hdrs, inline_body, src, offset, len, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/true, cancel_token,
                    &resp, 0, 0,
                    precomputed_sha.empty() ? nullptr : &precomputed_sha, 0,
                    S3SseScope::kObjectData, frozen_sse.get());
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("PUT", key, resp);
    if (!verify_echoed_checksum(csum_mode, resp, csum_info.b64, "UploadPart",
                                key)) {
      return -EIO;
    }
    if (csum_info.has_crc64ecma) {
      for (const char *chdr : {"x-oss-hash-crc64ecma", "x-tos-hash-crc64ecma"}) {
        std::string_view sv;
        if (!resp.singleton_header(chdr, &sv)) {
          LOG_ERROR("s3 UploadPart duplicate ` header for `", chdr, key);
          return -EIO;
        }
        if (!sv.empty()) {
          uint64_t srv = 0;
          if (!parse_u64_sv(sv, &srv) || srv != csum_info.crc64ecma) {
            LOG_ERROR("s3 UploadPart ` mismatch for `: local=` server='`'",
                      chdr, key, csum_info.crc64ecma, sv);
            return -EIO;
          }
        }
      }
    }
    std::string_view et_sv;
    if (!resp.singleton_header("ETag", &et_sv)) {
      LOG_ERROR("s3 UploadPart duplicate ETag header for `", key);
      return -EIO;
    }
    std::string et = strip_etag_quotes(et_sv);
    if (et.empty()) {
      LOG_ERROR("s3: UploadPart ` missing ETag for `", part_num, key);
      return -EIO;
    }
    *etag_out = std::move(et);
    if (csum_out) *csum_out = std::move(csum_info);
    return 0;
  }



int S3Api::validate_complete_multipart_response(
    const std::string &key, const std::string &upload_id,
    const HttpResponse &resp, bool if_none_match, bool conditional_complete,
    S3ChecksumMode csum_mode, const std::string &combined_b64,
    const std::vector<PartChecksumInfo> *part_csums, size_t expected_part_count,
    std::string *final_etag_out) {
    if (!resp.ok()) {
      if (conditional_complete && (resp.status == 412 || resp.status == 409)) {
        invalidate_early_props(key);
        return -ESTALE;
      }
      if (if_none_match && (resp.status == 412 || resp.status == 409)) {
        return -EEXIST;
      }
      return map_s3_error("POST", key, resp);
    }
    if (conditional_complete && resp.status != 200) {
      LOG_ERROR("s3: CompleteMultipartConditional unexpected HTTP ` for `",
                resp.status, key);
      return -EIO;
    }

    // Check embedded HTTP 200 JSON or XML <Error> fail-closed.
    size_t first_nb = resp.body.find_first_not_of(" \t\r\n");
    const bool is_json_body =
        (first_nb != std::string::npos && resp.body[first_nb] == '{');

    std::string body_et;
    if (is_json_body) {
      if (CredentialsParser::validate_json_unique_keys(resp.body) != 0) {
        LOG_ERROR("s3: CompleteMultipartUpload duplicate/malformed JSON keys for `",
                  key);
        return -EIO;
      }
      auto jdoc = parse_json(resp.body);
      if (!jdoc) {
        LOG_ERROR("s3: CompleteMultipartUpload invalid JSON body for `", key);
        return -EIO;
      }
      if (jdoc["Code"] || jdoc["Error"]) {
        std::string jcode = json_str(jdoc["Code"]);
        if (jcode.empty() && jdoc["Error"]) {
          jcode = json_str(jdoc["Error"]["Code"]);
        }
        if (conditional_complete &&
            (jcode == "PreconditionFailed" || jcode == "ConditionNotMet" ||
             jcode == "UpdateConflict" || jcode == "MismatchObject")) {
          invalidate_early_props(key);
          return -ESTALE;
        }
        if (if_none_match && (jcode == "PreconditionFailed" ||
                              jcode == "ConditionalRequestConflict")) {
          return -EEXIST;
        }
        return jcode.empty() ? -EIO : map_s3_error_code(jcode, 500);
      }
      if (jdoc["Bucket"]) {
        std::string jb = json_str(jdoc["Bucket"]);
        if (!jb.empty() && jb != cfg_.s3_bucket) {
          LOG_ERROR("s3: CompleteMultipartUpload JSON Bucket mismatch: expected=` got=`",
                    cfg_.s3_bucket, jb);
          return -EIO;
        }
      }
      if (jdoc["Key"]) {
        std::string jk = json_str(jdoc["Key"]);
        if (!jk.empty() && jk != key && s3_url_decode(jk, false) != key) {
          LOG_ERROR("s3: CompleteMultipartUpload JSON Key mismatch: expected=` got=`",
                    key, jk);
          return -EIO;
        }
      }
      if (jdoc["ETag"]) {
        std::string raw_jet = json_str(jdoc["ETag"]);
        if (!raw_jet.empty() && !parse_strong_etag(raw_jet, &body_et)) {
          LOG_ERROR("s3: CompleteMultipartUpload weak/invalid JSON ETag rejected for `",
                    key);
          return -EIO;
        }
      }
    } else {
      // S3 CompleteMultipartUpload may return HTTP 200 with an <Error> body.
      // P49 (P0-A21): Fail closed on duplicate/malformed <Error><Code> XML!
      std::string err_code;
      bool err_malformed = false;
      if (s3_extract_error_code_strict(resp.body, &err_code, &err_malformed)) {
        if (err_malformed) {
          LOG_ERROR("s3: CompleteMultipartUpload malformed/duplicate 200 <Error> for `",
                    key);
          return -EIO;
        }
        LOG_ERROR("s3: CompleteMultipartUpload 200-Error ` for `", err_code, key);
        if (conditional_complete &&
            (err_code == "PreconditionFailed" || err_code == "ConditionNotMet" ||
             err_code == "UpdateConflict" || err_code == "MismatchObject")) {
          invalidate_early_props(key);
          return -ESTALE;
        }
        if (if_none_match && (err_code == "PreconditionFailed" ||
                              err_code == "ConditionalRequestConflict")) {
          return -EEXIST;
        }
        return map_s3_error_code(err_code, 500);
      }
      if (!combined_b64.empty()) {
        std::string xml_csum;
        auto csum_st = extract_singleton_xml_tag(
            resp.body, s3_checksum_xml_tag(csum_mode), &xml_csum);
        if (csum_st == XmlSingletonStatus::kDuplicate ||
            csum_st == XmlSingletonStatus::kMalformed) {
          LOG_ERROR("s3 CompleteMultipartUpload duplicate/malformed checksum XML for `",
                    key);
          return -EIO;
        }
        if (csum_st == XmlSingletonStatus::kOk && !xml_csum.empty() &&
            xml_csum != combined_b64) {
          LOG_ERROR("s3 CompleteMultipartUpload checksum mismatch for `: sent=` xml=`",
                    key, combined_b64, xml_csum);
          return -EIO;
        }
        if (!verify_echoed_checksum(csum_mode, resp, combined_b64,
                                    "CompleteMultipartUpload", key)) {
          return -EIO;
        }
      }
      // P41-7 + P49 (P0-A21): Strictly inspect XmlSingletonStatus for <Bucket>,
      // <Key>, and <ETag> so duplicate/malformed tags NEVER fail open!
      std::string xml_bucket;
      auto bkt_st = extract_singleton_xml_tag(resp.body, "Bucket", &xml_bucket);
      if (bkt_st == XmlSingletonStatus::kDuplicate ||
          bkt_st == XmlSingletonStatus::kMalformed) {
        LOG_ERROR("s3: CompleteMultipartUpload duplicate/malformed <Bucket> for `",
                  key);
        return -EIO;
      }
      if (bkt_st == XmlSingletonStatus::kOk && !xml_bucket.empty() &&
          xml_bucket != cfg_.s3_bucket) {
        LOG_ERROR("s3: CompleteMultipartUpload Bucket mismatch: expected=` got=`",
                  cfg_.s3_bucket, xml_bucket);
        return -EIO;
      }
      std::string xml_key;
      auto key_st = extract_singleton_xml_tag(resp.body, "Key", &xml_key);
      if (key_st == XmlSingletonStatus::kDuplicate ||
          key_st == XmlSingletonStatus::kMalformed) {
        LOG_ERROR("s3: CompleteMultipartUpload duplicate/malformed <Key> for `",
                  key);
        return -EIO;
      }
      if (key_st == XmlSingletonStatus::kOk && !xml_key.empty() &&
          xml_key != key) {
        std::string decoded_xml_key = s3_url_decode(xml_key, false);
        if (decoded_xml_key != key) {
          LOG_ERROR("s3: CompleteMultipartUpload Key mismatch: expected=` got=`",
                    key, xml_key);
          return -EIO;
        }
      }
      std::string raw_xml_et;
      auto et_st = extract_singleton_xml_tag(resp.body, "ETag", &raw_xml_et);
      if (et_st == XmlSingletonStatus::kDuplicate ||
          et_st == XmlSingletonStatus::kMalformed) {
        LOG_ERROR("s3: CompleteMultipartUpload duplicate/malformed <ETag> for `",
                  key);
        return -EIO;
      }
      if (et_st == XmlSingletonStatus::kOk && !raw_xml_et.empty()) {
        if (!parse_strong_etag(raw_xml_et, &body_et)) {
          LOG_ERROR("s3: CompleteMultipartUpload weak/invalid XML ETag rejected for `",
                    key);
          return -EIO;
        }
      }
    }

    std::string_view hdr_etag_sv;
    if (!resp.singleton_header("ETag", &hdr_etag_sv)) {
      LOG_ERROR("s3: CompleteMultipartUpload duplicate ETag header for `", key);
      return -EIO;
    }
    // P52 (P2-21): Fail closed on duplicate x-amz-version-id / x-tos-version-id.
    std::string_view ver_id_sv;
    if (!resp.singleton_header("x-amz-version-id", &ver_id_sv)) {
      LOG_ERROR("s3: CompleteMultipartUpload duplicate x-amz-version-id for `",
                key);
      return -EIO;
    }
    std::string_view tos_ver_id_sv;
    if (!resp.singleton_header("x-tos-version-id", &tos_ver_id_sv)) {
      LOG_ERROR("s3: CompleteMultipartUpload duplicate x-tos-version-id for `",
                key);
      return -EIO;
    }
    // P52 (P1-15): Combine per-part CRC64-ECMA and verify echoed full-object
    // x-oss/x-tos-hash-crc64ecma if returned by the server.
    if (part_csums != nullptr && !part_csums->empty() &&
        part_csums->size() == expected_part_count) {
      bool all_ecma = true;
      for (const auto &pc : *part_csums) {
        if (!pc.has_crc64ecma) {
          all_ecma = false;
          break;
        }
      }
      if (all_ecma) {
        uint64_t combined_ecma = (*part_csums)[0].crc64ecma;
        for (size_t i = 1; i < part_csums->size(); ++i) {
          combined_ecma = crc64ecma_combine(
              combined_ecma, (*part_csums)[i].crc64ecma, (*part_csums)[i].len);
        }
        for (const char *chdr :
             {"x-oss-hash-crc64ecma", "x-tos-hash-crc64ecma"}) {
          std::string_view sv;
          if (!resp.singleton_header(chdr, &sv)) {
            LOG_ERROR("s3: CompleteMultipartUpload duplicate ` for `", chdr,
                      key);
            return -EIO;
          }
          if (!sv.empty()) {
            uint64_t srv = 0;
            if (!parse_u64_sv(sv, &srv) || srv != combined_ecma) {
              LOG_ERROR(
                  "s3: CompleteMultipartUpload ` mismatch for `: combined=` "
                  "server='`'",
                  chdr, key, combined_ecma, sv);
              return -EIO;
            }
          }
        }
      }
    }
    std::string hdr_et;
    if (!hdr_etag_sv.empty()) {
      if (!parse_strong_etag(hdr_etag_sv, &hdr_et)) {
        LOG_ERROR("s3: CompleteMultipartUpload weak/invalid HTTP ETag rejected for `",
                  key);
        return -EIO;
      }
    }
    if (!body_et.empty() && !hdr_et.empty() && body_et != hdr_et) {
      LOG_ERROR("s3: CompleteMultipartUpload body/HTTP ETag conflict for `: ` vs `",
                key, body_et, hdr_et);
      return -EIO;
    }
    std::string et = !body_et.empty() ? body_et : hdr_et;
    if (et.empty()) {
      LOG_ERROR("s3: CompleteMultipartUpload missing ETag for `", key);
      return -EIO;
    }
    if (conditional_complete) {
      invalidate_early_props(key);
    } else {
      early_http_props_.confirm_upload(upload_id, key, et);
      {
        std::lock_guard<std::mutex> lk(early_prop_origin_mu_);
        early_prop_origins_[key] = EarlyPropOrigin::kPut;
      }
    }
    if (final_etag_out) {
      *final_etag_out = std::move(et);
    }
    return 0;
  }

int S3Api::complete_multipart(
    const std::string &key, const std::string &upload_id,
    const std::vector<std::string> &part_etags,
    const CancelTokenPtr &cancel_token, std::string *final_etag_out,
    const std::vector<PartChecksumInfo> *part_csums, bool if_none_match) {
    SdkStageGuard stage(SdkRequestStage::kUploadComplete);
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool have_csums =
        (csum_mode != S3ChecksumMode::kNone) && part_csums != nullptr &&
        part_csums->size() == part_etags.size();
    std::string xml = "<CompleteMultipartUpload>";
    for (size_t i = 0; i < part_etags.size(); i++) {
      xml += "<Part><PartNumber>";
      xml += std::to_string(i + 1);
      xml += "</PartNumber><ETag>";
      xml += s3_xml_escape(quote_etag(part_etags[i]));
      xml += "</ETag>";
      if (have_csums && !(*part_csums)[i].b64.empty()) {
        const char *tag = s3_checksum_xml_tag(csum_mode);
        xml += "<";
        xml += tag;
        xml += ">";
        xml += s3_xml_escape((*part_csums)[i].b64);
        xml += "</";
        xml += tag;
        xml += ">";
      }
      xml += "</Part>";
    }
    xml += "</CompleteMultipartUpload>";

    std::vector<HttpHeader> hdrs = {{"Content-Type", "application/xml"}};
    if (if_none_match) {
      hdrs.push_back({"If-None-Match", "*"});
    }
    std::string combined_b64;
    if (have_csums && !part_csums->empty()) {
      if (csum_mode == S3ChecksumMode::kCrc32c) {
        std::vector<uint32_t> crcs;
        crcs.reserve(part_csums->size());
        for (const auto &pc : *part_csums) crcs.push_back(pc.crc32c);
        combined_b64 = s3_composite_crc32c_base64(crcs);
      } else if (csum_mode == S3ChecksumMode::kCrc64Nvme) {
        uint64_t acc = (*part_csums)[0].crc64nvme;
        for (size_t i = 1; i < part_csums->size(); ++i) {
          acc = crc64nvme_combine(acc, (*part_csums)[i].crc64nvme,
                                  (*part_csums)[i].len);
        }
        combined_b64 = crc64nvme_to_base64(acc);
        hdrs.push_back({"x-amz-checksum-type", "FULL_OBJECT"});
      }
      if (!combined_b64.empty()) {
        hdrs.push_back({s3_checksum_header_name(csum_mode), combined_b64});
      }
    }

    // P17 (P0-2) + P46-2: CompleteMultipartUpload is non-idempotent and must
    // NEVER send SSE/SSE-C headers (S3SseScope::kNone).
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                    {{"uploadId", upload_id}}, hdrs, xml, nullptr, 0, 0,
                    nullptr, /*allow_retry=*/false, /*allow_unsigned=*/false,
                    cancel_token, &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
    erase_mpu_sse_snapshot(upload_id);
    if (r < 0) return r;
    return validate_complete_multipart_response(
        key, upload_id, resp, if_none_match, /*conditional_complete=*/false,
        csum_mode, combined_b64, part_csums, part_etags.size(), final_etag_out);
  }



int S3Api::upload_multipart(const std::string &item_id, const std::string &parent_id,
                       std::string_view name, const std::string &key,
                       UploadSource *src, uint64_t total, DriveItem *out,
                       UploadSessionState *state,
                       const std::vector<HttpHeader> &preserved_hdrs) {
    const CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
    const time_t now = time(nullptr);

    uint64_t part_size =
        test_part_size_override_ > 0
            ? test_part_size_override_
            : std::max<uint64_t>(cfg_.upload_chunk_size, min_part_size_);
    if (part_size == 0) part_size = min_part_size_;
    if ((total + part_size - 1) / part_size > kS3MaxParts) {
      uint64_t min_for_limit = (total + kS3MaxParts - 1) / kS3MaxParts;
      constexpr uint64_t kAlign = 1024ULL * 1024;
      part_size = ((min_for_limit + kAlign - 1) / kAlign) * kAlign;
    }
    const size_t num_parts =
        static_cast<size_t>((total + part_size - 1) / part_size);
    if (num_parts == 0 || num_parts > kS3MaxParts) return -EFBIG;

    const std::string upload_token =
        cfg_.s3_verify_ambiguous_complete ? next_upload_token() : std::string{};
    std::string upload_id;
    int r = initiate_multipart(key, name, now, upload_token, preserved_hdrs,
                               cancel, &upload_id);
    if (r < 0) return r;
    if (state) {
      state->session_url = upload_id;
      state->committed_offset = 0;
      state->uploaded_parts.clear();
      state->emit_checkpoint();
    }

    std::vector<std::string> part_etags(num_parts);
    std::vector<PartChecksumInfo> part_csums(num_parts);
    std::atomic<size_t> next_idx{0};
    std::atomic<int> first_err{0};
    std::mutex cp_mu;

    auto run_part = [&](size_t idx) -> int {
      if (cancel && cancel->is_cancelled()) return -ECANCELED;
      if (first_err.load(std::memory_order_acquire) < 0) return -ECANCELED;
      const uint64_t off = static_cast<uint64_t>(idx) * part_size;
      const uint64_t len = std::min<uint64_t>(part_size, total - off);

      // P58 (N-P1-01): Stream directly from UploadSource (raw_iov / raw_fd)
      // without allocating/copying up to 64 MiB inline_buf per part!
      std::string etag;
      PartChecksumInfo pcsum;
      int pr = upload_multipart_part(key, upload_id,
                                     static_cast<uint32_t>(idx + 1),
                                     std::string{}, src, off, len, cancel,
                                     &etag, &pcsum);
      if (pr < 0) return pr;
      part_etags[idx] = std::move(etag);
      part_csums[idx] = std::move(pcsum);
      if (state) {
        std::lock_guard<std::mutex> lk(cp_mu);
        state->uploaded_parts.push_back(static_cast<uint64_t>(idx + 1));
        state->committed_offset += len;
        state->emit_checkpoint();
      }
      return 0;
    };

    const size_t workers = std::min<size_t>(
        num_parts, std::clamp<size_t>(cfg_.upload_concurrency, 1, 16));
    if (workers <= 1 || photon::CURRENT == nullptr) {
      for (size_t idx = 0; idx < num_parts; idx++) {
        int pr = run_part(idx);
        if (pr < 0) {
          first_err.store(pr, std::memory_order_release);
          break;
        }
      }
    } else {
      std::vector<photon::join_handle *> handles;
      handles.reserve(workers);
      for (size_t w = 0; w < workers; w++) {
        handles.push_back(photon::thread_enable_join(
            photon::thread_create11([&]() {
              while (true) {
                if (first_err.load(std::memory_order_acquire) < 0) break;
                size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                if (idx >= num_parts) break;
                int pr = run_part(idx);
                if (pr < 0) {
                  int expected = 0;
                  first_err.compare_exchange_strong(expected, pr,
                                                    std::memory_order_acq_rel);
                  break;
                }
              }
            })));
      }
      for (auto *jh : handles) {
        if (jh) photon::thread_join(jh);
      }
    }

    int err = first_err.load(std::memory_order_acquire);
    if (err < 0) {
      abort_multipart(key, upload_id);
      return err;
    }

    std::string final_etag;
    r = complete_multipart(key, upload_id, part_etags, cancel, &final_etag,
                           &part_csums);
    // P60 (N-P1-12): Pass prior cached ETag as previous_etag to prevent false
    // positive ambiguous-complete verification against a pre-existing object.
    std::string prev_etag;
    {
      std::vector<HttpHeader> prev_h;
      if (early_http_props_.try_get_etag(key, &prev_etag)) {
        // use cached previous ETag
      }
    }
    if (r < 0 && cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      if (verify_ambiguous_complete(key, total, upload_token, part_etags,
                                    cancel, &final_etag, prev_etag)) {
        confirm_early_props(upload_id, key, final_etag);
        r = 0;
      }
    }
    if (r < 0) {
      abort_multipart(key, upload_id);
      return r;
    }
    if (out) {
      *out = build_uploaded_item(item_id, parent_id, name, total, final_etag,
                                 now, &preserved_hdrs);
    }
    return 0;
  }

void S3Api::apply_preserved_headers_to_item(const std::vector<HttpHeader> &hdrs,
                                            DriveItem *it,
                                            bool fill_only_missing) const {
    if (!it) return;
    auto find_hdr = [&](std::string_view key) -> std::string_view {
      for (const auto &h : hdrs) {
        if (ascii_equals_ignore_case(h.name, key)) return h.value;
      }
      return {};
    };
    uint64_t parsed = 0;
    if ((!fill_only_missing || !it->has_posix_mode) &&
        parse_u64_sv(find_hdr("x-amz-meta-ossfs-mode"), &parsed)) {
      const uint32_t candidate =
          static_cast<uint32_t>(parsed & (S_IFMT | 07777ULL));
      if (is_valid_st_mode(candidate)) {
        it->has_posix_mode = true;
        it->posix_mode = candidate;
      }
    }
    if ((!fill_only_missing || !it->has_posix_uid) &&
        parse_u64_sv(find_hdr("x-amz-meta-ossfs-uid"), &parsed)) {
      it->has_posix_uid = true;
      it->posix_uid = static_cast<uint32_t>(parsed);
    }
    if ((!fill_only_missing || !it->has_posix_gid) &&
        parse_u64_sv(find_hdr("x-amz-meta-ossfs-gid"), &parsed)) {
      it->has_posix_gid = true;
      it->posix_gid = static_cast<uint32_t>(parsed);
    }
    if ((!fill_only_missing || !it->has_posix_rdev) &&
        parse_u64_sv(find_hdr("x-amz-meta-ossfs-rdev"), &parsed)) {
      it->has_posix_rdev = true;
      it->posix_rdev = parsed;
    }
    if ((!fill_only_missing || !it->has_posix_atime) &&
        parse_u64_sv(find_hdr("x-amz-meta-atime"), &parsed) && parsed > 0) {
      it->has_posix_atime = true;
      long at_ns = 0;
      uint64_t parsed_ns = 0;
      if (parse_u64_sv(find_hdr("x-amz-meta-atime-ns"), &parsed_ns) &&
          parsed_ns < 1000000000ULL) {
        at_ns = static_cast<long>(parsed_ns);
      }
      it->posix_atime = timespec{static_cast<time_t>(parsed), at_ns};
    }
    if ((!fill_only_missing || it->btime.tv_sec == 0) &&
        parse_u64_sv(find_hdr("x-amz-meta-btime"), &parsed) && parsed > 0) {
      it->btime = timespec{static_cast<time_t>(parsed), 0};
    }
    if (!fill_only_missing) {
      std::string_view hl_grp = find_hdr(HardlinkRegistry::kHdrGroup);
      if (!hl_grp.empty()) {
        it->hardlink_group.assign(hl_grp.data(), hl_grp.size());
        std::string_view hl_role = find_hdr(HardlinkRegistry::kHdrRole);
        it->hardlink_role.assign(hl_role.data(), hl_role.size());
        std::string_view hl_anc = find_hdr(HardlinkRegistry::kHdrAnchor);
        it->hardlink_anchor.assign(hl_anc.data(), hl_anc.size());
        std::string_view hl_refs = find_hdr(HardlinkRegistry::kHdrRefs);
        if (!hl_refs.empty()) {
          it->hardlink_refs = HardlinkRegistry::decode_refs(hl_refs);
        }
      }
      for (const auto &h : hdrs) {
        std::string low = to_lower_ascii(h.name);
        if (low.size() > 16 && low.compare(0, 16, "x-amz-meta-user-") == 0) {
          it->user_xattrs["user." + low.substr(16)] =
              s3_url_decode(h.value, /*plus_as_space=*/false);
        } else if (low == "x-amz-meta-ossfs-xattrs-b64" && !h.value.empty()) {
          std::string json;
          if (PosixAclHelper::base64_decode(h.value, &json)) {
            size_t pos = 0;
            while (pos < json.size()) {
              size_t q1 = json.find('"', pos);
              if (q1 == std::string::npos) break;
              size_t q2 = json.find('"', q1 + 1);
              if (q2 == std::string::npos) break;
              size_t col = json.find(':', q2 + 1);
              if (col == std::string::npos) break;
              size_t q3 = json.find('"', col + 1);
              if (q3 == std::string::npos) break;
              size_t q4 = json.find('"', q3 + 1);
              if (q4 == std::string::npos) break;
              std::string dk, dv;
              if (PosixAclHelper::base64_decode(
                      std::string_view(json).substr(q1 + 1, q2 - q1 - 1),
                      &dk) &&
                  PosixAclHelper::base64_decode(
                      std::string_view(json).substr(q3 + 1, q4 - q3 - 1),
                      &dv) &&
                  !dk.empty()) {
                it->user_xattrs[std::move(dk)] = std::move(dv);
              }
              pos = q4 + 1;
            }
          }
        } else if (low == "x-amz-meta-ossfs-acl-access" && !h.value.empty()) {
          std::string dec;
          if (PosixAclHelper::base64_decode(h.value, &dec) && !dec.empty()) {
            it->user_xattrs["system.posix_acl_access"] = std::move(dec);
          }
        } else if (low == "x-amz-meta-ossfs-acl-default" && !h.value.empty()) {
          std::string dec;
          if (PosixAclHelper::base64_decode(h.value, &dec) && !dec.empty()) {
            it->user_xattrs["system.posix_acl_default"] = std::move(dec);
          }
        }
      }
      it->user_xattrs_loaded = true;
    }
  }

DriveItem S3Api::build_uploaded_item(
    const std::string &item_id, const std::string &parent_id,
    std::string_view name, uint64_t total, const std::string &unquoted_etag,
    time_t now, const std::vector<HttpHeader> *preserved_hdrs) const {
    DriveItem it;
    it.id = item_id;
    it.parent_id = parent_id;
    it.name = std::string(name);
    it.is_dir = false;
    it.size = total;
    it.mtime = timespec{now, 0};
    it.btime = it.mtime;
    it.version = unquoted_etag;
    it.etag = quote_etag(unquoted_etag);
    if (is_hex_md5(unquoted_etag)) {
      it.content_hash = to_lower_ascii(unquoted_etag);
    }
    if (preserved_hdrs != nullptr) {
      apply_preserved_headers_to_item(*preserved_hdrs, &it,
                                      /*fill_only_missing=*/false);
    }
    return it;
  }


int S3Api::upload_part_copy_range(
    const std::string &src_key, const std::string &dst_key,
    const std::string &upload_id, uint32_t part_num, uint64_t range_start,
    uint64_t range_end_inclusive, const CancelTokenPtr &cancel,
    std::string *etag_out, std::string_view src_etag,
    S3Api::PartChecksumInfo *csum_out) {
    SdkStageGuard stage(SdkRequestStage::kUploadPart);
    if (range_end_inclusive < range_start) return -EINVAL;
    std::string copy_src = "/" + url_encode(cfg_.s3_bucket, false) + "/" +
                           url_encode(src_key, /*keep_slash=*/true);
    std::string range_hdr = "bytes=" + std::to_string(range_start) + "-" +
                            std::to_string(range_end_inclusive);
    std::vector<HttpHeader> hdrs = {
        {"x-amz-copy-source", copy_src},
        {"x-amz-copy-source-range", range_hdr},
    };
    if (!src_etag.empty() && src_etag.compare(0, 6, "local:") != 0) {
      hdrs.push_back({"x-amz-copy-source-if-match", quote_etag(src_etag)});
    }
    auto frozen_sse = lookup_mpu_sse_snapshot(upload_id);
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false,
                    {{"partNumber", std::to_string(part_num)},
                     {"uploadId", upload_id}},
                    hdrs, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, cancel, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kCopyWithSource, frozen_sse.get());
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("PUT", dst_key, resp);
    std::string err_code;
    bool err_malformed = false;
    if (s3_extract_error_code_strict(resp.body, &err_code, &err_malformed)) {
      if (err_malformed) return -EIO;
      return map_s3_error_code(err_code, 500);
    }
    // P46-5 + P49 (P0-A21/A22): Strict singleton_header() & singleton XML tag
    // for ETag and checksum headers, rejecting duplicate/malformed/weak tags.
    std::string_view hdr_etag_sv;
    if (!resp.singleton_header("ETag", &hdr_etag_sv)) {
      LOG_ERROR("s3 UploadPartCopy duplicate ETag header for `", dst_key);
      return -EIO;
    }
    std::string raw_xml_et;
    auto et_st = extract_singleton_xml_tag(resp.body, "ETag", &raw_xml_et);
    if (et_st == XmlSingletonStatus::kDuplicate ||
        et_st == XmlSingletonStatus::kMalformed) {
      LOG_ERROR("s3 UploadPartCopy duplicate/malformed <ETag> for `", dst_key);
      return -EIO;
    }
    std::string xml_et;
    if (et_st == XmlSingletonStatus::kOk && !raw_xml_et.empty()) {
      if (!parse_strong_etag(raw_xml_et, &xml_et)) {
        LOG_ERROR("s3 UploadPartCopy weak/invalid XML ETag rejected for `",
                  dst_key);
        return -EIO;
      }
    }
    std::string hdr_et;
    if (!hdr_etag_sv.empty()) {
      if (!parse_strong_etag(hdr_etag_sv, &hdr_et)) {
        LOG_ERROR("s3 UploadPartCopy weak/invalid HTTP ETag rejected for `",
                  dst_key);
        return -EIO;
      }
    }
    if (!xml_et.empty() && !hdr_et.empty() && xml_et != hdr_et) {
      LOG_ERROR("s3 UploadPartCopy XML/HTTP ETag conflict for `: ` vs `",
                dst_key, xml_et, hdr_et);
      return -EIO;
    }
    std::string et = !xml_et.empty() ? xml_et : hdr_et;
    if (et.empty()) return -EIO;

    PartChecksumInfo parsed_csum;
    parsed_csum.len = range_end_inclusive - range_start + 1ULL;
    const S3ChecksumMode csum_mode =
        parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    if (csum_mode != S3ChecksumMode::kNone) {
      std::string_view hdr_csum_sv;
      if (!resp.singleton_header(s3_checksum_header_name(csum_mode),
                                 &hdr_csum_sv)) {
        LOG_ERROR("s3 UploadPartCopy duplicate checksum header ` for `",
                  s3_checksum_header_name(csum_mode), dst_key);
        return -EIO;
      }
      std::string xml_b64;
      auto csum_st = extract_singleton_xml_tag(
          resp.body, s3_checksum_xml_tag(csum_mode), &xml_b64);
      if (csum_st == XmlSingletonStatus::kDuplicate ||
          csum_st == XmlSingletonStatus::kMalformed) {
        LOG_ERROR("s3 UploadPartCopy duplicate/malformed XML checksum for `",
                  dst_key);
        return -EIO;
      }
      if (!xml_b64.empty() && !hdr_csum_sv.empty() && xml_b64 != hdr_csum_sv) {
        LOG_ERROR("s3 UploadPartCopy XML/HTTP checksum conflict for `: ` vs `",
                  dst_key, xml_b64, hdr_csum_sv);
        return -EIO;
      }
      std::string b64 =
          !xml_b64.empty() ? std::move(xml_b64) : std::string(hdr_csum_sv);
      if (!b64.empty()) {
        bool decoded_ok = true;
        if (csum_mode == S3ChecksumMode::kCrc32c) {
          decoded_ok = crc32c_from_base64(b64, &parsed_csum.crc32c);
        } else if (csum_mode == S3ChecksumMode::kCrc64Nvme) {
          decoded_ok = crc64nvme_from_base64(b64, &parsed_csum.crc64nvme);
        }
        if (!decoded_ok) {
          LOG_ERROR("s3 UploadPartCopy invalid ` checksum '`' for `",
                    s3_checksum_mode_name(csum_mode), b64, dst_key);
          return -EIO;
        }
        parsed_csum.b64 = std::move(b64);
      }
    }
    if (etag_out) *etag_out = std::move(et);
    if (csum_out) *csum_out = std::move(parsed_csum);
    if (provider_shared_) {
      provider_shared_->s3_multipart_part_copies.fetch_add(
          1, std::memory_order_relaxed);
    }
    return 0;
  }



int S3Api::copy_key_multipart(
      const std::string &src_key, const std::string &dst_key,
      uint64_t total_size, std::string_view dst_name, std::string *etag_out,
      struct timespec *mtime_out,
      const std::vector<HttpHeader> *override_preserved,
      std::string_view src_etag, bool if_none_match,
      RenameCopyEvidence *evidence_out) {
    if (total_size == 0) {
      return copy_single_key(src_key, dst_key, override_preserved != nullptr,
                             override_preserved ? *override_preserved
                                                : std::vector<HttpHeader>{},
                             etag_out, mtime_out, src_etag, if_none_match,
                             evidence_out);
    }
    if (evidence_out) {
      *evidence_out = RenameCopyEvidence{};
      evidence_out->src_key = src_key;
      evidence_out->dst_key = dst_key;
      evidence_out->src_etag.assign(src_etag.data(), src_etag.size());
      evidence_out->used_multipart = true;
      evidence_out->conditional_guard = if_none_match;
      evidence_out->outcome = RenameCopyEvidence::Outcome::kNotStarted;
    }
    // P46-7: Fast pre-HEAD existence guard when if_none_match=true on a
    // distinct target key so we fail immediately with -EEXIST before paying
    // for N UploadPartCopy RPCs (while still enforcing If-None-Match: * on
    // CompleteMultipartUpload against concurrent races).
    if (if_none_match && src_key != dst_key) {
      HttpResponse dst_head;
      int dhr = send_s3(HttpMethod::kHead, dst_key, /*bucket_only=*/false, {},
                        {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                        /*allow_unsigned=*/false, nullptr, &dst_head, 0, 0,
                        nullptr, 0, S3SseScope::kObjectData);
      if (dhr < 0) {
        if (evidence_out) evidence_out->copy_err = dhr;
        return dhr;
      }
      if (dst_head.ok()) {
        if (evidence_out) {
          evidence_out->outcome =
              RenameCopyEvidence::Outcome::kTargetExistsBeforeCopy;
          evidence_out->dst_etag = strip_etag_quotes(dst_head.header("ETag"));
          evidence_out->copy_err = -EEXIST;
        }
        return -EEXIST;
      }
      if (dst_head.status != 404) {
        int err = map_s3_error("HEAD", dst_key, dst_head);
        if (evidence_out) evidence_out->copy_err = err;
        return err;
      }
    }
    uint64_t part_sz = std::max<uint64_t>(min_part_size_, 64ULL * 1024 * 1024);
    if (total_size > part_sz * kS3MaxParts) {
      part_sz = (total_size + kS3MaxParts - 1) / kS3MaxParts;
    }
    if (part_sz > total_size) part_sz = total_size;
    // Ensure at least 2 parts when invoked for testing with small thresholds.
    if (part_sz == total_size && total_size >= 2 * min_part_size_) {
      part_sz = min_part_size_;
    }
    const size_t num_parts =
        static_cast<size_t>((total_size + part_sz - 1) / part_sz);
    std::string upload_id;
    std::string token =
        cfg_.s3_verify_ambiguous_complete ? next_upload_token() : std::string();
    std::vector<HttpHeader> preserved;
    if (override_preserved) {
      preserved = *override_preserved;
      // P29 (NEW-P0-12): Verify source ETag via HEAD before starting multipart
      // copy even when caller passed override_preserved!
      if (!src_etag.empty() && src_etag.compare(0, 6, "local:") != 0) {
        HttpResponse hresp;
        int hr = send_s3(HttpMethod::kHead, src_key, /*bucket_only=*/false, {},
                         {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                         /*allow_unsigned=*/false, nullptr, &hresp, 0, 0,
                         nullptr, 0, S3SseScope::kObjectData);
        if (hr < 0) {
          if (evidence_out) {
            evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            evidence_out->copy_err = hr;
          }
          return hr;
        }
        if (!hresp.ok()) {
          int err = map_s3_error("HEAD", src_key, hresp);
          if (evidence_out) {
            evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            evidence_out->copy_err = err;
          }
          return err;
        }
        std::string cur_et = strip_etag_quotes(hresp.header("ETag"));
        if (!cur_et.empty() && cur_et != src_etag) {
          if (evidence_out) {
            evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            evidence_out->copy_err = -ESTALE;
          }
          return -ESTALE;
        }
      }
    } else if (cfg_.s3_preserve_http_meta_on_replace) {
      int phr = fetch_preserved_http_headers(src_key, nullptr, &preserved,
                                             src_etag);
      if (phr < 0) {
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = phr;
        }
        return phr;
      }
    }
    int r = initiate_multipart(dst_key, dst_name, time(nullptr), token,
                               preserved, nullptr, &upload_id);
    if (r < 0) {
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = r;
      }
      return r;
    }

    std::vector<std::string> part_etags(num_parts);
    std::vector<PartChecksumInfo> part_csums(num_parts);
    const size_t workers = std::min<size_t>(
        num_parts, std::clamp<size_t>(cfg_.upload_concurrency, 1, 16));
    if (workers <= 1 || photon::CURRENT == nullptr) {
      for (size_t i = 0; i < num_parts; ++i) {
        uint64_t start = static_cast<uint64_t>(i) * part_sz;
        uint64_t end = std::min<uint64_t>(start + part_sz, total_size) - 1;
        r = upload_part_copy_range(src_key, dst_key, upload_id,
                                   static_cast<uint32_t>(i + 1), start, end,
                                   nullptr, &part_etags[i], src_etag,
                                   &part_csums[i]);
        if (r < 0) {
          abort_multipart(dst_key, upload_id);
          if (evidence_out) {
            evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            evidence_out->copy_err = r;
          }
          return r;
        }
      }
    } else {
      std::atomic<size_t> next_i{0};
      std::atomic<int> first_err{0};
      const int caller_slot = InflightOpTracker::current_thread_slot();
      std::vector<photon::join_handle *> jhs;
      jhs.reserve(workers);
      for (size_t w = 0; w < workers; ++w) {
        jhs.push_back(photon::thread_enable_join(photon::thread_create11([&]() {
          ScopedSlotAttach attach(caller_slot, false);
          while (first_err.load(std::memory_order_acquire) == 0) {
            size_t i = next_i.fetch_add(1, std::memory_order_relaxed);
            if (i >= num_parts) break;
            uint64_t start = static_cast<uint64_t>(i) * part_sz;
            uint64_t end = std::min<uint64_t>(start + part_sz, total_size) - 1;
            int pr = upload_part_copy_range(src_key, dst_key, upload_id,
                                            static_cast<uint32_t>(i + 1), start,
                                            end, nullptr, &part_etags[i],
                                            src_etag, &part_csums[i]);
            if (pr < 0) {
              int expected = 0;
              first_err.compare_exchange_strong(expected, pr,
                                                std::memory_order_acq_rel);
              break;
            }
          }
        })));
      }
      for (auto *jh : jhs) {
        if (jh) photon::thread_join(jh);
      }
      int err = first_err.load(std::memory_order_acquire);
      if (err < 0) {
        abort_multipart(dst_key, upload_id);
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = err;
        }
        return err;
      }
    }

    bool all_have_csum = !part_csums.empty();
    for (const auto &pc : part_csums) {
      if (pc.b64.empty() && !pc.has_crc64ecma) {
        all_have_csum = false;
        break;
      }
    }
    std::string final_etag;
    r = complete_multipart(dst_key, upload_id, part_etags, nullptr, &final_etag,
                           all_have_csum ? &part_csums : nullptr,
                           if_none_match);
    if (r < 0 && cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      std::string prev_dst_etag;
      (void)early_http_props_.try_get_etag(dst_key, &prev_dst_etag);
      if (verify_ambiguous_complete(dst_key, total_size, token, part_etags,
                                    nullptr, &final_etag, prev_dst_etag)) {
        confirm_early_props(upload_id, dst_key, final_etag);
        r = 0;
      }
    }
    if (r < 0) {
      abort_multipart(dst_key, upload_id);
      if (evidence_out) {
        evidence_out->outcome =
            (r == -EEXIST && if_none_match)
                ? RenameCopyEvidence::Outcome::kTargetExistsBeforeCopy
                : RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = r;
      }
      return r;
    }
    if (evidence_out) {
      evidence_out->dst_etag = final_etag;
      evidence_out->copy_err = 0;
    }
    if (etag_out) *etag_out = std::move(final_etag);
    if (mtime_out) *mtime_out = timespec{time(nullptr), 0};
    return 0;
  }



int S3Api::s3_init_multipart(const std::string &path, std::string *upload_id_out,
                        std::string *key_out,
                        std::string *upload_token_out) {
    if (!upload_id_out || !key_out) return -EINVAL;
    std::string norm = normalize_item_id(path);
    if (norm == "/") return -EISDIR;
    std::string_view psv, nsv;
    split_path(norm, &psv, &nsv);
    std::string key = item_id_to_key(norm);
    std::string token =
        cfg_.s3_verify_ambiguous_complete ? next_upload_token() : std::string();
    std::vector<HttpHeader> preserved;
    if (cfg_.s3_preserve_http_meta_on_replace) {
      int phr = fetch_preserved_http_headers(key, nullptr, &preserved);
      if (phr < 0) return phr;
    }
    std::string uid;
    int r = initiate_multipart(key, nsv, time(nullptr), token, preserved,
                               nullptr, &uid);
    if (r < 0) return r;
    *upload_id_out = std::move(uid);
    *key_out = std::move(key);
    if (upload_token_out) *upload_token_out = std::move(token);
    return 0;
  }



int S3Api::s3_upload_part_copy(
      const std::string &src_key, const std::string &dst_key,
      const std::string &upload_id, uint32_t part_num, uint64_t range_start,
      uint64_t range_end_inclusive, std::string *etag_out,
      const std::string &copy_source_if_match) {
    PartChecksumInfo pcsum;
    int r = upload_part_copy_range(src_key, dst_key, upload_id, part_num,
                                   range_start, range_end_inclusive, nullptr,
                                   etag_out, copy_source_if_match, &pcsum);
    if (r == 0 && (!pcsum.b64.empty() || pcsum.has_crc64ecma)) {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_[upload_id][part_num] = std::move(pcsum);
    }
    return r;
  }



int S3Api::s3_complete_multipart(const std::string &key,
                            const std::string &upload_id,
                            const std::string &upload_token,
                            uint64_t total_size,
                            const std::vector<std::string> &part_etags,
                            std::string *final_etag_out) {
    std::vector<PartChecksumInfo> ordered_csums;
    bool have_all_csums = false;
    {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      auto it = mpu_part_csums_.find(upload_id);
      if (it != mpu_part_csums_.end() && !part_etags.empty()) {
        have_all_csums = true;
        ordered_csums.reserve(part_etags.size());
        for (size_t i = 0; i < part_etags.size(); ++i) {
          auto pit = it->second.find(static_cast<uint32_t>(i + 1));
          if (pit == it->second.end() ||
              (pit->second.b64.empty() && !pit->second.has_crc64ecma)) {
            have_all_csums = false;
            ordered_csums.clear();
            break;
          }
          ordered_csums.push_back(pit->second);
        }
      }
    }
    std::string et;
    int r = complete_multipart(key, upload_id, part_etags, nullptr, &et,
                               have_all_csums ? &ordered_csums : nullptr);
    if (r < 0 && cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      std::string prev_et;
      (void)early_http_props_.try_get_etag(key, &prev_et);
      if (verify_ambiguous_complete(key, total_size, upload_token, part_etags,
                                    nullptr, &et, prev_et)) {
        confirm_early_props(upload_id, key, et);
        r = 0;
      }
    }
    // Always clean up mpu_part_csums_ after complete attempt so failed
    // completions that aren't explicitly aborted cannot leak entries.
    {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_.erase(upload_id);
    }
    if (r < 0) {
      // P26 (P0-2): Abort failed multipart upload after ambiguous-complete
      // verification has confirmed the object was not committed so orphan
      // multiparts never leak indefinitely on S3.
      abort_multipart(key, upload_id);
      return r;
    }
    if (final_etag_out) *final_etag_out = std::move(et);
    return 0;
  }


int S3Api::copy_single_key(const std::string &src_key,
                           const std::string &dst_key, bool replace_metadata,
                           const std::vector<HttpHeader> &extra_meta,
                           std::string *etag_out, struct timespec *mtime_out,
                           std::string_view src_etag, bool if_none_match,
                           RenameCopyEvidence *evidence_out) {
    if (evidence_out) {
      *evidence_out = RenameCopyEvidence{};
      evidence_out->src_key = src_key;
      evidence_out->dst_key = dst_key;
      evidence_out->src_etag.assign(src_etag.data(), src_etag.size());
      evidence_out->used_multipart = false;
      evidence_out->conditional_guard = if_none_match;
      evidence_out->outcome = RenameCopyEvidence::Outcome::kNotStarted;
    }
    std::string copy_src = "/" + url_encode(cfg_.s3_bucket, false) + "/" +
                           url_encode(src_key, /*keep_slash=*/true);
    std::vector<HttpHeader> hdrs = extra_meta;
    maybe_add_storage_class(hdrs);
    hdrs.push_back({"x-amz-copy-source", copy_src});
    if (replace_metadata) {
      hdrs.push_back({"x-amz-metadata-directive", "REPLACE"});
    }
    if (!src_etag.empty() && src_etag.compare(0, 6, "local:") != 0) {
      hdrs.push_back({"x-amz-copy-source-if-match", quote_etag(src_etag)});
    }
    if (if_none_match) {
      // P64 (G63-P0-18) + P72 (G71-P0-14): Pre-HEAD dst_key on if_none_match
      // so S3 gateways that ignore If-None-Match:* on CopyObject fail
      // deterministically with -EEXIST, while propagating non-404/network
      // errors instead of continuing or misreporting -EEXIST.
      HttpResponse pre_head;
      int phr = send_s3(HttpMethod::kHead, dst_key, /*bucket_only=*/false, {},
                        {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                        /*allow_unsigned=*/false, nullptr, &pre_head, 0, 0,
                        nullptr, 0, S3SseScope::kObjectData);
      if (phr < 0) {
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = phr;
        }
        return phr;
      }
      if (pre_head.ok()) {
        if (evidence_out) {
          evidence_out->outcome =
              RenameCopyEvidence::Outcome::kTargetExistsBeforeCopy;
          evidence_out->copy_err = -EEXIST;
        }
        return -EEXIST;
      }
      if (pre_head.status != 404) {
        int perr = map_s3_error("HEAD", dst_key, pre_head);
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = perr;
        }
        return perr;
      }
      hdrs.push_back({"If-None-Match", "*"});
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false, {}, hdrs,
                    {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kCopyWithSource);
    if (r < 0) {
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = r;
      }
      return r;
    }
    if (!resp.ok()) {
      if (resp.status == 412) {
        invalidate_early_props(src_key);
        invalidate_early_props(dst_key);
      }
      if ((resp.status == 412 || resp.status == 409) && if_none_match) {
        // P29 (NEW-P0-12) + P72 (G71-P0-14): When BOTH x-amz-copy-source-if-match
        // and If-None-Match:* were sent, verify whether dst actually exists and
        // propagate non-404/network probe errors instead of misreporting -EEXIST!
        if (resp.status == 412 && !src_etag.empty() &&
            src_etag.compare(0, 6, "local:") != 0) {
          HttpResponse probe_dst;
          int pr = send_s3(HttpMethod::kHead, dst_key, /*bucket_only=*/false,
                           {}, {}, {}, nullptr, 0, 0, nullptr,
                           /*allow_retry=*/false, /*allow_unsigned=*/false,
                           nullptr, &probe_dst, 0, 0, nullptr, 0,
                           S3SseScope::kObjectData);
          if (pr < 0) {
            if (evidence_out) {
              evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
              evidence_out->copy_err = pr;
            }
            return pr;
          }
          if (probe_dst.status == 404) {
            if (evidence_out) {
              evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
              evidence_out->copy_err = -ESTALE;
            }
            return -ESTALE;
          }
          if (!probe_dst.ok()) {
            int perr = map_s3_error("HEAD", dst_key, probe_dst);
            if (evidence_out) {
              evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
              evidence_out->copy_err = perr;
            }
            return perr;
          }
        }
        if (evidence_out) {
          evidence_out->outcome =
              RenameCopyEvidence::Outcome::kTargetExistsBeforeCopy;
          evidence_out->copy_err = -EEXIST;
        }
        return -EEXIST;
      }
      int err = map_s3_error("PUT", dst_key, resp);
      if (evidence_out) {
        evidence_out->outcome =
            (if_none_match && resp.status == 403)
                ? RenameCopyEvidence::Outcome::kConditionalPublishDenied
                : RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = err;
      }
      return err;
    }

    // P49 (P0-A21/A22): Strict <Error><Code> and strong singleton ETag check.
    std::string err_code;
    bool err_malformed = false;
    if (s3_extract_error_code_strict(resp.body, &err_code, &err_malformed)) {
      int err = err_malformed ? -EIO : map_s3_error_code(err_code, 500);
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = err;
      }
      return err;
    }
    std::string_view hdr_etag_sv;
    if (!resp.singleton_header("ETag", &hdr_etag_sv)) {
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = -EIO;
      }
      return -EIO;
    }
    std::string raw_xml_et;
    auto et_st = extract_singleton_xml_tag(resp.body, "ETag", &raw_xml_et);
    if (et_st == XmlSingletonStatus::kDuplicate ||
        et_st == XmlSingletonStatus::kMalformed) {
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = -EIO;
      }
      return -EIO;
    }
    std::string xml_et;
    if (et_st == XmlSingletonStatus::kOk && !raw_xml_et.empty()) {
      if (!parse_strong_etag(raw_xml_et, &xml_et)) {
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = -EIO;
        }
        return -EIO;
      }
    }
    std::string hdr_et;
    if (!hdr_etag_sv.empty()) {
      if (!parse_strong_etag(hdr_etag_sv, &hdr_et)) {
        if (evidence_out) {
          evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          evidence_out->copy_err = -EIO;
        }
        return -EIO;
      }
    }
    if (!xml_et.empty() && !hdr_et.empty() && xml_et != hdr_et) {
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = -EIO;
      }
      return -EIO;
    }
    const std::string final_et = !xml_et.empty() ? xml_et : hdr_et;
    if (final_et.empty()) {
      LOG_ERROR("s3 CopyObject missing strong ETag for `", dst_key);
      if (evidence_out) {
        evidence_out->outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        evidence_out->copy_err = -EIO;
      }
      return -EIO;
    }
    if (evidence_out) {
      evidence_out->dst_etag = final_et;
      evidence_out->copy_err = 0;
    }
    if (etag_out) {
      *etag_out = final_et;
    }
    invalidate_early_props(dst_key);
    if (mtime_out) {
      std::string lm = s3_extract_xml_tag(resp.body, "LastModified");
      if (!lm.empty()) (void)parse_rfc3339(lm, mtime_out);
    }
    return 0;
  }


class S3StreamingUploadHandle final : public StreamingUploadHandle {
 public:
  S3StreamingUploadHandle(S3Api *api, std::string item_id,
                          std::string parent_id, std::string name,
                          std::string key, uint64_t chunk_size,
                          std::vector<HttpHeader> preserved_hdrs = {})
      : api_(api),
        item_id_(std::move(item_id)),
        parent_id_(std::move(parent_id)),
        name_(std::move(name)),
        key_(std::move(key)),
        chunk_size_(chunk_size),
        started_at_(time(nullptr)),
        preserved_hdrs_(std::move(preserved_hdrs)),
        min_deferred_parts_(
            std::min<uint32_t>(api ? api->cfg_.streaming_upload_min_parts : 0,
                               16)),
        max_inflight_(std::clamp<size_t>(
            api ? api->cfg_.upload_concurrency : 4, 2, 16)) {
    buf_.reserve(
        static_cast<size_t>(std::min<uint64_t>(chunk_size_, 16ULL * 1024 * 1024)));
  }

  ~S3StreamingUploadHandle() override {
    abort();
  }

  uint64_t chunk_size() const override {
    return chunk_size_;
  }

  uint64_t uploaded_bytes() const override {
    return uploaded_bytes_;
  }

  int write_chunk(const void *data, size_t len, bool is_final,
                  DriveItem *out) override {
    if (aborted_ || finished_) return -EINVAL;
    // P33-8 (TosFuse multipart-part-limit-admission): Enforce S3's 10,000-part
    // limit BEFORE appending to buf_ or mutating upload state so crossing part
    // 10,000 returns -EFBIG cleanly while keeping parts 1..10,000 intact for
    // subsequent close().
    if (len > 0 && chunk_size_ > 0) {
      static constexpr uint64_t kMaxS3Parts = 10000ULL;
      const uint64_t already_assigned =
          (next_part_num_ > 1 ? static_cast<uint64_t>(next_part_num_ - 1) : 0ULL) +
          static_cast<uint64_t>(deferred_parts_.size());
      const uint64_t pending_bytes =
          static_cast<uint64_t>(buf_.size()) + static_cast<uint64_t>(len);
      const uint64_t pending_parts =
          (pending_bytes + chunk_size_ - 1ULL) / chunk_size_;
      if (already_assigned + pending_parts > kMaxS3Parts) {
        return -EFBIG;
      }
    }
    if (len > 0 && data != nullptr) {
      buf_.append(static_cast<const char *>(data), len);
    }

    // P0-3 (TosFuse deferred multipart): Buffer up to min_deferred_parts_ full
    // chunks before initiating MPU. Files whose total size stays within
    // min_deferred_parts_ chunks complete in ONE single-shot PUT (0
    // CreateMultipartUpload / CompleteMultipartUpload RTTs).
    if (!multipart_started_ && min_deferred_parts_ > 0) {
      while (buf_.size() >= chunk_size_ &&
             deferred_parts_.size() < min_deferred_parts_) {
        std::string chunk;
        if (buf_.size() == chunk_size_) {
          chunk = std::move(buf_);
          buf_.clear();
        } else {
          chunk.assign(buf_.data(), static_cast<size_t>(chunk_size_));
          buf_.erase(0, static_cast<size_t>(chunk_size_));
        }
        deferred_bytes_ += chunk.size();
        deferred_parts_.push_back(std::move(chunk));
      }

      if (deferred_parts_.size() >= min_deferred_parts_ && !buf_.empty()) {
        // Strictly exceeded min_deferred_parts_ chunks: promote to multipart now
        // so streaming parts overlap across endpoints.
        int pr = promote_deferred_to_multipart();
        if (pr < 0) return pr;
      } else if (is_final) {
        const uint64_t total_buffered = deferred_bytes_ + buf_.size();
        if (total_buffered <= kS3MaxSinglePutBytes) {
          // P34-1 + P46-4: Stream deferred_parts_ + buf_ via zero-copy
          // IovecUploadSource through the unified single-PUT helper (single-pass
          // SHA-256 + checksum, StorageClass, mtime, singleton ETag, and
          // early_http_props_ population).
          std::vector<struct iovec> segs;
          segs.reserve(deferred_parts_.size() + (buf_.empty() ? 0 : 1));
          for (auto &p : deferred_parts_) {
            if (!p.empty()) {
              segs.push_back(iovec{const_cast<char *>(p.data()), p.size()});
            }
          }
          if (!buf_.empty()) {
            segs.push_back(iovec{const_cast<char *>(buf_.data()), buf_.size()});
          }
          IovecUploadSource seg_src(segs.empty() ? nullptr : segs.data(),
                                    static_cast<int>(segs.size()));
          int r = api_->execute_single_put_object(
              item_id_, parent_id_, name_, key_, {},
              total_buffered > 0 ? &seg_src : nullptr, total_buffered,
              started_at_, nullptr, preserved_hdrs_, out);
          deferred_parts_.clear();
          deferred_bytes_ = 0;
          buf_.clear();
          if (r < 0) return r;
          uploaded_bytes_ += total_buffered;
          finished_ = true;
          if (api_->provider_shared_ && total_buffered >= chunk_size_) {
            api_->provider_shared_->s3_deferred_single_puts.fetch_add(
                1, std::memory_order_relaxed);
          }
          return 0;
        }
        // Exceeds 5 GiB single PUT ceiling: promote to multipart.
        int pr = promote_deferred_to_multipart();
        if (pr < 0) return pr;
      } else {
        return 0;
      }
    }

    // Fast path (min_deferred_parts_ == 0): entire file completes before
    // starting multipart -> single-shot PUT via unified single-PUT helper
    // (single-pass SHA-256 + checksum, StorageClass, mtime, singleton ETag,
    // and early_http_props_ population).
    if (is_final && !multipart_started_ &&
        buf_.size() <= kS3MaxSinglePutBytes) {
      const uint64_t total_len = buf_.size();
      int r = api_->execute_single_put_object(
          item_id_, parent_id_, name_, key_, buf_, nullptr, total_len,
          started_at_, nullptr, preserved_hdrs_, out);
      if (r < 0) return r;
      uploaded_bytes_ += total_len;
      finished_ = true;
      buf_.clear();
      return 0;
    }

    // Flush full chunks via S3 UploadPart.
    while (buf_.size() >= chunk_size_) {
      int r = flush_part(chunk_size_);
      if (r < 0) return r;
    }

    if (!is_final) return 0;

    // Finalize multipart upload: flush remaining tail bytes (S3 permits a
    // final part smaller than 5 MiB), drain all async inflight parts, and
    // CompleteMultipartUpload.
    if (!buf_.empty()) {
      if (next_part_num_ > 10000u) {
        return -EFBIG;
      }
      int r = flush_part(buf_.size());
      if (r < 0) {
        if (r == -EFBIG) return r;
        (void)drain_all_inflight();
        abort();
        return r;
      }
    }
    int drain_r = drain_all_inflight();
    if (drain_r < 0) {
      abort();
      return drain_r;
    }
    if (!multipart_started_) {
      // Defensive: empty final call without multipart.
      return -EINVAL;
    }
    std::string final_etag;
    int r = api_->complete_multipart(key_, upload_id_, part_etags_, nullptr,
                                     &final_etag, &part_checksums_);
    if (r < 0 && api_->cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      std::string prev_et;
      (void)api_->early_http_props_.try_get_etag(key_, &prev_et);
      if (api_->verify_ambiguous_complete(key_, uploaded_bytes_, upload_token_,
                                          part_etags_, nullptr, &final_etag,
                                          prev_et)) {
        api_->confirm_early_props(upload_id_, key_, final_etag);
        r = 0;
      }
    }
    if (r < 0) {
      abort();
      return r;
    }
    finished_ = true;
    upload_id_.clear();
    if (out) {
      *out = api_->build_uploaded_item(item_id_, parent_id_, name_,
                                       uploaded_bytes_, final_etag,
                                       started_at_, &preserved_hdrs_);
    }
    return 0;
  }

  void abort() override {
    if (aborted_ || finished_) return;
    aborted_ = true;
    part_versions_.bump_upload_generation();
    (void)drain_all_inflight();
    if (multipart_started_ && !upload_id_.empty()) {
      api_->abort_multipart(key_, upload_id_);
      upload_id_.clear();
    }
    deferred_parts_.clear();
    deferred_bytes_ = 0;
    buf_.clear();
  }

 private:
  struct InflightPart {
    std::shared_ptr<std::string> body;
    uint32_t part_num = 0;
    std::string etag;
    S3Api::PartChecksumInfo checksum;
    int err = 0;
    photon::join_handle *jh = nullptr;
  };

  int drain_oldest_inflight() {
    if (inflight_.empty()) return 0;
    auto st = std::move(inflight_.front());
    inflight_.pop_front();
    if (st->jh) {
      photon::thread_join(st->jh);
      st->jh = nullptr;
    }
    if (st->err < 0) return st->err;
    auto [ug, pg] = part_versions_.snapshot_part(st->part_num);
    (void)part_versions_.try_commit_part(st->part_num, ug, pg, st->etag);
    part_etags_.push_back(std::move(st->etag));
    part_checksums_.push_back(std::move(st->checksum));
    uploaded_bytes_ += st->body->size();
    return 0;
  }

  int drain_all_inflight() {
    int first_err = 0;
    while (!inflight_.empty()) {
      int r = drain_oldest_inflight();
      if (r < 0 && first_err == 0) first_err = r;
    }
    return first_err;
  }

  int ensure_multipart_started() {
    if (multipart_started_) return 0;
    if (api_->cfg_.s3_verify_ambiguous_complete) {
      upload_token_ = api_->next_upload_token();
    }
    int r = api_->initiate_multipart(key_, name_, started_at_, upload_token_,
                                     preserved_hdrs_, nullptr, &upload_id_);
    if (r < 0) return r;
    multipart_started_ = true;
    return 0;
  }

  int promote_deferred_to_multipart() {
    int r = ensure_multipart_started();
    if (r < 0) return r;
    const size_t n = deferred_parts_.size();
    if (n == 0) return 0;

    std::vector<std::string> etags(n);
    std::vector<S3Api::PartChecksumInfo> csums(n);
    const size_t base_part = part_etags_.size();
    const size_t workers = std::min<size_t>(
        n, std::clamp<size_t>(api_->cfg_.upload_concurrency, 1, 8));
    if (workers <= 1 || photon::CURRENT == nullptr) {
      for (size_t i = 0; i < n; i++) {
        uint32_t pnum = static_cast<uint32_t>(base_part + i + 1);
        if (part_versions_.get_committed_etag(pnum, &etags[i])) {
          continue;  // Reuse ETag already pre-uploaded during idle window.
        }
        int pr = api_->upload_multipart_part(
            key_, upload_id_, pnum,
            deferred_parts_[i], nullptr, 0, 0, nullptr, &etags[i], &csums[i]);
        if (pr < 0) return pr;
      }
    } else {
      std::atomic<size_t> next_i{0};
      std::atomic<int> first_err{0};
      std::vector<photon::join_handle *> handles;
      handles.reserve(workers);
      for (size_t w = 0; w < workers; w++) {
        handles.push_back(photon::thread_enable_join(
            photon::thread_create11([&]() {
              while (true) {
                if (first_err.load(std::memory_order_acquire) < 0) break;
                size_t i = next_i.fetch_add(1, std::memory_order_relaxed);
                if (i >= n) break;
                uint32_t pnum = static_cast<uint32_t>(base_part + i + 1);
                if (part_versions_.get_committed_etag(pnum, &etags[i])) {
                  continue;
                }
                int pr = api_->upload_multipart_part(
                    key_, upload_id_, pnum,
                    deferred_parts_[i], nullptr, 0, 0, nullptr, &etags[i],
                    &csums[i]);
                if (pr < 0) {
                  int expected = 0;
                  first_err.compare_exchange_strong(expected, pr,
                                                    std::memory_order_acq_rel);
                  break;
                }
              }
            })));
      }
      for (auto *jh : handles) {
        if (jh) photon::thread_join(jh);
      }
      int err = first_err.load(std::memory_order_acquire);
      if (err < 0) return err;
    }

    for (size_t i = 0; i < n; i++) {
      part_etags_.push_back(std::move(etags[i]));
      part_checksums_.push_back(std::move(csums[i]));
    }
    next_part_num_ += static_cast<uint32_t>(n);
    uploaded_bytes_ += deferred_bytes_;
    deferred_parts_.clear();
    deferred_bytes_ = 0;
    return 0;
  }

  int flush_part(size_t n) {
    if (next_part_num_ > 10000u) return -EFBIG;
    int r = ensure_multipart_started();
    if (r < 0) return r;
    auto part_body = std::make_shared<std::string>();
    if (n == buf_.size()) {
      *part_body = std::move(buf_);
      buf_.clear();
    } else {
      part_body->assign(buf_.data(), n);
      buf_.erase(0, n);
    }

    const uint32_t part_num = next_part_num_++;
    // Async concurrent pipeline when running inside Photon (P3-2): overlaps
    // up to max_inflight_ parts across all RustFS endpoints while writer
    // continues streaming.
    if (photon::CURRENT != nullptr && max_inflight_ > 1) {
      while (inflight_.size() >= max_inflight_) {
        int dr = drain_oldest_inflight();
        if (dr < 0) return dr;
      }
      auto st = std::make_shared<InflightPart>();
      st->body = std::move(part_body);
      st->part_num = part_num;
      const int caller_slot = InflightOpTracker::current_thread_slot();
      S3Api *api = api_;
      const std::string key = key_;
      const std::string uid = upload_id_;
      st->jh = photon::thread_enable_join(
          photon::thread_create11([api, key, uid, st, caller_slot]() {
            ScopedSlotAttach attach(caller_slot, false);
            st->err = api->upload_multipart_part(
                key, uid, st->part_num, *st->body, nullptr, 0, 0, nullptr,
                &st->etag, &st->checksum);
          }));
      inflight_.push_back(std::move(st));
      return 0;
    }

    std::string etag;
    S3Api::PartChecksumInfo pcsum;
    r = api_->upload_multipart_part(key_, upload_id_, part_num, *part_body,
                                    nullptr, 0, 0, nullptr, &etag, &pcsum);
    if (r < 0) return r;
    part_etags_.push_back(std::move(etag));
    part_checksums_.push_back(std::move(pcsum));
    uploaded_bytes_ += part_body->size();
    return 0;
  }

  S3Api *api_;
  std::string item_id_;
  std::string parent_id_;
  std::string name_;
  std::string key_;
  uint64_t chunk_size_;
  time_t started_at_;
  std::vector<HttpHeader> preserved_hdrs_;
  uint32_t min_deferred_parts_ = 0;
  size_t max_inflight_ = 4;
  std::vector<std::string> deferred_parts_;
  uint64_t deferred_bytes_ = 0;
  std::string buf_;
  bool multipart_started_ = false;
  bool finished_ = false;
  bool aborted_ = false;
  std::string upload_id_;
  std::string upload_token_;
  uint32_t next_part_num_ = 1;
  std::deque<std::shared_ptr<InflightPart>> inflight_;
  std::vector<std::string> part_etags_;
  std::vector<S3Api::PartChecksumInfo> part_checksums_;
  PartVersionTracker part_versions_;
  uint64_t uploaded_bytes_ = 0;
};

int S3Api::begin_streaming_upload(
    const std::string &parent_id, std::string_view name,
    const DriveItem *replace_item, uint64_t /*known_total_size*/,
    uint64_t chunk_size_hint,
    std::unique_ptr<StreamingUploadHandle> *handle_out) {
  if (!handle_out) return -EINVAL;
  std::string item_id, norm_parent, eff_name;
  bool is_replace = false;
  if (replace_item != nullptr && !replace_item->id.empty()) {
    item_id = normalize_item_id(replace_item->id);
    if (item_id == "/") return -EISDIR;
    std::string_view psv, nsv;
    split_path(item_id, &psv, &nsv);
    norm_parent.assign(psv.data(), psv.size());
    eff_name.assign(nsv.data(), nsv.size());
    is_replace = true;
  } else {
    if (name.empty()) return -EINVAL;
    norm_parent = normalize_item_id(parent_id);
    item_id = join_item_id(norm_parent, name);
    eff_name.assign(name.data(), name.size());
  }
  const std::string key = item_id_to_key(item_id);
  std::vector<HttpHeader> preserved;
  if (is_replace && cfg_.s3_preserve_http_meta_on_replace) {
    int phr = fetch_preserved_http_headers(key, nullptr, &preserved);
    if (phr < 0) return phr;
  }
  uint64_t csz = streaming_chunk_size(chunk_size_hint);
  *handle_out = std::make_unique<S3StreamingUploadHandle>(
      this, item_id, norm_parent, eff_name, key, csz, std::move(preserved));
  return 0;
}

// P67 (G63-P0-19) + P72 (G71-P0-13): Hardened TOS FNS PartUpdateProtocol
// tail-modify and conditional-complete paths with all-endpoints HTTPS SSE-C
// gating, header-vs-body EC cross-check, HTTP 200 strict response validation,
// and 0-0 / tail readback recovery on transport errors or 0005-00000217.
int S3Api::modify_object_tail(const PartUpdateSpec &spec, const void *data,
                              size_t len, PartUpdateResponse *resp_out,
                              PartUpdateFailureClass *fail_class_out) {
  auto sse_snap = sse_mgr_ ? sse_mgr_->freeze_snapshot() : nullptr;
  const bool ssec_on = (sse_snap && sse_snap->mode == S3SseMode::kSseC);
  bool all_https = !endpoints_.empty();
  for (const auto &ep : endpoints_) {
    if (ep.scheme != "https") {
      all_https = false;
      break;
    }
  }
  if (!PartUpdateProtocol::is_allowed_for_ssec(ssec_on, all_https)) {
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kSsecBlocked;
    return -EOPNOTSUPP;
  }
  if (!PartUpdateProtocol::is_valid_modify_spec(spec, ssec_on, all_https) ||
      len != spec.length || (len > 0 && !data)) {
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
    return -EINVAL;
  }
  if (part_update_support_.load(std::memory_order_acquire) < 0) {
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kUnsupported;
    return -EOPNOTSUPP;
  }
  std::vector<std::pair<std::string, std::string>> query = {
      {"modify", ""},
      {"offset", std::to_string(spec.offset)},
  };
  if (!spec.upload_id.empty() && spec.part_number >= 1) {
    query.emplace_back("partNumber", std::to_string(spec.part_number));
    query.emplace_back("uploadId", spec.upload_id);
  }
  std::vector<HttpHeader> hdrs;
  for (auto &kv : PartUpdateProtocol::build_modify_headers(spec)) {
    // Transports emit exact Content-Length from body size (avoid duplicate H2 header).
    if (ascii_equals_ignore_case(kv.first, "Content-Length")) continue;
    hdrs.push_back(HttpHeader{std::move(kv.first), std::move(kv.second)});
  }
  std::string body(static_cast<const char *>(data), len);
  HttpResponse resp;
  int r = send_s3(HttpMethod::kPut, spec.key, /*bucket_only=*/false, query,
                  hdrs, body, nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                  /*allow_unsigned=*/true, nullptr, &resp, 0, 0, nullptr, 0,
                  S3SseScope::kWriteOrInit, sse_snap.get());

  auto run_ambiguous_readback = [&]() -> int {
    const std::string base_etag = strip_etag_quotes(spec.if_match_etag);
    const uint64_t expected_size = spec.offset + len;
    HttpResponse probe;
    int pr = send_s3(
        HttpMethod::kGet, spec.key, /*bucket_only=*/false, {},
        {{"Range", PartUpdateProtocol::build_readback_probe_range()}}, {},
        nullptr, 0, 0, nullptr, /*allow_retry=*/false,
        /*allow_unsigned=*/false, nullptr, &probe, 0, 0, nullptr, 0,
        S3SseScope::kObjectData, sse_snap.get());
    if (pr < 0 || (probe.status != 206 && probe.status != 200)) {
      if (pr == 0 && probe.status == 404) return -ESTALE;
      return -EAGAIN;
    }
    std::string_view probe_et_sv;
    if (!probe.singleton_header("ETag", &probe_et_sv)) return -EIO;
    std::string probe_etag;
    if (!parse_strong_etag(probe_et_sv, &probe_etag)) return -EIO;
    uint64_t remote_size = 0;
    bool have_remote_size = false;
    ContentRangeSpec cr{};
    if (parse_content_range(probe.header("Content-Range"), &cr) &&
        cr.has_total) {
      remote_size = cr.total;
      have_remote_size = true;
    } else if (probe.status == 200) {
      std::string_view cl_sv;
      if (probe.singleton_header("Content-Length", &cl_sv) &&
          parse_u64_sv(cl_sv, &remote_size)) {
        have_remote_size = true;
      }
    }
    if (!have_remote_size) return -EAGAIN;
    if (remote_size == spec.offset && probe_etag == base_etag) {
      // Confirmed still at pre-modify baseline (not committed).
      return -EAGAIN;
    }
    if (remote_size != expected_size) {
      return -ESTALE;
    }
    if (probe_etag == base_etag) {
      return -ESTALE;
    }
    // Verify appended tail bytes match our payload (up to 64 KiB tail window).
    if (len > 0) {
      const size_t check_len = std::min<size_t>(len, 64ULL * 1024);
      const uint64_t check_off = expected_size - check_len;
      std::string tail_buf;
      if (!try_allocate_char_buffer(check_len, &tail_buf)) {
        return -EAGAIN;
      }
      DirectBufferSink tsink(tail_buf.data(), tail_buf.size());
      HttpResponse tresp;
      int tr = send_s3(
          HttpMethod::kGet, spec.key, /*bucket_only=*/false, {},
          {{"Range", "bytes=" + std::to_string(check_off) + "-" +
                         std::to_string(expected_size - 1)},
           {"If-Match", quote_etag(probe_etag)}},
          {}, nullptr, 0, 0, &tsink, /*allow_retry=*/false,
          /*allow_unsigned=*/false, nullptr, &tresp, 0, 0, nullptr, 0,
          S3SseScope::kObjectData, sse_snap.get());
      if (tr < 0) return -EAGAIN;
      if (tresp.status == 412 || tresp.status == 404 || tresp.status == 416) {
        return -ESTALE;
      }
      if (tresp.status != 206 && tresp.status != 200) {
        return -EAGAIN;
      }
      if (tsink.written() != check_len ||
          std::memcmp(tail_buf.data(),
                      static_cast<const char *>(data) + (len - check_len),
                      check_len) != 0) {
        return -ESTALE;
      }
    }
    part_update_support_.store(1, std::memory_order_release);
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kOk;
    if (resp_out) {
      *resp_out = PartUpdateProtocol::parse_modify_response(probe.headers);
      resp_out->etag = probe_etag;
      resp_out->object_size = remote_size;
      resp_out->has_object_size = true;
      resp_out->next_modify_offset = remote_size;
      resp_out->has_next_modify_offset = true;
      resp_out->append_length = len;
      resp_out->has_append_length = true;
    }
    invalidate_early_props(spec.key);
    return 0;
  };

  if (r < 0) {
    if (fail_class_out) {
      *fail_class_out = PartUpdateFailureClass::kAmbiguousUnknown;
    }
    return run_ambiguous_readback();
  }

  // Cross-check x-tos-ec header vs body EC fail-closed on duplicate/conflict.
  std::string_view hdr_ec_sv;
  if (!resp.singleton_header("x-tos-ec", &hdr_ec_sv)) {
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
    return -EIO;
  }
  std::string body_ec = s3_extract_error_ec(resp.body);
  if (!hdr_ec_sv.empty() && !body_ec.empty() && body_ec != hdr_ec_sv) {
    LOG_ERROR("s3 PartUpdate x-tos-ec header/body conflict for `: ` vs `",
              spec.key, hdr_ec_sv, body_ec);
    if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
    return -EIO;
  }
  const std::string ec = !body_ec.empty() ? body_ec : std::string(hdr_ec_sv);

  std::string code = s3_extract_error_code(resp.body);
  if (resp.status == 200 && !resp.body.empty()) {
    // HTTP 200 with non-empty body: extract embedded XML/JSON error or fail closed.
    std::string strict_xml_code;
    bool xml_malformed = false;
    if (s3_extract_error_code_strict(resp.body, &strict_xml_code,
                                     &xml_malformed)) {
      if (xml_malformed) {
        if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
        return -EIO;
      }
      code = std::move(strict_xml_code);
    } else if (code.empty() && ec.empty()) {
      LOG_ERROR("s3 PartUpdate unexpected non-empty HTTP 200 body for ` (len=`)",
                spec.key, resp.body.size());
      if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
      return -EIO;
    }
  }

  auto fc = PartUpdateProtocol::classify_failure_ex(resp.status, code, ec,
                                                    ssec_on, all_https);
  if (fc == PartUpdateFailureClass::kOk && resp.status != 200) {
    fc = PartUpdateFailureClass::kFatal;
  }
  if (fail_class_out) *fail_class_out = fc;
  if (fc == PartUpdateFailureClass::kOk) {
    // Strict v1 response header validation: singleton checks, protocol version,
    // append length, object size, and strong ETag.
    std::string_view et_sv, proto_sv, alen_sv, osz_sv, ver_sv, crc_sv, nm_sv;
    if (!resp.singleton_header("ETag", &et_sv) ||
        !resp.singleton_header(PartUpdateProtocol::kProtocolHeader,
                               &proto_sv) ||
        !resp.singleton_header("X-Tos-Append-Length", &alen_sv) ||
        !resp.singleton_header("X-Tos-Object-Size", &osz_sv) ||
        !resp.singleton_header("x-tos-version-id", &ver_sv) ||
        !resp.singleton_header("x-tos-hash-crc64ecma", &crc_sv) ||
        !resp.singleton_header("x-tos-next-modify-offset", &nm_sv)) {
      LOG_ERROR("s3 PartUpdate duplicate response header for `", spec.key);
      if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
      return -EIO;
    }
    std::string strong_et;
    if (!parse_strong_etag(et_sv, &strong_et)) {
      LOG_ERROR("s3 PartUpdate missing or weak ETag for `", spec.key);
      if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
      return -EIO;
    }
    if (!proto_sv.empty() &&
        proto_sv != PartUpdateProtocol::kProtocolVersion) {
      LOG_ERROR("s3 PartUpdate unexpected protocol version '`' for `",
                proto_sv, spec.key);
      if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
      return -EIO;
    }
    if (!alen_sv.empty()) {
      uint64_t parsed_alen = 0;
      if (!parse_u64_sv(alen_sv, &parsed_alen) || parsed_alen != len) {
        LOG_ERROR("s3 PartUpdate X-Tos-Append-Length mismatch for `: ` vs `",
                  spec.key, alen_sv, len);
        if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
        return -EIO;
      }
    }
    if (!osz_sv.empty()) {
      uint64_t parsed_osz = 0;
      if (!parse_u64_sv(osz_sv, &parsed_osz) ||
          parsed_osz != spec.offset + len) {
        LOG_ERROR("s3 PartUpdate X-Tos-Object-Size mismatch for `: ` vs `",
                  spec.key, osz_sv, spec.offset + len);
        if (fail_class_out) *fail_class_out = PartUpdateFailureClass::kFatal;
        return -EIO;
      }
    }
    part_update_support_.store(1, std::memory_order_release);
    if (resp_out) {
      *resp_out = PartUpdateProtocol::parse_modify_response(resp.headers);
      resp_out->etag = std::move(strong_et);
      if (!resp_out->has_next_modify_offset) {
        resp_out->next_modify_offset = spec.offset + len;
        resp_out->has_next_modify_offset = true;
      }
    }
    invalidate_early_props(spec.key);
    return 0;
  }
  if (fc == PartUpdateFailureClass::kUnsupported) {
    part_update_support_.store(-1, std::memory_order_release);
    return -EOPNOTSUPP;
  }
  if (fc == PartUpdateFailureClass::kConflict &&
      (ec == "0005-00000215" || code == "ObjectSizeLimitExceeded")) {
    return -EFBIG;
  }
  if (fc == PartUpdateFailureClass::kPreconditionFail ||
      fc == PartUpdateFailureClass::kConflict) {
    invalidate_early_props(spec.key);
    return -ESTALE;
  }
  if (fc == PartUpdateFailureClass::kAmbiguousUnknown) {
    return run_ambiguous_readback();
  }
  if (fc == PartUpdateFailureClass::kTransient) {
    return -EAGAIN;
  }
  return map_s3_error("PUT", spec.key, resp);
}

int S3Api::complete_multipart_conditional(
    const std::string &key, const std::string &upload_id,
    const std::vector<ConditionalCompletePart> &parts,
    std::string_view expected_if_match_etag, const CancelTokenPtr &cancel_token,
    std::string *final_etag_out) {
  if (key.empty() || upload_id.empty() || parts.empty()) return -EINVAL;
  std::string xml = PartUpdateProtocol::build_conditional_complete_xml(
      parts, expected_if_match_etag);
  std::vector<HttpHeader> hdrs = {{"Content-Type", "application/xml"}};
  for (auto &kv : PartUpdateProtocol::build_conditional_complete_headers(
           expected_if_match_etag)) {
    hdrs.push_back(HttpHeader{std::move(kv.first), std::move(kv.second)});
  }
  HttpResponse resp;
  int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                  {{"uploadId", upload_id}}, hdrs, xml, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/false, /*allow_unsigned=*/false, cancel_token,
                  &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
  erase_mpu_sse_snapshot(upload_id);
  if (r < 0) return r;
  return validate_complete_multipart_response(
      key, upload_id, resp, /*if_none_match=*/false,
      /*conditional_complete=*/true, S3ChecksumMode::kNone, {}, nullptr,
      parts.size(), final_etag_out);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "cd_http.h"

namespace OssFileSystem {
namespace clouddrive {

// P56 (P3-16) + P60 (N-P0-27) + P67 (G63-P0-19): Volcengine TOS FNS in-place
// part tail-append protocol (`PUT ?modify=&offset=<off>` +
// `X-Tos-Part-Update-Protocol: v1` + `X-Tos-Conditional-Complete: v1`, exact
// (HTTP, Code, EC) failure classification matrix, response header parsing,
// 0-0 readback verification, and HTTPS-aware SSE-C safety gate).
struct PartUpdateResponse {
  std::string etag;
  uint64_t crc64_ecma = 0;
  bool has_crc64_ecma = false;
  uint64_t next_modify_offset = 0;
  bool has_next_modify_offset = false;
  uint64_t append_length = 0;
  bool has_append_length = false;
  uint64_t object_size = 0;
  bool has_object_size = false;
  std::string protocol_version;
};
struct PartUpdateSpec {
  std::string key;
  std::string upload_id;
  uint32_t part_number = 0;
  uint64_t offset = 0;
  uint64_t length = 0;
  std::string if_match_etag;
  uint64_t crc64_ecma = 0;
  uint64_t part_size = 0;
  bool recalculate_checksum = false;
};

struct ConditionalCompletePart {
  uint32_t part_number = 0;
  std::string etag;
};

enum class PartUpdateFailureClass : uint8_t {
  kOk = 0,
  kUnsupported = 1,       // 405/501/409 AppendNotSupported/NotAppendable — disable on bucket
  kPreconditionFail = 2,  // 412 If-Match / ConditionNotMet — remote object mutated
  kConflict = 3,          // 409 OffsetNotMatched / UpdateConflict / ObjectSizeLimitExceeded
  kSsecBlocked = 4,       // Plaintext HTTP SSE-C forbids PartUpdate
  kTransient = 5,         // 503 AppendNotCommitted (0005-00000218) / 429 / 503 ServiceUnavailable — pre-commit retryable
  kFatal = 6,
  kAmbiguousUnknown = 7,  // 0005-00000217 AppendOutcomeUnknown / transport ambiguity — requires 0-0 / tail readback
};

class PartUpdateProtocol {
 public:
  static constexpr const char *kProtocolHeader = "X-Tos-Part-Update-Protocol";
  static constexpr const char *kProtocolVersion = "v1";
  static constexpr const char *kConditionalCompleteHeader =
      "X-Tos-Conditional-Complete";

  // P67 (G63-P0-19): SSE-C over HTTPS is safe and allowed; only plaintext HTTP
  // SSE-C is blocked (default `is_https=false` preserves strict fail-closed default).
  static bool is_allowed_for_ssec(bool ssec_enabled,
                                  bool is_https = false) noexcept {
    return !ssec_enabled || is_https;
  }

  static bool is_valid_modify_spec(const PartUpdateSpec &spec,
                                   bool ssec_enabled = false,
                                   bool is_https = false) {
    if (!is_allowed_for_ssec(ssec_enabled, is_https)) return false;
    return !spec.key.empty() && spec.length > 0 && !spec.if_match_etag.empty();
  }

  // Real TOS FNS wire query: `modify=&offset=<offset>` (with optional
  // uploadId/partNumber only when operating on an explicit MPU part).
  static std::string build_modify_query(const PartUpdateSpec &spec) {
    std::string q = "modify=&offset=" + std::to_string(spec.offset);
    if (!spec.upload_id.empty() && spec.part_number >= 1) {
      q += "&partNumber=" + std::to_string(spec.part_number) +
           "&uploadId=" + spec.upload_id;
    }
    return q;
  }

  static std::string normalize_quoted_etag(std::string_view raw) {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
      raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
      raw.remove_suffix(1);
    }
    while (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
      raw.remove_prefix(1);
      raw.remove_suffix(1);
    }
    return "\"" + std::string(raw) + "\"";
  }

  static std::vector<std::pair<std::string, std::string>> build_modify_headers(
      const PartUpdateSpec &spec) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.emplace_back(kProtocolHeader, kProtocolVersion);
    hdrs.emplace_back("If-Match", normalize_quoted_etag(spec.if_match_etag));
    if (spec.part_size > 0) {
      hdrs.emplace_back("X-Tos-Part-Size", std::to_string(spec.part_size));
    }
    if (spec.length > 0) {
      hdrs.emplace_back("Content-Length", std::to_string(spec.length));
    }
    if (spec.recalculate_checksum) {
      hdrs.emplace_back("X-Tos-Recalculate-Object-Checksum", "true");
    }
    if (spec.crc64_ecma != 0) {
      hdrs.emplace_back("x-tos-hash-crc64ecma", std::to_string(spec.crc64_ecma));
    }
    return hdrs;
  }

  static std::vector<std::pair<std::string, std::string>>
  build_conditional_complete_headers(std::string_view expected_if_match_etag) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.emplace_back(kConditionalCompleteHeader, kProtocolVersion);
    if (!expected_if_match_etag.empty()) {
      hdrs.emplace_back("If-Match",
                        normalize_quoted_etag(expected_if_match_etag));
    }
    return hdrs;
  }

  static std::string build_conditional_complete_xml(
      const std::vector<ConditionalCompletePart> &parts,
      std::string_view /*expected_if_match_etag*/ = {}) {
    std::string xml = "<CompleteMultipartUpload>";
    for (const auto &p : parts) {
      xml += "<Part><PartNumber>" + std::to_string(p.part_number) +
             "</PartNumber><ETag>" + normalize_quoted_etag(p.etag) +
             "</ETag></Part>";
    }
    xml += "</CompleteMultipartUpload>";
    return xml;
  }

  // 0-0 readback Range header for ambiguous modify/append recovery.
  static std::string build_readback_probe_range() { return "bytes=0-0"; }

  static bool parse_u64_strict(std::string_view sv, uint64_t *out) {
    if (!out || sv.empty()) return false;
    uint64_t v = 0;
    for (char c : sv) {
      if (c < '0' || c > '9') return false;
      uint64_t d = static_cast<uint64_t>(c - '0');
      if (v > (UINT64_MAX - d) / 10ULL) return false;
      v = v * 10ULL + d;
    }
    *out = v;
    return true;
  }

  static PartUpdateResponse parse_modify_response(
      const std::vector<HttpHeader> &hdrs) {
    PartUpdateResponse out;
    auto eq_ci = [](std::string_view a, std::string_view b) {
      if (a.size() != b.size()) return false;
      for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + 32);
        if (ca != cb) return false;
      }
      return true;
    };
    for (const auto &h : hdrs) {
      if (eq_ci(h.name, "ETag")) {
        std::string_view v(h.value);
        while (!v.empty() && (v.front() == '"' || v.front() == ' ')) v.remove_prefix(1);
        while (!v.empty() && (v.back() == '"' || v.back() == ' ')) v.remove_suffix(1);
        out.etag.assign(v.data(), v.size());
      } else if (eq_ci(h.name, "x-tos-hash-crc64ecma") ||
                 eq_ci(h.name, "x-oss-hash-crc64ecma")) {
        uint64_t c = 0;
        if (parse_u64_strict(h.value, &c)) {
          out.crc64_ecma = c;
          out.has_crc64_ecma = true;
        }
      } else if (eq_ci(h.name, "x-tos-next-modify-offset") ||
                 eq_ci(h.name, "x-tos-next-append-position")) {
        uint64_t off = 0;
        if (parse_u64_strict(h.value, &off)) {
          out.next_modify_offset = off;
          out.has_next_modify_offset = true;
        }
      } else if (eq_ci(h.name, "x-tos-append-length")) {
        uint64_t alen = 0;
        if (parse_u64_strict(h.value, &alen)) {
          out.append_length = alen;
          out.has_append_length = true;
        }
      } else if (eq_ci(h.name, "x-tos-object-size")) {
        uint64_t osz = 0;
        if (parse_u64_strict(h.value, &osz)) {
          out.object_size = osz;
          out.has_object_size = true;
        }
      } else if (eq_ci(h.name, kProtocolHeader)) {
        out.protocol_version = h.value;
      }
    }
    return out;
  }

  // Exact (HTTP, Code, EC) classification matrix (TosFuse part_update_transport.cc):
  // - EC 0005-00000217 / AppendOutcomeUnknown      -> kAmbiguousUnknown (MUST readback)
  // - EC 0005-00000218 / AppendNotCommitted (503)  -> kTransient (pre-commit retryable)
  // - EC 0005-00000028 / ConditionNotMet (412)     -> kPreconditionFail
  // - EC 0017-00000208 / OffsetNotMatched (409)    -> kConflict
  // - EC 0005-00000005 / UpdateConflict (409)      -> kConflict
  // - EC 0005-00000215 / ObjectSizeLimitExceeded   -> kConflict (-EFBIG at caller)
  // - EC 0005-00000214 / AppendNotSupported (409)  -> kUnsupported
  // - EC 0017-00000209 / NotAppendable (409)       -> kUnsupported
  // - EC 0005-00000207 / FNSPartUpdateNotCommitted -> kUnsupported
  // - EC 0005-00000041 / MethodNotAllowed (405)    -> kUnsupported
  // - EC 0001-00000002 / ServiceUnavailable / TemporarilyPaused -> kTransient
  static PartUpdateFailureClass classify_failure_ex(
      int http_status, std::string_view err_code, std::string_view ec,
      bool ssec_enabled = false, bool is_https = false) {
    if (!is_allowed_for_ssec(ssec_enabled, is_https)) {
      return PartUpdateFailureClass::kSsecBlocked;
    }
    if (http_status >= 200 && http_status < 300 && err_code.empty() &&
        ec.empty()) {
      return PartUpdateFailureClass::kOk;
    }
    if (ec == "0005-00000217" || err_code == "AppendOutcomeUnknown") {
      return PartUpdateFailureClass::kAmbiguousUnknown;
    }
    if (ec == "0005-00000218" || err_code == "AppendNotCommitted") {
      return PartUpdateFailureClass::kTransient;
    }
    if (ec == "0005-00000214" || err_code == "AppendNotSupported" ||
        ec == "0017-00000209" || err_code == "NotAppendable" ||
        ec == "0005-00000207" || err_code == "FNSPartUpdateNotCommitted" ||
        ec == "0005-00000041" || err_code == "MethodNotAllowed" ||
        ec == "0005-00000208" || http_status == 405 || http_status == 501 ||
        err_code == "NotImplemented") {
      return PartUpdateFailureClass::kUnsupported;
    }
    if (ec == "0005-00000028" || err_code == "ConditionNotMet" ||
        http_status == 412 || err_code == "PreconditionFailed" ||
        err_code == "MismatchObject") {
      return PartUpdateFailureClass::kPreconditionFail;
    }
    if (ec == "0017-00000208" || err_code == "OffsetNotMatched" ||
        ec == "0005-00000005" || err_code == "UpdateConflict" ||
        ec == "0005-00000215" || err_code == "ObjectSizeLimitExceeded" ||
        http_status == 409 || err_code == "PositionNotEqualToLength" ||
        err_code == "ObjectNotAppendable" || err_code == "OffsetNotMatch") {
      return PartUpdateFailureClass::kConflict;
    }
    if (ec == "0001-00000002" || err_code == "ServiceUnavailable" ||
        err_code == "TemporarilyPaused" || http_status == 0 ||
        http_status == 408 || http_status == 429 || http_status >= 500 ||
        err_code == "SlowDown" || err_code == "RequestTimeout" ||
        err_code == "ExceedQPSLimit" || err_code == "ExceedBucketQPSLimit" ||
        err_code == "ExceedAccountQPSLimit" ||
        err_code == "ExceedClusterQPSLimit" ||
        err_code == "ExceedQosPolicyQpsLimit") {
      return PartUpdateFailureClass::kTransient;
    }
    if (err_code == "InvalidArgument" && ec.empty()) {
      return PartUpdateFailureClass::kUnsupported;
    }
    return PartUpdateFailureClass::kFatal;
  }

  static PartUpdateFailureClass classify_failure(int http_status,
                                                 std::string_view err_code,
                                                 bool ssec_enabled = false) {
    return classify_failure_ex(http_status, err_code, {}, ssec_enabled,
                               /*is_https=*/false);
  }
};

}  // namespace clouddrive
}  // namespace OssFileSystem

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
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "cd_api.h"

namespace OssFileSystem {
namespace clouddrive {

// Parsed S3 endpoint URL with canonical Host header (omitting default ports
// 80/443, bracketing IPv6 literals) matching PhotonHttpTransport / libcurl.
struct S3ParsedEndpoint {
  std::string scheme;    // "http" or "https"
  std::string host;      // unbracketed lowercase hostname or IP
  uint16_t port = 80;
  std::string host_hdr;  // lowercase host (or [ipv6]) + optional :port
  std::string base_url;  // scheme://host_hdr (no trailing slash)
};

bool parse_s3_endpoint(std::string_view raw, S3ParsedEndpoint *out);
std::vector<S3ParsedEndpoint> parse_s3_endpoints(std::string_view csv);

// Pure cryptographic & encoding helpers for AWS Signature Version 4.
std::string s3_sha256_hex(std::string_view data);
std::string s3_md5_base64(std::string_view data);
// Computes standard S3 multipart ETag ("<md5(concat(raw_md5_i))>-<N>") from
// unquoted/quoted per-part hex MD5 ETags. Returns empty string if any part
// ETag is not a 32-hex-char MD5.
std::string s3_compute_multipart_etag(
    const std::vector<std::string> &part_etags);
bool s3_derive_signing_key(std::string_view secret_key,
                           std::string_view date_stamp,
                           std::string_view region, std::string_view service,
                           uint8_t key_out[32]);

struct S3SigV4Input {
  std::string method;         // "GET", "HEAD", "PUT", "POST", "DELETE"
  std::string host_hdr;       // Exact HTTP Host header value
  std::string canonical_uri;  // Already RFC 3986 path-encoded (starts with '/')
  std::vector<std::pair<std::string, std::string>> query_params;  // Unencoded
  std::vector<HttpHeader> extra_headers;  // Additional headers (e.g. x-amz-*, content-md5)
  std::string payload_sha256;             // Hex SHA-256 or "UNSIGNED-PAYLOAD"
  std::string access_key;
  std::string secret_key;
  std::string session_token;
  std::string region = "us-east-1";
  std::string service = "s3";
  // Optional UTC timestamp "YYYYMMDDTHHMMSSZ". When empty, current UTC time is used.
  std::string amz_date;
};

struct S3SigV4Output {
  std::string canonical_query;
  std::string amz_date;
  std::string payload_sha256;
  std::string signed_headers;
  std::string canonical_request;
  std::string string_to_sign;
  std::string signature;
  std::string authorization;
};

// Signs an S3 request using AWS4-HMAC-SHA256. If cached_signing_key is non-null,
// it must point to the 32-byte derived kSigning key for in.amz_date[0..8).
bool s3_sign_v4(const S3SigV4Input &in, S3SigV4Output *out,
                const uint8_t *cached_signing_key = nullptr);

// Pure XML / URL / HTTP-date helpers for S3 REST responses.
std::string s3_xml_escape(std::string_view s);
std::string s3_xml_unescape(std::string_view s);
std::string s3_url_decode(std::string_view s, bool plus_as_space = true);
bool s3_parse_http_date(std::string_view s, struct timespec *out);

enum class S3BucketType : uint8_t {
  kUnknown = 0,
  kFns = 1,
  kHns = 2,
};

struct S3ListObjectEntry {
  std::string key;
  uint64_t size = 0;
  struct timespec mtime = {};
  std::string etag;  // Unquoted ETag value
  // P67 (G63-P1-03): Optional inline user metadata returned when
  // ListObjectsV2 is requested with `fetch-meta=true`.
  std::vector<std::pair<std::string, std::string>> user_meta;
};

struct S3ListV2Result {
  std::vector<S3ListObjectEntry> objects;
  std::vector<std::string> common_prefixes;
  bool is_truncated = false;
  std::string next_continuation_token;
  uint64_t key_count = 0;
};

bool s3_parse_list_v2_xml(std::string_view xml, S3ListV2Result *out);
std::string s3_extract_xml_tag(std::string_view xml, std::string_view tag);
std::string s3_extract_error_code(std::string_view xml);
std::string s3_extract_error_ec(std::string_view body);

struct S3DeleteError {
  std::string key;
  std::string code;
  std::string message;
};

void s3_parse_delete_errors_xml(std::string_view xml,
                                std::vector<S3DeleteError> *out);

// Test helpers: override minimum multipart part size or multipart copy
// threshold on an S3Api instance (production defaults: 5 MiB / 5 GiB).
void set_s3_min_part_size_for_test(ICloudDriveApi *api, uint64_t bytes);
void set_s3_multipart_copy_threshold_for_test(ICloudDriveApi *api,
                                              uint64_t bytes);
// P17 (P0-7): Trigger dynamic credential refresh (OIDC / IMDSv2 / file) on an
// S3Api instance and optionally inspect the active snapshot.
bool refresh_s3_credentials_for_test(ICloudDriveApi *api,
                                     std::string *err_out = nullptr);

}  // namespace clouddrive
}  // namespace OssFileSystem

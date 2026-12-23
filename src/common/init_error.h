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

namespace OssFileSystem {

// Header-only structured startup / mount diagnostic error taxonomy
// (`OI1001`..`OI1999`, inspired by TosFuse InitErrorCode):
// Enables automated Kubernetes CSI / systemd healthchecks and operators to
// classify mount failures deterministically without fragile log regexes.
enum class InitErrorCode : uint16_t {
  kOk = 0,

  // OI1001..OI1099: Configuration & CLI validation
  kInvalidConfig = 1001,
  kMissingCredentials = 1002,
  kInvalidEndpoint = 1003,
  kInvalidChecksumMode = 1004,
  kInvalidSseConfig = 1005,
  kConflictingOptions = 1006,
  kInvalidOption = 1007,

  // OI1100..OI1199: Mountpoint & local runtime directory checks
  kMountpointMissing = 1101,
  kMountpointNotEmpty = 1102,
  kRuntimeDirInvalid = 1103,
  kRuntimeDirOnFuse = 1104,
  kCacheDirPermission = 1105,

  // OI1200..OI1299: Backend connectivity & authentication preflight
  kBackendUnreachable = 1201,
  kBucketNotFound = 1202,
  kAuthDenied = 1203,
  kTlsHandshakeFailed = 1204,
  kSsecKeyMismatch = 1205,
  kRegionMismatch = 1206,

  // OI1300..OI1399: Kernel FUSE / VDUSE / io_uring / FDSTORE transport
  kFuseMountFailed = 1301,
  kVduseControlMissing = 1302,
  kIoUringInitFailed = 1303,
  kFdstoreRestoreFailed = 1304,

  // OI1400..OI1999: Recovery, hot-upgrade & resource limits
  kDowngradeIncompatible = 1401,
  kPersistTableCorrupt = 1402,
  kQuotaInitFailed = 1403,
  kInternalInitError = 1999,
};

inline std::string init_error_code_id(InitErrorCode code) {
  if (code == InitErrorCode::kOk) return "OK";
  return "OI" + std::to_string(static_cast<uint16_t>(code));
}

inline const char *init_error_category(InitErrorCode code) {
  uint16_t v = static_cast<uint16_t>(code);
  if (v == 0) return "ok";
  if (v < 1100) return "config";
  if (v < 1200) return "local_fs";
  if (v < 1300) return "backend";
  if (v < 1400) return "transport";
  return "recovery";
}

inline const char *init_error_remediation(InitErrorCode code) {
  switch (code) {
    case InitErrorCode::kOk:
      return "";
    case InitErrorCode::kInvalidConfig:
      return "Check config JSON syntax and flag values.";
    case InitErrorCode::kMissingCredentials:
      return "Provide access_key/secret_key, ram_role, or credentials file.";
    case InitErrorCode::kInvalidEndpoint:
      return "Verify endpoint URL scheme (http/https) and host.";
    case InitErrorCode::kInvalidChecksumMode:
      return "Set s3_checksum_mode to none, crc32c, or crc64nvme.";
    case InitErrorCode::kInvalidSseConfig:
      return "Verify s3_sse_mode and 32-byte Base64 SSE-C key / MD5.";
    case InitErrorCode::kMountpointMissing:
      return "Create the target mountpoint directory before mounting.";
    case InitErrorCode::kRuntimeDirInvalid:
    case InitErrorCode::kRuntimeDirOnFuse:
      return "Choose a local non-symlink runtime directory outside the mountpoint.";
    case InitErrorCode::kBackendUnreachable:
      return "Verify network route, DNS, firewall, and endpoint health.";
    case InitErrorCode::kBucketNotFound:
      return "Verify bucket name or enable auto_create_bucket.";
    case InitErrorCode::kAuthDenied:
      return "Check IAM/STS permissions, clock skew, and bucket policy.";
    case InitErrorCode::kTlsHandshakeFailed:
      return "Verify CA bundle (ca_file) and TLS certificate chain.";
    case InitErrorCode::kSsecKeyMismatch:
      return "Verify SSE-C customer key matches the object encryption key.";
    case InitErrorCode::kVduseControlMissing:
      return "Load kernel modules: modprobe vduse virtio_vdpa virtiofs.";
    case InitErrorCode::kInvalidOption:
      return "Check command-line option syntax and URL encoding.";
    case InitErrorCode::kRegionMismatch:
      return "Set --oss_region / s3_region to match the bucket's x-amz-bucket-region header.";
    case InitErrorCode::kDowngradeIncompatible:
      return "Disable newer required capability bits before downgrading.";
    default:
      return "Inspect ossfs2 logs for detailed errno context.";
  }
}

inline bool is_deferrable_init_error(InitErrorCode code) {
  return code == InitErrorCode::kBackendUnreachable ||
         code == InitErrorCode::kTlsHandshakeFailed;
}

// P25 (P2-4): Classifies empty-body HEAD bucket probe responses using HTTP
// status, `x-amz-bucket-region` header, and transport errno into OI1201..OI1206.
inline InitErrorCode classify_head_http_init_error(
    int http_status, std::string_view bucket_region_hdr = {},
    std::string_view configured_region = {}, int transport_errno = 0) {
  if (http_status == 0) {
    if (transport_errno == EPROTO || transport_errno == EKEYREJECTED) {
      return InitErrorCode::kTlsHandshakeFailed;
    }
    return InitErrorCode::kBackendUnreachable;
  }
  if ((http_status == 301 || http_status == 400 || http_status == 403) &&
      !bucket_region_hdr.empty() && !configured_region.empty() &&
      bucket_region_hdr != configured_region) {
    return InitErrorCode::kRegionMismatch;
  }
  if (http_status == 404) return InitErrorCode::kBucketNotFound;
  if (http_status == 401 || http_status == 403) return InitErrorCode::kAuthDenied;
  if (http_status == 400) return InitErrorCode::kInvalidConfig;
  if (http_status >= 500 || http_status == 429 || http_status == 408) {
    return InitErrorCode::kBackendUnreachable;
  }
  return InitErrorCode::kInternalInitError;
}

inline std::string format_init_error_json(InitErrorCode code,
                                          std::string_view detail,
                                          int sys_errno = 0) {
  auto esc = [](std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
      if (c == '"' || c == '\\') out.push_back('\\');
      if (c == '\n') {
        out += "\\n";
      } else {
        out.push_back(c);
      }
    }
    return out;
  };
  return "{\"code\":\"" + init_error_code_id(code) + "\",\"category\":\"" +
         init_error_category(code) + "\",\"errno\":" +
         std::to_string(sys_errno) + ",\"deferrable\":" +
         std::string(is_deferrable_init_error(code) ? "true" : "false") +
         ",\"detail\":\"" + esc(detail) + "\",\"remediation\":\"" +
         esc(init_error_remediation(code)) + "\"}";
}

}  // namespace OssFileSystem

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
  kDnsResolveFailed = 1207,
  kClockSkewed = 1208,
  kRateLimited = 1209,
  kBucketVersionedRejected = 1210,
  kProxyError = 1211,
  kQuotaExceeded = 1212,
  kRequestTimeout = 1213,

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
    case InitErrorCode::kDnsResolveFailed:
      return "Check DNS resolvers (/etc/resolv.conf) and endpoint hostname.";
    case InitErrorCode::kClockSkewed:
      return "Synchronize host system clock via NTP/chrony to within 15 minutes of server time.";
    case InitErrorCode::kRateLimited:
      return "Backend throttled startup probe; retry or raise bucket QPS limits.";
    case InitErrorCode::kBucketVersionedRejected:
      return "Disable bucket versioning or unset s3_reject_versioned_bucket.";
    case InitErrorCode::kProxyError:
      return "Verify HTTP(S) proxy host, port, and credentials.";
    case InitErrorCode::kQuotaExceeded:
      return "Check bucket storage/bandwidth quota and account standing.";
    case InitErrorCode::kRequestTimeout:
      return "Increase connect/request timeout or inspect network path latency.";
    case InitErrorCode::kDowngradeIncompatible:
      return "Disable newer required capability bits before downgrading.";
    default:
      return "Inspect ossfs2 logs for detailed errno context.";
  }
}

// P30 (P1): Stage-aware startup initialization classifier (inspired by TosFuse
// InitError): maps 60+ libcurl error codes and S3/OSS XML error codes into
// structured OI1xxx codes, and enforces fail-closed non-deferrability on
// `InitStage::kHeadBucket` when SSE encryption is configured!
enum class InitStage : uint8_t {
  kConfig = 0,
  kLocalFs = 1,
  kCredentials = 2,
  kHeadBucket = 3,
  kListPrefix = 4,
  kTransport = 5,
  kRecovery = 6,
};

inline bool is_deferrable_init_error(InitErrorCode code) {
  return code == InitErrorCode::kBackendUnreachable ||
         code == InitErrorCode::kTlsHandshakeFailed ||
         code == InitErrorCode::kDnsResolveFailed ||
         code == InitErrorCode::kRateLimited ||
         code == InitErrorCode::kRequestTimeout;
}

inline bool is_deferrable_init_error(InitErrorCode code, InitStage stage,
                                     bool sse_encrypted) {
  // Encrypted mounts MUST NEVER defer kHeadBucket preflight (fail-closed so
  // wrong SSE-C/SSE-KMS keys or versioned/unverified buckets never mount).
  if (sse_encrypted && stage == InitStage::kHeadBucket) {
    return false;
  }
  if (stage == InitStage::kConfig || stage == InitStage::kLocalFs ||
      stage == InitStage::kCredentials) {
    return false;
  }
  return is_deferrable_init_error(code);
}

// Classifies libcurl numeric CURLcode values (covering 35+ transport/TLS/DNS/
// proxy/HTTP error codes without requiring <curl/curl.h> in header-only callers).
inline InitErrorCode classify_curl_init_error(int curl_code) {
  switch (curl_code) {
    case 0:  // CURLE_OK
      return InitErrorCode::kOk;
    case 1:  // CURLE_UNSUPPORTED_PROTOCOL
    case 3:  // CURLE_URL_MALFORMAT
    case 4:  // CURLE_NOT_BUILT_IN
    case 43: // CURLE_BAD_FUNCTION_ARGUMENT
    case 48: // CURLE_UNKNOWN_OPTION
    case 49: // CURLE_SETOPT_OPTION_SYNTAX
      return InitErrorCode::kInvalidEndpoint;
    case 5:  // CURLE_COULDNT_RESOLVE_PROXY
    case 97: // CURLE_PROXY
      return InitErrorCode::kProxyError;
    case 6:  // CURLE_COULDNT_RESOLVE_HOST
      return InitErrorCode::kDnsResolveFailed;
    case 7:  // CURLE_COULDNT_CONNECT
    case 8:  // CURLE_WEIRD_SERVER_REPLY
    case 16: // CURLE_HTTP2
    case 18: // CURLE_PARTIAL_FILE
    case 45: // CURLE_INTERFACE_FAILED
    case 47: // CURLE_TOO_MANY_REDIRECTS
    case 52: // CURLE_GOT_NOTHING
    case 55: // CURLE_SEND_ERROR
    case 56: // CURLE_RECV_ERROR
    case 92: // CURLE_HTTP2_STREAM
    case 95: // CURLE_HTTP3
      return InitErrorCode::kBackendUnreachable;
    case 28: // CURLE_OPERATION_TIMEDOUT
      return InitErrorCode::kRequestTimeout;
    case 35: // CURLE_SSL_CONNECT_ERROR
    case 51: // CURLE_PEER_FAILED_VERIFICATION (legacy)
    case 53: // CURLE_SSL_ENGINE_NOTFOUND
    case 54: // CURLE_SSL_ENGINE_SETFAILED
    case 58: // CURLE_SSL_CERTPROBLEM
    case 59: // CURLE_SSL_CIPHER
    case 60: // CURLE_PEER_FAILED_VERIFICATION / SSL_CACERT
    case 64: // CURLE_USE_SSL_FAILED
    case 66: // CURLE_SSL_ENGINE_INITFAILED
    case 77: // CURLE_SSL_CACERT_BADFILE
    case 80: // CURLE_SSL_SHUTDOWN_FAILED
    case 82: // CURLE_SSL_CRL_BADFILE
    case 83: // CURLE_SSL_ISSUER_ERROR
    case 90: // CURLE_SSL_PINNEDPUBKEYNOTMATCH
    case 91: // CURLE_SSL_INVALIDCERTSTATUS
    case 96: // CURLE_QUIC_CONNECT_ERROR
    case 98: // CURLE_HTTP3_CONNECT / SSL_CLIENTCERT
      return InitErrorCode::kTlsHandshakeFailed;
    case 9:  // CURLE_REMOTE_ACCESS_DENIED
    case 67: // CURLE_LOGIN_DENIED
      return InitErrorCode::kAuthDenied;
    case 27: // CURLE_OUT_OF_MEMORY
      return InitErrorCode::kQuotaInitFailed;
    default:
      return InitErrorCode::kBackendUnreachable;
  }
}

// Classifies 35+ S3 / Aliyun OSS / RustFS / TOS XML `<Code>` error strings.
inline InitErrorCode classify_s3_xml_init_error(std::string_view xml_code,
                                                int http_status = 0) {
  if (xml_code == "NoSuchBucket" || xml_code == "NoSuchKey") {
    return InitErrorCode::kBucketNotFound;
  }
  if (xml_code == "InvalidBucketName" || xml_code == "InvalidURI" ||
      xml_code == "InvalidArgument" || xml_code == "MalformedXML" ||
      xml_code == "InvalidRequest" || xml_code == "BadDigest") {
    return InitErrorCode::kInvalidConfig;
  }
  if (xml_code == "AccessDenied" || xml_code == "InvalidAccessKeyId" ||
      xml_code == "SignatureDoesNotMatch" || xml_code == "ExpiredToken" ||
      xml_code == "InvalidToken" || xml_code == "TokenRefreshRequired" ||
      xml_code == "InvalidSecurity" || xml_code == "AccountProblem" ||
      xml_code == "AllAccessDisabled" || xml_code == "NotSignedUp" ||
      xml_code == "InvalidPayer" || xml_code == "AuthorizationHeaderMalformed" ||
      xml_code == "InvalidPolicyDocument" || xml_code == "Unauthorized") {
    return InitErrorCode::kAuthDenied;
  }
  if (xml_code == "RequestTimeTooSkewed") {
    return InitErrorCode::kClockSkewed;
  }
  if (xml_code == "PermanentRedirect" || xml_code == "TemporaryRedirect" ||
      xml_code == "IllegalLocationConstraintException" ||
      xml_code == "AuthorizationQueryParametersError" ||
      xml_code == "InvalidLocationConstraint") {
    return InitErrorCode::kRegionMismatch;
  }
  if (xml_code == "InvalidEncryptionAlgorithmError" ||
      xml_code == "KMS.DisabledException" ||
      xml_code == "KMS.NotFoundException" ||
      xml_code == "KMS.KMSInvalidStateException" ||
      xml_code == "InvalidCustomerAlgorithm" ||
      xml_code == "InvalidCustomerKey" ||
      xml_code == "InvalidCustomerKeyMD5") {
    return InitErrorCode::kSsecKeyMismatch;
  }
  if (xml_code == "SlowDown" || xml_code == "TooManyRequests" ||
      xml_code == "RequestLimitExceeded" || xml_code == "QpsLimitExceeded") {
    return InitErrorCode::kRateLimited;
  }
  if (xml_code == "QuotaExceeded" || xml_code == "StorageClassNotAllowed" ||
      xml_code == "BucketQuotaExceeded") {
    return InitErrorCode::kQuotaExceeded;
  }
  if (xml_code == "RequestTimeout") {
    return InitErrorCode::kRequestTimeout;
  }
  if (xml_code == "InternalError" || xml_code == "ServiceUnavailable" ||
      xml_code == "Busy" || xml_code == "BandwidthLimitExceeded") {
    return InitErrorCode::kBackendUnreachable;
  }
  if (http_status != 0) {
    if (http_status == 404) return InitErrorCode::kBucketNotFound;
    if (http_status == 401 || http_status == 403) return InitErrorCode::kAuthDenied;
    if (http_status == 429) return InitErrorCode::kRateLimited;
    if (http_status == 408) return InitErrorCode::kRequestTimeout;
    if (http_status >= 500) return InitErrorCode::kBackendUnreachable;
  }
  return InitErrorCode::kInternalInitError;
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

inline InitErrorCode classify_errno_init_error(int err) {
  int e = (err < 0) ? -err : err;
  switch (e) {
    case 0:
      return InitErrorCode::kOk;
    case EACCES:
    case EPERM:
      return InitErrorCode::kAuthDenied;
    case ENOENT:
      return InitErrorCode::kBucketNotFound;
    case ETIMEDOUT:
      return InitErrorCode::kRequestTimeout;
    case EPROTO:
    case EKEYREJECTED:
      return InitErrorCode::kTlsHandshakeFailed;
    case EAGAIN:
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
    case EWOULDBLOCK:
#endif
      return InitErrorCode::kRateLimited;
    case ENOSPC:
    case EDQUOT:
      return InitErrorCode::kQuotaExceeded;
    case EINVAL:
      return InitErrorCode::kInvalidConfig;
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ECONNREFUSED:
    case ECONNRESET:
    case EPIPE:
      return InitErrorCode::kBackendUnreachable;
    default:
      return InitErrorCode::kBackendUnreachable;
  }
}

inline std::string format_init_error_json(InitErrorCode code,
                                          std::string_view detail,
                                          int sys_errno = 0) {
  auto esc = [](std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
      switch (c) {
        case '"':
          out += "\\\"";
          break;
        case '\\':
          out += "\\\\";
          break;
        case '\b':
          out += "\\b";
          break;
        case '\f':
          out += "\\f";
          break;
        case '\n':
          out += "\\n";
          break;
        case '\r':
          out += "\\r";
          break;
        case '\t':
          out += "\\t";
          break;
        default:
          if (c < 0x20u) {
            out += "\\u00";
            out.push_back(kHex[(c >> 4) & 0x0Fu]);
            out.push_back(kHex[c & 0x0Fu]);
          } else {
            out.push_back(static_cast<char>(c));
          }
          break;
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

// P70 (G63-P2-10) + P72 (G71-P0-13): Runtime TOS/S3 inner-code taxonomy +
// fixed-template sanitized `FSXERR_V1` error envelope (never leaks raw backend
// secrets/URLs).
enum class TosInnerCode : uint16_t {
  kOk = 0,
  kAccessDenied = 4030,
  kExpiredToken = 4031,
  kNoSuchKey = 4040,
  kNoSuchBucket = 4041,
  kUnsupported = 4050,
  kConflict = 4090,
  kPreconditionFailed = 4120,
  kEntityTooLarge = 4130,
  kRateLimited = 4290,
  kInternalError = 5000,
  kOutcomeUnknown = 5001,        // 0005-00000217 AppendOutcomeUnknown
  kAmbiguousOutcome = kOutcomeUnknown,
  kServiceUnavailable = 5030,    // 0001-00000002 ServiceUnavailable
  kTransientNotCommitted = 5031, // 0005-00000218 AppendNotCommitted
  kNetworkTimeout = 5040,
  kUnknown = 9999,
};

inline TosInnerCode classify_tos_inner_code(int http_status,
                                            std::string_view err_code,
                                            std::string_view ec = {}) {
  // Exact Volcengine TOS FNS PartUpdate EC classification (TosFuse
  // part_update_transport.cc):
  //   - 0005-00000217: AppendOutcomeUnknown -> ambiguous outcome (readback)
  //   - 0005-00000218: AppendNotCommitted (503) -> transient not committed
  //   - 0001-00000002: ServiceUnavailable (503) -> service unavailable
  //   - 0005-00000028: ConditionNotMet (412) -> precondition failed
  //   - 0017-00000208: OffsetNotMatched (409) -> conflict
  //   - 0005-00000005: UpdateConflict (409) -> conflict
  //   - 0005-00000215: ObjectSizeLimitExceeded (409) -> entity too large
  //   - 0005-00000214 / 0017-00000209 / 0005-00000207 / 0005-00000041 -> unsupported
  if (ec == "0005-00000217" || err_code == "AppendOutcomeUnknown") {
    return TosInnerCode::kOutcomeUnknown;
  }
  if (ec == "0005-00000218" || err_code == "AppendNotCommitted") {
    return TosInnerCode::kTransientNotCommitted;
  }
  if (ec == "0001-00000002") {
    return TosInnerCode::kServiceUnavailable;
  }
  if (ec == "0005-00000028" || err_code == "ConditionNotMet") {
    return TosInnerCode::kPreconditionFailed;
  }
  if (ec == "0017-00000208" || ec == "0005-00000005" ||
      err_code == "OffsetNotMatched") {
    return TosInnerCode::kConflict;
  }
  if (ec == "0005-00000214" || ec == "0017-00000209" ||
      ec == "0005-00000207" || ec == "0005-00000041" ||
      err_code == "AppendNotSupported" || err_code == "NotAppendable" ||
      err_code == "FNSPartUpdateNotCommitted" ||
      err_code == "MethodNotAllowed") {
    return TosInnerCode::kUnsupported;
  }
  if (ec == "0005-00000215" || err_code == "ObjectSizeLimitExceeded") {
    return TosInnerCode::kEntityTooLarge;
  }
  if (err_code == "ExpiredToken" || err_code == "InvalidToken") {
    return TosInnerCode::kExpiredToken;
  }
  if (err_code == "AccessDenied" || err_code == "SignatureDoesNotMatch") {
    return TosInnerCode::kAccessDenied;
  }
  if (err_code == "NoSuchKey") return TosInnerCode::kNoSuchKey;
  if (err_code == "NoSuchBucket") return TosInnerCode::kNoSuchBucket;
  if (err_code == "PreconditionFailed" || err_code == "MismatchObject") {
    return TosInnerCode::kPreconditionFailed;
  }
  if (err_code == "UpdateConflict" ||
      err_code == "ConditionalRequestConflict") {
    return TosInnerCode::kConflict;
  }
  if (err_code == "SlowDown" || err_code == "Throttling" ||
      http_status == 429) {
    return TosInnerCode::kRateLimited;
  }
  if (http_status == 503) return TosInnerCode::kServiceUnavailable;
  if (http_status == 504) return TosInnerCode::kNetworkTimeout;
  if (http_status == 405 || http_status == 501) {
    return TosInnerCode::kUnsupported;
  }
  if (http_status >= 500) return TosInnerCode::kInternalError;
  if (http_status == 413) return TosInnerCode::kEntityTooLarge;
  if (http_status == 409) return TosInnerCode::kConflict;
  if (http_status == 412) return TosInnerCode::kPreconditionFailed;
  if (http_status == 404) return TosInnerCode::kNoSuchKey;
  if (http_status == 403) return TosInnerCode::kAccessDenied;
  return (http_status >= 200 && http_status < 300) ? TosInnerCode::kOk
                                                   : TosInnerCode::kUnknown;
}

inline std::string format_fsxerr_v1(InitErrorCode code, int sys_errno = 0,
                                    TosInnerCode inner = TosInnerCode::kOk) {
  return "FSXERR_V1 code=" + init_error_code_id(code) +
         " category=" + init_error_category(code) +
         " errno=" + std::to_string(sys_errno) +
         " inner=" + std::to_string(static_cast<uint16_t>(inner)) +
         " deferrable=" + (is_deferrable_init_error(code) ? "1" : "0");
}

}  // namespace OssFileSystem

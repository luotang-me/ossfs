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

// Native S3-compatible / RustFS / MinIO backend implementing ICloudDriveApi
// with AWS Signature Version 4 (AWS4-HMAC-SHA256), multi-endpoint active-active
// round-robin & failover, parallel S3 Multipart Upload, zero-disk streaming
// uploads, native server-side CopyObject, and 1000-key multi-object Delete.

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

namespace {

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

std::string bytes_to_hex_lower(const uint8_t *data, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    out.push_back(kHex[(data[i] >> 4) & 0x0F]);
    out.push_back(kHex[data[i] & 0x0F]);
  }
  return out;
}

bool hmac_sha256_raw(const void *key, size_t key_len, std::string_view msg,
                     uint8_t out[32]) {
  unsigned int out_len = 0;
  unsigned char buf[EVP_MAX_MD_SIZE];
  if (!HMAC(EVP_sha256(), key, static_cast<int>(key_len),
            reinterpret_cast<const unsigned char *>(msg.data()), msg.size(),
            buf, &out_len) ||
      out_len != 32) {
    return false;
  }
  std::memcpy(out, buf, 32);
  return true;
}

std::string format_amz_date_utc(time_t t) {
  struct tm tm_utc {};
  gmtime_r(&t, &tm_utc);
  char buf[80];
  std::snprintf(buf, sizeof(buf), "%04d%02d%02dT%02d%02d%02dZ",
                tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
  return std::string(buf);
}

std::string trim_and_collapse_ws(std::string_view s) {
  size_t a = 0;
  while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' ||
                          s[a] == '\n')) {
    a++;
  }
  size_t b = s.size();
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' ||
                   s[b - 1] == '\n')) {
    b--;
  }
  std::string out;
  out.reserve(b - a);
  bool prev_space = false;
  for (size_t i = a; i < b; i++) {
    char c = s[i];
    if (c == ' ' || c == '\t') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
    } else {
      out.push_back(c);
      prev_space = false;
    }
  }
  return out;
}

int64_t civil_days_since_epoch(int64_t y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool parse_u64_sv(std::string_view sv, uint64_t *out) {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
    sv.remove_suffix(1);
  }
  if (sv.empty() || !out) return false;
  uint64_t v = 0;
  for (char c : sv) {
    if (c < '0' || c > '9') return false;
    uint64_t d = static_cast<uint64_t>(c - '0');
    if (v > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
    v = v * 10 + d;
  }
  *out = v;
  return true;
}

std::string strip_etag_quotes(std::string_view raw) {
  while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
    raw.remove_suffix(1);
  }
  // P33-18 (TosFuse StrongEtag): Reject weak ETags (`W/"..."` / `w/"..."`) so
  // non-byte-exact weak validators can never commit write/copy metadata.
  if (raw.size() >= 2 && (raw[0] == 'W' || raw[0] == 'w') && raw[1] == '/') {
    return {};
  }
  if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
    raw = raw.substr(1, raw.size() - 2);
  }
  return std::string(raw);
}

std::string quote_etag(std::string_view unquoted_or_quoted) {
  std::string clean = strip_etag_quotes(unquoted_or_quoted);
  if (clean.empty()) return {};
  return "\"" + clean + "\"";
}

// Finds the inner text of the next <tag ...>...</tag> occurrence starting at
// *cursor. Advances *cursor past </tag>. Zero heap allocations for standard
// S3 XML tag names (<= 90 bytes).
bool find_next_xml_element(std::string_view xml, std::string_view tag,
                           size_t *cursor, std::string_view *inner_out) {
  if (!cursor || !inner_out || tag.empty()) return false;
  char close_stack[96];
  std::string close_heap;
  std::string_view close_tag;
  if (tag.size() + 3 <= sizeof(close_stack)) {
    close_stack[0] = '<';
    close_stack[1] = '/';
    std::memcpy(close_stack + 2, tag.data(), tag.size());
    close_stack[2 + tag.size()] = '>';
    close_tag = std::string_view(close_stack, tag.size() + 3);
  } else {
    close_heap = "</" + std::string(tag) + ">";
    close_tag = close_heap;
  }

  size_t pos = *cursor;
  while (pos < xml.size()) {
    size_t lt = xml.find('<', pos);
    if (lt == std::string_view::npos) return false;
    size_t name_start = lt + 1;
    if (name_start >= xml.size()) return false;
    if (xml[name_start] == '/' || xml[name_start] == '?' ||
        xml[name_start] == '!') {
      pos = name_start + 1;
      continue;
    }
    size_t gt = xml.find('>', name_start);
    if (gt == std::string_view::npos) return false;

    // Extract tag name (strip optional XML namespace prefix "ns:").
    size_t name_end = name_start;
    while (name_end < gt && xml[name_end] != ' ' && xml[name_end] != '\t' &&
           xml[name_end] != '\r' && xml[name_end] != '\n' &&
           xml[name_end] != '/') {
      name_end++;
    }
    std::string_view full_name = xml.substr(name_start, name_end - name_start);
    std::string_view local_name = full_name;
    size_t colon = full_name.rfind(':');
    if (colon != std::string_view::npos) {
      local_name = full_name.substr(colon + 1);
    }

    if (local_name == tag) {
      // Self-closing tag: <Tag/>
      if (gt > name_start && xml[gt - 1] == '/') {
        *inner_out = std::string_view{};
        *cursor = gt + 1;
        return true;
      }
      // Match closing tag (with matching optional namespace prefix).
      size_t close_pos = std::string_view::npos;
      size_t close_len = close_tag.size();
      if (full_name == tag) {
        close_pos = xml.find(close_tag, gt + 1);
      } else {
        char exact_stack[96];
        std::string exact_heap;
        std::string_view exact_close;
        if (full_name.size() + 3 <= sizeof(exact_stack)) {
          exact_stack[0] = '<';
          exact_stack[1] = '/';
          std::memcpy(exact_stack + 2, full_name.data(), full_name.size());
          exact_stack[2 + full_name.size()] = '>';
          exact_close = std::string_view(exact_stack, full_name.size() + 3);
        } else {
          exact_heap = "</" + std::string(full_name) + ">";
          exact_close = exact_heap;
        }
        close_pos = xml.find(exact_close, gt + 1);
        close_len = exact_close.size();
        if (close_pos == std::string_view::npos) {
          close_pos = xml.find(close_tag, gt + 1);
          close_len = close_tag.size();
        }
      }
      if (close_pos == std::string_view::npos) return false;
      *inner_out = xml.substr(gt + 1, close_pos - (gt + 1));
      *cursor = close_pos + close_len;
      return true;
    }
    pos = gt + 1;
  }
  return false;
}

uint64_t jitter_us(uint64_t us) {
  // P29 (NEW-P0-8): Avoid raw std::random_device (throws std::system_error on EMFILE).
  thread_local std::minstd_rand rng(static_cast<uint32_t>(safe_random_seed()));
  if (us < 10) return us;
  uint64_t span = us / 5;
  return us - span + rng() % (2 * span + 1);
}

bool is_retryable_s3_errno(int r) {
  return r != -ENOMEM && r != -ENOBUFS && r != -EINVAL && r != -ECANCELED &&
         r != -EMSGSIZE;
}

bool is_retryable_s3_200_error_code(std::string_view code) {
  return code == "InternalError" || code == "SlowDown" ||
         code == "ServiceUnavailable" || code == "RequestTimeout" ||
         code == "Busy" || code == "OperationAborted" ||
         code == "UpdateConflict";
}

bool is_ambiguous_complete_error(int r) {
  switch (r) {
    case -EIO:
    case -ETIMEDOUT:
    case -ECONNRESET:
    case -EPIPE:
    case -EAGAIN:
    case -ENOENT:
    case -ECOMM:
    case -EHOSTUNREACH:
    case -ENETUNREACH:
      return true;
    default:
      return false;
  }
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool has_header_ci(const std::vector<HttpHeader> &hdrs, std::string_view name) {
  for (const auto &h : hdrs) {
    if (ascii_equals_ignore_case(h.name, name)) return true;
  }
  return false;
}

}  // namespace

bool parse_s3_endpoint(std::string_view raw, S3ParsedEndpoint *out) {
  if (!out) return false;
  while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() &&
         (std::isspace(static_cast<unsigned char>(raw.back())) ||
          raw.back() == '/')) {
    raw.remove_suffix(1);
  }
  S3ParsedEndpoint ep;
  uint16_t default_port = 80;
  size_t host_start = 0;
  if (raw.size() > 7 && strncasecmp(raw.data(), "http://", 7) == 0) {
    ep.scheme = "http";
    default_port = 80;
    host_start = 7;
  } else if (raw.size() > 8 && strncasecmp(raw.data(), "https://", 8) == 0) {
    ep.scheme = "https";
    default_port = 443;
    host_start = 8;
  } else if (raw.size() > 7 && strncasecmp(raw.data(), "rdma://", 7) == 0) {
    ep.scheme = "rdma";
    default_port = 19600;
    host_start = 7;
  } else if (raw.size() > 7 && strncasecmp(raw.data(), "roce://", 7) == 0) {
    ep.scheme = "roce";
    default_port = 19600;
    host_start = 7;
  } else {
    return false;
  }
  std::string_view rest = raw.substr(host_start);
  size_t slash = rest.find_first_of("/?#");
  std::string_view auth =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  if (auth.empty() || auth.find('@') != std::string_view::npos) return false;

  if (auth.front() == '[') {
    size_t close = auth.find(']');
    if (close == std::string_view::npos || close <= 1) return false;
    ep.host = to_lower_ascii(auth.substr(1, close - 1));
    std::string_view after = auth.substr(close + 1);
    if (!after.empty()) {
      if (after.front() != ':' || after.size() < 2) return false;
      uint64_t p = 0;
      if (!parse_u64_sv(after.substr(1), &p) || p == 0 || p > 65535) {
        return false;
      }
      ep.port = static_cast<uint16_t>(p);
    } else {
      ep.port = default_port;
    }
    ep.host_hdr = "[" + ep.host + "]";
    if (ep.port != default_port) {
      ep.host_hdr += ":" + std::to_string(ep.port);
    }
  } else {
    size_t colon = auth.rfind(':');
    if (colon != std::string_view::npos) {
      ep.host = to_lower_ascii(auth.substr(0, colon));
      uint64_t p = 0;
      if (!parse_u64_sv(auth.substr(colon + 1), &p) || p == 0 || p > 65535) {
        return false;
      }
      ep.port = static_cast<uint16_t>(p);
    } else {
      ep.host = to_lower_ascii(auth);
      ep.port = default_port;
    }
    if (ep.host.empty()) return false;
    ep.host_hdr = ep.host;
    if (ep.port != default_port) {
      ep.host_hdr += ":" + std::to_string(ep.port);
    }
  }
  ep.base_url = ep.scheme + "://" + ep.host_hdr;
  *out = std::move(ep);
  return true;
}

std::vector<S3ParsedEndpoint> parse_s3_endpoints(std::string_view csv) {
  std::vector<S3ParsedEndpoint> out;
  size_t pos = 0;
  while (pos < csv.size()) {
    while (pos < csv.size() &&
           (csv[pos] == ',' || csv[pos] == ';' ||
            std::isspace(static_cast<unsigned char>(csv[pos])))) {
      pos++;
    }
    size_t start = pos;
    while (pos < csv.size() && csv[pos] != ',' && csv[pos] != ';' &&
           !std::isspace(static_cast<unsigned char>(csv[pos]))) {
      pos++;
    }
    if (pos > start) {
      S3ParsedEndpoint ep;
      if (parse_s3_endpoint(csv.substr(start, pos - start), &ep)) {
        out.push_back(std::move(ep));
      }
    }
  }
  return out;
}

std::string s3_sha256_hex(std::string_view data) {
  if (data.empty()) return std::string(kEmptySha256Hex);
  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_Digest(data.data(), data.size(), digest, &dlen, EVP_sha256(),
                 nullptr) != 1 ||
      dlen != 32) {
    return {};
  }
  return bytes_to_hex_lower(digest, dlen);
}

std::string s3_md5_base64(std::string_view data) {
  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_Digest(data.data(), data.size(), digest, &dlen, EVP_md5(),
                 nullptr) != 1 ||
      dlen != 16) {
    return {};
  }
  return base64_encode(digest, dlen);
}

std::string s3_compute_multipart_etag(
    const std::vector<std::string> &part_etags) {
  if (part_etags.empty()) return {};
  std::string raw_concat;
  raw_concat.reserve(part_etags.size() * 16);
  for (const auto &et : part_etags) {
    std::string clean = strip_etag_quotes(et);
    if (clean.size() != 32) return {};
    for (size_t i = 0; i < 32; i += 2) {
      int hi = hex_nibble(clean[i]);
      int lo = hex_nibble(clean[i + 1]);
      if (hi < 0 || lo < 0) return {};
      raw_concat.push_back(static_cast<char>((hi << 4) | lo));
    }
  }
  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_Digest(raw_concat.data(), raw_concat.size(), digest, &dlen, EVP_md5(),
                 nullptr) != 1 ||
      dlen != 16) {
    return {};
  }
  return bytes_to_hex_lower(digest, dlen) + "-" +
         std::to_string(part_etags.size());
}

bool s3_derive_signing_key(std::string_view secret_key,
                           std::string_view date_stamp,
                           std::string_view region, std::string_view service,
                           uint8_t key_out[32]) {
  std::string k_secret = "AWS4" + std::string(secret_key);
  uint8_t k_date[32];
  uint8_t k_region[32];
  uint8_t k_service[32];
  if (!hmac_sha256_raw(k_secret.data(), k_secret.size(), date_stamp, k_date) ||
      !hmac_sha256_raw(k_date, 32, region, k_region) ||
      !hmac_sha256_raw(k_region, 32, service, k_service) ||
      !hmac_sha256_raw(k_service, 32, "aws4_request", key_out)) {
    return false;
  }
  return true;
}

bool s3_sign_v4(const S3SigV4Input &in, S3SigV4Output *out,
                const uint8_t *cached_signing_key) {
  if (!out || in.method.empty() || in.host_hdr.empty() ||
      in.canonical_uri.empty() || in.access_key.empty() ||
      in.secret_key.empty()) {
    return false;
  }
  const std::string amz_date =
      in.amz_date.empty() ? format_amz_date_utc(time(nullptr)) : in.amz_date;
  if (amz_date.size() < 8) return false;
  const std::string date_stamp = amz_date.substr(0, 8);
  const std::string payload_hash =
      in.payload_sha256.empty() ? std::string(kEmptySha256Hex)
                                : in.payload_sha256;
  const std::string region = in.region.empty() ? "us-east-1" : in.region;
  const std::string service = in.service.empty() ? "s3" : in.service;

  // 1. Canonical query string: RFC 3986 encode each key and value, then sort
  // lexicographically by (encoded_key, encoded_value).
  std::vector<std::pair<std::string, std::string>> enc_params;
  enc_params.reserve(in.query_params.size());
  for (const auto &kv : in.query_params) {
    enc_params.emplace_back(url_encode(kv.first, false),
                            url_encode(kv.second, false));
  }
  std::sort(enc_params.begin(), enc_params.end());
  std::string canonical_query;
  for (size_t i = 0; i < enc_params.size(); i++) {
    if (i > 0) canonical_query.push_back('&');
    canonical_query += enc_params[i].first;
    canonical_query.push_back('=');
    canonical_query += enc_params[i].second;
  }

  // 2. Canonical headers & signed headers list (always sign host,
  // x-amz-content-sha256, x-amz-date, optional x-amz-security-token, plus any
  // content-md5 / x-amz-* headers in extra_headers).
  std::map<std::string, std::string> canon_hdrs;
  canon_hdrs["host"] = trim_and_collapse_ws(in.host_hdr);
  canon_hdrs["x-amz-content-sha256"] = trim_and_collapse_ws(payload_hash);
  canon_hdrs["x-amz-date"] = trim_and_collapse_ws(amz_date);
  if (!in.session_token.empty()) {
    canon_hdrs["x-amz-security-token"] = trim_and_collapse_ws(in.session_token);
  }
  for (const auto &h : in.extra_headers) {
    std::string lname = to_lower_ascii(h.name);
    if (lname == "host" || lname == "authorization" || lname == "x-amz-date" ||
        lname == "x-amz-content-sha256" || lname == "x-amz-security-token") {
      continue;
    }
    if (lname == "content-md5" || lname.compare(0, 6, "x-amz-") == 0) {
      auto it = canon_hdrs.find(lname);
      std::string v = trim_and_collapse_ws(h.value);
      if (it == canon_hdrs.end()) {
        canon_hdrs.emplace(std::move(lname), std::move(v));
      } else {
        it->second += ",";
        it->second += v;
      }
    }
  }

  std::string canonical_headers_str;
  std::string signed_headers_str;
  for (const auto &kv : canon_hdrs) {
    canonical_headers_str += kv.first;
    canonical_headers_str.push_back(':');
    canonical_headers_str += kv.second;
    canonical_headers_str.push_back('\n');
    if (!signed_headers_str.empty()) signed_headers_str.push_back(';');
    signed_headers_str += kv.first;
  }

  // 3. Canonical request & string to sign.
  std::string canonical_request;
  canonical_request.reserve(in.method.size() + in.canonical_uri.size() +
                            canonical_query.size() +
                            canonical_headers_str.size() +
                            signed_headers_str.size() + payload_hash.size() +
                            16);
  canonical_request += in.method;
  canonical_request.push_back('\n');
  canonical_request += in.canonical_uri;
  canonical_request.push_back('\n');
  canonical_request += canonical_query;
  canonical_request.push_back('\n');
  canonical_request += canonical_headers_str;
  canonical_request.push_back('\n');
  canonical_request += signed_headers_str;
  canonical_request.push_back('\n');
  canonical_request += payload_hash;

  const std::string cred_scope =
      date_stamp + "/" + region + "/" + service + "/aws4_request";
  const std::string canonical_req_hash = s3_sha256_hex(canonical_request);
  if (canonical_req_hash.empty()) return false;

  std::string string_to_sign = "AWS4-HMAC-SHA256\n" + amz_date + "\n" +
                               cred_scope + "\n" + canonical_req_hash;

  uint8_t derived_key[32];
  const uint8_t *signing_key = cached_signing_key;
  if (!signing_key) {
    if (!s3_derive_signing_key(in.secret_key, date_stamp, region, service,
                               derived_key)) {
      return false;
    }
    signing_key = derived_key;
  }

  uint8_t sig_raw[32];
  if (!hmac_sha256_raw(signing_key, 32, string_to_sign, sig_raw)) {
    return false;
  }
  const std::string sig_hex = bytes_to_hex_lower(sig_raw, 32);

  out->canonical_query = std::move(canonical_query);
  out->amz_date = amz_date;
  out->payload_sha256 = payload_hash;
  out->signed_headers = signed_headers_str;
  out->canonical_request = std::move(canonical_request);
  out->string_to_sign = std::move(string_to_sign);
  out->signature = sig_hex;
  out->authorization = "AWS4-HMAC-SHA256 Credential=" + in.access_key + "/" +
                       cred_scope + ", SignedHeaders=" + signed_headers_str +
                       ", Signature=" + sig_hex;
  return true;
}

std::string s3_xml_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '&':
        out += "&amp;";
        break;
      case '<':
        out += "&lt;";
        break;
      case '>':
        out += "&gt;";
        break;
      case '"':
        out += "&quot;";
        break;
      case '\'':
        out += "&apos;";
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::string s3_xml_unescape(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size();) {
    if (s[i] == '&') {
      size_t semi = s.find(';', i + 1);
      if (semi != std::string_view::npos && semi - i <= 10) {
        std::string_view ent = s.substr(i + 1, semi - i - 1);
        if (ent == "amp") {
          out.push_back('&');
          i = semi + 1;
          continue;
        }
        if (ent == "lt") {
          out.push_back('<');
          i = semi + 1;
          continue;
        }
        if (ent == "gt") {
          out.push_back('>');
          i = semi + 1;
          continue;
        }
        if (ent == "quot") {
          out.push_back('"');
          i = semi + 1;
          continue;
        }
        if (ent == "apos") {
          out.push_back('\'');
          i = semi + 1;
          continue;
        }
        if (ent.size() >= 2 && ent[0] == '#') {
          unsigned long cp = 0;
          bool ok = true;
          if (ent.size() >= 3 && (ent[1] == 'x' || ent[1] == 'X')) {
            for (size_t k = 2; k < ent.size(); k++) {
              char c = ent[k];
              if (c >= '0' && c <= '9') {
                cp = (cp << 4) | static_cast<unsigned long>(c - '0');
              } else if (c >= 'a' && c <= 'f') {
                cp = (cp << 4) | static_cast<unsigned long>(c - 'a' + 10);
              } else if (c >= 'A' && c <= 'F') {
                cp = (cp << 4) | static_cast<unsigned long>(c - 'A' + 10);
              } else {
                ok = false;
                break;
              }
            }
          } else {
            for (size_t k = 1; k < ent.size(); k++) {
              char c = ent[k];
              if (c >= '0' && c <= '9') {
                cp = cp * 10 + static_cast<unsigned long>(c - '0');
              } else {
                ok = false;
                break;
              }
            }
          }
          if (ok && cp > 0 && cp <= 0x10FFFF) {
            if (cp < 0x80) {
              out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
              out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
              out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
              out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
              out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
              out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
              out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
              out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
              out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
              out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
            i = semi + 1;
            continue;
          }
        }
      }
    }
    out.push_back(s[i++]);
  }
  return out;
}

std::string s3_url_decode(std::string_view s, bool plus_as_space) {
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size();) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hex_val(s[i + 1]);
      int lo = hex_val(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 3;
        continue;
      }
    }
    if (plus_as_space && s[i] == '+') {
      out.push_back(' ');
      i++;
      continue;
    }
    out.push_back(s[i++]);
  }
  return out;
}

bool s3_parse_http_date(std::string_view s, struct timespec *out) {
  if (!out) return false;
  // IMF-fixdate (RFC 7231): "Fri, 18 Dec 2026 08:12:34 GMT"
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  size_t comma = s.find(',');
  if (comma != std::string_view::npos) {
    s.remove_prefix(comma + 1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
      s.remove_prefix(1);
    }
  }
  int day = 0, year = 0, hour = 0, min = 0, sec = 0;
  char mon_buf[8] = {};
  std::string copy(s);
  if (std::sscanf(copy.c_str(), "%d %3s %d %d:%d:%d", &day, mon_buf, &year,
                  &hour, &min, &sec) != 6) {
    return parse_rfc3339(s, out);
  }
  static constexpr const char *kMonths[12] = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  unsigned mon = 0;
  for (unsigned i = 0; i < 12; i++) {
    if (strncasecmp(mon_buf, kMonths[i], 3) == 0) {
      mon = i + 1;
      break;
    }
  }
  if (mon == 0 || day < 1 || day > 31 || hour < 0 || hour > 23 || min < 0 ||
      min > 59 || sec < 0 || sec > 60) {
    return false;
  }
  int64_t days = civil_days_since_epoch(year, mon, static_cast<unsigned>(day));
  int64_t secs = days * 86400LL + hour * 3600LL + min * 60LL + sec;
  out->tv_sec = static_cast<time_t>(secs);
  out->tv_nsec = 0;
  return true;
}

std::string s3_extract_xml_tag(std::string_view xml, std::string_view tag) {
  size_t cur = 0;
  std::string_view inner;
  if (!find_next_xml_element(xml, tag, &cur, &inner)) return {};
  return s3_xml_unescape(inner);
}

std::string s3_extract_error_code(std::string_view xml) {
  size_t cur = 0;
  std::string_view err_block;
  if (!find_next_xml_element(xml, "Error", &cur, &err_block)) return {};
  return s3_extract_xml_tag(err_block, "Code");
}

bool s3_parse_list_v2_xml(std::string_view xml, S3ListV2Result *out) {
  if (!out) return false;
  *out = S3ListV2Result{};

  size_t root_cur = 0;
  std::string_view body;
  if (!find_next_xml_element(xml, "ListBucketResult", &root_cur, &body)) {
    return false;
  }

  const bool url_encoded =
      ascii_equals_ignore_case(s3_extract_xml_tag(body, "EncodingType"), "url");
  auto decode_key = [&](std::string_view raw) -> std::string {
    std::string unesc = s3_xml_unescape(raw);
    return url_encoded ? s3_url_decode(unesc, /*plus_as_space=*/true) : unesc;
  };

  out->is_truncated =
      ascii_equals_ignore_case(s3_extract_xml_tag(body, "IsTruncated"), "true");
  out->next_continuation_token =
      s3_extract_xml_tag(body, "NextContinuationToken");
  uint64_t kc = 0;
  if (parse_u64_sv(s3_extract_xml_tag(body, "KeyCount"), &kc)) {
    out->key_count = kc;
  }

  // Parse <Contents> entries.
  size_t c_cur = 0;
  std::string_view c_block;
  while (find_next_xml_element(body, "Contents", &c_cur, &c_block)) {
    size_t k_cur = 0;
    std::string_view raw_key;
    if (!find_next_xml_element(c_block, "Key", &k_cur, &raw_key)) continue;
    S3ListObjectEntry entry;
    entry.key = decode_key(raw_key);
    uint64_t sz = 0;
    if (parse_u64_sv(s3_extract_xml_tag(c_block, "Size"), &sz)) {
      entry.size = sz;
    }
    std::string lm = s3_extract_xml_tag(c_block, "LastModified");
    if (!lm.empty()) {
      (void)parse_rfc3339(lm, &entry.mtime);
    }
    entry.etag = strip_etag_quotes(s3_extract_xml_tag(c_block, "ETag"));
    out->objects.push_back(std::move(entry));
  }

  // Parse <CommonPrefixes> entries.
  size_t p_cur = 0;
  std::string_view p_block;
  while (find_next_xml_element(body, "CommonPrefixes", &p_cur, &p_block)) {
    size_t sub_cur = 0;
    std::string_view raw_pfx;
    while (find_next_xml_element(p_block, "Prefix", &sub_cur, &raw_pfx)) {
      out->common_prefixes.push_back(decode_key(raw_pfx));
    }
  }

  if (out->key_count == 0) {
    out->key_count = out->objects.size() + out->common_prefixes.size();
  }
  return true;
}

void s3_parse_delete_errors_xml(std::string_view xml,
                                std::vector<S3DeleteError> *out) {
  if (!out) return;
  out->clear();
  size_t cur = 0;
  std::string_view block;
  while (find_next_xml_element(xml, "Error", &cur, &block)) {
    S3DeleteError e;
    e.key = s3_extract_xml_tag(block, "Key");
    e.code = s3_extract_xml_tag(block, "Code");
    e.message = s3_extract_xml_tag(block, "Message");
    out->push_back(std::move(e));
  }
}

namespace {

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
                   cfg.s3_credentials_file, err);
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
      creds_ = provider_shared_->s3_creds;
    } else {
      creds_ = init_store();
    }
    auto init_sse = [&]() -> std::shared_ptr<S3SseManager> {
      auto mgr = std::make_shared<S3SseManager>();
      std::string sse_err;
      if (!mgr->configure(parse_s3_sse_mode(cfg.s3_sse_mode),
                          cfg.s3_sse_kms_key_id, cfg.s3_sse_c_key,
                          cfg.s3_sse_c_key_file, cfg.s3_sse_c_key_md5,
                          &sse_err)) {
        LOG_ERROR("s3 SSE configuration failed: `", sse_err);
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
    fast_fail().configure(cfg.s3_fast_fail_sec * 1000ULL);
    if (!cfg.s3_storage_class.empty() &&
        !is_known_s3_storage_class(cfg.s3_storage_class)) {
      LOG_WARN("s3 unrecognized s3_storage_class='`' (passing through to server)",
               cfg.s3_storage_class);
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

  static bool is_known_s3_storage_class(std::string_view sc) {
    return ascii_equals_ignore_case(sc, "STANDARD") ||
           ascii_equals_ignore_case(sc, "REDUCED_REDUNDANCY") ||
           ascii_equals_ignore_case(sc, "STANDARD_IA") ||
           ascii_equals_ignore_case(sc, "ONEZONE_IA") ||
           ascii_equals_ignore_case(sc, "INTELLIGENT_TIERING") ||
           ascii_equals_ignore_case(sc, "GLACIER") ||
           ascii_equals_ignore_case(sc, "DEEP_ARCHIVE") ||
           ascii_equals_ignore_case(sc, "GLACIER_IR") ||
           ascii_equals_ignore_case(sc, "EXPRESS_ONEZONE") ||
           ascii_equals_ignore_case(sc, "IA") ||
           ascii_equals_ignore_case(sc, "ARCHIVE") ||
           ascii_equals_ignore_case(sc, "COLD_ARCHIVE") ||
           ascii_equals_ignore_case(sc, "ARCHIVE_FR");
  }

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

  bool refresh_via_oidc(std::string *err_out) {
    std::string jwt;
    if (!HazardCredentialStore::read_regular_file_bounded(
            cfg_.s3_web_identity_token_file, &jwt, err_out)) {
      return false;
    }
    while (!jwt.empty() &&
           (jwt.back() == '\r' || jwt.back() == '\n' || jwt.back() == ' ' ||
            jwt.back() == '\t')) {
      jwt.pop_back();
    }
    if (jwt.empty()) {
      if (err_out) *err_out = "OIDC web identity token file is empty";
      return false;
    }
    std::string form =
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn=" +
        url_encode(cfg_.s3_role_arn, false) +
        "&RoleSessionName=" +
        url_encode(cfg_.s3_role_session_name.empty() ? "ossfs2-session"
                                                     : cfg_.s3_role_session_name,
                   false) +
        "&WebIdentityToken=" + url_encode(jwt, false);
    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.url = cfg_.s3_sts_endpoint.empty()
                  ? ("https://sts." + cfg_.s3_region + ".amazonaws.com")
                  : cfg_.s3_sts_endpoint;
    req.add_header("Content-Type", "application/x-www-form-urlencoded");
    req.add_header("Accept", "application/xml");
    req.body = std::move(form);
    req.authenticated = false;
    req.follow_redirects = false;

    HttpResponse resp;
    int r = execute(req, resp, /*allow_retry=*/true);
    if (r < 0 || !resp.ok()) {
      if (err_out) {
        *err_out = "OIDC AssumeRoleWithWebIdentity failed (rc=" +
                   std::to_string(r) + ", status=" +
                   std::to_string(resp.status) + ")";
      }
      return false;
    }
    std::string ak = s3_extract_xml_tag(resp.body, "AccessKeyId");
    std::string sk = s3_extract_xml_tag(resp.body, "SecretAccessKey");
    std::string st = s3_extract_xml_tag(resp.body, "SessionToken");
    std::string exp_str = s3_extract_xml_tag(resp.body, "Expiration");
    if (ak.empty() || sk.empty()) {
      if (err_out) {
        *err_out = "OIDC STS response missing AccessKeyId/SecretAccessKey";
      }
      return false;
    }
    creds_->publish(std::move(ak), std::move(sk), std::move(st));
    update_next_cred_refresh(exp_str);
    return true;
  }

  bool refresh_via_imdsv2(std::string *err_out) {
    const std::string base = cfg_.s3_imds_endpoint.empty()
                                 ? "http://169.254.169.254"
                                 : cfg_.s3_imds_endpoint;
    // Step 1: Acquire IMDSv2 session token via PUT /latest/api/token.
    HttpRequest tok_req;
    tok_req.method = HttpMethod::kPut;
    tok_req.url = base + "/latest/api/token";
    tok_req.add_header("X-aws-ec2-metadata-token-ttl-seconds", "21600");
    tok_req.send_empty_body = true;
    tok_req.authenticated = false;
    tok_req.follow_redirects = false;

    HttpResponse tok_resp;
    int r = execute(tok_req, tok_resp, /*allow_retry=*/false);
    if (r < 0 || !tok_resp.ok()) {
      if (err_out) {
        *err_out = "IMDSv2 token request failed (rc=" + std::to_string(r) +
                   ", status=" + std::to_string(tok_resp.status) + ")";
      }
      return false;
    }
    std::string imds_token = trim_and_collapse_ws(tok_resp.body);
    if (imds_token.empty()) {
      if (err_out) *err_out = "IMDSv2 returned empty metadata token";
      return false;
    }

    // Step 2: Discover IAM role name if not explicitly configured.
    std::string role = cfg_.s3_imds_role_name;
    if (role.empty()) {
      HttpRequest role_req;
      role_req.method = HttpMethod::kGet;
      role_req.url = base + "/latest/meta-data/iam/security-credentials/";
      role_req.add_header("X-aws-ec2-metadata-token", imds_token);
      role_req.authenticated = false;
      role_req.follow_redirects = false;
      HttpResponse role_resp;
      r = execute(role_req, role_resp, /*allow_retry=*/false);
      if (r < 0 || !role_resp.ok()) {
        if (err_out) {
          *err_out = "IMDSv2 role discovery failed (rc=" + std::to_string(r) +
                     ", status=" + std::to_string(role_resp.status) + ")";
        }
        return false;
      }
      size_t nl = role_resp.body.find_first_of("\r\n");
      role = trim_and_collapse_ws(
          nl == std::string::npos
              ? std::string_view(role_resp.body)
              : std::string_view(role_resp.body).substr(0, nl));
      if (role.empty()) {
        if (err_out) *err_out = "IMDSv2 returned empty IAM role name";
        return false;
      }
    }

    // Step 3: Fetch temporary IAM role credentials JSON.
    HttpRequest cred_req;
    cred_req.method = HttpMethod::kGet;
    cred_req.url = base + "/latest/meta-data/iam/security-credentials/" +
                   url_encode(role, false);
    cred_req.add_header("X-aws-ec2-metadata-token", imds_token);
    cred_req.authenticated = false;
    cred_req.follow_redirects = false;
    HttpResponse cred_resp;
    r = execute(cred_req, cred_resp, /*allow_retry=*/false);
    if (r < 0 || !cred_resp.ok()) {
      if (err_out) {
        *err_out = "IMDSv2 credential fetch failed (rc=" + std::to_string(r) +
                   ", status=" + std::to_string(cred_resp.status) + ")";
      }
      return false;
    }
    auto doc = parse_json(cred_resp.body);
    if (!doc) {
      if (err_out) *err_out = "IMDSv2 response is not valid JSON";
      return false;
    }
    std::string ak = json_str(doc["AccessKeyId"]);
    std::string sk = json_str(doc["SecretAccessKey"]);
    std::string st = json_str(doc["Token"], json_str(doc["SessionToken"]));
    std::string exp_str = json_str(doc["Expiration"]);
    if (ak.empty() || sk.empty()) {
      if (err_out) {
        *err_out = "IMDSv2 credentials JSON missing AccessKeyId/SecretAccessKey";
      }
      return false;
    }
    creds_->publish(std::move(ak), std::move(sk), std::move(st));
    update_next_cred_refresh(exp_str);
    return true;
  }

  void update_next_cred_refresh(std::string_view exp_iso) {
    const time_t now = ::time(nullptr);
    uint64_t interval =
        cfg_.s3_cred_reload_interval_sec > 0 ? cfg_.s3_cred_reload_interval_sec
                                             : 300;
    time_t next_t = now + static_cast<time_t>(interval);
    struct timespec exp_ts {};
    if (!exp_iso.empty() && parse_rfc3339(exp_iso, &exp_ts) &&
        exp_ts.tv_sec > now) {
      time_t lead = (exp_ts.tv_sec - now > 300) ? (exp_ts.tv_sec - 300)
                                                : (now + (exp_ts.tv_sec - now) / 2);
      next_t = std::min(next_t, std::max<time_t>(now + 1, lead));
    }
    next_cred_refresh_at_.store(next_t, std::memory_order_release);
  }

  bool refresh_dynamic_credentials(bool force, std::string *err_out = nullptr) {
    if (!has_dynamic_creds()) return false;
    std::lock_guard<std::mutex> lk(cred_refresh_mu_);
    const time_t now = ::time(nullptr);
    if (!force) {
      auto g = creds_->acquire();
      const bool empty = (!g || g->access_key.empty() || g->secret_key.empty());
      const time_t due =
          next_cred_refresh_at_.load(std::memory_order_acquire);
      if (!empty && (due == 0 || now < due)) {
        return true;
      }
    }
    bool ok = false;
    if (has_oidc_creds()) {
      ok = refresh_via_oidc(err_out);
    } else if (cfg_.s3_use_imdsv2) {
      ok = refresh_via_imdsv2(err_out);
    } else if (!cfg_.s3_credentials_file.empty()) {
      ok = creds_->reload_from_json_file(cfg_.s3_credentials_file, err_out);
      if (ok) update_next_cred_refresh({});
    }
    if (!ok && err_out && !err_out->empty()) {
      LOG_WARN("s3 dynamic credential refresh failed: `", *err_out);
    }
    return ok;
  }

  static bool is_expired_cred_error(const HttpResponse &resp) {
    if (resp.status != 403 && resp.status != 400) return false;
    if (resp.body.empty()) return resp.status == 403;
    std::string code = s3_extract_error_code(resp.body);
    return code == "ExpiredToken" || code == "InvalidToken" ||
           code == "TokenRefreshRequired" || code == "InvalidAccessKeyId" ||
           code == "SignatureDoesNotMatch";
  }

  int get_root(DriveItem *out) override {
    if (!out) return -EINVAL;
    if (init_cred_error_ < 0) {
      LOG_ERROR("s3 get_root aborted: `", init_cred_error_msg_);
      return init_cred_error_;
    }
    // P21 (P1-8): On the initial mount probe of an S3Api instance, consult the
    // 3-hour InitProbeCache before issuing HEAD /<bucket> so co-located mounts
    // share warm bucket reachability probes, while explicit repeat get_root()
    // calls on an active mount still perform live round-robin checks.
    const bool first_probe =
        !root_probed_once_.exchange(true, std::memory_order_acq_rel);
    // P29 (P0-13): Bind InitProbeCache key to a non-secret SHA-256 fingerprint
    // of credential identity + SSE configuration so distinct auth/encryption
    // profiles on the same bucket never cross-contaminate cached probes.
    std::string fp_input =
        cfg_.s3_access_key + "|" + cfg_.s3_role_arn + "|" +
        cfg_.s3_credentials_file + "|" + (cfg_.s3_use_imdsv2 ? "1" : "0") +
        "|" + cfg_.s3_sse_mode + "|" + cfg_.s3_sse_kms_key_id + "|" +
        cfg_.s3_sse_c_key_md5 + "|" + cfg_.s3_sse_c_key_file + "|" +
        (cfg_.s3_reject_versioned_bucket ? "1" : "0");
    std::string auth_fp = s3_sha256_hex(fp_input).substr(0, 16);
    const std::string probe_key = InitProbeCache::make_key(
        cfg_.s3_endpoint, cfg_.s3_bucket, cfg_.s3_prefix, auth_fp);
    const FastInitProbeConfig probe_cfg{};
    const uint64_t cold_req_us =
        first_probe ? (probe_cfg.request_timeout_ms * 1000ULL) : 0ULL;
    const uint64_t cold_conn_us =
        first_probe ? (probe_cfg.connect_timeout_ms * 1000ULL) : 0ULL;

    auto run_live_probe = [&](InitProbeEntry *pe_out) -> int {
      HttpResponse resp;
      int r = send_s3(HttpMethod::kHead, /*object_key=*/"",
                      /*bucket_only=*/true, {}, {}, {}, nullptr, 0, 0, nullptr,
                      /*allow_retry=*/!first_probe, /*allow_unsigned=*/false,
                      nullptr, &resp, cold_req_us, cold_conn_us);
      if (r < 0) return r;
      if (resp.status == 404 && cfg_.s3_auto_create_bucket) {
        HttpResponse cr;
        int cr_rc = send_s3(HttpMethod::kPut, "", /*bucket_only=*/true, {}, {},
                            {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                            /*allow_unsigned=*/false, nullptr, &cr, cold_req_us,
                            cold_conn_us);
        if (cr_rc < 0) return cr_rc;
        if (!cr.ok() && cr.status != 409) {
          return map_s3_error("PUT", "", cr);
        }
        resp.status = 200;
      } else if (resp.status == 405) {
        int lr = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                         {{"list-type", "2"}, {"max-keys", "1"}}, {}, {},
                         nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                         /*allow_unsigned=*/false, nullptr, &resp, cold_req_us,
                         cold_conn_us);
        if (lr < 0) return lr;
      }
      if (!resp.ok()) {
        auto code = classify_head_http_init_error(
            resp.status, resp.header("x-amz-bucket-region"), cfg_.s3_region);
        LOG_ERROR("s3 bucket probe failed: `",
                  format_init_error_json(code,
                                         "HEAD /" + cfg_.s3_bucket + " HTTP " +
                                             std::to_string(resp.status),
                                         -map_s3_error("HEAD", "", resp)));
        return map_s3_error("HEAD", "", resp);
      }
      if (cfg_.s3_reject_versioned_bucket) {
        int cached_vr = versioning_check_result_.load(std::memory_order_acquire);
        if (cached_vr == 0) {
          std::string ver_status;
          int vr = check_bucket_versioning(&ver_status);
          if (vr == 0) {
            if (ascii_equals_ignore_case(ver_status, "Enabled") ||
                ascii_equals_ignore_case(ver_status, "Suspended")) {
              // P30 (P1): Fail-closed on BOTH Enabled AND Suspended bucket
              // versioning (Suspended buckets still retain prior versions and
              // delete markers that break non-versioned POSIX assumptions).
              LOG_ERROR(
                  "s3 bucket ` has versioning ` (rejected fail-closed by "
                  "s3_reject_versioned_bucket)",
                  cfg_.s3_bucket, ver_status);
              versioning_check_result_.store(-1, std::memory_order_release);
              return -EPERM;
            }
            versioning_check_result_.store(1, std::memory_order_release);
          } else if (vr == -EACCES || vr == -EPERM) {
            // P30 (P1): Fail-closed when GetBucketVersioning is denied by IAM
            // (cannot prove bucket is unversioned).
            LOG_ERROR(
                "s3 bucket ` GetBucketVersioning returned access denied (`); "
                "refusing mount fail-closed (s3_reject_versioned_bucket=true)",
                cfg_.s3_bucket, vr);
            versioning_check_result_.store(-1, std::memory_order_release);
            return -EACCES;
          }
        } else if (cached_vr < 0) {
          return -EPERM;
        }
      }
      if (pe_out) {
        pe_out->reachable = true;
        pe_out->versioning_checked =
            cfg_.s3_reject_versioned_bucket &&
            (versioning_check_result_.load(std::memory_order_acquire) != 0);
        pe_out->bucket_versioned =
            (versioning_check_result_.load(std::memory_order_acquire) < 0);
        pe_out->last_err = 0;
        pe_out->region = cfg_.s3_region;
        pe_out->ttl_ms = probe_cfg.cache_ttl_sec * 1000ULL;
      }
      return 0;
    };

    InitProbeEntry resolved_probe;
    int probe_rc = 0;
    // P27 (P1-11) + P35-11: Start background watchdog once, enqueue prefix
    // preparation deadline before live probe, and ALWAYS complete_prefix on
    // every exit path (including -EPERM on versioned bucket rejection!).
    PrefixPreparationDeadlineQueue::global().start_watchdog(200);
    const uint64_t prep_deadline_ms =
        static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count()) +
        15000ULL;
    (void)PrefixPreparationDeadlineQueue::global().enqueue(
        cfg_.s3_bucket, cfg_.s3_prefix, prep_deadline_ms, [](int) {});
    if (first_probe) {
      // P24 (P1-7): Single-flight coalesced cold-mount probe with short
      // connect/request timeouts (1s / 4s) and 3-hour positive cache.
      probe_rc = InitProbeCache::global().lookup_or_probe(
          probe_key, run_live_probe, &resolved_probe, /*override_now_ms=*/0,
          /*require_versioning_checked=*/cfg_.s3_reject_versioned_bucket);
    } else {
      probe_rc = run_live_probe(&resolved_probe);
      if (probe_rc == 0) {
        InitProbeCache::global().record(probe_key, resolved_probe);
      }
    }
    if (probe_rc < 0) {
      (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
          cfg_.s3_bucket, cfg_.s3_prefix, probe_rc);
      (void)PrefixPreparationDeadlineQueue::global().expire_overdue();
      return probe_rc;
    }
    if (cfg_.s3_reject_versioned_bucket && resolved_probe.bucket_versioned) {
      (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
          cfg_.s3_bucket, cfg_.s3_prefix, -EPERM);
      (void)PrefixPreparationDeadlineQueue::global().expire_overdue();
      return -EPERM;
    }
    (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
        cfg_.s3_bucket, cfg_.s3_prefix, 0);

    DriveItem root;
    root.id = "/";
    root.name = "";
    root.parent_id = "";
    root.is_dir = true;
    root.size = 0;
    time_t now = time(nullptr);
    root.mtime = timespec{now, 0};
    root.btime = root.mtime;
    *out = std::move(root);
    return 0;
  }

  int get_item(const std::string &id, DriveItem *out) override {
    if (!out) return -EINVAL;
    SdkStageGuard stage(SdkRequestStage::kRemoteHead);
    std::string norm_id = normalize_item_id(id);
    if (norm_id == "/") return get_root(out);

    std::string_view parent_sv, name_sv;
    split_path(norm_id, &parent_sv, &name_sv);
    std::string parent_id(parent_sv);
    std::string name(name_sv);
    const std::string key = item_id_to_key(norm_id);

    // 1. Check exact file object via HEAD.
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (resp.ok()) {
      bool dup_hdr = false;
      *out = item_from_head(norm_id, parent_id, name, resp, &dup_hdr);
      if (dup_hdr) return -EIO;
      // P27 (P1-4): Cache preserved HTTP headers from HEAD so immediate
      // setxattr/removexattr/set_mtime/upload_replace skips a duplicate HEAD!
      early_http_props_.put(key, out->version,
                            extract_preserved_pairs(resp.headers));
      return 0;
    }
    if (resp.status != 404) {
      return map_s3_error("HEAD", key, resp);
    }

    // 2. Fall back to checking whether key + "/" is a folder marker or
    // implicit prefix with >= 1 child object.
    return probe_folder(norm_id, parent_id, name, key + "/", out);
  }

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
                    std::vector<DriveItem> *out) override {
    if (!out) return -EINVAL;
    out->clear();
    if (name.empty()) return 0;

    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    DriveItem item;
    int r = get_item(child_id, &item);
    if (r == -ENOENT) return 0;
    if (r < 0) return r;
    out->push_back(std::move(item));
    return 0;
  }

  int list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size = 0) override {
    if (!out) return -EINVAL;
    SdkStageGuard stage(SdkRequestStage::kRemoteList);
    std::string norm_parent = normalize_item_id(parent_id);
    std::string dir_prefix = dir_id_to_prefix(norm_parent);

    uint64_t max_keys = (page_size > 0) ? static_cast<uint64_t>(page_size)
                                        : cfg_.list_chunk;
    max_keys = std::clamp<uint64_t>(max_keys, 1, 1000);

    std::vector<std::pair<std::string, std::string>> query = {
        {"list-type", "2"},
        {"delimiter", "/"},
        {"encoding-type", "url"},
        {"max-keys", std::to_string(max_keys)},
    };
    if (!dir_prefix.empty()) {
      query.emplace_back("prefix", dir_prefix);
    }
    if (page_token && !page_token->empty()) {
      query.emplace_back("continuation-token", *page_token);
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true, query, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) {
      return map_s3_error("GET", dir_prefix, resp);
    }

    S3ListV2Result parsed;
    if (!s3_parse_list_v2_xml(resp.body, &parsed)) {
      LOG_ERROR("s3: failed to parse ListObjectsV2 XML for prefix '`'",
                dir_prefix);
      return -EIO;
    }

    std::unordered_set<std::string> seen_dirs;
    time_t now = time(nullptr);

    for (const auto &cp : parsed.common_prefixes) {
      if (cp.size() <= dir_prefix.size() ||
          cp.compare(0, dir_prefix.size(), dir_prefix) != 0) {
        continue;
      }
      std::string rel = cp.substr(dir_prefix.size());
      while (!rel.empty() && rel.back() == '/') rel.pop_back();
      if (rel.empty() || rel.find('/') != std::string::npos) continue;
      if (!seen_dirs.insert(rel).second) continue;

      DriveItem d;
      d.id = join_item_id(norm_parent, rel);
      d.name = rel;
      d.parent_id = norm_parent;
      d.is_dir = true;
      d.size = 0;
      d.mtime = timespec{now, 0};
      d.btime = d.mtime;
      out->push_back(std::move(d));
    }

    for (const auto &obj : parsed.objects) {
      if (obj.key == dir_prefix) continue;  // Skip self directory marker.
      if (obj.key.size() <= dir_prefix.size() ||
          obj.key.compare(0, dir_prefix.size(), dir_prefix) != 0) {
        continue;
      }
      std::string rel = obj.key.substr(dir_prefix.size());
      if (rel.empty()) continue;
      if (rel.back() == '/') {
        rel.pop_back();
        if (rel.empty() || rel.find('/') != std::string::npos) continue;
        if (!seen_dirs.insert(rel).second) continue;
        DriveItem d;
        d.id = join_item_id(norm_parent, rel);
        d.name = rel;
        d.parent_id = norm_parent;
        d.is_dir = true;
        d.size = 0;
        d.mtime = obj.mtime.tv_sec > 0 ? obj.mtime : timespec{now, 0};
        d.btime = d.mtime;
        out->push_back(std::move(d));
        continue;
      }
      if (rel.find('/') != std::string::npos) continue;

      DriveItem f;
      f.id = join_item_id(norm_parent, rel);
      f.name = rel;
      f.parent_id = norm_parent;
      f.is_dir = false;
      f.size = obj.size;
      f.mtime = obj.mtime;
      f.btime = obj.mtime;
      f.version = obj.etag;
      f.etag = quote_etag(obj.etag);
      if (is_hex_md5(obj.etag)) {
        f.content_hash = to_lower_ascii(obj.etag);
      }
      // P20 (P0-8): Hydrate symlink / special-file type from EarlyHttpPropertiesCache
      // when available so readdir does not misreport known symlinks/FIFOs as DT_REG.
      std::vector<EarlyHttpPropertiesCache::HeaderPair> cached_hdrs;
      if (early_http_props_.get(obj.key, obj.etag, &cached_hdrs)) {
        for (const auto &kv : cached_hdrs) {
          std::string low = to_lower_ascii(kv.first);
          if (low == "x-amz-meta-ossfs-symlink" && kv.second == "1") {
            f.is_symlink = true;
          } else if (low == "x-amz-meta-ossfs-symlink-target" &&
                     !kv.second.empty()) {
            f.is_symlink = true;
            f.symlink_target = s3_url_decode(kv.second, false);
          } else if (low == "x-amz-meta-ossfs-mode") {
            uint64_t m = 0;
            if (parse_u64_sv(kv.second, &m)) {
              f.has_posix_mode = true;
              f.posix_mode = static_cast<uint32_t>(m & (S_IFMT | 07777ULL));
              if (S_ISLNK(f.posix_mode)) f.is_symlink = true;
            }
          }
        }
      }
      out->push_back(std::move(f));
    }

    if (page_token) {
      if (parsed.is_truncated && !parsed.next_continuation_token.empty()) {
        *page_token = parsed.next_continuation_token;
      } else {
        page_token->clear();
      }
    }
    return 0;
  }

  ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) override {
    if (!sink) return -EINVAL;
    if (size == 0 || item.size == 0 || offset >= item.size) return 0;

    const uint64_t want = std::min<uint64_t>(size, item.size - offset);
    // P16-C1 (Anchor/Alias hardlink): 0-byte pointer aliases redirect reads
    // transparently to their data-bearing anchor object key. Skip If-Match
    // because the alias object's ETag is the empty-body MD5, not the anchor's.
    const bool is_alias_redirect =
        (item.hardlink_role == "alias" && !item.hardlink_anchor.empty());
    const std::string key =
        is_alias_redirect ? item.hardlink_anchor
                          : item_id_to_key(normalize_item_id(item.id));
    std::vector<HttpHeader> hdrs;
    hdrs.push_back(
        {"Range", "bytes=" + std::to_string(offset) + "-" +
                      std::to_string(offset + want - 1)});
    const bool use_if_match =
        !is_alias_redirect && cfg_.s3_conditional_read &&
        !item.version.empty() &&
        item.version.compare(0, 6, "local:") != 0;
    if (use_if_match) {
      hdrs.push_back({"If-Match", quote_etag(item.version)});
    }
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool request_csum = (csum_mode != S3ChecksumMode::kNone);
    if (request_csum) {
      hdrs.push_back({"x-amz-checksum-mode", "ENABLED"});
    }

    struct ChecksumVerifySink final : public ResponseSink {
      ResponseSink *inner = nullptr;
      S3IncrementalChecksum hasher;
      void *last_direct_buf = nullptr;
      ChecksumVerifySink(ResponseSink *s, S3ChecksumMode m)
          : inner(s), hasher(m) {}
      ssize_t write(const void *buf, size_t n) override {
        ssize_t r = inner ? inner->write(buf, n) : static_cast<ssize_t>(n);
        if (r > 0) hasher.update(buf, static_cast<size_t>(r));
        return r;
      }
      bool next_writable_span(void **buf, size_t *len) override {
        if (!inner) return false;
        if (!inner->next_writable_span(buf, len)) return false;
        last_direct_buf = *buf;
        return true;
      }
      void advance_written(size_t n) override {
        if (last_direct_buf != nullptr && n > 0) {
          hasher.update(last_direct_buf, n);
          last_direct_buf = static_cast<uint8_t *>(last_direct_buf) + n;
        }
        if (inner) inner->advance_written(n);
      }
      void reset() override {
        last_direct_buf = nullptr;
        hasher = S3IncrementalChecksum(hasher.mode());
        if (inner) inner->reset();
      }
    };
    std::unique_ptr<ChecksumVerifySink> csum_sink;
    ResponseSink *use_sink = sink;
    if (request_csum) {
      csum_sink = std::make_unique<ChecksumVerifySink>(sink, csum_mode);
      use_sink = csum_sink.get();
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, key, /*bucket_only=*/false, {}, hdrs, {},
                    nullptr, 0, 0, use_sink, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (resp.status == 412) {
      if (provider_shared_) {
        provider_shared_->s3_conditional_read_stale.fetch_add(
            1, std::memory_order_relaxed);
      }
      return -ESTALE;
    }
    if (resp.status == 416) {
      // P20 (P0-7): Always signal -ESTALE on 416 RangeNotSatisfiable so caller
      // invalidates stale id_cache metadata and propagates the new shrunken ETag
      // instead of silently returning 0 with an outdated ETag.
      if (provider_shared_) {
        provider_shared_->s3_conditional_read_stale.fetch_add(
            1, std::memory_order_relaxed);
      }
      return -ESTALE;
    }
    if (!resp.ok()) {
      return map_s3_error("GET", key, resp);
    }
    // P33-7 (TosFuse cold-alias-metadata): When serving an alias read via
    // anchor redirect, verify the live GET response headers still confirm this
    // anchor belongs to the alias's hardlink group and claims this alias.
    if (is_alias_redirect && !item.hardlink_group.empty()) {
      const std::string live_gid(
          resp.header("x-amz-meta-ossfs-hardlink-group"));
      if (live_gid != item.hardlink_group) {
        early_http_props_.invalidate(key);
        LOG_WARN("s3 alias download rejected: anchor ` group mismatch (` vs `)",
                 key, live_gid, item.hardlink_group);
        return -ESTALE;
      }
      const std::string live_refs_raw(
          resp.header("x-amz-meta-ossfs-hardlink-refs"));
      if (!live_refs_raw.empty()) {
        const std::string alias_norm = normalize_item_id(item.id);
        const std::string alias_key = item_id_to_key(alias_norm);
        bool claimed = false;
        size_t pos = 0;
        while (pos <= live_refs_raw.size()) {
          size_t comma = live_refs_raw.find(',', pos);
          std::string tok =
              s3_url_decode(live_refs_raw.substr(pos, comma - pos), false);
          if (tok == alias_norm || tok == alias_key ||
              ("/" + tok) == alias_norm) {
            claimed = true;
            break;
          }
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
        if (!claimed) {
          early_http_props_.invalidate(key);
          LOG_WARN("s3 alias download rejected: anchor ` no longer claims `",
                   key, alias_norm);
          return -ESTALE;
        }
      }
    }

    uint64_t drift_total = 0;
    std::string reason;
    int vr = validate_range_response(resp, offset, want, item.size,
                                     &drift_total, &reason);
    if (vr < 0) {
      LOG_ERROR("s3 range validation failed for `: `", key, reason);
      return vr;
    }
    if (csum_sink && resp.sink_bytes > 0) {
      // Verify when the response covers the full object (either full GET 200
      // or Content-Range bytes 0-(N-1)/N). On partial sub-ranges, S3 returns
      // the whole-object checksum which cannot be compared against a slice
      // unless a range-specific header is provided.
      const uint64_t obj_total = drift_total > 0 ? drift_total : item.size;
      const bool covers_full_object =
          (resp.status == 200) ||
          (offset == 0 && resp.sink_bytes == obj_total);
      std::string_view srv_csum = resp.header(s3_checksum_header_name(csum_mode));
      if (covers_full_object && !srv_csum.empty() &&
          srv_csum.find('-') == std::string_view::npos) {
        std::string local_b64 = csum_sink->hasher.finalize_base64();
        if (srv_csum != local_b64) {
          LOG_ERROR(
              "s3 checksum mismatch on GET `: mode=` expected=` actual=`",
              key, s3_checksum_mode_name(csum_mode), srv_csum, local_b64);
          return -EIO;
        }
      }
    }
    return static_cast<ssize_t>(resp.sink_bytes);
  }

  int create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) override {
    if (name.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string marker_key = item_id_to_key(child_id) + "/";

    const time_t now = time(nullptr);
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-directory"},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    maybe_add_storage_class(hdrs);
    if (cfg_.s3_conditional_create) {
      hdrs.push_back({"If-None-Match", "*"});
    }
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, marker_key, /*bucket_only=*/false, {},
                    hdrs, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412 && cfg_.s3_conditional_create) {
        return -EEXIST;
      }
      return map_s3_error("PUT", marker_key, resp);
    }
    if (out) {
      DriveItem d;
      d.id = child_id;
      d.name = std::string(name);
      d.parent_id = norm_parent;
      d.is_dir = true;
      d.size = 0;
      d.mtime = timespec{now, 0};
      d.btime = d.mtime;
      d.storage_class = cfg_.s3_storage_class;
      *out = std::move(d);
    }
    return 0;
  }

  // P18 (P1-9): Check S3 GetBucketVersioning status ("Enabled" / "Suspended" / "").
  int check_bucket_versioning(std::string *status_out) override {
    if (status_out) status_out->clear();
    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                    {{"versioning", ""}}, {}, {}, nullptr, 0, 0, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                    &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("GET", "?versioning", resp);
    if (status_out) {
      *status_out = s3_extract_xml_tag(resp.body, "Status");
    }
    return 0;
  }

  // P18 (P1-1) / P20 (P0-8): S3 POSIX symlink object creation with conditional
  // `If-None-Match: *` cold-overwrite protection, >1 KiB long-target body
  // fallback (avoiding S3 2 KiB user-metadata ceiling), and uid/gid persistence.
  int create_symlink(const std::string &parent_id, std::string_view name,
                     std::string_view target, DriveItem *out) override {
    if (name.empty() || target.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string key = item_id_to_key(child_id);
    const time_t now = time(nullptr);
    const bool native_mode =
        ascii_equals_ignore_case(cfg_.s3_symlink_mode, "native");
    const std::string encoded_target = url_encode(target, /*keep_slash=*/false);
    // S3 user-defined metadata total header size limit is 2 KiB; keep the
    // encoded target header <= 1024 B and fall back to object body for longer
    // paths (up to PATH_MAX 4096 B).
    const bool target_in_header = (encoded_target.size() <= 1024);
    const uint32_t cur_uid = static_cast<uint32_t>(::geteuid());
    const uint32_t cur_gid = static_cast<uint32_t>(::getegid());
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-symlink"},
        {"If-None-Match", "*"},
        {"x-amz-meta-ossfs-symlink", "1"},
        {"x-amz-meta-ossfs-mode",
         std::to_string(static_cast<uint32_t>(S_IFLNK | 0777))},
        {"x-amz-meta-ossfs-uid", std::to_string(cur_uid)},
        {"x-amz-meta-ossfs-gid", std::to_string(cur_gid)},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    if (target_in_header) {
      hdrs.push_back({"x-amz-meta-ossfs-symlink-target", encoded_target});
    }
    if (native_mode && target_in_header) {
      hdrs.push_back({"x-amz-meta-ossfs-symlink-mode", "native"});
    }
    maybe_add_storage_class(hdrs);
    std::string body =
        (native_mode && target_in_header) ? std::string{} : std::string(target);
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, hdrs,
                    body, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/true, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412) return -EEXIST;
      return map_s3_error("PUT", key, resp);
    }
    std::string put_etag = strip_etag_quotes(resp.header("ETag"));
    early_http_props_.put(key, put_etag, extract_preserved_pairs(hdrs));
    if (out) {
      DriveItem it;
      it.id = child_id;
      it.parent_id = norm_parent;
      it.name = std::string(name);
      it.is_dir = false;
      it.is_symlink = true;
      it.symlink_target = std::string(target);
      it.size = target.size();
      it.version = put_etag;
      it.etag = quote_etag(put_etag);
      it.mtime = timespec{now, 0};
      it.btime = it.mtime;
      it.has_posix_mode = true;
      it.posix_mode = static_cast<uint32_t>(S_IFLNK | 0777);
      it.has_posix_uid = true;
      it.posix_uid = cur_uid;
      it.has_posix_gid = true;
      it.posix_gid = cur_gid;
      it.user_xattrs_loaded = true;
      it.storage_class = cfg_.s3_storage_class;
      *out = std::move(it);
    }
    return 0;
  }

  // P18 (P1-1) / P20 (P0-8): S3 POSIX special file (FIFO/socket/char/block)
  // with conditional `If-None-Match: *` preventing silent cold-object overwrite.
  int create_special_file(const std::string &parent_id, std::string_view name,
                          mode_t mode, dev_t rdev, uid_t uid, gid_t gid,
                          DriveItem *out) override {
    if (name.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string key = item_id_to_key(child_id);
    const time_t now = time(nullptr);
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-special"},
        {"If-None-Match", "*"},
        {"x-amz-meta-ossfs-mode",
         std::to_string(static_cast<uint32_t>(mode & (S_IFMT | 07777)))},
        {"x-amz-meta-ossfs-rdev", std::to_string(static_cast<uint64_t>(rdev))},
        {"x-amz-meta-ossfs-uid", std::to_string(static_cast<uint32_t>(uid))},
        {"x-amz-meta-ossfs-gid", std::to_string(static_cast<uint32_t>(gid))},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    maybe_add_storage_class(hdrs);
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, hdrs, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412) return -EEXIST;
      return map_s3_error("PUT", key, resp);
    }
    std::string put_etag = strip_etag_quotes(resp.header("ETag"));
    early_http_props_.put(key, put_etag, extract_preserved_pairs(hdrs));
    if (out) {
      DriveItem it;
      it.id = child_id;
      it.parent_id = norm_parent;
      it.name = std::string(name);
      it.is_dir = false;
      it.size = 0;
      it.version = put_etag;
      it.etag = quote_etag(put_etag);
      it.mtime = timespec{now, 0};
      it.btime = it.mtime;
      it.has_posix_mode = true;
      it.posix_mode = static_cast<uint32_t>(mode & (S_IFMT | 07777));
      it.has_posix_rdev = true;
      it.posix_rdev = static_cast<uint64_t>(rdev);
      it.has_posix_uid = true;
      it.posix_uid = static_cast<uint32_t>(uid);
      it.has_posix_gid = true;
      it.posix_gid = static_cast<uint32_t>(gid);
      it.user_xattrs_loaded = true;
      it.storage_class = cfg_.s3_storage_class;
      *out = std::move(it);
    }
    return 0;
  }

  int get_dir_metadata(const std::string &dir_id, DriveItem *out) override {
    if (!out) return -EINVAL;
    std::string norm_id = normalize_item_id(dir_id);
    if (norm_id == "/") return -EOPNOTSUPP;
    std::string_view parent_sv, name_sv;
    split_path(norm_id, &parent_sv, &name_sv);
    std::string key = item_id_to_key(norm_id) + "/";
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("HEAD", key, resp);
    bool dup_hdr = false;
    *out = item_from_head(norm_id, std::string(parent_sv), std::string(name_sv),
                          resp, &dup_hdr);
    if (dup_hdr) return -EIO;
    // P27 (P1-4): Cache preserved HTTP headers from directory HEAD to eliminate
    // duplicate HEAD on directory setxattr/removexattr/set_mtime!
    early_http_props_.put(key, out->version,
                          extract_preserved_pairs(resp.headers));
    out->is_dir = true;
    out->size = 0;
    return 0;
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
      override {
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EISDIR;
    std::string_view parent_sv, name_sv;
    split_path(norm_id, &parent_sv, &name_sv);
    std::vector<HttpHeader> preserved;
    if (cfg_.s3_preserve_http_meta_on_replace) {
      int phr = fetch_preserved_http_headers(
          item_id_to_key(norm_id), state ? state->cancel_token : nullptr,
          &preserved, item.version);
      if (phr < 0) return phr;
    }
    return upload_object(norm_id, std::string(parent_sv), name_sv, src, out,
                         state, preserved);
  }

  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override {
    if (src.is_dir) return -EISDIR;
    if (dst_name.empty()) return -EINVAL;
    std::string norm_dst_parent = normalize_item_id(dst_parent_id);
    std::string dst_id = join_item_id(norm_dst_parent, dst_name);
    std::string src_key = item_id_to_key(normalize_item_id(src.id));
    std::string dst_key = item_id_to_key(dst_id);

    std::string copied_etag;
    struct timespec copied_mtime = src.mtime;
    int r = (src.size > multipart_copy_threshold_)
                ? copy_key_multipart(src_key, dst_key, src.size, dst_name,
                                     &copied_etag, &copied_mtime, nullptr,
                                     src.version)
                : copy_single_key(src_key, dst_key, /*replace_metadata=*/false,
                                  {}, &copied_etag, &copied_mtime,
                                  src.version);
    if (r < 0) return r;

    if (out) {
      DriveItem dst = src;
      dst.id = dst_id;
      dst.parent_id = norm_dst_parent;
      dst.name = std::string(dst_name);
      dst.is_dir = false;
      if (!copied_etag.empty()) {
        dst.version = copied_etag;
        dst.etag = quote_etag(copied_etag);
        if (is_hex_md5(copied_etag)) {
          dst.content_hash = to_lower_ascii(copied_etag);
        }
      }
      if (copied_mtime.tv_sec > 0) dst.mtime = copied_mtime;
      *out = std::move(dst);
    }
    return 0;
  }

  int create_hardlink(const DriveItem &src, const std::string &dst_parent_id,
                      std::string_view dst_name, const std::string &group_id,
                      const std::vector<std::string> &refs, DriveItem *out,
                      bool fail_if_exists = false) override {
    if (src.is_dir) return -EISDIR;
    if (dst_name.empty()) return -EINVAL;
    std::string norm_dst_parent = normalize_item_id(dst_parent_id);
    std::string dst_id = join_item_id(norm_dst_parent, dst_name);
    std::string src_key = item_id_to_key(normalize_item_id(src.id));
    std::string dst_key = item_id_to_key(dst_id);

    std::vector<HttpHeader> meta;
    int phr = fetch_preserved_http_headers(src_key, nullptr, &meta);
    if (phr < 0) return phr;
    meta.erase(
        std::remove_if(meta.begin(), meta.end(),
                       [](const HttpHeader &h) {
                         return ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrGroup) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrRole) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrAnchor) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrRefs) ||
                                ascii_equals_ignore_case(h.name, "x-amz-meta-ossfs-hardlink-size") ||
                                ascii_equals_ignore_case(h.name, "x-amz-meta-ossfs-hardlink-etag");
                       }),
        meta.end());
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", infer_mime_type(dst_name)});
    }
    const bool is_self_retag = (src_key == dst_key);
    const std::string anchor_key =
        (!src.hardlink_anchor.empty() && src.hardlink_role == "alias")
            ? src.hardlink_anchor
            : src_key;
    if (!group_id.empty() && !refs.empty()) {
      meta.push_back({HardlinkRegistry::kHdrGroup, group_id});
      meta.push_back(
          {HardlinkRegistry::kHdrRole, is_self_retag ? "anchor" : "alias"});
      meta.push_back({HardlinkRegistry::kHdrAnchor, anchor_key});
      meta.push_back(
          {HardlinkRegistry::kHdrRefs, HardlinkRegistry::encode_refs(refs)});
      if (cfg_.s3_hardlink_anchor_alias && !is_self_retag) {
        meta.push_back({"x-amz-meta-ossfs-hardlink-size",
                        std::to_string(src.size)});
        if (!src.version.empty()) {
          meta.push_back({"x-amz-meta-ossfs-hardlink-etag", src.version});
        }
      }
    } else if (src.hardlink_role == "plain") {
      // P23 (P0-9): Explicit non-empty role tombstone so S3 gateways never
      // leave stale role metadata when demoting a lone surviving hardlink.
      meta.push_back({HardlinkRegistry::kHdrRole, "plain"});
    }
    // P16-C1: Enforce exact URL-encoded 8 KiB wire-header budget before S3 RPC.
    {
      std::vector<std::pair<std::string, std::string>> wire_meta;
      wire_meta.reserve(meta.size());
      for (const auto &h : meta) {
        if (to_lower_ascii(h.name).compare(0, 11, "x-amz-meta-") == 0) {
          wire_meta.emplace_back(h.name, h.value);
        }
      }
      if (!HardlinkRegistry::validate_wire_header_budget(wire_meta)) {
        return -EMLINK;
      }
    }

    std::string copied_etag;
    struct timespec copied_mtime = src.mtime;
    int r = 0;
    if (cfg_.s3_hardlink_anchor_alias && !is_self_retag && !group_id.empty()) {
      // P16-C1 / P37-3: Zero-copy 0-byte pointer alias PUT. When creating a
      // brand-new hardlink (`fail_if_exists=true`), send `If-None-Match: *` so
      // a cold existing remote object is NEVER silently overwritten.
      if (fail_if_exists) {
        meta.push_back({"If-None-Match", "*"});
      }
      HttpResponse alias_resp;
      r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false, {}, meta,
                  {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                  /*allow_unsigned=*/false, nullptr, &alias_resp);
      if (r == 0 && !alias_resp.ok()) {
        if (fail_if_exists && alias_resp.status == 412) {
          r = -EEXIST;
        } else {
          r = map_s3_error("PUT", dst_key, alias_resp);
        }
      }
      // Preserve the backing anchor's data ETag on 0-byte pointer aliases
      // rather than adopting the empty-body MD5 (d41d8cd9...) of the alias
      // stub, which would poison shared-inode etag conflict checks!
      if (r == 0 && src.version.empty()) {
        copied_etag = strip_etag_quotes(alias_resp.header("ETag"));
      }
    } else {
      r = copy_single_key(src_key, dst_key, /*replace_metadata=*/true, meta,
                          &copied_etag, &copied_mtime, /*src_etag=*/{},
                          /*if_none_match=*/fail_if_exists && !is_self_retag);
    }
    if (r < 0) return r;
    if (out) {
      DriveItem dst = src;
      dst.id = dst_id;
      dst.parent_id = norm_dst_parent;
      dst.name = std::string(dst_name);
      dst.is_dir = false;
      dst.hardlink_group = group_id;
      dst.hardlink_role =
          group_id.empty() ? std::string() : (is_self_retag ? "anchor" : "alias");
      dst.hardlink_anchor = group_id.empty() ? std::string() : anchor_key;
      dst.hardlink_refs = refs;
      if (!copied_etag.empty()) {
        dst.version = copied_etag;
        dst.etag = quote_etag(copied_etag);
        if (is_hex_md5(copied_etag)) {
          dst.content_hash = to_lower_ascii(copied_etag);
        }
      }
      if (copied_mtime.tv_sec > 0) dst.mtime = copied_mtime;
      *out = std::move(dst);
    }
    return 0;
  }

  int move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) override {
    if (new_name.empty()) return -EINVAL;
    SdkStageGuard stage(SdkRequestStage::kRemoteRename);
    std::string norm_src_id = normalize_item_id(item.id);
    if (norm_src_id == "/") return -EBUSY;

    std::string target_parent =
        new_parent_id.empty()
            ? (item.parent_id.empty() ? std::string("/") : item.parent_id)
            : new_parent_id;
    target_parent = normalize_item_id(target_parent);
    std::string dst_id = join_item_id(target_parent, new_name);
    if (dst_id == norm_src_id) {
      if (out) *out = item;
      return 0;
    }

    if (!item.is_dir) {
      // P0-2 (TosFuse RenameCapabilityCache): Optionally try native server-side
      // rename (x-amz-rename-source) when enabled, caching bucket-level
      // unsupported/denied state with backoff so unsupported S3 clusters pay
      // at most one probe instead of failing on every rename.
      bool native_probe_denied = false;
      bool native_used_cached_fallback = false;
      bool native_was_probe = false;
      uint64_t native_probe_gen = 0;
      RenameCapabilityCache::ProbeGuard probe_guard;
      if (cfg_.s3_try_native_rename && provider_shared_) {
        auto dec = provider_shared_->s3_rename_cap.decide(
            cfg_.s3_bucket, &native_was_probe, 0, &native_probe_gen);
        if (native_was_probe) {
          probe_guard = RenameCapabilityCache::ProbeGuard(
              &provider_shared_->s3_rename_cap, cfg_.s3_bucket,
              native_probe_gen);
        }
        if (dec == RenameCapabilityCache::Decision::kFallbackCopyDelete) {
          native_used_cached_fallback = true;
        }
        if (dec == RenameCapabilityCache::Decision::kTryNative) {
          const std::string src_key = item_id_to_key(norm_src_id);
          const std::string dst_key = item_id_to_key(dst_id);
          std::string rename_src =
              "/" + url_encode(cfg_.s3_bucket, false) + "/" +
              url_encode(src_key, /*keep_slash=*/true);
          // Use POST /<dst>?rename (never PUT, which vanilla S3/RustFS/MinIO
          // silently treats as a 0-byte PutObject!). Standard S3 servers
          // return 501 NotImplemented with zero side effects.
          HttpResponse resp;
          int nr = send_s3(HttpMethod::kPost, dst_key, /*bucket_only=*/false,
                           {{"rename", ""}},
                           {{"x-amz-rename-source", rename_src}}, {}, nullptr,
                           0, 0, nullptr, /*allow_retry=*/false,
                           /*allow_unsigned=*/false, nullptr, &resp);
          if (nr == 0 && resp.ok()) {
            provider_shared_->s3_rename_cap.record_supported(cfg_.s3_bucket,
                                                             native_probe_gen);
            probe_guard.disarm();
            if (out) {
              DriveItem moved = item;
              moved.id = dst_id;
              moved.parent_id = target_parent;
              moved.name = std::string(new_name);
              std::string et = strip_etag_quotes(resp.header("ETag"));
              if (!et.empty()) {
                moved.version = et;
                moved.etag = quote_etag(et);
              }
              *out = std::move(moved);
            }
            return 0;
          }
          if (nr == 0 &&
              (resp.status == 405 || resp.status == 501 ||
               resp.status == 400)) {
            provider_shared_->s3_rename_cap.record_unsupported(
                cfg_.s3_bucket, 0, native_probe_gen);
            probe_guard.disarm();
          } else if (nr == 0 && resp.status == 403) {
            native_probe_denied = true;
          } else {
            probe_guard.release();
          }
        }
      }
      const bool is_hidden_dst =
          (dst_id.find("/.ossfs2-hidden/") != std::string::npos);
      const auto hidden_op = (item.size > multipart_copy_threshold_)
                                 ? RenameCapabilityCache::HiddenCopyOp::kMultipart
                                 : RenameCapabilityCache::HiddenCopyOp::kSingle;
      if (is_hidden_dst && provider_shared_ &&
          provider_shared_->s3_rename_cap.is_hidden_copy_frozen(
              cfg_.s3_bucket, 0, hidden_op)) {
        return -EACCES;
      }
      DriveItem copied;
      int r = copy(item, target_parent, new_name, &copied);
      if (r < 0) {
        if (provider_shared_) {
          if (r == -EACCES && is_hidden_dst) {
            provider_shared_->s3_rename_cap.record_hidden_copy_denied(
                cfg_.s3_bucket, 0, 3600ULL * 1000, hidden_op);
          }
          if (!native_probe_denied && native_used_cached_fallback &&
              r == -EACCES) {
            provider_shared_->s3_rename_cap.cancel_revalidation(cfg_.s3_bucket);
          }
        }
        return r;
      }
      // P29 (NEW-P0-12): Verify destination object received a valid non-empty
      // ETag before deleting the source object on non-empty files!
      if (item.size > 0 && copied.version.empty()) {
        LOG_ERROR("s3 move: copy returned empty ETag for non-empty dst `; "
                  "refusing to delete src `",
                  dst_id, norm_src_id);
        return -EIO;
      }
      int dr = delete_single_key(item_id_to_key(norm_src_id));
      if (dr < 0 && dr != -ENOENT) {
        LOG_ERROR(
            "s3 move: copy published dst ` but delete(src `) failed: err ` "
            "(published_before_delete_error)",
            dst_id, norm_src_id, dr);
        if (out) *out = std::move(copied);
        return dr;
      }
      if (native_probe_denied && provider_shared_) {
        provider_shared_->s3_rename_cap.record_denied(cfg_.s3_bucket, 0,
                                                      native_probe_gen);
        probe_guard.disarm();
      }
      if (out) *out = std::move(copied);
      return 0;
    }

    // Directory move (P17 P0-2): preserve {key, size, etag}, enforce strict
    // Barrier-1 destination marker creation BEFORE child copies via
    // DirectoryRenameScheduler (K = max(1, W/4)), automatically use multipart
    // copy for >5 GiB children with source ETag pinning, and delete source
    // keys + source marker ONLY AFTER all child copies succeed (Barrier 3).
    const std::string src_prefix = item_id_to_key(norm_src_id) + "/";
    const std::string dst_prefix = item_id_to_key(dst_id) + "/";
    std::vector<S3ListObjectEntry> src_objs;
    int lr = list_all_objects_under_prefix(src_prefix, &src_objs);
    if (lr < 0) return lr;

    bool has_src_marker = false;
    std::string src_marker_etag;
    std::vector<std::pair<std::string, std::string>> nested_dir_markers;
    std::unordered_map<std::string, std::pair<std::string, std::string>>
        nested_dst_to_src;
    std::vector<std::pair<std::string, std::string>> child_moves;
    std::vector<std::string> child_src_keys;
    std::unordered_map<std::string, std::pair<uint64_t, std::string>> child_info;
    child_moves.reserve(src_objs.size());
    child_src_keys.reserve(src_objs.size());
    child_info.reserve(src_objs.size());
    for (const auto &obj : src_objs) {
      if (obj.key.size() < src_prefix.size() ||
          obj.key.compare(0, src_prefix.size(), src_prefix) != 0) {
        continue;
      }
      if (obj.key == src_prefix) {
        has_src_marker = true;
        src_marker_etag = obj.etag;
        continue;
      }
      std::string dk = dst_prefix + obj.key.substr(src_prefix.size());
      // P23 (P0-2): Partition nested subdirectory markers (`*/`) out of leaf
      // `child_moves` so DirectoryRenameScheduler creates them shallow-to-deep
      // BEFORE child copies and deletes them deep-to-shallow AFTER children.
      if (!obj.key.empty() && obj.key.back() == '/') {
        nested_dst_to_src.emplace(dk, std::make_pair(obj.key, obj.etag));
        nested_dir_markers.emplace_back(obj.key, std::move(dk));
        continue;
      }
      child_info.emplace(obj.key, std::make_pair(obj.size, obj.etag));
      child_src_keys.push_back(obj.key);
      child_moves.emplace_back(obj.key, std::move(dk));
    }

    auto create_dst_marker = [&](const std::string &dst_marker) -> int {
      if (dst_marker == dst_prefix) {
        if (has_src_marker) {
          return copy_single_key(src_prefix, dst_marker,
                                 /*replace_metadata=*/false, {}, nullptr,
                                 nullptr, src_marker_etag);
        }
        DriveItem marker_out;
        return create_folder(target_parent, new_name, &marker_out);
      }
      auto nit = nested_dst_to_src.find(dst_marker);
      if (nit != nested_dst_to_src.end()) {
        return copy_single_key(nit->second.first, dst_marker,
                               /*replace_metadata=*/false, {}, nullptr,
                               nullptr, nit->second.second);
      }
      return 0;
    };

    auto move_child = [&](const std::string &sk, const std::string &dk) -> int {
      uint64_t sz = 0;
      std::string etag;
      auto it = child_info.find(sk);
      if (it != child_info.end()) {
        sz = it->second.first;
        etag = it->second.second;
      }
      if (sz > multipart_copy_threshold_) {
        std::string_view leaf(dk);
        size_t sl = leaf.rfind('/');
        if (sl != std::string_view::npos) leaf.remove_prefix(sl + 1);
        return copy_key_multipart(sk, dk, sz, leaf, nullptr, nullptr, nullptr,
                                  etag);
      }
      return copy_single_key(sk, dk, /*replace_metadata=*/false, {}, nullptr,
                             nullptr, etag);
    };

    bool children_deleted = false;
    auto delete_src_marker = [&](const std::string &marker_key) -> int {
      int first_err = 0;
      if (!children_deleted) {
        children_deleted = true;
        if (!child_src_keys.empty()) {
          int dr = delete_keys_batch(child_src_keys);
          if (dr < 0) {
            LOG_WARN("s3 dir move: failed to delete some source child keys under `: `",
                     src_prefix, dr);
            first_err = dr;
          }
        }
      }
      if (marker_key == src_prefix && !has_src_marker) {
        return first_err;
      }
      if (!marker_key.empty()) {
        int mr = delete_single_key(marker_key);
        if (mr < 0 && mr != -ENOENT) {
          LOG_WARN("s3 dir move: failed to delete source marker `: `",
                   marker_key, mr);
          if (first_err == 0) first_err = mr;
        }
      }
      return first_err;
    };

    DirectoryRenameScheduler::ParallelRunFn parallel_run;
    if (photon::CURRENT != nullptr) {
      const int caller_slot = InflightOpTracker::current_thread_slot();
      parallel_run = [caller_slot](size_t worker_count,
                                   const std::function<void()> &fn) {
        std::vector<photon::join_handle *> jhs;
        jhs.reserve(worker_count);
        for (size_t w = 0; w < worker_count; ++w) {
          jhs.push_back(photon::thread_enable_join(
              photon::thread_create11([caller_slot, &fn]() {
                ScopedSlotAttach attach(caller_slot, false);
                fn();
              })));
        }
        for (auto *jh : jhs) {
          if (jh) photon::thread_join(jh);
        }
      };
    }

    const size_t total_workers =
        std::clamp<size_t>(cfg_.upload_concurrency, 1, 64);
    const bool has_live_open =
        DirectoryRenamePool::global().has_live_open_prefix(norm_src_id) ||
        DirectoryRenamePool::global().has_live_open_prefix("/" + norm_src_id);
    auto sched_res = DirectoryRenameScheduler::execute_with_nested_barriers(
        src_prefix, dst_prefix, nested_dir_markers, child_moves, total_workers,
        has_live_open, create_dst_marker, move_child, delete_src_marker,
        &DirectoryRenamePool::global(), parallel_run);
    if (sched_res.err < 0) return sched_res.err;
    if (!child_moves.empty()) {
      OpAmplificationRecorder::global().record_rename_dir(child_moves.size());
    }
    if (out) {
      DriveItem moved = item;
      moved.id = dst_id;
      moved.parent_id = target_parent;
      moved.name = std::string(new_name);
      moved.is_dir = true;
      moved.mtime = timespec{time(nullptr), 0};
      *out = std::move(moved);
    }
    return 0;
  }

  int remove(const DriveItem &item) override {
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EBUSY;
    std::string key = item_id_to_key(norm_id);
    if (item.is_dir) key.push_back('/');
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
                DriveItem *out) override {
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EINVAL;
    if (item.is_dir) {
      // P29 (P0-6): Persist directory mtime onto the S3 directory marker key
      // (`key + "/"`) preserving existing POSIX mode/owner/xattrs instead of
      // silently no-op'ing!
      std::string dir_key = item_id_to_key(norm_id);
      if (!dir_key.empty() && dir_key.back() != '/') dir_key.push_back('/');
      std::vector<HttpHeader> meta;
      int phr = fetch_preserved_http_headers(dir_key, nullptr, &meta, {},
                                             /*keep_mtime=*/true);
      const bool marker_exists = (phr == 0);
      if (phr < 0 && phr != -ENOENT) return phr;
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime-ns") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime-ns");
                                }),
                 meta.end());
      if (!has_header_ci(meta, "Content-Type")) {
        meta.push_back({"Content-Type", "application/x-directory"});
      }
      struct timespec cnow {};
      clock_gettime(CLOCK_REALTIME, &cnow);
      meta.push_back({"x-amz-meta-mtime", std::to_string(mtime.tv_sec)});
      meta.push_back({"x-amz-meta-mtime-ns", std::to_string(mtime.tv_nsec)});
      meta.push_back({"x-amz-meta-ctime", std::to_string(cnow.tv_sec)});
      meta.push_back({"x-amz-meta-ctime-ns", std::to_string(cnow.tv_nsec)});
      std::string new_etag;
      int dr = 0;
      if (marker_exists) {
        dr = copy_single_key(dir_key, dir_key, /*replace_metadata=*/true, meta,
                             &new_etag, nullptr);
      } else {
        HttpResponse put_resp;
        dr = send_s3(HttpMethod::kPut, dir_key, /*bucket_only=*/false, {},
                     meta, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                     /*allow_unsigned=*/false, nullptr, &put_resp);
        if (dr == 0 && !put_resp.ok()) {
          dr = map_s3_error("PUT", dir_key, put_resp);
        }
        if (dr == 0) new_etag = strip_etag_quotes(put_resp.header("ETag"));
      }
      if (dr < 0) return dr;
      if (out) {
        *out = item;
        out->mtime = mtime;
        if (!new_etag.empty()) {
          out->version = new_etag;
          out->etag = quote_etag(new_etag);
        }
      }
      return 0;
    }
    // P17 (P0-1): Preserve all existing user.* xattrs, hardlink headers, and
    // HTTP properties (Content-Type, Cache-Control, Storage-Class, redirect,
    // etc.), and automatically use UploadPartCopy multipart rewrite for objects
    // > multipart_copy_threshold_ (>5 GiB) with source ETag pinning.
    const std::string key = item_id_to_key(norm_id);
    std::vector<HttpHeader> meta;
    int phr = fetch_preserved_http_headers(key, nullptr, &meta, item.version,
                                           /*keep_mtime=*/true);
    if (phr < 0) return phr;
    meta.erase(std::remove_if(meta.begin(), meta.end(),
                              [](const HttpHeader &h) {
                                return ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-mtime") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-mtime-ns") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-ctime") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-ctime-ns");
                              }),
               meta.end());
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", infer_mime_type(item.name)});
    }
    struct timespec cnow {};
    clock_gettime(CLOCK_REALTIME, &cnow);
    meta.push_back({"x-amz-meta-mtime", std::to_string(mtime.tv_sec)});
    meta.push_back({"x-amz-meta-mtime-ns", std::to_string(mtime.tv_nsec)});
    meta.push_back({"x-amz-meta-ctime", std::to_string(cnow.tv_sec)});
    meta.push_back({"x-amz-meta-ctime-ns", std::to_string(cnow.tv_nsec)});
    if (item.btime.tv_sec > 0 && !has_header_ci(meta, "x-amz-meta-btime")) {
      meta.push_back({"x-amz-meta-btime", std::to_string(item.btime.tv_sec)});
    }
    std::string new_etag;
    int r = (item.size > multipart_copy_threshold_)
                ? copy_key_multipart(key, key, item.size, item.name, &new_etag,
                                     nullptr, &meta, item.version)
                : copy_single_key(key, key, /*replace_metadata=*/true, meta,
                                  &new_etag, nullptr, item.version);
    if (r < 0) return r;
    early_http_props_.put(key, new_etag, extract_preserved_pairs(meta));
    if (out) {
      *out = item;
      out->mtime = mtime;
      if (!new_etag.empty()) {
        out->version = new_etag;
        out->etag = quote_etag(new_etag);
        if (is_hex_md5(new_etag)) {
          out->content_hash = to_lower_ascii(new_etag);
        }
      }
    }
    return 0;
  }

  int update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out = nullptr) override {
    if (patch.set_user_xattrs.empty() && patch.remove_user_xattrs.empty() &&
        !patch.has_posix_mode && !patch.has_posix_owner && !patch.has_mtime &&
        !patch.has_atime && !patch.has_posix_rdev &&
        !patch.has_posix_acl_access && !patch.has_posix_acl_default) {
      return -EOPNOTSUPP;
    }
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EOPNOTSUPP;
    const std::string key =
        item.is_dir ? (item_id_to_key(norm_id) + "/") : item_id_to_key(norm_id);

    auto normalize_user_xattr_key = [](std::string_view raw,
                                       std::string *canon_out,
                                       std::string *suffix_out) -> bool {
      if (raw.size() <= 5 || raw.compare(0, 5, "user.") != 0) return false;
      std::string_view suf = raw.substr(5);
      if (suf.empty() || suf.size() > 128) return false;
      std::string low;
      low.reserve(suf.size());
      for (char c : suf) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
            c == '_' || c == '-') {
          low.push_back(c);
        } else if (c >= 'A' && c <= 'Z') {
          low.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
          return false;
        }
      }
      if (suffix_out) *suffix_out = low;
      if (canon_out) *canon_out = "user." + low;
      return true;
    };

    std::vector<HttpHeader> meta;
    int phr = fetch_preserved_http_headers(key, nullptr, &meta, item.version,
                                           /*keep_mtime=*/true);
    if (phr < 0) return phr;
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", item.is_dir ? "application/x-directory"
                                                  : infer_mime_type(item.name)});
    }
    std::map<std::string, std::string> merged_xattrs = item.user_xattrs;
    for (const auto &h : meta) {
      std::string low = to_lower_ascii(h.name);
      if (low.size() > 16 && low.compare(0, 16, "x-amz-meta-user-") == 0) {
        std::string xname = "user." + low.substr(16);
        if (merged_xattrs.find(xname) == merged_xattrs.end()) {
          merged_xattrs[xname] = s3_url_decode(h.value, false);
        }
      }
    }
    for (const auto &rm : patch.remove_user_xattrs) {
      std::string canon;
      if (!normalize_user_xattr_key(rm, &canon, nullptr)) return -EINVAL;
      auto it = merged_xattrs.find(canon);
      if (it == merged_xattrs.end()) {
        if (patch.ignore_missing_xattr_removes) continue;
        return -ENODATA;
      }
      merged_xattrs.erase(it);
    }
    for (const auto &[k, v] : patch.set_user_xattrs) {
      std::string canon;
      if (!normalize_user_xattr_key(k, &canon, nullptr)) return -EINVAL;
      merged_xattrs[canon] = v;
    }

    // Replace all x-amz-meta-user-* headers with the updated merged set.
    meta.erase(std::remove_if(meta.begin(), meta.end(),
                              [](const HttpHeader &h) {
                                std::string low = to_lower_ascii(h.name);
                                return low.compare(0, 16,
                                                   "x-amz-meta-user-") == 0;
                              }),
               meta.end());
    for (const auto &[xk, xv] : merged_xattrs) {
      if (xk.size() > 5 && xk.compare(0, 5, "user.") == 0) {
        meta.push_back({"x-amz-meta-user-" + xk.substr(5),
                        url_encode(xv, /*keep_slash=*/false)});
      }
    }
    if (patch.has_posix_mode) {
      uint32_t eff_mode = patch.posix_mode;
      if ((eff_mode & S_IFMT) == 0 && item.has_posix_mode &&
          (item.posix_mode & S_IFMT) != 0) {
        eff_mode |= (item.posix_mode & S_IFMT);
      }
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-mode");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-ossfs-mode",
                      std::to_string(eff_mode & (S_IFMT | 07777))});
    }
    if (patch.has_posix_owner) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ossfs-uid") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ossfs-gid");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-ossfs-uid", std::to_string(patch.posix_uid)});
      meta.push_back({"x-amz-meta-ossfs-gid", std::to_string(patch.posix_gid)});
    }
    if (patch.has_mtime) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime-ns");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-mtime", std::to_string(patch.mtime.tv_sec)});
      meta.push_back(
          {"x-amz-meta-mtime-ns", std::to_string(patch.mtime.tv_nsec)});
    } else if (!item.is_dir && item.mtime.tv_sec > 0 &&
               !has_header_ci(meta, "x-amz-meta-mtime")) {
      meta.push_back({"x-amz-meta-mtime", std::to_string(item.mtime.tv_sec)});
      if (item.mtime.tv_nsec > 0) {
        meta.push_back(
            {"x-amz-meta-mtime-ns", std::to_string(item.mtime.tv_nsec)});
      }
    }
    if (patch.has_atime) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-atime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-atime-ns");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-atime", std::to_string(patch.atime.tv_sec)});
      meta.push_back(
          {"x-amz-meta-atime-ns", std::to_string(patch.atime.tv_nsec)});
    }
    // P38-7: Always persist nanosecond-precision ctime on POSIX metadata updates.
    {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime-ns");
                                }),
                 meta.end());
      struct timespec cnow {};
      clock_gettime(CLOCK_REALTIME, &cnow);
      meta.push_back({"x-amz-meta-ctime", std::to_string(cnow.tv_sec)});
      meta.push_back({"x-amz-meta-ctime-ns", std::to_string(cnow.tv_nsec)});
    }
    if (patch.has_posix_rdev) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-rdev");
                                }),
                 meta.end());
      meta.push_back(
          {"x-amz-meta-ossfs-rdev", std::to_string(patch.posix_rdev)});
    }
    if (patch.has_posix_acl_access) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-acl-access");
                                }),
                 meta.end());
      if (patch.posix_acl_access.empty()) {
        merged_xattrs.erase("system.posix_acl_access");
      } else {
        meta.push_back({"x-amz-meta-ossfs-acl-access",
                        PosixAclHelper::base64_encode(patch.posix_acl_access)});
        merged_xattrs["system.posix_acl_access"] = patch.posix_acl_access;
      }
    }
    if (patch.has_posix_acl_default) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-acl-default");
                                }),
                 meta.end());
      if (patch.posix_acl_default.empty()) {
        merged_xattrs.erase("system.posix_acl_default");
      } else {
        meta.push_back(
            {"x-amz-meta-ossfs-acl-default",
             PosixAclHelper::base64_encode(patch.posix_acl_default)});
        merged_xattrs["system.posix_acl_default"] = patch.posix_acl_default;
      }
    }

    // Enforce exact URL-encoded 8 KiB wire-header budget before S3 CopyObject.
    {
      std::vector<std::pair<std::string, std::string>> wire_meta;
      wire_meta.reserve(meta.size());
      for (const auto &h : meta) {
        if (to_lower_ascii(h.name).compare(0, 11, "x-amz-meta-") == 0) {
          wire_meta.emplace_back(h.name, h.value);
        }
      }
      if (!HardlinkRegistry::validate_wire_header_budget(wire_meta)) {
        return -ENOSPC;
      }
    }

    std::string new_etag;
    int r = (!item.is_dir && item.size > multipart_copy_threshold_)
                ? copy_key_multipart(key, key, item.size, item.name, &new_etag,
                                     nullptr, &meta, item.version)
                : copy_single_key(key, key, /*replace_metadata=*/true, meta,
                                  &new_etag, nullptr, item.version);
    // P20 (P0-11): Implicit S3 directories have no zero-byte `/` marker yet so
    // CopyObject returns -ENOENT. Materialize the `/` marker object via PUT
    // carrying the updated metadata headers!
    if (r == -ENOENT && item.is_dir) {
      HttpResponse put_resp;
      maybe_add_storage_class(meta);
      r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, meta, {},
                  nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                  /*allow_unsigned=*/false, nullptr, &put_resp);
      if (r == 0) {
        if (!put_resp.ok()) {
          r = map_s3_error("PUT", key, put_resp);
        } else {
          new_etag = strip_etag_quotes(put_resp.header("ETag"));
        }
      }
    }
    if (r < 0) return r;
    early_http_props_.put(key, new_etag, extract_preserved_pairs(meta));

    if (out) {
      *out = item;
      out->user_xattrs = std::move(merged_xattrs);
      out->user_xattrs_loaded = true;
      if (patch.has_posix_mode) {
        out->has_posix_mode = true;
        uint32_t eff_mode = patch.posix_mode;
        if ((eff_mode & S_IFMT) == 0 && item.has_posix_mode &&
            (item.posix_mode & S_IFMT) != 0) {
          eff_mode |= (item.posix_mode & S_IFMT);
        }
        out->posix_mode = eff_mode & (S_IFMT | 07777);
      }
      if (patch.has_posix_owner) {
        out->has_posix_uid = true;
        out->posix_uid = patch.posix_uid;
        out->has_posix_gid = true;
        out->posix_gid = patch.posix_gid;
      }
      if (patch.has_mtime) {
        out->mtime = patch.mtime;
      }
      if (patch.has_atime) {
        out->has_posix_atime = true;
        out->posix_atime = patch.atime;
      }
      if (patch.has_posix_rdev) {
        out->has_posix_rdev = true;
        out->posix_rdev = patch.posix_rdev;
      }
      if (!new_etag.empty()) {
        out->version = new_etag;
        out->etag = quote_etag(new_etag);
        if (is_hex_md5(new_etag)) {
          out->content_hash = to_lower_ascii(new_etag);
        }
      }
    }
    return 0;
  }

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
                       std::string_view secret_key, uint8_t out[32]) {
    struct TlsSigKey {
      const S3Api *owner = nullptr;
      uint64_t cred_hash = 0;
      char date[8] = {};
      uint8_t key[32] = {};
      bool valid = false;
    };
    auto hash_creds = [&]() -> uint64_t {
      uint64_t h = 14695981039346656037ULL;
      for (unsigned char c : secret_key) {
        h ^= c;
        h *= 1099511628211ULL;
      }
      h ^= 0xFF;
      for (unsigned char c : cfg_.s3_region) {
        h ^= c;
        h *= 1099511628211ULL;
      }
      return h;
    };
    const uint64_t ch = hash_creds();
    thread_local TlsSigKey tls;
    if (date_stamp.size() == 8 && tls.valid && tls.owner == this &&
        tls.cred_hash == ch && std::memcmp(tls.date, date_stamp.data(), 8) == 0) {
      std::memcpy(out, tls.key, 32);
      return true;
    }
    uint8_t derived[32];
    bool have = false;
    {
      std::lock_guard<std::mutex> lk(key_mu_);
      if (cached_date_stamp_ == date_stamp && cached_key_valid_ &&
          cached_cred_hash_ == ch) {
        std::memcpy(derived, cached_signing_key_, 32);
        have = true;
      }
    }
    if (!have) {
      if (!s3_derive_signing_key(secret_key, date_stamp, cfg_.s3_region,
                                 "s3", derived)) {
        return false;
      }
      std::lock_guard<std::mutex> lk(key_mu_);
      cached_date_stamp_.assign(date_stamp.data(), date_stamp.size());
      cached_cred_hash_ = ch;
      std::memcpy(cached_signing_key_, derived, 32);
      cached_key_valid_ = true;
    }
    if (date_stamp.size() == 8) {
      tls.owner = this;
      tls.cred_hash = ch;
      std::memcpy(tls.date, date_stamp.data(), 8);
      std::memcpy(tls.key, derived, 32);
      tls.valid = true;
    }
    std::memcpy(out, derived, 32);
    return true;
  }

  void build_endpoint_target(const S3ParsedEndpoint &ep,
                             std::string_view object_key, bool bucket_only,
                             std::string *base_url_out,
                             std::string *host_hdr_out,
                             std::string *canonical_uri_out) const {
    if (cfg_.s3_path_style) {
      *base_url_out = ep.base_url;
      *host_hdr_out = ep.host_hdr;
      std::string uri = "/" + url_encode(cfg_.s3_bucket, false);
      if (!bucket_only) {
        uri.push_back('/');
        uri += url_encode(object_key, /*keep_slash=*/true);
      }
      *canonical_uri_out = std::move(uri);
    } else {
      // Virtual-hosted style: <bucket>.<host>[:port]/<key>
      std::string vh_host = cfg_.s3_bucket + "." + ep.host_hdr;
      *host_hdr_out = vh_host;
      *base_url_out = ep.scheme + "://" + vh_host;
      std::string uri = "/";
      if (!bucket_only) {
        uri += url_encode(object_key, /*keep_slash=*/true);
      }
      *canonical_uri_out = std::move(uri);
    }
  }

  int send_s3(HttpMethod method, std::string_view object_key, bool bucket_only,
              const std::vector<std::pair<std::string, std::string>> &query,
              const std::vector<HttpHeader> &extra_headers,
              const std::string &inline_body, UploadSource *body_source,
              uint64_t body_offset, uint64_t body_size, ResponseSink *sink,
              bool allow_retry, bool allow_unsigned_payload,
              const CancelTokenPtr &cancel_token, HttpResponse *resp_out,
              uint64_t timeout_override_us = 0,
              uint64_t connect_timeout_override_us = 0,
              const std::string *precomputed_payload_sha = nullptr) {
    if (endpoints_.empty()) return -EINVAL;
    // P29 (NEW-P0-7) + P37-13: Fail-closed whenever SSE encryption was
    // requested but failed initialization — while allowing throttled key-file
    // self-recovery so restoring a missing/corrupt key file heals the mount!
    if (sse_mgr_->is_failed_closed()) {
      if (!cfg_.s3_sse_c_key_file.empty()) {
        std::string rec_err;
        (void)sse_mgr_->maybe_reload_if_changed(&rec_err);
      }
      if (sse_mgr_->is_failed_closed()) {
        std::string s_err;
        (void)sse_mgr_->is_failed_closed(&s_err);
        LOG_ERROR("s3 request blocked (SSE fail-closed): `", s_err);
        return -EINVAL;
      }
    }
    // P18 (P1-10) / P20 (P0-2): RAII HalfOpenProbeGuard guarantees the
    // half-open probe flag is ALWAYS released on 5xx, non-trip errors,
    // cancellation, or early return so the breaker can never deadlock open.
    // P25 (P2-1): Track real backend RPC counts & 38-stage timing in send_s3().
    OpRpcCounterScope::record_backend_rpc(1);
    RequestStageTraceGuard stage_guard(RequestStage38::kRemoteFastFailCheck);
    int ff_err = 0;
    auto ff_guard = fast_fail().acquire_probe_guard(&ff_err);
    if (ff_err < 0) {
      return ff_err;
    }
    stage_guard.transition(RequestStage38::kCredsAcquire);
    auto record_http_outcome = [&](const HttpResponse &resp) {
      if (RemoteFastFail::is_success_status(resp.status)) {
        fast_fail().record_success();
        ff_guard.disarm();
        return;
      }
      std::string err_code = s3_extract_error_code(resp.body);
      if (RemoteFastFail::is_auth_failure_status(
              resp.status, err_code, /*is_head=*/method == HttpMethod::kHead)) {
        std::string_view req_id = resp.header("x-amz-request-id");
        if (req_id.empty()) req_id = resp.header("x-oss-request-id");
        std::string_view host_id = resp.header("x-amz-id-2");
        fast_fail().record_hard_failure(-EACCES, req_id, host_id, err_code);
        ff_guard.disarm();
      }
      // 5xx / 429 / other 4xx leave ff_guard armed so ~HalfOpenProbeGuard()
      // releases half_open_probe_ without falsely calling record_success().
    };
    // P7-1 + P26 (P0-11): Foreground S3 RPC takes strict priority over idle
    // pre-upload, EXCEPT when invoked by an IdlePreuploadScheduler worker
    // itself (otherwise worker #1 pauses workers #2..N!).
    IdlePreuploadScheduler::ScopedOrdinaryOp fg_preupload_guard;

    // Pre-compute payload SHA-256 once so retries across endpoints reuse it.
    std::string payload_sha;
    if (precomputed_payload_sha != nullptr &&
        !precomputed_payload_sha->empty()) {
      payload_sha = *precomputed_payload_sha;
    } else if (body_source != nullptr && body_size > 0) {
      if (allow_unsigned_payload && cfg_.s3_unsigned_payload) {
        payload_sha = kUnsignedPayload;
      } else {
        int hr =
            compute_sha256_hex(body_source, body_offset, body_size, &payload_sha);
        if (hr < 0) return hr;
      }
    } else if (!inline_body.empty()) {
      if (allow_unsigned_payload && cfg_.s3_unsigned_payload) {
        payload_sha = kUnsignedPayload;
      } else {
        payload_sha = s3_sha256_hex(inline_body);
      }
    } else {
      payload_sha = kEmptySha256Hex;
    }

    const uint64_t start_ep = pick_start_endpoint_index();
    const bool multi_ep = endpoints_.size() > 1;
    const int outer_max =
        allow_retry ? std::max(1, retry_.effective_max_attempts(false)) : 1;
    // P37-16: Enforce a bounded cumulative deadline across retries for DELETE.
    const uint64_t delete_deadline_us =
        (method == HttpMethod::kDelete)
            ? (steady_now_us() +
               clamp_delete_deadline_us(timeout_override_us,
                                        timeout_override_us))
            : 0ULL;
    // P16-D: Freeze immutable SSE snapshot across retries unless SsecRecovery
    // explicitly reloads a rotated key file on HTTP 400/403.
    auto sse_snap = sse_mgr_->freeze_snapshot();
    bool ssec_reloaded = false;
    bool cred_refreshed = false;
    bool skew_retried = false;

    for (int attempt = 1;; attempt++) {
      if (cancel_token && cancel_token->is_cancelled()) return -ECANCELED;

      // P17 (P0-7): Ensure dynamic credentials (OIDC / IMDSv2 / file) are
      // initialized and proactively refreshed before signing.
      if (has_dynamic_creds()) {
        auto pre_g = creds_->acquire();
        const bool missing =
            (!pre_g || pre_g->access_key.empty() || pre_g->secret_key.empty());
        const time_t due =
            next_cred_refresh_at_.load(std::memory_order_acquire);
        if (missing || (due > 0 && ::time(nullptr) >= due)) {
          std::string cerr;
          (void)refresh_dynamic_credentials(/*force=*/missing, &cerr);
        }
      }

      const S3ParsedEndpoint &ep =
          endpoints_[(start_ep + static_cast<uint64_t>(attempt - 1)) %
                     endpoints_.size()];
      std::string base_url, host_hdr, canonical_uri;
      build_endpoint_target(ep, object_key, bucket_only, &base_url, &host_hdr,
                            &canonical_uri);

      // P37-13: Defense-in-depth refusal of plaintext http:// for SSE-C.
      if (!bucket_only && sse_snap && sse_snap->mode == S3SseMode::kSseC &&
          ep.scheme != "https" && !cfg_.s3_allow_insecure_ssec_http) {
        LOG_ERROR("s3 refusing SSE-C request over plaintext http:// endpoint `",
                  ep.host_hdr);
        return -EACCES;
      }

      std::vector<HttpHeader> eff_headers = extra_headers;
      if (!bucket_only && sse_snap && sse_snap->mode != S3SseMode::kNone) {
        const bool for_write_or_init =
            (method == HttpMethod::kPut || method == HttpMethod::kPost);
        for (const auto &kv :
             sse_snap->build_headers(for_write_or_init, false)) {
          if (!has_header_ci(eff_headers, kv.first)) {
            eff_headers.push_back(HttpHeader{kv.first, kv.second});
          }
        }
        if (has_header_ci(eff_headers, "x-amz-copy-source")) {
          for (const auto &kv : sse_snap->build_headers(false, true)) {
            if (!has_header_ci(eff_headers, kv.first)) {
              eff_headers.push_back(HttpHeader{kv.first, kv.second});
            }
          }
        }
      }

      auto cred_guard = creds_->acquire();
      const std::string &cur_ak = cred_guard->access_key;
      const std::string &cur_sk = cred_guard->secret_key;
      const std::string &cur_st = cred_guard->session_token;

      // P37-12: Apply auto-calibrated server clock skew and re-sign SigV4 on
      // every retry attempt (even in single-endpoint mode) so retries across
      // Retry-After or UTC midnight never replay stale signatures.
      const time_t eff_now =
          time(nullptr) + clock_skew_atomic().load(std::memory_order_relaxed);
      const std::string amz_date = format_amz_date_utc(eff_now);
      uint8_t signing_key[32];
      const uint8_t *key_ptr =
          get_signing_key(std::string_view(amz_date).substr(0, 8), cur_sk,
                          signing_key)
              ? signing_key
              : nullptr;

      S3SigV4Input sin;
      sin.method = http_method_name(method);
      sin.host_hdr = host_hdr;
      sin.canonical_uri = canonical_uri;
      sin.query_params = query;
      sin.extra_headers = eff_headers;
      sin.payload_sha256 = payload_sha;
      sin.access_key = cur_ak;
      sin.secret_key = cur_sk;
      sin.session_token = cur_st;
      sin.region = cfg_.s3_region;
      sin.amz_date = amz_date;

      S3SigV4Output sout;
      {
        SdkStageGuard sign_stage(SdkRequestStage::kHttpSign);
        RequestStageTraceGuard sig_st(RequestStage38::kSigV4Sign);
        if (!s3_sign_v4(sin, &sout, key_ptr)) {
          return -EIO;
        }
      }

      HttpRequest req;
      req.method = method;
      req.url = base_url + canonical_uri;
      if (!sout.canonical_query.empty()) {
        req.url.push_back('?');
        req.url += sout.canonical_query;
      }
      req.headers = eff_headers;
      req.add_header("x-amz-date", sout.amz_date);
      req.add_header("x-amz-content-sha256", sout.payload_sha256);
      if (!cur_st.empty()) {
        req.add_header("x-amz-security-token", cur_st);
      }
      req.add_header("Authorization", sout.authorization);
      req.authenticated = false;
      req.follow_redirects = false;
      req.cancel_token = cancel_token;
      req.sink = sink;
      if (timeout_override_us > 0) req.timeout_us = timeout_override_us;
      if (delete_deadline_us > 0) {
        const uint64_t now_us = steady_now_us();
        if (now_us >= delete_deadline_us) return -ETIMEDOUT;
        req.timeout_us =
            clamp_delete_deadline_us(req.timeout_us, delete_deadline_us - now_us);
      }
      if (connect_timeout_override_us > 0) {
        req.connect_timeout_us = connect_timeout_override_us;
      }
      // Zero-copy large inline bodies (>= 4 KiB) via stack IovecUploadSource
      // so 5-64 MiB S3 upload chunks are never copied into req.body.
      struct iovec inline_iov {};
      std::unique_ptr<IovecUploadSource> inline_src;
      if (body_source != nullptr && body_size > 0) {
        req.body_source = body_source;
        req.body_offset = body_offset;
        req.body_size = body_size;
      } else if (!inline_body.empty()) {
        if (inline_body.size() >= 4096) {
          inline_iov.iov_base = const_cast<char *>(inline_body.data());
          inline_iov.iov_len = inline_body.size();
          inline_src = std::make_unique<IovecUploadSource>(&inline_iov, 1);
          req.body_source = inline_src.get();
          req.body_offset = 0;
          req.body_size = inline_body.size();
        } else {
          req.body = inline_body;
        }
      } else if (method == HttpMethod::kPut || method == HttpMethod::kPost) {
        req.send_empty_body = true;
      }

      resp_out->clear();
      // P37-12: Always run a single attempt in execute() so send_s3() owns
      // retry/failover and re-signs SigV4 with a fresh x-amz-date on every
      // retry (both single-endpoint and multi-endpoint modes).
      int r = 0;
      {
        SdkStageGuard io_stage(SdkRequestStage::kHttpSend);
        RequestStageTraceGuard io_st(RequestStage38::kHttpSendBody);
        r = execute(req, *resp_out, /*allow_retry=*/false);
      }
      // P37-12: Auto-calibrate server clock skew once on RequestTimeTooSkewed
      // or RequestExpired using response Date header or <ServerTime> XML tag.
      // For HTTP HEAD (which per RFC 7230 carries no response body on 403),
      // detect severe clock skew directly from the Date header (|delta| >= 300s).
      if (r == 0 && !skew_retried &&
          (resp_out->status == 403 || resp_out->status == 400)) {
        std::string err_code = s3_extract_error_code(resp_out->body);
        const bool xml_skew = (err_code == "RequestTimeTooSkewed" ||
                               err_code == "RequestExpired");
        const bool head_403_no_body =
            (method == HttpMethod::kHead && resp_out->status == 403 &&
             resp_out->body.empty());
        if (xml_skew || head_403_no_body) {
          struct timespec srv_ts {};
          bool got_srv_time = false;
          std::string_view date_hdr = resp_out->header("Date");
          if (!date_hdr.empty() && s3_parse_http_date(date_hdr, &srv_ts)) {
            got_srv_time = true;
          } else if (xml_skew) {
            std::string srv_xml =
                s3_extract_xml_tag(resp_out->body, "ServerTime");
            if (!srv_xml.empty() && s3_parse_http_date(srv_xml, &srv_ts)) {
              got_srv_time = true;
            }
          }
          if (got_srv_time) {
            const int64_t delta =
                static_cast<int64_t>(srv_ts.tv_sec) -
                static_cast<int64_t>(time(nullptr));
            const bool skew_significant =
                xml_skew || (delta >= 300 || delta <= -300);
            if (skew_significant && delta >= -86400 && delta <= 86400) {
              clock_skew_atomic().store(delta, std::memory_order_relaxed);
              LOG_WARN("s3 calibrated clock skew delta=`s after ` for `", delta,
                       xml_skew ? err_code : std::string("HEAD-403-DateSkew"),
                       object_key);
              skew_retried = true;
              --attempt;
              continue;
            }
          }
        }
      }
      // P17 (P0-7): One-shot reactive refresh & re-sign on ExpiredToken /
      // rotated credential 403/400 errors.
      if (r == 0 && allow_retry && !cred_refreshed && has_dynamic_creds() &&
          is_expired_cred_error(*resp_out)) {
        std::string cerr;
        if (refresh_dynamic_credentials(/*force=*/true, &cerr)) {
          LOG_INFO("s3 refreshed dynamic credentials after HTTP ` for `",
                   resp_out->status, object_key);
          cred_refreshed = true;
          continue;
        }
      }
      // P16-D (SsecRecovery): Reload rotated file-backed SSE-C key once on
      // HTTP 400/403 key-mismatch and retry with the refreshed frozen snapshot.
      if (r == 0 && allow_retry && !ssec_reloaded && sse_snap &&
          sse_snap->mode == S3SseMode::kSseC &&
          !cfg_.s3_sse_c_key_file.empty() &&
          (resp_out->status == 400 || resp_out->status == 403)) {
        std::string reload_err;
        if (sse_mgr_->maybe_reload_if_changed(&reload_err)) {
          LOG_INFO("s3 SsecRecovery reloaded rotated SSE-C key file for `",
                   object_key);
          sse_snap = sse_mgr_->freeze_snapshot();
          ssec_reloaded = true;
          continue;
        }
      }
      if (!allow_retry) {
        if (r == 0) {
          record_http_outcome(*resp_out);
        } else if (RemoteFastFail::is_trip_worthy_errno(r)) {
          fast_fail().record_hard_failure(r);
          ff_guard.disarm();
        }
        return r;
      }

      if (r < 0) {
        if (attempt >= outer_max || !is_retryable_s3_errno(r)) {
          if (RemoteFastFail::is_trip_worthy_errno(r)) {
            fast_fail().record_hard_failure(r);
            ff_guard.disarm();
          }
          return r;
        }
        if (delete_deadline_us > 0) {
          uint64_t now_us = steady_now_us();
          if (now_us + 100000ULL >= delete_deadline_us) return r;
        }
        LOG_WARN("s3 ` ` on ` failed with errno `, retrying (attempt `/`)",
                 http_method_name(method), redact_url(req.url), ep.host_hdr, -r,
                 attempt, outer_max);
        if (!multi_ep || static_cast<size_t>(attempt) >= endpoints_.size()) {
          uint64_t delay = jitter_us(retry_.delay_us(attempt));
          if (delete_deadline_us > 0) {
            uint64_t now_us = steady_now_us();
            if (now_us >= delete_deadline_us) return r;
            delay = std::min<uint64_t>(delay, delete_deadline_us - now_us);
          }
          if (!sleep_us_cancelable(delay, cancel_token)) {
            return -ECANCELED;
          }
        }
        continue;
      }

      const bool rl = is_rate_limited(*resp_out);
      const int eff_max = retry_.effective_max_attempts(rl);
      if (attempt < eff_max && (rl || is_retryable(*resp_out))) {
        if (delete_deadline_us > 0) {
          uint64_t now_us = steady_now_us();
          if (now_us + 100000ULL >= delete_deadline_us) {
            record_http_outcome(*resp_out);
            return 0;
          }
        }
        LOG_WARN("s3 ` ` on ` got HTTP `, retrying (attempt `/`)",
                 http_method_name(method), redact_url(req.url), ep.host_hdr,
                 resp_out->status, attempt, eff_max);
        if (!multi_ep || rl ||
            static_cast<size_t>(attempt) >= endpoints_.size()) {
          uint64_t delay =
              jitter_us(retry_.delay_us(attempt, resp_out->header("Retry-After")));
          if (delete_deadline_us > 0) {
            uint64_t now_us = steady_now_us();
            if (now_us >= delete_deadline_us) {
              record_http_outcome(*resp_out);
              return 0;
            }
            delay = std::min<uint64_t>(delay, delete_deadline_us - now_us);
          }
          if (!sleep_us_cancelable(delay, cancel_token)) {
            return -ECANCELED;
          }
        }
        continue;
      }
      record_http_outcome(*resp_out);
      return 0;
    }
  }

  DriveItem item_from_head(const std::string &id, const std::string &parent_id,
                           const std::string &name,
                           const HttpResponse &resp,
                           bool *dup_hdr_err_out = nullptr) const {
    if (dup_hdr_err_out) *dup_hdr_err_out = false;
    DriveItem it;
    it.id = id;
    it.parent_id = parent_id;
    it.name = name;
    it.is_dir = false;
    std::string_view cl_sv, etag_sv;
    if (!resp.singleton_header("Content-Length", &cl_sv) ||
        !resp.singleton_header("ETag", &etag_sv)) {
      LOG_ERROR("s3 HEAD duplicate Content-Length/ETag header for `", id);
      if (dup_hdr_err_out) *dup_hdr_err_out = true;
      return it;
    }
    uint64_t cl = 0;
    if (parse_u64_sv(cl_sv, &cl)) {
      it.size = cl;
    }
    // P24 (P1-11, TosFuse): Recognize 0-byte non-slash directory markers with
    // Content-Type: application/x-directory or httpd/unix-directory.
    if (it.size == 0) {
      std::string_view ct = resp.header("Content-Type");
      size_t semi = ct.find(';');
      if (semi != std::string_view::npos) ct = ct.substr(0, semi);
      while (!ct.empty() && (ct.back() == ' ' || ct.back() == '\t')) {
        ct.remove_suffix(1);
      }
      if (ascii_equals_ignore_case(ct, "application/x-directory") ||
          ascii_equals_ignore_case(ct, "httpd/unix-directory")) {
        it.is_dir = true;
      }
    }
    std::string raw_etag = strip_etag_quotes(etag_sv);
    it.version = raw_etag;
    it.etag = quote_etag(raw_etag);
    if (is_hex_md5(raw_etag)) {
      it.content_hash = to_lower_ascii(raw_etag);
    }

    struct timespec mt {};
    uint64_t meta_mtime = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-mtime"), &meta_mtime) &&
        meta_mtime > 0) {
      mt.tv_sec = static_cast<time_t>(meta_mtime);
      uint64_t meta_mtime_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-mtime-ns"), &meta_mtime_ns) &&
          meta_mtime_ns < 1000000000ULL) {
        mt.tv_nsec = static_cast<long>(meta_mtime_ns);
      }
    } else {
      std::string_view lm = resp.header("Last-Modified");
      if (!lm.empty()) (void)s3_parse_http_date(lm, &mt);
    }
    it.mtime = mt;

    uint64_t meta_btime = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-btime"), &meta_btime) &&
        meta_btime > 0) {
      it.btime = timespec{static_cast<time_t>(meta_btime), 0};
    } else {
      it.btime = mt;
    }

    // P6-2 / P16-C1: Parse POSIX object hardlink metadata (including
    // zero-copy Anchor/Alias role, anchor key, and logical size).
    std::string_view hl_group = resp.header(HardlinkRegistry::kHdrGroup);
    std::string_view hl_refs = resp.header(HardlinkRegistry::kHdrRefs);
    std::string_view hl_role = resp.header(HardlinkRegistry::kHdrRole);
    std::string_view hl_anchor = resp.header(HardlinkRegistry::kHdrAnchor);
    if (!hl_group.empty() && !hl_refs.empty() && hl_role != "plain") {
      it.hardlink_group.assign(hl_group.data(), hl_group.size());
      it.hardlink_role.assign(hl_role.data(), hl_role.size());
      it.hardlink_anchor.assign(hl_anchor.data(), hl_anchor.size());
      it.hardlink_refs = HardlinkRegistry::decode_refs(hl_refs);
      if (it.hardlink_role == "alias" && it.size == 0) {
        uint64_t alias_sz = 0;
        if (parse_u64_sv(resp.header("x-amz-meta-ossfs-hardlink-size"),
                         &alias_sz)) {
          it.size = alias_sz;
        }
        std::string_view hl_etag = resp.header("x-amz-meta-ossfs-hardlink-etag");
        if (!hl_etag.empty()) {
          it.version.assign(hl_etag.data(), hl_etag.size());
          it.etag = quote_etag(it.version);
          if (is_hex_md5(it.version)) {
            it.content_hash = to_lower_ascii(it.version);
          }
        }
      }
    }
    // P16-D: Parse persisted arbitrary `user.*` xattrs from `x-amz-meta-user-*`.
    it.user_xattrs_loaded = true;
    for (const auto &h : resp.headers) {
      std::string low = to_lower_ascii(h.name);
      if (low.size() > 16 && low.compare(0, 16, "x-amz-meta-user-") == 0) {
        it.user_xattrs["user." + low.substr(16)] =
            s3_url_decode(h.value, /*plus_as_space=*/false);
      }
    }
    // P17 / P18 (P1-1): Parse optional persisted POSIX mode (with full S_IFMT),
    // uid/gid/atime/rdev, symlink target, storage class, and POSIX.1e ACLs.
    uint64_t parsed_posix = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-mode"), &parsed_posix)) {
      it.has_posix_mode = true;
      it.posix_mode = static_cast<uint32_t>(parsed_posix & (S_IFMT | 07777ULL));
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-uid"), &parsed_posix)) {
      it.has_posix_uid = true;
      it.posix_uid = static_cast<uint32_t>(parsed_posix);
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-gid"), &parsed_posix)) {
      it.has_posix_gid = true;
      it.posix_gid = static_cast<uint32_t>(parsed_posix);
    }
    if (parse_u64_sv(resp.header("x-amz-meta-atime"), &parsed_posix) &&
        parsed_posix > 0) {
      it.has_posix_atime = true;
      long at_ns = 0;
      uint64_t parsed_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-atime-ns"), &parsed_ns) &&
          parsed_ns < 1000000000ULL) {
        at_ns = static_cast<long>(parsed_ns);
      }
      it.posix_atime = timespec{static_cast<time_t>(parsed_posix), at_ns};
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ctime"), &parsed_posix) &&
        parsed_posix > 0) {
      it.has_posix_ctime = true;
      long ct_ns = 0;
      uint64_t parsed_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-ctime-ns"), &parsed_ns) &&
          parsed_ns < 1000000000ULL) {
        ct_ns = static_cast<long>(parsed_ns);
      }
      it.posix_ctime = timespec{static_cast<time_t>(parsed_posix), ct_ns};
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-rdev"), &parsed_posix)) {
      it.has_posix_rdev = true;
      it.posix_rdev = parsed_posix;
    }
    std::string_view sym_flag = resp.header("x-amz-meta-ossfs-symlink");
    std::string_view sym_target =
        resp.header("x-amz-meta-ossfs-symlink-target");
    if (sym_flag == "1" || !sym_target.empty() ||
        (it.has_posix_mode && S_ISLNK(it.posix_mode))) {
      it.is_symlink = true;
      if (!sym_target.empty()) {
        it.symlink_target =
            s3_url_decode(sym_target, /*plus_as_space=*/false);
        if (it.size == 0) it.size = it.symlink_target.size();
      }
    }
    std::string_view sc = resp.header("x-amz-storage-class");
    if (!sc.empty()) {
      it.storage_class.assign(sc.data(), sc.size());
    }
    std::string_view acl_acc_b64 = resp.header("x-amz-meta-ossfs-acl-access");
    if (!acl_acc_b64.empty()) {
      std::string raw_acl;
      if (PosixAclHelper::base64_decode(acl_acc_b64, &raw_acl) &&
          !raw_acl.empty()) {
        it.user_xattrs["system.posix_acl_access"] = std::move(raw_acl);
      }
    }
    std::string_view acl_def_b64 = resp.header("x-amz-meta-ossfs-acl-default");
    if (!acl_def_b64.empty()) {
      std::string raw_acl;
      if (PosixAclHelper::base64_decode(acl_def_b64, &raw_acl) &&
          !raw_acl.empty()) {
        it.user_xattrs["system.posix_acl_default"] = std::move(raw_acl);
      }
    }
    return it;
  }

  int probe_folder(const std::string &norm_id, const std::string &parent_id,
                   const std::string &name, const std::string &dir_prefix,
                   DriveItem *out) {
    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                    {{"list-type", "2"},
                     {"prefix", dir_prefix},
                     {"max-keys", "1"},
                     {"encoding-type", "url"}},
                    {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("GET", dir_prefix, resp);

    S3ListV2Result parsed;
    if (!s3_parse_list_v2_xml(resp.body, &parsed)) return -EIO;
    if (parsed.objects.empty() && parsed.common_prefixes.empty()) {
      return -ENOENT;
    }
    DriveItem d;
    d.id = norm_id;
    d.parent_id = parent_id;
    d.name = name;
    d.is_dir = true;
    d.size = 0;
    if (!parsed.objects.empty() && parsed.objects[0].mtime.tv_sec > 0) {
      d.mtime = parsed.objects[0].mtime;
    } else {
      d.mtime = timespec{time(nullptr), 0};
    }
    d.btime = d.mtime;
    *out = std::move(d);
    return 0;
  }

  std::string next_upload_token() {
    uint64_t seq = provider_shared_
                       ? (provider_shared_->s3_upload_token_seq.fetch_add(
                              1, std::memory_order_relaxed) +
                          1)
                       : (local_token_seq_.fetch_add(
                              1, std::memory_order_relaxed) +
                          1);
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    return "ossfs2-" + std::to_string(::getpid()) + "-" + std::to_string(ns) +
           "-" + std::to_string(seq);
  }

  static std::vector<EarlyHttpPropertiesCache::HeaderPair>
  extract_preserved_pairs(const std::vector<HttpHeader> &hdrs) {
    std::vector<EarlyHttpPropertiesCache::HeaderPair> out;
    for (const auto &h : hdrs) {
      std::string low = to_lower_ascii(h.name);
      if (low == "content-type" || low == "cache-control" ||
          low == "content-disposition" || low == "content-encoding" ||
          low == "content-language" || low == "expires" ||
          low == "x-amz-storage-class" ||
          low == "x-amz-website-redirect-location") {
        if (!h.value.empty()) out.emplace_back(h.name, h.value);
      } else if (low.compare(0, 11, "x-amz-meta-") == 0) {
        if (low == "x-amz-meta-ossfs-upload-token") {
          continue;
        }
        out.emplace_back(h.name, h.value);
      }
    }
    return out;
  }

  // P23 (P0-5): Fail-closed preserved HTTP header fetcher backed by
  // TruncateRewriteContext (9 HTTP properties + user metadata). Returns 0 with
  // empty `*out` ONLY when remote confirms HTTP 404; propagates transient
  // 5xx/429/403/network errors so callers NEVER wipe existing xattrs/POSIX meta!
  int fetch_preserved_http_headers(
      const std::string &key, const CancelTokenPtr &cancel_token,
      std::vector<HttpHeader> *out, std::string_view expected_etag = {},
      bool keep_mtime = false) {
    if (!out) return -EINVAL;
    out->clear();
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
    std::vector<EarlyHttpPropertiesCache::HeaderPair> cached;
    if (early_http_props_.get(key, expected_etag, &cached)) {
      materialize_from_pairs(cached);
      return 0;
    }
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, cancel_token, &resp);
    if (r < 0) return r;
    if (resp.status == 404) return 0;
    if (!resp.ok()) {
      return map_s3_error("HEAD", key, resp);
    }
    auto pairs = extract_preserved_pairs(resp.headers);
    early_http_props_.put(key, strip_etag_quotes(resp.header("ETag")), pairs);
    materialize_from_pairs(pairs);
    return 0;
  }

  bool verify_ambiguous_complete(const std::string &key, uint64_t expected_size,
                                 const std::string &upload_token,
                                 const std::vector<std::string> &part_etags,
                                 const CancelTokenPtr &cancel_token,
                                 std::string *final_etag_out,
                                 const std::string &previous_etag = {}) {
    SdkStageGuard stage(SdkRequestStage::kUploadVerifyComplete);
    HttpResponse head_resp;
    int hr = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                     nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                     /*allow_unsigned=*/false, cancel_token, &head_resp);
    if (hr < 0 || !head_resp.ok()) return false;
    // P28 (P2-5) + P37-4: Reject directory markers, symlinks, hardlink aliases,
    // and special files if a concurrent writer replaced the key with a
    // non-regular object.
    const std::string_view ctype = head_resp.header("Content-Type");
    if (ascii_equals_ignore_case(ctype, "application/x-directory") ||
        ascii_equals_ignore_case(ctype, "application/x-symlink") ||
        ascii_equals_ignore_case(ctype, "application/x-fifo") ||
        ascii_equals_ignore_case(ctype, "application/x-chardev") ||
        ascii_equals_ignore_case(ctype, "application/x-blockdev") ||
        ascii_equals_ignore_case(ctype, "application/x-socket") ||
        head_resp.header("x-amz-meta-ossfs-symlink") == "1" ||
        head_resp.header(HardlinkRegistry::kHdrRole) == "alias") {
      return false;
    }
    {
      const std::string_view mode_sv =
          head_resp.header("x-amz-meta-ossfs-mode");
      uint64_t parsed_mode = 0;
      if (!mode_sv.empty() && parse_u64_sv(mode_sv, &parsed_mode)) {
        const uint64_t ftype = parsed_mode & S_IFMT;
        if (ftype != 0 && ftype != S_IFREG) return false;
      }
    }
    std::string_view cl_sv, etag_sv, remote_token;
    if (!head_resp.singleton_header("Content-Length", &cl_sv) ||
        !head_resp.singleton_header("ETag", &etag_sv) ||
        !head_resp.singleton_header("x-amz-meta-ossfs-upload-token",
                                    &remote_token)) {
      return false;
    }
    uint64_t remote_size = 0;
    if (!parse_u64_sv(cl_sv, &remote_size) || remote_size != expected_size) {
      return false;
    }
    const std::string remote_etag = strip_etag_quotes(etag_sv);
    if (!previous_etag.empty() && remote_etag == previous_etag) {
      return false;
    }
    const bool token_match =
        !upload_token.empty() && remote_token == upload_token;
    const std::string expected_mp_etag = s3_compute_multipart_etag(part_etags);
    const bool etag_match =
        !expected_mp_etag.empty() && remote_etag == expected_mp_etag;
    // P37-4: When an upload_token was stamped onto CreateMultipartUpload,
    // REQUIRE an exact token match — NEVER allow an identical-content ETag to
    // override a conflicting or absent upload token!
    if (!upload_token.empty()) {
      if (!token_match) return false;
    } else {
      if (!etag_match) return false;
    }

    if (final_etag_out) *final_etag_out = remote_etag;
    if (provider_shared_) {
      provider_shared_->s3_ambiguous_complete_verified.fetch_add(
          1, std::memory_order_relaxed);
    }
    LOG_WARN(
        "s3: verified ambiguous CompleteMultipartUpload via HEAD for ` "
        "(size=`, etag=`, match=`)",
        key, remote_size, remote_etag, token_match ? "upload-token" : "etag");
    return true;
  }

  int upload_object(const std::string &item_id, const std::string &parent_id,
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

  struct PartChecksumInfo {
    std::string b64;
    uint32_t crc32c = 0;
    uint64_t crc64nvme = 0;
    uint64_t len = 0;
  };

  // P34-1 (TosFuse 2c2a3ba0f): Single-pass digest computation for BOTH S3
  // checksum AND SigV4 payload SHA-256 (eliminating redundant disk pre-reads),
  // using zero-copy `raw_iov()` directly when the UploadSource is in RAM.
  static int compute_payload_digests(S3ChecksumMode mode, bool need_sha256,
                                     const std::string &inline_body,
                                     UploadSource *src, uint64_t offset,
                                     uint64_t len, PartChecksumInfo *out,
                                     std::string *sha256_out) {
    if (out) *out = PartChecksumInfo{};
    if (sha256_out) sha256_out->clear();
    const bool need_csum = (mode != S3ChecksumMode::kNone && out != nullptr);
    const bool do_sha = (need_sha256 && sha256_out != nullptr);
    if (!need_csum && !do_sha) return 0;

    S3IncrementalChecksum hasher(mode);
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
                                     bool require_echo = false) {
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

  int upload_single_put(const std::string &item_id,
                        const std::string &parent_id, std::string_view name,
                        const std::string &key, UploadSource *src,
                        uint64_t total, DriveItem *out,
                        const CancelTokenPtr &cancel_token,
                        const std::vector<HttpHeader> &preserved_hdrs = {}) {
    SdkStageGuard stage(SdkRequestStage::kUploadPart);
    const time_t now = time(nullptr);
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

    // If MSG_ZEROCOPY TX is enabled on a memory-backed UploadSource (no raw_fd)
    // within [256 KiB, 64 MiB], materialize into inline_body so
    // PhotonHttpTransport engages SO_ZEROCOPY / MSG_ZEROCOPY TX.
    std::string inline_buf;
    UploadSource *use_src = src;
    uint64_t use_size = total;
    if (cfg_.enable_net_zerocopy_tx && src != nullptr && src->raw_fd() < 0 &&
        total >= kZeroCopyMsgTxMinBytes && total <= kZeroCopyMsgTxMaxBytes) {
      inline_buf.resize(static_cast<size_t>(total));
      ssize_t rd = src->pread(&inline_buf[0], static_cast<size_t>(total), 0);
      if (rd != static_cast<ssize_t>(total)) {
        return rd < 0 ? static_cast<int>(rd) : -EIO;
      }
      use_src = nullptr;
      use_size = 0;
    }

    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool need_signed_sha =
        !cfg_.s3_unsigned_payload && ((use_src != nullptr && use_size > 0) ||
                                      !inline_buf.empty());
    PartChecksumInfo csum_info;
    std::string precomputed_sha;
    if (csum_mode != S3ChecksumMode::kNone || need_signed_sha) {
      int cr = compute_payload_digests(csum_mode, need_signed_sha, inline_buf,
                                       use_src, 0, use_size, &csum_info,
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
                    inline_buf, use_src, 0, use_size, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/true, cancel_token,
                    &resp, 0, 0,
                    precomputed_sha.empty() ? nullptr : &precomputed_sha);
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
    std::string_view put_etag_sv;
    if (!resp.singleton_header("ETag", &put_etag_sv)) {
      LOG_ERROR("s3 PUT duplicate ETag header for `", key);
      return -EIO;
    }
    std::string put_etag = strip_etag_quotes(put_etag_sv);
    early_http_props_.put(key, put_etag, extract_preserved_pairs(hdrs));
    if (out) {
      *out = build_uploaded_item(item_id, parent_id, name, total, put_etag, now);
    }
    return 0;
  }

  int initiate_multipart(const std::string &key, std::string_view name,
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
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                    {{"uploads", ""}}, hdrs, {}, nullptr, 0, 0, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/false,
                    cancel_token, &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("POST", key, resp);
    std::string uid = s3_extract_xml_tag(resp.body, "UploadId");
    if (uid.empty()) {
      LOG_ERROR("s3: InitiateMultipartUpload missing <UploadId> for `", key);
      return -EIO;
    }
    *upload_id_out = std::move(uid);
    // P33-1 (TosFuse 58c97957e / 75ddc33b0): Stage multipart HTTP headers by
    // upload_id only — never publish into confirmed cache until CompleteUpload
    // commits a non-empty final ETag.
    early_http_props_.put_pending(*upload_id_out, key,
                                  extract_preserved_pairs(hdrs));
    return 0;
  }

  int upload_multipart_part(const std::string &key,
                            const std::string &upload_id, uint32_t part_num,
                            const std::string &inline_body, UploadSource *src,
                            uint64_t offset, uint64_t len,
                            const CancelTokenPtr &cancel_token,
                            std::string *etag_out,
                            PartChecksumInfo *csum_out = nullptr) {
    SdkStageGuard stage(SdkRequestStage::kUploadPart);
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool need_signed_sha =
        !cfg_.s3_unsigned_payload &&
        ((src != nullptr && len > 0) || !inline_body.empty());
    std::vector<HttpHeader> hdrs;
    PartChecksumInfo csum_info;
    std::string precomputed_sha;
    if (csum_mode != S3ChecksumMode::kNone || need_signed_sha) {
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
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false,
                    {{"partNumber", std::to_string(part_num)},
                     {"uploadId", upload_id}},
                    hdrs, inline_body, src, offset, len, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/true, cancel_token,
                    &resp, 0, 0,
                    precomputed_sha.empty() ? nullptr : &precomputed_sha);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("PUT", key, resp);
    if (!verify_echoed_checksum(csum_mode, resp, csum_info.b64, "UploadPart",
                                key)) {
      return -EIO;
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

  int complete_multipart(const std::string &key, const std::string &upload_id,
                         const std::vector<std::string> &part_etags,
                         const CancelTokenPtr &cancel_token,
                         std::string *final_etag_out,
                         const std::vector<PartChecksumInfo> *part_csums = nullptr) {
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

    // P17 (P0-2): CompleteMultipartUpload is non-idempotent. Issue a single
    // attempt (allow_retry=false) so timeouts/connection drops immediately
    // enter verify_ambiguous_complete() HEAD reconciliation instead of blind
    // retrying into a false 404 NoSuchUpload.
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                    {{"uploadId", upload_id}}, hdrs, xml, nullptr, 0, 0,
                    nullptr, /*allow_retry=*/false, /*allow_unsigned=*/false,
                    cancel_token, &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("POST", key, resp);
    // S3 CompleteMultipartUpload may return HTTP 200 with an <Error> body.
    std::string err_code = s3_extract_error_code(resp.body);
    if (!err_code.empty()) {
      LOG_ERROR("s3: CompleteMultipartUpload 200-Error ` for `", err_code, key);
      return map_s3_error_code(err_code, 500);
    }
    if (!combined_b64.empty()) {
      std::string xml_csum =
          s3_extract_xml_tag(resp.body, s3_checksum_xml_tag(csum_mode));
      if (!xml_csum.empty() && xml_csum != combined_b64) {
        LOG_ERROR("s3 CompleteMultipartUpload checksum mismatch for `: sent=` xml=`",
                  key, combined_b64, xml_csum);
        return -EIO;
      }
      if (!verify_echoed_checksum(csum_mode, resp, combined_b64,
                                  "CompleteMultipartUpload", key)) {
        return -EIO;
      }
    }
    std::string_view hdr_etag_sv;
    if (!resp.singleton_header("ETag", &hdr_etag_sv)) {
      LOG_ERROR("s3: CompleteMultipartUpload duplicate ETag header for `", key);
      return -EIO;
    }
    const std::string xml_et =
        strip_etag_quotes(s3_extract_xml_tag(resp.body, "ETag"));
    const std::string hdr_et = strip_etag_quotes(hdr_etag_sv);
    if (!xml_et.empty() && !hdr_et.empty() && xml_et != hdr_et) {
      LOG_ERROR("s3: CompleteMultipartUpload XML/HTTP ETag conflict for `: ` vs `",
                key, xml_et, hdr_et);
      return -EIO;
    }
    std::string et = !xml_et.empty() ? xml_et : hdr_et;
    early_http_props_.confirm_upload(upload_id, key, et);
    if (final_etag_out) {
      *final_etag_out = std::move(et);
    }
    return 0;
  }

  void abort_multipart(const std::string &key, const std::string &upload_id) {
    if (upload_id.empty()) return;
    early_http_props_.abort_upload(upload_id, key);
    SdkStageGuard stage(SdkRequestStage::kUploadAbort);
    HttpResponse resp;
    (void)send_s3(HttpMethod::kDelete, key, /*bucket_only=*/false,
                  {{"uploadId", upload_id}}, {}, {}, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/false, /*allow_unsigned=*/false, nullptr,
                  &resp);
  }

  int upload_multipart(const std::string &item_id, const std::string &parent_id,
                       std::string_view name, const std::string &key,
                       UploadSource *src, uint64_t total, DriveItem *out,
                       UploadSessionState *state,
                       const std::vector<HttpHeader> &preserved_hdrs = {}) {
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

      std::string inline_buf;
      UploadSource *use_src = src;
      uint64_t use_off = off;
      uint64_t use_len = len;
      if (cfg_.enable_net_zerocopy_tx && src != nullptr && src->raw_fd() < 0 &&
          len >= kZeroCopyMsgTxMinBytes && len <= kZeroCopyMsgTxMaxBytes) {
        inline_buf.resize(static_cast<size_t>(len));
        ssize_t rd = src->pread(&inline_buf[0], static_cast<size_t>(len), off);
        if (rd != static_cast<ssize_t>(len)) {
          return rd < 0 ? static_cast<int>(rd) : -EIO;
        }
        use_src = nullptr;
        use_off = 0;
        use_len = 0;
      }

      std::string etag;
      PartChecksumInfo pcsum;
      int pr = upload_multipart_part(key, upload_id,
                                     static_cast<uint32_t>(idx + 1), inline_buf,
                                     use_src, use_off, use_len, cancel, &etag,
                                     &pcsum);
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
    if (r < 0 && cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      if (verify_ambiguous_complete(key, total, upload_token, part_etags,
                                    cancel, &final_etag)) {
        early_http_props_.confirm_upload(upload_id, key, final_etag);
        r = 0;
      }
    }
    if (r < 0) {
      abort_multipart(key, upload_id);
      return r;
    }
    if (out) {
      *out =
          build_uploaded_item(item_id, parent_id, name, total, final_etag, now);
    }
    return 0;
  }

  DriveItem build_uploaded_item(const std::string &item_id,
                                const std::string &parent_id,
                                std::string_view name, uint64_t total,
                                const std::string &unquoted_etag,
                                time_t now) const {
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
    return it;
  }

  int upload_part_copy_range(const std::string &src_key,
                             const std::string &dst_key,
                             const std::string &upload_id, uint32_t part_num,
                             uint64_t range_start, uint64_t range_end_inclusive,
                             const CancelTokenPtr &cancel,
                             std::string *etag_out,
                             std::string_view src_etag = {},
                             PartChecksumInfo *csum_out = nullptr) {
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
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false,
                    {{"partNumber", std::to_string(part_num)},
                     {"uploadId", upload_id}},
                    hdrs, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, cancel, &resp);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("PUT", dst_key, resp);
    std::string err_code = s3_extract_error_code(resp.body);
    if (!err_code.empty()) {
      return map_s3_error_code(err_code, 500);
    }
    std::string et = strip_etag_quotes(s3_extract_xml_tag(resp.body, "ETag"));
    if (et.empty()) et = strip_etag_quotes(resp.header("ETag"));
    if (et.empty()) return -EIO;
    if (etag_out) *etag_out = std::move(et);
    if (csum_out) {
      *csum_out = PartChecksumInfo{};
      csum_out->len = range_end_inclusive - range_start + 1ULL;
      const S3ChecksumMode csum_mode =
          parse_s3_checksum_mode(cfg_.s3_checksum_mode);
      if (csum_mode != S3ChecksumMode::kNone) {
        std::string b64 =
            s3_extract_xml_tag(resp.body, s3_checksum_xml_tag(csum_mode));
        if (b64.empty()) {
          std::string_view hdr_v =
              resp.header(s3_checksum_header_name(csum_mode));
          b64.assign(hdr_v.data(), hdr_v.size());
        }
        if (!b64.empty()) {
          bool decoded_ok = true;
          if (csum_mode == S3ChecksumMode::kCrc32c) {
            decoded_ok = crc32c_from_base64(b64, &csum_out->crc32c);
          } else if (csum_mode == S3ChecksumMode::kCrc64Nvme) {
            decoded_ok = crc64nvme_from_base64(b64, &csum_out->crc64nvme);
          }
          if (decoded_ok) {
            csum_out->b64 = b64;
          } else {
            csum_out->b64.clear();
            csum_out->crc32c = 0;
            csum_out->crc64nvme = 0;
          }
        }
      }
    }
    if (provider_shared_) {
      provider_shared_->s3_multipart_part_copies.fetch_add(
          1, std::memory_order_relaxed);
    }
    return 0;
  }

  int copy_key_multipart(
      const std::string &src_key, const std::string &dst_key,
      uint64_t total_size, std::string_view dst_name, std::string *etag_out,
      struct timespec *mtime_out,
      const std::vector<HttpHeader> *override_preserved = nullptr,
      std::string_view src_etag = {}) {
    if (total_size == 0) {
      return copy_single_key(src_key, dst_key, override_preserved != nullptr,
                             override_preserved ? *override_preserved
                                                : std::vector<HttpHeader>{},
                             etag_out, mtime_out, src_etag);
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
                         /*allow_unsigned=*/false, nullptr, &hresp);
        if (hr < 0) return hr;
        if (!hresp.ok()) return map_s3_error("HEAD", src_key, hresp);
        std::string cur_et = strip_etag_quotes(hresp.header("ETag"));
        if (!cur_et.empty() && cur_et != src_etag) return -ESTALE;
      }
    } else if (cfg_.s3_preserve_http_meta_on_replace) {
      int phr = fetch_preserved_http_headers(src_key, nullptr, &preserved,
                                             src_etag);
      if (phr < 0) return phr;
    }
    int r = initiate_multipart(dst_key, dst_name, time(nullptr), token,
                               preserved, nullptr, &upload_id);
    if (r < 0) return r;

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
        return err;
      }
    }

    bool all_have_csum = !part_csums.empty();
    for (const auto &pc : part_csums) {
      if (pc.b64.empty()) {
        all_have_csum = false;
        break;
      }
    }
    std::string final_etag;
    r = complete_multipart(dst_key, upload_id, part_etags, nullptr, &final_etag,
                           all_have_csum ? &part_csums : nullptr);
    if (r < 0 && cfg_.s3_verify_ambiguous_complete &&
        is_ambiguous_complete_error(r)) {
      if (verify_ambiguous_complete(dst_key, total_size, token, part_etags,
                                    nullptr, &final_etag)) {
        early_http_props_.confirm_upload(upload_id, dst_key, final_etag);
        r = 0;
      }
    }
    if (r < 0) {
      abort_multipart(dst_key, upload_id);
      return r;
    }
    if (etag_out) *etag_out = std::move(final_etag);
    if (mtime_out) *mtime_out = timespec{time(nullptr), 0};
    return 0;
  }

  // ICloudDriveApi low-level S3 MPU + UploadPartCopy hooks (P3-3).
  bool supports_multipart_copy() const override {
    return true;
  }

  int s3_init_multipart(const std::string &path, std::string *upload_id_out,
                        std::string *key_out,
                        std::string *upload_token_out) override {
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

  int s3_upload_part_source(const std::string &key,
                            const std::string &upload_id, uint32_t part_num,
                            UploadSource *src, uint64_t offset, uint64_t len,
                            std::string *etag_out) override {
    if (!src || len == 0) return -EINVAL;
    PartChecksumInfo pcsum;
    int r = upload_multipart_part(key, upload_id, part_num, {}, src, offset,
                                  len, nullptr, etag_out, &pcsum);
    if (r == 0 && !pcsum.b64.empty()) {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_[upload_id][part_num] = std::move(pcsum);
    }
    return r;
  }

  int s3_upload_part_copy(
      const std::string &src_key, const std::string &dst_key,
      const std::string &upload_id, uint32_t part_num, uint64_t range_start,
      uint64_t range_end_inclusive, std::string *etag_out,
      const std::string &copy_source_if_match = {}) override {
    PartChecksumInfo pcsum;
    int r = upload_part_copy_range(src_key, dst_key, upload_id, part_num,
                                   range_start, range_end_inclusive, nullptr,
                                   etag_out, copy_source_if_match, &pcsum);
    if (r == 0 && !pcsum.b64.empty()) {
      std::lock_guard<std::mutex> lk(mpu_csum_mu_);
      mpu_part_csums_[upload_id][part_num] = std::move(pcsum);
    }
    return r;
  }

  int s3_complete_multipart(const std::string &key,
                            const std::string &upload_id,
                            const std::string &upload_token,
                            uint64_t total_size,
                            const std::vector<std::string> &part_etags,
                            std::string *final_etag_out) override {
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
          if (pit == it->second.end() || pit->second.b64.empty()) {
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
      if (verify_ambiguous_complete(key, total_size, upload_token, part_etags,
                                    nullptr, &et)) {
        early_http_props_.confirm_upload(upload_id, key, et);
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
                      bool if_none_match = false) {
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
      hdrs.push_back({"If-None-Match", "*"});
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false, {}, hdrs,
                    {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412 && if_none_match) {
        // P29 (NEW-P0-12): When BOTH x-amz-copy-source-if-match and
        // If-None-Match:* were sent, verify whether dst actually exists before
        // returning -EEXIST (otherwise 412 came from source ETag mismatch!).
        if (!src_etag.empty() && src_etag.compare(0, 6, "local:") != 0) {
          HttpResponse probe_dst;
          int pr = send_s3(HttpMethod::kHead, dst_key, /*bucket_only=*/false,
                           {}, {}, {}, nullptr, 0, 0, nullptr,
                           /*allow_retry=*/false, /*allow_unsigned=*/false,
                           nullptr, &probe_dst);
          if (pr == 0 && probe_dst.status == 404) {
            return -ESTALE;
          }
        }
        return -EEXIST;
      }
      return map_s3_error("PUT", dst_key, resp);
    }

    std::string err_code = s3_extract_error_code(resp.body);
    if (!err_code.empty()) {
      return map_s3_error_code(err_code, 500);
    }
    std::string_view hdr_etag_sv;
    if (!resp.singleton_header("ETag", &hdr_etag_sv)) {
      return -EIO;
    }
    const std::string xml_et =
        strip_etag_quotes(s3_extract_xml_tag(resp.body, "ETag"));
    const std::string hdr_et = strip_etag_quotes(hdr_etag_sv);
    if (!xml_et.empty() && !hdr_et.empty() && xml_et != hdr_et) {
      return -EIO;
    }
    if (etag_out) {
      *etag_out = !xml_et.empty() ? xml_et : hdr_et;
    }
    early_http_props_.invalidate(dst_key);
    if (mtime_out) {
      std::string lm = s3_extract_xml_tag(resp.body, "LastModified");
      if (!lm.empty()) (void)parse_rfc3339(lm, mtime_out);
    }
    return 0;
  }

  int delete_single_key(const std::string &key) {
    SdkStageGuard stage(SdkRequestStage::kRemoteDelete);
    HttpResponse resp;
    // P37-16: Bound DELETE total time (including retries) by
    // kDefaultDeleteDeadlineCapUs so unreachable backends never stall unlink.
    int r = send_s3(HttpMethod::kDelete, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp,
                    /*timeout_override_us=*/kDefaultDeleteDeadlineCapUs);
    if (r < 0) return r;
    if (resp.ok() || resp.status == 404) {
      early_http_props_.invalidate(key);
      return 0;
    }
    return map_s3_error("DELETE", key, resp);
  }

  int delete_keys_batch(const std::vector<std::string> &keys) {
    for (const auto &k : keys) {
      early_http_props_.invalidate(k);
    }
    size_t pos = 0;
    while (pos < keys.size()) {
      size_t end = std::min(keys.size(), pos + kS3DeleteBatchMax);
      std::string xml = "<Delete><Quiet>true</Quiet>";
      for (size_t i = pos; i < end; i++) {
        xml += "<Object><Key>";
        xml += s3_xml_escape(keys[i]);
        xml += "</Key></Object>";
      }
      xml += "</Delete>";

      std::vector<HttpHeader> hdrs = {
          {"Content-Type", "application/xml"},
          {"Content-MD5", s3_md5_base64(xml)},
      };
      HttpResponse resp;
      int r = send_s3(HttpMethod::kPost, "", /*bucket_only=*/true,
                      {{"delete", ""}}, hdrs, xml, nullptr, 0, 0, nullptr,
                      /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                      &resp);
      if (r < 0) return r;
      if (!resp.ok()) return map_s3_error("POST", "?delete", resp);

      std::vector<S3DeleteError> errs;
      s3_parse_delete_errors_xml(resp.body, &errs);
      for (const auto &e : errs) {
        if (e.code == "NoSuchKey") continue;
        LOG_ERROR("s3 delete_batch failed for key `: ` (`)", e.key, e.code,
                  e.message);
        return map_s3_error_code(e.code, 500);
      }
      pos = end;
    }
    return 0;
  }

  int list_all_objects_under_prefix(const std::string &prefix,
                                    std::vector<S3ListObjectEntry> *objs_out) {
    objs_out->clear();
    std::string token;
    std::unordered_set<std::string> seen_tokens;
    while (true) {
      std::vector<std::pair<std::string, std::string>> query = {
          {"list-type", "2"},
          {"encoding-type", "url"},
          {"max-keys", "1000"},
          {"prefix", prefix},
      };
      if (!token.empty()) {
        query.emplace_back("continuation-token", token);
      }
      HttpResponse resp;
      int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true, query, {}, {},
                      nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                      /*allow_unsigned=*/false, nullptr, &resp);
      if (r < 0) return r;
      if (!resp.ok()) return map_s3_error("GET", prefix, resp);

      S3ListV2Result parsed;
      if (!s3_parse_list_v2_xml(resp.body, &parsed)) return -EIO;
      for (auto &obj : parsed.objects) {
        objs_out->push_back(std::move(obj));
      }
      if (!parsed.is_truncated || parsed.next_continuation_token.empty()) {
        break;
      }
      // P29 (NEW-P0-9): Detect stalled/cyclic S3 pagination token to prevent
      // infinite RPC loop and unbounded memory exhaustion (OOM).
      if (!seen_tokens.insert(parsed.next_continuation_token).second) {
        LOG_ERROR("s3 list_all_objects_under_prefix detected cyclic "
                  "continuation-token '`' under prefix '`'",
                  parsed.next_continuation_token, prefix);
        return -EIO;
      }
      token = std::move(parsed.next_continuation_token);
    }
    return 0;
  }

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

  int map_s3_error_code(std::string_view code, int http_status) const {
    if (code == "NoSuchKey" || code == "NoSuchBucket" || code == "NotFound" ||
        code == "NoSuchUpload") {
      return -ENOENT;
    }
    if (code == "AccessDenied" || code == "InvalidAccessKeyId" ||
        code == "SignatureDoesNotMatch" || code == "AccountProblem" ||
        code == "ExpiredToken") {
      return -EACCES;
    }
    if (code == "EntityTooLarge") return -EFBIG;
    if (code == "PreconditionFailed" || code == "MismatchObject" ||
        code == "ConditionalRequestConflict") {
      return -ESTALE;
    }
    if (code == "SlowDown" || code == "ServiceUnavailable" ||
        code == "Throttling" || code == "UpdateConflict") {
      return -EAGAIN;
    }
    if (code == "InvalidArgument" || code == "InvalidPart" ||
        code == "EntityTooSmall" || code == "MalformedXML") {
      return -EINVAL;
    }
    return http_status_to_errno(http_status);
  }

  int map_s3_error(const char *verb, std::string_view key,
                   const HttpResponse &resp) const {
    std::string code = s3_extract_error_code(resp.body);
    std::string raw_msg = s3_extract_xml_tag(resp.body, "Message");
    std::string safe_msg = diagnostic_log::sanitize(raw_msg, 256);
    // P18 (P1-10): Extract x-amz-request-id / x-amz-id-2 (plus OSS/TOS/XML
    // fallbacks) for structured logging & RemoteFastFail diagnostics.
    std::string_view req_id_sv = resp.header("x-amz-request-id");
    if (req_id_sv.empty()) req_id_sv = resp.header("x-oss-request-id");
    if (req_id_sv.empty()) req_id_sv = resp.header("x-tos-request-id");
    std::string req_id =
        req_id_sv.empty() ? s3_extract_xml_tag(resp.body, "RequestId")
                          : std::string(req_id_sv);
    std::string_view host_id_sv = resp.header("x-amz-id-2");
    std::string host_id =
        host_id_sv.empty() ? s3_extract_xml_tag(resp.body, "HostId")
                           : std::string(host_id_sv);
    int err = (resp.status == 431) ? -E2BIG
                                   : map_s3_error_code(code, resp.status);
    if (!req_id.empty() || !host_id.empty() || !code.empty()) {
      fast_fail().record_request_diagnostics(req_id, host_id, code);
    }
    if (err != -ENOENT) {
      LOG_WARN(
          "s3 ` `/` failed: HTTP ` code='`' req_id='`' host_id='`' msg='`' (errno=`)",
          verb, cfg_.s3_bucket, key, resp.status, code, req_id, host_id,
          safe_msg, -err);
    }
    return err;
  }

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
  std::string cached_date_stamp_;
  uint64_t cached_cred_hash_ = 0;
  uint8_t cached_signing_key_[32] = {};
  bool cached_key_valid_ = false;
  uint64_t multipart_copy_threshold_ = kS3MaxSinglePutBytes;
  std::shared_ptr<HazardCredentialStore> creds_;
  std::mutex cred_refresh_mu_;
  std::atomic<time_t> next_cred_refresh_at_{0};
  EarlyHttpPropertiesCache early_http_props_;
  std::shared_ptr<S3SseManager> sse_mgr_;
  std::atomic<int> versioning_check_result_{0};
  std::atomic<bool> root_probed_once_{false};
  int init_cred_error_ = 0;
  std::string init_cred_error_msg_;
};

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
          // P34-1 (TosFuse 2c2a3ba0f): Stream deferred_parts_ + buf_ via
          // zero-copy IovecUploadSource instead of concatenating into a giant
          // single_body copy!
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
          HttpResponse resp;
          std::vector<HttpHeader> hdrs = preserved_hdrs_;
          if (!has_header_ci(hdrs, "Content-Type")) {
            hdrs.push_back({"Content-Type", infer_mime_type(name_)});
          }
          if (!has_header_ci(hdrs, "x-amz-meta-btime")) {
            hdrs.push_back({"x-amz-meta-btime", std::to_string(started_at_)});
          }
          const S3ChecksumMode csum_mode =
              parse_s3_checksum_mode(api_->cfg_.s3_checksum_mode);
          const bool need_signed_sha =
              !api_->cfg_.s3_unsigned_payload && total_buffered > 0;
          S3Api::PartChecksumInfo csum_info;
          std::string precomputed_sha;
          if (csum_mode != S3ChecksumMode::kNone || need_signed_sha) {
            int cr = S3Api::compute_payload_digests(
                csum_mode, need_signed_sha, {}, &seg_src, 0, total_buffered,
                &csum_info, &precomputed_sha);
            if (cr < 0) return cr;
            if (csum_mode != S3ChecksumMode::kNone) {
              hdrs.push_back({"x-amz-checksum-algorithm",
                              s3_checksum_algorithm_header_value(csum_mode)});
              hdrs.push_back({s3_checksum_header_name(csum_mode), csum_info.b64});
            }
          }
          int r = api_->send_s3(
              HttpMethod::kPut, key_, /*bucket_only=*/false, {}, hdrs, {},
              total_buffered > 0 ? &seg_src : nullptr, 0, total_buffered,
              nullptr, /*allow_retry=*/true, /*allow_unsigned=*/true, nullptr,
              &resp, 0, 0,
              precomputed_sha.empty() ? nullptr : &precomputed_sha);
          deferred_parts_.clear();
          deferred_bytes_ = 0;
          buf_.clear();
          if (r < 0) return r;
          if (!resp.ok()) return api_->map_s3_error("PUT", key_, resp);
          if (!S3Api::verify_echoed_checksum(csum_mode, resp, csum_info.b64,
                                             "PUT", key_)) {
            return -EIO;
          }

          uploaded_bytes_ += total_buffered;
          finished_ = true;
          if (api_->provider_shared_ && total_buffered >= chunk_size_) {
            api_->provider_shared_->s3_deferred_single_puts.fetch_add(
                1, std::memory_order_relaxed);
          }
          if (out) {
            *out = api_->build_uploaded_item(
                item_id_, parent_id_, name_, uploaded_bytes_,
                strip_etag_quotes(resp.header("ETag")), started_at_);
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
    // starting multipart -> single-shot PUT with zero MPU RTTs.
    if (is_final && !multipart_started_ &&
        buf_.size() <= kS3MaxSinglePutBytes) {
      HttpResponse resp;
      std::vector<HttpHeader> hdrs = preserved_hdrs_;
      if (!has_header_ci(hdrs, "Content-Type")) {
        hdrs.push_back({"Content-Type", infer_mime_type(name_)});
      }
      if (!has_header_ci(hdrs, "x-amz-meta-btime")) {
        hdrs.push_back({"x-amz-meta-btime", std::to_string(started_at_)});
      }
      const S3ChecksumMode csum_mode =
          parse_s3_checksum_mode(api_->cfg_.s3_checksum_mode);
      S3Api::PartChecksumInfo csum_info;
      if (csum_mode != S3ChecksumMode::kNone) {
        int cr = S3Api::compute_payload_checksum(csum_mode, buf_, nullptr, 0, 0,
                                                 &csum_info);
        if (cr < 0) return cr;
        hdrs.push_back({"x-amz-checksum-algorithm",
                        s3_checksum_algorithm_header_value(csum_mode)});
        hdrs.push_back({s3_checksum_header_name(csum_mode), csum_info.b64});
      }
      int r = api_->send_s3(HttpMethod::kPut, key_, /*bucket_only=*/false, {},
                            hdrs, buf_, nullptr, 0, 0, nullptr,
                            /*allow_retry=*/true, /*allow_unsigned=*/true,
                            nullptr, &resp);
      if (r < 0) return r;
      if (!resp.ok()) return api_->map_s3_error("PUT", key_, resp);
      if (!S3Api::verify_echoed_checksum(csum_mode, resp, csum_info.b64, "PUT",
                                         key_)) {
        return -EIO;
      }

      uploaded_bytes_ += buf_.size();
      finished_ = true;
      if (out) {
        *out = api_->build_uploaded_item(
            item_id_, parent_id_, name_, uploaded_bytes_,
            strip_etag_quotes(resp.header("ETag")), started_at_);
      }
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
      if (api_->verify_ambiguous_complete(key_, uploaded_bytes_, upload_token_,
                                          part_etags_, nullptr, &final_etag)) {
        api_->early_http_props_.confirm_upload(upload_id_, key_, final_etag);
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
                                       started_at_);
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

}  // namespace

std::unique_ptr<ICloudDriveApi> new_s3_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<CloudProviderShared> provider_shared) {
  return std::make_unique<S3Api>(cfg, std::move(tokens), std::move(transport),
                                 std::move(provider_shared));
}

void set_s3_min_part_size_for_test(ICloudDriveApi *api, uint64_t bytes) {
  if (!api) return;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (s3) s3->set_min_part_size_for_test(bytes);
}

void set_s3_multipart_copy_threshold_for_test(ICloudDriveApi *api,
                                              uint64_t bytes) {
  if (!api) return;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (s3) s3->set_multipart_copy_threshold_for_test(bytes);
}

bool refresh_s3_credentials_for_test(ICloudDriveApi *api,
                                     std::string *err_out) {
  if (!api) return false;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (!s3) return false;
  return s3->refresh_dynamic_credentials(/*force=*/true, err_out);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

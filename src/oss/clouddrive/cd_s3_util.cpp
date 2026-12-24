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

namespace OssFileSystem {
namespace clouddrive {

namespace s3_detail {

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


}  // namespace s3_detail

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


}  // namespace clouddrive
}  // namespace OssFileSystem

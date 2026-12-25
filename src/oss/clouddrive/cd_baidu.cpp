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

// Baidu Netdisk (xpan / PCS) adapter.
//
// Protocol notes (cross-checked against Baidu Netdisk Open Platform docs and
// AList's baidu_netdisk driver):
// - Items are addressed by full remote path (e.g. "/apps/ossfs/dir/file"),
//   while file downloads also require the numeric fs_id returned by list/create.
// - Access tokens go in the `access_token` query parameter rather than an
//   Authorization header; expired/invalid tokens come back as errno -6 or 111
//   (or error_code 110/111), sometimes with HTTP 200.
// - Downloads call xpan/multimedia?method=filemetas&dlink=1, then GET dlink
//   with `&access_token=...` and `User-Agent: pan.baidu.com`. The 302 redirect
//   target is cached briefly per vCPU and fetched with Range + User-Agent.
// - Uploads use the 3-step flow: xpan/file?method=precreate (4 MiB slice MD5
//   list), d.pcs.baidu.com/rest/2.0/pcs/superfile2?method=upload (multipart
//   form-data), and xpan/file?method=create.

#include <errno.h>
#include <openssl/evp.h>
#include <photon/common/utility.h>
#include <photon/thread/thread11.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <queue>
#include <unordered_map>
#include <unordered_set>

#include "cd_api.h"
#include "cd_id_cache.h"
#include "cd_json.h"
#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr const char kBaiduUserAgent[] = "pan.baidu.com";
constexpr const char kBaiduDefaultCrackUserAgent[] =
    "netdisk;P2SP;3.0.10.22;netdisk;4.31.1;PC;PC-Windows;10.0.19045;"
    "WindowsBaiduYunGuanJia";
constexpr uint64_t kBaiduSingleRttMaxBytes = 2ULL * 1024 * 1024 * 1024;
constexpr int kMaxBaiduDiffPages = 50;
constexpr const char kEmptyMd5[] = "d41d8cd98f00b204e9800998ecf8427e";
constexpr int kDefaultPageSize = 1000;
constexpr int kMaxDownloadRedirects = 4;
constexpr size_t kMd5ReadChunk = 256 * 1024;
constexpr size_t kBaiduSliceMd5Bytes = 256 * 1024;
constexpr size_t kBaiduBatchFilemetasMax = 100;
constexpr size_t kBaiduParallelWarmupStreams = 4;
constexpr size_t kBaiduParallelWarmupMax = 12;
constexpr uint64_t kBaiduMaxSlices = 2048;
constexpr uint64_t kBaiduSliceNormal = 4ULL * 1024 * 1024;
constexpr uint64_t kBaiduSliceStep = 1ULL * 1024 * 1024;
constexpr uint64_t kBaiduSliceVip = 16ULL * 1024 * 1024;
constexpr uint64_t kBaiduSliceSvip = 32ULL * 1024 * 1024;
constexpr uint64_t kBaiduRawDlinkTtlUs = 4ULL * 3600 * 1000000ULL;
constexpr uint64_t kBaiduDefaultCdnTtlUs = 3600ULL * 1000000ULL;
constexpr uint64_t kBaiduMinCdnTtlUs = 60ULL * 1000000ULL;
constexpr uint64_t kBaiduMaxCdnTtlUs = 4ULL * 3600 * 1000000ULL;
constexpr uint64_t kVipSuccessTtlUs = 30ULL * 60 * 1000000ULL;
constexpr uint64_t kVipFailTtlUs = 60ULL * 1000000ULL;
constexpr uint64_t kBaiduMaxFileFree = 4ULL * 1024 * 1024 * 1024;
constexpr uint64_t kBaiduMaxFileVip = 10ULL * 1024 * 1024 * 1024;
constexpr uint64_t kBaiduMaxFileSvip = 20ULL * 1024 * 1024 * 1024;
constexpr int kMaxBaiduFastListPages = 200;
constexpr size_t kMaxBaiduFastListItems = 40000;

uint64_t baidu_cdn_ttl_us(std::string_view cdn_url) {
  size_t q = cdn_url.find('?');
  if (q == std::string_view::npos) return kBaiduDefaultCdnTtlUs;
  std::string_view qs = cdn_url.substr(q + 1);
  while (!qs.empty()) {
    size_t amp = qs.find('&');
    std::string_view pair =
        (amp == std::string_view::npos) ? qs : qs.substr(0, amp);
    if (pair.size() > 8 && pair.compare(0, 8, "expires=") == 0) {
      std::string_view val = pair.substr(8);
      int64_t exp_sec = 0;
      bool valid = !val.empty();
      for (char c : val) {
        if (c < '0' || c > '9') {
          valid = false;
          break;
        }
        exp_sec = exp_sec * 10 + (c - '0');
        if (exp_sec > 4102444800LL) break;
      }
      int64_t now_sec = static_cast<int64_t>(time(nullptr));
      if (valid && exp_sec > now_sec + 60) {
        uint64_t ttl_us =
            static_cast<uint64_t>(exp_sec - now_sec - 60) * 1000000ULL;
        return std::clamp<uint64_t>(ttl_us, kBaiduMinCdnTtlUs,
                                    kBaiduMaxCdnTtlUs);
      }
      break;
    }
    if (amp == std::string_view::npos) break;
    qs.remove_prefix(amp + 1);
  }
  return kBaiduDefaultCdnTtlUs;
}

std::string decode_md5_header_value(std::string_view val) {
  while (!val.empty() && (val.front() == ' ' || val.front() == '"')) {
    val.remove_prefix(1);
  }
  while (!val.empty() && (val.back() == ' ' || val.back() == '"')) {
    val.remove_suffix(1);
  }
  if (val.size() == 32 && is_hex_md5(val)) {
    std::string out(val);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
  }
  if (val.size() == 24 && val[22] == '=' && val[23] == '=') {
    // Standard Base64-encoded 16-byte Content-MD5 -> 32-char lowercase hex.
    auto b64_val = [](unsigned char c) -> int {
      if (c >= 'A' && c <= 'Z') return c - 'A';
      if (c >= 'a' && c <= 'z') return c - 'a' + 26;
      if (c >= '0' && c <= '9') return c - '0' + 52;
      if (c == '+') return 62;
      if (c == '/') return 63;
      return -1;
    };
    unsigned char raw[18] = {};
    size_t out_len = 0;
    for (size_t i = 0; i < 24; i += 4) {
      int a = b64_val(static_cast<unsigned char>(val[i]));
      int b = b64_val(static_cast<unsigned char>(val[i + 1]));
      int c = (val[i + 2] == '=') ? 0 : b64_val(static_cast<unsigned char>(val[i + 2]));
      int d = (val[i + 3] == '=') ? 0 : b64_val(static_cast<unsigned char>(val[i + 3]));
      if (a < 0 || b < 0 || c < 0 || d < 0) return {};
      uint32_t triple = (static_cast<uint32_t>(a) << 18) |
                        (static_cast<uint32_t>(b) << 12) |
                        (static_cast<uint32_t>(c) << 6) |
                        static_cast<uint32_t>(d);
      raw[out_len++] = static_cast<unsigned char>((triple >> 16) & 0xFF);
      if (val[i + 2] != '=') {
        raw[out_len++] = static_cast<unsigned char>((triple >> 8) & 0xFF);
      }
      if (val[i + 3] != '=') {
        raw[out_len++] = static_cast<unsigned char>(triple & 0xFF);
      }
    }
    if (out_len == 16) {
      static constexpr char kHex[] = "0123456789abcdef";
      std::string hex;
      hex.reserve(32);
      for (size_t i = 0; i < 16; i++) {
        hex.push_back(kHex[(raw[i] >> 4) & 0xF]);
        hex.push_back(kHex[raw[i] & 0xF]);
      }
      return hex;
    }
  }
  return {};
}

std::string extract_md5_from_headers(const HttpResponse &resp) {
  for (std::string_view hdr :
       {"X-Bs-Meta-Md5", "X-Bce-Content-Md5", "Content-MD5"}) {
    std::string_view v = resp.header(hdr);
    if (!v.empty()) {
      std::string md5 = decode_md5_header_value(v);
      if (!md5.empty()) return md5;
    }
  }
  return {};
}

std::string lower_url_host(std::string_view url) {
  size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t start = scheme + 3;
  size_t end = url.find_first_of("/?#", start);
  std::string_view auth =
      (end == std::string_view::npos) ? url.substr(start)
                                      : url.substr(start, end - start);
  size_t at = auth.rfind('@');
  if (at != std::string_view::npos) auth.remove_prefix(at + 1);
  if (!auth.empty() && auth.front() == '[') {
    size_t close = auth.find(']');
    if (close != std::string_view::npos) auth = auth.substr(1, close - 1);
  } else {
    size_t colon = auth.rfind(':');
    if (colon != std::string_view::npos) auth = auth.substr(0, colon);
  }
  std::string h(auth);
  std::transform(h.begin(), h.end(), h.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return h;
}

bool host_matches_domain(std::string_view host, std::string_view domain) {
  if (host == domain) return true;
  if (host.size() > domain.size() + 1 &&
      host[host.size() - domain.size() - 1] == '.' &&
      host.compare(host.size() - domain.size(), domain.size(), domain) == 0) {
    return true;
  }
  return false;
}

bool is_allowed_baidu_upload_url(std::string_view candidate,
                                 std::string_view configured_base) {
  bool cfg_https = configured_base.compare(0, 8, "https://") == 0;
  bool is_https = candidate.compare(0, 8, "https://") == 0;
  bool is_http = candidate.compare(0, 7, "http://") == 0;
  if (!is_https && !is_http) return false;
  if (cfg_https && !is_https) return false;
  std::string host = lower_url_host(candidate);
  if (host.empty()) return false;
  std::string cfg_host = lower_url_host(configured_base);
  if (!cfg_host.empty() && host == cfg_host) return true;
  if (host_matches_domain(host, "pcs.baidu.com") ||
      host_matches_domain(host, "baidupcs.com") ||
      host_matches_domain(host, "pan.baidu.com")) {
    return true;
  }
  // Allow loopback mock servers when configured upload_base_url uses http://.
  if (!cfg_https &&
      (host == "127.0.0.1" || host == "localhost" || host == "::1")) {
    return true;
  }
  return false;
}

class DiscardSink : public ResponseSink {
 public:
  void reset() override {}
  ssize_t write(const void * /*buf*/, size_t n) override {
    return static_cast<ssize_t>(n);
  }
};

std::string digest_to_hex(const unsigned char *digest, unsigned int dlen) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(dlen * 2);
  for (unsigned int i = 0; i < dlen; i++) {
    hex += kHex[(digest[i] >> 4) & 0xf];
    hex += kHex[digest[i] & 0xf];
  }
  return hex;
}

// Computes per-slice MD5s, full-file content-md5, and first-256 KiB slice-md5
// in a single sequential read pass over src.
int compute_baidu_upload_hashes(UploadSource *src, uint64_t slice_size,
                                std::vector<std::string> *block_md5s,
                                std::string *content_md5,
                                std::string *slice_md5) {
  block_md5s->clear();
  content_md5->clear();
  slice_md5->clear();

  const uint64_t total = src->size();
  if (total == 0) {
    block_md5s->emplace_back(kEmptyMd5);
    *content_md5 = kEmptyMd5;
    *slice_md5 = kEmptyMd5;
    return 0;
  }

  EVP_MD_CTX *full_ctx = EVP_MD_CTX_new();
  EVP_MD_CTX *head_ctx = EVP_MD_CTX_new();
  EVP_MD_CTX *blk_ctx = EVP_MD_CTX_new();
  if (!full_ctx || !head_ctx || !blk_ctx) {
    EVP_MD_CTX_free(full_ctx);
    EVP_MD_CTX_free(head_ctx);
    EVP_MD_CTX_free(blk_ctx);
    return -ENOMEM;
  }
  auto cleanup = [&]() {
    EVP_MD_CTX_free(full_ctx);
    EVP_MD_CTX_free(head_ctx);
    EVP_MD_CTX_free(blk_ctx);
  };
  if (EVP_DigestInit_ex(full_ctx, EVP_md5(), nullptr) != 1 ||
      EVP_DigestInit_ex(head_ctx, EVP_md5(), nullptr) != 1) {
    cleanup();
    return -EIO;
  }

  const uint64_t head_target = std::min<uint64_t>(kBaiduSliceMd5Bytes, total);
  std::unique_ptr<char[]> buf(
      new char[std::min<uint64_t>(total, kMd5ReadChunk)]);
  uint64_t global_pos = 0;
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;

  for (uint64_t off = 0; off < total; off += slice_size) {
    uint64_t slen = std::min<uint64_t>(slice_size, total - off);
    if (EVP_DigestInit_ex(blk_ctx, EVP_md5(), nullptr) != 1) {
      cleanup();
      return -EIO;
    }
    uint64_t done = 0;
    while (done < slen) {
      size_t step = std::min<uint64_t>(kMd5ReadChunk, slen - done);
      ssize_t r = src->pread(buf.get(), step, off + done);
      if (r != static_cast<ssize_t>(step)) {
        cleanup();
        return r < 0 ? static_cast<int>(r) : -EIO;
      }
      if (EVP_DigestUpdate(blk_ctx, buf.get(), step) != 1 ||
          EVP_DigestUpdate(full_ctx, buf.get(), step) != 1) {
        cleanup();
        return -EIO;
      }
      if (global_pos < head_target) {
        size_t head_take =
            std::min<uint64_t>(step, head_target - global_pos);
        if (EVP_DigestUpdate(head_ctx, buf.get(), head_take) != 1) {
          cleanup();
          return -EIO;
        }
      }
      done += step;
      global_pos += step;
    }
    if (EVP_DigestFinal_ex(blk_ctx, digest, &dlen) != 1) {
      cleanup();
      return -EIO;
    }
    block_md5s->push_back(digest_to_hex(digest, dlen));
  }

  if (EVP_DigestFinal_ex(full_ctx, digest, &dlen) != 1) {
    cleanup();
    return -EIO;
  }
  *content_md5 = digest_to_hex(digest, dlen);
  if (EVP_DigestFinal_ex(head_ctx, digest, &dlen) != 1) {
    cleanup();
    return -EIO;
  }
  *slice_md5 = digest_to_hex(digest, dlen);
  cleanup();
  return 0;
}

uint64_t steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Replaces or appends a query parameter on url without touching other params.
std::string upsert_query_param(std::string_view url, std::string_view key,
                               std::string_view raw_value) {
  std::string encoded = url_encode(raw_value);
  size_t q = url.find('?');
  if (q == std::string_view::npos) {
    std::string out(url);
    out += '?';
    out.append(key);
    out += '=';
    out += encoded;
    return out;
  }

  std::string base(url.substr(0, q));
  std::string_view qs = url.substr(q + 1);
  std::string out = base + "?";
  bool first = true;
  while (!qs.empty()) {
    size_t amp = qs.find('&');
    std::string_view pair =
        (amp == std::string_view::npos) ? qs : qs.substr(0, amp);
    size_t eq = pair.find('=');
    std::string_view k =
        (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    if (!pair.empty() && k != key) {
      if (!first) out += '&';
      out.append(pair);
      first = false;
    }
    if (amp == std::string_view::npos) break;
    qs.remove_prefix(amp + 1);
  }
  if (!first) out += '&';
  out.append(key);
  out += '=';
  out += encoded;
  return out;
}

// Wraps a slice of an UploadSource in a multipart/form-data frame without
// copying the slice payload into memory. Safe to re-read on retries.
class MultipartSliceSource : public UploadSource {
 public:
  MultipartSliceSource(std::string prefix, UploadSource *inner,
                       uint64_t inner_offset, uint64_t inner_size,
                       std::string suffix)
      : prefix_(std::move(prefix)),
        inner_(inner),
        inner_offset_(inner_offset),
        inner_size_(inner_size),
        suffix_(std::move(suffix)) {}

  uint64_t size() const override {
    return prefix_.size() + inner_size_ + suffix_.size();
  }

  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset + n > size()) return -EINVAL;
    char *dst = static_cast<char *>(buf);
    size_t done = 0;
    uint64_t pos = offset;

    if (pos < prefix_.size()) {
      size_t take = std::min<uint64_t>(n - done, prefix_.size() - pos);
      memcpy(dst + done, prefix_.data() + pos, take);
      done += take;
      pos += take;
    }

    uint64_t body_end = prefix_.size() + inner_size_;
    if (done < n && pos < body_end) {
      uint64_t in_off = pos - prefix_.size();
      size_t take = std::min<uint64_t>(n - done, body_end - pos);
      ssize_t r = inner_->pread(dst + done, take, inner_offset_ + in_off);
      if (r != static_cast<ssize_t>(take)) {
        return r < 0 ? r : -EIO;
      }
      done += take;
      pos += take;
    }

    if (done < n && pos >= body_end) {
      uint64_t suf_off = pos - body_end;
      size_t take = std::min<uint64_t>(n - done, suffix_.size() - suf_off);
      memcpy(dst + done, suffix_.data() + suf_off, take);
      done += take;
    }
    return static_cast<ssize_t>(done);
  }

 private:
  std::string prefix_;
  UploadSource *inner_;
  uint64_t inner_offset_;
  uint64_t inner_size_;
  std::string suffix_;
};

int baidu_errno_to_posix(int64_t err) {
  switch (err) {
    case 0:
      return 0;
    case -10:
      return -ENOSPC;
    case -6:
    case -7:
    case 110:
    case 111:
    case 20013:
    case 20016:
    case 20020:
    case 31024:
    case 31045:
    case 31064:
    case 31326:
    case 31360:
    case 31362:
    case 42213:
      return -EACCES;
    case -8:
    case 31061:
      return -EEXIST;
    case -3:
    case -9:
    case 31066:
    case 31190:
      return -ENOENT;
    case 31365:
      return -EFBIG;
    case 2:
    case 31062:
    case 31299:
    case 31364:
      return -EINVAL;
    case 12:
      return -EBUSY;
    case 6:
    case 20012:
    case 31034:
    case 31296:
      return -EAGAIN;
    default:
      return -EIO;
  }
}

bool extract_baidu_error(const JsonNode &doc, int64_t *code, std::string *msg) {
  if (!doc) return false;
  if (doc["errno"]) {
    int64_t ec = json_int(doc["errno"], 0);
    if (ec != 0) {
      *code = ec;
      *msg = json_str(doc["errmsg"]);
      return true;
    }
  }
  if (doc["error_code"]) {
    int64_t ec = json_int(doc["error_code"], 0);
    if (ec != 0) {
      *code = ec;
      *msg = json_str(doc["error_msg"]);
      return true;
    }
  }
  return false;
}

// Zero-copy depth-aware scan for top-level JSON integer fields "errno" and
// "error_code" so is_auth_error/is_rate_limited/is_retryable avoid parsing
// 0.5-2 MiB directory listing responses into full DOM trees 4-5 times (H8).
// Returns true iff a non-zero Baidu error code is found (written to *code_out).
bool fast_scan_baidu_error_code(std::string_view body, int64_t *code_out) {
  if (!code_out) return false;
  *code_out = 0;
  size_t i = 0;
  const size_t n = body.size();
  auto skip_ws = [&]() {
    while (i < n && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' ||
                     body[i] == '\n')) {
      ++i;
    }
  };
  auto skip_string = [&]() -> bool {
    if (i >= n || body[i] != '"') return false;
    ++i;
    while (i < n) {
      char c = body[i++];
      if (c == '\\') {
        if (i >= n) return false;
        ++i;
      } else if (c == '"') {
        return true;
      }
    }
    return false;
  };
  auto parse_int_val = [&](int64_t *val_out) -> bool {
    skip_ws();
    if (i >= n) return false;
    bool quoted = false;
    if (body[i] == '"') {
      quoted = true;
      ++i;
    }
    if (i >= n) return false;
    bool neg = false;
    if (body[i] == '-') {
      neg = true;
      ++i;
    }
    if (i >= n || body[i] < '0' || body[i] > '9') return false;
    uint64_t acc = 0;
    while (i < n && body[i] >= '0' && body[i] <= '9') {
      if (acc > (static_cast<uint64_t>(INT64_MAX) / 10ULL)) return false;
      acc = acc * 10ULL + static_cast<uint64_t>(body[i++] - '0');
    }
    if (quoted) {
      if (i >= n || body[i] != '"') return false;
      ++i;
    }
    *val_out = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
    return true;
  };
  auto skip_value = [&]() -> bool {
    skip_ws();
    if (i >= n) return false;
    char c = body[i];
    if (c == '"') return skip_string();
    if (c == '{' || c == '[') {
      int depth = 0;
      while (i < n) {
        char ch = body[i];
        if (ch == '"') {
          if (!skip_string()) return false;
          continue;
        }
        if (ch == '{' || ch == '[') {
          ++depth;
        } else if (ch == '}' || ch == ']') {
          if (--depth == 0) {
            ++i;
            return true;
          }
        }
        ++i;
      }
      return false;
    }
    while (i < n && body[i] != ',' && body[i] != '}' && body[i] != ']' &&
           body[i] != ' ' && body[i] != '\t' && body[i] != '\r' &&
           body[i] != '\n') {
      ++i;
    }
    return true;
  };

  skip_ws();
  if (i >= n || body[i] != '{') return false;
  ++i;

  bool saw_zero_errno = false;
  bool has_error_code_substr =
      (body.find("\"error_code\"") != std::string_view::npos);
  int64_t found_error_code = 0;

  while (i < n) {
    skip_ws();
    if (i >= n || body[i] == '}') break;
    if (body[i] == ',') {
      ++i;
      continue;
    }
    if (body[i] != '"') return false;
    size_t key_start = i + 1;
    if (!skip_string()) return false;
    size_t key_end = i - 1;
    std::string_view key = body.substr(key_start, key_end - key_start);

    skip_ws();
    if (i >= n || body[i] != ':') return false;
    ++i;

    if (key == "errno") {
      int64_t ec = 0;
      size_t save = i;
      if (parse_int_val(&ec)) {
        if (ec != 0) {
          *code_out = ec;
          return true;
        }
        saw_zero_errno = true;
        // Fast exit for normal 200 responses like {"errno":0,"list":[...2MB...]}
        if (!has_error_code_substr) return false;
      } else {
        i = save;
        if (!skip_value()) return false;
      }
    } else if (key == "error_code") {
      int64_t ec = 0;
      size_t save = i;
      if (parse_int_val(&ec)) {
        if (ec != 0) found_error_code = ec;
      } else {
        i = save;
        if (!skip_value()) return false;
      }
    } else {
      if (!skip_value()) return false;
    }
  }
  (void)saw_zero_errno;
  if (found_error_code != 0) {
    *code_out = found_error_code;
    return true;
  }
  return false;
}

bool is_hls_playlist_url(std::string_view url) {
  std::string lower = to_lower_ascii(url);
  size_t q = lower.find('?');
  std::string_view path_part =
      (q == std::string_view::npos) ? std::string_view(lower)
                                    : std::string_view(lower).substr(0, q);
  if (path_part.size() >= 5 &&
      path_part.compare(path_part.size() - 5, 5, ".m3u8") == 0) {
    return true;
  }
  if (lower.find("format=m3u8") != std::string::npos ||
      lower.find("type=m3u8") != std::string::npos) {
    return true;
  }
  return false;
}

bool is_baidu_uploadid_expired_error(int64_t code, std::string_view msg) {
  if (code == 31299 || code == 31363) return true;
  if (msg.empty()) return false;
  std::string lower(msg);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (lower.find("block miss") != std::string::npos) return true;
  if (lower.find("uploadid") == std::string::npos) return false;
  return lower.find("invalid") != std::string::npos ||
         lower.find("expired") != std::string::npos ||
         lower.find("not found") != std::string::npos ||
         lower.find("not exist") != std::string::npos;
}

std::string build_block_list_json(const std::vector<std::string> &md5s) {
  std::string out = "[";
  for (size_t i = 0; i < md5s.size(); i++) {
    if (i > 0) out += ',';
    out += '"';
    out += json_escape(md5s[i]);
    out += '"';
  }
  out += ']';
  return out;
}

class BaiduDriveApi : public CloudApiBase {
 public:
  BaiduDriveApi(const CloudDriveConfig &cfg,
                std::shared_ptr<OAuthTokenManager> tokens,
                std::unique_ptr<IHttpTransport> transport,
                std::shared_ptr<DownloadUrlCache> download_urls,
                std::shared_ptr<CloudProviderShared> provider_shared = nullptr)
      : CloudApiBase(cfg, std::move(tokens), std::move(transport)),
        dlink_cache_(download_urls ? std::move(download_urls)
                                   : std::make_shared<DownloadUrlCache>()),
        provider_shared_(provider_shared
                             ? std::move(provider_shared)
                             : std::make_shared<CloudProviderShared>()) {}

  Provider provider() const override {
    return Provider::kBaidu;
  }

  int get_root(DriveItem *out) override;
  int get_item(const std::string &id, DriveItem *out) override;
  int revalidate_item(const DriveItem &cached, DriveItem *out) override;
  int revalidate_batch(const std::vector<DriveItem> &items,
                       std::vector<RevalidateResult> *out) override;
  size_t max_revalidate_batch_size() const override {
    return kBaiduBatchFilemetasMax;
  }
  int find_children(const std::string &parent_id, std::string_view name,
                    std::vector<DriveItem> *out) override;
  int list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size) override;
  ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) override;
  bool has_cached_download_url(const DriveItem &item) const override;
  int prefetch_download_urls(const std::vector<DriveItem> &items,
                             bool warmup_cdn_redirects = true) override;
  int create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) override;
  int create_folder_batch(const std::string &parent_id,
                          const std::vector<std::string> &names,
                          std::vector<DriveItem> *out) override;
  int upload_new(const std::string &parent_id, std::string_view name,
                 UploadSource *src, DriveItem *out,
                 UploadSessionState *state = nullptr) override;
  int upload_replace(const DriveItem &item, UploadSource *src, DriveItem *out,
                     UploadSessionState *state = nullptr,
                     const std::string *expected_version = nullptr) override;
  int move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) override;
  int remove(const DriveItem &item) override;
  int remove_batch(const std::vector<DriveItem> &items) override;
  int get_quota(DriveQuota *out) override;
  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override;
  int create_public_link(const DriveItem &item, const ShareLinkOptions &opts,
                         std::string *url_out,
                         std::string *perm_id_out = nullptr) override;
  int revoke_permission(const DriveItem &item,
                        const std::string &permission_id) override;
  int empty_trash() override;
  int untrash_item(const std::string &item_id,
                   DriveItem *out = nullptr) override;
  int search_items(const std::string &query,
                   std::vector<DriveItem> *out) override;
  int rapid_upload(const std::string &parent_id, std::string_view name,
                   const std::string &content_md5, const std::string &slice_md5,
                   uint64_t size, DriveItem *out) override;
  int transfer_share(const std::string &share_id, const std::string &from_uk,
                     const std::string &randsk,
                     const std::vector<uint64_t> &fs_ids,
                     const std::string &dst_dir) override;
  int cloud_dl_action(const std::string &method,
                      const std::string &source_or_task_id,
                      const std::string &save_path,
                      std::string *result_out) override;
  int get_streaming_url(const DriveItem &item,
                        const std::string &transcode_type,
                        std::string *m3u8_out) override;
  int list_by_category(int category, std::vector<DriveItem> *out,
                       int limit = 100) override;
  int fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                     std::string *change_token_out) override;
  bool supports_change_polling() const override {
    return is_apps_sandbox_root();
  }
  int init_change_token(std::string *token_out) override;
  int poll_changes(const std::string &token, ChangeFeedResult *out) override;
  bool supports_streaming_upload(uint64_t known_total_size = 0) const override {
    (void)known_total_size;
    return true;
  }
  uint64_t streaming_chunk_size(uint64_t configured = 0) override;
  int begin_streaming_upload(
      const std::string &parent_id, std::string_view name,
      const DriveItem *replace_item, uint64_t known_total_size,
      uint64_t chunk_size_hint,
      std::unique_ptr<StreamingUploadHandle> *handle_out) override;
  bool lookup_discovered_md5(const DriveItem &item,
                             std::string *md5_out) const override {
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    auto it = provider_shared_->bd_discovered_md5.find(item.id);
    if (it == provider_shared_->bd_discovered_md5.end()) return false;
    if (!item.version.empty() && !it->second.version.empty() &&
        it->second.version != item.version) {
      return false;
    }
    if (md5_out) *md5_out = it->second.md5;
    return true;
  }

 protected:
  friend class BaiduStreamingUpload;
  void apply_auth(HttpRequest &req, const std::string &token) const override;
  bool is_auth_error(const HttpResponse &resp) const override;
  bool is_retryable(const HttpResponse &resp) const override;
  bool is_rate_limited(const HttpResponse &resp) const override;
  int error_from_response(const HttpRequest &req,
                          const HttpResponse &resp) const override;

 private:
  std::string root_path() const {
    return cfg_.root_folder_id.empty() ? "/"
                                       : normalize_path(cfg_.root_folder_id);
  }
  bool is_apps_sandbox_root() const {
    std::string r = root_path();
    return r == "/apps" || r.compare(0, 6, "/apps/") == 0;
  }
  bool use_crack_download() const {
    return cfg_.download_api == "crack" || cfg_.download_api == "crack_video" ||
           is_cookie_only_auth();
  }
  std::string download_user_agent(bool for_crack) const {
    if (for_crack) {
      return cfg_.custom_crack_ua.empty() ? std::string(kBaiduDefaultCrackUserAgent)
                                          : cfg_.custom_crack_ua;
    }
    return kBaiduUserAgent;
  }
  std::string encode_name(std::string_view name) const {
    return cfg_.encode_filenames ? encode_baidu_name(name) : std::string(name);
  }
  std::string decode_name(std::string_view name) const {
    return cfg_.encode_filenames ? decode_baidu_name(name) : std::string(name);
  }
  int validate_name(std::string_view name) const {
    if (cfg_.encode_filenames) {
      std::string enc = encode_baidu_name(name);
      if (enc.empty()) return -EINVAL;
      if (enc.size() > 255) return -ENAMETOOLONG;
      return 0;
    }
    return validate_baidu_filename(name);
  }
  bool is_cookie_only_auth() const {
    return cfg_.refresh_token.empty() && cfg_.access_token.empty() &&
           !cfg_.cookie_bduss.empty();
  }
  static std::string sanitize_cookie_val(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
      if (c == '\r' || c == '\n' || c == '"' || c == ';') continue;
      out.push_back(c);
    }
    return out;
  }
  std::string build_cookie_header(const std::string &extra_cookie = {}) const {
    std::string ck;
    if (!cfg_.cookie_bduss.empty()) {
      ck = "BDUSS=" + sanitize_cookie_val(cfg_.cookie_bduss);
      if (!cfg_.cookie_stoken.empty()) {
        ck += "; STOKEN=" + sanitize_cookie_val(cfg_.cookie_stoken);
      }
    }
    if (!extra_cookie.empty()) {
      if (!ck.empty()) ck += "; ";
      ck += extra_cookie;
    }
    return ck;
  }
  void attach_cookie_auth(HttpRequest &req,
                          const std::string &extra_cookie = {}) const {
    std::string ck = build_cookie_header(extra_cookie);
    if (!ck.empty()) {
      bool updated = false;
      for (auto &h : req.headers) {
        if (ascii_equals_ignore_case(h.name, "Cookie")) {
          if (h.value.find("BDUSS=") == std::string::npos) {
            if (!h.value.empty()) h.value += "; ";
            h.value += ck;
          } else if (!extra_cookie.empty() &&
                     h.value.find(extra_cookie) == std::string::npos) {
            h.value += "; " + extra_cookie;
          }
          updated = true;
          break;
        }
      }
      if (!updated) req.add_header("Cookie", std::move(ck));
    }
    if (is_cookie_only_auth()) {
      req.authenticated = false;
      req.allow_auth_refresh = false;
    }
  }
  // Baidu Web/Cookie endpoints (/api/recycle/*, /share/*, services/cloud_dl,
  // /api/rapidupload, /api/categorylist) reject requests carrying an OAuth
  // access_token query param with HTTP 404. Always authenticate via Cookie.
  void prepare_web_cookie_req(HttpRequest &req,
                              const std::string &extra_cookie = {}) const {
    req.authenticated = false;
    req.allow_auth_refresh = false;
    bool has_ref = false;
    for (const auto &h : req.headers) {
      if (ascii_equals_ignore_case(h.name, "Referer")) {
        has_ref = true;
        break;
      }
    }
    if (!has_ref) {
      req.add_header("Referer", "https://pan.baidu.com/disk/main");
    }
    attach_cookie_auth(req, extra_cookie);
  }
  static constexpr const char *kBaiduWebParams =
      "channel=chunlei&web=1&app_id=250528&clienttype=0";
  std::string ensure_bdstoken() {
    if (!cached_bdstoken_.empty() || bdstoken_attempted_ ||
        cfg_.cookie_bduss.empty()) {
      return cached_bdstoken_;
    }
    bdstoken_attempted_ = true;
    HttpRequest req;
    req.url = cfg_.api_base_url +
              "/api/gettemplatevariable?fields=%5B%22bdstoken%22%5D&" +
              kBaiduWebParams;
    prepare_web_cookie_req(req);
    HttpResponse resp;
    if (execute(req, resp) == 0 && resp.ok()) {
      auto doc = parse_json(resp.body);
      if (doc) {
        std::string tok = json_str(doc["result"]["bdstoken"]);
        if (!tok.empty()) cached_bdstoken_ = std::move(tok);
      }
    }
    return cached_bdstoken_;
  }
  std::string web_query_suffix(bool with_bdstoken) {
    std::string q = kBaiduWebParams;
    if (with_bdstoken) {
      std::string bds = ensure_bdstoken();
      if (!bds.empty()) q += "&bdstoken=" + url_encode(bds);
    }
    return q;
  }
  std::string xpan_file_url(std::string_view method) const {
    return cfg_.api_base_url + "/rest/2.0/xpan/file?method=" +
           std::string(method);
  }
  std::string pcs_file_url(std::string_view base,
                           std::string_view method) const {
    return std::string(base) + "/rest/2.0/pcs/file?method=" +
           std::string(method);
  }
  std::string xpan_multimedia_url(std::string_view method) const {
    return cfg_.api_base_url + "/rest/2.0/xpan/multimedia?method=" +
           std::string(method);
  }
  std::string xpan_nas_url(std::string_view method) const {
    return cfg_.api_base_url + "/rest/2.0/xpan/nas?method=" +
           std::string(method);
  }
  std::string pcs_superfile_url(std::string_view upload_base) const {
    std::string u =
        std::string(upload_base) + "/rest/2.0/pcs/superfile2?method=upload";
    if (is_cookie_only_auth()) u += "&app_id=250528";
    return u;
  }
  void probe_vip_tier(int64_t *vip_type_out, uint64_t *tier_max_slice_out);
  uint64_t effective_slice_size(uint64_t total);
  int run_filemanager(std::string_view opera, const std::string &filelist,
                      bool prefer_async, bool ignore_enoent,
                      const std::string &extra_params = {});
  int poll_async_task(const std::string &taskid, bool ignore_enoent);
  std::vector<std::string> resolve_upload_candidates(
      const std::string &full_path, const std::string &uploadid,
      const CancelTokenPtr &cancel = nullptr);
  static std::string raw_dlink_key(const std::string &id) {
    return "raw:" + id;
  }
  static std::string crack_dlink_key(const std::string &id) {
    return "crack:" + id;
  }
  static std::string extract_url_host(std::string_view url) {
    size_t scheme = url.find("://");
    if (scheme == std::string_view::npos) return {};
    size_t start = scheme + 3;
    size_t end = url.find_first_of("/?:#", start);
    return to_lower_ascii(
        url.substr(start, end == std::string_view::npos ? end : end - start));
  }
  std::string rewrite_download_host(const std::string &url) const {
    if (cfg_.custom_host.empty() || url.empty()) return url;
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) return url;
    size_t auth_start = scheme_end + 3;
    size_t path_start = url.find_first_of("/?#", auth_start);
    std::string suffix =
        (path_start == std::string::npos) ? "" : url.substr(path_start);
    if (cfg_.custom_host.find("://") != std::string::npos) {
      return cfg_.custom_host + suffix;
    }
    return url.substr(0, auth_start) + cfg_.custom_host + suffix;
  }
  void record_cdn_health(const std::string &url, uint64_t bytes,
                         uint64_t elapsed_us, bool ok) {
    std::string host = extract_url_host(url);
    if (host.empty()) return;
    const uint64_t now = steady_now_us();
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    if (provider_shared_->bd_cdn_host_health.size() >= 1024 &&
        provider_shared_->bd_cdn_host_health.find(host) ==
            provider_shared_->bd_cdn_host_health.end()) {
      provider_shared_->bd_cdn_host_health.clear();
    }
    auto &h = provider_shared_->bd_cdn_host_health[host];
    h.last_updated_us = now;
    if (!ok) {
      h.consecutive_errors++;
      uint64_t pen_us = std::min<uint64_t>(
          300ULL * 1000000ULL,
          (30ULL * 1000000ULL) << std::min<uint32_t>(h.consecutive_errors - 1, 3));
      h.demote_until_us = now + pen_us;
      return;
    }
    h.consecutive_errors = 0;
    if (elapsed_us > 0 && bytes > 0) {
      double bps =
          static_cast<double>(bytes) * 1e6 / static_cast<double>(elapsed_us);
      h.ewma_bps = (h.ewma_bps <= 0.0) ? bps : (0.7 * h.ewma_bps + 0.3 * bps);
      // Demote severely throttled nodes (< 64 KiB/s on >= 64 KiB payload).
      if (bytes >= 65536 && bps < 64.0 * 1024.0) {
        h.demote_until_us = now + 30ULL * 1000000ULL;
      } else {
        h.demote_until_us = 0;
      }
    }
  }
  std::string pick_best_cdn_url(const std::string &item_id,
                                const std::string &version,
                                const std::unordered_set<std::string> &skip) {
    const uint64_t now = steady_now_us();
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    auto pit = provider_shared_->bd_cdn_pool.find(item_id);
    if (pit == provider_shared_->bd_cdn_pool.end() ||
        pit->second.expire_at_us <= now ||
        (!version.empty() && !pit->second.version.empty() &&
         pit->second.version != version)) {
      return {};
    }
    std::string best_url;
    bool best_demoted = true;
    double best_score = -1.0;
    for (const auto &u : pit->second.urls) {
      if (skip.count(u) != 0) continue;
      std::string host = extract_url_host(u);
      bool demoted = false;
      double score = 1e6;  // neutral optimistic score for untested hosts
      auto hit = provider_shared_->bd_cdn_host_health.find(host);
      if (hit != provider_shared_->bd_cdn_host_health.end()) {
        demoted = (hit->second.demote_until_us > now);
        if (hit->second.ewma_bps > 0.0) score = hit->second.ewma_bps;
        if (hit->second.consecutive_errors > 0) {
          score /= static_cast<double>(1u + hit->second.consecutive_errors * 4u);
        }
      }
      if (best_url.empty() || (!demoted && best_demoted) ||
          (demoted == best_demoted && score > best_score)) {
        best_url = u;
        best_demoted = demoted;
        best_score = score;
      }
    }
    return best_url;
  }
  void maybe_record_cdn_md5(const DriveItem &item,
                            const HttpResponse &resp) {
    if (item.id.empty() || item.is_dir) return;
    std::string md5 = extract_md5_from_headers(resp);
    if (md5.empty()) return;
    const uint64_t now = steady_now_us();
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    auto &m = provider_shared_->bd_discovered_md5;
    if (m.size() >= 8192 && m.find(item.id) == m.end()) {
      // Progressive 20% oldest eviction instead of clearing the entire table.
      std::vector<std::pair<uint64_t, std::string>> order;
      order.reserve(m.size());
      for (const auto &kv : m) {
        order.emplace_back(kv.second.last_seen_us, kv.first);
      }
      size_t drop_n = std::max<size_t>(1, order.size() / 5);
      std::nth_element(order.begin(), order.begin() + drop_n, order.end(),
                       [](const auto &a, const auto &b) {
                         return a.first < b.first;
                       });
      for (size_t i = 0; i < drop_n; i++) {
        m.erase(order[i].second);
      }
    }
    m[item.id] = {item.version, std::move(md5), now};
  }
  void erase_cached_links(const std::string &id, bool is_dir = false) {
    {
      std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
      provider_shared_->bd_discovered_md5.erase(id);
      provider_shared_->bd_cdn_pool.erase(id);
    }
    if (is_dir && !id.empty()) {
      // erase_prefix(id) already clears both id/* and raw:id/*.
      dlink_cache_->erase_prefix(id);
      dlink_cache_->erase_prefix(crack_dlink_key(id));
      return;
    }
    dlink_cache_->erase(id);
    dlink_cache_->erase(crack_dlink_key(id));
    dlink_cache_->erase(raw_dlink_key(id));
  }

  int call_json(HttpRequest &req, JsonNode *doc,
                bool *uploadid_expired_out = nullptr,
                bool allow_filemanager_errno12 = false);
  int try_single_rtt_upload(const std::string &full_path, UploadSource *src,
                            const std::string &content_md5,
                            time_t submitted_mtime,
                            const CancelTokenPtr &cancel, DriveItem *out,
                            bool *supported_out);
  int upload_path(const std::string &full_path, UploadSource *src,
                  DriveItem *out, UploadSessionState *state);
  int resolve_crack_download_url(const DriveItem &item, std::string *cdn_url);
  int resolve_dlink(const DriveItem &item, std::string *dlink_url);
  int resolve_download_url(const DriveItem &item, const std::string &dlink_url,
                           uint64_t offset, uint64_t size, ResponseSink *sink,
                           std::string *cdn_url, ssize_t *direct_bytes);
  ssize_t ranged_get(const DriveItem &item, std::string url, uint64_t offset,
                     uint64_t size, ResponseSink *sink, int *status,
                     const std::string &ua = kBaiduUserAgent);

  std::shared_ptr<DownloadUrlCache> dlink_cache_;
  std::shared_ptr<CloudProviderShared> provider_shared_;
  std::string cached_bdstoken_;
  bool bdstoken_attempted_ = false;
};

void BaiduDriveApi::apply_auth(HttpRequest &req,
                               const std::string &token) const {
  req.url = upsert_query_param(req.url, "access_token", token);
}

bool BaiduDriveApi::is_auth_error(const HttpResponse &resp) const {
  if (resp.status == 401) return true;
  int64_t code = 0;
  if (fast_scan_baidu_error_code(resp.body, &code)) {
    return code == -6 || code == 110 || code == 111 || code == 20016 ||
           code == 31045;
  }
  return false;
}

// M9: Baidu filemanager returns top-level errno=12 with a non-empty info[]
// array for per-item business failures (e.g. -9 ENOENT, -8 EEXIST). Treat
// errno=12 as rate-limited ONLY when info[] is absent/empty or contains an
// actual inner throttle code (31034 / 6 / 20012).
static bool is_baidu_errno12_rate_limited(std::string_view body) {
  if (body.find("\"info\"") == std::string_view::npos) {
    return true;
  }
  auto doc = parse_json(body);
  if (!doc) return true;
  auto info = doc["info"];
  if (!info || info.num_children() == 0) {
    return true;
  }
  for (size_t i = 0; i < info.num_children(); ++i) {
    int64_t item_err = json_int(info[i]["errno"], 0);
    if (item_err == 31034 || item_err == 6 || item_err == 20012) {
      return true;
    }
  }
  return false;
}

bool BaiduDriveApi::is_rate_limited(const HttpResponse &resp) const {
  if (resp.status == 429) return true;
  int64_t code = 0;
  if (fast_scan_baidu_error_code(resp.body, &code)) {
    if (code == 12) return is_baidu_errno12_rate_limited(resp.body);
    return code == 6 || code == 20012 || code == 31034;
  }
  return false;
}

bool BaiduDriveApi::is_retryable(const HttpResponse &resp) const {
  if (CloudApiBase::is_retryable(resp) || resp.status == 429) return true;
  int64_t code = 0;
  if (fast_scan_baidu_error_code(resp.body, &code)) {
    if (code == 12) return is_baidu_errno12_rate_limited(resp.body);
    return code == 6 || code == 20012 || code == 31034 || code == 31296;
  }
  return false;
}

int BaiduDriveApi::error_from_response(const HttpRequest &req,
                                       const HttpResponse &resp) const {
  auto doc = parse_json(resp.body);
  int64_t code = 0;
  std::string msg;
  if (extract_baidu_error(doc, &code, &msg)) {
    int r = baidu_errno_to_posix(code);
    if (r == -ENOENT) {
      LOG_DEBUG("baidu ` ` not found (errno=`)",
                http_method_name(req.method), redact_url(req.url), code);
    } else if (code == 31064) {
      LOG_ERROR("baidu ` ` failed: errno=31064 (app sandbox path restricted; ensure root_folder_id is under /apps/<app_name>): `",
                http_method_name(req.method), redact_url(req.url),
                msg.substr(0, 300));
    } else {
      LOG_ERROR("baidu ` ` failed: HTTP ` errno=` `",
                http_method_name(req.method), redact_url(req.url), resp.status,
                code, msg.substr(0, 300));
    }
    return r;
  }
  int r = http_status_to_errno(resp.status);
  LOG_ERROR("baidu ` ` failed: HTTP `", http_method_name(req.method),
            redact_url(req.url), resp.status);
  return r;
}

int BaiduDriveApi::call_json(HttpRequest &req, JsonNode *doc,
                             bool *uploadid_expired_out,
                             bool allow_filemanager_errno12) {
  if (uploadid_expired_out) *uploadid_expired_out = false;
  attach_cookie_auth(req);
  if (req.method == HttpMethod::kGet && req.sink == nullptr) {
    req.accept_gzip = true;
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) {
    auto edoc = parse_json(resp.body);
    int64_t ecode = 0;
    std::string emsg;
    if (uploadid_expired_out && extract_baidu_error(edoc, &ecode, &emsg) &&
        is_baidu_uploadid_expired_error(ecode, emsg)) {
      *uploadid_expired_out = true;
    }
    return error_from_response(req, resp);
  }

  *doc = parse_json(resp.body);
  if (!*doc) return -EPROTO;

  int64_t code = 0;
  std::string msg;
  if (extract_baidu_error(*doc, &code, &msg)) {
    if (allow_filemanager_errno12 && code == 12 && (*doc)["info"] &&
        (*doc)["info"].num_children() > 0) {
      return 0;
    }
    if (uploadid_expired_out && is_baidu_uploadid_expired_error(code, msg)) {
      *uploadid_expired_out = true;
    }
    return error_from_response(req, resp);
  }
  return 0;
}

bool parse_list_entry(const JsonNode &n, const std::string &parent_path,
                      bool encode_filenames, DriveItem *out) {
  out->fs_id = static_cast<uint64_t>(json_int(n["fs_id"], 0));
  std::string raw_name = json_str(n["server_filename"]);
  if (raw_name.empty()) raw_name = json_str(n["filename"]);
  out->id = json_str(n["path"]);
  if (out->id.empty() && !raw_name.empty()) {
    out->id = join_path(parent_path, raw_name);
  }
  if (raw_name.empty() && !out->id.empty()) {
    std::string_view psv, nsv;
    split_path(normalize_path(out->id), &psv, &nsv);
    raw_name = std::string(nsv);
  }
  if (out->id.empty() || raw_name.empty()) return false;
  out->name = encode_filenames ? decode_baidu_name(raw_name) : raw_name;
  out->parent_id = parent_path;
  out->is_dir = json_int(n["isdir"], 0) != 0;
  // Baidu `xpan/file?method=list&showempty=1` returns both:
  //   - `dir_empty`: 1 when the folder has no *subdirectories* (even when it
  //     contains regular files!).
  //   - `empty`: 1 only when the folder is completely empty (0 files & 0 dirs).
  out->is_empty_dir = (out->is_dir && json_int(n["empty"], 0) == 1);
  out->size = out->is_dir ? 0 : static_cast<uint64_t>(json_int(n["size"], 0));
  time_t mt = static_cast<time_t>(json_int(n["server_mtime"], 0));
  if (mt == 0) mt = static_cast<time_t>(json_int(n["mtime"], 0));
  out->mtime = timespec{mt, 0};
  time_t ct = static_cast<time_t>(json_int(n["server_ctime"], 0));
  if (ct == 0) ct = static_cast<time_t>(json_int(n["ctime"], 0));
  if (ct > 0) out->btime = timespec{ct, 0};
  out->content_hash = json_str(n["md5"]);
  out->version = out->content_hash;
  if (!out->is_dir && out->version.empty()) {
    out->version = std::to_string(mt) + ":" + std::to_string(out->size);
  }
  return true;
}

int BaiduDriveApi::get_root(DriveItem *out) {
  if (cfg_.trashed_only) {
    *out = DriveItem{"/", "/", "", true, 0, {}, "", 0};
    out->read_only = true;
    return 0;
  }
  std::string root = root_path();
  if (root == "/") {
    HttpRequest req;
    req.url = xpan_file_url("list") + "&dir=%2F&start=0&limit=1";
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) return r;
    *out = DriveItem{"/", "/", "", true, 0, {}, "", 0};
    return 0;
  }

  std::string_view parent_sv, name_sv;
  split_path(root, &parent_sv, &name_sv);
  std::vector<DriveItem> matches;
  int r = find_children(std::string(parent_sv), name_sv, &matches);
  if (r == 0) {
    if (matches.empty()) return -ENOENT;
    if (!matches[0].is_dir) {
      LOG_ERROR("baidu root ` is not a folder", root);
      return -ENOTDIR;
    }
    *out = std::move(matches[0]);
    return 0;
  }

  // App-sandbox tokens may not be allowed to list /apps; fall back to listing
  // the configured root directory itself.
  if (r == -EACCES || r == -ENOENT) {
    HttpRequest req;
    req.url = xpan_file_url("list") + "&dir=" + url_encode(root) +
              "&start=0&limit=1";
    JsonNode doc;
    int lr = call_json(req, &doc);
    if (lr == 0) {
      *out = DriveItem{root, std::string(name_sv), std::string(parent_sv), true,
                       0, {}, "", 0};
      return 0;
    }
    return lr;
  }
  return r;
}

int BaiduDriveApi::get_item(const std::string &id, DriveItem *out) {
  std::string norm = normalize_path(id);
  if (norm == root_path()) return get_root(out);

  std::string_view parent_sv, name_sv;
  split_path(norm, &parent_sv, &name_sv);
  std::vector<DriveItem> matches;
  int r = find_children(std::string(parent_sv), name_sv, &matches);
  if (r < 0) return r;
  if (matches.empty()) return -ENOENT;
  *out = std::move(matches[0]);
  return 0;
}

int BaiduDriveApi::revalidate_item(const DriveItem &cached, DriveItem *out) {
  if (cached.fs_id == 0) return get_item(cached.id, out);
  std::vector<RevalidateResult> res;
  int r = revalidate_batch({cached}, &res);
  if (r < 0) return r;
  if (res.empty()) return -EIO;
  if (res[0].err == 0) *out = std::move(res[0].item);
  return res[0].err;
}

int BaiduDriveApi::revalidate_batch(const std::vector<DriveItem> &items,
                                    std::vector<RevalidateResult> *out) {
  out->clear();
  if (items.empty()) return 0;
  out->resize(items.size());

  std::vector<size_t> fsid_indices;
  fsid_indices.reserve(items.size());
  for (size_t i = 0; i < items.size(); i++) {
    if (items[i].fs_id > 0) {
      fsid_indices.push_back(i);
    } else {
      (*out)[i].err = get_item(items[i].id, &(*out)[i].item);
    }
  }

  for (size_t off = 0; off < fsid_indices.size();
       off += kBaiduBatchFilemetasMax) {
    size_t end = std::min(fsid_indices.size(), off + kBaiduBatchFilemetasMax);
    std::unordered_map<uint64_t, std::vector<size_t>> by_fsid;
    std::string fsids = "[";
    bool first = true;
    for (size_t k = off; k < end; k++) {
      size_t idx = fsid_indices[k];
      uint64_t fid = items[idx].fs_id;
      (*out)[idx].err = -ENOENT;
      auto &vec = by_fsid[fid];
      if (vec.empty()) {
        if (!first) fsids += ',';
        fsids += std::to_string(fid);
        first = false;
      }
      vec.push_back(idx);
    }
    fsids += ']';

    HttpRequest req;
    req.url = xpan_multimedia_url("filemetas") + "&fsids=" + url_encode(fsids) +
              "&dlink=1";
    req.add_header("User-Agent", kBaiduUserAgent);
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) {
      for (size_t k = off; k < end; k++) {
        (*out)[fsid_indices[k]].err = r;
      }
      continue;
    }

    auto list = doc["list"];
    for (size_t i = 0; list && i < list.num_children(); i++) {
      uint64_t fid = static_cast<uint64_t>(json_int(list[i]["fs_id"], 0));
      auto mit = by_fsid.find(fid);
      if (mit == by_fsid.end()) continue;
      std::string remote_path = json_str(list[i]["path"]);
      std::string parent_path;
      if (!remote_path.empty()) {
        std::string_view psv, nsv;
        split_path(remote_path, &psv, &nsv);
        parent_path = std::string(psv);
      }
      std::string dl = json_str(list[i]["dlink"]);
      for (size_t idx : mit->second) {
        const std::string &pdir =
            parent_path.empty() ? items[idx].parent_id : parent_path;
        DriveItem fresh;
        if (parse_list_entry(list[i], pdir, cfg_.encode_filenames, &fresh)) {
          if (fresh.version == items[idx].version &&
              fresh.size == items[idx].size &&
              !items[idx].local_content_md5.empty()) {
            fresh.local_content_md5 = items[idx].local_content_md5;
          }
          if (!fresh.is_dir && !dl.empty()) {
            dlink_cache_->put(raw_dlink_key(fresh.id), fresh.version, dl,
                              kBaiduRawDlinkTtlUs);
          }
          (*out)[idx].err = 0;
          (*out)[idx].item = std::move(fresh);
        }
      }
    }
    if (end - off > 1) {
      LOG_INFO("baidu batch revalidated ` items via filemetas", end - off);
    }
  }
  return 0;
}

int BaiduDriveApi::find_children(const std::string &parent_id,
                                 std::string_view name,
                                 std::vector<DriveItem> *out) {
  if (cfg_.baidu_search_lookup && !name.empty()) {
    std::string remote_name = encode_name(name);
    std::string target_path = normalize_path(join_path(parent_id, remote_name));
    HttpRequest sreq;
    sreq.url = xpan_file_url("search") + "&key=" + url_encode(remote_name) +
               "&dir=" + url_encode(parent_id) +
               "&recursion=0&page=1&num=50";
    JsonNode sdoc;
    if (call_json(sreq, &sdoc) == 0) {
      auto slist = sdoc["list"];
      for (size_t i = 0; slist && i < slist.num_children(); i++) {
        DriveItem item;
        if (!parse_list_entry(slist[i], parent_id, cfg_.encode_filenames,
                              &item)) {
          continue;
        }
        if (normalize_path(item.id) == target_path || item.name == name) {
          LOG_DEBUG("baidu search_lookup hit for `", target_path);
          out->push_back(std::move(item));
          return 0;
        }
      }
    }
    // Search index can lag behind recent writes; fall back to authoritative
    // directory listing on miss or search error.
  }

  std::string tok;
  do {
    std::vector<DriveItem> page;
    int r = list_children(parent_id, &page, &tok, kDefaultPageSize);
    if (r < 0) return r;
    for (auto &it : page) {
      if (it.name == name) {
        out->push_back(std::move(it));
        return 0;
      }
    }
  } while (!tok.empty());
  return 0;
}

int BaiduDriveApi::list_children(const std::string &parent_id,
                                 std::vector<DriveItem> *out,
                                 std::string *page_token, int page_size) {
  uint64_t start = 0;
  if (!page_token->empty()) {
    for (char c : *page_token) {
      if (c < '0' || c > '9') {
        page_token->clear();
        return -EINVAL;
      }
      start = start * 10 + (c - '0');
    }
  }
  int default_lim =
      (cfg_.list_chunk > 0 && cfg_.list_chunk <= kDefaultPageSize)
          ? static_cast<int>(cfg_.list_chunk)
          : kDefaultPageSize;
  int limit = (page_size > 0 && page_size <= kDefaultPageSize) ? page_size
                                                               : default_lim;

  if (cfg_.trashed_only) {
    uint64_t page = (start / static_cast<uint64_t>(limit)) + 1;
    HttpRequest req;
    req.url = cfg_.api_base_url + "/api/recycle/list?" +
              web_query_suffix(false) + "&dir=" + url_encode(parent_id) +
              "&num=" + std::to_string(limit) + "&page=" + std::to_string(page);
    prepare_web_cookie_req(req);
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) return r;
    auto list = doc["list"];
    size_t count = list ? list.num_children() : 0;
    for (size_t i = 0; i < count; i++) {
      DriveItem item;
      if (parse_list_entry(list[i], parent_id, cfg_.encode_filenames, &item)) {
        item.read_only = true;
        out->push_back(std::move(item));
      }
    }
    if (count >= static_cast<size_t>(limit)) {
      *page_token = std::to_string(start + count);
    } else {
      page_token->clear();
    }
    return 0;
  }

  HttpRequest req;
  req.url = xpan_file_url("list") + "&dir=" + url_encode(parent_id) +
            "&start=" + std::to_string(start) + "&limit=" +
            std::to_string(limit) + "&order=name&showempty=1";
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;

  auto list = doc["list"];
  size_t count = list ? list.num_children() : 0;
  for (size_t i = 0; i < count; i++) {
    DriveItem item;
    if (parse_list_entry(list[i], parent_id, cfg_.encode_filenames, &item)) {
      out->push_back(std::move(item));
    }
  }
  if (count >= static_cast<size_t>(limit)) {
    *page_token = std::to_string(start + count);
  } else {
    page_token->clear();
  }
  return 0;
}

bool BaiduDriveApi::has_cached_download_url(const DriveItem &item) const {
  if (use_crack_download() &&
      dlink_cache_->get(crack_dlink_key(item.id), item.version, nullptr)) {
    return true;
  }
  if (dlink_cache_->get(item.id, item.version, nullptr)) return true;
  if (photon::CURRENT == nullptr &&
      dlink_cache_->get(raw_dlink_key(item.id), item.version, nullptr)) {
    return true;
  }
  return false;
}

int BaiduDriveApi::prefetch_download_urls(const std::vector<DriveItem> &items,
                                          bool warmup_cdn_redirects) {
  if (items.empty() || use_crack_download()) return 0;
  // Only issue a batch filemetas RPC if the primary requested item (items[0])
  // itself lacks a cached raw dlink, avoiding repeated filemetas retries for
  // un-dlinkable sibling entries when advancing the parallel 302 warm-up window.
  const bool primary_needs_meta =
      !items[0].is_dir && items[0].fs_id > 0 &&
      !dlink_cache_->get(items[0].id, items[0].version, nullptr) &&
      !dlink_cache_->get(raw_dlink_key(items[0].id), items[0].version, nullptr);

  std::vector<const DriveItem *> need_meta;
  if (primary_needs_meta) {
    need_meta.reserve(items.size());
    for (const auto &it : items) {
      if (!it.is_dir && it.fs_id > 0 &&
          !dlink_cache_->get(it.id, it.version, nullptr) &&
          !dlink_cache_->get(raw_dlink_key(it.id), it.version, nullptr)) {
        need_meta.push_back(&it);
      }
    }
  }

  for (size_t off = 0; off < need_meta.size(); off += kBaiduBatchFilemetasMax) {
    size_t end = std::min(need_meta.size(), off + kBaiduBatchFilemetasMax);
    std::unordered_map<uint64_t, const DriveItem *> by_fsid;
    std::string fsids = "[";
    for (size_t i = off; i < end; i++) {
      if (i > off) fsids += ',';
      fsids += std::to_string(need_meta[i]->fs_id);
      by_fsid[need_meta[i]->fs_id] = need_meta[i];
    }
    fsids += ']';

    HttpRequest req;
    req.url = xpan_multimedia_url("filemetas") + "&fsids=" +
              url_encode(fsids) + "&dlink=1";
    req.add_header("User-Agent", kBaiduUserAgent);
    JsonNode doc;
    uint64_t fm_t0 = steady_now_us();
    int r = call_json(req, &doc);
    if (pacer_) pacer_->record_dlink_meta_us(steady_now_us() - fm_t0);
    if (r < 0) return r;

    auto list = doc["list"];
    for (size_t i = 0; list && i < list.num_children(); i++) {
      uint64_t fid = static_cast<uint64_t>(json_int(list[i]["fs_id"], 0));
      std::string dl = json_str(list[i]["dlink"]);
      auto it = by_fsid.find(fid);
      if (it != by_fsid.end() && !dl.empty()) {
        dlink_cache_->put(raw_dlink_key(it->second->id), it->second->version,
                          std::move(dl), kBaiduRawDlinkTtlUs);
      }
    }
  }

  // Deep perf optimization: resolve dlink -> 302 CDN Location concurrently
  // across up to 4 Photon coroutines (bounded sliding window of 12 siblings) so
  // multi-file cold reads avoid serialized ~1.5-2s/file redirect RTTs.
  // Gated by warmup_cdn_redirects so single-file cold reads only execute the
  // cheap 1-RPC batch filemetas above while 302 CDN warm-up runs asynchronously
  // in the background once multi-file directory traversal is detected.
  if (warmup_cdn_redirects && photon::CURRENT != nullptr) {
    struct WarmupTask {
      const DriveItem *item;
      std::string dlink;
    };
    std::vector<WarmupTask> warmup;
    warmup.reserve(std::min<size_t>(items.size(), kBaiduParallelWarmupMax));
    for (const auto &it : items) {
      if (warmup.size() >= kBaiduParallelWarmupMax) break;
      if (it.is_dir || it.fs_id == 0) continue;
      if (dlink_cache_->get(it.id, it.version, nullptr)) continue;
      std::string dl;
      if (dlink_cache_->get(raw_dlink_key(it.id), it.version, &dl)) {
        warmup.push_back({&it, std::move(dl)});
      }
    }
    if (!warmup.empty()) {
      const size_t configured_streams =
          std::clamp<size_t>(cfg_.baidu_prefetch_streams, 1, 8);
      const size_t workers = std::min<size_t>(configured_streams, warmup.size());
      size_t next_idx = 0;
      size_t ok_cnt = 0;
      size_t fail_cnt = 0;
      int sample_status = 0;
      photon::mutex idx_mu;
      photon::semaphore done(0);
      for (size_t w = 0; w < workers; w++) {
        photon::thread_create11([&]() {
          DEFER(done.signal(1));
          while (true) {
            size_t i = 0;
            {
              SCOPED_LOCK(idx_mu);
              if (next_idx >= warmup.size()) break;
              i = next_idx++;
            }
            const DriveItem &it = *warmup[i].item;
            if (!dlink_cache_->try_begin_resolve(it.id)) continue;
            DEFER(dlink_cache_->end_resolve(it.id));
            if (dlink_cache_->get(it.id, it.version, nullptr)) continue;

            DiscardSink discard;
            // Use lightweight HEAD first to resolve the 302 CDN Location with
            // zero response payload; fall back to GET Range: bytes=0-0 if a
            // gateway rejects HEAD with 405/501.
            HttpRequest req;
            req.method = HttpMethod::kHead;
            req.url = warmup[i].dlink;
            req.authenticated = true;
            req.follow_redirects = false;
            req.is_background = true;
            req.add_header("User-Agent", kBaiduUserAgent);
            HttpResponse resp;
            uint64_t wt0 = steady_now_us();
            int er = execute(req, resp);
            if (pacer_) pacer_->record_dlink_redirect_us(steady_now_us() - wt0);
            if (er == 0 &&
                (resp.status == 400 || resp.status == 405 ||
                 resp.status == 501)) {
              HttpRequest greq;
              greq.method = HttpMethod::kGet;
              greq.url = warmup[i].dlink;
              greq.authenticated = true;
              greq.follow_redirects = false;
              greq.is_background = true;
              greq.add_header("User-Agent", kBaiduUserAgent);
              greq.add_header("Range", "bytes=0-0");
              greq.sink = &discard;
              resp = HttpResponse{};
              er = execute(greq, resp);
            }
            if (er == 0) maybe_record_cdn_md5(it, resp);
            if (er == 0 &&
                (resp.status == 301 || resp.status == 302 ||
                 resp.status == 303 || resp.status == 307 ||
                 resp.status == 308)) {
              std::string loc(resp.header("Location"));
              if (!loc.empty()) {
                dlink_cache_->put(it.id, it.version, loc,
                                  baidu_cdn_ttl_us(loc));
                SCOPED_LOCK(idx_mu);
                ok_cnt++;
                continue;
              }
            }
            if (er == 0 &&
                (resp.status == 401 || resp.status == 403 ||
                 resp.status == 410 ||
                 resp.body.find("31360") != std::string::npos ||
                 resp.body.find("31362") != std::string::npos)) {
              dlink_cache_->erase(raw_dlink_key(it.id));
            }
            SCOPED_LOCK(idx_mu);
            fail_cnt++;
            if (sample_status == 0) sample_status = (er == 0 ? resp.status : er);
          }
        });
      }
      done.wait(workers);
      LOG_INFO("baidu parallel dlink->302 warmup: total=`, ok=`, fail=`, sample_status=`",
               warmup.size(), ok_cnt, fail_cnt, sample_status);
    }
  }
  return 0;
}

int BaiduDriveApi::resolve_crack_download_url(const DriveItem &item,
                                              std::string *cdn_url) {
  cdn_url->clear();
  if (item.id.empty()) return -EINVAL;

  auto extract_all_urls = [](const JsonNode &doc) -> std::vector<std::string> {
    std::vector<std::string> res;
    if (!doc) return res;
    auto push_unique = [&](std::string u) {
      if (u.empty() || is_hls_playlist_url(u)) return;
      for (const auto &e : res) {
        if (e == u) return;
      }
      res.push_back(std::move(u));
    };
    auto urls = doc["urls"];
    if (urls && urls.num_children() > 0) {
      for (size_t i = 0; i < urls.num_children(); i++) {
        std::string u = json_str(urls[i]["url"]);
        if (u.empty()) u = json_str(urls[i]);
        push_unique(std::move(u));
      }
    }
    auto info = doc["info"];
    if (info) {
      if (info.num_children() > 0) {
        push_unique(json_str(info[(size_t)0]["dlink"]));
      }
      push_unique(json_str(info["dlink"]));
    }
    auto list = doc["list"];
    if (list && list.num_children() > 0) {
      push_unique(json_str(list[(size_t)0]["dlink"]));
    }
    push_unique(json_str(doc["dlink"]));
    push_unique(json_str(doc["url"]));
    return res;
  };
  auto store_cdn_pool = [&](const std::vector<std::string> &cands) {
    if (cands.empty()) return;
    uint64_t ttl = baidu_cdn_ttl_us(cands[0]);
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    if (provider_shared_->bd_cdn_pool.size() >= 4096 &&
        provider_shared_->bd_cdn_pool.find(item.id) ==
            provider_shared_->bd_cdn_pool.end()) {
      provider_shared_->bd_cdn_pool.clear();
    }
    provider_shared_->bd_cdn_pool[item.id] = {item.version, cands,
                                              steady_now_us() + ttl};
  };

  // 1. OpenList-compatible primary crack endpoints (skipped first in
  //    Cookie-only mode so PCS locatedownload yields direct no-cookie CDN URLs):
  //    - crack_video: GET /api/mediainfo?path=...&type=M3U8_AUTO_1080
  //    - crack:       GET /api/filemetas?dlink=1&web=5&origin=dlna&target=[path]
  // Disable OAuth refresh on these non-xpan probe endpoints so Cookie-only
  // errno=-6 rejections fall back cleanly without rotating refresh_token.
  if (!is_cookie_only_auth()) {
    HttpRequest preq;
    if (cfg_.download_api == "crack_video") {
      preq.url = cfg_.api_base_url + "/api/mediainfo?path=" +
                 url_encode(item.id) + "&type=M3U8_AUTO_1080";
    } else {
      std::string target_json = "[\"" + json_escape(item.id) + "\"]";
      preq.url = cfg_.api_base_url +
                 "/api/filemetas?dlink=1&web=5&origin=dlna&target=" +
                 url_encode(target_json);
    }
    if (!cfg_.cookie_bduss.empty()) {
      prepare_web_cookie_req(preq);
    } else {
      preq.allow_auth_refresh = false;
    }
    preq.add_header("User-Agent", download_user_agent(true));
    JsonNode pdoc;
    if (call_json(preq, &pdoc) == 0) {
      std::vector<std::string> cands = extract_all_urls(pdoc);
      if (!cands.empty()) {
        store_cdn_pool(cands);
        std::string best = pick_best_cdn_url(item.id, item.version, {});
        *cdn_url = best.empty() ? cands[0] : std::move(best);
        dlink_cache_->put(crack_dlink_key(item.id), item.version, *cdn_url,
                          baidu_cdn_ttl_us(*cdn_url));
        return 0;
      }
      LOG_WARN("baidu ` returned HLS playlist URL or empty link for `; skipping to avoid POSIX byte mismatch",
               cfg_.download_api, item.id);
    }
  }

  // 2. Fallback to PCS locatedownload endpoint (caches ALL returned CDN mirror
  //    URLs into bd_cdn_pool for EWMA health scoring & slow-node failover).
  HttpRequest req;
  req.url = pcs_file_url(cfg_.upload_base_url, "locatedownload") +
            "&app_id=250528&ver=4.0&dtype=1&path=" + url_encode(item.id);
  if (cfg_.download_api == "crack_video") {
    req.url += "&type=M3U8_AUTO_1080";
  }
  req.allow_auth_refresh = false;
  req.add_header("User-Agent", download_user_agent(true));
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;

  std::vector<std::string> cands = extract_all_urls(doc);
  if (cands.empty()) {
    LOG_WARN("baidu locatedownload (`) returned no direct binary url for `",
             cfg_.download_api, item.id);
    return -EPROTO;
  }
  store_cdn_pool(cands);
  std::string best = pick_best_cdn_url(item.id, item.version, {});
  *cdn_url = best.empty() ? cands[0] : std::move(best);
  dlink_cache_->put(crack_dlink_key(item.id), item.version, *cdn_url,
                    baidu_cdn_ttl_us(*cdn_url));
  return 0;
}

int BaiduDriveApi::resolve_dlink(const DriveItem &item,
                                 std::string *dlink_url) {
  uint64_t fs_id = item.fs_id;
  if (fs_id == 0) {
    DriveItem fresh;
    int r = get_item(item.id, &fresh);
    if (r < 0) return r;
    fs_id = fresh.fs_id;
  }
  if (fs_id == 0) return -ENOENT;

  HttpRequest req;
  req.url = xpan_multimedia_url("filemetas") + "&fsids=%5B" +
            std::to_string(fs_id) + "%5D&dlink=1";
  req.add_header("User-Agent", kBaiduUserAgent);
  JsonNode doc;
  uint64_t fm_t0 = steady_now_us();
  int r = call_json(req, &doc);
  if (pacer_) pacer_->record_dlink_meta_us(steady_now_us() - fm_t0);
  if (r < 0) return r;

  auto list = doc["list"];
  if (!list || list.num_children() == 0) return -ENOENT;
  *dlink_url = json_str(list[(size_t)0]["dlink"]);
  if (dlink_url->empty()) {
    LOG_ERROR("baidu filemetas returned no dlink for fs_id `", fs_id);
    return -EPROTO;
  }
  return 0;
}

ssize_t BaiduDriveApi::ranged_get(const DriveItem &item, std::string url,
                                  uint64_t offset, uint64_t size,
                                  ResponseSink *sink, int *status,
                                  const std::string &ua) {
  const std::string &eff_ua = ua.empty() ? std::string(kBaiduUserAgent) : ua;
  const std::string cache_key =
      (eff_ua == kBaiduUserAgent) ? item.id : crack_dlink_key(item.id);
  for (int hop = 0; hop <= kMaxDownloadRedirects; hop++) {
    std::string eff_url = rewrite_download_host(url);
    HttpRequest req;
    req.url = eff_url;
    req.authenticated = false;
    req.follow_redirects = false;
    req.add_header("User-Agent", eff_ua);
    req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                                std::to_string(offset + size - 1));
    req.sink = sink;
    HttpResponse resp;
    uint64_t t0 = steady_now_us();
    int r = execute(req, resp);
    uint64_t dt = steady_now_us() - t0;
    if (r < 0) {
      record_cdn_health(url, 0, dt, false);
      return r;
    }
    *status = resp.status;
    if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
        resp.status == 307 || resp.status == 308) {
      if (pacer_) pacer_->record_dlink_redirect_us(dt);
      std::string loc(resp.header("Location"));
      if (loc.empty() || hop == kMaxDownloadRedirects) return -EPROTO;
      dlink_cache_->put(cache_key, item.version, loc, baidu_cdn_ttl_us(loc));
      url = std::move(loc);
      continue;
    }
    if (resp.status == 416) return 0;
    if (!resp.ok()) {
      record_cdn_health(url, 0, dt, false);
      return error_from_response(req, resp);
    }
    if (pacer_) pacer_->record_http_transfer_us(dt);
    if (eff_ua != kBaiduUserAgent) {
      std::string ct_lower = to_lower_ascii(resp.header("Content-Type"));
      if (ct_lower.find("mpegurl") != std::string::npos ||
          ct_lower.find("m3u8") != std::string::npos) {
        LOG_WARN("baidu crack endpoint returned HLS Content-Type (`) for `; rejecting",
                 ct_lower, item.id);
        record_cdn_health(url, 0, dt, false);
        return -EPROTO;
      }
    }
    maybe_record_cdn_md5(item, resp);
    uint64_t drift_total = 0;
    std::string bad_reason;
    int vr = validate_range_response(resp, offset, size, item.size,
                                     &drift_total, &bad_reason,
                                     /*require_content_range_on_206=*/false);
    if (vr < 0) {
      LOG_ERROR("baidu invalid Range response for `: ` (status=`, off=`, len=`)",
                redact_url(url), bad_reason, resp.status, offset, size);
      record_cdn_health(url, 0, dt, false);
      return vr;
    }
    if (drift_total > 0) {
      if (pacer_) pacer_->record_range_size_drift();
      LOG_WARN("baidu Content-Range total (`) differs from cached size (`) for `",
               drift_total, item.size, item.id);
    }
    record_cdn_health(url, resp.sink_bytes, dt, true);
    return static_cast<ssize_t>(resp.sink_bytes);
  }
  return -EPROTO;
}

int BaiduDriveApi::resolve_download_url(const DriveItem &item,
                                        const std::string &dlink_url,
                                        uint64_t offset, uint64_t size,
                                        ResponseSink *sink,
                                        std::string *cdn_url,
                                        ssize_t *direct_bytes) {
  *direct_bytes = -1;
  HttpRequest req;
  req.url = dlink_url;
  req.authenticated = true;
  req.follow_redirects = false;
  req.add_header("User-Agent", kBaiduUserAgent);
  req.add_header("Range", "bytes=" + std::to_string(offset) + "-" +
                              std::to_string(offset + size - 1));
  req.sink = sink;
  HttpResponse resp;
  uint64_t rt0 = steady_now_us();
  int r = execute(req, resp);
  uint64_t rdt = steady_now_us() - rt0;
  if (r < 0) return r;
  if (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
      resp.status == 307 || resp.status == 308) {
    if (pacer_) pacer_->record_dlink_redirect_us(rdt);
    *cdn_url = std::string(resp.header("Location"));
    if (cdn_url->empty()) return -EPROTO;
    dlink_cache_->put(item.id, item.version, *cdn_url,
                      baidu_cdn_ttl_us(*cdn_url));
    return 0;
  }
  if (resp.status == 416) {
    *direct_bytes = 0;
    return 0;
  }
  if (!resp.ok()) return error_from_response(req, resp);
  uint64_t ddrift = 0;
  std::string dreason;
  int dvr = validate_range_response(resp, offset, size, item.size, &ddrift,
                                    &dreason,
                                    /*require_content_range_on_206=*/false);
  if (dvr < 0) {
    LOG_ERROR("baidu direct dlink invalid Range response for `: `",
              redact_url(dlink_url), dreason);
    return dvr;
  }
  if (ddrift > 0 && pacer_) pacer_->record_range_size_drift();
  *direct_bytes = static_cast<ssize_t>(resp.sink_bytes);
  return 0;
}

ssize_t BaiduDriveApi::download(const DriveItem &item, uint64_t offset,
                                uint64_t size, ResponseSink *sink) {
  if (size == 0) return 0;

  auto try_cached = [&]() -> std::pair<bool, ssize_t> {
    if (use_crack_download()) {
      std::string crack_url;
      if (dlink_cache_->get(crack_dlink_key(item.id), item.version,
                            &crack_url)) {
        int status = 0;
        ssize_t n = ranged_get(item, crack_url, offset, size, sink, &status,
                               download_user_agent(true));
        if (n >= 0 || (status != 401 && status != 403 && status != 404 &&
                       status != 410 && n != -EACCES)) {
          return {true, n};
        }
        dlink_cache_->erase(crack_dlink_key(item.id));
      }
    }
    std::string cached_url;
    if (!dlink_cache_->get(item.id, item.version, &cached_url)) {
      return {false, 0};
    }
    int status = 0;
    ssize_t n = ranged_get(item, cached_url, offset, size, sink, &status);
    if (n >= 0 || (status != 401 && status != 403 && status != 404 &&
                   status != 410 && n != -EACCES)) {
      return {true, n};
    }
    dlink_cache_->erase(item.id);
    return {false, 0};
  };

  auto hit = try_cached();
  if (hit.first) return hit.second;

  // Single-flight coalescing across concurrent readers on the same cold file
  // so filemetas + dlink 302 only executes once instead of stampeding (covers
  // multi-second 31034 backoffs up to 30s).
  bool owns_resolve = false;
  uint64_t waited_us = 0;
  constexpr uint64_t kMaxSingleFlightWaitUs = 30ULL * 1000 * 1000;
  while (waited_us < kMaxSingleFlightWaitUs) {
    if (dlink_cache_->try_begin_resolve(item.id)) {
      owns_resolve = true;
      break;
    }
    uint64_t step_us = (waited_us < 2ULL * 1000 * 1000) ? (20ULL * 1000)
                                                       : (50ULL * 1000);
    sleep_us(step_us);
    waited_us += step_us;
    hit = try_cached();
    if (hit.first) return hit.second;
  }

  struct ResolveGuard {
    DownloadUrlCache *cache;
    std::string id;
    bool active;
    ~ResolveGuard() {
      if (active) cache->end_resolve(id);
    }
  } guard{dlink_cache_.get(), item.id, owns_resolve};

  // Re-check after winning the single-flight lock in case the previous holder
  // populated the cache right before releasing it.
  hit = try_cached();
  if (hit.first) return hit.second;

  // Opt-in crack / crack_video download API via locatedownload (with automatic
  // fallback to official filemetas+dlink if unavailable or rejected). Hold the
  // single-flight lock across any fallback into official filemetas so concurrent
  // readers do not stampede filemetas when crack CDN rejects the request.
  if (use_crack_download()) {
    std::string crack_url;
    int cr = resolve_crack_download_url(item, &crack_url);
    if (cr == 0 && !crack_url.empty()) {
      std::unordered_set<std::string> tried_urls;
      std::string cur_url = crack_url;
      ssize_t got = -EIO;
      int status = 0;
      for (int cdn_try = 0; cdn_try < 4 && !cur_url.empty(); cdn_try++) {
        tried_urls.insert(cur_url);
        status = 0;
        got = ranged_get(item, cur_url, offset, size, sink, &status,
                         download_user_agent(true));
        if (got >= 0) {
          dlink_cache_->put(crack_dlink_key(item.id), item.version, cur_url,
                            baidu_cdn_ttl_us(cur_url));
          if (guard.active) {
            dlink_cache_->end_resolve(item.id);
            guard.active = false;
          }
          return got;
        }
        std::string next_url =
            pick_best_cdn_url(item.id, item.version, tried_urls);
        if (next_url.empty()) break;
        LOG_WARN("baidu ` CDN node failed (err=`, status=`), failing over to alternate CDN mirror",
                 cfg_.download_api, got, status);
        cur_url = std::move(next_url);
      }
      if (status != 401 && status != 403 && status != 404 && status != 410 &&
          got != -EACCES && got != -EPROTO) {
        return got;
      }
      LOG_WARN("baidu ` CDN download rejected (err=`, status=`); falling back to official filemetas",
               cfg_.download_api, got, status);
      dlink_cache_->erase(crack_dlink_key(item.id));
    } else {
      LOG_WARN("baidu ` locatedownload failed (err=`); falling back to official filemetas",
               cfg_.download_api, cr);
    }
  }

  std::string dlink;
  bool used_cached_raw =
      dlink_cache_->get(raw_dlink_key(item.id), item.version, &dlink);
  if (!used_cached_raw) {
    int r = resolve_dlink(item, &dlink);
    if (r < 0) return r;
    dlink_cache_->put(raw_dlink_key(item.id), item.version, dlink,
                      kBaiduRawDlinkTtlUs);
  }

  std::string cdn_url;
  ssize_t direct = -1;
  int r =
      resolve_download_url(item, dlink, offset, size, sink, &cdn_url, &direct);
  if (r < 0 && used_cached_raw && (r == -EACCES || r == -ENOENT)) {
    erase_cached_links(item.id);
    r = resolve_dlink(item, &dlink);
    if (r == 0) {
      dlink_cache_->put(raw_dlink_key(item.id), item.version, dlink,
                        kBaiduRawDlinkTtlUs);
      r = resolve_download_url(item, dlink, offset, size, sink, &cdn_url,
                               &direct);
    }
  }
  // Release single-flight slot as soon as cdn_url is cached so waiting readers
  // can immediately download from CDN in parallel without waiting for our GET.
  if (guard.active) {
    dlink_cache_->end_resolve(item.id);
    guard.active = false;
  }
  if (r < 0) return r;
  if (direct >= 0) return direct;

  int status = 0;
  ssize_t got = ranged_get(item, cdn_url, offset, size, sink, &status);
  if (got < 0 &&
      (got == -EACCES || status == 401 || status == 403 || status == 410)) {
    // Anti-hotlink or expired sign (e.g. Baidu 31326 / 31362): evict both CDN
    // and raw dlink caches and retry once with a fresh filemetas lookup.
    erase_cached_links(item.id);
    std::string fresh_dlink;
    if (resolve_dlink(item, &fresh_dlink) == 0) {
      dlink_cache_->put(raw_dlink_key(item.id), item.version, fresh_dlink,
                        kBaiduRawDlinkTtlUs);
      std::string fresh_cdn;
      ssize_t fresh_direct = -1;
      int rr = resolve_download_url(item, fresh_dlink, offset, size, sink,
                                    &fresh_cdn, &fresh_direct);
      if (rr == 0) {
        if (fresh_direct >= 0) return fresh_direct;
        return ranged_get(item, fresh_cdn, offset, size, sink, &status);
      }
    }
  }
  return got;
}

int BaiduDriveApi::create_folder(const std::string &parent_id,
                                 std::string_view name, DriveItem *out) {
  int vr = validate_name(name);
  if (vr < 0) return vr;
  std::string remote_name = encode_name(name);
  std::string full_path = join_path(parent_id, remote_name);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  if (is_cookie_only_auth()) {
    req.url = cfg_.api_base_url + "/api/create?" + web_query_suffix(true);
    prepare_web_cookie_req(req);
  } else {
    req.url = xpan_file_url("create");
  }
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  req.body = "path=" + url_encode(full_path) + "&size=0&isdir=1&rtype=0";

  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;

  out->fs_id = static_cast<uint64_t>(json_int(doc["fs_id"], 0));
  out->id = json_str(doc["path"], full_path);
  out->name = std::string(name);
  out->parent_id = parent_id;
  out->is_dir = true;
  out->size = 0;
  time_t mt = static_cast<time_t>(json_int(doc["mtime"], time(nullptr)));
  out->mtime = timespec{mt, 0};
  out->version.clear();
  return 0;
}

int BaiduDriveApi::create_folder_batch(const std::string &parent_id,
                                       const std::vector<std::string> &names,
                                       std::vector<DriveItem> *out) {
  if (!out) return -EINVAL;
  out->clear();
  if (names.empty()) return 0;
  out->resize(names.size());
  if (names.size() == 1 || photon::CURRENT == nullptr) {
    int first_err = 0;
    for (size_t i = 0; i < names.size(); i++) {
      int r = create_folder(parent_id, names[i], &(*out)[i]);
      if (r < 0 && first_err == 0) first_err = r;
    }
    return first_err;
  }
  constexpr size_t kMaxFolderWorkers = 4;
  size_t nw = std::min(kMaxFolderWorkers, names.size());
  std::atomic<size_t> next_idx{0};
  std::atomic<int> first_err{0};
  std::vector<photon::join_handle *> jhs;
  jhs.reserve(nw);
  for (size_t w = 0; w < nw; w++) {
    jhs.push_back(photon::thread_enable_join(photon::thread_create11([&]() {
      while (true) {
        size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
        if (idx >= names.size()) break;
        int r = create_folder(parent_id, names[idx], &(*out)[idx]);
        if (r < 0) {
          int expected = 0;
          first_err.compare_exchange_strong(expected, r,
                                            std::memory_order_relaxed);
        }
      }
    })));
  }
  for (auto *jh : jhs) photon::thread_join(jh);
  return first_err.load(std::memory_order_relaxed);
}

int BaiduDriveApi::upload_new(const std::string &parent_id,
                              std::string_view name, UploadSource *src,
                              DriveItem *out, UploadSessionState *state) {
  int vr = validate_name(name);
  if (vr < 0) return vr;
  std::string remote_name = encode_name(name);
  return upload_path(join_path(parent_id, remote_name), src, out, state);
}

int BaiduDriveApi::upload_replace(const DriveItem &item, UploadSource *src,
                                  DriveItem *out, UploadSessionState *state,
                                  const std::string * /*expected_version*/) {
  return upload_path(item.id, src, out, state);
}

std::vector<std::string> BaiduDriveApi::resolve_upload_candidates(
    const std::string &full_path, const std::string &uploadid,
    const CancelTokenPtr &cancel) {
  std::vector<std::string> candidates;
  if (!cfg_.use_dynamic_upload_api) {
    candidates.push_back(cfg_.upload_base_url);
    return candidates;
  }

  auto add_candidate = [&](std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty()) return;
    if (!is_allowed_baidu_upload_url(s, cfg_.upload_base_url)) {
      LOG_WARN("baidu locateupload rejected untrusted upload server `",
               redact_url(s));
      return;
    }
    if (std::find(candidates.begin(), candidates.end(), s) ==
        candidates.end()) {
      candidates.push_back(std::move(s));
    }
  };

  HttpRequest req;
  req.url = cfg_.upload_base_url +
            "/rest/2.0/pcs/file?method=locateupload&appid=250528&uploadid=" +
            url_encode(uploadid) + "&path=" + url_encode(full_path) +
            "&upload_version=2.0";
  req.accept_gzip = true;
  req.cancel_token = cancel;
  attach_cookie_auth(req);
  HttpResponse resp;
  int r = execute(req, resp, false);
  if (r == 0 && resp.ok()) {
    auto doc = parse_json(resp.body);
    if (doc) {
      bool want_https =
          cfg_.upload_base_url.compare(0, 8, "https://") == 0;
      auto servers = doc["servers"];
      for (size_t i = 0; servers && i < servers.num_children(); i++) {
        std::string s = json_str(servers[i]["server"]);
        if (s.empty()) s = json_str(servers[i]);
        if (!s.empty()) add_candidate(std::move(s));
      }
      auto bak_servers = doc["bak_servers"];
      for (size_t i = 0; bak_servers && i < bak_servers.num_children(); i++) {
        std::string s = json_str(bak_servers[i]["server"]);
        if (s.empty()) s = json_str(bak_servers[i]);
        if (!s.empty()) add_candidate(std::move(s));
      }
      std::string host = json_str(doc["host"]);
      if (!host.empty()) {
        if (host.find("://") == std::string::npos) {
          add_candidate((want_https ? "https://" : "http://") + host);
        } else {
          add_candidate(std::move(host));
        }
      }
    }
  }
  bool had_located = !candidates.empty();
  add_candidate(cfg_.upload_base_url);
  if (candidates.empty()) candidates.push_back(cfg_.upload_base_url);
  if (had_located) {
    LOG_INFO("baidu locateupload selected upload server ` (` candidates) for uploadid",
             candidates[0], candidates.size());
  }
  return candidates;
}

void BaiduDriveApi::probe_vip_tier(int64_t *vip_type_out,
                                   uint64_t *tier_max_slice_out) {
  uint64_t now = steady_now_us();
  bool should_probe = false;
  for (int wait = 0; wait < 50; wait++) {
    {
      std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
      if (provider_shared_->bd_vip_expire_at_us > now) {
        if (vip_type_out) *vip_type_out = provider_shared_->bd_vip_type;
        if (tier_max_slice_out) {
          *tier_max_slice_out = provider_shared_->bd_detected_slice_size > 0
                                    ? provider_shared_->bd_detected_slice_size
                                    : kBaiduSliceNormal;
        }
        return;
      }
      if (!provider_shared_->bd_vip_probing) {
        provider_shared_->bd_vip_probing = true;
        should_probe = true;
        break;
      }
    }
    sleep_us(20 * 1000);
    now = steady_now_us();
  }
  if (!should_probe) {
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    if (vip_type_out) *vip_type_out = provider_shared_->bd_vip_type;
    if (tier_max_slice_out) {
      *tier_max_slice_out = provider_shared_->bd_detected_slice_size > 0
                                ? provider_shared_->bd_detected_slice_size
                                : kBaiduSliceNormal;
    }
    return;
  }

  int64_t probed_vip = -1;
  uint64_t probed_slice = kBaiduSliceNormal;
  HttpRequest req;
  req.url = xpan_nas_url("uinfo") + "&vip_version=v2";
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r == 0 && doc) {
    probed_vip = json_int(doc["vip_type"], 0);
    if (probed_vip >= 2) {
      probed_slice = kBaiduSliceSvip;
    } else if (probed_vip == 1) {
      probed_slice = kBaiduSliceVip;
    } else {
      probed_slice = kBaiduSliceNormal;
    }
    LOG_INFO("baidu uinfo vip_type=`, tier max slice ` MiB", probed_vip,
             probed_slice / (1024 * 1024));
  }

  uint64_t done_now = steady_now_us();
  {
    std::lock_guard<std::mutex> lk(provider_shared_->bd_mu);
    provider_shared_->bd_vip_probing = false;
    provider_shared_->bd_vip_type = probed_vip;
    provider_shared_->bd_detected_slice_size = probed_slice;
    provider_shared_->bd_vip_expire_at_us =
        done_now + (probed_vip >= 0 ? kVipSuccessTtlUs : kVipFailTtlUs);
  }
  if (vip_type_out) *vip_type_out = probed_vip;
  if (tier_max_slice_out) *tier_max_slice_out = probed_slice;
}

uint64_t BaiduDriveApi::effective_slice_size(uint64_t total) {
  auto warn_file_limit = [&](int64_t vip_type) {
    if (vip_type < 0) return;
    uint64_t cap = (vip_type >= 2)
                       ? kBaiduMaxFileSvip
                       : (vip_type == 1 ? kBaiduMaxFileVip : kBaiduMaxFileFree);
    if (total > cap) {
      LOG_WARN("baidu upload size ` bytes exceeds typical vip_type=` single-file cap (` GiB)",
               total, vip_type, cap / (1024ULL * 1024 * 1024));
    }
  };

  if (cfg_.upload_chunk_size_explicit ||
      cfg_.upload_chunk_size != kBaiduSliceNormal) {
    uint64_t sz = cfg_.upload_chunk_size;
    if (sz > kBaiduSliceNormal) {
      int64_t vip_type = -1;
      uint64_t tier_max = kBaiduSliceNormal;
      probe_vip_tier(&vip_type, &tier_max);
      warn_file_limit(vip_type);
      if (vip_type >= 0 && sz > tier_max) {
        LOG_WARN("baidu clamping configured upload_chunk_size (` MiB) to vip_type=` tier max (` MiB)",
                 sz / (1024 * 1024), vip_type, tier_max / (1024 * 1024));
        sz = tier_max;
      }
    }
    return sz;
  }
  if (total <= kBaiduSliceNormal) {
    return kBaiduSliceNormal;
  }
  int64_t vip_type = -1;
  uint64_t max_slice = kBaiduSliceNormal;
  probe_vip_tier(&vip_type, &max_slice);
  warn_file_limit(vip_type);
  if (!cfg_.low_bandwidth_upload_mode) {
    return max_slice;
  }
  // Low-bandwidth mode: start at 4 MiB and only step up by +1 MiB when file
  // size exceeds kBaiduMaxSlices * slice (up to VIP/SVIP cap).
  uint64_t slice = kBaiduSliceNormal;
  while (slice < max_slice && total > kBaiduMaxSlices * slice) {
    slice = std::min<uint64_t>(max_slice, slice + kBaiduSliceStep);
  }
  return slice;
}

int BaiduDriveApi::try_single_rtt_upload(const std::string &full_path,
                                         UploadSource *src,
                                         const std::string &content_md5,
                                         time_t submitted_mtime,
                                         const CancelTokenPtr &cancel,
                                         DriveItem *out, bool *supported_out) {
  *supported_out = false;
  const uint64_t total = src->size();
  std::string boundary =
      "----ossfs2baidusingle" + std::to_string(steady_now_us());
  std::string prefix =
      "--" + boundary +
      "\r\nContent-Disposition: form-data; name=\"file\"; "
      "filename=\"data\"\r\nContent-Type: application/octet-stream\r\n\r\n";
  std::string suffix = "\r\n--" + boundary + "--\r\n";
  MultipartSliceSource multi(std::move(prefix), src, 0, total,
                             std::move(suffix));

  HttpRequest up_req;
  up_req.method = HttpMethod::kPost;
  up_req.url = pcs_file_url(cfg_.upload_base_url, "upload") +
               "&path=" + url_encode(full_path) + "&ondup=overwrite";
  up_req.add_header("Content-Type",
                    "multipart/form-data; boundary=" + boundary);
  up_req.body_source = &multi;
  up_req.body_offset = 0;
  up_req.body_size = multi.size();
  up_req.cancel_token = cancel;
  if (cfg_.upload_slice_timeout_sec > 0) {
    up_req.timeout_us = cfg_.upload_slice_timeout_sec * 1000000ULL;
  }

  HttpResponse resp;
  int r = execute(up_req, resp);
  if (r < 0) {
    *supported_out = true;
    return r;
  }
  if (resp.status == 404 || resp.status == 405 || resp.status == 501) {
    // Endpoint not available on this server/mock; fall back to 3-step upload.
    return 0;
  }
  auto doc = parse_json(resp.body);
  if (!doc) {
    if (!resp.ok()) {
      *supported_out = true;
      return error_from_response(up_req, resp);
    }
    return 0;
  }
  int64_t code = 0;
  std::string msg;
  if (extract_baidu_error(doc, &code, &msg)) {
    if (code == 2 || code == 31064 || code == 31024) {
      return 0;
    }
    *supported_out = true;
    return error_from_response(up_req, resp);
  }
  if (!resp.ok()) {
    *supported_out = true;
    return error_from_response(up_req, resp);
  }

  std::string got_md5 = json_str(doc["md5"]);
  if (!cfg_.skip_hash_check && !got_md5.empty() && is_hex_md5(got_md5) &&
      !ascii_equals_ignore_case(got_md5, content_md5)) {
    LOG_ERROR("baidu single-RTT upload md5 mismatch for `: expected `, got `",
              full_path, content_md5, got_md5);
    *supported_out = true;
    return -EIO;
  }

  std::string_view parent_sv, name_sv;
  split_path(full_path, &parent_sv, &name_sv);
  out->fs_id = static_cast<uint64_t>(json_int(doc["fs_id"], 0));
  out->id = json_str(doc["path"], full_path);
  out->name = decode_name(name_sv);
  out->parent_id = std::string(parent_sv);
  out->is_dir = false;
  out->size = static_cast<uint64_t>(json_int(doc["size"], total));
  time_t server_mt = static_cast<time_t>(json_int(doc["mtime"], submitted_mtime));
  out->mtime = timespec{server_mt, 0};
  out->content_hash = got_md5;
  out->local_content_md5 = content_md5;
  out->version = !got_md5.empty()
                     ? got_md5
                     : (std::to_string(server_mt) + ":" +
                        std::to_string(out->size));
  *supported_out = true;
  return 0;
}

int BaiduDriveApi::upload_path(const std::string &full_path, UploadSource *src,
                               DriveItem *out, UploadSessionState *state) {
  erase_cached_links(full_path);
  const CancelTokenPtr cancel = state ? state->cancel_token : nullptr;
  if (cancel && cancel->is_cancelled()) return -ECANCELED;

  const uint64_t total = src->size();
  const uint64_t slice_size = effective_slice_size(total);
  const uint64_t num_slices =
      total == 0 ? 1 : (total + slice_size - 1) / slice_size;
  if (num_slices > kBaiduMaxSlices) {
    LOG_ERROR(
        "baidu upload of ` (` bytes) requires ` slices, exceeding the `-slice limit at ` B/slice",
        full_path, total, num_slices, kBaiduMaxSlices, slice_size);
    return -EFBIG;
  }

  std::vector<std::string> block_md5s;
  std::string content_md5;
  std::string slice_md5;
  int herr = compute_baidu_upload_hashes(src, slice_size, &block_md5s,
                                         &content_md5, &slice_md5);
  if (herr < 0) return herr;
  std::string block_list_json = build_block_list_json(block_md5s);
  const time_t submitted_mtime = time(nullptr);
  const size_t max_workers =
      std::clamp<size_t>(cfg_.upload_concurrency, 1, 16);

  auto upload_slices = [&](const std::string &uploadid,
                           const std::vector<uint64_t> &parts,
                           const std::string &pinned_base,
                           bool has_committed_parts,
                           bool *uploadid_expired_out) -> int {
    if (uploadid_expired_out) *uploadid_expired_out = false;
    if (parts.empty()) return 0;

    // Enforce strict per-uploadid PCS host affinity (OpenList #1609/#1455):
    // - Never cache locateupload across distinct uploadids.
    // - On resume with persisted upload_base, stay on that exact server.
    // - Failover across locateupload candidates is ONLY allowed before the
    //   first slice is committed; once any slice lands on a PCS server, all
    //   remaining slices for this uploadid stay pinned to that server.
    std::vector<std::string> candidates;
    if (!pinned_base.empty() &&
        is_allowed_baidu_upload_url(pinned_base, cfg_.upload_base_url)) {
      candidates.push_back(pinned_base);
    } else {
      candidates = resolve_upload_candidates(full_path, uploadid, cancel);
    }
    if (candidates.empty()) candidates.push_back(cfg_.upload_base_url);

    size_t active_idx = 0;
    bool host_locked = has_committed_parts || candidates.size() <= 1;
    photon::mutex host_mu;

    auto upload_one = [&](uint64_t partseq, bool *part_expired) -> int {
      if (part_expired) *part_expired = false;
      if (cancel && cancel->is_cancelled()) return -ECANCELED;
      uint64_t off = partseq * slice_size;
      uint64_t len = std::min<uint64_t>(slice_size, total - off);

      for (int md5_try = 0; md5_try < 3; md5_try++) {
        size_t my_idx = 0;
        {
          SCOPED_LOCK(host_mu);
          my_idx = active_idx;
        }
        bool retry_md5 = false;
        while (true) {
          if (cancel && cancel->is_cancelled()) return -ECANCELED;
          const std::string &active_base = candidates[my_idx];
          std::string boundary = "----ossfs2baidu" + std::to_string(partseq) +
                                 "x" + std::to_string(steady_now_us());
          std::string prefix =
              "--" + boundary +
              "\r\nContent-Disposition: form-data; name=\"file\"; "
              "filename=\"slice\"\r\nContent-Type: application/octet-stream\r\n\r\n";
          std::string suffix = "\r\n--" + boundary + "--\r\n";

          MultipartSliceSource multi(std::move(prefix), src, off, len,
                                     std::move(suffix));
          HttpRequest up_req;
          up_req.method = HttpMethod::kPost;
          up_req.url = pcs_superfile_url(active_base) + "&type=tmpfile&path=" +
                       url_encode(full_path) + "&uploadid=" +
                       url_encode(uploadid) + "&partseq=" +
                       std::to_string(partseq);
          up_req.add_header("Content-Type",
                            "multipart/form-data; boundary=" + boundary);
          up_req.body_source = &multi;
          up_req.body_offset = 0;
          up_req.body_size = multi.size();
          up_req.cancel_token = cancel;
          if (cfg_.upload_slice_timeout_sec > 0) {
            up_req.timeout_us = cfg_.upload_slice_timeout_sec * 1000000ULL;
          }

          JsonNode up_doc;
          bool expired = false;
          int r = call_json(up_req, &up_doc, &expired);
          if (r < 0) {
            if (r == -ECANCELED) return -ECANCELED;
            if (expired) {
              if (part_expired) *part_expired = true;
              return r;
            }
            bool can_failover = false;
            size_t next_idx = my_idx;
            {
              SCOPED_LOCK(host_mu);
              if (!host_locked && r != -EACCES && r != -EINVAL &&
                  r != -ENOENT) {
                if (active_idx == my_idx &&
                    active_idx + 1 < candidates.size()) {
                  active_idx++;
                }
                if (active_idx != my_idx) {
                  next_idx = active_idx;
                  can_failover = true;
                }
              }
            }
            if (can_failover) {
              LOG_WARN("baidu superfile2 failed before commit on ` (err=`), switching uploadid to `",
                       active_base, r, candidates[next_idx]);
              my_idx = next_idx;
              continue;
            }
            return r;
          }

          std::string got_md5 = json_str(up_doc["md5"]);
          if (!cfg_.skip_hash_check && !got_md5.empty() &&
              !ascii_equals_ignore_case(got_md5, block_md5s[partseq])) {
            LOG_WARN("baidu slice ` md5 mismatch (try `/3): expected `, got `",
                     partseq, md5_try + 1, block_md5s[partseq], got_md5);
            retry_md5 = true;
            break;
          }

          {
            SCOPED_LOCK(host_mu);
            host_locked = true;
            active_idx = my_idx;
            if (state && state->upload_base != candidates[my_idx]) {
              state->upload_base = candidates[my_idx];
            }
          }
          return 0;
        }
        if (!retry_md5) return -EIO;
      }
      LOG_ERROR("baidu slice ` md5 mismatch persisted after 3 attempts",
                partseq);
      return -EIO;
    };

    auto record_part = [&](uint64_t partseq) {
      if (!state) return;
      uint64_t off = partseq * slice_size;
      uint64_t len = std::min<uint64_t>(slice_size, total - off);
      if (std::find(state->uploaded_parts.begin(),
                    state->uploaded_parts.end(),
                    partseq) == state->uploaded_parts.end()) {
        state->uploaded_parts.push_back(partseq);
        std::sort(state->uploaded_parts.begin(), state->uploaded_parts.end());
        state->committed_offset += len;
      }
      state->emit_checkpoint();
    };

    // If multiple workers and multiple locateupload candidates exist before
    // any slice is committed, upload parts[0] first so host affinity is locked
    // cleanly before fanning out parallel workers (prevents splitting slices
    // across two PCS servers).
    size_t start_pos = 0;
    if (!host_locked && parts.size() > 1 && max_workers > 1 &&
        photon::CURRENT != nullptr) {
      bool expired = false;
      int r = upload_one(parts[0], &expired);
      if (r < 0) {
        if (expired && uploadid_expired_out) *uploadid_expired_out = true;
        return r;
      }
      record_part(parts[0]);
      start_pos = 1;
    }

    if (parts.size() - start_pos <= 1 || max_workers <= 1 || !photon::CURRENT) {
      for (size_t i = start_pos; i < parts.size(); i++) {
        bool expired = false;
        int r = upload_one(parts[i], &expired);
        if (r < 0) {
          if (expired && uploadid_expired_out) *uploadid_expired_out = true;
          return r;
        }
        record_part(parts[i]);
      }
      return 0;
    }

    // Parallel slice upload across Photon coroutines on the current vCPU.
    const size_t workers =
        std::min<size_t>(max_workers, parts.size() - start_pos);
    size_t next_idx = start_pos;
    int first_err = 0;
    bool any_expired = false;
    photon::mutex state_mu;
    photon::semaphore done(0);
    for (size_t w = 0; w < workers; w++) {
      photon::thread_create11([&]() {
        DEFER(done.signal(1));
        while (true) {
          uint64_t partseq = 0;
          {
            SCOPED_LOCK(state_mu);
            if (first_err < 0 || next_idx >= parts.size() ||
                (cancel && cancel->is_cancelled())) {
              if (first_err == 0 && cancel && cancel->is_cancelled()) {
                first_err = -ECANCELED;
              }
              break;
            }
            partseq = parts[next_idx++];
          }
          bool expired = false;
          int r = upload_one(partseq, &expired);
          SCOPED_LOCK(state_mu);
          if (r < 0) {
            if (expired) any_expired = true;
            if (first_err == 0) first_err = r;
            break;
          }
          record_part(partseq);
        }
      });
    }
    done.wait(workers);
    if (any_expired && uploadid_expired_out) *uploadid_expired_out = true;
    return first_err;
  };

  auto commit_create = [&](const std::string &uploadid,
                           bool *uploadid_expired_out) -> int {
    if (uploadid_expired_out) *uploadid_expired_out = false;
    HttpRequest cr_req;
    cr_req.method = HttpMethod::kPost;
    if (is_cookie_only_auth()) {
      cr_req.url = cfg_.api_base_url + "/api/create?" + web_query_suffix(true);
      prepare_web_cookie_req(cr_req);
    } else {
      cr_req.url = xpan_file_url("create");
    }
    cr_req.add_header("Content-Type", "application/x-www-form-urlencoded");
    cr_req.cancel_token = cancel;
    cr_req.body = "path=" + url_encode(full_path) +
                  "&size=" + std::to_string(total) + "&isdir=0&rtype=3" +
                  "&local_ctime=" + std::to_string(submitted_mtime) +
                  "&local_mtime=" + std::to_string(submitted_mtime) +
                  "&block_list=" + url_encode(block_list_json);
    if (!uploadid.empty()) {
      cr_req.body += "&uploadid=" + url_encode(uploadid);
    }

    JsonNode cr_doc;
    int r = call_json(cr_req, &cr_doc, uploadid_expired_out);
    if (r < 0) return r;

    std::string_view parent_sv, name_sv;
    split_path(full_path, &parent_sv, &name_sv);
    out->fs_id = static_cast<uint64_t>(json_int(cr_doc["fs_id"], 0));
    out->id = json_str(cr_doc["path"], full_path);
    out->name = decode_name(name_sv);
    out->parent_id = std::string(parent_sv);
    out->is_dir = false;
    out->size = static_cast<uint64_t>(json_int(cr_doc["size"], total));
    // Preserve our submitted local_mtime instead of drifting to Baidu's
    // response server wall-clock mtime (OpenList baidu_netdisk fix).
    out->mtime = timespec{submitted_mtime, 0};
    out->content_hash = json_str(cr_doc["md5"]);
    out->local_content_md5 = content_md5;
    out->version = out->content_hash;
    if (out->version.empty()) {
      out->version =
          (block_md5s.size() == 1)
              ? block_md5s[0]
              : (std::to_string(submitted_mtime) + ":" +
                 std::to_string(out->size));
    }
    return 0;
  };

  // Fast path: under /apps/, small files <= min(upload_cutoff, 2 GiB) can
  // complete in a single RTT via pcs/file?method=upload (gracefully falling
  // back to precreate+superfile2+create if unsupported on the server).
  const uint64_t single_rtt_cap =
      std::min<uint64_t>(cfg_.upload_cutoff, kBaiduSingleRttMaxBytes);
  if ((!state || state->session_url.empty()) && total > 0 &&
      single_rtt_cap > 0 && total <= single_rtt_cap &&
      full_path.compare(0, 6, "/apps/") == 0) {
    bool supported = false;
    int sr = try_single_rtt_upload(full_path, src, content_md5, submitted_mtime,
                                   cancel, out, &supported);
    if (supported) return sr;
  }

  // Resume path: if a persisted uploadid is available, upload only the
  // remaining slices to the persisted upload_base and commit. Fall back to
  // fresh precreate if uploadid expired or blocks went missing (31363).
  if (state && !state->session_url.empty() && total > 0) {
    std::unordered_set<uint64_t> done_parts(state->uploaded_parts.begin(),
                                            state->uploaded_parts.end());
    std::vector<uint64_t> remaining;
    for (uint64_t i = 0; i < block_md5s.size(); i++) {
      if (done_parts.count(i) == 0) remaining.push_back(i);
    }
    bool expired = false;
    int r = upload_slices(state->session_url, remaining, state->upload_base,
                          !done_parts.empty(), &expired);
    if (r == 0) {
      r = commit_create(state->session_url, &expired);
    }
    if (r == 0 || r == -ECANCELED) return r;
    if (!expired && r != -ENOENT && r != -EINVAL) return r;
    LOG_WARN("baidu saved uploadid rejected (err=`), restarting precreate", r);
    state->session_url.clear();
    state->upload_base.clear();
    state->uploaded_parts.clear();
    state->committed_offset = 0;
    state->emit_checkpoint();
  }

  for (int upload_attempt = 0; upload_attempt < 2; upload_attempt++) {
    if (cancel && cancel->is_cancelled()) return -ECANCELED;
    // Step 1: precreate. On retry after mid-upload uploadid expiration, omit
    // content-md5/slice-md5 so Baidu allocates a clean fresh uploadid.
    HttpRequest pre_req;
    pre_req.method = HttpMethod::kPost;
    if (is_cookie_only_auth()) {
      pre_req.url =
          cfg_.api_base_url + "/api/precreate?" + web_query_suffix(true);
      prepare_web_cookie_req(pre_req);
    } else {
      pre_req.url = xpan_file_url("precreate");
    }
    pre_req.add_header("Content-Type", "application/x-www-form-urlencoded");
    pre_req.cancel_token = cancel;
    pre_req.body = "path=" + url_encode(full_path) +
                   "&size=" + std::to_string(total) +
                   "&isdir=0&autoinit=1&rtype=3" +
                   "&local_ctime=" + std::to_string(submitted_mtime) +
                   "&local_mtime=" + std::to_string(submitted_mtime) +
                   "&block_list=" + url_encode(block_list_json);
    if (total > 0 && upload_attempt == 0) {
      pre_req.body += "&content-md5=" + url_encode(content_md5) +
                      "&slice-md5=" + url_encode(slice_md5);
    }

    JsonNode pre_doc;
    int r = call_json(pre_req, &pre_doc);
    if (r < 0) return r;

    int64_t return_type = json_int(pre_doc["return_type"], 1);
    std::string uploadid = json_str(pre_doc["uploadid"]);

    // Rapid upload hit with info already materialized and no create call needed.
    if (return_type == 2 && pre_doc["info"]) {
      std::string_view p_sv, n_sv;
      split_path(full_path, &p_sv, &n_sv);
      if (parse_list_entry(pre_doc["info"], std::string(p_sv),
                           cfg_.encode_filenames, out)) {
        out->mtime = timespec{submitted_mtime, 0};
        out->local_content_md5 = content_md5;
        if (out->version.empty() && !block_md5s.empty()) {
          out->version = block_md5s[0];
        }
        return 0;
      }
    }

    // Step 2: upload slices via superfile2.
    bool expired = false;
    if (total > 0 && return_type != 2) {
      if (uploadid.empty()) {
        LOG_ERROR("baidu precreate returned no uploadid for `", full_path);
        return -EPROTO;
      }
      if (state) {
        state->session_url = uploadid;
        state->upload_base.clear();
        state->uploaded_parts.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      std::vector<uint64_t> parts;
      auto bl = pre_doc["block_list"];
      if (bl && bl.num_children() > 0) {
        for (size_t i = 0; i < bl.num_children(); i++) {
          int64_t idx = json_int(bl[i], -1);
          if (idx >= 0 && static_cast<size_t>(idx) < block_md5s.size()) {
            parts.push_back(static_cast<uint64_t>(idx));
          }
        }
      } else {
        for (size_t i = 0; i < block_md5s.size(); i++) parts.push_back(i);
      }
      r = upload_slices(uploadid, parts, "", false, &expired);
      if (r < 0) {
        if (expired && upload_attempt == 0) {
          LOG_WARN("baidu uploadid expired mid-upload for `; restarting from scratch",
                   full_path);
          if (state) {
            state->session_url.clear();
            state->upload_base.clear();
            state->uploaded_parts.clear();
            state->committed_offset = 0;
            state->emit_checkpoint();
          }
          continue;
        }
        return r;
      }
    }

    // Step 3: create / commit the file (PutRapid direct-create omits uploadid
    // when precreate returned return_type == 2 without info).
    r = commit_create(return_type == 2 ? std::string{} : uploadid, &expired);
    if (r < 0 && expired && upload_attempt == 0) {
      LOG_WARN("baidu uploadid expired or block missed during create for `; restarting from scratch",
               full_path);
      if (state) {
        state->session_url.clear();
        state->upload_base.clear();
        state->uploaded_parts.clear();
        state->committed_offset = 0;
        state->emit_checkpoint();
      }
      continue;
    }
    return r;
  }
  return -EIO;
}

int BaiduDriveApi::poll_async_task(const std::string &taskid,
                                   bool ignore_enoent) {
  uint64_t delay_us = std::min<uint64_t>(100ULL * 1000,
                                         std::max<uint64_t>(1000ULL,
                                                            retry_.base_delay_us));
  uint64_t max_delay_us =
      std::min<uint64_t>(1000ULL * 1000, retry_.max_delay_us);
  uint64_t elapsed_us = 0;
  constexpr uint64_t kMaxPollUs = 60ULL * 1000 * 1000;
  // Real Baidu Netdisk exposes async filemanager task polling at
  // /share/taskquery?taskid=...&access_token=... (xpan/file?method=taskquery
  // returns HTTP 500 error_code=31296). Fall back to xpan only if /share returns
  // 404 (e.g. custom mock servers).
  bool use_xpan_fallback = false;

  while (elapsed_us < kMaxPollUs) {
    sleep_us(delay_us);
    elapsed_us += delay_us;
    if (delay_us < max_delay_us) {
      delay_us = std::min<uint64_t>(delay_us * 2, max_delay_us);
    }

    HttpRequest qreq;
    qreq.url =
        (use_xpan_fallback
             ? (xpan_file_url("taskquery") + "&taskid=")
             : (cfg_.api_base_url + "/share/taskquery?taskid=")) +
        url_encode(taskid);
    qreq.allow_auth_refresh = use_xpan_fallback;
    if (!use_xpan_fallback && !cfg_.cookie_bduss.empty()) {
      prepare_web_cookie_req(qreq);
    } else {
      attach_cookie_auth(qreq);
    }
    HttpResponse resp;
    int r = execute(qreq, resp);
    if (r < 0) return r;
    if (resp.status == 404 && !use_xpan_fallback) {
      use_xpan_fallback = true;
      continue;
    }
    if (!resp.ok()) return error_from_response(qreq, resp);

    auto doc = parse_json(resp.body);
    if (!doc) return -EPROTO;
    int64_t code = 0;
    std::string msg;
    if (extract_baidu_error(doc, &code, &msg)) {
      if (!use_xpan_fallback && (code == 2 || code == -6 || code == 31066)) {
        use_xpan_fallback = true;
        continue;
      }
      if (use_xpan_fallback && (code == 2 || code == -6)) {
        LOG_ERROR("baidu taskquery failed on both /share and xpan endpoints (errno=`) for taskid `",
                  code, taskid);
        return code == -6 ? -EACCES : -EIO;
      }
      return baidu_errno_to_posix(code);
    }

    std::string status = json_str(doc["status"]);
    int64_t task_errno = json_int(doc["task_errno"], 0);
    if (status == "pending" || status == "running") {
      continue;
    }
    if (status == "failed") {
      return task_errno != 0 ? baidu_errno_to_posix(task_errno) : -EIO;
    }
    if (status == "success" || status == "finish" || status == "completed" ||
        status.empty()) {
      if (task_errno != 0 &&
          !(ignore_enoent && (task_errno == -9 || task_errno == 31066))) {
        return baidu_errno_to_posix(task_errno);
      }
      return 0;
    }
  }
  LOG_ERROR("baidu async filemanager task ` timed out", taskid);
  return -ETIMEDOUT;
}

int BaiduDriveApi::run_filemanager(std::string_view opera,
                                   const std::string &filelist,
                                   bool prefer_async, bool ignore_enoent,
                                   const std::string &extra_params) {
  bool use_web_cookie = is_cookie_only_auth();
  for (int attempt = 1; attempt <= 4; attempt++) {
    HttpRequest req;
    req.method = HttpMethod::kPost;
    if (use_web_cookie) {
      req.url = cfg_.api_base_url + "/api/filemanager?opera=" +
                std::string(opera) + "&" + web_query_suffix(true);
      prepare_web_cookie_req(req);
    } else {
      req.url = xpan_file_url("filemanager") + "&opera=" + std::string(opera);
    }
    req.add_header("Content-Type", "application/x-www-form-urlencoded");
    req.body = "async=" + std::string(prefer_async ? "2" : "1") + extra_params +
               "&filelist=" + url_encode(filelist);

    JsonNode doc;
    int r = call_json(req, &doc, nullptr, /*allow_filemanager_errno12=*/true);
    if (r == -ENOENT && ignore_enoent) return 0;
    if (r == -EACCES && !use_web_cookie && !cfg_.cookie_bduss.empty() &&
        attempt < 4) {
      // Paired OAuth+Cookie fallback: Baidu Open Platform returns errno=20020 /
      // 31064 on xpan filemanager outside /apps/<app_name>; retry via web
      // /api/filemanager authenticated with BDUSS/STOKEN + bdstoken.
      LOG_WARN("baidu xpan filemanager ` returned -EACCES; falling back to Cookie /api/filemanager",
               opera);
      use_web_cookie = true;
      continue;
    }
    if (r < 0) return r;

    // Check if Baidu scheduled an asynchronous background task and returned a
    // taskid (either numeric or string).
    std::string taskid;
    if (doc["taskid"]) {
      int64_t tid_num = json_int(doc["taskid"], 0);
      if (tid_num > 0) {
        taskid = std::to_string(tid_num);
      } else {
        std::string tid_str = json_str(doc["taskid"]);
        if (!tid_str.empty() && tid_str != "0") taskid = std::move(tid_str);
      }
    }
    if (!taskid.empty()) {
      return poll_async_task(taskid, ignore_enoent);
    }

    auto info = doc["info"];
    int first_err = 0;
    bool inner_throttled = false;
    for (size_t i = 0; info && i < info.num_children(); i++) {
      int64_t item_err = json_int(info[i]["errno"], 0);
      if (item_err == 31034 || item_err == 12 || item_err == 6 ||
          item_err == 20012) {
        inner_throttled = true;
      }
      if (item_err != 0 &&
          !(ignore_enoent && (item_err == -9 || item_err == 31066))) {
        if (first_err == 0) first_err = baidu_errno_to_posix(item_err);
      }
    }
    if (inner_throttled && attempt < 4) {
      uint64_t delay_us = retry_.delay_us(attempt);
      if (pacer_) pacer_->notify_throttle(delay_us);
      LOG_WARN("baidu filemanager ` hit inner rate limit; retrying (attempt `/4)",
               opera, attempt);
      sleep_us(delay_us);
      continue;
    }
    return first_err;
  }
  return -EAGAIN;
}

int BaiduDriveApi::move(const DriveItem &item, const std::string &new_parent_id,
                        std::string_view new_name, DriveItem *out) {
  int vr = validate_name(new_name);
  if (vr < 0) return vr;
  std::string remote_new_name = encode_name(new_name);
  std::string_view old_parent_sv, old_name_sv;
  split_path(item.id, &old_parent_sv, &old_name_sv);
  std::string target_parent =
      new_parent_id.empty() ? std::string(old_parent_sv) : new_parent_id;

  bool same_parent = (target_parent == old_parent_sv);
  std::string filelist;
  if (same_parent) {
    filelist = "[{\"path\":\"" + json_escape(item.id) + "\",\"newname\":\"" +
               json_escape(remote_new_name) + "\",\"ondup\":\"overwrite\"}]";
  } else {
    filelist = "[{\"path\":\"" + json_escape(item.id) + "\",\"dest\":\"" +
               json_escape(target_parent) + "\",\"newname\":\"" +
               json_escape(remote_new_name) + "\",\"ondup\":\"overwrite\"}]";
  }

  int r = run_filemanager(same_parent ? "rename" : "move", filelist,
                          false /*adaptive async=1 for single op*/,
                          false /*ignore_enoent*/, "&ondup=overwrite");
  if (r < 0) return r;

  erase_cached_links(item.id, item.is_dir);
  std::string dst_full = join_path(target_parent, remote_new_name);
  erase_cached_links(dst_full, item.is_dir);
  *out = item;
  out->id = std::move(dst_full);
  out->name = std::string(new_name);
  out->parent_id = target_parent;
  return 0;
}

int BaiduDriveApi::remove(const DriveItem &item) {
  std::string filelist = "[\"" + json_escape(item.id) + "\"]";
  int r = run_filemanager("delete", filelist,
                          false /*adaptive async=1 for single delete*/,
                          false /*ignore_enoent*/);
  if (r < 0) return r;
  erase_cached_links(item.id, item.is_dir);
  return 0;
}

int BaiduDriveApi::remove_batch(const std::vector<DriveItem> &items) {
  if (items.empty()) return 0;
  if (items.size() == 1) {
    int r = remove(items[0]);
    return (r == -ENOENT) ? 0 : r;
  }

  constexpr size_t kBaiduBatchDeleteMax = 100;
  for (size_t off = 0; off < items.size(); off += kBaiduBatchDeleteMax) {
    size_t end = std::min(items.size(), off + kBaiduBatchDeleteMax);
    std::string filelist = "[";
    for (size_t i = off; i < end; i++) {
      if (i > off) filelist += ',';
      filelist += '"';
      filelist += json_escape(items[i].id);
      filelist += '"';
    }
    filelist += ']';

    int r = run_filemanager("delete", filelist, true /*prefer_async for bulk*/,
                            true /*ignore_enoent*/);
    for (size_t i = off; i < end; i++) {
      erase_cached_links(items[i].id, items[i].is_dir);
    }
    if (r < 0) return r;
  }
  return 0;
}

int BaiduDriveApi::get_quota(DriveQuota *out) {
  HttpRequest req;
  req.url = cfg_.api_base_url + "/api/quota?checkfree=1&checkexpire=1";
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  int64_t total = json_int(doc["total"], 0);
  int64_t used = json_int(doc["used"], 0);
  if (total <= 0) return -ENOTSUP;
  out->total_bytes = static_cast<uint64_t>(total);
  out->used_bytes = used > 0 ? static_cast<uint64_t>(used) : 0;
  out->free_bytes = out->total_bytes > out->used_bytes
                        ? (out->total_bytes - out->used_bytes)
                        : 0;
  out->has_limit = true;
  return 0;
}

int BaiduDriveApi::copy(const DriveItem &src, const std::string &dst_parent_id,
                        std::string_view dst_name, DriveItem *out) {
  int vr = validate_name(dst_name);
  if (vr < 0) return vr;
  std::string remote_dst_name = encode_name(dst_name);
  std::string dst_full = join_path(dst_parent_id, remote_dst_name);
  if (normalize_path(src.id) == normalize_path(dst_full)) {
    return -EINVAL;
  }
  std::string filelist = "[{\"path\":\"" + json_escape(src.id) +
                         "\",\"dest\":\"" + json_escape(dst_parent_id) +
                         "\",\"newname\":\"" + json_escape(remote_dst_name) +
                         "\",\"ondup\":\"overwrite\"}]";
  int r = run_filemanager("copy", filelist,
                          false /*adaptive async=1 for single copy*/,
                          false /*ignore_enoent*/, "&ondup=overwrite");
  if (r < 0) return r;
  erase_cached_links(dst_full, src.is_dir);
  *out = src;
  out->id = dst_full;
  out->name = std::string(dst_name);
  out->parent_id = dst_parent_id;
  out->fs_id = 0;  // Refresh fs_id lazily on next download/stat if needed.
  return 0;
}

int BaiduDriveApi::create_public_link(const DriveItem &item,
                                      const ShareLinkOptions &opts,
                                      std::string *url_out,
                                      std::string *perm_id_out) {
  if (!url_out || item.fs_id == 0) return -EINVAL;
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/share/set?" + web_query_suffix(true);
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  prepare_web_cookie_req(req);
  int period = 7;
  if (!opts.expiration_iso.empty()) {
    int p = std::atoi(opts.expiration_iso.c_str());
    if (p == 0 || p == 1 || p == 7 || p == 30) period = p;
  }
  req.body = "fid_list=%5B" + std::to_string(item.fs_id) +
             "%5D&channel_list=%5B%5D&period=" + std::to_string(period);
  if (!opts.password.empty()) {
    req.body += "&schannel=4&pwd=" + url_encode(opts.password);
  } else {
    req.body += "&schannel=0";
  }
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  std::string link = json_str(doc["link"]);
  if (link.empty()) link = json_str(doc["shorturl"]);
  if (link.empty()) return -EPROTO;
  *url_out = std::move(link);
  if (perm_id_out) {
    int64_t sid = json_int(doc["shareid"], 0);
    *perm_id_out = sid > 0 ? std::to_string(sid) : json_str(doc["shareid"]);
  }
  return 0;
}

int BaiduDriveApi::revoke_permission(const DriveItem & /*item*/,
                                     const std::string &permission_id) {
  if (permission_id.empty()) return -EINVAL;
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/share/cancel?" + web_query_suffix(true);
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  prepare_web_cookie_req(req);
  req.body = "shareid_list=" + url_encode("[" + permission_id + "]");
  JsonNode doc;
  return call_json(req, &doc);
}

int BaiduDriveApi::empty_trash() {
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/api/recycle/clear?async=1&" +
            web_query_suffix(true);
  req.send_empty_body = true;
  prepare_web_cookie_req(req);
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  int64_t tid = json_int(doc["taskid"], 0);
  if (tid > 0) {
    return poll_async_task(std::to_string(tid), true);
  }
  return 0;
}

int BaiduDriveApi::untrash_item(const std::string &item_id, DriveItem *out) {
  if (item_id.empty()) return -EINVAL;
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/api/recycle/restore?async=1&" +
            web_query_suffix(true);
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  prepare_web_cookie_req(req);
  req.body = "fidlist=" + url_encode("[" + item_id + "]");
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  int64_t tid = json_int(doc["taskid"], 0);
  if (tid > 0) {
    r = poll_async_task(std::to_string(tid), false);
    if (r < 0) return r;
  }
  if (out) {
    *out = DriveItem{};
    out->id = item_id;
  }
  return 0;
}

int BaiduDriveApi::search_items(const std::string &query,
                                std::vector<DriveItem> *out) {
  if (!out) return -EINVAL;
  out->clear();
  HttpRequest req;
  req.url = xpan_file_url("search") + "&key=" + url_encode(query) +
            "&dir=" + url_encode(root_path()) + "&recursion=1&page=1&num=100";
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  auto list = doc["list"];
  for (size_t i = 0; list && i < list.num_children(); i++) {
    DriveItem it;
    if (parse_list_entry(list[i], root_path(), cfg_.encode_filenames, &it)) {
      out->push_back(std::move(it));
    }
  }
  return 0;
}

int BaiduDriveApi::rapid_upload(const std::string &parent_id,
                                std::string_view name,
                                const std::string &content_md5,
                                const std::string &slice_md5, uint64_t size,
                                DriveItem *out) {
  if (content_md5.empty() || slice_md5.empty() || size == 0) return -EINVAL;
  int vr = validate_name(name);
  if (vr < 0) return vr;
  std::string remote_name = encode_name(name);
  std::string full_path = join_path(parent_id, remote_name);
  HttpRequest req;
  req.method = HttpMethod::kPost;
  if (!cfg_.cookie_bduss.empty()) {
    req.url = cfg_.api_base_url + "/api/rapidupload?" + web_query_suffix(true);
    prepare_web_cookie_req(req);
  } else {
    req.url = pcs_file_url(cfg_.upload_base_url, "rapidupload");
  }
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  req.body = "path=" + url_encode(full_path) +
             "&content-length=" + std::to_string(size) +
             "&content-md5=" + url_encode(to_lower_ascii(content_md5)) +
             "&slice-md5=" + url_encode(to_lower_ascii(slice_md5)) + "&rtype=3";
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  if (out) {
    auto info = doc["info"];
    const JsonNode &meta = info ? info : doc;
    out->fs_id = static_cast<uint64_t>(json_int(meta["fs_id"], 0));
    out->id = json_str(meta["path"], full_path);
    out->name = std::string(name);
    out->parent_id = parent_id;
    out->is_dir = false;
    out->size = static_cast<uint64_t>(json_int(meta["size"], size));
    out->mtime = timespec{
        static_cast<time_t>(json_int(meta["mtime"], time(nullptr))), 0};
    out->content_hash = json_str(meta["md5"], to_lower_ascii(content_md5));
    out->local_content_md5 = to_lower_ascii(content_md5);
    out->version = out->content_hash;
  }
  return 0;
}

int BaiduDriveApi::transfer_share(const std::string &share_id,
                                  const std::string &from_uk,
                                  const std::string &randsk,
                                  const std::vector<uint64_t> &fs_ids,
                                  const std::string &dst_dir) {
  if (share_id.empty() || from_uk.empty() || fs_ids.empty()) return -EINVAL;
  std::string fids = "[";
  for (size_t i = 0; i < fs_ids.size(); i++) {
    if (i > 0) fids += ',';
    fids += std::to_string(fs_ids[i]);
  }
  fids += "]";
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/share/transfer?shareid=" +
            url_encode(share_id) + "&from=" + url_encode(from_uk) +
            "&ondup=newcopy&async=1&" + web_query_suffix(true);
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  prepare_web_cookie_req(
      req, randsk.empty() ? std::string()
                          : ("BDCLND=" + sanitize_cookie_val(randsk)));
  req.body = "fsidlist=" + url_encode(fids) +
             "&path=" + url_encode(dst_dir.empty() ? root_path() : dst_dir);
  JsonNode doc;
  return call_json(req, &doc);
}

int BaiduDriveApi::cloud_dl_action(const std::string &method,
                                   const std::string &source_or_task_id,
                                   const std::string &save_path,
                                   std::string *result_out) {
  if (method != "add_task" && method != "list_task" &&
      method != "cancel_task" && method != "query_task") {
    return -EINVAL;
  }
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.api_base_url + "/rest/2.0/services/cloud_dl?method=" + method +
            "&" + web_query_suffix(true);
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  prepare_web_cookie_req(req);
  if (method == "add_task") {
    if (source_or_task_id.empty()) return -EINVAL;
    std::string dst = save_path.empty() ? root_path() : save_path;
    req.body = "source_url=" + url_encode(source_or_task_id) +
               "&save_path=" + url_encode(dst);
  } else if (method == "cancel_task") {
    if (source_or_task_id.empty()) return -EINVAL;
    req.body = "task_id=" + url_encode(source_or_task_id);
  } else if (method == "query_task") {
    if (source_or_task_id.empty()) return -EINVAL;
    req.body = "task_ids=" + url_encode(source_or_task_id) + "&op_type=1";
  } else {
    req.body = "need_task_info=1&status=255&start=0&limit=50";
  }
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  int64_t code = 0;
  std::string msg;
  if (doc && extract_baidu_error(doc, &code, &msg)) {
    return error_from_response(req, resp);
  }
  if (result_out) *result_out = std::move(resp.body);
  return 0;
}

int BaiduDriveApi::get_streaming_url(const DriveItem &item,
                                     const std::string &transcode_type,
                                     std::string *m3u8_out) {
  if (!m3u8_out || item.id.empty()) return -EINVAL;
  std::string ttype =
      transcode_type.empty() ? std::string("M3U8_AUTO_1080") : transcode_type;
  HttpRequest req;
  req.url = xpan_file_url("streaming") + "&path=" + url_encode(item.id) +
            "&type=" + url_encode(ttype);
  attach_cookie_auth(req);
  HttpResponse resp;
  int r = execute(req, resp);
  if (r < 0) return r;
  if (!resp.ok()) return error_from_response(req, resp);
  auto doc = parse_json(resp.body);
  if (doc) {
    int64_t code = 0;
    std::string msg;
    if (extract_baidu_error(doc, &code, &msg)) {
      return error_from_response(req, resp);
    }
  }
  *m3u8_out = std::move(resp.body);
  return 0;
}

int BaiduDriveApi::list_by_category(int category, std::vector<DriveItem> *out,
                                    int limit) {
  if (!out || category < 1 || category > 7) return -EINVAL;
  out->clear();
  int lim = std::clamp(limit, 1, kDefaultPageSize);
  HttpRequest req;
  if (is_cookie_only_auth()) {
    req.url = cfg_.api_base_url + "/api/categorylist?" +
              web_query_suffix(false) + "&category=" + std::to_string(category) +
              "&parent_path=" + url_encode(root_path()) +
              "&recursion=1&page=1&num=" + std::to_string(lim);
    prepare_web_cookie_req(req);
  } else {
    req.url = xpan_multimedia_url("categorylist") +
              "&category=" + std::to_string(category) +
              "&parent_path=" + url_encode(root_path()) +
              "&recursion=1&start=0&limit=" + std::to_string(lim);
  }
  JsonNode doc;
  int r = call_json(req, &doc);
  if (r < 0) return r;
  auto list = doc["info"];
  if (!list) list = doc["list"];
  for (size_t i = 0; list && i < list.num_children(); i++) {
    DriveItem it;
    if (parse_list_entry(list[i], root_path(), cfg_.encode_filenames, &it)) {
      out->push_back(std::move(it));
    }
  }
  return 0;
}

int BaiduDriveApi::fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                                  std::string * /*change_token_out*/) {
  if (!id_cache || root.id.empty()) return -EINVAL;
  const std::string rpath = normalize_path(root.id);
  const std::string rprefix = (rpath == "/") ? "/" : (rpath + "/");

  std::unordered_map<std::string, std::vector<DriveItem>> children_by_dir;
  std::unordered_set<std::string> all_dirs;
  all_dirs.insert("/");

  const size_t max_fast_items =
      cfg_.fast_list_max_items > 0
          ? static_cast<size_t>(cfg_.fast_list_max_items)
          : kMaxBaiduFastListItems;
  const size_t max_bfs_dirs =
      cfg_.fast_list_max_dirs > 0
          ? static_cast<size_t>(cfg_.fast_list_max_dirs)
          : 500;
  uint64_t start = 0;
  size_t total_items = 0;
  bool completed = false;

  for (int page = 0; page < kMaxBaiduFastListPages; page++) {
    HttpRequest req;
    req.url = xpan_multimedia_url("listall") + "&path=" + url_encode(rpath) +
              "&recursion=1&start=" + std::to_string(start) + "&limit=" +
              std::to_string(kDefaultPageSize);
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) {
      if (page == 0 && (r == -EACCES || r == -EINVAL)) {
        // Real Baidu Netdisk returns errno=20020 for xpan/multimedia?method=listall
        // on paths outside /apps/<app_name>. Fall back to bounded BFS listing
        // (up to 4 concurrent Photon coroutines) so fast_list still warms the
        // entire tree in parallel on cold mount.
        LOG_INFO("baidu listall unavailable for ` (err=`); falling back to parallel BFS fast_list",
                 rpath, r);
        id_cache->put("/", root);
        const size_t kMaxBfsDirs = max_bfs_dirs;
        std::vector<std::pair<std::string, std::string>> frontier;
        frontier.push_back({rpath, "/"});
        size_t dirs_loaded = 0;
        size_t entries_loaded = 0;
        while (!frontier.empty() && dirs_loaded < kMaxBfsDirs &&
               entries_loaded < max_fast_items) {
          std::vector<std::pair<std::string, std::string>> next_frontier;
          auto list_one_dir = [&](const std::string &rem_dir,
                                  const std::string &mnt_dir,
                                  std::vector<DriveItem> *children_out) -> int {
            std::string tok;
            do {
              std::vector<DriveItem> pg;
              int lr = list_children(rem_dir, &pg, &tok, kDefaultPageSize);
              if (lr < 0) return lr;
              for (auto &it : pg) {
                if (is_valid_posix_name(it.name)) {
                  children_out->push_back(std::move(it));
                }
              }
            } while (!tok.empty());
            (void)mnt_dir;
            return 0;
          };

          std::vector<std::vector<DriveItem>> results(frontier.size());
          std::vector<int> errs(frontier.size(), 0);
          if (frontier.size() > 1 && photon::CURRENT != nullptr) {
            const size_t workers = std::min<size_t>(4, frontier.size());
            size_t next_idx = 0;
            photon::mutex idx_mu;
            photon::semaphore done(0);
            for (size_t w = 0; w < workers; w++) {
              photon::thread_create11([&]() {
                DEFER(done.signal(1));
                while (true) {
                  size_t idx = 0;
                  {
                    SCOPED_LOCK(idx_mu);
                    if (next_idx >= frontier.size()) break;
                    idx = next_idx++;
                  }
                  errs[idx] = list_one_dir(frontier[idx].first,
                                           frontier[idx].second,
                                           &results[idx]);
                }
              });
            }
            done.wait(workers);
          } else {
            for (size_t idx = 0; idx < frontier.size(); idx++) {
              errs[idx] = list_one_dir(frontier[idx].first,
                                       frontier[idx].second, &results[idx]);
            }
          }

          for (size_t idx = 0; idx < frontier.size(); idx++) {
            if (errs[idx] < 0) {
              if (dirs_loaded == 0 && idx == 0) return errs[idx];
              if (errs[idx] == -EACCES || errs[idx] == -ENOENT) {
                LOG_WARN("baidu fast_list BFS skipping inaccessible dir ` (err=`)",
                         frontier[idx].first, errs[idx]);
                continue;
              }
              return errs[idx];
            }
            id_cache->sync_dir_children(frontier[idx].second, results[idx]);
            dirs_loaded++;
            entries_loaded += results[idx].size();
            for (const auto &ch : results[idx]) {
              if (ch.is_dir && dirs_loaded + next_frontier.size() < kMaxBfsDirs) {
                next_frontier.push_back(
                    {ch.id, join_path(frontier[idx].second, ch.name)});
              }
            }
          }
          frontier = std::move(next_frontier);
        }
        LOG_INFO("baidu fast_list hydrated ` dirs, ` entries via bfs-list",
                 dirs_loaded, entries_loaded);
        return 0;
      }
      return r;
    }

    auto list = doc["list"];
    size_t count = list ? list.num_children() : 0;
    for (size_t i = 0; i < count; i++) {
      std::string remote_path = normalize_path(json_str(list[i]["path"]));
      if (remote_path.empty() || remote_path == rpath) continue;
      if (rpath != "/" &&
          remote_path.compare(0, rprefix.size(), rprefix) != 0) {
        continue;
      }
      std::string raw_mount =
          (rpath == "/") ? remote_path
                         : ("/" + remote_path.substr(rprefix.size()));
      std::string mount_path;
      if (cfg_.encode_filenames) {
        // Decode every path component so children_by_dir, all_dirs, and POSIX
        // name validation align with parse_list_entry()'s decoded item.name.
        mount_path = "/";
        size_t p = 0;
        while (p < raw_mount.size()) {
          while (p < raw_mount.size() && raw_mount[p] == '/') p++;
          if (p >= raw_mount.size()) break;
          size_t sl = raw_mount.find('/', p);
          std::string_view seg = (sl == std::string::npos)
                                     ? std::string_view(raw_mount).substr(p)
                                     : std::string_view(raw_mount).substr(p, sl - p);
          mount_path = join_path(mount_path, decode_name(seg));
          if (sl == std::string::npos) break;
          p = sl + 1;
        }
      } else {
        mount_path = std::move(raw_mount);
      }
      std::string_view mp_parent_sv, mp_name_sv;
      split_path(mount_path, &mp_parent_sv, &mp_name_sv);
      if (!is_valid_posix_name(mp_name_sv)) continue;

      std::string_view rp_parent_sv, rp_name_sv;
      split_path(remote_path, &rp_parent_sv, &rp_name_sv);
      DriveItem item;
      if (!parse_list_entry(list[i], std::string(rp_parent_sv),
                            cfg_.encode_filenames, &item)) {
        continue;
      }
      children_by_dir[std::string(mp_parent_sv)].push_back(item);
      all_dirs.insert(std::string(mp_parent_sv));
      if (item.is_dir) all_dirs.insert(mount_path);
      total_items++;
      if (total_items >= max_fast_items) {
        LOG_WARN("baidu fast_list reached cap (` items); committing partial cache entries without marking truncated dirs complete",
                 max_fast_items);
        break;
      }
    }
    if (total_items >= max_fast_items) break;

    int64_t has_more = json_int(doc["has_more"], -1);
    int64_t cursor = json_int(doc["cursor"], -1);
    if (has_more == 0 || count == 0) {
      completed = true;
      break;
    }
    if (has_more < 0 && count < static_cast<size_t>(kDefaultPageSize)) {
      completed = true;
      break;
    }
    uint64_t next_start =
        (cursor > static_cast<int64_t>(start))
            ? static_cast<uint64_t>(cursor)
            : (start + count);
    if (next_start <= start) {
      completed = true;
      break;
    }
    start = next_start;
  }

  id_cache->put("/", root);
  if (!completed) {
    // Partial tree: populate individual items without calling
    // sync_dir_children (so directories are never marked complete falsely).
    for (const auto &[d, items] : children_by_dir) {
      for (const auto &ch : items) {
        if (is_valid_posix_name(ch.name)) {
          id_cache->put(join_path(d, ch.name), ch);
        }
      }
    }
    LOG_WARN("baidu fast_list partially hydrated ` entries (truncated before completion)",
             total_items);
    return 0;
  }
  std::vector<std::string> sorted_dirs(all_dirs.begin(), all_dirs.end());
  std::sort(sorted_dirs.begin(), sorted_dirs.end());
  std::vector<DriveItem> empty_vec;
  for (const auto &d : sorted_dirs) {
    auto it = children_by_dir.find(d);
    id_cache->sync_dir_children(
        d, it != children_by_dir.end() ? it->second : empty_vec);
  }
  LOG_INFO("baidu fast_list hydrated ` dirs, ` entries via listall",
           sorted_dirs.size(), total_items);
  return 0;
}

int BaiduDriveApi::init_change_token(std::string *token_out) {
  if (!is_apps_sandbox_root()) return -ENOTSUP;
  std::string cur = "null";
  for (int page = 0; page < kMaxBaiduDiffPages; page++) {
    HttpRequest req;
    req.url = pcs_file_url(cfg_.api_base_url, "diff") +
              "&cursor=" + url_encode(cur);
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) return r;
    std::string next_cur = json_str(doc["cursor"]);
    if (!next_cur.empty()) cur = std::move(next_cur);
    bool has_more =
        json_bool(doc["has_more"], false) || json_int(doc["has_more"], 0) != 0;
    if (!has_more || cur.empty() || cur == "null") break;
  }
  if (cur.empty() || cur == "null") return -EPROTO;
  *token_out = std::move(cur);
  return 0;
}

int BaiduDriveApi::poll_changes(const std::string &token,
                                ChangeFeedResult *out) {
  if (!is_apps_sandbox_root()) return -ENOTSUP;
  out->changes.clear();
  out->reset = false;
  out->next_token = token;

  const std::string rpath = root_path();
  const std::string rprefix = (rpath == "/") ? "/" : (rpath + "/");
  std::string cur = token.empty() ? "null" : token;

  for (int page = 0; page < kMaxBaiduDiffPages; page++) {
    HttpRequest req;
    req.url = pcs_file_url(cfg_.api_base_url, "diff") +
              "&cursor=" + url_encode(cur);
    JsonNode doc;
    int r = call_json(req, &doc);
    if (r < 0) return r;

    std::string next_cur = json_str(doc["cursor"]);
    if (!next_cur.empty()) cur = next_cur;

    bool is_reset =
        json_bool(doc["reset"], false) || json_int(doc["reset"], 0) != 0;
    if (is_reset) {
      out->reset = true;
      out->changes.clear();
      out->next_token = cur;
      return 0;
    }

    auto entries = doc["entries"];
    size_t n = entries ? entries.num_children() : 0;
    for (size_t i = 0; i < n; i++) {
      std::string epath = normalize_path(json_str(entries[i]["path"]));
      if (epath.empty()) continue;
      if (rpath != "/" && epath != rpath &&
          epath.compare(0, rprefix.size(), rprefix) != 0) {
        continue;
      }
      std::string_view psv, nsv;
      split_path(epath, &psv, &nsv);
      bool is_del = json_bool(entries[i]["isdelete"], false) ||
                    json_int(entries[i]["isdelete"], 0) != 0;
      DriveChange ch;
      ch.item_id = epath;
      ch.parent_id = std::string(psv);
      ch.deleted = is_del;
      if (!is_del) {
        erase_cached_links(epath, false);
        ch.has_item = parse_list_entry(entries[i], ch.parent_id,
                                       cfg_.encode_filenames, &ch.item);
      } else {
        erase_cached_links(epath, true);
      }
      out->changes.push_back(std::move(ch));
    }

    bool has_more =
        json_bool(doc["has_more"], false) || json_int(doc["has_more"], 0) != 0;
    if (!has_more || next_cur.empty()) break;
  }
  out->next_token = cur;
  return 0;
}

class BaiduStreamingUpload final : public StreamingUploadHandle {
 public:
  BaiduStreamingUpload(BaiduDriveApi *api, std::string full_path,
                       std::string parent_id, std::string name,
                       std::string uploadid,
                       std::vector<std::string> upload_candidates,
                       uint64_t max_slots, uint64_t chunk_size)
      : api_(api),
        full_path_(std::move(full_path)),
        parent_id_(std::move(parent_id)),
        name_(std::move(name)),
        uploadid_(std::move(uploadid)),
        upload_candidates_(std::move(upload_candidates)),
        max_slots_(max_slots),
        chunk_size_(chunk_size) {
    if (upload_candidates_.empty()) {
      upload_candidates_.push_back(api_->cfg_.upload_base_url);
    }
  }

  ~BaiduStreamingUpload() override {
    drain_inflight();
  }

  uint64_t chunk_size() const override {
    return chunk_size_;
  }
  uint64_t uploaded_bytes() const override {
    return uploaded_bytes_;
  }

  int upload_one_part(uint64_t seq, const void *buf, size_t len,
                      const std::string &part_md5, bool allow_host_switch) {
    struct iovec iov {
      const_cast<void *>(buf), len
    };
    IovecUploadSource src(&iov, 1);

    int up_r = -EIO;
    bool part_ok = false;
    for (int md5_try = 0; md5_try < 3 && !part_ok; md5_try++) {
      bool retry_md5 = false;
      while (true) {
        const std::string &active_base = upload_candidates_[active_idx_];
        std::string boundary = "----ossfs2baidustream" + std::to_string(seq) +
                               "x" + std::to_string(steady_now_us());
        std::string prefix =
            "--" + boundary +
            "\r\nContent-Disposition: form-data; name=\"file\"; "
            "filename=\"slice\"\r\nContent-Type: application/octet-stream\r\n\r\n";
        std::string suffix = "\r\n--" + boundary + "--\r\n";

        MultipartSliceSource multi(std::move(prefix), &src, 0, len,
                                   std::move(suffix));
        HttpRequest up_req;
        up_req.method = HttpMethod::kPost;
        up_req.url = api_->pcs_superfile_url(active_base) +
                     "&type=tmpfile&path=" + url_encode(full_path_) +
                     "&uploadid=" + url_encode(uploadid_) +
                     "&partseq=" + std::to_string(seq);
        up_req.add_header("Content-Type",
                          "multipart/form-data; boundary=" + boundary);
        up_req.body_source = &multi;
        up_req.body_offset = 0;
        up_req.body_size = multi.size();
        up_req.cancel_token = cancel_token_;
        if (api_->cfg_.upload_slice_timeout_sec > 0) {
          up_req.timeout_us = api_->cfg_.upload_slice_timeout_sec * 1000000ULL;
        }

        JsonNode up_doc;
        bool expired = false;
        up_r = api_->call_json(up_req, &up_doc, &expired);
        if (up_r < 0) {
          if (expired) {
            LOG_WARN("baidu streaming uploadid expired at partseq ` for `", seq,
                     full_path_);
            return -EIO;
          }
          if (allow_host_switch && active_idx_ + 1 < upload_candidates_.size() &&
              up_r != -EACCES && up_r != -EINVAL && up_r != -ENOENT) {
            active_idx_++;
            LOG_WARN("baidu streaming superfile2 failed before commit on ` (err=`), switching to `",
                     active_base, up_r, upload_candidates_[active_idx_]);
            continue;
          }
          return up_r;
        }
        std::string got_md5 = json_str(up_doc["md5"]);
        if (!api_->cfg_.skip_hash_check && !got_md5.empty() &&
            !ascii_equals_ignore_case(got_md5, part_md5)) {
          LOG_WARN("baidu streaming slice ` md5 mismatch (try `/3): expected `, got `",
                   seq, md5_try + 1, part_md5, got_md5);
          retry_md5 = true;
          break;
        }
        part_ok = true;
        break;
      }
      if (!retry_md5 && !part_ok) return up_r < 0 ? up_r : -EIO;
    }
    if (!part_ok) {
      LOG_ERROR("baidu streaming slice ` md5 mismatch persisted after 3 attempts",
                seq);
      return -EIO;
    }
    return 0;
  }

  int drain_inflight() {
    int first_err = 0;
    while (!inflight_.empty()) {
      auto task = std::move(inflight_.front());
      inflight_.pop_front();
      if (task->jh) {
        photon::thread_join(task->jh);
        task->jh = nullptr;
      }
      if (task->err < 0 && first_err == 0) first_err = task->err;
    }
    return first_err;
  }

  int write_chunk(const void *data, size_t len, bool is_final,
                  DriveItem *out) override {
    if (finished_ || aborted_) return -EINVAL;
    if (len > 0 && !data) return -EINVAL;

    if (len > 0) {
      if (partseq_ >= max_slots_) {
        LOG_ERROR("baidu streaming upload of ` exceeded ` slice limit",
                  full_path_, max_slots_);
        return -EFBIG;
      }
      if (full_md5_.ok()) full_md5_.update(data, len);
      StreamingMd5Hasher md5;
      if (!md5.ok()) return -ENOMEM;
      if (!md5.update(data, len)) return -EIO;
      std::string part_md5 = md5.final_hex();
      if (part_md5.empty()) return -EIO;

      const size_t max_pipe =
          (photon::CURRENT != nullptr && api_->cfg_.upload_concurrency > 1)
              ? static_cast<size_t>(
                    std::clamp<uint64_t>(api_->cfg_.upload_concurrency, 1, 4))
              : 1;

      // Upload partseq 0 synchronously to pin the healthy PCS upload server
      // before launching bounded concurrent pipelined coroutines for partseq >= 1.
      if (partseq_ == 0 || max_pipe <= 1 || is_final) {
        if (partseq_ > 0 && is_final) {
          // Wait if pipeline is already full before uploading the tail slice.
          while (inflight_.size() >= max_pipe) {
            auto oldest = std::move(inflight_.front());
            inflight_.pop_front();
            if (oldest->jh) {
              photon::thread_join(oldest->jh);
              oldest->jh = nullptr;
            }
            if (oldest->err < 0) return oldest->err;
          }
        }
        int pr = upload_one_part(partseq_, data, len, part_md5, partseq_ == 0);
        if (pr < 0) return pr;
      } else {
        while (inflight_.size() >= max_pipe) {
          auto oldest = std::move(inflight_.front());
          inflight_.pop_front();
          if (oldest->jh) {
            photon::thread_join(oldest->jh);
            oldest->jh = nullptr;
          }
          if (oldest->err < 0) return oldest->err;
        }
        auto task = std::make_shared<InflightPart>();
        task->seq = partseq_;
        task->payload.assign(static_cast<const char *>(data), len);
        task->part_md5 = part_md5;
        task->jh = photon::thread_enable_join(
            photon::thread_create11([this, task]() {
              task->err = upload_one_part(task->seq, task->payload.data(),
                                          task->payload.size(), task->part_md5,
                                          false);
              task->payload.clear();
              task->payload.shrink_to_fit();
            }));
        inflight_.push_back(std::move(task));
      }

      block_md5s_.push_back(std::move(part_md5));
      partseq_++;
      uploaded_bytes_ += len;
    }

    if (!is_final) return 0;

    int drain_err = drain_inflight();
    if (drain_err < 0) return drain_err;

    // 0-byte file: skip superfile2 (Baidu rejects 0-byte tmpfile uploads) and
    // commit directly with the empty-file MD5 matching upload_path().
    if (block_md5s_.empty()) {
      block_md5s_.emplace_back(kEmptyMd5);
    }

    std::string block_list_json = build_block_list_json(block_md5s_);
    HttpRequest cr_req;
    cr_req.method = HttpMethod::kPost;
    cr_req.url = api_->xpan_file_url("create");
    cr_req.add_header("Content-Type", "application/x-www-form-urlencoded");
    cr_req.cancel_token = cancel_token_;
    time_t now_sec = time(nullptr);
    cr_req.body = "path=" + url_encode(full_path_) +
                  "&size=" + std::to_string(uploaded_bytes_) +
                  "&isdir=0&rtype=3&local_ctime=" + std::to_string(now_sec) +
                  "&local_mtime=" + std::to_string(now_sec) +
                  "&uploadid=" + url_encode(uploadid_) +
                  "&block_list=" + url_encode(block_list_json);

    JsonNode cr_doc;
    bool expired = false;
    int r = api_->call_json(cr_req, &cr_doc, &expired);
    if (r < 0) return expired ? -EIO : r;

    out->fs_id = static_cast<uint64_t>(json_int(cr_doc["fs_id"], 0));
    out->id = json_str(cr_doc["path"], full_path_);
    out->name = name_;
    out->parent_id = parent_id_;
    out->is_dir = false;
    out->size =
        static_cast<uint64_t>(json_int(cr_doc["size"], uploaded_bytes_));
    out->mtime = timespec{now_sec, 0};
    out->content_hash = json_str(cr_doc["md5"]);
    if (full_md5_.ok()) {
      out->local_content_md5 =
          (uploaded_bytes_ == 0) ? std::string(kEmptyMd5) : full_md5_.final_hex();
    }
    out->version =
        !out->content_hash.empty()
            ? out->content_hash
            : (std::to_string(out->fs_id) + ":" + std::to_string(now_sec) + ":" +
               std::to_string(out->size));
    finished_ = true;
    return 0;
  }

  void abort() override {
    // Baidu xpan has no cancel-uploadid RPC; cancel any in-flight HTTP call,
    // join any pipelined chunk coroutines, and let uncommitted slices expire.
    aborted_ = true;
    if (cancel_token_) cancel_token_->cancel();
    (void)drain_inflight();
  }

 private:
  struct InflightPart {
    uint64_t seq = 0;
    std::string payload;
    std::string part_md5;
    photon::join_handle *jh = nullptr;
    int err = 0;
  };
  BaiduDriveApi *api_;
  std::string full_path_;
  std::string parent_id_;
  std::string name_;
  std::string uploadid_;
  std::vector<std::string> upload_candidates_;
  size_t active_idx_ = 0;
  uint64_t max_slots_ = kBaiduMaxSlices;
  uint64_t chunk_size_ = kBaiduSliceNormal;
  uint64_t partseq_ = 0;
  uint64_t uploaded_bytes_ = 0;
  std::vector<std::string> block_md5s_;
  std::deque<std::shared_ptr<InflightPart>> inflight_;
  StreamingMd5Hasher full_md5_;
  CancelTokenPtr cancel_token_ = std::make_shared<CancelToken>();
  bool finished_ = false;
  bool aborted_ = false;
};

uint64_t BaiduDriveApi::streaming_chunk_size(uint64_t configured) {
  if (configured > 0) {
    uint64_t sz = std::min<uint64_t>(configured, kBaiduSliceSvip);
    if (sz > kBaiduSliceNormal) {
      int64_t vip_type = -1;
      uint64_t tier_max = kBaiduSliceNormal;
      probe_vip_tier(&vip_type, &tier_max);
      if (vip_type >= 0 && sz > tier_max) {
        sz = tier_max;
      }
    }
    return sz;
  }
  if (cfg_.low_bandwidth_upload_mode) {
    return kBaiduSliceNormal;
  }
  return effective_slice_size(kBaiduSliceNormal + 1);
}

int BaiduDriveApi::begin_streaming_upload(
    const std::string &parent_id, std::string_view name,
    const DriveItem *replace_item, uint64_t known_total_size,
    uint64_t chunk_size_hint,
    std::unique_ptr<StreamingUploadHandle> *handle_out) {
  if (!handle_out) return -EINVAL;
  std::string full_path;
  if (replace_item) {
    full_path = replace_item->id;
  } else {
    int vr = validate_name(name);
    if (vr < 0) return vr;
    full_path = join_path(parent_id, encode_name(name));
  }
  erase_cached_links(full_path);

  uint64_t slice_size =
      chunk_size_hint > 0
          ? streaming_chunk_size(chunk_size_hint)
          : (known_total_size > 0 ? effective_slice_size(known_total_size)
                                  : streaming_chunk_size(0));
  uint64_t max_slots =
      std::clamp<uint64_t>(cfg_.baidu_stream_precreate_slots, 1, kBaiduMaxSlices);
  if (known_total_size == 0 && cfg_.low_bandwidth_upload_mode &&
      cfg_.baidu_stream_precreate_slots == 256) {
    // Under low_bandwidth_upload_mode (4 MiB slices) with unknown size, 256
    // slots would cap uploads at 1 GiB; allow up to Baidu's 2048-slice ceiling.
    max_slots = kBaiduMaxSlices;
  }
  if (known_total_size > 0) {
    uint64_t needed = (known_total_size + slice_size - 1) / slice_size;
    if (needed > kBaiduMaxSlices) {
      LOG_ERROR("baidu streaming upload of ` (` bytes) exceeds ` slices",
                full_path, known_total_size, kBaiduMaxSlices);
      return -EFBIG;
    }
    max_slots = std::max<uint64_t>(1, needed);
  }

  // Reserve max_slots placeholder block slots in precreate so Baidu allocates
  // uploadid without requiring upfront file size or slice MD5s; final create
  // commits exact size and real block_list MD5s.
  static constexpr const char kDummyBlockMd5[] =
      "5910a591dd8fc18c32a8f3df4fdc1761";
  std::vector<std::string> dummy_blocks(max_slots, kDummyBlockMd5);
  std::string dummy_json = build_block_list_json(dummy_blocks);

  HttpRequest pre_req;
  pre_req.method = HttpMethod::kPost;
  pre_req.url = xpan_file_url("precreate");
  pre_req.add_header("Content-Type", "application/x-www-form-urlencoded");
  pre_req.body = "path=" + url_encode(full_path) +
                 "&size=" + std::to_string(known_total_size) +
                 "&isdir=0&autoinit=1&rtype=3&block_list=" +
                 url_encode(dummy_json);

  JsonNode pre_doc;
  int r = call_json(pre_req, &pre_doc);
  if (r < 0) return r;

  std::string uploadid = json_str(pre_doc["uploadid"]);
  if (uploadid.empty()) {
    LOG_ERROR("baidu streaming precreate returned no uploadid for `",
              full_path);
    return -EPROTO;
  }

  std::vector<std::string> upload_candidates =
      resolve_upload_candidates(full_path, uploadid);
  *handle_out = std::make_unique<BaiduStreamingUpload>(
      this, std::move(full_path), parent_id, std::string(name),
      std::move(uploadid), std::move(upload_candidates), max_slots, slice_size);
  return 0;
}

}  // namespace

std::unique_ptr<ICloudDriveApi> new_baidu_drive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<DownloadUrlCache> download_urls,
    std::shared_ptr<CloudProviderShared> provider_shared) {
  return std::make_unique<BaiduDriveApi>(
      cfg, std::move(tokens), std::move(transport), std::move(download_urls),
      std::move(provider_shared));
}

}  // namespace clouddrive
}  // namespace OssFileSystem

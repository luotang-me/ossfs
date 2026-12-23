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

#include "cd_util.h"
#include "cd_unicode_nfc.h"

#include <errno.h>

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

namespace OssFileSystem {
namespace clouddrive {

static constexpr size_t kMaxPosixNameLength = 255;
// Number of ID characters used to tell same-named items apart. Google IDs
// are 28-44 random characters, so 12 makes accidental clashes negligible;
// any remaining clash falls back to the full ID.
static constexpr size_t kDisambiguationIdChars = 12;

const char *provider_name(Provider p) {
  switch (p) {
    case Provider::kGoogleDrive:
      return "gdrive";
    case Provider::kOneDrive:
      return "onedrive";
    case Provider::kBaidu:
      return "baidu";
    case Provider::kS3:
      return "s3";
    case Provider::kUnknown:
      break;
  }
  return "unknown";
}

Provider parse_provider(std::string_view s) {
  std::string lower(s);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (lower == "gdrive" || lower == "googledrive" || lower == "google_drive") {
    return Provider::kGoogleDrive;
  }
  if (lower == "onedrive") return Provider::kOneDrive;
  if (lower == "baidu" || lower == "baidupan" || lower == "baidunetdisk" ||
      lower == "baidu_netdisk" || lower == "baidu_pan") {
    return Provider::kBaidu;
  }
  if (lower == "s3" || lower == "rustfs" || lower == "minio" ||
      lower == "s3_compatible" || lower == "s3-compatible" ||
      lower == "aws_s3" || lower == "aws-s3") {
    return Provider::kS3;
  }
  return Provider::kUnknown;
}

std::string json_escape(std::string_view s) {
  static const char kHex[] = "0123456789abcdef";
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
        if (c < 0x20) {
          out += "\\u00";
          out += kHex[c >> 4];
          out += kHex[c & 0xf];
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

std::string url_encode(std::string_view s, bool keep_slash) {
  static const char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() * 3);
  for (unsigned char c : s) {
    bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                      c == '_' || c == '~' || (keep_slash && c == '/');
    if (unreserved) {
      out += static_cast<char>(c);
    } else {
      out += '%';
      out += kHex[c >> 4];
      out += kHex[c & 0xf];
    }
  }
  return out;
}

std::string gdrive_query_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 4);
  for (char c : s) {
    if (c == '\\' || c == '\'') out += '\\';
    out += c;
  }
  return out;
}

// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
// days_from_civil). Avoids timegm() and any dependency on the TZ setting.
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

static bool parse_digits(std::string_view s, size_t pos, size_t n, int *out) {
  if (pos + n > s.size()) return false;
  int v = 0;
  for (size_t i = pos; i < pos + n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (s[i] - '0');
  }
  *out = v;
  return true;
}

bool parse_rfc3339(std::string_view s, struct timespec *out) {
  // YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)
  int year, mon, day, hour, min, sec;
  if (!parse_digits(s, 0, 4, &year) || s.size() < 20 || s[4] != '-' ||
      !parse_digits(s, 5, 2, &mon) || s[7] != '-' ||
      !parse_digits(s, 8, 2, &day) || (s[10] != 'T' && s[10] != 't') ||
      !parse_digits(s, 11, 2, &hour) || s[13] != ':' ||
      !parse_digits(s, 14, 2, &min) || s[16] != ':' ||
      !parse_digits(s, 17, 2, &sec)) {
    return false;
  }
  if (mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 ||
      sec > 60) {
    return false;
  }

  size_t pos = 19;
  long nsec = 0;
  if (pos < s.size() && s[pos] == '.') {
    pos++;
    size_t digits = 0;
    long scale = 100000000;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
      if (digits < 9) {
        nsec += (s[pos] - '0') * scale;
        scale /= 10;
      }
      digits++;
      pos++;
    }
    if (digits == 0) return false;
  }

  int64_t offset_sec = 0;
  if (pos >= s.size()) return false;
  if (s[pos] == 'Z' || s[pos] == 'z') {
    pos++;
  } else if (s[pos] == '+' || s[pos] == '-') {
    int oh, om;
    if (!parse_digits(s, pos + 1, 2, &oh) || pos + 3 >= s.size() ||
        s[pos + 3] != ':' || !parse_digits(s, pos + 4, 2, &om)) {
      return false;
    }
    offset_sec = (oh * 3600 + om * 60) * (s[pos] == '+' ? 1 : -1);
    pos += 6;
  } else {
    return false;
  }
  if (pos != s.size()) return false;

  int64_t days = days_from_civil(year, mon, day);
  int64_t t = days * 86400 + hour * 3600 + min * 60 + sec - offset_sec;
  out->tv_sec = static_cast<time_t>(t);
  out->tv_nsec = nsec;
  return true;
}

std::string format_rfc3339_utc(time_t t) {
  struct tm tm_utc {};
  ::gmtime_r(&t, &tm_utc);
  char buf[80];
  size_t n = ::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
  return std::string(buf, n);
}

std::string normalize_path(std::string_view path, bool *had_trailing_slash) {
  if (had_trailing_slash) {
    *had_trailing_slash = !path.empty() && path.back() == '/';
  }
  std::string out;
  out.reserve(path.size() + 1);
  size_t i = 0;
  while (i < path.size()) {
    while (i < path.size() && path[i] == '/') i++;
    if (i >= path.size()) break;
    size_t j = path.find('/', i);
    if (j == std::string_view::npos) j = path.size();
    out += '/';
    out.append(path.substr(i, j - i));
    i = j;
  }
  if (out.empty()) out = "/";
  return out;
}

void split_path(std::string_view normalized, std::string_view *parent,
                std::string_view *name) {
  if (normalized.size() <= 1) {
    *parent = {};
    *name = {};
    return;
  }
  size_t pos = normalized.rfind('/');
  *name = normalized.substr(pos + 1);
  *parent = pos == 0 ? normalized.substr(0, 1) : normalized.substr(0, pos);
}

std::string join_path(std::string_view parent, std::string_view name) {
  std::string out(parent);
  if (out.empty() || out.back() != '/') out += '/';
  out.append(name);
  return out;
}

bool is_valid_posix_name(std::string_view name) {
  if (name.empty() || name.size() > kMaxPosixNameLength) return false;
  if (name == "." || name == "..") return false;
  return name.find('/') == std::string_view::npos &&
         name.find('\0') == std::string_view::npos;
}

// Truncates s to at most n bytes without splitting a UTF-8 sequence.
static std::string_view utf8_truncate(std::string_view s, size_t n) {
  if (s.size() <= n) return s;
  while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) n--;
  return s.substr(0, n);
}

std::string disambiguated_name(std::string_view name, std::string_view id,
                               bool full_id) {
  std::string suffix = "~";
  suffix.append(full_id ? id : id.substr(0, kDisambiguationIdChars));

  std::string_view stem = name, ext;
  size_t dot = name.rfind('.');
  if (dot != std::string_view::npos && dot > 0 && dot + 1 < name.size()) {
    stem = name.substr(0, dot);
    ext = name.substr(dot);
  }

  if (stem.size() + suffix.size() + ext.size() > kMaxPosixNameLength) {
    if (suffix.size() + ext.size() >= kMaxPosixNameLength) {
      // Pathological extension: keep the suffix, which carries uniqueness.
      ext = utf8_truncate(ext, kMaxPosixNameLength / 2);
    }
    size_t room = kMaxPosixNameLength - suffix.size() - ext.size();
    stem = utf8_truncate(stem, room);
  }

  std::string out(stem);
  out += suffix;
  out.append(ext);
  return out.substr(0, kMaxPosixNameLength);
}

bool looks_disambiguated(std::string_view name) {
  size_t tilde = name.rfind('~');
  if (tilde == std::string_view::npos || tilde == 0) return false;
  return tilde + 1 < name.size();
}

void disambiguate_duplicate_names(std::vector<DriveItem> &items) {
  items.erase(std::remove_if(items.begin(), items.end(),
                             [](const DriveItem &it) {
                               return !is_valid_posix_name(it.name);
                             }),
              items.end());

  std::unordered_map<std::string, int> count;
  for (const auto &it : items) count[it.name]++;

  std::unordered_set<std::string> taken;
  std::vector<size_t> dups;
  for (size_t i = 0; i < items.size(); i++) {
    if (count[items[i].name] > 1) {
      dups.push_back(i);
    } else {
      taken.insert(items[i].name);
    }
  }
  if (dups.empty()) return;

  // Process duplicates in ID order so that pathological clashes resolve the
  // same way regardless of the order the server returned them in.
  std::sort(dups.begin(), dups.end(),
            [&](size_t a, size_t b) { return items[a].id < items[b].id; });

  std::vector<bool> drop(items.size(), false);
  for (size_t i : dups) {
    std::string n = disambiguated_name(items[i].name, items[i].id);
    if (taken.count(n)) {
      n = disambiguated_name(items[i].name, items[i].id, true);
    }
    if (taken.count(n)) {
      drop[i] = true;
      continue;
    }
    taken.insert(n);
    items[i].name = std::move(n);
  }

  size_t w = 0;
  for (size_t r = 0; r < items.size(); r++) {
    if (drop[r]) continue;
    if (w != r) items[w] = std::move(items[r]);
    w++;
  }
  items.resize(w);
}

uint64_t parse_retry_after_us(std::string_view value) {
  while (!value.empty() &&
         (value.front() == ' ' || value.front() == '\t')) {
    value.remove_prefix(1);
  }
  while (!value.empty() &&
         (value.back() == ' ' || value.back() == '\t')) {
    value.remove_suffix(1);
  }
  if (value.empty()) return 0;

  // 1. Delay-seconds form (e.g. "120").
  if (value.size() <= 9) {
    bool all_digits = true;
    uint64_t secs = 0;
    for (char c : value) {
      if (c < '0' || c > '9') {
        all_digits = false;
        break;
      }
      secs = secs * 10 + static_cast<uint64_t>(c - '0');
    }
    if (all_digits) return secs * 1000000ULL;
  }

  // 2. RFC 7231 HTTP-date form (IMF-fixdate / RFC 850 / asctime, UTC).
  if (value.size() > 64) return 0;
  std::string buf(value);
  static constexpr const char *kDateFmts[] = {
      "%a, %d %b %Y %H:%M:%S GMT",
      "%A, %d-%b-%y %H:%M:%S GMT",
      "%a %b %d %H:%M:%S %Y",
  };
  for (const char *fmt : kDateFmts) {
    struct tm tm_val {};
    char *end = ::strptime(buf.c_str(), fmt, &tm_val);
    if (end && *end == '\0') {
      time_t target = ::timegm(&tm_val);
      time_t now = ::time(nullptr);
      if (target > now) {
        return static_cast<uint64_t>(target - now) * 1000000ULL;
      }
      return 0;
    }
  }
  return 0;
}

bool RetryPolicy::is_retryable_status(int status) {
  return status == 408 || status == 429 || status == 500 || status == 502 ||
         status == 503 || status == 504;
}

uint64_t RetryPolicy::delay_us(int attempt, std::string_view retry_after) const {
  uint64_t ra = parse_retry_after_us(retry_after);
  if (ra > 0) return std::min(ra, max_delay_us);
  if (attempt < 1) attempt = 1;
  uint64_t d = base_delay_us;
  for (int i = 1; i < attempt && d < max_delay_us; i++) d *= 2;
  return std::min(d, max_delay_us);
}

int http_status_to_errno(int status) {
  switch (status) {
    case 400:
      return -EINVAL;
    case 401:
    case 403:
      return -EACCES;
    case 404:
    case 410:
      return -ENOENT;
    case 409:
      return -EEXIST;
    case 412:
      return -ESTALE;
    case 413:
      return -EFBIG;
    case 423:
      return -EBUSY;
    case 429:
      return -EAGAIN;
    case 431:
      return -E2BIG;
    case 507:
      return -ENOSPC;
    default:
      break;
  }
  if (status >= 200 && status < 300) return 0;
  return -EIO;
}

void QuickXorHasher::update(const void *data, size_t len) {
  const auto *bytes = static_cast<const uint8_t *>(data);
  size_t shift = shift_;
  for (size_t i = 0; i < len; i++) {
    uint8_t b = bytes[i];
    size_t idx = shift >> 3;
    size_t bit_off = shift & 7;
    data_[idx] ^= static_cast<uint8_t>(b << bit_off);
    if (bit_off > 0) {
      data_[(idx + 1) % 20] ^= static_cast<uint8_t>(b >> (8 - bit_off));
    }
    shift += 11;
    if (shift >= 160) shift -= 160;
  }
  shift_ = shift;
  total_len_ += len;
}

std::string QuickXorHasher::final_base64() const {
  uint8_t out[20];
  std::copy(data_, data_ + 20, out);
  for (size_t i = 0; i < 8; i++) {
    out[12 + i] ^= static_cast<uint8_t>((total_len_ >> (8 * i)) & 0xff);
  }
  return base64_encode(out, 20);
}

std::string base64_encode(const uint8_t *data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out += kTab[(v >> 18) & 0x3f];
    out += kTab[(v >> 12) & 0x3f];
    out += (i + 1 < len) ? kTab[(v >> 6) & 0x3f] : '=';
    out += (i + 2 < len) ? kTab[v & 0x3f] : '=';
  }
  return out;
}

std::string base64url_encode(const uint8_t *data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out += kTab[(v >> 18) & 0x3f];
    out += kTab[(v >> 12) & 0x3f];
    if (i + 1 < len) out += kTab[(v >> 6) & 0x3f];
    if (i + 2 < len) out += kTab[v & 0x3f];
  }
  return out;
}

namespace {

bool is_onedrive_reserved_name(std::string_view name, bool is_root_child) {
  if (ascii_equals_ignore_case(name, "desktop.ini") ||
      ascii_equals_ignore_case(name, ".lock") ||
      ascii_equals_ignore_case(name, "CLOCK$")) {
    return true;
  }
  if (is_root_child && ascii_equals_ignore_case(name, "forms")) {
    return true;
  }
  // SharePoint rejects any filename containing "_vti_" (case-insensitive).
  if (name.size() >= 5) {
    for (size_t i = 0; i + 5 <= name.size(); i++) {
      if (ascii_equals_ignore_case(name.substr(i, 5), "_vti_")) {
        return true;
      }
    }
  }
  size_t dot = name.find('.');
  std::string_view base =
      (dot == std::string_view::npos) ? name : name.substr(0, dot);
  if (ascii_equals_ignore_case(base, "CON") ||
      ascii_equals_ignore_case(base, "PRN") ||
      ascii_equals_ignore_case(base, "AUX") ||
      ascii_equals_ignore_case(base, "NUL") ||
      ascii_equals_ignore_case(base, "CLOCK$")) {
    return true;
  }
  if (base.size() == 4) {
    std::string_view pfx = base.substr(0, 3);
    char d = base[3];
    if (d >= '0' && d <= '9' &&
        (ascii_equals_ignore_case(pfx, "COM") ||
         ascii_equals_ignore_case(pfx, "LPT"))) {
      return true;
    }
  }
  return false;
}

void append_utf8_codepoint(std::string *out, uint32_t cp) {
  if (cp <= 0x7F) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0x10FFFF) {
    out->push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    // Out-of-range scalar value: emit U+FFFD replacement character.
    out->push_back(static_cast<char>(0xEF));
    out->push_back(static_cast<char>(0xBF));
    out->push_back(static_cast<char>(0xBD));
  }
}

bool decode_utf8_3byte(std::string_view s, size_t pos, uint32_t *cp) {
  if (pos + 3 > s.size()) return false;
  uint8_t b0 = static_cast<uint8_t>(s[pos]);
  uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
  uint8_t b2 = static_cast<uint8_t>(s[pos + 2]);
  if ((b0 & 0xF0) != 0xE0 || (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) {
    return false;
  }
  *cp = ((static_cast<uint32_t>(b0 & 0x0F)) << 12) |
        ((static_cast<uint32_t>(b1 & 0x3F)) << 6) |
        static_cast<uint32_t>(b2 & 0x3F);
  return true;
}

}  // namespace

std::string encode_onedrive_name(std::string_view name, bool is_root_child) {
  if (name.empty()) return {};
  std::string out;
  out.reserve(name.size() + 8);
  const bool reserved = is_onedrive_reserved_name(name, is_root_child);

  for (size_t i = 0; i < name.size(); i++) {
    unsigned char c = static_cast<unsigned char>(name[i]);
    if (c < 0x20) {
      append_utf8_codepoint(&out, 0x2400u + c);
      continue;
    }
    if (c == 0x7F) {
      append_utf8_codepoint(&out, 0x2421u);
      continue;
    }
    if (i == 0 && reserved) {
      if (c >= 'A' && c <= 'Z') {
        append_utf8_codepoint(&out, 0xFF21u + (c - 'A'));
        continue;
      }
      if (c >= 'a' && c <= 'z') {
        append_utf8_codepoint(&out, 0xFF41u + (c - 'a'));
        continue;
      }
      if (c == '.') {
        append_utf8_codepoint(&out, 0xFF0Eu);
        continue;
      }
      if (c == '_') {
        append_utf8_codepoint(&out, 0xFF3Fu);
        continue;
      }
    }
    if (c == ' ' && (i == 0 || i + 1 == name.size())) {
      append_utf8_codepoint(&out, 0x2420u);  // SYMBOL FOR SPACE
      continue;
    }
    if (c == '.' && i + 1 == name.size()) {
      append_utf8_codepoint(&out, 0xFF0Eu);  // FULLWIDTH FULL STOP
      continue;
    }
    if (c == '~' && i == 0) {
      append_utf8_codepoint(&out, 0xFF5Eu);  // FULLWIDTH TILDE
      continue;
    }
    switch (c) {
      case '"':
        append_utf8_codepoint(&out, 0xFF02u);
        break;
      case '*':
        append_utf8_codepoint(&out, 0xFF0Au);
        break;
      case ':':
        append_utf8_codepoint(&out, 0xFF1Au);
        break;
      case '<':
        append_utf8_codepoint(&out, 0xFF1Cu);
        break;
      case '>':
        append_utf8_codepoint(&out, 0xFF1Eu);
        break;
      case '?':
        append_utf8_codepoint(&out, 0xFF1Fu);
        break;
      case '\\':
        append_utf8_codepoint(&out, 0xFF3Cu);
        break;
      case '|':
        append_utf8_codepoint(&out, 0xFF5Cu);
        break;
      default:
        out.push_back(static_cast<char>(c));
        break;
    }
  }
  return out;
}

std::string decode_onedrive_name(std::string_view name) {
  if (name.empty()) return {};
  std::string out;
  out.reserve(name.size());

  size_t i = 0;
  while (i < name.size()) {
    uint32_t cp = 0;
    if (decode_utf8_3byte(name, i, &cp)) {
      if (cp >= 0x2400u && cp <= 0x241Fu) {
        out.push_back(static_cast<char>(cp - 0x2400u));
        i += 3;
        continue;
      }
      if (cp == 0x2421u) {
        out.push_back(0x7F);
        i += 3;
        continue;
      }
      if (cp == 0x2420u && (i == 0 || i + 3 == name.size())) {
        out.push_back(' ');
        i += 3;
        continue;
      }
      if (cp == 0xFF0Eu && (i == 0 || i + 3 == name.size())) {
        out.push_back('.');
        i += 3;
        continue;
      }
      if (cp == 0xFF3Fu && i == 0) {
        out.push_back('_');
        i += 3;
        continue;
      }
      if (cp == 0xFF5Eu && i == 0) {
        out.push_back('~');
        i += 3;
        continue;
      }
      char mapped = 0;
      switch (cp) {
        case 0xFF02u:
          mapped = '"';
          break;
        case 0xFF0Au:
          mapped = '*';
          break;
        case 0xFF1Au:
          mapped = ':';
          break;
        case 0xFF1Cu:
          mapped = '<';
          break;
        case 0xFF1Eu:
          mapped = '>';
          break;
        case 0xFF1Fu:
          mapped = '?';
          break;
        case 0xFF3Cu:
          mapped = '\\';
          break;
        case 0xFF5Cu:
          mapped = '|';
          break;
        default:
          break;
      }
      if (mapped != 0) {
        out.push_back(mapped);
        i += 3;
        continue;
      }
    }
    out.push_back(name[i]);
    i++;
  }

  // Decode leading fullwidth Latin character that encodes a Windows reserved
  // name (done after decoding trailing '.' so e.g. "CON." round-trips cleanly).
  uint32_t first_cp = 0;
  if (decode_utf8_3byte(out, 0, &first_cp)) {
    char ascii = 0;
    if (first_cp >= 0xFF21u && first_cp <= 0xFF3Au) {
      ascii = static_cast<char>('A' + (first_cp - 0xFF21u));
    } else if (first_cp >= 0xFF41u && first_cp <= 0xFF5Au) {
      ascii = static_cast<char>('a' + (first_cp - 0xFF41u));
    }
    if (ascii != 0) {
      std::string probe;
      probe.reserve(out.size() - 2);
      probe.push_back(ascii);
      probe.append(out, 3, std::string::npos);
      if (is_onedrive_reserved_name(probe, true)) {
        return probe;
      }
    }
  }
  return out;
}

std::string encode_gdrive_name(std::string_view name) {
  std::string out;
  out.reserve(name.size() + 4);
  for (unsigned char c : name) {
    if (c == '/') {
      append_utf8_codepoint(&out, 0xFF0Fu);  // FULLWIDTH SOLIDUS
    } else if (c == 0) {
      append_utf8_codepoint(&out, 0x2400u);
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string decode_gdrive_name(std::string_view name) {
  std::string out;
  out.reserve(name.size());
  size_t i = 0;
  while (i < name.size()) {
    uint32_t cp = 0;
    if (decode_utf8_3byte(name, i, &cp)) {
      if (cp == 0xFF0Fu) {
        out.push_back('/');
        i += 3;
        continue;
      }
      if (cp == 0x2400u) {
        out.push_back('\0');
        i += 3;
        continue;
      }
    }
    out.push_back(name[i++]);
  }
  return out;
}

std::string encode_baidu_name(std::string_view name) {
  std::string out;
  out.reserve(name.size() + 8);
  for (unsigned char c : name) {
    if (c < 0x20) {
      append_utf8_codepoint(&out, 0x2400u + c);
    } else if (c == 0x7F) {
      append_utf8_codepoint(&out, 0x2421u);
    } else {
      switch (c) {
        case '"':
          append_utf8_codepoint(&out, 0xFF02u);
          break;
        case '*':
          append_utf8_codepoint(&out, 0xFF0Au);
          break;
        case ':':
          append_utf8_codepoint(&out, 0xFF1Au);
          break;
        case '<':
          append_utf8_codepoint(&out, 0xFF1Cu);
          break;
        case '>':
          append_utf8_codepoint(&out, 0xFF1Eu);
          break;
        case '?':
          append_utf8_codepoint(&out, 0xFF1Fu);
          break;
        case '\\':
          append_utf8_codepoint(&out, 0xFF3Cu);
          break;
        case '|':
          append_utf8_codepoint(&out, 0xFF5Cu);
          break;
        case '/':
          append_utf8_codepoint(&out, 0xFF0Fu);
          break;
        default:
          out.push_back(static_cast<char>(c));
          break;
      }
    }
  }
  return out;
}

std::string decode_baidu_name(std::string_view name) {
  std::string out;
  out.reserve(name.size());
  size_t i = 0;
  while (i < name.size()) {
    uint32_t cp = 0;
    if (decode_utf8_3byte(name, i, &cp)) {
      if (cp >= 0x2400u && cp <= 0x241Fu) {
        out.push_back(static_cast<char>(cp - 0x2400u));
        i += 3;
        continue;
      }
      if (cp == 0x2421u) {
        out.push_back(0x7F);
        i += 3;
        continue;
      }
      char mapped = 0;
      switch (cp) {
        case 0xFF02u:
          mapped = '"';
          break;
        case 0xFF0Au:
          mapped = '*';
          break;
        case 0xFF1Au:
          mapped = ':';
          break;
        case 0xFF1Cu:
          mapped = '<';
          break;
        case 0xFF1Eu:
          mapped = '>';
          break;
        case 0xFF1Fu:
          mapped = '?';
          break;
        case 0xFF3Cu:
          mapped = '\\';
          break;
        case 0xFF5Cu:
          mapped = '|';
          break;
        default:
          break;
      }
      if (mapped != 0) {
        out.push_back(mapped);
        i += 3;
        continue;
      }
    }
    out.push_back(name[i++]);
  }
  return out;
}

namespace {

// Hangul syllable composition/decomposition constants (Unicode Standard §3.12).
constexpr uint32_t kHangulSBase = 0xAC00;
constexpr uint32_t kHangulLBase = 0x1100;
constexpr uint32_t kHangulVBase = 0x1161;
constexpr uint32_t kHangulTBase = 0x11A7;
constexpr uint32_t kHangulLCount = 19;
constexpr uint32_t kHangulVCount = 21;
constexpr uint32_t kHangulTCount = 28;
constexpr uint32_t kHangulNCount = kHangulVCount * kHangulTCount;  // 588
constexpr uint32_t kHangulSCount = kHangulLCount * kHangulNCount;  // 11172

void decompose_canonical_recursive(uint32_t cp, std::vector<uint32_t> *out) {
  // Hangul precomposed syllable -> L + V (+ T)
  if (cp >= kHangulSBase && cp < kHangulSBase + kHangulSCount) {
    uint32_t s_idx = cp - kHangulSBase;
    out->push_back(kHangulLBase + s_idx / kHangulNCount);
    out->push_back(kHangulVBase + (s_idx % kHangulNCount) / kHangulTCount);
    uint32_t t = s_idx % kHangulTCount;
    if (t > 0) out->push_back(kHangulTBase + t);
    return;
  }
  const auto *de = unicode_nfc::lookup_decomp(cp);
  if (!de) {
    out->push_back(cp);
    return;
  }
  decompose_canonical_recursive(de->c1, out);
  if (de->c2 != 0) {
    decompose_canonical_recursive(de->c2, out);
  }
}

uint32_t compose_pair_uax15(uint32_t c1, uint32_t c2) {
  // Hangul L + V -> LV syllable
  if (c1 >= kHangulLBase && c1 < kHangulLBase + kHangulLCount &&
      c2 >= kHangulVBase && c2 < kHangulVBase + kHangulVCount) {
    uint32_t l_idx = c1 - kHangulLBase;
    uint32_t v_idx = c2 - kHangulVBase;
    return kHangulSBase + (l_idx * kHangulVCount + v_idx) * kHangulTCount;
  }
  // Hangul LV + T -> LVT syllable
  if (c1 >= kHangulSBase && c1 < kHangulSBase + kHangulSCount &&
      ((c1 - kHangulSBase) % kHangulTCount) == 0 &&
      c2 > kHangulTBase && c2 < kHangulTBase + kHangulTCount) {
    return c1 + (c2 - kHangulTBase);
  }
  return unicode_nfc::lookup_comp(c1, c2);
}

// Decodes one UTF-8 sequence starting at s[pos]. Returns false on invalid UTF-8
// (caller preserves raw byte untouched).
bool decode_utf8_at(std::string_view s, size_t pos, uint32_t *cp_out,
                    size_t *len_out) {
  unsigned char b0 = static_cast<unsigned char>(s[pos]);
  if (b0 < 0x80) {
    *cp_out = b0;
    *len_out = 1;
    return true;
  }
  if ((b0 & 0xE0) == 0xC0 && pos + 1 < s.size()) {
    unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    if ((b1 & 0xC0) != 0x80) return false;
    uint32_t cp = (static_cast<uint32_t>(b0 & 0x1F) << 6) | (b1 & 0x3F);
    if (cp < 0x80) return false;
    *cp_out = cp;
    *len_out = 2;
    return true;
  }
  if ((b0 & 0xF0) == 0xE0 && pos + 2 < s.size()) {
    unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
    uint32_t cp = (static_cast<uint32_t>(b0 & 0x0F) << 12) |
                  (static_cast<uint32_t>(b1 & 0x3F) << 6) | (b2 & 0x3F);
    if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    *cp_out = cp;
    *len_out = 3;
    return true;
  }
  if ((b0 & 0xF8) == 0xF0 && pos + 3 < s.size()) {
    unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    unsigned char b3 = static_cast<unsigned char>(s[pos + 3]);
    if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) {
      return false;
    }
    uint32_t cp = (static_cast<uint32_t>(b0 & 0x07) << 18) |
                  (static_cast<uint32_t>(b1 & 0x3F) << 12) |
                  (static_cast<uint32_t>(b2 & 0x3F) << 6) | (b3 & 0x3F);
    if (cp < 0x10000 || cp > 0x10FFFF) return false;
    *cp_out = cp;
    *len_out = 4;
    return true;
  }
  return false;
}

void flush_nfc_chunk(std::vector<uint32_t> &cps, std::string *out) {
  if (cps.empty()) return;

  // Step 1: Canonical Decomposition (NFD).
  std::vector<uint32_t> nfd;
  nfd.reserve(cps.size() + 4);
  for (uint32_t cp : cps) {
    decompose_canonical_recursive(cp, &nfd);
  }
  cps.clear();

  // Step 2: Canonical Ordering (stable insertion sort by CCC on runs of ccc>0).
  for (size_t i = 0; i < nfd.size();) {
    if (unicode_nfc::lookup_ccc(nfd[i]) == 0) {
      i++;
      continue;
    }
    size_t j = i + 1;
    while (j < nfd.size() && unicode_nfc::lookup_ccc(nfd[j]) > 0) j++;
    for (size_t k = i + 1; k < j; k++) {
      uint32_t key_cp = nfd[k];
      uint8_t key_ccc = unicode_nfc::lookup_ccc(key_cp);
      size_t m = k;
      while (m > i && unicode_nfc::lookup_ccc(nfd[m - 1]) > key_ccc) {
        nfd[m] = nfd[m - 1];
        m--;
      }
      nfd[m] = key_cp;
    }
    i = j;
  }

  // Step 3: Canonical Composition (UAX #15 D117).
  size_t starter_idx = 0;
  uint8_t last_ccc = 0;
  bool have_starter = false;
  size_t write_idx = 0;
  for (size_t i = 0; i < nfd.size(); i++) {
    uint32_t ch = nfd[i];
    uint8_t ccc = unicode_nfc::lookup_ccc(ch);
    if (have_starter && (last_ccc < ccc || last_ccc == 0)) {
      uint32_t comp = compose_pair_uax15(nfd[starter_idx], ch);
      if (comp != 0) {
        nfd[starter_idx] = comp;
        continue;
      }
    }
    if (ccc == 0) {
      starter_idx = write_idx;
      have_starter = true;
      last_ccc = 0;
    } else {
      last_ccc = ccc;
    }
    nfd[write_idx++] = ch;
  }
  nfd.resize(write_idx);

  // Step 4: Encode back to UTF-8.
  for (uint32_t cp : nfd) {
    append_utf8_codepoint(out, cp);
  }
}

}  // namespace

std::string normalize_utf8_nfc(std::string_view s) {
  bool all_ascii = true;
  for (unsigned char c : s) {
    if (c >= 0x80) {
      all_ascii = false;
      break;
    }
  }
  if (all_ascii) return std::string(s);

  std::string out;
  out.reserve(s.size());
  std::vector<uint32_t> chunk;
  chunk.reserve(s.size());
  for (size_t i = 0; i < s.size();) {
    uint32_t cp = 0;
    size_t clen = 0;
    if (decode_utf8_at(s, i, &cp, &clen)) {
      chunk.push_back(cp);
      i += clen;
    } else {
      flush_nfc_chunk(chunk, &out);
      out.push_back(s[i++]);
    }
  }
  flush_nfc_chunk(chunk, &out);
  return out;
}

std::string normalize_utf8_nfc_basic(std::string_view s) {
  return normalize_utf8_nfc(s);
}

bool utf8_names_equivalent_nfc(std::string_view a, std::string_view b) {
  if (a == b) return true;
  return normalize_utf8_nfc(a) == normalize_utf8_nfc(b);
}

size_t utf16_code_unit_length(std::string_view utf8) {
  size_t units = 0;
  size_t i = 0;
  while (i < utf8.size()) {
    unsigned char b0 = static_cast<unsigned char>(utf8[i]);
    if (b0 < 0x80) {
      units += 1;
      i += 1;
    } else if ((b0 & 0xE0) == 0xC0 && i + 1 < utf8.size() &&
               (static_cast<unsigned char>(utf8[i + 1]) & 0xC0) == 0x80) {
      units += 1;
      i += 2;
    } else if ((b0 & 0xF0) == 0xE0 && i + 2 < utf8.size() &&
               (static_cast<unsigned char>(utf8[i + 1]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(utf8[i + 2]) & 0xC0) == 0x80) {
      units += 1;
      i += 3;
    } else if ((b0 & 0xF8) == 0xF0 && i + 3 < utf8.size() &&
               (static_cast<unsigned char>(utf8[i + 1]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(utf8[i + 2]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(utf8[i + 3]) & 0xC0) == 0x80) {
      // Supplementary Unicode scalar value (>= U+10000): 2 UTF-16 code units.
      units += 2;
      i += 4;
    } else {
      units += 1;
      i += 1;
    }
  }
  return units;
}

size_t onedrive_effective_path_len(std::string_view norm_path,
                                   bool encode_filenames) {
  if (norm_path.empty() || norm_path == "/") return 0;
  std::string_view rel = norm_path;
  while (!rel.empty() && rel.front() == '/') rel.remove_prefix(1);
  if (!encode_filenames) {
    return utf16_code_unit_length(rel);
  }
  size_t total = 0;
  size_t i = 0;
  bool first = true;
  while (i < rel.size()) {
    size_t slash = rel.find('/', i);
    std::string_view seg =
        (slash == std::string_view::npos) ? rel.substr(i)
                                          : rel.substr(i, slash - i);
    if (!first) total += 1;  // '/'
    first = false;
    total += utf16_code_unit_length(encode_onedrive_name(seg));
    if (slash == std::string_view::npos) break;
    i = slash + 1;
  }
  return total;
}

bool is_hex_md5(std::string_view s) {
  if (s.size() != 32) return false;
  for (unsigned char c : s) {
    if (!std::isxdigit(c)) return false;
  }
  return true;
}

bool is_hex_sha1(std::string_view s) {
  if (s.size() != 40) return false;
  for (unsigned char c : s) {
    if (!std::isxdigit(c)) return false;
  }
  return true;
}

bool is_hex_sha256(std::string_view s) {
  if (s.size() != 64) return false;
  for (unsigned char c : s) {
    if (!std::isxdigit(c)) return false;
  }
  return true;
}

bool is_hex_crc32(std::string_view s) {
  if (s.size() != 8) return false;
  for (unsigned char c : s) {
    if (!std::isxdigit(c)) return false;
  }
  return true;
}

bool is_quick_xor_hash(std::string_view s) {
  if (s.size() != 28 || s[27] != '=') return false;
  for (size_t i = 0; i < 27; i++) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    bool ok = std::isalnum(c) || c == '+' || c == '/' || c == '-' || c == '_';
    if (!ok) return false;
  }
  return true;
}

bool ascii_equals_ignore_case(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); i++) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

std::string infer_mime_type(std::string_view filename) {
  size_t dot = filename.rfind('.');
  if (dot == std::string_view::npos || dot + 1 >= filename.size()) {
    return "application/octet-stream";
  }
  std::string ext(filename.substr(dot + 1));
  std::transform(ext.begin(), ext.end(), ext.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  static const std::unordered_map<std::string, const char *> kMimes = {
      {"txt", "text/plain"},
      {"md", "text/markdown"},
      {"markdown", "text/markdown"},
      {"csv", "text/csv"},
      {"tsv", "text/tab-separated-values"},
      {"html", "text/html"},
      {"htm", "text/html"},
      {"css", "text/css"},
      {"js", "application/javascript"},
      {"mjs", "application/javascript"},
      {"ts", "application/typescript"},
      {"json", "application/json"},
      {"xml", "application/xml"},
      {"yaml", "application/x-yaml"},
      {"yml", "application/x-yaml"},
      {"pdf", "application/pdf"},
      {"rtf", "application/rtf"},
      {"doc", "application/msword"},
      {"docx",
       "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
      {"xls", "application/vnd.ms-excel"},
      {"xlsx",
       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
      {"ppt", "application/vnd.ms-powerpoint"},
      {"pptx",
       "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
      {"odt", "application/vnd.oasis.opendocument.text"},
      {"ods", "application/vnd.oasis.opendocument.spreadsheet"},
      {"odp", "application/vnd.oasis.opendocument.presentation"},
      {"epub", "application/epub+zip"},
      {"png", "image/png"},
      {"jpg", "image/jpeg"},
      {"jpeg", "image/jpeg"},
      {"gif", "image/gif"},
      {"webp", "image/webp"},
      {"svg", "image/svg+xml"},
      {"bmp", "image/bmp"},
      {"ico", "image/x-icon"},
      {"tiff", "image/tiff"},
      {"tif", "image/tiff"},
      {"mp3", "audio/mpeg"},
      {"wav", "audio/wav"},
      {"ogg", "audio/ogg"},
      {"flac", "audio/flac"},
      {"m4a", "audio/mp4"},
      {"mp4", "video/mp4"},
      {"mkv", "video/x-matroska"},
      {"webm", "video/webm"},
      {"mov", "video/quicktime"},
      {"avi", "video/x-msvideo"},
      {"zip", "application/zip"},
      {"gz", "application/gzip"},
      {"tgz", "application/gzip"},
      {"tar", "application/x-tar"},
      {"bz2", "application/x-bzip2"},
      {"xz", "application/x-xz"},
      {"zst", "application/zstd"},
      {"7z", "application/x-7z-compressed"},
      {"rar", "application/vnd.rar"},
      {"wasm", "application/wasm"},
      {"sh", "application/x-sh"},
      {"py", "text/x-python"},
      {"c", "text/x-c"},
      {"cc", "text/x-c++"},
      {"cpp", "text/x-c++"},
      {"h", "text/x-c"},
      {"hpp", "text/x-c++"},
      {"go", "text/x-go"},
      {"rs", "text/x-rust"},
      {"java", "text/x-java-source"},
      {"sql", "application/sql"},
  };
  auto it = kMimes.find(ext);
  return it != kMimes.end() ? std::string(it->second)
                            : std::string("application/octet-stream");
}

std::string to_lower_ascii(std::string_view s) {
  std::string out(s);
  for (char &c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string encode_onedrive_share_token(std::string_view share_url) {
  if (share_url.empty()) return {};
  if (share_url.size() > 2 && share_url[0] == 'u' && share_url[1] == '!') {
    return std::string(share_url);
  }
  return "u!" + base64url_encode(
                    reinterpret_cast<const uint8_t *>(share_url.data()),
                    share_url.size());
}

std::string convert_onedrive_direct_download_url(std::string_view share_url) {
  if (share_url.empty()) return {};
  std::string url(share_url);
  std::string lower = to_lower_ascii(url);
  // SharePoint / OneDrive for Business web links (global, China, US Gov, DoD,
  // Germany) accept ?download=1 / &download=1.
  if (lower.find("sharepoint.com") != std::string::npos ||
      lower.find("sharepoint.cn") != std::string::npos ||
      lower.find("sharepoint.us") != std::string::npos ||
      lower.find("sharepoint-mil.us") != std::string::npos ||
      lower.find("sharepoint.de") != std::string::npos) {
    if (lower.find("download=1") != std::string::npos) return url;
    return url + (url.find('?') == std::string::npos ? "?download=1"
                                                     : "&download=1");
  }
  // Consumer OneDrive sharing URLs convert via Microsoft Graph v1.0 shares
  // endpoint (replacing retired api.onedrive.com/v1.0/shares).
  return "https://graph.microsoft.com/v1.0/shares/" +
         encode_onedrive_share_token(share_url) + "/root/content";
}

bool is_link_export_extension(std::string_view ext) {
  std::string lower(ext);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (!lower.empty() && lower[0] == '.') lower.erase(0, 1);
  return lower == "desktop" || lower == "url" || lower == "webloc" ||
         lower == "link.html";
}

static std::string xml_html_escape(std::string_view s) {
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
        out += "&#39;";
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::string generate_cloud_link_file_content(std::string_view ext,
                                             std::string_view name,
                                             std::string_view web_url) {
  std::string lower(ext);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (!lower.empty() && lower[0] == '.') lower.erase(0, 1);

  if (lower == "desktop") {
    return "[Desktop Entry]\nIcon=text-html\nType=Link\nName=" +
           std::string(name) + "\nURL[$e]=" + std::string(web_url) + "\n";
  }
  if (lower == "url") {
    return "[InternetShortcut]\r\nURL=" + std::string(web_url) + "\r\n";
  }
  if (lower == "webloc") {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n<dict>\n\t<key>URL</key>\n\t<string>" +
           xml_html_escape(web_url) + "</string>\n</dict>\n</plist>\n";
  }
  // Default: .link.html
  std::string esc_url = xml_html_escape(web_url);
  std::string esc_name = xml_html_escape(name);
  return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
         "<meta http-equiv=\"refresh\" content=\"0; url=" +
         esc_url + "\"><title>" + esc_name +
         "</title></head><body><a href=\"" + esc_url + "\">" + esc_name +
         "</a></body></html>\n";
}

int validate_baidu_filename(std::string_view name) {
  if (name.empty() || name == "." || name == "..") return -EINVAL;
  if (name.size() > kMaxPosixNameLength) return -ENAMETOOLONG;
  for (unsigned char c : name) {
    if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == ':' ||
        c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
      return -EINVAL;
    }
  }
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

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
  // P67 (G63-P1-05): Strict unsigned decimal integer parser rejecting leading/
  // trailing whitespace, signs, non-digits, and uint64_t overflow.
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

bool parse_strong_etag(std::string_view raw, std::string *unquoted_out) {
  if (unquoted_out) unquoted_out->clear();
  while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) return false;
  if (raw.size() >= 2 && (raw[0] == 'W' || raw[0] == 'w') && raw[1] == '/') {
    return false;
  }
  if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
    raw = raw.substr(1, raw.size() - 2);
  }
  if (raw.empty()) return false;
  for (unsigned char c : raw) {
    if (c <= 0x20 || c >= 0x7F || c == '"') return false;
  }
  if (unquoted_out) unquoted_out->assign(raw.data(), raw.size());
  return true;
}

std::string quote_etag(std::string_view unquoted_or_quoted) {
  std::string clean = strip_etag_quotes(unquoted_or_quoted);
  if (clean.empty()) return {};
  return "\"" + clean + "\"";
}

namespace {

size_t find_xml_tag_end(std::string_view xml, size_t start) {
  char quote = 0;
  for (size_t i = start; i < xml.size(); ++i) {
    char c = xml[i];
    if (quote != 0) {
      if (c == quote) quote = 0;
    } else if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '>') {
      return i;
    }
  }
  return std::string_view::npos;
}

bool find_next_xml_element_ex(std::string_view xml, std::string_view tag,
                              size_t *cursor, std::string_view *inner_out,
                              bool *malformed_out) {
  if (malformed_out) *malformed_out = false;
  if (!cursor || !inner_out || tag.empty()) return false;

  size_t pos = *cursor;
  while (pos < xml.size()) {
    size_t lt = xml.find('<', pos);
    if (lt == std::string_view::npos) return false;
    size_t name_start = lt + 1;
    if (name_start >= xml.size()) {
      if (malformed_out) *malformed_out = true;
      return false;
    }
    // P47-7: Properly skip XML comments (`<!-- ... -->`), CDATA sections
    // (`<![CDATA[...]]>`), processing instructions (`<?...?>`), and `<!...>`
    // declarations so fake tags inside comments or CDATA are never matched.
    if (xml[name_start] == '!' || xml[name_start] == '?') {
      if (xml.compare(lt, 4, "<!--") == 0) {
        size_t end_c = xml.find("-->", lt + 4);
        if (end_c == std::string_view::npos) {
          if (malformed_out) *malformed_out = true;
          return false;
        }
        pos = end_c + 3;
        continue;
      }
      if (xml.compare(lt, 9, "<![CDATA[") == 0) {
        size_t end_cd = xml.find("]]>", lt + 9);
        if (end_cd == std::string_view::npos) {
          if (malformed_out) *malformed_out = true;
          return false;
        }
        pos = end_cd + 3;
        continue;
      }
      if (xml[name_start] == '?') {
        size_t end_pi = xml.find("?>", lt + 2);
        if (end_pi == std::string_view::npos) {
          if (malformed_out) *malformed_out = true;
          return false;
        }
        pos = end_pi + 2;
        continue;
      }
      size_t decl_gt = find_xml_tag_end(xml, lt + 2);
      if (decl_gt == std::string_view::npos) {
        if (malformed_out) *malformed_out = true;
        return false;
      }
      pos = decl_gt + 1;
      continue;
    }
    if (xml[name_start] == '/') {
      size_t gt = xml.find('>', name_start + 1);
      if (gt == std::string_view::npos) {
        if (malformed_out) *malformed_out = true;
        return false;
      }
      pos = gt + 1;
      continue;
    }

    size_t gt = find_xml_tag_end(xml, name_start);
    if (gt == std::string_view::npos) {
      if (malformed_out) *malformed_out = true;
      return false;
    }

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
      // Scan forward for matching closing tag while skipping XML comments,
      // CDATA sections, PIs, and nested same-name opening/closing tags.
      size_t scan = gt + 1;
      size_t depth = 0;
      while (scan < xml.size()) {
        size_t nlt = xml.find('<', scan);
        if (nlt == std::string_view::npos) break;
        if (nlt + 1 >= xml.size()) {
          if (malformed_out) *malformed_out = true;
          return false;
        }
        if (xml[nlt + 1] == '!' || xml[nlt + 1] == '?') {
          if (xml.compare(nlt, 4, "<!--") == 0) {
            size_t end_c = xml.find("-->", nlt + 4);
            if (end_c == std::string_view::npos) {
              if (malformed_out) *malformed_out = true;
              return false;
            }
            scan = end_c + 3;
            continue;
          }
          if (xml.compare(nlt, 9, "<![CDATA[") == 0) {
            size_t end_cd = xml.find("]]>", nlt + 9);
            if (end_cd == std::string_view::npos) {
              if (malformed_out) *malformed_out = true;
              return false;
            }
            scan = end_cd + 3;
            continue;
          }
          if (xml[nlt + 1] == '?') {
            size_t end_pi = xml.find("?>", nlt + 2);
            if (end_pi == std::string_view::npos) {
              if (malformed_out) *malformed_out = true;
              return false;
            }
            scan = end_pi + 2;
            continue;
          }
          size_t decl_gt = find_xml_tag_end(xml, nlt + 2);
          if (decl_gt == std::string_view::npos) {
            if (malformed_out) *malformed_out = true;
            return false;
          }
          scan = decl_gt + 1;
          continue;
        }
        if (xml[nlt + 1] == '/') {
          size_t cgt = xml.find('>', nlt + 2);
          if (cgt == std::string_view::npos) {
            if (malformed_out) *malformed_out = true;
            return false;
          }
          size_t cend = cgt;
          while (cend > nlt + 2 &&
                 (xml[cend - 1] == ' ' || xml[cend - 1] == '\t' ||
                  xml[cend - 1] == '\r' || xml[cend - 1] == '\n')) {
            cend--;
          }
          std::string_view cname = xml.substr(nlt + 2, cend - (nlt + 2));
          const bool matches =
              (cname == full_name) || (full_name != tag && cname == tag);
          if (matches) {
            if (depth == 0) {
              *inner_out = xml.substr(gt + 1, nlt - (gt + 1));
              *cursor = cgt + 1;
              return true;
            }
            --depth;
          }
          scan = cgt + 1;
          continue;
        }
        size_t ogt = find_xml_tag_end(xml, nlt + 1);
        if (ogt == std::string_view::npos) {
          if (malformed_out) *malformed_out = true;
          return false;
        }
        if (!(ogt > nlt + 1 && xml[ogt - 1] == '/')) {
          size_t onend = nlt + 1;
          while (onend < ogt && xml[onend] != ' ' && xml[onend] != '\t' &&
                 xml[onend] != '\r' && xml[onend] != '\n' &&
                 xml[onend] != '/') {
            onend++;
          }
          std::string_view ofull = xml.substr(nlt + 1, onend - (nlt + 1));
          std::string_view olocal = ofull;
          size_t ocol = ofull.rfind(':');
          if (ocol != std::string_view::npos) {
            olocal = ofull.substr(ocol + 1);
          }
          if (olocal == tag) {
            ++depth;
          }
        }
        scan = ogt + 1;
      }
      if (malformed_out) *malformed_out = true;
      return false;
    }
    pos = gt + 1;
  }
  return false;
}

}  // namespace

// Finds the inner text of the next <tag ...>...</tag> occurrence starting at
// *cursor. Advances *cursor past </tag>, skipping comments and CDATA cleanly.
bool find_next_xml_element(std::string_view xml, std::string_view tag,
                           size_t *cursor, std::string_view *inner_out) {
  return find_next_xml_element_ex(xml, tag, cursor, inner_out, nullptr);
}

// Extracts logical text content from an element's inner XML: strips XML
// comments (`<!-- ... -->`), preserves `<![CDATA[...]]>` payloads verbatim
// without XML entity unescaping, and unescapes XML entities in normal text.
bool s3_xml_extract_text(std::string_view inner, std::string *out) {
  if (!out) return false;
  out->clear();
  if (inner.find('<') == std::string_view::npos) {
    *out = s3_xml_unescape(inner);
    return true;
  }
  out->reserve(inner.size());
  size_t pos = 0;
  while (pos < inner.size()) {
    size_t lt = inner.find('<', pos);
    if (lt == std::string_view::npos) {
      *out += s3_xml_unescape(inner.substr(pos));
      return true;
    }
    if (lt > pos) {
      *out += s3_xml_unescape(inner.substr(pos, lt - pos));
    }
    if (inner.compare(lt, 4, "<!--") == 0) {
      size_t end_c = inner.find("-->", lt + 4);
      if (end_c == std::string_view::npos) {
        out->clear();
        return false;
      }
      pos = end_c + 3;
      continue;
    }
    if (inner.compare(lt, 9, "<![CDATA[") == 0) {
      size_t end_cd = inner.find("]]>", lt + 9);
      if (end_cd == std::string_view::npos) {
        out->clear();
        return false;
      }
      out->append(inner.data() + lt + 9, end_cd - (lt + 9));
      pos = end_cd + 3;
      continue;
    }
    out->push_back('<');
    pos = lt + 1;
  }
  return true;
}

// P47-7: Strict single-value XML tag extractor rejecting duplicate occurrences
// and malformed XML (unclosed comments, CDATA, or tags).
XmlSingletonStatus extract_singleton_xml_tag(std::string_view xml,
                                             std::string_view tag,
                                             std::string *out) {
  if (out) out->clear();
  size_t cur = 0;
  std::string_view first_inner;
  bool malformed1 = false;
  if (!find_next_xml_element_ex(xml, tag, &cur, &first_inner, &malformed1)) {
    return malformed1 ? XmlSingletonStatus::kMalformed
                      : XmlSingletonStatus::kMissing;
  }
  std::string_view second_inner;
  bool malformed2 = false;
  if (find_next_xml_element_ex(xml, tag, &cur, &second_inner, &malformed2)) {
    return XmlSingletonStatus::kDuplicate;
  }
  if (malformed2) {
    return XmlSingletonStatus::kMalformed;
  }
  std::string decoded;
  if (!s3_xml_extract_text(first_inner, &decoded)) {
    return XmlSingletonStatus::kMalformed;
  }
  if (out) *out = std::move(decoded);
  return XmlSingletonStatus::kOk;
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
  if (!out || raw.empty()) return false;
  // P47-7: Reject CRLF, NUL, ASCII control characters, whitespace, and
  // non-ASCII bytes anywhere in the S3 endpoint URL.
  for (unsigned char c : raw) {
    if (c <= 0x20 || c >= 0x7F) return false;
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
  // P47-7: Reject non-empty path (anything other than empty or a single
  // trailing '/'), query ('?'), or fragment ('#').
  size_t delim = rest.find_first_of("/?#");
  std::string_view auth = rest;
  if (delim != std::string_view::npos) {
    std::string_view tail = rest.substr(delim);
    if (tail != "/") return false;
    auth = rest.substr(0, delim);
  }
  if (auth.empty() || auth.find('@') != std::string_view::npos ||
      auth.find('\\') != std::string_view::npos) {
    return false;
  }

  if (auth.front() == '[') {
    size_t close = auth.find(']');
    if (close == std::string_view::npos || close <= 1) return false;
    std::string_view ipv6 = auth.substr(1, close - 1);
    if (ipv6.size() < 2 || ipv6.size() > 45 ||
        ipv6.find(':') == std::string_view::npos ||
        ipv6.find(":::") != std::string_view::npos) {
      return false;
    }
    for (char c : ipv6) {
      const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                      (c >= 'A' && c <= 'F') || c == ':' || c == '.';
      if (!ok) return false;
    }
    ep.host = to_lower_ascii(ipv6);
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
    if (auth.find('[') != std::string_view::npos ||
        auth.find(']') != std::string_view::npos) {
      return false;
    }
    size_t colon = auth.find(':');
    std::string_view host_sv;
    if (colon != std::string_view::npos) {
      if (auth.find(':', colon + 1) != std::string_view::npos) return false;
      host_sv = auth.substr(0, colon);
      std::string_view port_sv = auth.substr(colon + 1);
      uint64_t p = 0;
      if (port_sv.empty() || !parse_u64_sv(port_sv, &p) || p == 0 ||
          p > 65535) {
        return false;
      }
      ep.port = static_cast<uint16_t>(p);
    } else {
      host_sv = auth;
      ep.port = default_port;
    }
    // Validate RFC 1123 hostname / IPv4 literal bytes strictly.
    if (host_sv.empty() || host_sv.size() > 253 || host_sv.front() == '.' ||
        host_sv.back() == '.' || host_sv.front() == '-' ||
        host_sv.back() == '-') {
      return false;
    }
    size_t label_start = 0;
    while (label_start <= host_sv.size()) {
      size_t dot = host_sv.find('.', label_start);
      std::string_view label =
          (dot == std::string_view::npos)
              ? host_sv.substr(label_start)
              : host_sv.substr(label_start, dot - label_start);
      if (label.empty() || label.size() > 63 || label.front() == '-' ||
          label.back() == '-') {
        return false;
      }
      for (char c : label) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-';
        if (!ok) return false;
      }
      if (dot == std::string_view::npos) break;
      label_start = dot + 1;
    }
    ep.host = to_lower_ascii(host_sv);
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
  // P47-7: Reject any ASCII control character (including CRLF/NUL/tab) or
  // non-ASCII byte anywhere in the endpoint list.
  for (unsigned char c : csv) {
    if (c < 0x20 || c >= 0x7F) return {};
  }
  while (!csv.empty() && csv.front() == ' ') csv.remove_prefix(1);
  while (!csv.empty() && csv.back() == ' ') csv.remove_suffix(1);
  if (csv.empty()) return out;

  // P47-7: Fail-fast if ANY comma/semicolon-separated entry is empty or
  // malformed instead of silently skipping bad entries.
  size_t pos = 0;
  while (pos <= csv.size()) {
    size_t sep = csv.find_first_of(",;", pos);
    std::string_view entry =
        (sep == std::string_view::npos) ? csv.substr(pos)
                                        : csv.substr(pos, sep - pos);
    while (!entry.empty() && entry.front() == ' ') entry.remove_prefix(1);
    while (!entry.empty() && entry.back() == ' ') entry.remove_suffix(1);
    if (entry.empty()) return {};
    S3ParsedEndpoint ep;
    if (!parse_s3_endpoint(entry, &ep)) {
      return {};
    }
    out.push_back(std::move(ep));
    if (sep == std::string_view::npos) break;
    pos = sep + 1;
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
    // P67 (G63-P1-01): Include Volcengine TOS `x-tos-*` headers alongside
    // `content-md5` and `x-amz-*` in AWS4-HMAC-SHA256 canonical signed headers.
    if (lname == "content-md5" || lname.compare(0, 6, "x-amz-") == 0 ||
        lname.compare(0, 6, "x-tos-") == 0) {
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
  std::string val;
  if (extract_singleton_xml_tag(xml, tag, &val) != XmlSingletonStatus::kOk) {
    return {};
  }
  return val;
}

bool s3_detail::s3_extract_error_code_strict(std::string_view xml,
                                             std::string *code_out,
                                             bool *malformed_out) {
  if (code_out) code_out->clear();
  if (malformed_out) *malformed_out = false;
  size_t cur = 0;
  std::string_view err_block;
  if (!find_next_xml_element(xml, "Error", &cur, &err_block)) {
    return false;
  }
  // Check for duplicate <Error> elements.
  std::string_view dup_block;
  if (find_next_xml_element(xml, "Error", &cur, &dup_block)) {
    if (malformed_out) *malformed_out = true;
    return true;
  }
  std::string code;
  auto st = extract_singleton_xml_tag(err_block, "Code", &code);
  if (st != XmlSingletonStatus::kOk || code.empty()) {
    if (malformed_out) *malformed_out = true;
    return true;
  }
  if (code_out) *code_out = std::move(code);
  return true;
}

static std::string extract_json_string_field(std::string_view json,
                                             std::string_view key) {
  std::string pat;
  pat.reserve(key.size() + 2);
  pat.push_back('"');
  pat.append(key.data(), key.size());
  pat.push_back('"');
  size_t pos = 0;
  while ((pos = json.find(pat, pos)) != std::string_view::npos) {
    size_t p = pos + pat.size();
    while (p < json.size() &&
           (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' ||
            json[p] == '\n')) {
      ++p;
    }
    if (p < json.size() && json[p] == ':') {
      ++p;
      while (p < json.size() &&
             (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' ||
              json[p] == '\n')) {
        ++p;
      }
      if (p < json.size() && json[p] == '"') {
        ++p;
        std::string out;
        while (p < json.size() && json[p] != '"') {
          if (json[p] == '\\' && p + 1 < json.size()) ++p;
          out.push_back(json[p++]);
        }
        if (p < json.size() && json[p] == '"') return out;
      }
    }
    pos += pat.size();
  }
  return {};
}

std::string s3_extract_error_code(std::string_view xml) {
  std::string code;
  bool malformed = false;
  if (s3_detail::s3_extract_error_code_strict(xml, &code, &malformed)) {
    return malformed ? std::string("MalformedXML") : code;
  }
  // P67 (G63-P1-02): Fallback for TOS / S3 JSON error responses
  // (`{"Code":"...","EC":"...","RequestId":"..."}`).
  size_t first = xml.find_first_not_of(" \t\r\n");
  if (first != std::string_view::npos && xml[first] == '{') {
    std::string jcode = extract_json_string_field(xml, "Code");
    if (!jcode.empty()) return jcode;
  }
  return {};
}

std::string s3_extract_error_ec(std::string_view body) {
  std::string ec = s3_extract_xml_tag(body, "EC");
  if (!ec.empty()) return ec;
  size_t first = body.find_first_not_of(" \t\r\n");
  if (first != std::string_view::npos && body[first] == '{') {
    return extract_json_string_field(body, "EC");
  }
  return {};
}

bool s3_parse_list_v2_xml(std::string_view xml, S3ListV2Result *out) {
  if (!out) return false;
  *out = S3ListV2Result{};

  size_t root_cur = 0;
  std::string_view body;
  bool root_malformed = false;
  if (!find_next_xml_element_ex(xml, "ListBucketResult", &root_cur, &body,
                                &root_malformed)) {
    return false;
  }
  std::string_view dup_root;
  bool dup_malformed = false;
  if (find_next_xml_element_ex(xml, "ListBucketResult", &root_cur, &dup_root,
                               &dup_malformed) ||
      dup_malformed) {
    return false;
  }

  std::string enc_type;
  auto enc_st = extract_singleton_xml_tag(body, "EncodingType", &enc_type);
  if (enc_st == XmlSingletonStatus::kDuplicate ||
      enc_st == XmlSingletonStatus::kMalformed) {
    return false;
  }
  const bool url_encoded = ascii_equals_ignore_case(enc_type, "url");

  std::string trunc_str;
  auto trunc_st = extract_singleton_xml_tag(body, "IsTruncated", &trunc_str);
  if (trunc_st == XmlSingletonStatus::kDuplicate ||
      trunc_st == XmlSingletonStatus::kMalformed) {
    return false;
  }
  out->is_truncated = ascii_equals_ignore_case(trunc_str, "true");

  std::string next_tok;
  auto tok_st =
      extract_singleton_xml_tag(body, "NextContinuationToken", &next_tok);
  if (tok_st == XmlSingletonStatus::kDuplicate ||
      tok_st == XmlSingletonStatus::kMalformed) {
    return false;
  }
  out->next_continuation_token = std::move(next_tok);

  std::string kc_str;
  auto kc_st = extract_singleton_xml_tag(body, "KeyCount", &kc_str);
  if (kc_st == XmlSingletonStatus::kDuplicate ||
      kc_st == XmlSingletonStatus::kMalformed) {
    return false;
  }
  if (kc_st == XmlSingletonStatus::kOk && !kc_str.empty()) {
    uint64_t kc = 0;
    if (!parse_u64_sv(kc_str, &kc)) return false;
    out->key_count = kc;
  }

  // Parse <Contents> entries strictly (P47-7: fail closed on duplicate critical
  // tags, malformed XML, or invalid/negative/non-decimal/overflowing <Size>).
  size_t c_cur = 0;
  std::string_view c_block;
  bool c_malformed = false;
  while (find_next_xml_element_ex(body, "Contents", &c_cur, &c_block,
                                  &c_malformed)) {
    std::string key_text;
    auto key_st = extract_singleton_xml_tag(c_block, "Key", &key_text);
    if (key_st == XmlSingletonStatus::kDuplicate ||
        key_st == XmlSingletonStatus::kMalformed) {
      return false;
    }
    if (key_st == XmlSingletonStatus::kMissing) continue;

    S3ListObjectEntry entry;
    entry.key = url_encoded ? s3_url_decode(key_text, /*plus_as_space=*/true)
                            : std::move(key_text);

    std::string size_str;
    auto sz_st = extract_singleton_xml_tag(c_block, "Size", &size_str);
    if (sz_st != XmlSingletonStatus::kOk) {
      return false;
    }
    uint64_t sz = 0;
    if (!parse_u64_sv(size_str, &sz) ||
        sz > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    entry.size = sz;

    std::string lm;
    auto lm_st = extract_singleton_xml_tag(c_block, "LastModified", &lm);
    if (lm_st == XmlSingletonStatus::kDuplicate ||
        lm_st == XmlSingletonStatus::kMalformed) {
      return false;
    }
    if (lm_st == XmlSingletonStatus::kOk && !lm.empty()) {
      (void)parse_rfc3339(lm, &entry.mtime);
    }

    std::string etag_raw;
    auto et_st = extract_singleton_xml_tag(c_block, "ETag", &etag_raw);
    if (et_st == XmlSingletonStatus::kDuplicate ||
        et_st == XmlSingletonStatus::kMalformed) {
      return false;
    }
    entry.etag = strip_etag_quotes(etag_raw);
    // P67 (G63-P1-03) + P75 (G71-P1-04): Parse and URL-decode optional inline
    // <UserMeta><Key>...</Key><Value>...</Value></UserMeta> returned by TOS/S3
    // ListObjectsV2 when `fetch-meta=true`.
    size_t um_cur = 0;
    std::string_view um_block;
    bool um_malformed = false;
    while (find_next_xml_element_ex(c_block, "UserMeta", &um_cur, &um_block,
                                    &um_malformed)) {
      std::string mk, mv;
      if (extract_singleton_xml_tag(um_block, "Key", &mk) ==
              XmlSingletonStatus::kOk &&
          !mk.empty()) {
        (void)extract_singleton_xml_tag(um_block, "Value", &mv);
        if (url_encoded) {
          mk = s3_url_decode(mk, /*plus_as_space=*/false);
        }
        mv = s3_url_decode(mv, /*plus_as_space=*/false);
        entry.user_meta.emplace_back(std::move(mk), std::move(mv));
      }
    }
    out->objects.push_back(std::move(entry));
  }
  if (c_malformed) return false;

  // Parse <CommonPrefixes> entries.
  size_t p_cur = 0;
  std::string_view p_block;
  bool p_malformed = false;
  while (find_next_xml_element_ex(body, "CommonPrefixes", &p_cur, &p_block,
                                  &p_malformed)) {
    size_t sub_cur = 0;
    std::string_view raw_pfx;
    bool sub_malformed = false;
    while (find_next_xml_element_ex(p_block, "Prefix", &sub_cur, &raw_pfx,
                                    &sub_malformed)) {
      std::string pfx_text;
      if (!s3_xml_extract_text(raw_pfx, &pfx_text)) return false;
      out->common_prefixes.push_back(
          url_encoded ? s3_url_decode(pfx_text, /*plus_as_space=*/true)
                      : std::move(pfx_text));
    }
    if (sub_malformed) return false;
  }
  if (p_malformed) return false;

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

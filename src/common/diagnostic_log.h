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

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace OssFileSystem {
namespace diagnostic_log {

// Sanitizes arbitrary backend/SDK error strings before writing to logs
// (inspired by TosFuse diagnostic_log::Text in tos/src/diagnostic_log.h):
//   - Suppresses raw XML/JSON backend bodies (`<backend payload omitted; bytes=N>`),
//     including arbitrary-length XML (`<...>` regardless of <=160B).
//   - Delimiter-aware full-input scan for sensitive credential/auth/token fields
//     (avoids false-redacting prose like "authorization failed").
//   - Escapes control bytes (0x00-0x1F, 0x7F) to prevent log forging/injection.
//   - Strictly bounds final escaped output width to max_len UTF-8-safely.
inline std::string sanitize(std::string_view input, size_t max_len = 512) {
  if (input.empty()) return {};

  // Trim leading whitespace to inspect payload shape.
  size_t first = 0;
  while (first < input.size() &&
         (input[first] == ' ' || input[first] == '\t' || input[first] == '\r' ||
          input[first] == '\n')) {
    ++first;
  }
  if (first < input.size() &&
      (input[first] == '{' || input[first] == '[' || input[first] == '<')) {
    return "<backend payload omitted; bytes=" + std::to_string(input.size()) +
           ">";
  }

  // Full-input case-insensitive delimiter-aware sensitive token scan.
  std::string lower;
  lower.reserve(input.size());
  for (size_t i = 0; i < input.size(); ++i) {
    lower.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(input[i]))));
  }
  auto is_ident_char = [](char c) -> bool {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) != 0 || c == '_' || c == '-';
  };
  auto is_kv_sep_ahead = [&](size_t pos) -> bool {
    while (pos < lower.size() &&
           (lower[pos] == ' ' || lower[pos] == '\t' || lower[pos] == '"' ||
            lower[pos] == '\'')) {
      ++pos;
    }
    return pos < lower.size() && (lower[pos] == '=' || lower[pos] == ':');
  };
  // Terms that are always sensitive when matched at token boundaries (e.g.
  // "bearer <tok>", "x-amz-security-token", "secretaccesskey", "signature=").
  static constexpr std::string_view kAlwaysSensitive[] = {
      "secret_key",      "secretkey",       "secretaccesskey",
      "access_key",      "accesskey",       "security_token",
      "session_token",   "x-amz-security-token",
      "x-amz-signature", "signature=",      "credential=",
      "bearer ",         "refresh_token",   "aws4-hmac-sha256",
      "sse-c-key",       "customer-key",
  };
  for (std::string_view term : kAlwaysSensitive) {
    size_t pos = lower.find(term);
    while (pos != std::string::npos) {
      bool left_ok = (pos == 0 || !is_ident_char(lower[pos - 1]));
      if (left_ok) return "<sensitive diagnostic omitted>";
      pos = lower.find(term, pos + 1);
    }
  }
  // Terms that are sensitive only when used as a key/header (`key=val` or
  // `header: val`), avoiding false redaction of prose ("authorization failed").
  static constexpr std::string_view kKvSensitive[] = {
      "authorization", "password", "passwd", "token", "secret", "cookie",
  };
  for (std::string_view term : kKvSensitive) {
    size_t pos = lower.find(term);
    while (pos != std::string::npos) {
      bool left_ok = (pos == 0 || !is_ident_char(lower[pos - 1]));
      size_t end = pos + term.size();
      bool right_ok = (end == lower.size() || !is_ident_char(lower[end]));
      if (left_ok && right_ok && is_kv_sep_ahead(end)) {
        return "<sensitive diagnostic omitted>";
      }
      pos = lower.find(term, pos + 1);
    }
  }

  // Escape control characters and strictly bound output width to max_len.
  static constexpr std::string_view kTruncSuffix = "...(truncated)";
  const size_t eff_max = (max_len == 0) ? 1 : max_len;
  std::string out;
  out.reserve(std::min(input.size(), eff_max));
  bool truncated = false;
  for (size_t i = 0; i < input.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(input[i]);
    char esc[8];
    std::string_view piece;
    if (c < 0x20 || c == 0x7F) {
      int n = std::snprintf(esc, sizeof(esc), "\\x%02x",
                            static_cast<unsigned int>(c));
      piece = std::string_view(esc, static_cast<size_t>(n > 0 ? n : 0));
    } else {
      piece = std::string_view(input.data() + i, 1);
    }
    if (out.size() + piece.size() > eff_max) {
      truncated = true;
      break;
    }
    out.append(piece.data(), piece.size());
  }
  if (truncated) {
    // Trim cleanly on UTF-8 boundary so multi-byte characters are never split,
    // while keeping escaped body strictly <= eff_max before the suffix.
    while (!out.empty() &&
           (static_cast<unsigned char>(out.back()) & 0xC0) == 0x80) {
      out.pop_back();
    }
    if (!out.empty() &&
        (static_cast<unsigned char>(out.back()) & 0xC0) == 0xC0) {
      out.pop_back();
    }
    out.append(kTruncSuffix.data(), kTruncSuffix.size());
  }
  return out;
}

// First-hit immediate + periodic time-gated CAS error logger (inspired by
// TosFuse ShouldLogRepeatedRequestError in client_impl.cc:219-232).
class ThrottledErrorGate {
 public:
  explicit ThrottledErrorGate(uint64_t interval_ms = 10000,
                              uint64_t sample_every = 1000)
      : interval_ms_(interval_ms), sample_every_(sample_every) {}

  bool should_log(uint64_t *occurrence_out = nullptr) {
    uint64_t n = count_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (occurrence_out) *occurrence_out = n;
    if (n == 1) {
      last_log_ms_.store(steady_now_ms(), std::memory_order_relaxed);
      return true;
    }
    if (sample_every_ > 0 && (n % sample_every_) != 0) {
      return false;
    }
    uint64_t now = steady_now_ms();
    uint64_t prev = last_log_ms_.load(std::memory_order_relaxed);
    if (now >= prev && (now - prev) < interval_ms_) {
      return false;
    }
    return last_log_ms_.compare_exchange_strong(prev, now,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed);
  }

  uint64_t occurrences() const {
    return count_.load(std::memory_order_relaxed);
  }

 private:
  static uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  uint64_t interval_ms_;
  uint64_t sample_every_;
  std::atomic<uint64_t> count_{0};
  std::atomic<uint64_t> last_log_ms_{0};
};

}  // namespace diagnostic_log
}  // namespace OssFileSystem

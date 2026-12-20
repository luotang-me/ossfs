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
//   - Suppresses raw XML/JSON backend bodies (`<backend payload omitted; bytes=N>`).
//   - Redacts sensitive credential/auth/token substrings (`<sensitive diagnostic omitted>`).
//   - Escapes control bytes (0x00-0x1F, 0x7F) to prevent log forging/injection.
//   - Truncates UTF-8-safely at max_len bytes.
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
      (input[first] == '{' || input[first] == '[' ||
       (input[first] == '<' && input.size() > 160))) {
    return "<backend payload omitted; bytes=" + std::to_string(input.size()) +
           ">";
  }

  // Case-insensitive sensitive token check.
  std::string lower;
  lower.reserve(std::min<size_t>(input.size(), 2048));
  for (size_t i = 0; i < std::min<size_t>(input.size(), 2048); ++i) {
    lower.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(input[i]))));
  }
  static constexpr std::string_view kSensitiveTerms[] = {
      "authorization",  "secret_key",      "secretaccesskey", "access_key",
      "security_token", "session_token",   "x-amz-security-token",
      "signature=",     "password",        "credential=",     "bearer ",
      "refresh_token",
  };
  for (std::string_view term : kSensitiveTerms) {
    if (lower.find(term) != std::string::npos) {
      return "<sensitive diagnostic omitted>";
    }
  }

  // Escape control characters and truncate safely on a UTF-8 boundary.
  std::string out;
  out.reserve(std::min(input.size(), max_len));
  size_t limit = std::min(input.size(), max_len);
  // Avoid splitting a multi-byte UTF-8 sequence at `limit`.
  while (limit > 0 && limit < input.size() &&
         (static_cast<unsigned char>(input[limit]) & 0xC0) == 0x80) {
    --limit;
  }
  for (size_t i = 0; i < limit; ++i) {
    unsigned char c = static_cast<unsigned char>(input[i]);
    if (c < 0x20 || c == 0x7F) {
      char esc[8];
      std::snprintf(esc, sizeof(esc), "\\x%02x", static_cast<unsigned int>(c));
      out.append(esc);
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  if (limit < input.size()) {
    out.append("...(truncated)");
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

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

#include <errno.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <map>
#include <sstream>
#include <string>
#include <string_view>

namespace OssFileSystem {

// P55 (P2-08 / P3-06 / P3-10):
//   1. Structured UDS control error envelope (`error_domain`, `detail_code`,
//      `request_id`, `static_mount_auth_failure`) + thread-local `LastControlError`.
//   2. Zero-payload JSON parse error formatter (never prints raw credential/config
//      payload bytes — only error code and byte length).
//   3. Strict `key=value` launcher capability parser & SSE/key option sanitizer.
//   4. POSIX errno boundary clamp (`>= 4096 -> EIO`).
//   5. Lock-free 16-shard auto-expiring rollback seal gate.

struct ControlError {
  int code = 0;  // 0 = ok, otherwise positive errno or domain error
  std::string error_domain;  // e.g. "posix", "auth", "resource", "control"
  std::string detail_code;   // e.g. "RESOURCELIMITED", "INVALID_ARG", "AUTH_FAIL"
  std::string request_id;
  std::string message;
  bool static_mount_auth_failure = false;

  bool ok() const { return code == 0; }

  std::string to_json() const {
    auto esc = [](std::string_view s) {
      std::string o;
      o.reserve(s.size() + 4);
      for (char c : s) {
        if (c == '"' || c == '\\') o.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) o.push_back(c);
      }
      return o;
    };
    std::ostringstream oss;
    oss << "{\"ok\":" << (ok() ? "true" : "false") << ",\"code\":" << code
        << ",\"error_domain\":\"" << esc(error_domain)
        << "\",\"detail_code\":\"" << esc(detail_code)
        << "\",\"request_id\":\"" << esc(request_id)
        << "\",\"static_mount_auth_failure\":"
        << (static_mount_auth_failure ? "true" : "false")
        << ",\"error\":\"" << esc(message) << "\"}";
    return oss.str();
  }
};

inline ControlError &last_control_error_tls() {
  thread_local ControlError err;
  return err;
}

inline void set_last_control_error(const ControlError &err) {
  last_control_error_tls() = err;
}

inline void clear_last_control_error() {
  last_control_error_tls() = ControlError{};
}

// P3-06: Zero-payload JSON parse error log helper (NEVER echoes payload text).
inline std::string format_zero_payload_json_error(std::string_view context,
                                                  int parse_code,
                                                  size_t payload_bytes) {
  std::ostringstream oss;
  oss << "json_parse_error context=" << context << " code=" << parse_code
      << " payload_bytes=" << payload_bytes << " (payload redacted)";
  return oss.str();
}

// P3-06: Strict `key=value` capability line parser (rejects malformed lines,
// empty keys, control chars, or duplicate keys).
inline bool parse_strict_capability_kv(
    std::string_view text, std::map<std::string, std::string> *out) {
  if (!out) return false;
  out->clear();
  size_t pos = 0;
  while (pos < text.size()) {
    size_t nl = text.find('\n', pos);
    std::string_view line =
        (nl == std::string_view::npos) ? text.substr(pos)
                                       : text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    pos = (nl == std::string_view::npos) ? text.size() : (nl + 1);
    if (line.empty() || line.front() == '#') continue;
    size_t eq = line.find('=');
    if (eq == std::string_view::npos || eq == 0) return false;
    std::string_view k = line.substr(0, eq);
    std::string_view v = line.substr(eq + 1);
    for (unsigned char c : k) {
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) {
        return false;
      }
    }
    for (unsigned char c : v) {
      if (c < 0x20u || c == 0x7Fu) return false;
    }
    std::string ks(k);
    if (out->count(ks)) return false;  // duplicate key
    out->emplace(std::move(ks), std::string(v));
  }
  return true;
}

// P3-10: Reject control chars, commas, or backslashes in SSE/key-path options.
inline bool is_safe_sse_or_key_option_value(std::string_view val) {
  if (val.empty()) return false;
  for (unsigned char c : val) {
    if (c < 0x20u || c == 0x7Fu || c == ',' || c == '\\') return false;
  }
  return true;
}

// P3-10 + P78 (G71-P2-18): Clamp any non-POSIX internal errno (>= 4096 or <= 0,
// guarding INT_MIN against signed negation UB) at FUSE reply boundary to EIO.
inline int clamp_posix_errno(int err) {
  if (err == std::numeric_limits<int>::min()) return EIO;
  int pos = (err < 0) ? -err : err;
  if (pos == 0) return 0;
  if (pos >= 4096 || pos < 0) return EIO;
  return pos;
}

// P3-10: Lock-free 16-shard auto-expiring rollback seal gate. Prevents
// concurrent writes from mutating sealed state during downgrade/rollback while
// automatically expiring if a coordinator dies.
class ShardedRollbackSealGate {
 public:
  static constexpr size_t kShards = 16;

  static ShardedRollbackSealGate &global() {
    static ShardedRollbackSealGate inst;
    return inst;
  }

  void seal_for_ms(uint64_t ttl_ms, uint64_t now_override_ms = 0) {
    const uint64_t exp = (now_override_ms ? now_override_ms : steady_ms()) + ttl_ms;
    for (auto &sh : shards_) {
      sh.expire_ms.store(exp, std::memory_order_release);
    }
  }

  void unseal() {
    for (auto &sh : shards_) {
      sh.expire_ms.store(0, std::memory_order_release);
    }
  }

  bool is_sealed(uint64_t key_hash, uint64_t now_override_ms = 0) const {
    const uint64_t exp =
        shards_[key_hash & (kShards - 1)].expire_ms.load(std::memory_order_acquire);
    if (exp == 0) return false;
    const uint64_t now = now_override_ms ? now_override_ms : steady_ms();
    return now < exp;
  }

  bool is_any_sealed(uint64_t now_override_ms = 0) const {
    return is_sealed(0, now_override_ms);
  }

 private:
  static uint64_t steady_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  struct alignas(64) Shard {
    std::atomic<uint64_t> expire_ms{0};
  };
  std::array<Shard, kShards> shards_{};
};

}  // namespace OssFileSystem

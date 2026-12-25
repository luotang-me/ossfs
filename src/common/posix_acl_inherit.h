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

#include <sys/stat.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// P18 (P1-1): Linux POSIX.1e binary ACL xattr parser & posix_acl_create()
// inheritance helper (system.posix_acl_default -> system.posix_acl_access).
// Matches Linux kernel <uapi/linux/posix_acl_xattr.h> wire layout (little-endian).
struct PosixAclEntry {
  uint16_t tag = 0;
  uint16_t perm = 0;
  uint32_t id = 0xFFFFFFFFu;
};

class PosixAclHelper {
 public:
  static constexpr uint32_t kAclXattrVersion = 2;
  static constexpr uint16_t kAclUserObj = 0x01;
  static constexpr uint16_t kAclUser = 0x02;
  static constexpr uint16_t kAclGroupObj = 0x04;
  static constexpr uint16_t kAclGroup = 0x08;
  static constexpr uint16_t kAclMask = 0x10;
  static constexpr uint16_t kAclOther = 0x20;
  static constexpr size_t kMaxAclEntries = 256;

  static bool parse_xattr(std::string_view raw,
                          std::vector<PosixAclEntry> *entries_out) {
    if (!entries_out) return false;
    entries_out->clear();
    if (raw.size() < 4 || ((raw.size() - 4) % 8) != 0) return false;
    uint32_t ver = 0;
    std::memcpy(&ver, raw.data(), 4);
    if (ver != kAclXattrVersion) return false;
    size_t count = (raw.size() - 4) / 8;
    if (count == 0 || count > kMaxAclEntries) return false;
    entries_out->reserve(count);
    for (size_t i = 0; i < count; ++i) {
      PosixAclEntry e;
      const char *p = raw.data() + 4 + i * 8;
      std::memcpy(&e.tag, p + 0, 2);
      std::memcpy(&e.perm, p + 2, 2);
      std::memcpy(&e.id, p + 4, 4);
      entries_out->push_back(e);
    }
    return true;
  }

  static std::string serialize_xattr(
      const std::vector<PosixAclEntry> &entries) {
    std::string out;
    out.resize(4 + entries.size() * 8, '\0');
    uint32_t ver = kAclXattrVersion;
    std::memcpy(&out[0], &ver, 4);
    for (size_t i = 0; i < entries.size(); ++i) {
      char *p = &out[4 + i * 8];
      std::memcpy(p + 0, &entries[i].tag, 2);
      std::memcpy(p + 2, &entries[i].perm, 2);
      std::memcpy(p + 4, &entries[i].id, 4);
    }
    return out;
  }

  // Applies POSIX.1e default-ACL inheritance (Linux kernel posix_acl_create):
  // masks ACL_USER_OBJ with owner bits, ACL_MASK (or ACL_GROUP_OBJ if no mask)
  // with group bits, and ACL_OTHER with other bits, updating `*mode_io`.
  static bool inherit_default_to_access(std::string_view default_acl_raw,
                                        mode_t *mode_io,
                                        std::string *access_acl_out) {
    if (!mode_io || !access_acl_out) return false;
    std::vector<PosixAclEntry> entries;
    if (!parse_xattr(default_acl_raw, &entries)) return false;

    const mode_t orig_mode = *mode_io;
    mode_t eff_mode = orig_mode;
    bool has_mask = false;
    for (const auto &e : entries) {
      if (e.tag == kAclMask) {
        has_mask = true;
        break;
      }
    }
    for (auto &e : entries) {
      if (e.tag == kAclUserObj) {
        uint16_t m_bits = static_cast<uint16_t>((orig_mode >> 6) & 07u);
        e.perm &= m_bits;
        eff_mode = (eff_mode & ~static_cast<mode_t>(0700)) |
                   (static_cast<mode_t>(e.perm & 07u) << 6);
      } else if (e.tag == kAclMask) {
        uint16_t m_bits = static_cast<uint16_t>((orig_mode >> 3) & 07u);
        e.perm &= m_bits;
        eff_mode = (eff_mode & ~static_cast<mode_t>(0070)) |
                   (static_cast<mode_t>(e.perm & 07u) << 3);
      } else if (e.tag == kAclGroupObj && !has_mask) {
        uint16_t m_bits = static_cast<uint16_t>((orig_mode >> 3) & 07u);
        e.perm &= m_bits;
        eff_mode = (eff_mode & ~static_cast<mode_t>(0070)) |
                   (static_cast<mode_t>(e.perm & 07u) << 3);
      } else if (e.tag == kAclOther) {
        uint16_t m_bits = static_cast<uint16_t>(orig_mode & 07u);
        e.perm &= m_bits;
        eff_mode = (eff_mode & ~static_cast<mode_t>(0007)) |
                   static_cast<mode_t>(e.perm & 07u);
      }
    }
    *mode_io = eff_mode;
    *access_acl_out = serialize_xattr(entries);
    return true;
  }

  // P68 (G63-P1-13): POSIX.1e access(2) evaluation against `system.posix_acl_access`
  // (Linux kernel `posix_acl_permission` semantics: owner -> named user & mask ->
  // group/named groups & mask -> other). Returns 0 if allowed, -EACCES if denied,
  // or -EINVAL if raw ACL blob cannot be parsed (caller falls back to st_mode).
  template <typename InGroupFn>
  static int check_access(std::string_view access_acl_raw, uid_t file_uid,
                          gid_t file_gid, mode_t file_mode, int want_mask,
                          uid_t caller_uid, gid_t caller_gid,
                          InGroupFn &&is_in_group) {
    if (want_mask == 0) return 0;
    std::vector<PosixAclEntry> entries;
    if (!parse_xattr(access_acl_raw, &entries)) return -EINVAL;
    if (caller_uid == 0) {
      if ((want_mask & 1) && !S_ISDIR(file_mode)) {
        // Root X_OK on non-dir requires at least one execute bit in mode or ACL.
        bool any_exec = (file_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
        if (!any_exec) {
          for (const auto &e : entries) {
            if (e.tag != kAclMask && (e.perm & 1u)) {
              any_exec = true;
              break;
            }
          }
        }
        if (!any_exec) return -EACCES;
      }
      return 0;
    }
    uint16_t mask_perm = 07u;
    bool has_mask = false;
    uint16_t user_obj_perm = static_cast<uint16_t>((file_mode >> 6) & 07u);
    uint16_t group_obj_perm = static_cast<uint16_t>((file_mode >> 3) & 07u);
    uint16_t other_perm = static_cast<uint16_t>(file_mode & 07u);
    for (const auto &e : entries) {
      if (e.tag == kAclMask) {
        mask_perm = e.perm & 07u;
        has_mask = true;
      } else if (e.tag == kAclUserObj) {
        user_obj_perm = e.perm & 07u;
      } else if (e.tag == kAclGroupObj) {
        group_obj_perm = e.perm & 07u;
      } else if (e.tag == kAclOther) {
        other_perm = e.perm & 07u;
      }
    }
    auto satisfies = [&](uint16_t p) -> bool {
      if ((want_mask & 4) && !(p & 4u)) return false;
      if ((want_mask & 2) && !(p & 2u)) return false;
      if ((want_mask & 1) && !(p & 1u)) return false;
      return true;
    };
    if (caller_uid == file_uid) {
      return satisfies(user_obj_perm) ? 0 : -EACCES;
    }
    for (const auto &e : entries) {
      if (e.tag == kAclUser && e.id == static_cast<uint32_t>(caller_uid)) {
        uint16_t eff = has_mask ? (e.perm & mask_perm) : (e.perm & 07u);
        return satisfies(eff) ? 0 : -EACCES;
      }
    }
    bool matched_any_group = false;
    bool group_granted = false;
    if (caller_gid == file_gid || is_in_group(file_gid)) {
      matched_any_group = true;
      uint16_t eff = has_mask ? (group_obj_perm & mask_perm) : group_obj_perm;
      if (satisfies(eff)) group_granted = true;
    }
    for (const auto &e : entries) {
      if (e.tag == kAclGroup) {
        gid_t egid = static_cast<gid_t>(e.id);
        if (caller_gid == egid || is_in_group(egid)) {
          matched_any_group = true;
          uint16_t eff = has_mask ? (e.perm & mask_perm) : (e.perm & 07u);
          if (satisfies(eff)) group_granted = true;
        }
      }
    }
    if (matched_any_group) {
      return group_granted ? 0 : -EACCES;
    }
    return satisfies(other_perm) ? 0 : -EACCES;
  }

  static std::string base64_encode(std::string_view raw) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((raw.size() + 2) / 3) * 4);
    const auto *p = reinterpret_cast<const uint8_t *>(raw.data());
    size_t i = 0;
    while (i + 3 <= raw.size()) {
      uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                   (static_cast<uint32_t>(p[i + 1]) << 8) |
                   static_cast<uint32_t>(p[i + 2]);
      out.push_back(kTab[(v >> 18) & 0x3Fu]);
      out.push_back(kTab[(v >> 12) & 0x3Fu]);
      out.push_back(kTab[(v >> 6) & 0x3Fu]);
      out.push_back(kTab[v & 0x3Fu]);
      i += 3;
    }
    if (i < raw.size()) {
      uint32_t v = static_cast<uint32_t>(p[i]) << 16;
      if (i + 1 < raw.size()) v |= static_cast<uint32_t>(p[i + 1]) << 8;
      out.push_back(kTab[(v >> 18) & 0x3Fu]);
      out.push_back(kTab[(v >> 12) & 0x3Fu]);
      out.push_back((i + 1 < raw.size()) ? kTab[(v >> 6) & 0x3Fu] : '=');
      out.push_back('=');
    }
    return out;
  }

  static bool base64_decode(std::string_view b64, std::string *out) {
    if (!out) return false;
    out->clear();
    auto dec = [](unsigned char c) -> int {
      if (c >= 'A' && c <= 'Z') return c - 'A';
      if (c >= 'a' && c <= 'z') return c - 'a' + 26;
      if (c >= '0' && c <= '9') return c - '0' + 52;
      if (c == '+') return 62;
      if (c == '/') return 63;
      return -1;
    };
    uint32_t val = 0;
    int bits = -8;
    for (unsigned char c : b64) {
      if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
      int d = dec(c);
      if (d < 0) return false;
      val = (val << 6) | static_cast<uint32_t>(d);
      bits += 6;
      if (bits >= 0) {
        out->push_back(static_cast<char>((val >> bits) & 0xFFu));
        bits -= 8;
      }
    }
    return true;
  }
};

}  // namespace OssFileSystem

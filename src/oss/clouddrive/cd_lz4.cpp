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

#include "cd_lz4.h"

#include <errno.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr size_t kHashLog = 12;
constexpr size_t kHashSize = 1U << kHashLog;
constexpr size_t kMinMatch = 4;
constexpr size_t kLastLiterals = 5;
constexpr size_t kMfLimit = 12;
constexpr size_t kMaxDistance = 65535;

inline uint32_t load_u32(const uint8_t *p) {
  uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

inline uint16_t load_u16_le(const uint8_t *p) {
  return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                               (static_cast<uint16_t>(p[1]) << 8));
}

inline void store_u16_le(uint8_t *p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFU);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
}

inline uint32_t hash4(uint32_t v) {
  return (v * 2654435761U) >> (32 - kHashLog);
}

inline bool write_extra_len(size_t extra, uint8_t *&op, const uint8_t *oend) {
  while (extra >= 255) {
    if (op >= oend) return false;
    *op++ = 255;
    extra -= 255;
  }
  if (op >= oend) return false;
  *op++ = static_cast<uint8_t>(extra);
  return true;
}

}  // namespace

size_t lz4_compress_bound(size_t src_len) {
  return src_len + (src_len / 255) + 16;
}

int lz4_compress_block(const uint8_t *src, size_t src_len, uint8_t *dst,
                       size_t dst_cap, size_t *out_len) {
  if (!out_len) return -EINVAL;
  *out_len = 0;
  if (src_len == 0) return 0;
  if (!src || !dst || dst_cap == 0) return -EINVAL;

  const uint8_t *const iend = src + src_len;
  const uint8_t *const mflimit =
      (src_len >= kMfLimit) ? (iend - kMfLimit) : src;
  const uint8_t *const matchlimit =
      (src_len >= kLastLiterals) ? (iend - kLastLiterals) : src;

  uint8_t *op = dst;
  const uint8_t *const oend = dst + dst_cap;

  const uint8_t *ip = src;
  const uint8_t *anchor = src;

  if (src_len >= kMfLimit + 1) {
    std::array<uint32_t, kHashSize> table;
    table.fill(0);

    // Seed position 0 and start scanning at offset 1.
    table[hash4(load_u32(ip))] = 0;
    ip++;

    while (ip <= mflimit) {
      size_t step = 1;
      size_t search_match_nb = 1U << 6;
      const uint8_t *ref = nullptr;
      bool found = false;

      while (ip <= mflimit) {
        uint32_t cur_val = load_u32(ip);
        uint32_t h = hash4(cur_val);
        uint32_t ref_idx = table[h];
        table[h] = static_cast<uint32_t>(ip - src);
        size_t cur_off = static_cast<size_t>(ip - src);
        if (cur_off > ref_idx && (cur_off - ref_idx) <= kMaxDistance) {
          ref = src + ref_idx;
          if (load_u32(ref) == cur_val) {
            found = true;
            break;
          }
        }
        ip += step;
        step = (search_match_nb++ >> 6);
      }
      if (!found) break;

      // Extend match backwards while safe.
      while (ip > anchor && ref > src && ip[-1] == ref[-1]) {
        --ip;
        --ref;
      }

      // Emit literals + match loop.
      while (true) {
        const size_t lit_len = static_cast<size_t>(ip - anchor);
        if (op >= oend) return -ENOBUFS;
        uint8_t *token = op++;

        if (lit_len >= 15) {
          *token = 0xF0U;
          if (!write_extra_len(lit_len - 15, op, oend)) return -ENOBUFS;
        } else {
          *token = static_cast<uint8_t>(lit_len << 4);
        }

        if (static_cast<size_t>(oend - op) < lit_len + 2) return -ENOBUFS;
        if (lit_len > 0) {
          std::memcpy(op, anchor, lit_len);
          op += lit_len;
        }

        // Write 16-bit LE match distance.
        uint16_t dist = static_cast<uint16_t>(ip - ref);
        store_u16_le(op, dist);
        op += 2;

        // Extend match forward.
        const uint8_t *match_start = ip;
        ip += kMinMatch;
        ref += kMinMatch;
        while (ip < matchlimit && *ip == *ref) {
          ++ip;
          ++ref;
        }
        const size_t match_len = static_cast<size_t>(ip - match_start) - kMinMatch;
        if (match_len >= 15) {
          *token |= 0x0FU;
          if (!write_extra_len(match_len - 15, op, oend)) return -ENOBUFS;
        } else {
          *token |= static_cast<uint8_t>(match_len);
        }

        anchor = ip;
        if (ip > mflimit) break;

        // Index position ip - 2 and immediately check next position.
        table[hash4(load_u32(ip - 2))] = static_cast<uint32_t>((ip - 2) - src);
        uint32_t next_val = load_u32(ip);
        uint32_t h = hash4(next_val);
        uint32_t ref_idx = table[h];
        table[h] = static_cast<uint32_t>(ip - src);
        size_t cur_off = static_cast<size_t>(ip - src);
        if (cur_off > ref_idx && (cur_off - ref_idx) <= kMaxDistance) {
          ref = src + ref_idx;
          if (load_u32(ref) == next_val) {
            continue;
          }
        }
        ip++;
        break;
      }
    }
  }

  // Emit final literals sequence (no trailing match).
  const size_t last_lit = static_cast<size_t>(iend - anchor);
  if (op >= oend) return -ENOBUFS;
  if (last_lit >= 15) {
    *op++ = 0xF0U;
    if (!write_extra_len(last_lit - 15, op, oend)) return -ENOBUFS;
  } else {
    *op++ = static_cast<uint8_t>(last_lit << 4);
  }
  if (static_cast<size_t>(oend - op) < last_lit) return -ENOBUFS;
  if (last_lit > 0) {
    std::memcpy(op, anchor, last_lit);
    op += last_lit;
  }

  *out_len = static_cast<size_t>(op - dst);
  return 0;
}

int lz4_decompress_block(const uint8_t *src, size_t src_len, uint8_t *dst,
                         size_t dst_cap, size_t *out_len) {
  if (!out_len) return -EINVAL;
  *out_len = 0;
  if (src_len == 0) return 0;
  if (!src || !dst) return -EINVAL;

  const uint8_t *ip = src;
  const uint8_t *const iend = src + src_len;
  uint8_t *op = dst;
  const uint8_t *const oend = dst + dst_cap;

  while (ip < iend) {
    uint8_t token = *ip++;

    // 1. Decode literal length and copy literals.
    size_t lit_len = static_cast<size_t>(token >> 4);
    if (lit_len == 15) {
      uint8_t b = 255;
      while (b == 255) {
        if (ip >= iend) return -EIO;
        b = *ip++;
        if (lit_len > static_cast<size_t>(oend - op)) return -ENOBUFS;
        lit_len += b;
      }
    }
    if (lit_len > static_cast<size_t>(iend - ip)) return -EIO;
    if (lit_len > static_cast<size_t>(oend - op)) return -ENOBUFS;
    if (lit_len > 0) {
      std::memcpy(op, ip, lit_len);
      ip += lit_len;
      op += lit_len;
    }

    // End of block occurs right after final literals.
    if (ip == iend) break;

    // 2. Decode 16-bit LE match offset.
    if (static_cast<size_t>(iend - ip) < 2) return -EIO;
    uint16_t offset = load_u16_le(ip);
    ip += 2;
    if (offset == 0 || offset > static_cast<size_t>(op - dst)) return -EIO;

    // 3. Decode match length.
    size_t match_len = static_cast<size_t>(token & 0x0FU) + kMinMatch;
    if ((token & 0x0FU) == 15) {
      uint8_t b = 255;
      while (b == 255) {
        if (ip >= iend) return -EIO;
        b = *ip++;
        if (match_len > static_cast<size_t>(oend - op)) return -ENOBUFS;
        match_len += b;
      }
    }
    if (match_len > static_cast<size_t>(oend - op)) return -ENOBUFS;

    const uint8_t *ref = op - offset;
    if (offset >= match_len) {
      std::memcpy(op, ref, match_len);
      op += match_len;
    } else {
      for (size_t i = 0; i < match_len; ++i) {
        op[i] = ref[i];
      }
      op += match_len;
    }
  }

  *out_len = static_cast<size_t>(op - dst);
  return 0;
}

bool lz4_is_compressible_sample(const uint8_t *src, size_t src_len) {
  if (!src || src_len < 128) return false;
  const size_t probe_len = std::min<size_t>(src_len, 4096);
  uint8_t tmp[4096 + 64];
  size_t comp_len = 0;
  if (lz4_compress_block(src, probe_len, tmp, sizeof(tmp), &comp_len) != 0) {
    return false;
  }
  return (comp_len * 100ULL) < (probe_len * 88ULL);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

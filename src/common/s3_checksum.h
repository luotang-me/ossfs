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

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// S3 end-to-end payload integrity checksums:
// - CRC32C (Castagnoli, reflected poly 0x82F63B78) -> 4-byte BE Base64
//   Header: x-amz-checksum-crc32c, Algorithm: CRC32C
//   Test vector: CRC32C("123456789") == 0xE3069283 ("4waSgw==")
// - CRC64NVME (NVMe NVM Command Set, reflected poly 0x9A6C9329AC4BC9B5) ->
//   8-byte BE Base64
//   Header: x-amz-checksum-crc64nvme, Algorithm: CRC64NVME
//   Test vector: CRC64NVME("123456789") == 0xAE8B14860A799888 ("rosUhgp5mIg=")
enum class S3ChecksumMode : uint8_t {
  kNone = 0,
  kCrc32c = 1,
  kCrc64Nvme = 2,
};

inline S3ChecksumMode parse_s3_checksum_mode(std::string_view s) {
  auto eq_ci = [](std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
      char ca = a[i], cb = b[i];
      if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
      if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
      if (ca != cb) return false;
    }
    return true;
  };
  if (eq_ci(s, "crc32c")) return S3ChecksumMode::kCrc32c;
  if (eq_ci(s, "crc64nvme") || eq_ci(s, "crc64-nvme") ||
      eq_ci(s, "crc64_nvme")) {
    return S3ChecksumMode::kCrc64Nvme;
  }
  return S3ChecksumMode::kNone;
}

inline const char *s3_checksum_mode_name(S3ChecksumMode m) {
  switch (m) {
    case S3ChecksumMode::kCrc32c:
      return "crc32c";
    case S3ChecksumMode::kCrc64Nvme:
      return "crc64nvme";
    default:
      return "none";
  }
}

inline const char *s3_checksum_algorithm_header_value(S3ChecksumMode m) {
  switch (m) {
    case S3ChecksumMode::kCrc32c:
      return "CRC32C";
    case S3ChecksumMode::kCrc64Nvme:
      return "CRC64NVME";
    default:
      return "";
  }
}

inline const char *s3_checksum_header_name(S3ChecksumMode m) {
  switch (m) {
    case S3ChecksumMode::kCrc32c:
      return "x-amz-checksum-crc32c";
    case S3ChecksumMode::kCrc64Nvme:
      return "x-amz-checksum-crc64nvme";
    default:
      return "";
  }
}

inline const char *s3_checksum_xml_tag(S3ChecksumMode m) {
  switch (m) {
    case S3ChecksumMode::kCrc32c:
      return "ChecksumCRC32C";
    case S3ChecksumMode::kCrc64Nvme:
      return "ChecksumCRC64NVME";
    default:
      return "";
  }
}

namespace s3_crc_detail {

inline const std::array<uint32_t, 256> &crc32c_table() {
  static const std::array<uint32_t, 256> tbl = []() {
    std::array<uint32_t, 256> t{};
    constexpr uint32_t kPoly = 0x82F63B78u;
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int b = 0; b < 8; ++b) {
        c = (c & 1u) ? ((c >> 1) ^ kPoly) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  return tbl;
}

inline const std::array<uint64_t, 256> &crc64nvme_table() {
  static const std::array<uint64_t, 256> tbl = []() {
    std::array<uint64_t, 256> t{};
    constexpr uint64_t kPoly = 0x9A6C9329AC4BC9B5ULL;
    for (uint64_t i = 0; i < 256; ++i) {
      uint64_t c = i;
      for (int b = 0; b < 8; ++b) {
        c = (c & 1ULL) ? ((c >> 1) ^ kPoly) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  return tbl;
}

inline std::string base64_encode_bytes(const uint8_t *in, size_t len) {
  static constexpr char kAlpha[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = (static_cast<uint32_t>(in[i]) << 16) |
                 (static_cast<uint32_t>(in[i + 1]) << 8) |
                 static_cast<uint32_t>(in[i + 2]);
    out.push_back(kAlpha[(v >> 18) & 0x3F]);
    out.push_back(kAlpha[(v >> 12) & 0x3F]);
    out.push_back(kAlpha[(v >> 6) & 0x3F]);
    out.push_back(kAlpha[v & 0x3F]);
    i += 3;
  }
  size_t rem = len - i;
  if (rem == 1) {
    uint32_t v = static_cast<uint32_t>(in[i]) << 16;
    out.push_back(kAlpha[(v >> 18) & 0x3F]);
    out.push_back(kAlpha[(v >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    uint32_t v = (static_cast<uint32_t>(in[i]) << 16) |
                 (static_cast<uint32_t>(in[i + 1]) << 8);
    out.push_back(kAlpha[(v >> 18) & 0x3F]);
    out.push_back(kAlpha[(v >> 12) & 0x3F]);
    out.push_back(kAlpha[(v >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

inline bool base64_decode_bytes(std::string_view in, std::vector<uint8_t> *out) {
  if (!out) return false;
  out->clear();
  auto val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  uint32_t acc = 0;
  int bits = 0;
  for (unsigned char c : in) {
    if (c == '=') break;
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    int v = val(c);
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
    }
  }
  return true;
}

}  // namespace s3_crc_detail

inline uint32_t crc32c_update(uint32_t prev_crc, const void *data, size_t len) {
  const auto &tbl = s3_crc_detail::crc32c_table();
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t c = ~prev_crc;
  for (size_t i = 0; i < len; ++i) {
    c = tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
  }
  return ~c;
}

inline uint32_t crc32c_compute(const void *data, size_t len) {
  return crc32c_update(0u, data, len);
}

inline uint64_t crc64nvme_update(uint64_t prev_crc, const void *data,
                                 size_t len) {
  const auto &tbl = s3_crc_detail::crc64nvme_table();
  const auto *p = static_cast<const uint8_t *>(data);
  uint64_t c = ~prev_crc;
  for (size_t i = 0; i < len; ++i) {
    c = tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
  }
  return ~c;
}

inline uint64_t crc64nvme_compute(const void *data, size_t len) {
  return crc64nvme_update(0ULL, data, len);
}

// GF(2) CRC64-NVME combine: given crc1 = CRC(A), crc2 = CRC(B), len2 = |B|,
// returns CRC(A || B) for AWS S3 FULL_OBJECT multipart verification.
inline uint64_t crc64nvme_combine(uint64_t crc1, uint64_t crc2, uint64_t len2) {
  if (len2 == 0) return crc1;
  uint64_t even[64], odd[64];
  odd[0] = 0x9A6C9329AC4BC9B5ULL;
  uint64_t row = 1;
  for (int i = 1; i < 64; ++i) {
    odd[i] = row;
    row <<= 1;
  }
  auto mat_sq = [](uint64_t *sq, const uint64_t *m) {
    for (int i = 0; i < 64; ++i) {
      uint64_t v = m[i], s = 0;
      for (int j = 0; v; ++j, v >>= 1) {
        if (v & 1ULL) s ^= m[j];
      }
      sq[i] = s;
    }
  };
  auto mat_mul = [](const uint64_t *m, uint64_t vec) -> uint64_t {
    uint64_t s = 0;
    for (int i = 0; vec; ++i, vec >>= 1) {
      if (vec & 1ULL) s ^= m[i];
    }
    return s;
  };
  mat_sq(even, odd);
  mat_sq(odd, even);
  do {
    mat_sq(even, odd);
    if (len2 & 1ULL) crc1 = mat_mul(even, crc1);
    len2 >>= 1;
    if (len2 == 0) break;
    mat_sq(odd, even);
    if (len2 & 1ULL) crc1 = mat_mul(odd, crc1);
    len2 >>= 1;
  } while (len2 != 0);
  return crc1 ^ crc2;
}

inline std::string crc32c_to_base64(uint32_t crc) {
  uint8_t be[4] = {
      static_cast<uint8_t>((crc >> 24) & 0xFFu),
      static_cast<uint8_t>((crc >> 16) & 0xFFu),
      static_cast<uint8_t>((crc >> 8) & 0xFFu),
      static_cast<uint8_t>(crc & 0xFFu),
  };
  return s3_crc_detail::base64_encode_bytes(be, sizeof(be));
}

inline std::string crc64nvme_to_base64(uint64_t crc) {
  uint8_t be[8] = {
      static_cast<uint8_t>((crc >> 56) & 0xFFu),
      static_cast<uint8_t>((crc >> 48) & 0xFFu),
      static_cast<uint8_t>((crc >> 40) & 0xFFu),
      static_cast<uint8_t>((crc >> 32) & 0xFFu),
      static_cast<uint8_t>((crc >> 24) & 0xFFu),
      static_cast<uint8_t>((crc >> 16) & 0xFFu),
      static_cast<uint8_t>((crc >> 8) & 0xFFu),
      static_cast<uint8_t>(crc & 0xFFu),
  };
  return s3_crc_detail::base64_encode_bytes(be, sizeof(be));
}

inline bool crc32c_from_base64(std::string_view b64, uint32_t *out) {
  std::vector<uint8_t> raw;
  if (!out || !s3_crc_detail::base64_decode_bytes(b64, &raw) ||
      raw.size() != 4) {
    return false;
  }
  *out = (static_cast<uint32_t>(raw[0]) << 24) |
         (static_cast<uint32_t>(raw[1]) << 16) |
         (static_cast<uint32_t>(raw[2]) << 8) | static_cast<uint32_t>(raw[3]);
  return true;
}

inline bool crc64nvme_from_base64(std::string_view b64, uint64_t *out) {
  std::vector<uint8_t> raw;
  if (!out || !s3_crc_detail::base64_decode_bytes(b64, &raw) ||
      raw.size() != 8) {
    return false;
  }
  *out = (static_cast<uint64_t>(raw[0]) << 56) |
         (static_cast<uint64_t>(raw[1]) << 48) |
         (static_cast<uint64_t>(raw[2]) << 40) |
         (static_cast<uint64_t>(raw[3]) << 32) |
         (static_cast<uint64_t>(raw[4]) << 24) |
         (static_cast<uint64_t>(raw[5]) << 16) |
         (static_cast<uint64_t>(raw[6]) << 8) | static_cast<uint64_t>(raw[7]);
  return true;
}

// AWS S3 COMPOSITE multipart CRC32C: Base64(BE32(CRC32C(concat(BE32(part_i))))) + "-N"
inline std::string s3_composite_crc32c_base64(
    const std::vector<uint32_t> &part_crcs) {
  if (part_crcs.empty()) return {};
  std::vector<uint8_t> raw;
  raw.reserve(part_crcs.size() * 4);
  for (uint32_t c : part_crcs) {
    raw.push_back(static_cast<uint8_t>((c >> 24) & 0xFFu));
    raw.push_back(static_cast<uint8_t>((c >> 16) & 0xFFu));
    raw.push_back(static_cast<uint8_t>((c >> 8) & 0xFFu));
    raw.push_back(static_cast<uint8_t>(c & 0xFFu));
  }
  uint32_t combined = crc32c_compute(raw.data(), raw.size());
  return crc32c_to_base64(combined) + "-" + std::to_string(part_crcs.size());
}

// Incremental hasher wrapper supporting both CRC32C and CRC64NVME.
class S3IncrementalChecksum {
 public:
  explicit S3IncrementalChecksum(S3ChecksumMode mode) : mode_(mode) {}

  void update(const void *data, size_t len) {
    if (len == 0 || data == nullptr) return;
    if (mode_ == S3ChecksumMode::kCrc32c) {
      crc32c_ = crc32c_update(crc32c_, data, len);
    } else if (mode_ == S3ChecksumMode::kCrc64Nvme) {
      crc64_ = crc64nvme_update(crc64_, data, len);
    }
    bytes_ += len;
  }

  S3ChecksumMode mode() const { return mode_; }
  uint32_t crc32c() const { return crc32c_; }
  uint64_t crc64nvme() const { return crc64_; }
  uint64_t bytes() const { return bytes_; }

  std::string finalize_base64() const {
    if (mode_ == S3ChecksumMode::kCrc32c) return crc32c_to_base64(crc32c_);
    if (mode_ == S3ChecksumMode::kCrc64Nvme) return crc64nvme_to_base64(crc64_);
    return {};
  }

 private:
  S3ChecksumMode mode_;
  uint32_t crc32c_ = 0;
  uint64_t crc64_ = 0;
  uint64_t bytes_ = 0;
};

}  // namespace OssFileSystem

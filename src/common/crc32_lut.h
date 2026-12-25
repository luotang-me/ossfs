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

namespace OssFileSystem {
namespace crc32_lut {

// P78 (G71-P2-09): Compile-time constexpr 256-entry lookup tables for
// CRC32-IEEE (0xEDB88320) and CRC32C/Castagnoli (0x82F63B78).
// Eliminates ~8x slower bit-by-bit loops and avoids static init races.
constexpr std::array<uint32_t, 256> make_table(uint32_t reflected_poly) noexcept {
  std::array<uint32_t, 256> table{};
  for (uint32_t i = 0; i < 256u; ++i) {
    uint32_t c = i;
    for (int b = 0; b < 8; ++b) {
      c = (c & 1u) ? (reflected_poly ^ (c >> 1)) : (c >> 1);
    }
    table[i] = c;
  }
  return table;
}

inline constexpr std::array<uint32_t, 256> kCrc32IeeeTable =
    make_table(0xEDB88320u);
inline constexpr std::array<uint32_t, 256> kCrc32cTable =
    make_table(0x82F63B78u);

inline uint32_t crc32_ieee(const void *data, size_t len) noexcept {
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc = kCrc32IeeeTable[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
  }
  return ~crc;
}

inline uint32_t crc32c(const void *data, size_t len) noexcept {
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc = kCrc32cTable[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
  }
  return ~crc;
}

}  // namespace crc32_lut
}  // namespace OssFileSystem

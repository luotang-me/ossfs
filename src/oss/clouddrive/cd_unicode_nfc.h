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

// Auto-generated from Unicode Character Database 14.0.0
// for zero-dependency UAX #15 Unicode NFC normalization.
#pragma once

#include <cstddef>
#include <cstdint>

namespace OssFileSystem {
namespace clouddrive {
namespace unicode_nfc {

struct CccEntry {
  uint32_t cp;
  uint8_t ccc;
};

struct DecompEntry {
  uint32_t cp;
  uint32_t c1;
  uint32_t c2;  // 0 for singleton canonical decomposition
};

struct CompEntry {
  uint64_t key;  // (uint64_t(c1) << 21) | c2
  uint32_t cp;
};


uint8_t lookup_ccc(uint32_t cp);
const DecompEntry *lookup_decomp(uint32_t cp);
uint32_t lookup_comp(uint32_t c1, uint32_t c2);

}  // namespace unicode_nfc
}  // namespace clouddrive
}  // namespace OssFileSystem

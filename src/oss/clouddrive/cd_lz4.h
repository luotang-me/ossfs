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

#include <cstddef>
#include <cstdint>

namespace OssFileSystem {
namespace clouddrive {

// Maximum compressed output size for standard LZ4 block format.
size_t lz4_compress_bound(size_t src_len);

// Zero-dependency pure-C++ standard LZ4 block compressor.
// Returns 0 on success with *out_len populated, or negative errno (-EINVAL /
// -ENOBUFS).
int lz4_compress_block(const uint8_t *src, size_t src_len, uint8_t *dst,
                       size_t dst_cap, size_t *out_len);

// Zero-dependency pure-C++ standard LZ4 block decompressor (strictly bounds
// checked against truncated/corrupt inputs and overlapping match offsets).
// Returns 0 on success with *out_len populated, or negative errno (-EINVAL /
// -EIO / -ENOBUFS).
int lz4_decompress_block(const uint8_t *src, size_t src_len, uint8_t *dst,
                         size_t dst_cap, size_t *out_len);

// Fast entropy probe on the first min(len, 4096) bytes: returns true when the
// probe achieves >= 12% size reduction (compressed < 88% of input), allowing
// read_cache_compress="auto" to skip already-compressed media/encrypted blobs.
bool lz4_is_compressible_sample(const uint8_t *src, size_t src_len);

}  // namespace clouddrive
}  // namespace OssFileSystem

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
#include <memory>
#include <string>
#include <string_view>

#include "cd_api.h"

namespace OssFileSystem {
namespace clouddrive {

// Zero-dependency OpenSSL client-side encryption codec for CloudDrive.
//
// File content format:
//   - Empty files (0 bytes plaintext) remain 0 bytes remotely.
//   - Non-empty files carry a 24-byte header:
//       [0..7]  : ASCII magic "OSSCDENC"
//       [8..23] : 16-byte random AES-256-CTR initial counter (IV)
//       [24..]  : AES-256-CTR ciphertext (1:1 byte-aligned with plaintext,
//                 enabling O(1) arbitrary random-access range reads).
//
// Filename format ("standard" mode):
//   - Deterministic SIV-style per-segment encryption:
//       IV = HMAC-SHA256(name_mac_key, plaintext)[0..16]
//       CT = AES-256-CTR(name_key, IV, plaintext)
//       Remote name = "enc." + Base64URL_NoPad(IV || CT)
//   - "off" mode leaves filenames unencrypted while encrypting file contents.
class CloudDriveCrypt {
 public:
  static constexpr size_t kMagicSize = 8;
  static constexpr size_t kIvSize = 16;
  static constexpr size_t kHeaderSize = kMagicSize + kIvSize;
  static constexpr const char *kEncNamePrefix = "enc.";

  CloudDriveCrypt(const std::string &password, const std::string &salt,
                  const std::string &filename_encryption = "standard");

  bool valid() const {
    return valid_;
  }
  bool encrypt_names() const {
    return encrypt_names_;
  }

  static uint64_t encrypted_size(uint64_t plain_size) {
    return plain_size == 0 ? 0 : plain_size + kHeaderSize;
  }
  static uint64_t decrypted_size(uint64_t enc_size) {
    return enc_size <= kHeaderSize ? 0 : enc_size - kHeaderSize;
  }

  bool encrypt_filename(std::string_view plain, std::string *cipher_out) const;
  bool decrypt_filename(std::string_view cipher, std::string *plain_out) const;

  bool generate_header(uint8_t header_out[kHeaderSize]) const;
  static bool parse_header(const uint8_t header[kHeaderSize],
                           uint8_t iv_out[kIvSize]);

  // Applies AES-256-CTR keystream XOR starting at plaintext byte offset
  // plain_offset. Safe for in-place (in == out).
  bool ctr_xor_at(const uint8_t base_iv[kIvSize], uint64_t plain_offset,
                  const uint8_t *in, uint8_t *out, size_t len) const;

 private:
  bool valid_ = false;
  bool encrypt_names_ = true;
  uint8_t content_key_[32] = {};
  uint8_t name_key_[32] = {};
  uint8_t name_mac_key_[32] = {};
};

// Wraps any provider ICloudDriveApi (Google Drive, OneDrive, Baidu) with
// transparent client-side content + optional filename encryption.
std::unique_ptr<ICloudDriveApi> new_crypt_cloud_drive_api(
    std::unique_ptr<ICloudDriveApi> inner,
    std::shared_ptr<CloudDriveCrypt> crypt);

}  // namespace clouddrive
}  // namespace OssFileSystem

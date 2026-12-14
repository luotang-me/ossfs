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
// Format v2 (default, authenticated AEAD + memory-hard scrypt KDF):
//   - Empty files (0 bytes plaintext) remain 0 bytes remotely.
//   - Non-empty files carry a 24-byte header:
//       [0..7]  : ASCII magic "OSSCDEN2"
//       [8..23] : 16-byte random file nonce (derives unique per-file AES-256
//                 key via HMAC-SHA256 from scrypt master key)
//       [24..]  : Sequence of 64 KiB plaintext chunks, each stored as:
//                 [AES-256-GCM ciphertext (<= 65536 B)] [16-byte GCM tag]
//                 with AAD = file_nonce || LE64(chunk_idx) || uint8(is_final)
//                 to detect bit-flips, chunk swaps, truncation, and
//                 cross-file substitution while preserving O(1) random access.
//   - Filename ("standard" mode): "en2." + Base64URL_NoPad(SIV_IV || CT)
//     using scrypt-derived name keys.
//
// Format v1 (legacy compatibility, transparently readable on v2 mounts):
//   - Header: "OSSCDENC" + 16-byte IV + raw AES-256-CTR (PBKDF2-SHA256 10k).
//   - Filename ("standard" mode): "enc." + Base64URL_NoPad(SIV_IV || CT).
class CloudDriveCrypt {
 public:
  static constexpr size_t kMagicSize = 8;
  static constexpr size_t kIvSize = 16;
  static constexpr size_t kHeaderSize = kMagicSize + kIvSize;
  static constexpr size_t kV2ChunkPlainSize = 64 * 1024;
  static constexpr size_t kV2TagSize = 16;
  static constexpr size_t kV2ChunkCipherSize = kV2ChunkPlainSize + kV2TagSize;
  static constexpr const char *kEncNamePrefix = "enc.";
  static constexpr const char *kEncNamePrefixV1 = "enc.";
  static constexpr const char *kEncNamePrefixV2 = "en2.";

  CloudDriveCrypt(const std::string &password, const std::string &salt,
                  const std::string &filename_encryption = "standard",
                  const std::string &format = "v2");
  ~CloudDriveCrypt();

  CloudDriveCrypt(const CloudDriveCrypt &) = delete;
  CloudDriveCrypt &operator=(const CloudDriveCrypt &) = delete;

  bool valid() const {
    return valid_;
  }
  bool encrypt_names() const {
    return encrypt_names_;
  }
  int format_version() const {
    return format_version_;
  }

  static uint64_t encrypted_size_v1(uint64_t plain_size) {
    return plain_size == 0 ? 0 : plain_size + kHeaderSize;
  }
  static uint64_t decrypted_size_v1(uint64_t enc_size) {
    return enc_size <= kHeaderSize ? 0 : enc_size - kHeaderSize;
  }

  static uint64_t encrypted_size_v2(uint64_t plain_size) {
    if (plain_size == 0) return 0;
    uint64_t chunks = (plain_size - 1) / kV2ChunkPlainSize + 1;
    return kHeaderSize + plain_size + chunks * kV2TagSize;
  }
  static uint64_t decrypted_size_v2(uint64_t enc_size,
                                    bool *valid_out = nullptr) {
    if (enc_size == 0) {
      if (valid_out) *valid_out = true;
      return 0;
    }
    if (enc_size <= kHeaderSize) {
      if (valid_out) *valid_out = false;
      return 0;
    }
    uint64_t body = enc_size - kHeaderSize;
    uint64_t full_chunks = body / kV2ChunkCipherSize;
    uint64_t rem = body % kV2ChunkCipherSize;
    if (rem == 0) {
      if (valid_out) *valid_out = true;
      return full_chunks * kV2ChunkPlainSize;
    }
    if (rem <= kV2TagSize) {
      if (valid_out) *valid_out = false;
      return 0;
    }
    if (valid_out) *valid_out = true;
    return full_chunks * kV2ChunkPlainSize + (rem - kV2TagSize);
  }

  // Legacy aliases retained for v1 callers; prefer file_encrypted_size /
  // file_decrypted_size for format-aware sizing.
  static uint64_t encrypted_size(uint64_t plain_size) {
    return encrypted_size_v1(plain_size);
  }
  static uint64_t decrypted_size(uint64_t enc_size) {
    return decrypted_size_v1(enc_size);
  }

  uint64_t file_encrypted_size(uint64_t plain_size, int ver = 0) const {
    int v = (ver == 0) ? format_version_ : ver;
    return v == 2 ? encrypted_size_v2(plain_size)
                  : encrypted_size_v1(plain_size);
  }
  uint64_t file_decrypted_size(uint64_t enc_size, int ver = 0,
                               bool *valid_out = nullptr) const {
    int v = (ver == 0) ? format_version_ : ver;
    if (v == 2) return decrypted_size_v2(enc_size, valid_out);
    if (valid_out) *valid_out = (enc_size == 0 || enc_size > kHeaderSize);
    return decrypted_size_v1(enc_size);
  }

  bool encrypt_filename(std::string_view plain, std::string *cipher_out,
                        int ver = 0) const;
  bool decrypt_filename(std::string_view cipher, std::string *plain_out,
                        int *version_out = nullptr) const;

  bool generate_header(uint8_t header_out[kHeaderSize], int ver = 0) const;
  static bool parse_header(const uint8_t header[kHeaderSize],
                           uint8_t iv_out[kIvSize],
                           int *version_out = nullptr);

  // Format v1: applies AES-256-CTR keystream XOR starting at plain_offset.
  // Safe for in-place (in == out).
  bool ctr_xor_at(const uint8_t base_iv[kIvSize], uint64_t plain_offset,
                  const uint8_t *in, uint8_t *out, size_t len) const;

  // Format v2: derives unique per-file 256-bit AES key from master key +
  // 16-byte random file nonce, and encrypts/decrypts authenticated 64 KiB
  // AES-256-GCM chunks.
  bool derive_v2_file_key(const uint8_t file_nonce[kIvSize],
                          uint8_t file_key_out[32]) const;
  bool v2_encrypt_chunk(const uint8_t file_key[32],
                        const uint8_t file_nonce[kIvSize], uint64_t chunk_idx,
                        bool is_final, const uint8_t *plain, size_t plain_len,
                        uint8_t *cipher_and_tag_out) const;
  bool v2_decrypt_chunk(const uint8_t file_key[32],
                        const uint8_t file_nonce[kIvSize], uint64_t chunk_idx,
                        bool is_final, const uint8_t *cipher_and_tag,
                        size_t cipher_and_tag_len, uint8_t *plain_out) const;

 private:
  bool valid_ = false;
  bool encrypt_names_ = true;
  int format_version_ = 2;
  uint8_t v1_content_key_[32] = {};
  uint8_t v1_name_key_[32] = {};
  uint8_t v1_name_mac_key_[32] = {};
  uint8_t v2_master_content_key_[32] = {};
  uint8_t v2_name_key_[32] = {};
  uint8_t v2_name_mac_key_[32] = {};
};

// Wraps any provider ICloudDriveApi (Google Drive, OneDrive, Baidu) with
// transparent client-side content + optional filename encryption.
std::unique_ptr<ICloudDriveApi> new_crypt_cloud_drive_api(
    std::unique_ptr<ICloudDriveApi> inner,
    std::shared_ptr<CloudDriveCrypt> crypt);

}  // namespace clouddrive
}  // namespace OssFileSystem

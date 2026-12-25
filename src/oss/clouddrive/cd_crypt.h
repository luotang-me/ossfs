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

#include <arpa/inet.h>
#include <errno.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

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

class EnvelopeCryptManager;

// Wraps any provider ICloudDriveApi (Google Drive, OneDrive, Baidu, S3) with
// transparent client-side content + optional filename encryption and optional
// EnvelopeCryptManager per-file encryption state fencing.
std::unique_ptr<ICloudDriveApi> new_crypt_cloud_drive_api(
    std::unique_ptr<ICloudDriveApi> inner,
    std::shared_ptr<CloudDriveCrypt> crypt,
    std::shared_ptr<EnvelopeCryptManager> envelope_mgr = nullptr);

// P69 (G63-P1-26): Per-file envelope encryption lifecycle manager:
// - Atomic root initialization (`XATTR_CREATE` first-writer-wins semantics)
// - 64-shard immutable encryption state fence preventing plaintext/ciphertext
//   mixup on the same path across concurrent handles
// - Cleanup-only recovery mode when master/KMS key is absent
class EnvelopeCryptManager {
 public:
  enum class FileState : uint8_t {
    kUnknown = 0,
    kPlaintext = 1,
    kEncrypted = 2,
  };

  static constexpr size_t kNumShards = 64;

  explicit EnvelopeCryptManager(bool cleanup_only_mode = false)
      : cleanup_only_mode_(cleanup_only_mode) {}

  bool is_cleanup_only_mode() const {
    return cleanup_only_mode_.load(std::memory_order_acquire);
  }
  void set_cleanup_only_mode(bool on) {
    cleanup_only_mode_.store(on, std::memory_order_release);
  }

  int init_root_xattr_atomic(std::string root_key_id) {
    if (root_key_id.empty()) return -EINVAL;
    std::lock_guard<std::mutex> lk(root_mu_);
    if (root_initialized_) return -EEXIST;
    root_key_id_ = std::move(root_key_id);
    root_initialized_ = true;
    return 0;
  }

  bool is_root_initialized() const {
    std::lock_guard<std::mutex> lk(root_mu_);
    return root_initialized_;
  }

  int bind_or_verify_state(std::string_view path, FileState state) {
    if (state == FileState::kUnknown) return -EINVAL;
    if (cleanup_only_mode_.load(std::memory_order_acquire) &&
        state == FileState::kEncrypted) {
      return -EKEYREVOKED;
    }
    auto &sh = shards_[shard_index(path)];
    std::lock_guard<std::mutex> lk(sh.mu);
    std::string k(path);
    auto it = sh.states.find(k);
    if (it != sh.states.end()) {
      return (it->second == state) ? 0 : -EILSEQ;
    }
    sh.states.emplace(std::move(k), state);
    return 0;
  }

  void erase_state(std::string_view path) {
    auto &sh = shards_[shard_index(path)];
    std::lock_guard<std::mutex> lk(sh.mu);
    sh.states.erase(std::string(path));
  }

  FileState state_of(std::string_view path) const {
    const auto &sh = shards_[shard_index(path)];
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.states.find(std::string(path));
    return (it == sh.states.end()) ? FileState::kUnknown : it->second;
  }

 private:
  static size_t shard_index(std::string_view s) {
    return std::hash<std::string_view>{}(s) % kNumShards;
  }
  struct Shard {
    mutable std::mutex mu;
    std::unordered_map<std::string, FileState> states;
  };
  std::atomic<bool> cleanup_only_mode_{false};
  mutable std::mutex root_mu_;
  bool root_initialized_ = false;
  std::string root_key_id_;
  std::array<Shard, kNumShards> shards_;
};

// P69 (G63-P1-26) + P76 (G71-P1-28): Multi-tenant logical Access Point
// authorization helper supporting CIDR IPv4/IPv6 matching, UID/GID
// root-squash & all-squash, and mutex-protected immutable snapshot reload
// with atomic version counter.
class AccessPointAuth {
 public:
  struct Policy {
    std::vector<std::string> allowed_cidrs;
    bool root_squash = false;
    bool all_squash = false;
    uint32_t anon_uid = 65534;
    uint32_t anon_gid = 65534;
    bool readonly = false;
  };

  struct EffectiveIdentity {
    uint32_t uid = 0;
    uint32_t gid = 0;
    bool allowed = false;
    bool readonly = false;
  };

  AccessPointAuth() : policy_(std::make_shared<const Policy>()) {}

  void reload_policy(Policy next) {
    auto sp = std::make_shared<const Policy>(std::move(next));
    {
      std::lock_guard<std::mutex> lk(policy_mu_);
      policy_ = std::move(sp);
    }
    policy_version_.fetch_add(1, std::memory_order_release);
  }

  uint64_t policy_version() const {
    return policy_version_.load(std::memory_order_acquire);
  }

  std::shared_ptr<const Policy> snapshot_policy() const {
    std::lock_guard<std::mutex> lk(policy_mu_);
    return policy_;
  }

  bool is_readonly_policy() const {
    auto pol = snapshot_policy();
    return pol && pol->readonly;
  }

  static bool ip_matches_cidr(std::string_view ip_str,
                              std::string_view cidr_str) {
    size_t slash = cidr_str.find('/');
    std::string net_s(slash == std::string_view::npos
                          ? cidr_str
                          : cidr_str.substr(0, slash));
    std::string ip_s(ip_str);
    int prefix_len = -1;
    if (slash != std::string_view::npos) {
      std::string plen_s(cidr_str.substr(slash + 1));
      if (plen_s.empty()) return false;
      int v = 0;
      for (char c : plen_s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + (c - '0');
        if (v > 128) return false;
      }
      prefix_len = v;
    }
    struct in_addr ip4 {}, net4 {};
    if (::inet_pton(AF_INET, ip_s.c_str(), &ip4) == 1 &&
        ::inet_pton(AF_INET, net_s.c_str(), &net4) == 1) {
      int bits = (prefix_len < 0) ? 32 : prefix_len;
      if (bits > 32) return false;
      uint32_t mask = (bits == 0) ? 0u : (~0u << (32 - bits));
      return (ntohl(ip4.s_addr) & mask) == (ntohl(net4.s_addr) & mask);
    }
    struct in6_addr ip6 {}, net6 {};
    if (::inet_pton(AF_INET6, ip_s.c_str(), &ip6) == 1 &&
        ::inet_pton(AF_INET6, net_s.c_str(), &net6) == 1) {
      int bits = (prefix_len < 0) ? 128 : prefix_len;
      if (bits > 128) return false;
      const int full_bytes = bits / 8;
      const int rem_bits = bits % 8;
      for (int i = 0; i < full_bytes; ++i) {
        if (ip6.s6_addr[i] != net6.s6_addr[i]) return false;
      }
      if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rem_bits));
        if ((ip6.s6_addr[full_bytes] & mask) !=
            (net6.s6_addr[full_bytes] & mask)) {
          return false;
        }
      }
      return true;
    }
    return false;
  }

  EffectiveIdentity authorize(std::string_view client_ip, uint32_t uid,
                              uint32_t gid) const {
    auto pol = snapshot_policy();
    EffectiveIdentity id;
    if (!pol) return id;
    bool ip_ok = pol->allowed_cidrs.empty();
    for (const auto &c : pol->allowed_cidrs) {
      if (ip_matches_cidr(client_ip, c)) {
        ip_ok = true;
        break;
      }
    }
    if (!ip_ok) return id;
    id.allowed = true;
    id.readonly = pol->readonly;
    if (pol->all_squash || (pol->root_squash && uid == 0)) {
      id.uid = pol->anon_uid;
      id.gid = pol->anon_gid;
    } else {
      id.uid = uid;
      id.gid = gid;
    }
    return id;
  }

 private:
  mutable std::mutex policy_mu_;
  std::shared_ptr<const Policy> policy_;
  std::atomic<uint64_t> policy_version_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

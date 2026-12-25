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

#include "cd_crypt.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <mutex>
#include <unordered_map>

#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {

constexpr uint8_t kMagicV1Bytes[CloudDriveCrypt::kMagicSize] = {
    'O', 'S', 'S', 'C', 'D', 'E', 'N', 'C'};
constexpr uint8_t kMagicV2Bytes[CloudDriveCrypt::kMagicSize] = {
    'O', 'S', 'S', 'C', 'D', 'E', 'N', '2'};

constexpr size_t kGcmIvSize = 12;
constexpr size_t kV2AadSize = CloudDriveCrypt::kIvSize + 8 + 1;  // 25 bytes

void put_le64(uint8_t out[8], uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
}

void build_v2_chunk_iv_and_aad(const uint8_t file_nonce[CloudDriveCrypt::kIvSize],
                               uint64_t chunk_idx, bool is_final,
                               uint8_t iv_out[kGcmIvSize],
                               uint8_t aad_out[kV2AadSize]) {
  std::memcpy(iv_out, file_nonce, kGcmIvSize);
  uint8_t idx_le[8];
  put_le64(idx_le, chunk_idx);
  for (int i = 0; i < 8; ++i) {
    iv_out[4 + i] ^= idx_le[i];
  }
  std::memcpy(aad_out, file_nonce, CloudDriveCrypt::kIvSize);
  std::memcpy(aad_out + CloudDriveCrypt::kIvSize, idx_le, 8);
  aad_out[CloudDriveCrypt::kIvSize + 8] = is_final ? 1u : 0u;
}

std::string base64url_encode_nopad(const uint8_t *data, size_t len) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                 (static_cast<uint32_t>(data[i + 1]) << 8) |
                 static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTable[(v >> 18) & 0x3F]);
    out.push_back(kTable[(v >> 12) & 0x3F]);
    out.push_back(kTable[(v >> 6) & 0x3F]);
    out.push_back(kTable[v & 0x3F]);
    i += 3;
  }
  if (i < len) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    out.push_back(kTable[(v >> 18) & 0x3F]);
    out.push_back(kTable[(v >> 12) & 0x3F]);
    if (i + 1 < len) {
      out.push_back(kTable[(v >> 6) & 0x3F]);
    }
  }
  return out;
}

bool base64url_decode_nopad(std::string_view in, std::vector<uint8_t> *out) {
  out->clear();
  auto val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
  };
  if (in.size() % 4 == 1) return false;
  out->reserve((in.size() * 3) / 4);
  size_t i = 0;
  while (i < in.size()) {
    int a = val(static_cast<unsigned char>(in[i]));
    int b = (i + 1 < in.size()) ? val(static_cast<unsigned char>(in[i + 1])) : -1;
    if (a < 0 || b < 0) return false;
    out->push_back(static_cast<uint8_t>((a << 2) | (b >> 4)));
    if (i + 2 < in.size()) {
      int c = val(static_cast<unsigned char>(in[i + 2]));
      if (c < 0) return false;
      out->push_back(static_cast<uint8_t>(((b & 0x0F) << 4) | (c >> 2)));
      if (i + 3 < in.size()) {
        int d = val(static_cast<unsigned char>(in[i + 3]));
        if (d < 0) return false;
        out->push_back(static_cast<uint8_t>(((c & 0x03) << 6) | d));
      }
    }
    i += 4;
  }
  return true;
}

void add_counter_be128(const uint8_t base_iv[16], uint64_t block_offset,
                       uint8_t out_iv[16]) {
  std::memcpy(out_iv, base_iv, 16);
  uint64_t carry = block_offset;
  for (int i = 15; i >= 0 && carry > 0; --i) {
    uint64_t sum = static_cast<uint64_t>(out_iv[i]) + (carry & 0xFFu);
    out_iv[i] = static_cast<uint8_t>(sum & 0xFFu);
    carry = (carry >> 8) + (sum >> 8);
  }
}

bool aes256_ctr_apply(const uint8_t key[32], const uint8_t base_iv[16],
                      uint64_t byte_offset, const uint8_t *in, uint8_t *out,
                      size_t len) {
  if (len == 0) return true;
  uint8_t shifted_iv[16];
  add_counter_be128(base_iv, byte_offset / 16, shifted_iv);
  const size_t rem = static_cast<size_t>(byte_offset % 16);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key, shifted_iv) ==
      1) {
    ok = true;
    int out_len = 0;
    if (rem > 0) {
      uint8_t zeros[16] = {};
      uint8_t discard[16] = {};
      if (EVP_EncryptUpdate(ctx, discard, &out_len, zeros,
                            static_cast<int>(rem)) != 1) {
        ok = false;
      }
    }
    size_t pos = 0;
    while (ok && pos < len) {
      int chunk = static_cast<int>(
          std::min<size_t>(len - pos, 64ULL * 1024 * 1024));
      if (EVP_EncryptUpdate(ctx, out + pos, &out_len, in + pos, chunk) != 1 ||
          out_len != chunk) {
        ok = false;
        break;
      }
      pos += static_cast<size_t>(chunk);
    }
    int fin_len = 0;
    if (ok && EVP_EncryptFinal_ex(ctx, out + len, &fin_len) != 1) {
      ok = false;
    }
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

bool encode_crypt_header_hex(const uint8_t hdr[CloudDriveCrypt::kHeaderSize],
                             std::string *hex_out) {
  static constexpr char kHex[] = "0123456789abcdef";
  hex_out->resize(CloudDriveCrypt::kHeaderSize * 2);
  for (size_t i = 0; i < CloudDriveCrypt::kHeaderSize; i++) {
    (*hex_out)[i * 2] = kHex[(hdr[i] >> 4) & 0x0F];
    (*hex_out)[i * 2 + 1] = kHex[hdr[i] & 0x0F];
  }
  return true;
}

bool decode_crypt_header_hex(std::string_view hex,
                             uint8_t hdr_out[CloudDriveCrypt::kHeaderSize],
                             uint8_t iv_out[CloudDriveCrypt::kIvSize],
                             int *ver_out) {
  if (hex.size() != CloudDriveCrypt::kHeaderSize * 2) return false;
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < CloudDriveCrypt::kHeaderSize; i++) {
    int hi = hex_val(hex[i * 2]);
    int lo = hex_val(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    hdr_out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return CloudDriveCrypt::parse_header(hdr_out, iv_out, ver_out);
}

// Retry-safe, thread-safe streaming encrypting UploadSource supporting both v1
// (AES-256-CTR) and v2 (64 KiB chunked AES-256-GCM AEAD) formats, including
// cross-restart resumable uploads pinned by persisted 24-byte crypt_header.
class EncryptingUploadSource : public UploadSource {
 public:
  EncryptingUploadSource(UploadSource *inner,
                         std::shared_ptr<CloudDriveCrypt> crypt,
                         std::string_view resume_header_hex = {},
                         int format_ver = 0)
      : inner_(inner),
        crypt_(std::move(crypt)),
        plain_size_(inner ? inner->size() : 0) {
    header_ver_ = (format_ver != 0)
                      ? format_ver
                      : (crypt_ ? crypt_->format_version() : 2);
    if (plain_size_ == 0) {
      ok_ = true;
    } else if (crypt_) {
      int parsed_ver = 0;
      if (!resume_header_hex.empty() &&
          decode_crypt_header_hex(resume_header_hex, header_, iv_,
                                  &parsed_ver) &&
          (format_ver == 0 || parsed_ver == format_ver)) {
        header_ver_ = parsed_ver;
        reused_header_ = true;
        ok_ = true;
      } else if (crypt_->generate_header(header_, header_ver_)) {
        CloudDriveCrypt::parse_header(header_, iv_, &header_ver_);
        ok_ = true;
      }
      if (ok_ && header_ver_ == 2) {
        ok_ = crypt_->derive_v2_file_key(iv_, v2_file_key_);
      }
    }
  }

  ~EncryptingUploadSource() override {
    OPENSSL_cleanse(v2_file_key_, sizeof(v2_file_key_));
  }

  bool ok() const {
    return ok_;
  }

  bool reused_header() const {
    return reused_header_;
  }

  int header_version() const {
    return header_ver_;
  }

  std::string header_hex() const {
    if (!ok_ || plain_size_ == 0) return {};
    std::string out;
    encode_crypt_header_hex(header_, &out);
    return out;
  }

  uint64_t size() const override {
    return header_ver_ == 2 ? CloudDriveCrypt::encrypted_size_v2(plain_size_)
                            : CloudDriveCrypt::encrypted_size_v1(plain_size_);
  }

  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (!ok_) return -EIO;
    const uint64_t total = size();
    if (offset >= total || n == 0) return 0;
    size_t want =
        static_cast<size_t>(std::min<uint64_t>(n, total - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t written = 0;
    if (offset < CloudDriveCrypt::kHeaderSize) {
      size_t hdr_n = std::min<size_t>(
          want, static_cast<size_t>(CloudDriveCrypt::kHeaderSize - offset));
      std::memcpy(dst, header_ + offset, hdr_n);
      dst += hdr_n;
      offset += hdr_n;
      want -= hdr_n;
      written += hdr_n;
    }
    if (want == 0) return static_cast<ssize_t>(written);

    if (header_ver_ == 1) {
      uint64_t plain_off = offset - CloudDriveCrypt::kHeaderSize;
      ssize_t r = inner_->pread(dst, want, plain_off);
      if (r < 0) return r;
      if (r > 0 &&
          !crypt_->ctr_xor_at(iv_, plain_off, dst, dst,
                              static_cast<size_t>(r))) {
        return -EIO;
      }
      written += static_cast<size_t>(r);
      return static_cast<ssize_t>(written);
    }

    // Format v2: encrypt deterministic 64 KiB AES-256-GCM chunks on demand.
    while (want > 0) {
      const uint64_t body_off = offset - CloudDriveCrypt::kHeaderSize;
      const uint64_t chunk_idx = body_off / CloudDriveCrypt::kV2ChunkCipherSize;
      const size_t in_chunk_off =
          static_cast<size_t>(body_off % CloudDriveCrypt::kV2ChunkCipherSize);

      // Fast path: serve from thread-safe 1-chunk cache if hit.
      {
        std::lock_guard<std::mutex> lk(chunk_mu_);
        if (has_cached_chunk_ && cached_chunk_idx_ == chunk_idx) {
          if (in_chunk_off >= cached_chunk_buf_.size()) break;
          size_t take =
              std::min<size_t>(want, cached_chunk_buf_.size() - in_chunk_off);
          std::memcpy(dst, cached_chunk_buf_.data() + in_chunk_off, take);
          dst += take;
          offset += take;
          want -= take;
          written += take;
          continue;
        }
      }

      const uint64_t p_off = chunk_idx * CloudDriveCrypt::kV2ChunkPlainSize;
      if (p_off >= plain_size_) break;
      const size_t p_len = static_cast<size_t>(std::min<uint64_t>(
          CloudDriveCrypt::kV2ChunkPlainSize, plain_size_ - p_off));
      const bool is_final = (p_off + p_len == plain_size_);

      std::vector<uint8_t> plain_buf(p_len);
      size_t got = 0;
      while (got < p_len) {
        ssize_t r =
            inner_->pread(plain_buf.data() + got, p_len - got, p_off + got);
        if (r < 0) return r;
        if (r == 0) return -EIO;
        got += static_cast<size_t>(r);
      }

      std::vector<uint8_t> enc_chunk(p_len + CloudDriveCrypt::kV2TagSize);
      if (!crypt_->v2_encrypt_chunk(v2_file_key_, iv_, chunk_idx, is_final,
                                    plain_buf.data(), p_len,
                                    enc_chunk.data())) {
        return -EIO;
      }
      if (in_chunk_off >= enc_chunk.size()) break;
      size_t take = std::min<size_t>(want, enc_chunk.size() - in_chunk_off);
      std::memcpy(dst, enc_chunk.data() + in_chunk_off, take);
      dst += take;
      offset += take;
      want -= take;
      written += take;

      std::lock_guard<std::mutex> lk(chunk_mu_);
      cached_chunk_idx_ = chunk_idx;
      cached_chunk_buf_ = std::move(enc_chunk);
      has_cached_chunk_ = true;
    }
    return static_cast<ssize_t>(written);
  }

 private:
  UploadSource *inner_;
  std::shared_ptr<CloudDriveCrypt> crypt_;
  uint64_t plain_size_ = 0;
  int header_ver_ = 2;
  uint8_t header_[CloudDriveCrypt::kHeaderSize] = {};
  uint8_t iv_[CloudDriveCrypt::kIvSize] = {};
  uint8_t v2_file_key_[32] = {};
  bool reused_header_ = false;
  bool ok_ = false;

  std::mutex chunk_mu_;
  bool has_cached_chunk_ = false;
  uint64_t cached_chunk_idx_ = 0;
  std::vector<uint8_t> cached_chunk_buf_;
};

class FixedBufferSink : public ResponseSink {
 public:
  explicit FixedBufferSink(size_t max_bytes) : max_bytes_(max_bytes) {}
  void reset() override {
    data_.clear();
  }
  ssize_t write(const void *buf, size_t n) override {
    if (data_.size() + n > max_bytes_) {
      size_t take = max_bytes_ > data_.size() ? max_bytes_ - data_.size() : 0;
      if (take > 0) {
        data_.append(static_cast<const char *>(buf), take);
      }
      return static_cast<ssize_t>(n);
    }
    data_.append(static_cast<const char *>(buf), n);
    return static_cast<ssize_t>(n);
  }
  const std::string &data() const {
    return data_;
  }

 private:
  size_t max_bytes_;
  std::string data_;
};

// Streaming decrypting ResponseSink supporting BOTH v2 (authenticated 64 KiB
// AES-256-GCM chunks, never emitting unauthenticated bytes) and legacy v1
// (AES-256-CTR), with optional single-RTT 24-byte header peeling.
class DecryptingResponseSink : public ResponseSink {
 public:
  DecryptingResponseSink(ResponseSink *inner,
                         std::shared_ptr<CloudDriveCrypt> crypt,
                         uint64_t plain_file_size, uint64_t first_chunk,
                         uint64_t want_offset, uint64_t want_len,
                         const uint8_t *known_iv, int known_ver)
      : inner_(inner),
        crypt_(std::move(crypt)),
        plain_file_size_(plain_file_size),
        first_chunk_(first_chunk),
        cur_chunk_(first_chunk),
        want_offset_(want_offset),
        want_len_(want_len),
        have_hdr_(known_iv != nullptr),
        fixed_hdr_(known_iv != nullptr),
        hdr_ver_(known_ver) {
    if (known_iv != nullptr) {
      std::memcpy(iv_, known_iv, CloudDriveCrypt::kIvSize);
      if (hdr_ver_ == 2) {
        v2_key_ok_ = crypt_->derive_v2_file_key(iv_, v2_file_key_);
      }
    }
    v1_stream_plain_off_ = (known_iv != nullptr && known_ver == 1)
                               ? want_offset
                               : 0;
  }

  ~DecryptingResponseSink() override {
    OPENSSL_cleanse(v2_file_key_, sizeof(v2_file_key_));
  }

  void reset() override {
    inner_->reset();
    cur_chunk_ = first_chunk_;
    v1_stream_plain_off_ = (fixed_hdr_ && hdr_ver_ == 1) ? want_offset_ : 0;
    plain_written_ = 0;
    hdr_len_ = 0;
    chunk_buf_.clear();
    if (!fixed_hdr_) {
      have_hdr_ = false;
      hdr_ver_ = 0;
      v2_key_ok_ = false;
    }
  }

  bool parsed_header(uint8_t iv_out[CloudDriveCrypt::kIvSize],
                     int *ver_out) const {
    if (!have_hdr_) return false;
    std::memcpy(iv_out, iv_, CloudDriveCrypt::kIvSize);
    if (ver_out) *ver_out = hdr_ver_;
    return true;
  }

  uint64_t plain_written() const {
    return plain_written_;
  }

  // Must be called after inner_->download() returns >= 0 to catch truncated
  // v2 responses (incomplete header, incomplete trailing chunk, or missing
  // final chunk bytes).
  int finish() {
    if (!have_hdr_) {
      LOG_ERROR("cd_crypt: truncated encrypted response (missing 24-byte header)");
      return -EIO;
    }
    if (hdr_ver_ == 2) {
      if (!chunk_buf_.empty()) {
        LOG_ERROR("cd_crypt: truncated v2 ciphertext chunk (` dangling bytes)",
                  chunk_buf_.size());
        return -EIO;
      }
      if (plain_written_ < want_len_) {
        LOG_ERROR("cd_crypt: truncated v2 response (got ` B, expected ` B)",
                  plain_written_, want_len_);
        return -EIO;
      }
    }
    return 0;
  }

  ssize_t write(const void *buf, size_t n) override {
    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t rem = n;
    if (!have_hdr_) {
      size_t need = CloudDriveCrypt::kHeaderSize - hdr_len_;
      size_t take = std::min(rem, need);
      std::memcpy(hdr_ + hdr_len_, src, take);
      hdr_len_ += take;
      src += take;
      rem -= take;
      if (hdr_len_ < CloudDriveCrypt::kHeaderSize) {
        return static_cast<ssize_t>(n);
      }
      if (!CloudDriveCrypt::parse_header(hdr_, iv_, &hdr_ver_)) {
        LOG_ERROR("cd_crypt: invalid encrypted file header magic");
        return -EIO;
      }
      if (hdr_ver_ == 2) {
        v2_key_ok_ = crypt_->derive_v2_file_key(iv_, v2_file_key_);
        if (!v2_key_ok_) return -EIO;
      }
      have_hdr_ = true;
    }
    if (rem == 0) return static_cast<ssize_t>(n);

    if (hdr_ver_ == 1) {
      return write_v1(src, rem, n);
    }
    if (!v2_key_ok_) return -EIO;
    return write_v2(src, rem, n);
  }

 private:
  ssize_t write_v1(const uint8_t *src, size_t rem, size_t orig_n) {
    // Handle optional prefix skip (when header was peeled from offset 0 while
    // want_offset_ > 0) and cap output at want_len_.
    const uint64_t want_end = want_offset_ + want_len_;
    const uint64_t seg_start = v1_stream_plain_off_;
    const uint64_t seg_end = seg_start + rem;
    v1_stream_plain_off_ = seg_end;

    const uint64_t emit_start = std::max(seg_start, want_offset_);
    const uint64_t emit_end = std::min(seg_end, want_end);
    if (emit_end <= emit_start) return static_cast<ssize_t>(orig_n);

    const size_t skip = static_cast<size_t>(emit_start - seg_start);
    const size_t emit_len = static_cast<size_t>(emit_end - emit_start);
    std::vector<uint8_t> tmp(emit_len);
    if (!crypt_->ctr_xor_at(iv_, emit_start, src + skip, tmp.data(),
                            emit_len)) {
      return -EIO;
    }
    ssize_t w = inner_->write(tmp.data(), emit_len);
    if (w < 0) return w;
    plain_written_ += static_cast<uint64_t>(w);
    return static_cast<ssize_t>(orig_n);
  }

  ssize_t write_v2(const uint8_t *src, size_t rem, size_t orig_n) {
    const uint64_t want_end = want_offset_ + want_len_;
    while (rem > 0) {
      const uint64_t chunk_plain_start =
          cur_chunk_ * CloudDriveCrypt::kV2ChunkPlainSize;
      if (chunk_plain_start >= plain_file_size_) {
        // Unexpected trailing bytes past expected EOF: treat as corruption.
        LOG_ERROR("cd_crypt: unexpected trailing bytes past v2 file EOF");
        return -EIO;
      }
      const size_t chunk_plain_len = static_cast<size_t>(std::min<uint64_t>(
          CloudDriveCrypt::kV2ChunkPlainSize,
          plain_file_size_ - chunk_plain_start));
      const size_t chunk_wire_len =
          chunk_plain_len + CloudDriveCrypt::kV2TagSize;
      const bool is_final =
          (chunk_plain_start + chunk_plain_len == plain_file_size_);

      size_t need = chunk_wire_len - chunk_buf_.size();
      size_t take = std::min(rem, need);
      chunk_buf_.insert(chunk_buf_.end(), src, src + take);
      src += take;
      rem -= take;

      if (chunk_buf_.size() < chunk_wire_len) {
        break;
      }

      std::vector<uint8_t> plain_chunk(chunk_plain_len);
      if (!crypt_->v2_decrypt_chunk(v2_file_key_, iv_, cur_chunk_, is_final,
                                    chunk_buf_.data(), chunk_wire_len,
                                    plain_chunk.data())) {
        LOG_ERROR("cd_crypt: AES-256-GCM authentication failed at chunk ` (tampered or truncated ciphertext)",
                  cur_chunk_);
        return -EIO;
      }
      chunk_buf_.clear();
      ++cur_chunk_;

      const uint64_t slice_start = std::max(chunk_plain_start, want_offset_);
      const uint64_t slice_end =
          std::min(chunk_plain_start + chunk_plain_len, want_end);
      if (slice_end > slice_start) {
        const size_t off_in_chunk =
            static_cast<size_t>(slice_start - chunk_plain_start);
        const size_t emit_len = static_cast<size_t>(slice_end - slice_start);
        ssize_t w = inner_->write(plain_chunk.data() + off_in_chunk, emit_len);
        if (w < 0) return w;
        plain_written_ += static_cast<uint64_t>(w);
      }
    }
    return static_cast<ssize_t>(orig_n);
  }

  ResponseSink *inner_;
  std::shared_ptr<CloudDriveCrypt> crypt_;
  uint64_t plain_file_size_ = 0;
  uint64_t first_chunk_ = 0;
  uint64_t cur_chunk_ = 0;
  uint64_t want_offset_ = 0;
  uint64_t want_len_ = 0;
  uint64_t v1_stream_plain_off_ = 0;
  uint64_t plain_written_ = 0;
  uint8_t hdr_[CloudDriveCrypt::kHeaderSize] = {};
  size_t hdr_len_ = 0;
  uint8_t iv_[CloudDriveCrypt::kIvSize] = {};
  uint8_t v2_file_key_[32] = {};
  bool have_hdr_ = false;
  bool fixed_hdr_ = false;
  bool v2_key_ok_ = false;
  int hdr_ver_ = 0;
  std::vector<uint8_t> chunk_buf_;
};

class CryptCloudDriveApi : public ICloudDriveApi {
 public:
  CryptCloudDriveApi(std::unique_ptr<ICloudDriveApi> inner,
                     std::shared_ptr<CloudDriveCrypt> crypt,
                     std::shared_ptr<EnvelopeCryptManager> envelope_mgr = nullptr)
      : inner_(std::move(inner)),
        crypt_(std::move(crypt)),
        envelope_mgr_(std::move(envelope_mgr)) {}

  Provider provider() const override {
    return inner_->provider();
  }

  int get_root(DriveItem *out) override {
    int r = inner_->get_root(out);
    if (r == 0 && out != nullptr) {
      // Mount root retains its canonical "/" semantics; do not fail if its
      // remote folder name is plaintext.
      out->is_dir = true;
    }
    return r;
  }

  int get_item(const std::string &id, DriveItem *out) override {
    int r = inner_->get_item(id, out);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
    }
    return r;
  }

  int revalidate_item(const DriveItem &cached, DriveItem *out) override {
    DriveItem rem = make_remote_item(cached);
    int r = inner_->revalidate_item(rem, out);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
    }
    return r;
  }

  int revalidate_batch(const std::vector<DriveItem> &items,
                       std::vector<RevalidateResult> *out) override {
    std::vector<DriveItem> rem;
    rem.reserve(items.size());
    for (const auto &it : items) rem.push_back(make_remote_item(it));
    int r = inner_->revalidate_batch(rem, out);
    if (r == 0 && out != nullptr) {
      for (auto &rr : *out) {
        if (rr.err == 0 && !rr.not_modified) {
          transform_item_from_remote(&rr.item);
        }
      }
    }
    return r;
  }

  size_t max_revalidate_batch_size() const override {
    return inner_->max_revalidate_batch_size();
  }

  void set_pacer(std::shared_ptr<TpsPacer> pacer) override {
    inner_->set_pacer(std::move(pacer));
  }
  void set_concurrency_limiter(
      std::shared_ptr<HttpConcurrencyLimiter> limiter) override {
    inner_->set_concurrency_limiter(std::move(limiter));
  }
  void set_bandwidth_limiter(
      std::shared_ptr<BandwidthLimiter> limiter) override {
    inner_->set_bandwidth_limiter(std::move(limiter));
  }
  void set_hedged_read_coordinator(
      std::shared_ptr<HedgedReadCoordinator> hedged) override {
    inner_->set_hedged_read_coordinator(std::move(hedged));
  }
  void set_adaptive_concurrency(
      std::shared_ptr<AdaptiveConcurrencyController> ctrl) override {
    inner_->set_adaptive_concurrency(std::move(ctrl));
  }

  int resolve_path_direct(const DriveItem &base, std::string_view rel_path,
                          DriveItem *out) override {
    std::string enc_rel;
    if (!encrypt_rel_path(rel_path, &enc_rel, crypt_->format_version())) {
      return -EINVAL;
    }
    int r = inner_->resolve_path_direct(make_remote_item(base), enc_rel, out);
    if (r == -ENOENT && crypt_->encrypt_names() &&
        crypt_->format_version() == 2) {
      // Transparently fall back to legacy v1 ("enc.") encrypted path.
      std::string enc_rel_v1;
      if (encrypt_rel_path(rel_path, &enc_rel_v1, 1)) {
        r = inner_->resolve_path_direct(make_remote_item(base), enc_rel_v1,
                                        out);
      }
    }
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
    }
    return r;
  }

  int set_mtime_batch(
      const std::vector<std::pair<DriveItem, struct timespec>> &updates,
      std::vector<DriveItem> *out) override {
    std::vector<std::pair<DriveItem, struct timespec>> rem;
    rem.reserve(updates.size());
    for (const auto &u : updates) {
      rem.push_back({make_remote_item(u.first), u.second});
    }
    int r = inner_->set_mtime_batch(rem, out);
    if (r == 0 && out != nullptr) {
      for (auto &it : *out) transform_item_from_remote(&it);
    }
    return r;
  }

  int create_folder_batch(const std::string &parent_id,
                          const std::vector<std::string> &names,
                          std::vector<DriveItem> *out) override {
    std::vector<std::string> enc_names;
    enc_names.reserve(names.size());
    for (const auto &n : names) {
      std::string en;
      if (!crypt_->encrypt_filename(n, &en)) return -EINVAL;
      enc_names.push_back(std::move(en));
    }
    int r = inner_->create_folder_batch(parent_id, enc_names, out);
    if (r == 0 && out != nullptr) {
      for (auto &it : *out) transform_item_from_remote(&it);
    }
    return r;
  }

  int get_permissions_batch(const std::vector<DriveItem> &items,
                            std::vector<std::string> *out) override {
    std::vector<DriveItem> rem;
    rem.reserve(items.size());
    for (const auto &it : items) rem.push_back(make_remote_item(it));
    return inner_->get_permissions_batch(rem, out);
  }

  void register_item_context(const DriveItem &item) override {
    inner_->register_item_context(item);
  }

  int find_children(const std::string &parent_id, std::string_view name,
                    std::vector<DriveItem> *out) override {
    std::string enc_name;
    if (!crypt_->encrypt_filename(name, &enc_name)) return -EINVAL;
    int r = inner_->find_children(parent_id, enc_name, out);
    if (r == 0 && out != nullptr) {
      filter_and_transform_items(out);
      if (out->empty() && crypt_->encrypt_names() &&
          crypt_->format_version() == 2) {
        // Transparently locate legacy v1 ("enc.") objects on a v2 mount.
        std::string enc_v1;
        if (crypt_->encrypt_filename(name, &enc_v1, 1)) {
          int r1 = inner_->find_children(parent_id, enc_v1, out);
          if (r1 == 0) {
            filter_and_transform_items(out);
          }
        }
      }
    }
    return r;
  }

  int list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size = 0) override {
    size_t start_idx = out ? out->size() : 0;
    int r = inner_->list_children(parent_id, out, page_token, page_size);
    if (r == 0 && out != nullptr) {
      std::vector<DriveItem> tail(out->begin() + start_idx, out->end());
      out->resize(start_idx);
      filter_and_transform_items(&tail);
      for (auto &it : tail) out->push_back(std::move(it));
    }
    return r;
  }

  bool last_list_incomplete() const override {
    return inner_->last_list_incomplete();
  }

  ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) override {
    if (envelope_mgr_ && !item.id.empty()) {
      int er = envelope_mgr_->bind_or_verify_state(
          item.id, EnvelopeCryptManager::FileState::kEncrypted);
      if (er < 0) return er;
    }
    if (item.size == 0 || size == 0 || offset >= item.size) return 0;
    const uint64_t want = std::min<uint64_t>(size, item.size - offset);
    DriveItem rem = make_remote_item(item);

    CachedHdr hdr{};
    const std::string iv_key = item.id + ":" + item.version;
    bool have_hdr = lookup_hdr(iv_key, &hdr);
    const int ver_hint = have_hdr ? hdr.version : lookup_item_ver(item.id);

    // Single-RTT header peel + decrypt when reading from chunk 0 (offset 0 for
    // v1, or any offset within the first 64 KiB chunk for v2).
    if (!have_hdr &&
        ((ver_hint == 1 && offset == 0) ||
         (ver_hint == 2 && offset < CloudDriveCrypt::kV2ChunkPlainSize))) {
      uint64_t fetch_len = 0;
      if (ver_hint == 1) {
        fetch_len = CloudDriveCrypt::kHeaderSize + want;
      } else {
        const uint64_t last_chunk =
            (offset + want - 1) / CloudDriveCrypt::kV2ChunkPlainSize;
        const uint64_t last_start =
            last_chunk * CloudDriveCrypt::kV2ChunkPlainSize;
        const uint64_t last_plain = std::min<uint64_t>(
            CloudDriveCrypt::kV2ChunkPlainSize, item.size - last_start);
        fetch_len = CloudDriveCrypt::kHeaderSize +
                    last_chunk * CloudDriveCrypt::kV2ChunkCipherSize +
                    last_plain + CloudDriveCrypt::kV2TagSize;
      }
      DecryptingResponseSink dsink(sink, crypt_, item.size, 0, offset, want,
                                   nullptr, 0);
      ssize_t r = inner_->download(rem, 0, fetch_len, &dsink);
      if (r < 0) return r;
      int fr = dsink.finish();
      if (fr < 0) return fr;
      if (dsink.parsed_header(hdr.iv.data(), &hdr.version)) {
        store_hdr(iv_key, hdr);
        store_item_ver(item.id, hdr.version);
      }
      return static_cast<ssize_t>(dsink.plain_written());
    }

    if (!have_hdr) {
      FixedBufferSink hdr_sink(CloudDriveCrypt::kHeaderSize);
      ssize_t hr =
          inner_->download(rem, 0, CloudDriveCrypt::kHeaderSize, &hdr_sink);
      if (hr < 0) return hr;
      if (hdr_sink.data().size() < CloudDriveCrypt::kHeaderSize) return -EIO;
      if (!CloudDriveCrypt::parse_header(
              reinterpret_cast<const uint8_t *>(hdr_sink.data().data()),
              hdr.iv.data(), &hdr.version)) {
        LOG_ERROR("cd_crypt: invalid file header for item `", item.id);
        return -EIO;
      }
      store_hdr(iv_key, hdr);
      store_item_ver(item.id, hdr.version);
    }

    if (hdr.version == 1) {
      DecryptingResponseSink dsink(sink, crypt_, item.size, 0, offset, want,
                                   hdr.iv.data(), 1);
      ssize_t r = inner_->download(rem, CloudDriveCrypt::kHeaderSize + offset,
                                   want, &dsink);
      if (r < 0) return r;
      return static_cast<ssize_t>(dsink.plain_written());
    }

    // Format v2: fetch complete 64 KiB authenticated chunks spanning
    // [offset, offset + want), verify every GCM tag, and slice plaintext.
    const uint64_t first_chunk = offset / CloudDriveCrypt::kV2ChunkPlainSize;
    const uint64_t last_chunk =
        (offset + want - 1) / CloudDriveCrypt::kV2ChunkPlainSize;
    const uint64_t rem_start =
        CloudDriveCrypt::kHeaderSize +
        first_chunk * CloudDriveCrypt::kV2ChunkCipherSize;
    const uint64_t last_start = last_chunk * CloudDriveCrypt::kV2ChunkPlainSize;
    const uint64_t last_plain = std::min<uint64_t>(
        CloudDriveCrypt::kV2ChunkPlainSize, item.size - last_start);
    const uint64_t rem_end =
        CloudDriveCrypt::kHeaderSize +
        last_chunk * CloudDriveCrypt::kV2ChunkCipherSize + last_plain +
        CloudDriveCrypt::kV2TagSize;
    const uint64_t rem_len = rem_end - rem_start;

    DecryptingResponseSink dsink(sink, crypt_, item.size, first_chunk, offset,
                                 want, hdr.iv.data(), 2);
    ssize_t r = inner_->download(rem, rem_start, rem_len, &dsink);
    if (r < 0) return r;
    int fr = dsink.finish();
    if (fr < 0) return fr;
    return static_cast<ssize_t>(dsink.plain_written());
  }

  bool has_cached_download_url(const DriveItem &item) const override {
    return inner_->has_cached_download_url(item);
  }
  int prefetch_download_urls(const std::vector<DriveItem> &items,
                             bool warmup_cdn_redirects = true) override {
    std::vector<DriveItem> rem;
    rem.reserve(items.size());
    for (const auto &it : items) rem.push_back(make_remote_item(it));
    return inner_->prefetch_download_urls(rem, warmup_cdn_redirects);
  }

  int create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) override {
    std::string enc_name;
    if (!crypt_->encrypt_filename(name, &enc_name)) return -EINVAL;
    int r = inner_->create_folder(parent_id, enc_name, out);
    if (r == 0 && out != nullptr) transform_item_from_remote(out);
    return r;
  }

  static void prepare_crypt_resume_state(UploadSessionState *state,
                                         const EncryptingUploadSource &enc_src,
                                         uint64_t plain_size) {
    if (!state || plain_size == 0) return;
    const bool has_resume = !state->session_url.empty() ||
                            state->committed_offset > 0 ||
                            !state->uploaded_parts.empty();
    if (has_resume && !enc_src.reused_header()) {
      // Never splice a fresh nonce/IV onto a remote session that already holds
      // bytes encrypted under a previous unknown header: reset session progress
      // so the provider restarts cleanly from offset 0.
      state->session_url.clear();
      state->committed_offset = 0;
      state->uploaded_parts.clear();
      state->upload_base.clear();
    }
    state->crypt_header = enc_src.header_hex();
  }

  int upload_new(const std::string &parent_id, std::string_view name,
                 UploadSource *src, DriveItem *out,
                 UploadSessionState *state = nullptr) override {
    if (envelope_mgr_) {
      std::string logical_key =
          parent_id.empty() || parent_id == "/"
              ? ("/" + std::string(name))
              : (parent_id + "/" + std::string(name));
      int er = envelope_mgr_->bind_or_verify_state(
          logical_key, EnvelopeCryptManager::FileState::kEncrypted);
      if (er < 0) return er;
    }
    const int ver = crypt_->format_version();
    std::string enc_name;
    if (!crypt_->encrypt_filename(name, &enc_name, ver)) return -EINVAL;
    EncryptingUploadSource enc_src(
        src, crypt_,
        state ? std::string_view(state->crypt_header) : std::string_view{},
        ver);
    if (!enc_src.ok()) return -EIO;
    prepare_crypt_resume_state(state, enc_src, src ? src->size() : 0);
    int r = inner_->upload_new(parent_id, enc_name, &enc_src, out, state);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
      out->size = src ? src->size() : 0;
      out->crypt_version = static_cast<uint8_t>(enc_src.header_version());
      store_item_ver(out->id, enc_src.header_version());
    }
    return r;
  }

  bool supports_atomic_if_match() const override {
    return inner_->supports_atomic_if_match();
  }

  int upload_replace(const DriveItem &item, UploadSource *src, DriveItem *out,
                     UploadSessionState *state = nullptr,
                     const std::string *expected_version = nullptr) override {
    if (envelope_mgr_ && !item.id.empty()) {
      int er = envelope_mgr_->bind_or_verify_state(
          item.id, EnvelopeCryptManager::FileState::kEncrypted);
      if (er < 0) return er;
    }
    // Keep format consistent with an existing legacy v1 item's remote name
    // prefix ("enc." vs "en2.") when replacing in place.
    const int ver = lookup_item_ver(item);
    EncryptingUploadSource enc_src(
        src, crypt_,
        state ? std::string_view(state->crypt_header) : std::string_view{},
        ver);
    if (!enc_src.ok()) return -EIO;
    prepare_crypt_resume_state(state, enc_src, src ? src->size() : 0);
    DriveItem rem = make_remote_item(item);
    int r = inner_->upload_replace(rem, &enc_src, out, state, expected_version);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
      out->size = src ? src->size() : 0;
      out->crypt_version = static_cast<uint8_t>(enc_src.header_version());
      store_item_ver(out->id, enc_src.header_version());
    }
    return r;
  }

  int move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) override {
    const int ver = lookup_item_ver(item);
    std::string enc_name;
    if (!crypt_->encrypt_filename(new_name, &enc_name, ver)) return -EINVAL;
    int r = inner_->move(make_remote_item(item), new_parent_id, enc_name, out);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
      if (out->crypt_version == 0) {
        out->crypt_version = static_cast<uint8_t>(ver);
      }
    }
    return r;
  }

  int remove(const DriveItem &item) override {
    int r = inner_->remove(make_remote_item(item));
    if (r == 0 && envelope_mgr_ && !item.id.empty()) {
      envelope_mgr_->erase_state(item.id);
    }
    return r;
  }

  int remove_batch(const std::vector<DriveItem> &items) override {
    std::vector<DriveItem> rem;
    rem.reserve(items.size());
    for (const auto &it : items) rem.push_back(make_remote_item(it));
    int r = inner_->remove_batch(rem);
    if (r == 0 && envelope_mgr_) {
      for (const auto &it : items) {
        if (!it.id.empty()) envelope_mgr_->erase_state(it.id);
      }
    }
    return r;
  }

  int get_quota(DriveQuota *out) override {
    return inner_->get_quota(out);
  }

  int set_mtime(const DriveItem &item, struct timespec mtime,
                DriveItem *out) override {
    int r = inner_->set_mtime(make_remote_item(item), mtime, out);
    if (r == 0 && out != nullptr) transform_item_from_remote(out);
    return r;
  }

  int copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) override {
    const int ver = lookup_item_ver(src);
    std::string enc_name;
    if (!crypt_->encrypt_filename(dst_name, &enc_name, ver)) return -EINVAL;
    int r = inner_->copy(make_remote_item(src), dst_parent_id, enc_name, out);
    if (r == 0 && out != nullptr) {
      transform_item_from_remote(out);
      if (out->crypt_version == 0) {
        out->crypt_version = static_cast<uint8_t>(ver);
      }
    }
    return r;
  }

  int create_public_link(const DriveItem &item, const ShareLinkOptions &opts,
                         std::string *url_out,
                         std::string *perm_id_out = nullptr) override {
    return inner_->create_public_link(make_remote_item(item), opts, url_out,
                                      perm_id_out);
  }
  int revoke_permission(const DriveItem &item,
                        const std::string &permission_id) override {
    return inner_->revoke_permission(make_remote_item(item), permission_id);
  }
  int invite_permission(const DriveItem &item,
                        const std::string &recipient_email,
                        const std::string &role, bool send_email,
                        std::string *perm_id_out = nullptr) override {
    return inner_->invite_permission(make_remote_item(item), recipient_email,
                                     role, send_email, perm_id_out);
  }
  int list_versions(const DriveItem &item,
                    std::vector<DriveFileVersion> *out) override {
    const int ver = lookup_item_ver(item);
    int r = inner_->list_versions(make_remote_item(item), out);
    if (r == 0 && out != nullptr) {
      for (auto &v : *out) {
        v.size = crypt_->file_decrypted_size(v.size, ver);
      }
    }
    return r;
  }
  int restore_version(const DriveItem &item,
                      const std::string &version_id) override {
    return inner_->restore_version(make_remote_item(item), version_id);
  }
  int delete_version(const DriveItem &item,
                     const std::string &version_id) override {
    return inner_->delete_version(make_remote_item(item), version_id);
  }
  int update_version_keep_forever(const DriveItem &item,
                                  const std::string &version_id,
                                  bool keep_forever) override {
    return inner_->update_version_keep_forever(make_remote_item(item),
                                               version_id, keep_forever);
  }
  int update_permission(const DriveItem &item, const std::string &permission_id,
                        const std::string &role,
                        const std::string &expiration_iso = {}) override {
    return inner_->update_permission(make_remote_item(item), permission_id,
                                     role, expiration_iso);
  }
  int modify_labels(const DriveItem &item, const std::string &label_id,
                    bool remove_label = false) override {
    return inner_->modify_labels(make_remote_item(item), label_id,
                                 remove_label);
  }
  int checkout_item(const DriveItem &item) override {
    return inner_->checkout_item(make_remote_item(item));
  }
  int checkin_item(const DriveItem &item,
                   const std::string &comment = {}) override {
    return inner_->checkin_item(make_remote_item(item), comment);
  }
  int search_items(const std::string &query,
                   std::vector<DriveItem> *out) override {
    int r = inner_->search_items(query, out);
    if (r == 0 && out != nullptr) filter_and_transform_items(out);
    return r;
  }
  int get_thumbnails(const DriveItem &item, std::string *json_out) override {
    return inner_->get_thumbnails(make_remote_item(item), json_out);
  }
  int export_pdf(const DriveItem &item, std::string *bytes_out) override {
    return inner_->export_pdf(make_remote_item(item), bytes_out);
  }
  // L7: Block server-side plaintext ingestion / rapid-upload shortcuts under
  // client-side encryption so unencrypted files can never bypass Crypt layer.
  int rapid_upload(const std::string & /*parent_id*/, std::string_view /*name*/,
                   const std::string & /*content_md5*/,
                   const std::string & /*slice_md5*/, uint64_t /*size*/,
                   DriveItem * /*out*/) override {
    LOG_WARN("cd_crypt: rapid_upload disabled on encrypted mount (would bypass client-side encryption)");
    return -ENOTSUP;
  }
  int transfer_share(const std::string & /*share_id*/,
                     const std::string & /*from_uk*/,
                     const std::string & /*randsk*/,
                     const std::vector<uint64_t> & /*fs_ids*/,
                     const std::string & /*dst_dir*/) override {
    LOG_WARN("cd_crypt: transfer_share disabled on encrypted mount (would import unencrypted files)");
    return -ENOTSUP;
  }
  int cloud_dl_action(const std::string & /*method*/,
                      const std::string & /*source_or_task_id*/,
                      const std::string & /*save_path*/,
                      std::string * /*result_out*/) override {
    LOG_WARN("cd_crypt: cloud_dl_action disabled on encrypted mount (would download unencrypted remote files)");
    return -ENOTSUP;
  }
  int get_streaming_url(const DriveItem &item,
                        const std::string &transcode_type,
                        std::string *m3u8_out) override {
    return inner_->get_streaming_url(make_remote_item(item), transcode_type,
                                     m3u8_out);
  }
  int list_by_category(int category, std::vector<DriveItem> *out,
                       int limit = 100) override {
    int r = inner_->list_by_category(category, out, limit);
    if (r == 0 && out != nullptr) filter_and_transform_items(out);
    return r;
  }
  int update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out = nullptr) override {
    int r = inner_->update_metadata(make_remote_item(item), patch, out);
    if (r == 0 && out != nullptr) transform_item_from_remote(out);
    return r;
  }
  int empty_trash() override {
    return inner_->empty_trash();
  }
  int untrash_item(const std::string &item_id,
                   DriveItem *out = nullptr) override {
    int r = inner_->untrash_item(item_id, out);
    if (r == 0 && out != nullptr) transform_item_from_remote(out);
    return r;
  }
  int list_orphans(std::vector<DriveItem> *out) override {
    int r = inner_->list_orphans(out);
    if (r == 0 && out != nullptr) filter_and_transform_items(out);
    return r;
  }
  int list_shared_drives(
      std::vector<std::pair<std::string, std::string>> *out) override {
    return inner_->list_shared_drives(out);
  }
  int get_item_permissions(const DriveItem &item,
                           std::string *permissions_out) override {
    return inner_->get_item_permissions(make_remote_item(item),
                                        permissions_out);
  }
  bool supports_change_polling() const override {
    return inner_->supports_change_polling();
  }
  int init_change_token(std::string *token) override {
    return inner_->init_change_token(token);
  }
  int poll_changes(const std::string &token, ChangeFeedResult *out) override {
    int r = inner_->poll_changes(token, out);
    if (r == 0 && out != nullptr) {
      for (auto &ch : out->changes) {
        if (ch.has_item) transform_item_from_remote(&ch.item);
      }
    }
    return r;
  }
  std::string fetch_push_notification_url() override {
    return inner_->fetch_push_notification_url();
  }
  int fast_list_tree(const DriveItem & /*root*/, IdPathCache * /*id_cache*/,
                     std::string * /*change_token_out*/) override {
    // Disable direct provider fast_list_tree under crypt so unencrypted
    // names/sizes are never bypassed into IdPathCache.
    return -ENOTSUP;
  }
  bool supports_streaming_upload(uint64_t /*known_total_size*/) const override {
    return false;
  }

 private:
  struct CachedHdr {
    int version = 0;
    std::array<uint8_t, CloudDriveCrypt::kIvSize> iv{};
  };

  int lookup_item_ver(const DriveItem &item) const {
    if (item.crypt_version == 1 || item.crypt_version == 2) {
      return static_cast<int>(item.crypt_version);
    }
    return lookup_item_ver(item.id);
  }

  int lookup_item_ver(const std::string &id) const {
    if (!id.empty()) {
      std::lock_guard<std::mutex> lk(iv_mu_);
      auto it = item_ver_cache_.find(id);
      if (it != item_ver_cache_.end()) return it->second;
    }
    return crypt_->format_version();
  }

  void store_item_ver(const std::string &id, int ver) const {
    if (id.empty() || (ver != 1 && ver != 2)) return;
    std::lock_guard<std::mutex> lk(iv_mu_);
    // Evict only non-legacy default-version entries first (and cap at 65536)
    // so legacy v1 version hints are never wiped wholesale (H21).
    if (item_ver_cache_.size() >= 65536) {
      const int def_ver = crypt_->format_version();
      size_t drop_target = item_ver_cache_.size() / 2;
      for (auto it = item_ver_cache_.begin();
           it != item_ver_cache_.end() && drop_target > 0;) {
        if (it->second == def_ver) {
          it = item_ver_cache_.erase(it);
          --drop_target;
        } else {
          ++it;
        }
      }
      if (item_ver_cache_.size() >= 65536) {
        size_t hard_drop = item_ver_cache_.size() / 4;
        for (auto it = item_ver_cache_.begin();
             it != item_ver_cache_.end() && hard_drop > 0; --hard_drop) {
          it = item_ver_cache_.erase(it);
        }
      }
    }
    item_ver_cache_[id] = ver;
  }

  DriveItem make_remote_item(const DriveItem &plain) const {
    DriveItem rem = plain;
    const int ver = lookup_item_ver(plain);
    if (!rem.is_dir && rem.size > 0) {
      rem.size = crypt_->file_encrypted_size(rem.size, ver);
    }
    if (!rem.name.empty() && crypt_->encrypt_names()) {
      std::string en;
      if (crypt_->encrypt_filename(rem.name, &en, ver)) {
        rem.name = std::move(en);
      }
    }
    return rem;
  }

  bool transform_item_from_remote(DriveItem *item) const {
    if (!item) return false;
    int ver = crypt_->format_version();
    if (!item->name.empty() && crypt_->encrypt_names()) {
      std::string plain;
      if (!crypt_->decrypt_filename(item->name, &plain, &ver)) {
        return false;
      }
      item->name = std::move(plain);
      store_item_ver(item->id, ver);
    } else if (item->crypt_version == 1 || item->crypt_version == 2) {
      ver = static_cast<int>(item->crypt_version);
    } else if (!item->id.empty()) {
      ver = lookup_item_ver(item->id);
    }
    item->crypt_version = static_cast<uint8_t>(ver);
    if (!item->is_dir) {
      const uint64_t raw_size = item->size;
      bool valid_sz = true;
      uint64_t dec_sz = crypt_->file_decrypted_size(raw_size, ver, &valid_sz);
      // If a non-empty remote blob has an invalid/truncated v2 size (e.g.
      // <= 24B header or dangling partial tag), keep a non-zero size so
      // download() runs and surfaces -EIO rather than returning silent EOF.
      item->size = (!valid_sz && raw_size > 0) ? raw_size : dec_sz;
      item->content_hash.clear();
      item->sha1_hash.clear();
      item->sha256_hash.clear();
      item->local_content_md5.clear();
      item->skip_checksum = true;
    }
    return true;
  }

  void filter_and_transform_items(std::vector<DriveItem> *items) const {
    std::vector<DriveItem> kept;
    kept.reserve(items->size());
    for (auto &it : *items) {
      if (transform_item_from_remote(&it)) {
        kept.push_back(std::move(it));
      }
    }
    *items = std::move(kept);
  }

  bool encrypt_rel_path(std::string_view rel_path, std::string *out,
                        int ver) const {
    out->clear();
    if (!crypt_->encrypt_names()) {
      *out = std::string(rel_path);
      return true;
    }
    size_t pos = 0;
    while (pos < rel_path.size()) {
      size_t slash = rel_path.find('/', pos);
      std::string_view seg = (slash == std::string_view::npos)
                                 ? rel_path.substr(pos)
                                 : rel_path.substr(pos, slash - pos);
      if (!seg.empty()) {
        std::string en;
        if (!crypt_->encrypt_filename(seg, &en, ver)) return false;
        if (!out->empty()) out->push_back('/');
        *out += en;
      }
      if (slash == std::string_view::npos) break;
      pos = slash + 1;
    }
    return true;
  }

  bool lookup_hdr(const std::string &key, CachedHdr *out) {
    std::lock_guard<std::mutex> lk(iv_mu_);
    auto it = hdr_cache_.find(key);
    if (it == hdr_cache_.end()) return false;
    *out = it->second;
    return true;
  }

  void store_hdr(const std::string &key, const CachedHdr &hdr) {
    std::lock_guard<std::mutex> lk(iv_mu_);
    if (hdr_cache_.size() >= 4096) {
      hdr_cache_.clear();
    }
    hdr_cache_[key] = hdr;
  }

  std::unique_ptr<ICloudDriveApi> inner_;
  std::shared_ptr<CloudDriveCrypt> crypt_;
  std::shared_ptr<EnvelopeCryptManager> envelope_mgr_;
  mutable std::mutex iv_mu_;
  std::unordered_map<std::string, CachedHdr> hdr_cache_;
  mutable std::unordered_map<std::string, int> item_ver_cache_;
};

}  // namespace

CloudDriveCrypt::CloudDriveCrypt(const std::string &password,
                                 const std::string &salt,
                                 const std::string &filename_encryption,
                                 const std::string &format)
    : encrypt_names_(filename_encryption != "off"),
      format_version_(format == "v1" ? 1 : 2) {
  if (password.empty()) return;
  if (salt.empty()) {
    LOG_WARN("cd_crypt: crypt_salt is empty; using built-in default salt; configure a unique crypt_salt for stronger key derivation");
  }
  const std::string eff_salt = salt.empty() ? "ossfs2-cd-crypt-v1" : salt;

  // Legacy v1 KDF (PBKDF2-HMAC-SHA256 10,000 iterations) retained for reading
  // existing v1 ("OSSCDENC" / "enc.") objects and explicit crypt_format="v1".
  uint8_t derived_v1[96] = {};
  bool ok_v1 =
      (PKCS5_PBKDF2_HMAC(
           password.data(), static_cast<int>(password.size()),
           reinterpret_cast<const unsigned char *>(eff_salt.data()),
           static_cast<int>(eff_salt.size()), 10000, EVP_sha256(),
           sizeof(derived_v1), derived_v1) == 1);
  if (ok_v1) {
    std::memcpy(v1_content_key_, derived_v1, 32);
    std::memcpy(v1_name_key_, derived_v1 + 32, 32);
    std::memcpy(v1_name_mac_key_, derived_v1 + 64, 32);
  }
  OPENSSL_cleanse(derived_v1, sizeof(derived_v1));

  // Hardened v2 KDF: memory-hard scrypt (N=16384, r=8, p=1 -> 16 MiB RAM) with
  // domain-separated salt, falling back to PBKDF2-HMAC-SHA256 210,000 iters
  // only if OpenSSL was built without scrypt.
  const std::string v2_salt = "ossfs2-cd-crypt-v2:" + eff_salt;
  uint8_t derived_v2[96] = {};
  bool ok_v2 = false;
#ifndef OPENSSL_NO_SCRYPT
  ok_v2 =
      (EVP_PBE_scrypt(password.data(), password.size(),
                      reinterpret_cast<const unsigned char *>(v2_salt.data()),
                      v2_salt.size(), 16384ULL, 8ULL, 1ULL,
                      64ULL * 1024 * 1024, derived_v2,
                      sizeof(derived_v2)) == 1);
#else
  ok_v2 =
      (PKCS5_PBKDF2_HMAC(
           password.data(), static_cast<int>(password.size()),
           reinterpret_cast<const unsigned char *>(v2_salt.data()),
           static_cast<int>(v2_salt.size()), 210000, EVP_sha256(),
           sizeof(derived_v2), derived_v2) == 1);
#endif
  if (ok_v2) {
    std::memcpy(v2_master_content_key_, derived_v2, 32);
    std::memcpy(v2_name_key_, derived_v2 + 32, 32);
    std::memcpy(v2_name_mac_key_, derived_v2 + 64, 32);
  }
  OPENSSL_cleanse(derived_v2, sizeof(derived_v2));

  valid_ = ok_v1 && ok_v2;
}

CloudDriveCrypt::~CloudDriveCrypt() {
  OPENSSL_cleanse(v1_content_key_, sizeof(v1_content_key_));
  OPENSSL_cleanse(v1_name_key_, sizeof(v1_name_key_));
  OPENSSL_cleanse(v1_name_mac_key_, sizeof(v1_name_mac_key_));
  OPENSSL_cleanse(v2_master_content_key_, sizeof(v2_master_content_key_));
  OPENSSL_cleanse(v2_name_key_, sizeof(v2_name_key_));
  OPENSSL_cleanse(v2_name_mac_key_, sizeof(v2_name_mac_key_));
}

bool CloudDriveCrypt::encrypt_filename(std::string_view plain,
                                       std::string *cipher_out, int ver) const {
  if (!valid_ || !cipher_out) return false;
  if (!encrypt_names_) {
    *cipher_out = std::string(plain);
    return true;
  }
  const int v = (ver == 0) ? format_version_ : ver;
  const uint8_t *nkey = (v == 2) ? v2_name_key_ : v1_name_key_;
  const uint8_t *mkey = (v == 2) ? v2_name_mac_key_ : v1_name_mac_key_;
  const char *pfx = (v == 2) ? kEncNamePrefixV2 : kEncNamePrefixV1;

  uint8_t mac[EVP_MAX_MD_SIZE] = {};
  unsigned int mac_len = 0;
  if (!HMAC(EVP_sha256(), mkey, 32,
            reinterpret_cast<const unsigned char *>(plain.data()), plain.size(),
            mac, &mac_len) ||
      mac_len < kIvSize) {
    return false;
  }
  std::vector<uint8_t> raw(kIvSize + plain.size());
  std::memcpy(raw.data(), mac, kIvSize);
  if (!plain.empty()) {
    if (!aes256_ctr_apply(nkey, raw.data(), 0,
                          reinterpret_cast<const uint8_t *>(plain.data()),
                          raw.data() + kIvSize, plain.size())) {
      return false;
    }
  }
  *cipher_out =
      std::string(pfx) + base64url_encode_nopad(raw.data(), raw.size());
  return true;
}

bool CloudDriveCrypt::decrypt_filename(std::string_view cipher,
                                       std::string *plain_out,
                                       int *version_out) const {
  if (!valid_ || !plain_out) return false;
  if (!encrypt_names_) {
    *plain_out = std::string(cipher);
    if (version_out) *version_out = format_version_;
    return true;
  }
  int ver = 0;
  size_t pfx_len = 0;
  const size_t v2_len = std::strlen(kEncNamePrefixV2);
  const size_t v1_len = std::strlen(kEncNamePrefixV1);
  if (cipher.size() > v2_len &&
      cipher.compare(0, v2_len, kEncNamePrefixV2) == 0) {
    ver = 2;
    pfx_len = v2_len;
  } else if (cipher.size() > v1_len &&
             cipher.compare(0, v1_len, kEncNamePrefixV1) == 0) {
    ver = 1;
    pfx_len = v1_len;
  } else {
    return false;
  }

  const uint8_t *nkey = (ver == 2) ? v2_name_key_ : v1_name_key_;
  const uint8_t *mkey = (ver == 2) ? v2_name_mac_key_ : v1_name_mac_key_;

  std::vector<uint8_t> raw;
  if (!base64url_decode_nopad(cipher.substr(pfx_len), &raw) ||
      raw.size() < kIvSize) {
    return false;
  }
  const size_t plen = raw.size() - kIvSize;
  std::string plain(plen, '\0');
  if (plen > 0) {
    if (!aes256_ctr_apply(nkey, raw.data(), 0, raw.data() + kIvSize,
                          reinterpret_cast<uint8_t *>(plain.data()), plen)) {
      return false;
    }
  }
  uint8_t mac[EVP_MAX_MD_SIZE] = {};
  unsigned int mac_len = 0;
  if (!HMAC(EVP_sha256(), mkey, 32,
            reinterpret_cast<const unsigned char *>(plain.data()), plain.size(),
            mac, &mac_len) ||
      mac_len < kIvSize) {
    return false;
  }
  if (CRYPTO_memcmp(mac, raw.data(), kIvSize) != 0) {
    return false;
  }
  *plain_out = std::move(plain);
  if (version_out) *version_out = ver;
  return true;
}

bool CloudDriveCrypt::generate_header(uint8_t header_out[kHeaderSize],
                                      int ver) const {
  if (!valid_) return false;
  const int v = (ver == 0) ? format_version_ : ver;
  std::memcpy(header_out, (v == 2) ? kMagicV2Bytes : kMagicV1Bytes, kMagicSize);
  return RAND_bytes(header_out + kMagicSize, static_cast<int>(kIvSize)) == 1;
}

bool CloudDriveCrypt::parse_header(const uint8_t header[kHeaderSize],
                                   uint8_t iv_out[kIvSize], int *version_out) {
  int ver = 0;
  if (std::memcmp(header, kMagicV2Bytes, kMagicSize) == 0) {
    ver = 2;
  } else if (std::memcmp(header, kMagicV1Bytes, kMagicSize) == 0) {
    ver = 1;
  } else {
    return false;
  }
  std::memcpy(iv_out, header + kMagicSize, kIvSize);
  if (version_out) *version_out = ver;
  return true;
}

bool CloudDriveCrypt::ctr_xor_at(const uint8_t base_iv[kIvSize],
                                 uint64_t plain_offset, const uint8_t *in,
                                 uint8_t *out, size_t len) const {
  if (!valid_) return false;
  return aes256_ctr_apply(v1_content_key_, base_iv, plain_offset, in, out, len);
}

bool CloudDriveCrypt::derive_v2_file_key(const uint8_t file_nonce[kIvSize],
                                         uint8_t file_key_out[32]) const {
  if (!valid_ || !file_nonce || !file_key_out) return false;
  static constexpr char kLabel[] = "ossfs2-file-key-v2:";
  uint8_t msg[sizeof(kLabel) - 1 + kIvSize];
  std::memcpy(msg, kLabel, sizeof(kLabel) - 1);
  std::memcpy(msg + sizeof(kLabel) - 1, file_nonce, kIvSize);
  uint8_t mac[EVP_MAX_MD_SIZE] = {};
  unsigned int mac_len = 0;
  bool ok =
      (HMAC(EVP_sha256(), v2_master_content_key_, sizeof(v2_master_content_key_),
            msg, sizeof(msg), mac, &mac_len) != nullptr &&
       mac_len >= 32);
  if (ok) {
    std::memcpy(file_key_out, mac, 32);
  }
  OPENSSL_cleanse(mac, sizeof(mac));
  return ok;
}

bool CloudDriveCrypt::v2_encrypt_chunk(const uint8_t file_key[32],
                                       const uint8_t file_nonce[kIvSize],
                                       uint64_t chunk_idx, bool is_final,
                                       const uint8_t *plain, size_t plain_len,
                                       uint8_t *cipher_and_tag_out) const {
  if (!valid_ || !file_key || !file_nonce || !cipher_and_tag_out ||
      plain_len == 0 || plain_len > kV2ChunkPlainSize) {
    return false;
  }
  uint8_t chunk_iv[kGcmIvSize];
  uint8_t aad[kV2AadSize];
  build_v2_chunk_iv_and_aad(file_nonce, chunk_idx, is_final, chunk_iv, aad);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  int outl = 0;
  int finl = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) ==
          1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kGcmIvSize), nullptr) == 1 &&
      EVP_EncryptInit_ex(ctx, nullptr, nullptr, file_key, chunk_iv) == 1 &&
      EVP_EncryptUpdate(ctx, nullptr, &outl, aad,
                        static_cast<int>(sizeof(aad))) == 1 &&
      EVP_EncryptUpdate(ctx, cipher_and_tag_out, &outl, plain,
                        static_cast<int>(plain_len)) == 1 &&
      static_cast<size_t>(outl) == plain_len &&
      EVP_EncryptFinal_ex(ctx, cipher_and_tag_out + outl, &finl) == 1 &&
      finl == 0 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                          static_cast<int>(kV2TagSize),
                          cipher_and_tag_out + plain_len) == 1) {
    ok = true;
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

bool CloudDriveCrypt::v2_decrypt_chunk(const uint8_t file_key[32],
                                       const uint8_t file_nonce[kIvSize],
                                       uint64_t chunk_idx, bool is_final,
                                       const uint8_t *cipher_and_tag,
                                       size_t cipher_and_tag_len,
                                       uint8_t *plain_out) const {
  if (!valid_ || !file_key || !file_nonce || !cipher_and_tag || !plain_out ||
      cipher_and_tag_len <= kV2TagSize ||
      cipher_and_tag_len > kV2ChunkCipherSize) {
    return false;
  }
  const size_t plain_len = cipher_and_tag_len - kV2TagSize;
  uint8_t chunk_iv[kGcmIvSize];
  uint8_t aad[kV2AadSize];
  build_v2_chunk_iv_and_aad(file_nonce, chunk_idx, is_final, chunk_iv, aad);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  int outl = 0;
  int finl = 0;
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) ==
          1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kGcmIvSize), nullptr) == 1 &&
      EVP_DecryptInit_ex(ctx, nullptr, nullptr, file_key, chunk_iv) == 1 &&
      EVP_DecryptUpdate(ctx, nullptr, &outl, aad,
                        static_cast<int>(sizeof(aad))) == 1 &&
      EVP_DecryptUpdate(ctx, plain_out, &outl, cipher_and_tag,
                        static_cast<int>(plain_len)) == 1 &&
      static_cast<size_t>(outl) == plain_len &&
      EVP_CIPHER_CTX_ctrl(
          ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kV2TagSize),
          const_cast<uint8_t *>(cipher_and_tag + plain_len)) == 1 &&
      EVP_DecryptFinal_ex(ctx, plain_out + outl, &finl) == 1 && finl == 0) {
    ok = true;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    OPENSSL_cleanse(plain_out, plain_len);
  }
  return ok;
}

std::unique_ptr<ICloudDriveApi> new_crypt_cloud_drive_api(
    std::unique_ptr<ICloudDriveApi> inner,
    std::shared_ptr<CloudDriveCrypt> crypt,
    std::shared_ptr<EnvelopeCryptManager> envelope_mgr) {
  if (!inner || !crypt || !crypt->valid()) return inner;
  return std::make_unique<CryptCloudDriveApi>(
      std::move(inner), std::move(crypt), std::move(envelope_mgr));
}

}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include <city.h>
#include <errno.h>
#include <openssl/evp.h>
#include <sys/types.h>
#if defined(__x86_64__) && defined(__SSE4_2__)
#include <nmmintrin.h>
#elif defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OssFileSystem {
namespace tiered_cache {

// 5-tier composable file caching hierarchy:
//   Tier 1 (L1): Local Mem (POSIX SHM / DRAM slab cache engine)
//   Tier 2 (L2): Local SSD/File (sparse file cache + per-block CRC32C)
//   Tier 3 (L3): P2P FS (Agent: HRW + Tree redirect + Peer-to-Peer serve)
//   Tier 4 (L4): Root FS (Root: Local Mem & SSD + TreeManager + StatCache)
//   Tier 5 (L5): Remote Backend (S3 / OneDrive / Google Drive / Baidu / OSS)
enum class CacheTierKind : uint8_t {
  kUnknown = 0,
  kLocalShmMem = 1,
  kLocalSsdFile = 2,
  kP2pAgent = 3,
  kRootFs = 4,
  kRemoteOrigin = 5,
  kLocalFs = 6,
};

inline const char *cache_tier_kind_name(CacheTierKind kind) {
  switch (kind) {
    case CacheTierKind::kLocalShmMem:
      return "l1_shm";
    case CacheTierKind::kLocalSsdFile:
      return "l2_ssd";
    case CacheTierKind::kP2pAgent:
      return "l3_p2p";
    case CacheTierKind::kRootFs:
      return "l4_root";
    case CacheTierKind::kRemoteOrigin:
      return "l5_remote";
    case CacheTierKind::kLocalFs:
      return "local_fs";
    default:
      return "unknown";
  }
}

// Software Castagnoli CRC32C (0x82F63B78) fallback.
inline uint32_t tiered_crc32c_sw(const void *data, size_t len,
                                 uint32_t seed = 0) {
  static const std::array<uint32_t, 256> kTab = []() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) {
        c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  uint32_t crc = ~seed;
  const auto *p = static_cast<const uint8_t *>(data);
  for (size_t i = 0; i < len; ++i) {
    crc = kTab[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
  }
  return ~crc;
}

#if defined(__aarch64__) && defined(__linux__)
__attribute__((target("+crc"))) inline uint32_t tiered_crc32c_arm64_hw(
    const void *data, size_t len, uint32_t seed) {
  uint32_t crc = ~seed;
  const auto *p = static_cast<const uint8_t *>(data);
  while (len >= 8) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    crc = __builtin_aarch64_crc32cx(crc, v);
    p += 8;
    len -= 8;
  }
  while (len > 0) {
    crc = __builtin_aarch64_crc32cb(crc, *p++);
    --len;
  }
  return ~crc;
}
#endif

// Hardware-accelerated Castagnoli CRC32C (0x82F63B78):
//   - x86_64 SSE4.2: _mm_crc32_u64 / _mm_crc32_u8
//   - ARM64 ARMv8 CRC32: runtime HWCAP_CRC32 + __builtin_aarch64_crc32cx/cb
//   - Portable fallback: 256-entry Castagnoli lookup table
inline uint32_t tiered_crc32c(const void *data, size_t len, uint32_t seed = 0) {
  if (!data || len == 0) return seed;
#if defined(__x86_64__) && defined(__SSE4_2__)
  uint64_t crc = static_cast<uint64_t>(~seed);
  const auto *p = static_cast<const uint8_t *>(data);
  while (len >= 8) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    crc = _mm_crc32_u64(crc, v);
    p += 8;
    len -= 8;
  }
  while (len > 0) {
    crc = _mm_crc32_u8(static_cast<uint32_t>(crc), *p++);
    --len;
  }
  return ~static_cast<uint32_t>(crc);
#elif defined(__aarch64__) && defined(__linux__) && defined(HWCAP_CRC32)
  static const bool kHasArmCrc32 =
      (::getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
  if (kHasArmCrc32) {
    return tiered_crc32c_arm64_hw(data, len, seed);
  }
  return tiered_crc32c_sw(data, len, seed);
#else
  return tiered_crc32c_sw(data, len, seed);
#endif
}

// Content-addressed file + block identity shared across all 5 cache tiers.
// Keying by (scope, path, version, block_index) ensures multi-cloud / multi-
// account isolation and automatic invalidation on ETag / version mutations.
struct TierCacheKey {
  std::string scope;        // e.g. "s3:bucket", "onedrive:acct", "gdrive:acct", "baidu:acct", "oss:bkt"
  std::string path;         // normalized object path, e.g. "/dataset/shard_00.bin"
  std::string version;      // ETag / version / generation tag
  uint64_t file_size = 0;
  uint64_t block_size = 1024ULL * 1024;
  uint64_t block_index = 0;

  // Deterministic 32-hex SHA-256 file key (safe for filenames & P2P routing).
  std::string file_key() const {
    return make_file_key(scope, path, version);
  }

  // Deterministic 128-bit hash of (scope, path) for O(1) SHM indexing.
  std::pair<uint64_t, uint64_t> path_hash128() const {
    return hash_scope_path(scope, path);
  }

  // Deterministic 128-bit hash of version/ETag for O(1) SHM validation.
  std::pair<uint64_t, uint64_t> version_hash128() const {
    return hash_version(version);
  }

  // Expected valid byte length of this block given file_size and block_size.
  uint64_t expected_block_len() const {
    if (block_size == 0) return 0;
    const uint64_t blk_off = block_index * block_size;
    if (blk_off >= file_size) return 0;
    const uint64_t rem = file_size - blk_off;
    return rem < block_size ? rem : block_size;
  }

  static std::string make_file_key(std::string_view scope,
                                   std::string_view path,
                                   std::string_view version) {
    std::string material;
    material.reserve(scope.size() + path.size() + version.size() + 4);
    material.append(scope);
    material.push_back('\0');
    material.append(path);
    material.push_back('\0');
    material.append(version);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (EVP_Digest(material.data(), material.size(), digest, &dlen,
                   EVP_sha256(), nullptr) == 1 &&
        dlen >= 16) {
      static constexpr char kHex[] = "0123456789abcdef";
      std::string out(32, '\0');
      for (size_t i = 0; i < 16; ++i) {
        out[2 * i] = kHex[digest[i] >> 4];
        out[2 * i + 1] = kHex[digest[i] & 0x0Fu];
      }
      return out;
    }
    // Fallback to CityHash128 hex if OpenSSL EVP fails (should never happen).
    auto h = CityHash128(material.data(), material.size());
    char buf[33];
    std::snprintf(buf, sizeof(buf), "%016llx%016llx",
                  static_cast<unsigned long long>(Uint128High64(h)),
                  static_cast<unsigned long long>(Uint128Low64(h)));
    return std::string(buf, 32);
  }

  static std::pair<uint64_t, uint64_t> hash_scope_path(std::string_view scope,
                                                       std::string_view path) {
    std::string buf;
    buf.reserve(scope.size() + path.size() + 2);
    buf.append(scope);
    buf.push_back('\0');
    buf.append(path);
    auto h = CityHash128(buf.data(), buf.size());
    return {Uint128Low64(h), Uint128High64(h)};
  }

  static std::pair<uint64_t, uint64_t> hash_version(std::string_view ver) {
    auto h = CityHash128(ver.data(), ver.size());
    return {Uint128Low64(h), Uint128High64(h)};
  }
};

// Per-request routing, admission, loop-prevention, and telemetry context.
struct TierReadContext {
  // P2P loop prevention hop budget (decremented per hop; -EDEADLK at 0).
  uint32_t ttl = 8;
  // Failed upstream endpoints propagated toward Root for subtree healing.
  std::vector<std::string> blacklist;
  // Requesting client/agent advertise address for P2P TreeManager registration.
  std::string origin_client;
  // Optional per-tier bypass hints.
  bool bypass_local_mem = false;
  bool bypass_local_ssd = false;
  bool bypass_p2p = false;
  bool bypass_root = false;
  // When true, hits in lower tiers are promoted into upper writable tiers.
  bool populate_on_miss = true;
  // P49 security rule: SSE-C plaintext must never be persisted onto local SSD.
  bool sse_c_no_disk_persist = false;
  // Optional per-request cache entry TTL overrides (0 = use tier/scope default).
  uint32_t cache_ttl_sec = 0;
  uint32_t cache_idle_ttl_sec = 0;
  // When true, skips peer tree redirect and reads directly from Root.
  bool direct_root_fetch = false;
  // Cache slot priority hint (0 = normal, 1 = high/metadata/footer reserved).
  uint8_t cache_priority = 0;
  // Shared monotonic steady-clock deadline in microseconds (0 = unbounded).
  // Propagated across P2P hops, retries, redirects, and batch coalescing so
  // chained calls never multiply tail timeouts (UniStore BlockProxy budget).
  uint64_t deadline_us = 0;

  static uint64_t steady_now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void set_timeout_ms(uint64_t timeout_ms) {
    deadline_us = (timeout_ms > 0) ? (steady_now_us() + timeout_ms * 1000ULL) : 0;
  }

  bool is_expired(uint64_t now_us = 0) const {
    if (deadline_us == 0) return false;
    const uint64_t cur = now_us > 0 ? now_us : steady_now_us();
    return cur >= deadline_us;
  }

  uint64_t remaining_ms(uint64_t default_ms, uint64_t now_us = 0) const {
    if (deadline_us == 0) return default_ms;
    const uint64_t cur = now_us > 0 ? now_us : steady_now_us();
    if (cur >= deadline_us) return 0;
    const uint64_t rem_ms = (deadline_us - cur + 999ULL) / 1000ULL;
    return default_ms > 0 ? std::min(default_ms, rem_ms) : rem_ms;
  }

  // Output telemetry populated by TieredCachePipeline / tiers:
  CacheTierKind hit_tier = CacheTierKind::kUnknown;
  std::string resolved_version;
  uint32_t redirect_hops = 0;
};

struct TierStatsSnapshot {
  CacheTierKind kind = CacheTierKind::kUnknown;
  std::string name;
  bool healthy = true;
  bool bypassed = false;
  uint64_t capacity_bytes = 0;
  uint64_t used_bytes = 0;
  uint64_t entries = 0;
  uint64_t hits = 0;
  uint64_t misses = 0;
  uint64_t puts = 0;
  uint64_t evictions = 0;
  uint64_t ttl_evictions = 0;
  uint64_t errors = 0;
  uint64_t bypass_skips = 0;
  uint64_t bytes_read = 0;
  uint64_t bytes_written = 0;
  uint64_t crc_errors = 0;
  uint64_t redirects = 0;
  uint64_t singleflight_coalesced = 0;
};

// Uniform interface implemented by every tier in the 5-tier file cache chain.
class ICacheTier {
 public:
  virtual ~ICacheTier() = default;

  virtual CacheTierKind kind() const = 0;
  virtual std::string name() const = 0;
  virtual bool is_writable_cache() const { return true; }
  virtual bool is_healthy() const { return true; }

  // Reads [offset_in_block, offset_in_block + len) of block `key` into `dst`.
  // Returns bytes read (>= 0) on hit, -ENOENT on cache miss, or negative errno
  // on error (e.g., -ESTALE, -EDEADLK, -EIO).
  virtual ssize_t read_block(const TierCacheKey &key,
                             uint64_t offset_in_block, void *dst, size_t len,
                             TierReadContext *ctx) = 0;

  // Optional multi-block batch read for contiguous blocks [start_block,
  // start_block + count) to cut WAN/cross-DC RTTs (implemented by P2P Agent
  // and Root FS client). Populates `blocks_out` (same size as `count`, each
  // entry holds full block bytes or empty string on per-block miss).
  // Returns number of blocks successfully fetched (>= 0), or -ENOTSUP if the
  // tier does not support batching (caller falls back to read_block).
  virtual ssize_t read_blocks_batch(const TierCacheKey &base_key,
                                    uint64_t start_block, size_t count,
                                    std::vector<std::string> *blocks_out,
                                    TierReadContext *ctx) {
    (void)base_key;
    (void)start_block;
    (void)count;
    (void)blocks_out;
    (void)ctx;
    return -ENOTSUP;
  }

  // Stores a full block [0, len) into this tier (for miss promotion or
  // explicit write-through). Returns 0 on success or negative errno.
  // -ENOSPC / -ENOMEM are non-fatal for callers.
  virtual int put_block(const TierCacheKey &key, const void *data, size_t len,
                        const TierReadContext *ctx = nullptr) {
    (void)key;
    (void)data;
    (void)len;
    (void)ctx;
    return -ENOTSUP;
  }

  // Lightweight membership probe without copying payload.
  virtual bool contains_block(const TierCacheKey &key) const {
    (void)key;
    return false;
  }

  // Optional metadata stat query (implemented by Root FS, P2P Agent, Remote).
  virtual int stat_file(std::string_view scope, std::string_view path,
                        uint64_t *size_out, std::string *version_out,
                        TierReadContext *ctx = nullptr) {
    (void)scope;
    (void)path;
    (void)size_out;
    (void)version_out;
    (void)ctx;
    return -ENOTSUP;
  }

  // Invalidates all cached blocks belonging to (scope, path) [or version].
  virtual void invalidate_file(std::string_view scope, std::string_view path,
                               std::string_view version = {}) = 0;

  // Drops all entries in this tier.
  virtual void clear() {}

  // Returns point-in-time counters and health snapshot.
  virtual TierStatsSnapshot stats() const = 0;
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

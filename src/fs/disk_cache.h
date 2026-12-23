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

#include <photon/fs/cache/cache.h>
#include <photon/fs/filesystem.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include "bg_vcpu_env.h"
#include "cache.h"
#include "mem_pool.h"

namespace OssFileSystem {

// P19 (P2-1): Native DiskCache per-page Header + Data dual-CRC32C integrity
// engine (Castagnoli 0x82F63B78). Detects silent NVMe/tmpfs corruption on both
// page header metadata and payload bytes before serving cached data.
struct DiskCachePageHeader {
  static constexpr uint32_t kMagic = 0x4F444350u;  // "ODCP"
  uint32_t magic = kMagic;
  uint32_t page_idx = 0;
  uint32_t data_len = 0;
  uint32_t data_crc32c = 0;
  uint32_t header_crc32c = 0;
};
static_assert(sizeof(DiskCachePageHeader) == 20,
              "DiskCachePageHeader must be 20 bytes");

class DiskCachePageCrcVerifier {
 public:
  static constexpr size_t kDefaultPageSize = 4096;

  static uint32_t crc32c(const void *data, size_t len, uint32_t seed = 0) {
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

  static uint32_t compute_header_crc(const DiskCachePageHeader &h) {
    return crc32c(&h, offsetof(DiskCachePageHeader, header_crc32c));
  }

  static DiskCachePageHeader build_header(uint32_t page_idx, const void *data,
                                          uint32_t len) {
    DiskCachePageHeader h;
    h.magic = DiskCachePageHeader::kMagic;
    h.page_idx = page_idx;
    h.data_len = len;
    h.data_crc32c = (data && len > 0) ? crc32c(data, len) : 0u;
    h.header_crc32c = compute_header_crc(h);
    return h;
  }

  enum class VerifyResult : uint8_t {
    kOk = 0,
    kBadMagic = 1,
    kBadHeaderCrc = 2,
    kBadPageIdx = 3,
    kBadLength = 4,
    kBadDataCrc = 5,
  };

  static VerifyResult verify_page(const DiskCachePageHeader &h,
                                  uint32_t expected_page_idx, const void *data,
                                  uint32_t len) {
    if (h.magic != DiskCachePageHeader::kMagic) return VerifyResult::kBadMagic;
    if (compute_header_crc(h) != h.header_crc32c) {
      return VerifyResult::kBadHeaderCrc;
    }
    if (h.page_idx != expected_page_idx) return VerifyResult::kBadPageIdx;
    if (h.data_len != len) return VerifyResult::kBadLength;
    uint32_t calc_data = (data && len > 0) ? crc32c(data, len) : 0u;
    if (calc_data != h.data_crc32c) return VerifyResult::kBadDataCrc;
    return VerifyResult::kOk;
  }

  static std::string serialize_framed_page(uint32_t page_idx, const void *data,
                                           uint32_t len) {
    DiskCachePageHeader h = build_header(page_idx, data, len);
    std::string out;
    out.resize(sizeof(DiskCachePageHeader) + len);
    std::memcpy(&out[0], &h, sizeof(h));
    if (data && len > 0) {
      std::memcpy(&out[sizeof(h)], data, len);
    }
    return out;
  }

  static VerifyResult verify_framed_page(std::string_view frame,
                                         uint32_t expected_page_idx,
                                         std::string_view *payload_out = nullptr) {
    if (frame.size() < sizeof(DiskCachePageHeader)) {
      return VerifyResult::kBadLength;
    }
    DiskCachePageHeader h{};
    std::memcpy(&h, frame.data(), sizeof(h));
    const size_t body_len = frame.size() - sizeof(DiskCachePageHeader);
    auto r = verify_page(h, expected_page_idx,
                         frame.data() + sizeof(DiskCachePageHeader),
                         static_cast<uint32_t>(body_len));
    if (r == VerifyResult::kOk && payload_out) {
      *payload_out = frame.substr(sizeof(DiskCachePageHeader));
    }
    return r;
  }

  struct Stats {
    uint64_t pages_hashed = 0;
    uint64_t pages_verified = 0;
    uint64_t corruptions_detected = 0;
  };

  static std::atomic<uint64_t> &global_pages_hashed() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &global_pages_verified() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &global_corruptions_detected() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static Stats global_stats() {
    return Stats{global_pages_hashed().load(std::memory_order_relaxed),
                 global_pages_verified().load(std::memory_order_relaxed),
                 global_corruptions_detected().load(std::memory_order_relaxed)};
  }
};

class DiskCacheStore;

class DiskCache : public ICache {
 public:
  DiskCache(BGVCpuDiskCacheEnv *env,
            std::shared_ptr<FixedBlockMemoryPool> memory_pool)
      : env_(env),
        memory_pool_(std::move(memory_pool)),
        dispatch_to_bg_vcpu_(env->io_engine_type_ !=
                             photon::fs::ioengine_psync) {}

  ~DiskCache();

  size_t block_size() const override {
    return memory_pool_->block_size();
  }

  CacheHandle *get(const CacheKey &key) override;
  bool drop(const CacheKey &key) override;
  void release(CacheHandle *h, uint64_t count) override;

  size_t capacity() override {
    return std::numeric_limits<size_t>::max();
  }

  size_t try_expand_blocks(uint64_t count, uint64_t max_capacity,
                           bool ignore_limit) override {
    return count;
  }

 private:
  std::mutex mtx_;

  BGVCpuDiskCacheEnv *env_ = nullptr;
  std::shared_ptr<FixedBlockMemoryPool> memory_pool_ = nullptr;

  // True when disk cache requests are dispatched to a background executor
  // (libaio); false when they run inline on the caller vCPU (psync).
  bool dispatch_to_bg_vcpu_ = false;

  int ref_cnt_ = 0;
  DiskCacheStore *cache_store_ = nullptr;
  RangeLock range_lock_;

  friend class DiskCacheStore;
};

}  // namespace OssFileSystem

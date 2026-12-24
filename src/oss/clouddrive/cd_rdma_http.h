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

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "cd_photon_http.h"

namespace OssFileSystem {
namespace clouddrive {

// P10-2 (Ultra-Long-Term Architecture: Pluggable RDMA / RoCE IHttpTransport):
//   - Zero compile-time link dependency on libibverbs: discovers active RoCEv2
//     / InfiniBand HCAs via `/sys/class/infiniband/*` and `dlopen("libibverbs.so.1")`.
//   - Page-aligned DMA Memory Region slab pool (`RdmaMrPool`) compatible with
//     ARM64 64 KiB and x86_64 4 KiB kernels.
//   - CRC32-protected binary RC Queue-Pair HTTP/S3 framing (`RdmaHttpFrameCodec`)
//     carrying remote `rkey` / `remote_addr` scatter-gather descriptors.
//   - Registers `"rdma"` and `"roce"` via P2-3's CustomHttpTransportFactory
//     registry; automatically falls back to zero-copy `PhotonHttpTransport`
//     (sendfile/splice/MSG_ZEROCOPY) for standard TCP S3/RustFS endpoints!

struct RdmaDeviceInfo {
  std::string name;
  std::string link_layer;  // "Ethernet" (RoCEv2) or "InfiniBand"
  std::string port_state;  // e.g. "4: ACTIVE"
  uint32_t active_mtu = 0;
  std::string rate;        // e.g. "100 Gb/sec"
};

struct RdmaProbeInfo {
  bool libibverbs_loaded = false;
  uint32_t ibv_device_count = 0;
  std::vector<RdmaDeviceInfo> devices;
};

RdmaProbeInfo probe_rdma_devices();

// Page-aligned DMA buffer slab representing a registered Memory Region (MR).
struct RdmaMrSlab {
  void *ptr = nullptr;
  size_t size = 0;
  uint32_t lkey = 0;
  uint32_t rkey = 0;
};

class RdmaMrPool {
 public:
  RdmaMrPool(size_t slab_size = 1024 * 1024, size_t max_slabs = 16);
  ~RdmaMrPool();

  RdmaMrPool(const RdmaMrPool &) = delete;
  RdmaMrPool &operator=(const RdmaMrPool &) = delete;

  RdmaMrSlab acquire();
  void release(RdmaMrSlab slab);

  size_t slab_size() const { return slab_size_; }
  size_t page_alignment() const { return page_align_; }
  size_t pooled_bytes() const;
  uint64_t hits() const { return hits_.load(std::memory_order_relaxed); }
  uint64_t misses() const { return misses_.load(std::memory_order_relaxed); }

 private:
  size_t slab_size_ = 0;
  size_t max_slabs_ = 0;
  size_t page_align_ = 4096;
  mutable std::mutex mu_;
  std::vector<RdmaMrSlab> free_slabs_;
  std::atomic<uint32_t> next_key_{0x1000};
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
};

// Binary RDMA RC Queue-Pair HTTP/S3 envelope codec with CRC32 integrity check.
struct RdmaFrameHeader {
  static constexpr uint32_t kMagic = 0x52444D41u;  // "RDMA"
  static constexpr uint16_t kVersion = 1;
  static constexpr uint16_t kFlagInlineBody = 1u << 0;
  static constexpr uint16_t kFlagRdmaReadBody = 1u << 1;
  static constexpr uint16_t kFlagRdmaWriteReply = 1u << 2;

  uint32_t magic = kMagic;
  uint16_t version = kVersion;
  uint16_t flags = 0;
  uint64_t req_id = 0;
  uint32_t hdr_len = 0;
  uint32_t body_len = 0;
  uint64_t remote_addr = 0;
  uint32_t rkey = 0;
  uint32_t crc32 = 0;
};
static_assert(sizeof(RdmaFrameHeader) == 40, "RdmaFrameHeader must be 40 bytes");

class RdmaHttpFrameCodec {
 public:
  static std::vector<uint8_t> encode_request(
      uint64_t req_id, std::string_view http_head, const void *inline_body,
      size_t inline_len, uint64_t remote_addr = 0, uint32_t rkey = 0,
      uint16_t flags = RdmaFrameHeader::kFlagInlineBody);

  static bool decode_frame(const void *raw, size_t raw_len,
                           RdmaFrameHeader *hdr_out, std::string *http_head_out,
                           std::vector<uint8_t> *body_out);
};

struct RdmaGlobalStats {
  uint64_t requests_total = 0;
  uint64_t rdma_native_ops = 0;
  uint64_t rdma_native_bytes = 0;
  uint64_t tcp_fallback_total = 0;
  uint64_t mr_pool_hits = 0;
  uint64_t mr_pool_bytes = 0;
};

RdmaGlobalStats get_rdma_transport_global_stats();

// Native S3-over-RoCEv2 RDMA Gateway: terminates persistent ConnectX RC QP
// connections from ossfs2 clients using `"http_transport": "rdma"` with
// `rdma://` / `roce://` S3 endpoints, performs hardware one-sided
// `IBV_WR_RDMA_READ` for PUT bodies and serves GET bodies directly from a
// registered hardware MR, while proxying verbatim SigV4 HTTP/1.1 requests to
// the local/LAN RustFS/S3 upstream.
class RdmaS3Gateway {
 public:
  struct Stats {
    uint64_t requests_served = 0;
    uint64_t rdma_bytes_in = 0;
    uint64_t rdma_bytes_out = 0;
    uint64_t inline_bytes = 0;
    uint64_t upstream_errors = 0;
    bool hardware_rdma_active = false;
  };

  RdmaS3Gateway();
  ~RdmaS3Gateway();

  RdmaS3Gateway(const RdmaS3Gateway &) = delete;
  RdmaS3Gateway &operator=(const RdmaS3Gateway &) = delete;

  int start(const std::string &listen_addr, const std::string &upstream_url,
            const std::string &rdma_dev = "auto", uint64_t mr_mb = 32,
            uint32_t tos = 0, std::string *err_out = nullptr);
  void stop();

  bool running() const;
  std::string bound_addr() const;
  Stats stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Idempotently registers `"rdma"` and `"roce"` into P2-3's
// CustomHttpTransportFactory registry so `"http_transport": "rdma"` works
// transparently in CloudDrive JSON config.
void register_rdma_http_transport_factories();

std::unique_ptr<IHttpTransport> new_rdma_http_transport(
    const PhotonTransportOptions &opts);

}  // namespace clouddrive
}  // namespace OssFileSystem

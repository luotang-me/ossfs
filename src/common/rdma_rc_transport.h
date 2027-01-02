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
#include <string>
#include <unordered_map>
#include <vector>

#include "common/dma_safety.h"
#include "common/rdma_verbs_abi.h"

namespace OssFileSystem {
namespace rdma {

// Wire handshake payload exchanged over TCP control socket to bring two real
// ConnectX RoCEv2 RC Queue Pairs from RESET -> INIT -> RTR -> RTS.
struct __attribute__((packed)) RdmaQpWireInfo {
  uint32_t magic = 0x52444D41u;  // "RDMA"
  uint32_t qpn = 0;
  uint32_t psn = 0;
  uint32_t rkey = 0;
  uint64_t remote_addr = 0;
  uint64_t mr_len = 0;
  uint8_t gid[16] = {};
  uint32_t mtu_enum = kIbvMtu1024;
  uint32_t reserved = 0;
  char sha256_hex[65] = {};
  uint8_t pad[7] = {};
};
static_assert(sizeof(RdmaQpWireInfo) == 128, "RdmaQpWireInfo must be 128 bytes");

struct RdmaBenchResult {
  bool ok = false;
  std::string error;
  std::string device_name;
  int gid_index = -1;
  uint32_t mtu_bytes = 0;
  uint32_t local_qpn = 0;
  uint32_t peer_qpn = 0;
  size_t mr_bytes = 0;
  bool sha256_verified = false;
  std::string local_sha256;
  std::string remote_sha256;

  // Synchronous 4 KiB one-sided RDMA_READ RTT latency (µs).
  double rtt_4k_min_us = 0.0;
  double rtt_4k_p50_us = 0.0;
  double rtt_4k_p99_us = 0.0;
  double rtt_4k_avg_us = 0.0;

  // Pipelined one-sided RDMA_READ bandwidth.
  double read_bw_mibs = 0.0;
  double read_bw_gbps = 0.0;
  double read_p50_us = 0.0;
  double read_p99_us = 0.0;

  // Pipelined one-sided RDMA_WRITE bandwidth.
  double write_bw_mibs = 0.0;
  double write_bw_gbps = 0.0;
  double write_p50_us = 0.0;
  double write_p99_us = 0.0;
};

// Parsed GID table row for deterministic RoCEv2 IPv4/IPv6 GID selection.
struct GidTableEntry {
  int index = -1;
  std::string type;      // e.g. "RoCE v2" or "IB/RoCE v1"
  std::string gid_text;  // colon-hex IPv6 format from sysfs .../gids/<idx>
};

// Pure deterministic RoCEv2 GID selector over a sysfs GID table:
//   1. Exact match with `local_ip` (IPv4-mapped ::ffff:a.b.c.d or IPv6)
//   2. Same family routable RoCEv2 GID (ULA/global IPv6 when prefer_ipv6, else
//      IPv4-mapped ::ffff:) — skipping link-local fe80:: unless no routable GID
//   3. Any non-zero RoCEv2 GID -> fallback 0.
int select_rocev2_gid_index_from_table(const std::vector<GidTableEntry> &entries,
                                       const std::string &local_ip,
                                       bool prefer_ipv6);

// Auto-detects the RoCE v2 GID index matching `local_ip` / address family.
int find_rocev2_gid_index(const std::string &dev_name,
                          const std::string &local_ip, bool prefer_ipv6,
                          uint8_t port = 1);

// Auto-detects the RoCE v2 GID index matching a connected TCP control socket
// (`getsockname(sock_fd)` IPv4 or IPv6 address) and optional 16-byte peer GID.
int find_rocev2_gid_index_for_socket(const std::string &dev_name, int sock_fd,
                                     uint8_t port = 1,
                                     const uint8_t *peer_gid16 = nullptr);

// Auto-detects the IPv4-mapped RoCE v2 GID index for `dev_name` (e.g. gid[3]
// on ConnectX `mlx5_0`), falling back to any active RoCE v2 GID.
int find_rocev2_ipv4_gid_index(const std::string &dev_name, uint8_t port = 1);

// Detects the safe InfiniBand path MTU enum from the netdev L2 MTU of
// `dev_name` (e.g. Ethernet MTU 1500 -> IBV_MTU_1024; MTU >= 4200 -> IBV_MTU_4096).
int detect_ibv_mtu_enum(const std::string &dev_name);

uint32_t ibv_mtu_enum_to_bytes(int mtu_enum);

// Computes lowercase hex SHA-256 of a memory buffer.
std::string compute_sha256_hex(const void *data, size_t len);

// Real `libibverbs` / `libmlx5` RoCEv2 Reliable-Connected (RC) Queue-Pair
// endpoint managing HCA context, PD, CQ, registered MR, RC QP state machine,
// and zero-kernel-syscall one-sided `IBV_WR_RDMA_READ` / `IBV_WR_RDMA_WRITE`.
class RdmaRcEndpoint {
 public:
  RdmaRcEndpoint() = default;
  ~RdmaRcEndpoint();

  RdmaRcEndpoint(const RdmaRcEndpoint &) = delete;
  RdmaRcEndpoint &operator=(const RdmaRcEndpoint &) = delete;

  int init(const std::string &dev_name, size_t mr_bytes, uint8_t port = 1,
           int gid_index = -1, std::string *err_out = nullptr);

  // Configures RoCEv2 IPv4 DSCP/TOS (traffic_class) and Service Level (sl)
  // before connect(). Typical lossless PFC RoCEv2 uses DSCP 26 (tc=104 or 106).
  void set_traffic_class(uint8_t tc, uint8_t sl = 0) {
    traffic_class_ = tc;
    sl_ = sl;
    tc_explicit_ = true;
  }
  uint8_t traffic_class() const { return traffic_class_; }

  int connect(const RdmaQpWireInfo &peer, std::string *err_out = nullptr);

  // One-sided hardware RDMA_READ (pulls remote MR bytes into local MR with zero
  // remote CPU involvement).
  int rdma_read(size_t local_off, size_t remote_off, size_t len,
                int timeout_ms = 5000, std::string *err_out = nullptr);

  // One-sided hardware RDMA_READ directly from an explicit remote virtual
  // address and rkey (e.g., server's registered SHM Data Segment MR for
  // true zero-copy NIC-to-NIC transfer bypassing server staging copies).
  int rdma_read_remote(size_t local_off, uint64_t remote_addr,
                       uint32_t remote_rkey, size_t len, int timeout_ms = 5000,
                       std::string *err_out = nullptr);

  // One-sided hardware RDMA_WRITE (pushes local MR bytes into remote MR with
  // zero remote CPU involvement).
  int rdma_write(size_t local_off, size_t remote_off, size_t len,
                 int timeout_ms = 5000, std::string *err_out = nullptr);

  // Lazily registers an external memory region (e.g., SHM mmap segment) on
  // this endpoint's Protection Domain for zero-copy remote RDMA_READ, caching
  // the MR handle until close().
  int register_external_mr(void *addr, size_t len, uint32_t *rkey_out);
  void deregister_all_external_mrs();

  // Pipelined hardware RDMA_READ or RDMA_WRITE throughput benchmark.
  int benchmark_pipelined(bool is_write, size_t chunk_bytes, uint32_t iters,
                          uint32_t queue_depth, double *bw_mibs,
                          double *bw_gbps, double *p50_us, double *p99_us,
                          std::string *err_out = nullptr);

  // Synchronous qd=1 4 KiB one-sided RDMA_READ RTT latency benchmark.
  int benchmark_rtt_4k(uint32_t iters, double *min_us, double *p50_us,
                       double *p99_us, double *avg_us,
                       std::string *err_out = nullptr);

  void close();

  // Transitions the RC QP to IBV_QPS_ERR and retires `qp_generation_` so no
  // late NIC DMA transfer can overwrite reused receive memory after a timeout
  // or transport completion failure (UniStore RdmaReceiveFence invariant).
  void fence_qp_to_error();
  uint64_t qp_generation() const { return qp_generation_; }
  uint64_t fence_count() const { return fence_count_; }

  uint8_t *buffer() { return buf_; }
  const uint8_t *buffer() const { return buf_; }
  size_t mr_bytes() const { return mr_bytes_; }
  int gid_index() const { return gid_index_; }
  int negotiated_mtu_enum() const { return negotiated_mtu_enum_; }
  const std::string &device_name() const { return dev_name_; }
  RdmaQpWireInfo local_wire_info(const std::string &sha256_hex = "") const;

 private:
  int post_one_sided_sync(uint32_t opcode, size_t local_off, size_t remote_off,
                          size_t len, int timeout_ms, std::string *err_out);
  int post_one_sided_sync_addr(uint32_t opcode, size_t local_off,
                               uint64_t remote_addr, uint32_t remote_rkey,
                               size_t len, int timeout_ms,
                               std::string *err_out);

  std::string dev_name_;
  uint8_t port_ = 1;
  int gid_index_ = 0;
  int local_mtu_enum_ = kIbvMtu1024;
  int negotiated_mtu_enum_ = kIbvMtu1024;

  IbvContext *ctx_ = nullptr;
  IbvPd *pd_ = nullptr;
  IbvCq *cq_ = nullptr;
  IbvQp *qp_ = nullptr;
  IbvMr *mr_ = nullptr;
  struct ExtMrEntry {
    IbvMr *mr = nullptr;
    size_t len = 0;
  };
  std::unordered_map<void *, ExtMrEntry> ext_mrs_;

  uint8_t *buf_ = nullptr;
  size_t mr_bytes_ = 0;
  uint32_t local_psn_ = 0;
  IbvGid local_gid_{};
  RdmaQpWireInfo peer_{};
  bool connected_ = false;
  uint64_t next_wr_id_ = 1;
  uint64_t qp_generation_ = 0;
  uint64_t fence_count_ = 0;
  uint8_t traffic_class_ = 0;
  uint8_t sl_ = 0;
  bool tc_explicit_ = false;
};

// Runs a peer-cache RoCEv2 server: registers a page-aligned MR (populated from
// `backing_file` if provided, else deterministic data), listens on TCP `port`
// for QP handshake, holds the MR online for zero-CPU one-sided RDMA_READ/WRITE
// until the peer signals completion, and returns 0 on success.
int run_rdma_peer_server(const std::string &dev_name, uint16_t listen_port,
                         size_t mr_bytes, const std::string &backing_file,
                         bool serve_once, std::string *err_out = nullptr);

// Runs a peer-cache RoCEv2 client against `server_host:server_port`: establishes
// a real ConnectX RC QP, fetches & SHA-256 verifies the full remote MR via
// zero-CPU one-sided RDMA_READ, measures 4 KiB RTT latency, and runs pipelined
// 100GbE RDMA_READ + RDMA_WRITE throughput benchmarks.
RdmaBenchResult run_rdma_peer_client_bench(
    const std::string &dev_name, const std::string &server_host,
    uint16_t server_port, size_t mr_bytes, size_t chunk_bytes, uint32_t iters,
    uint32_t queue_depth);

std::string format_rdma_bench_json(const RdmaBenchResult &r);

}  // namespace rdma
}  // namespace OssFileSystem

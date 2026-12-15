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

namespace OssFileSystem {
namespace clouddrive {

// Runtime capability probe for Linux network zero-copy TX/RX features (P2-1):
//   - SO_ZEROCOPY / MSG_ZEROCOPY (Linux 4.14+): avoids kernel skb data copy on
//     large bulk uploads (>= 256 KiB) with MSG_ERRQUEUE completion draining.
//   - IORING_REGISTER_ZCRX_IFQ (Linux 6.15+): io_uring zero-copy RX into
//     registered memory areas, requiring NIC Header-Data Split (HDS) + RSS.
struct ZeroCopyNetCapabilities {
  int kernel_major = 0;
  int kernel_minor = 0;
  bool msg_zerocopy_tx = false;
  bool io_uring_zcrx_kernel = false;
  bool nic_hds_detected = false;
  std::string nic_hds_iface;
};

// Probes once and caches kernel/NIC zero-copy TX & RX capabilities.
const ZeroCopyNetCapabilities &probe_zerocopy_net_capabilities();

// Sends `len` bytes from `buf` over TCP socket `fd` using SO_ZEROCOPY +
// MSG_ZEROCOPY, draining all MSG_ERRQUEUE SO_EE_ORIGIN_ZEROCOPY completion
// notifications before returning so `buf` is guaranteed safe to reuse/free.
// Falls back transparently to regular send() if SO_ZEROCOPY is unsupported.
// Returns `len` on success or negative errno on failure.
ssize_t send_buffer_msg_zerocopy(int fd, const void *buf, size_t len,
                                 uint64_t timeout_us,
                                 uint64_t *zc_bytes_out = nullptr,
                                 uint64_t *zc_completions_out = nullptr);

// Global telemetry counters for Prometheus exposure.
uint64_t net_zerocopy_tx_bytes_total();
uint64_t net_zerocopy_tx_completions_total();
uint64_t net_zerocopy_tx_fallbacks_total();

}  // namespace clouddrive
}  // namespace OssFileSystem

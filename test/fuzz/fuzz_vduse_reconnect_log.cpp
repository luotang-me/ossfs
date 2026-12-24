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

// P44-4: libFuzzer target for VduseReconnectLog / VduseReconnectState mmap
// crash-recovery state deserialization and used-ring reconciliation.

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "common/vduse_virtiofs_server.h"

namespace {
struct FuzzTempPath {
  std::string path;
  FuzzTempPath() {
    path = "/tmp/ossfs2_fuzz_vduse_log_" + std::to_string(::getpid()) + ".bin";
  }
  ~FuzzTempPath() {
    if (!path.empty()) ::unlink(path.c_str());
  }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static FuzzTempPath tmp;

  // Clamp to <= 2x sizeof(VduseReconnectLog) to keep fuzz iterations fast.
  const size_t max_len = sizeof(OssFileSystem::virtiofs::VduseReconnectLog) * 2;
  const size_t write_len = std::min(size, max_len);

  int fd = ::open(tmp.path.c_str(), O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return 0;
  size_t off = 0;
  while (off < write_len) {
    ssize_t n = ::write(fd, data + off, write_len - off);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  ::close(fd);

  uint32_t vq_num = (size > 0) ? (1u + (data[0] % 8u)) : 2u;
  OssFileSystem::virtiofs::VduseReconnectState state;
  bool restored = false;
  if (state.open(tmp.path, vq_num, /*expect_existing=*/true, &restored) == 0) {
    (void)state.generation();
    (void)state.fuse_initialized();
    uint32_t f1 = 0, f2 = 0;
    state.load_fuse_init_flags(&f1, &f2);
    for (uint32_t q = 0; q < vq_num; ++q) {
      (void)state.load_avail_idx(q);
      (void)state.load_min_active_call_id(q);
      auto inflight = state.collect_inflight(q);
      (void)inflight;
      OssFileSystem::virtiofs::VirtqUsedElem ring[8] = {};
      state.reconcile_committed_used(q, 2, ring, 8);
    }
    state.close();
  }
  return 0;
}

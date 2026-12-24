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

// P44-4: libFuzzer target for VirtioFsDispatcher FUSE-over-virtiofs wire frame
// parsing (single-iov and multi-segment scatter-gather paths, access policy,
// FUSE_INIT negotiation, FUSE_FORGET zero-out path, and malformed length/cap
// rejection).

#include <sys/uio.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "common/virtiofs_transport.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  using namespace OssFileSystem::virtiofs;

  VirtioFsDispatcher disp("fuzz-fs", 2,
                          [](const FuseInHeader &, const void *, size_t,
                             void *out, size_t cap, size_t *out_len) -> int {
                            if (out && cap >= 8) {
                              std::memset(out, 0, 8);
                              *out_len = 8;
                            } else {
                              *out_len = 0;
                            }
                            return 0;
                          });
  if (size > 0) {
    disp.set_access_policy((data[0] & 1u) != 0, (data[0] & 2u) != 0, 1000u);
    disp.set_default_permissions((data[0] & 4u) != 0);
  }
  disp.set_iov_handler([](const FuseInHeader &, const struct iovec *, int,
                          size_t, const struct iovec *, int, size_t out_cap,
                          size_t *out_len) -> int {
    *out_len = std::min<size_t>(out_cap, 16);
    return 0;
  });

  std::vector<uint8_t> in_copy(data, data + size);
  std::vector<uint8_t> out_buf(512, 0);

  // 1. Single-iov request + single-iov reply.
  struct iovec in_one {
    in_copy.empty() ? nullptr : in_copy.data(), in_copy.size()
  };
  struct iovec out_one {
    out_buf.data(), out_buf.size()
  };
  (void)disp.process_virtqueue_request(&in_one, 1, &out_one, 1);

  // 2. Multi-segment split iovecs (header split across segments + 2 out iovs).
  if (in_copy.size() >= 8) {
    size_t mid = in_copy.size() / 2;
    struct iovec in_two[2] = {
        {in_copy.data(), mid},
        {in_copy.data() + mid, in_copy.size() - mid},
    };
    struct iovec out_two[2] = {
        {out_buf.data(), sizeof(FuseOutHeader)},
        {out_buf.data() + sizeof(FuseOutHeader),
         out_buf.size() - sizeof(FuseOutHeader)},
    };
    (void)disp.process_virtqueue_request(in_two, 2, out_two, 2);
  }

  // 3. Zero-output path (FUSE_FORGET / FUSE_INTERRUPT / FUSE_BATCH_FORGET).
  (void)disp.process_virtqueue_request(&in_one, 1, nullptr, 0);

  return 0;
}

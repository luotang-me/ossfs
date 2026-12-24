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

// P44-4: libFuzzer target covering vhost-user live-migration device-state
// envelope decoding:
//   1. OFDS v1/v2/v3 wire header + per-queue avail_idx + CRC32 app payload.
//   2. BFSNAP01 / BFSNAPZ1 compressed application snapshot archives.

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "common/virtiofs_transport.h"
#include "fs/vduse_bridge.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string_view input(reinterpret_cast<const char *>(data), size);

  OssFileSystem::virtiofs::VhostUserFsTransport::ParsedDeviceState parsed;
  if (OssFileSystem::virtiofs::VhostUserFsTransport::parse_device_state(
          input, &parsed)) {
    if (!parsed.app_blob.empty()) {
      OssFileSystem::OssFsVirtioBridge bridge(nullptr);
      size_t h = 0, t = 0, n = 0;
      (void)bridge.restore_full_state_archive(parsed.app_blob, &h, &t, &n);
    }
  }

  // Also fuzz BFSNAP01 / BFSNAPZ1 directly without outer OFDS framing.
  OssFileSystem::OssFsVirtioBridge direct_bridge(nullptr);
  size_t h = 0, t = 0, n = 0;
  (void)direct_bridge.restore_full_state_archive(input, &h, &t, &n);
  return 0;
}

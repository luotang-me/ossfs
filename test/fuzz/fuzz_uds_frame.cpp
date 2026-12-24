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

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "fuse_upgrade.h"
#include "oss/clouddrive/cd_rdma_http.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  OssFileSystem::clouddrive::RdmaFrameHeader hdr{};
  std::string http_head;
  std::vector<uint8_t> body;
  (void)OssFileSystem::clouddrive::RdmaHttpFrameCodec::decode_frame(
      data, size, &hdr, &http_head, &body);

  std::string json_in(reinterpret_cast<const char *>(data), size);
  OssFileSystem::upgrade_detail::MiniJson jp(json_in);
  (void)jp.skip_value();
  return 0;
}

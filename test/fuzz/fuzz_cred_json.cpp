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
#include <string_view>

#include "oss/clouddrive/cd_json.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string_view input(reinterpret_cast<const char *>(data), size);
  auto doc = OssFileSystem::clouddrive::parse_json(input);
  if (doc) {
    (void)OssFileSystem::clouddrive::json_str(doc["AccessKeyId"]);
    (void)OssFileSystem::clouddrive::json_str(doc["SecretAccessKey"]);
    (void)OssFileSystem::clouddrive::json_str(doc["SessionToken"]);
    (void)OssFileSystem::clouddrive::json_int(doc["Expiration"]);
    (void)OssFileSystem::clouddrive::json_bool(doc["Success"]);
  }
  return 0;
}

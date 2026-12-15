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
#include <string>
#include <string_view>

#include "simple_dom.h"

// Small helpers over photon's SimpleDOM JSON parser (rapidjson based).

namespace OssFileSystem {
namespace clouddrive {

using JsonNode = photon::SimpleDOM::Node;

// Parses a copy of text. Returns an invalid node (operator bool false) on
// malformed input.
JsonNode parse_json(std::string_view text);

// String value of a node, or def when the node is missing.
std::string json_str(const JsonNode &n, std::string_view def = {});

int64_t json_int(const JsonNode &n, int64_t def = 0);

double json_double(const JsonNode &n, double def = 0.0);

bool json_bool(const JsonNode &n, bool def = false);

}  // namespace clouddrive
}  // namespace OssFileSystem

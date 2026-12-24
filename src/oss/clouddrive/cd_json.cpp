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

#include "cd_json.h"

#include <climits>
#include <cstdint>
#include <strings.h>

namespace OssFileSystem {
namespace clouddrive {

JsonNode parse_json(std::string_view text) {
  if (text.empty()) return {};
  return photon::SimpleDOM::parse_copy(text.data(), text.size(),
                                       photon::SimpleDOM::DOC_JSON);
}

std::string json_str(const JsonNode &n, std::string_view def) {
  if (!n) return std::string(def);
  auto v = n.value();
  return std::string(v.data(), v.size());
}

int64_t json_int(const JsonNode &n, int64_t def) {
  if (!n) return def;
  auto v = n.value();
  if (v.empty()) return def;
  // P37-15: Overflow-safe unsigned accumulation (avoids signed overflow UB and
  // properly parses INT64_MIN).
  uint64_t acc = 0;
  bool neg = false;
  size_t i = 0;
  if (v[0] == '-') {
    neg = true;
    i = 1;
  }
  if (i >= v.size()) return def;
  const uint64_t limit =
      neg ? (static_cast<uint64_t>(INT64_MAX) + 1ULL)
          : static_cast<uint64_t>(INT64_MAX);
  for (; i < v.size(); i++) {
    if (v[i] < '0' || v[i] > '9') return def;
    const uint64_t digit = static_cast<uint64_t>(v[i] - '0');
    if (acc > (limit - digit) / 10ULL) return def;
    acc = acc * 10ULL + digit;
  }
  if (neg) {
    if (acc == static_cast<uint64_t>(INT64_MAX) + 1ULL) return INT64_MIN;
    return -static_cast<int64_t>(acc);
  }
  return static_cast<int64_t>(acc);
}

double json_double(const JsonNode &n, double def) {
  if (!n) return def;
  auto v = n.value();
  if (v.empty()) return def;
  std::string tmp(v.data(), v.size());
  char *end = nullptr;
  double val = std::strtod(tmp.c_str(), &end);
  if (!end || end == tmp.c_str() || *end != '\0') return def;
  return val;
}

bool json_bool(const JsonNode &n, bool def) {
  if (!n) return def;
  auto v = n.value();
  if (v.empty()) return def;
  // P37-15: Strict boolean matching (never treat arbitrary "t..." strings like
  // "turbo" as true!).
  if ((v.size() == 4 && strncasecmp(v.data(), "true", 4) == 0) ||
      (v.size() == 1 && v[0] == '1')) {
    return true;
  }
  if ((v.size() == 5 && strncasecmp(v.data(), "false", 5) == 0) ||
      (v.size() == 1 && v[0] == '0')) {
    return false;
  }
  return def;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

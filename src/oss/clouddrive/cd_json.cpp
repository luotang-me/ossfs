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
  // Some APIs (Google "size") send integers as JSON strings.
  int64_t out = 0;
  bool neg = false;
  size_t i = 0;
  if (v[0] == '-') {
    neg = true;
    i = 1;
  }
  if (i >= v.size()) return def;
  for (; i < v.size(); i++) {
    if (v[i] < '0' || v[i] > '9') return def;
    out = out * 10 + (v[i] - '0');
  }
  return neg ? -out : out;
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
  return v[0] == 't' || v[0] == 'T';
}

}  // namespace clouddrive
}  // namespace OssFileSystem

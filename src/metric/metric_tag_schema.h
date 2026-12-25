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

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OssFileSystem {
namespace Metric {

// Compile-time metric label schema & cardinality guard (inspired by TosFuse
// MetricTagSchemaFor in common/include/metrics_tag_schema.h).
// Prevents accidental high-cardinality tag explosions (e.g. raw file paths,
// nodeids, or offsets) from ever reaching Prometheus exports.
struct TagSchemaEntry {
  std::string_view key;
  std::string_view default_value;
};

struct MetricTagSchema {
  std::string_view metric;
  const TagSchemaEntry *tags = nullptr;
  size_t tag_count = 0;

  constexpr bool allows_tag(std::string_view k) const {
    for (size_t i = 0; i < tag_count; ++i) {
      if (tags[i].key == k) return true;
    }
    return false;
  }

  // Normalizes arbitrary runtime tag pairs against this compile-time whitelist:
  // unknown/unbounded tags are dropped; missing whitelisted tags receive their
  // deterministic default value ("unknown" / "0").
  // P31: Later (local) entries override earlier (global) entries instead of
  // stopping at the first match!
  std::vector<std::pair<std::string, std::string>> sanitize_tags(
      const std::vector<std::pair<std::string_view, std::string_view>> &raw)
      const {
    std::vector<std::pair<std::string, std::string>> out;
    out.reserve(tag_count);
    for (size_t i = 0; i < tag_count; ++i) {
      std::string_view chosen = tags[i].default_value;
      for (const auto &kv : raw) {
        if (kv.first == tags[i].key && !kv.second.empty()) {
          chosen = kv.second;
        }
      }
      out.emplace_back(std::string(tags[i].key), std::string(chosen));
    }
    return out;
  }

  // P31: Merges global default tags with per-call local tags, guaranteeing
  // local tags strictly override global tags before whitelist sanitization.
  std::vector<std::pair<std::string, std::string>> merge_and_sanitize_tags(
      const std::vector<std::pair<std::string_view, std::string_view>>
          &global_tags,
      const std::vector<std::pair<std::string_view, std::string_view>>
          &local_tags) const {
    std::vector<std::pair<std::string_view, std::string_view>> merged;
    merged.reserve(global_tags.size() + local_tags.size());
    merged.insert(merged.end(), global_tags.begin(), global_tags.end());
    merged.insert(merged.end(), local_tags.begin(), local_tags.end());
    return sanitize_tags(merged);
  }

  std::string format_prometheus_tags(
      const std::vector<std::pair<std::string, std::string>> &tags) const {
    std::vector<std::pair<std::string_view, std::string_view>> sv_tags;
    sv_tags.reserve(tags.size());
    for (const auto &kv : tags) {
      sv_tags.emplace_back(kv.first, kv.second);
    }
    auto clean = sanitize_tags(sv_tags);
    if (clean.empty()) return {};
    std::string out = "{";
    for (size_t i = 0; i < clean.size(); ++i) {
      if (i > 0) out.push_back(',');
      out += clean[i].first;
      out += "=\"";
      for (char c : clean[i].second) {
        if (c == '\\' || c == '"') out.push_back('\\');
        if (c == '\n') {
          out += "\\n";
        } else {
          out.push_back(c);
        }
      }
      out.push_back('"');
    }
    out.push_back('}');
    return out;
  }
};

inline constexpr std::array<TagSchemaEntry, 3> kFuseOpTags = {{
    {"op", "unknown"},
    {"transport", "fuse"},
    {"result", "ok"},
}};

inline constexpr std::array<TagSchemaEntry, 3> kS3RpcTags = {{
    {"method", "unknown"},
    {"status", "0"},
    {"provider", "s3"},
}};

inline constexpr std::array<TagSchemaEntry, 2> kQosDimTags = {{
    {"dim", "unknown"},
    {"action", "admit"},
}};

// P51 (W14 / P1-34): Compile-time tag schema guard for SharedStagingQuota
// metrics — intentionally forbids unbounded per-mount/per-path labels!
inline constexpr std::array<TagSchemaEntry, 2> kStagingQuotaTags = {{
    {"scope", "shared"},
    {"tier", "all"},
}};

inline constexpr bool sv_equal(std::string_view a, std::string_view b) {
  return a.size() == b.size() && a.compare(b) == 0;
}

inline constexpr MetricTagSchema MetricTagSchemaFor(std::string_view metric) {
  if (sv_equal(metric, "ossfs2_fuse_op_latency_us") ||
      sv_equal(metric, "ossfs2_fuse_ops")) {
    return MetricTagSchema{metric, kFuseOpTags.data(), kFuseOpTags.size()};
  }
  if (sv_equal(metric, "ossfs2_s3_rpc_requests") ||
      sv_equal(metric, "ossfs2_s3_rpc_latency")) {
    return MetricTagSchema{metric, kS3RpcTags.data(), kS3RpcTags.size()};
  }
  if (sv_equal(metric, "ossfs2_qos_events")) {
    return MetricTagSchema{metric, kQosDimTags.data(), kQosDimTags.size()};
  }
  if (sv_equal(metric, "ossfs2_shared_staging_quota_bytes") ||
      sv_equal(metric, "ossfs2_shared_staging_quota_events")) {
    return MetricTagSchema{metric, kStagingQuotaTags.data(),
                           kStagingQuotaTags.size()};
  }
  return MetricTagSchema{metric, nullptr, 0};
}

}  // namespace Metric
}  // namespace OssFileSystem

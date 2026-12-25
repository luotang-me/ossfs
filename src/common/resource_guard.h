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

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OssFileSystem {

// P55 (P2-02): Predictive multi-mount CPU/memory admission controller
// (inspired by ByteFuse common/resource_guard.{h,cc}).
// Uses the linear model `mem_shared + mem_exclusive * N` to reject over-commit
// mounts upfront with `RESOURCELIMITED` instead of waiting for kernel OOM kills.
class ResourceGuard {
 public:
  enum class AdmitStatus : uint8_t {
    kOk = 0,
    kResourceLimited = 1,
    kInvalidConfig = 2,
  };

  enum class DeployMode : uint8_t {
    kSingleDaemon = 0,
    kSharedPool = 1,
    kDedicatedVduse = 2,
  };

  struct BudgetConfig {
    uint64_t host_memory_budget_bytes = 8ULL << 30;  // 8 GiB default
    uint64_t mem_shared_bytes = 512ULL << 20;        // 512 MiB shared base
    uint64_t mem_exclusive_bytes = 256ULL << 20;     // 256 MiB per mount
    double host_cpu_budget = 8.0;
    double cpu_shared = 0.5;
    double cpu_exclusive = 0.25;
    size_t max_mounts = 0;  // 0 = derive from mem/cpu budgets
  };

  struct Decision {
    AdmitStatus status = AdmitStatus::kOk;
    uint64_t projected_mem_bytes = 0;
    double projected_cpus = 0.0;
    std::string reason;
  };

  ResourceGuard() = default;
  explicit ResourceGuard(BudgetConfig cfg) : cfg_(cfg) {}

  void update_config(const BudgetConfig &cfg) { cfg_ = cfg; }
  const BudgetConfig &config() const { return cfg_; }

  uint64_t predict_memory_bytes(size_t total_mounts) const {
    if (total_mounts == 0) return 0;
    return cfg_.mem_shared_bytes +
           cfg_.mem_exclusive_bytes * static_cast<uint64_t>(total_mounts);
  }

  double predict_cpus(size_t total_mounts) const {
    if (total_mounts == 0) return 0.0;
    return cfg_.cpu_shared +
           cfg_.cpu_exclusive * static_cast<double>(total_mounts);
  }

  Decision admit_mount(size_t current_mounts,
                       uint64_t current_observed_mem_bytes = 0) const {
    Decision d;
    if (cfg_.host_memory_budget_bytes == 0 || cfg_.host_cpu_budget <= 0.0) {
      d.status = AdmitStatus::kInvalidConfig;
      d.reason = "invalid host budget";
      return d;
    }
    const size_t next_mounts = current_mounts + 1;
    if (cfg_.max_mounts > 0 && next_mounts > cfg_.max_mounts) {
      d.status = AdmitStatus::kResourceLimited;
      d.projected_mem_bytes = predict_memory_bytes(next_mounts);
      d.projected_cpus = predict_cpus(next_mounts);
      d.reason = "RESOURCELIMITED: max_mounts exceeded";
      return d;
    }
    const uint64_t model_mem = predict_memory_bytes(next_mounts);
    const uint64_t observed_plus_one =
        current_observed_mem_bytes > 0
            ? (current_observed_mem_bytes + cfg_.mem_exclusive_bytes)
            : 0;
    d.projected_mem_bytes = std::max(model_mem, observed_plus_one);
    d.projected_cpus = predict_cpus(next_mounts);
    if (d.projected_mem_bytes > cfg_.host_memory_budget_bytes) {
      d.status = AdmitStatus::kResourceLimited;
      d.reason = "RESOURCELIMITED: projected memory " +
                 std::to_string(d.projected_mem_bytes) + " > budget " +
                 std::to_string(cfg_.host_memory_budget_bytes);
      return d;
    }
    if (d.projected_cpus > cfg_.host_cpu_budget + 1e-6) {
      d.status = AdmitStatus::kResourceLimited;
      d.reason = "RESOURCELIMITED: projected cpu exceeds host budget";
      return d;
    }
    d.status = AdmitStatus::kOk;
    d.reason = "admitted";
    return d;
  }

  static DeployMode recommend_deploy_mode(uint64_t host_mem_bytes,
                                          uint32_t host_cpus,
                                          size_t expected_mounts,
                                          bool vduse_available = false) {
    if (vduse_available && expected_mounts <= 4 && host_cpus >= 16 &&
        host_mem_bytes >= (32ULL << 30)) {
      return DeployMode::kDedicatedVduse;
    }
    if (expected_mounts >= 8 || host_mem_bytes >= (16ULL << 30)) {
      return DeployMode::kSharedPool;
    }
    return DeployMode::kSingleDaemon;
  }

  static const char *deploy_mode_name(DeployMode m) {
    switch (m) {
      case DeployMode::kSingleDaemon:
        return "single_daemon";
      case DeployMode::kSharedPool:
        return "shared_pool";
      case DeployMode::kDedicatedVduse:
        return "dedicated_vduse";
    }
    return "unknown";
  }

  // P69 (G63-P1-24): Multi-backend / multi-tier QuotaTable + PickTag + JSON/env
  // loader (inspired by ByteFuse common/resource_guard.{h,cc}).
  class QuotaTable {
   public:
    QuotaTable() {
      BudgetConfig def;
      tiers_["default"] = def;
      BudgetConfig faas = def;
      faas.mem_shared_bytes = 256ULL << 20;
      faas.mem_exclusive_bytes = 128ULL << 20;
      faas.cpu_shared = 0.25;
      faas.cpu_exclusive = 0.1;
      tiers_["faas"] = faas;
      BudgetConfig ai = def;
      ai.host_memory_budget_bytes = 64ULL << 30;
      ai.mem_shared_bytes = 1ULL << 30;
      ai.mem_exclusive_bytes = 512ULL << 20;
      ai.host_cpu_budget = 64.0;
      tiers_["ai_training"] = ai;
    }

    void set_tier(const std::string &tag, const BudgetConfig &cfg) {
      if (!tag.empty()) tiers_[tag] = cfg;
    }

    std::string pick_tag(std::string_view backend,
                         std::string_view profile = {}) const {
      if (!profile.empty()) {
        std::string p(profile);
        if (tiers_.count(p)) return p;
      }
      if (!backend.empty()) {
        std::string b(backend);
        if (tiers_.count(b)) return b;
      }
      return "default";
    }

    BudgetConfig config_for(const std::string &tag) const {
      auto it = tiers_.find(tag);
      if (it != tiers_.end()) return it->second;
      auto dit = tiers_.find("default");
      return (dit != tiers_.end()) ? dit->second : BudgetConfig{};
    }

    Decision admit_for_tag(const std::string &tag, size_t current_mounts,
                           uint64_t current_observed_mem_bytes = 0) const {
      ResourceGuard g(config_for(tag));
      return g.admit_mount(current_mounts, current_observed_mem_bytes);
    }

    // P74 (G71-P0-38): Scoped JSON parser for `quota.json` that strictly parses
    // `"tiers"."<tag>"` (falling back to flat top-level JSON only when `"tiers"`
    // is absent so existing flat-JSON unit tests remain 100% compatible).
    bool load_tier_from_json(const std::string &tag, std::string_view json) {
      if (tag.empty() || json.empty()) return false;
      std::string_view scope = json;
      std::string_view tiers_block;
      if (extract_json_object_block(json, "tiers", &tiers_block)) {
        std::string_view tag_block;
        if (!extract_json_object_block(tiers_block, tag, &tag_block)) {
          return false;
        }
        scope = tag_block;
      } else {
        std::string_view tag_block;
        if (extract_json_object_block(json, tag, &tag_block)) {
          scope = tag_block;
        }
      }
      BudgetConfig cfg = config_for(tag);
      if (!parse_budget_block(scope, &cfg)) return false;
      tiers_[tag] = cfg;
      return true;
    }

    size_t load_all_tiers_from_json(std::string_view json) {
      if (json.empty()) return 0;
      size_t loaded = 0;
      std::string_view tiers_block;
      if (extract_json_object_block(json, "tiers", &tiers_block)) {
        auto entries = enumerate_json_object_blocks(tiers_block);
        for (const auto &kv : entries) {
          BudgetConfig cfg = config_for(kv.first);
          if (parse_budget_block(kv.second, &cfg)) {
            tiers_[kv.first] = cfg;
            loaded++;
          }
        }
        return loaded;
      }
      if (load_tier_from_json("default", json)) return 1;
      return 0;
    }

    bool load_from_file(const std::string &path,
                        std::string *err_out = nullptr) {
      if (path.empty()) {
        if (err_out) *err_out = "empty quota file path";
        return false;
      }
      std::ifstream ifs(path, std::ios::binary);
      if (!ifs.is_open()) {
        if (err_out) *err_out = "failed to open quota file: " + path;
        return false;
      }
      std::string body;
      char buf[4096];
      while (ifs.read(buf, sizeof(buf)) || ifs.gcount() > 0) {
        size_t got = static_cast<size_t>(ifs.gcount());
        if (body.size() + got > (1u << 20)) {
          if (err_out) *err_out = "quota file exceeds 1 MiB limit: " + path;
          return false;
        }
        body.append(buf, got);
        if (ifs.eof()) break;
      }
      size_t n = load_all_tiers_from_json(body);
      if (n == 0) {
        if (err_out) *err_out = "no valid quota tiers parsed from: " + path;
        return false;
      }
      return true;
    }

    void load_from_env(const std::string &tag = "default") {
      BudgetConfig cfg = config_for(tag);
      auto parse_env_u64 = [](const char *name, uint64_t *out) {
        const char *v = ::getenv(name);
        if (!v || !*v) return false;
        char *ep = nullptr;
        unsigned long long n = std::strtoull(v, &ep, 10);
        if (ep == v || *ep != '\0') return false;
        *out = static_cast<uint64_t>(n);
        return true;
      };
      uint64_t tmp = 0;
      if (parse_env_u64("OSSFS2_HOST_MEM_BUDGET_BYTES", &tmp) && tmp > 0) {
        cfg.host_memory_budget_bytes = tmp;
      }
      if (parse_env_u64("OSSFS2_MEM_EXCLUSIVE_BYTES", &tmp) && tmp > 0) {
        cfg.mem_exclusive_bytes = tmp;
      }
      if (parse_env_u64("OSSFS2_MAX_MOUNTS", &tmp)) {
        cfg.max_mounts = static_cast<size_t>(tmp);
      }
      tiers_[tag] = cfg;
    }

    size_t tier_count() const { return tiers_.size(); }

   private:
    static void skip_ws(std::string_view s, size_t *pos) {
      while (*pos < s.size() && (s[*pos] == ' ' || s[*pos] == '\t' ||
                                 s[*pos] == '\r' || s[*pos] == '\n')) {
        ++(*pos);
      }
    }

    static bool parse_json_str(std::string_view s, size_t *pos,
                               std::string *out) {
      if (*pos >= s.size() || s[*pos] != '"') return false;
      ++(*pos);
      std::string val;
      while (*pos < s.size()) {
        char c = s[(*pos)++];
        if (c == '"') {
          if (out) *out = std::move(val);
          return true;
        }
        if (c == '\\') {
          if (*pos >= s.size()) return false;
          val.push_back(s[(*pos)++]);
        } else {
          val.push_back(c);
        }
      }
      return false;
    }

    static bool parse_json_balanced(std::string_view s, size_t *pos,
                                    char open_ch, char close_ch,
                                    std::string_view *slice_out) {
      if (*pos >= s.size() || s[*pos] != open_ch) return false;
      size_t start = *pos;
      int depth = 0;
      while (*pos < s.size()) {
        char c = s[*pos];
        if (c == '"') {
          if (!parse_json_str(s, pos, nullptr)) return false;
          continue;
        }
        if (c == open_ch) {
          ++depth;
        } else if (c == close_ch) {
          if (--depth == 0) {
            ++(*pos);
            if (slice_out) *slice_out = s.substr(start, *pos - start);
            return true;
          }
        }
        ++(*pos);
      }
      return false;
    }

    static bool skip_json_value(std::string_view s, size_t *pos) {
      skip_ws(s, pos);
      if (*pos >= s.size()) return false;
      if (s[*pos] == '"') return parse_json_str(s, pos, nullptr);
      if (s[*pos] == '{') return parse_json_balanced(s, pos, '{', '}', nullptr);
      if (s[*pos] == '[') return parse_json_balanced(s, pos, '[', ']', nullptr);
      size_t start = *pos;
      while (*pos < s.size() && s[*pos] != ',' && s[*pos] != '}' &&
             s[*pos] != ']' && s[*pos] != ' ' && s[*pos] != '\t' &&
             s[*pos] != '\r' && s[*pos] != '\n') {
        ++(*pos);
      }
      return *pos > start;
    }

    static bool extract_json_object_block(std::string_view json,
                                          std::string_view key,
                                          std::string_view *block_out) {
      size_t p = 0;
      skip_ws(json, &p);
      if (p >= json.size() || json[p] != '{') return false;
      ++p;
      while (p < json.size()) {
        skip_ws(json, &p);
        if (p >= json.size() || json[p] == '}') return false;
        if (json[p] == ',') {
          ++p;
          continue;
        }
        std::string k;
        if (!parse_json_str(json, &p, &k)) return false;
        skip_ws(json, &p);
        if (p >= json.size() || json[p] != ':') return false;
        ++p;
        skip_ws(json, &p);
        if (k == key) {
          if (p < json.size() && json[p] == '{') {
            return parse_json_balanced(json, &p, '{', '}', block_out);
          }
          return false;
        }
        if (!skip_json_value(json, &p)) return false;
      }
      return false;
    }

    static std::vector<std::pair<std::string, std::string_view>>
    enumerate_json_object_blocks(std::string_view json) {
      std::vector<std::pair<std::string, std::string_view>> out;
      size_t p = 0;
      skip_ws(json, &p);
      if (p >= json.size() || json[p] != '{') return out;
      ++p;
      while (p < json.size()) {
        skip_ws(json, &p);
        if (p >= json.size() || json[p] == '}') break;
        if (json[p] == ',') {
          ++p;
          continue;
        }
        std::string k;
        if (!parse_json_str(json, &p, &k)) break;
        skip_ws(json, &p);
        if (p >= json.size() || json[p] != ':') break;
        ++p;
        skip_ws(json, &p);
        if (p < json.size() && json[p] == '{') {
          std::string_view blk;
          if (!parse_json_balanced(json, &p, '{', '}', &blk)) break;
          out.emplace_back(std::move(k), blk);
        } else {
          if (!skip_json_value(json, &p)) break;
        }
      }
      return out;
    }

    static bool parse_u64_token(std::string_view tok, uint64_t *out) {
      if (tok.empty()) return false;
      uint64_t v = 0;
      for (char c : tok) {
        if (c < '0' || c > '9') return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
      }
      *out = v;
      return true;
    }

    static bool parse_double_token(std::string_view tok, double *out) {
      if (tok.empty()) return false;
      std::string s(tok);
      char *ep = nullptr;
      errno = 0;
      double d = std::strtod(s.c_str(), &ep);
      if (errno != 0 || ep != s.c_str() + s.size() || !std::isfinite(d)) {
        return false;
      }
      *out = d;
      return true;
    }

    static bool parse_budget_block(std::string_view block, BudgetConfig *cfg) {
      if (!cfg) return false;
      size_t p = 0;
      skip_ws(block, &p);
      if (p >= block.size() || block[p] != '{') return false;
      ++p;
      bool any = false;
      while (p < block.size()) {
        skip_ws(block, &p);
        if (p >= block.size() || block[p] == '}') break;
        if (block[p] == ',') {
          ++p;
          continue;
        }
        std::string k;
        if (!parse_json_str(block, &p, &k)) break;
        skip_ws(block, &p);
        if (p >= block.size() || block[p] != ':') break;
        ++p;
        skip_ws(block, &p);
        if (p >= block.size()) break;
        if (block[p] == '{' || block[p] == '[' || block[p] == '"') {
          if (!skip_json_value(block, &p)) break;
          continue;
        }
        size_t vs = p;
        while (p < block.size() && block[p] != ',' && block[p] != '}' &&
               block[p] != ' ' && block[p] != '\t' && block[p] != '\r' &&
               block[p] != '\n') {
          ++p;
        }
        std::string_view val_tok = block.substr(vs, p - vs);
        uint64_t uval = 0;
        double dval = 0.0;
        if (k == "host_memory_budget_bytes" && parse_u64_token(val_tok, &uval)) {
          cfg->host_memory_budget_bytes = uval;
          any = true;
        } else if (k == "mem_shared_bytes" && parse_u64_token(val_tok, &uval)) {
          cfg->mem_shared_bytes = uval;
          any = true;
        } else if (k == "mem_exclusive_bytes" &&
                   parse_u64_token(val_tok, &uval)) {
          cfg->mem_exclusive_bytes = uval;
          any = true;
        } else if (k == "max_mounts" && parse_u64_token(val_tok, &uval)) {
          cfg->max_mounts = static_cast<size_t>(uval);
          any = true;
        } else if (k == "host_cpu_budget" &&
                   parse_double_token(val_tok, &dval) && dval > 0.0) {
          cfg->host_cpu_budget = dval;
          any = true;
        } else if (k == "cpu_shared" && parse_double_token(val_tok, &dval) &&
                   dval >= 0.0) {
          cfg->cpu_shared = dval;
          any = true;
        } else if (k == "cpu_exclusive" && parse_double_token(val_tok, &dval) &&
                   dval >= 0.0) {
          cfg->cpu_exclusive = dval;
          any = true;
        }
      }
      return any;
    }

    std::map<std::string, BudgetConfig> tiers_;
  };

 private:
  BudgetConfig cfg_;
};

}  // namespace OssFileSystem

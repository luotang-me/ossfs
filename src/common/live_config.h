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
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>

namespace OssFileSystem {

// Range-validated live configuration registry (inspired by ByteFuse
// DEFINE_*_sr in reloadable_gflags.h). Enables zero-downtime tuning of bounded
// numeric/boolean parameters via admin UDS (`cd-flags list|get|set`) while
// rejecting out-of-range values cleanly.
class LiveConfigRegistry {
 public:
  struct Entry {
    std::string name;
    int64_t min_val = 0;
    int64_t max_val = 0;
    std::function<int64_t()> getter;
    std::function<void(int64_t)> setter;
  };

  static LiveConfigRegistry &global() {
    static LiveConfigRegistry inst;
    return inst;
  }

  void register_int(const std::string &name, int64_t min_val, int64_t max_val,
                    std::function<int64_t()> getter,
                    std::function<void(int64_t)> setter) {
    std::lock_guard<std::mutex> lk(mu_);
    entries_[name] = Entry{name, min_val, max_val, std::move(getter),
                           std::move(setter)};
  }

  bool get(const std::string &name, int64_t *val_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(name);
    if (it == entries_.end() || !it->second.getter) return false;
    if (val_out) *val_out = it->second.getter();
    return true;
  }

  bool set(const std::string &name, int64_t val, std::string *err_out = nullptr) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(name);
    if (it == entries_.end()) {
      if (err_out) *err_out = "unknown flag: " + name;
      return false;
    }
    if (val < it->second.min_val || val > it->second.max_val) {
      if (err_out) {
        *err_out = "value " + std::to_string(val) + " out of range [" +
                   std::to_string(it->second.min_val) + ", " +
                   std::to_string(it->second.max_val) + "] for " + name;
      }
      return false;
    }
    if (it->second.setter) {
      it->second.setter(val);
    }
    return true;
  }

  std::string format_prefix_json(std::string_view prefix) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out = "{";
    bool first = true;
    for (const auto &kv : entries_) {
      if (!prefix.empty() && kv.first.compare(0, prefix.size(), prefix) != 0) {
        continue;
      }
      if (!first) out.push_back(',');
      first = false;
      int64_t cur = kv.second.getter ? kv.second.getter() : 0;
      out += "\"" + kv.first + "\":{\"value\":" + std::to_string(cur) +
             ",\"min\":" + std::to_string(kv.second.min_val) +
             ",\"max\":" + std::to_string(kv.second.max_val) + "}";
    }
    out.push_back('}');
    return out;
  }

  std::string format_list_json() const {
    return format_prefix_json({});
  }

 private:
  mutable std::mutex mu_;
  std::map<std::string, Entry> entries_;
};

}  // namespace OssFileSystem

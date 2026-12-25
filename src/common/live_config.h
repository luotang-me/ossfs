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

#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>

namespace OssFileSystem {

// P55 (P2-04): Typed range- and validator-gated live configuration registry
// (inspired by ByteFuse common/reloadable_gflags.h). Supports int64, bool,
// double, and string flags with `default_value`, `is_default`, `has_validator`,
// startup read-only denylist, and `--force` override guard.
class LiveConfigRegistry {
 public:
  enum class ValueType : uint8_t {
    kInt64 = 0,
    kBool = 1,
    kDouble = 2,
    kString = 3,
  };

  struct Entry {
    std::string name;
    ValueType type = ValueType::kInt64;
    int64_t min_val = 0;
    int64_t max_val = 0;
    double min_double = 0.0;
    double max_double = 0.0;
    std::string default_value;
    bool has_validator = false;
    std::function<int64_t()> getter;
    std::function<void(int64_t)> setter;
    std::function<std::string()> str_getter;
    std::function<bool(std::string_view, std::string *)> str_validator;
    std::function<void(std::string_view)> str_setter;
  };

  static LiveConfigRegistry &global() {
    static LiveConfigRegistry inst;
    return inst;
  }

  void register_readonly_denylist(const std::string &name) {
    std::lock_guard<std::mutex> lk(mu_);
    readonly_denylist_.insert(name);
  }

  bool is_readonly_denied(const std::string &name) const {
    std::lock_guard<std::mutex> lk(mu_);
    return readonly_denylist_.count(name) > 0;
  }

  void register_int(const std::string &name, int64_t min_val, int64_t max_val,
                    std::function<int64_t()> getter,
                    std::function<void(int64_t)> setter) {
    std::lock_guard<std::mutex> lk(mu_);
    Entry e;
    e.name = name;
    e.type = ValueType::kInt64;
    e.min_val = min_val;
    e.max_val = max_val;
    e.default_value = getter ? std::to_string(getter()) : "0";
    e.has_validator = true;
    e.getter = std::move(getter);
    e.setter = std::move(setter);
    entries_[name] = std::move(e);
  }

  void register_bool(const std::string &name, std::function<bool()> getter,
                     std::function<void(bool)> setter) {
    std::lock_guard<std::mutex> lk(mu_);
    Entry e;
    e.name = name;
    e.type = ValueType::kBool;
    e.default_value = (getter && getter()) ? "true" : "false";
    e.has_validator = true;
    e.str_getter = [g = std::move(getter)]() -> std::string {
      return (g && g()) ? "true" : "false";
    };
    e.str_validator = [](std::string_view v, std::string *err) -> bool {
      if (v == "true" || v == "1" || v == "false" || v == "0") return true;
      if (err) *err = "invalid bool value (expected true|false|1|0)";
      return false;
    };
    e.str_setter = [s = std::move(setter)](std::string_view v) {
      if (s) s(v == "true" || v == "1");
    };
    entries_[name] = std::move(e);
  }

  void register_double(const std::string &name, double min_v, double max_v,
                       std::function<double()> getter,
                       std::function<void(double)> setter) {
    std::lock_guard<std::mutex> lk(mu_);
    Entry e;
    e.name = name;
    e.type = ValueType::kDouble;
    e.min_double = min_v;
    e.max_double = max_v;
    e.default_value = getter ? std::to_string(getter()) : "0";
    e.has_validator = true;
    e.str_getter = [g = std::move(getter)]() -> std::string {
      return g ? std::to_string(g()) : "0";
    };
    e.str_validator = [min_v, max_v](std::string_view v,
                                     std::string *err) -> bool {
      std::string s(v);
      char *ep = nullptr;
      double d = std::strtod(s.c_str(), &ep);
      if (s.empty() || ep != s.c_str() + s.size()) {
        if (err) *err = "invalid double value";
        return false;
      }
      if (!std::isfinite(d)) {
        if (err) *err = "non-finite double value";
        return false;
      }
      if (d < min_v || d > max_v) {
        if (err) *err = "double out of range";
        return false;
      }
      return true;
    };
    e.str_setter = [s = std::move(setter)](std::string_view v) {
      if (s) s(std::strtod(std::string(v).c_str(), nullptr));
    };
    entries_[name] = std::move(e);
  }

  void register_string(
      const std::string &name, std::function<std::string()> getter,
      std::function<void(std::string_view)> setter,
      std::function<bool(std::string_view, std::string *)> validator = nullptr) {
    std::lock_guard<std::mutex> lk(mu_);
    Entry e;
    e.name = name;
    e.type = ValueType::kString;
    e.default_value = getter ? getter() : std::string();
    e.has_validator = static_cast<bool>(validator);
    e.str_getter = std::move(getter);
    e.str_validator = std::move(validator);
    e.str_setter = std::move(setter);
    entries_[name] = std::move(e);
  }

  bool get(const std::string &name, int64_t *val_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(name);
    if (it == entries_.end() || it->second.type != ValueType::kInt64 ||
        !it->second.getter) {
      return false;
    }
    if (val_out) *val_out = it->second.getter();
    return true;
  }

  bool get_as_string(const std::string &name, std::string *val_out,
                     ValueType *type_out = nullptr,
                     bool *is_default_out = nullptr) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(name);
    if (it == entries_.end()) return false;
    std::string cur;
    if (it->second.type == ValueType::kInt64 && it->second.getter) {
      cur = std::to_string(it->second.getter());
    } else if (it->second.str_getter) {
      cur = it->second.str_getter();
    }
    if (type_out) *type_out = it->second.type;
    if (is_default_out) *is_default_out = (cur == it->second.default_value);
    if (val_out) *val_out = std::move(cur);
    return true;
  }

  bool set(const std::string &name, int64_t val,
           std::string *err_out = nullptr, bool force = false) {
    (void)force;
    std::lock_guard<std::mutex> lk(mu_);
    // P74 (G71-P0-32): Readonly denylist and range validators are UNCONDITIONAL
    // (never bypassed by force=true).
    if (readonly_denylist_.count(name) > 0) {
      if (err_out) {
        *err_out = "flag is startup read-only and cannot be changed at runtime: " +
                   name;
      }
      return false;
    }
    auto it = entries_.find(name);
    if (it == entries_.end()) {
      if (err_out) *err_out = "unknown flag: " + name;
      return false;
    }
    if (it->second.type != ValueType::kInt64) {
      if (err_out) *err_out = "flag is not int64: " + name;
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

  bool set_from_string(const std::string &name, std::string_view raw_val,
                       std::string *err_out = nullptr, bool force = false) {
    std::lock_guard<std::mutex> lk(mu_);
    // P74 (G71-P0-32): Readonly denylist, range checks, and explicit validators
    // are UNCONDITIONAL; `force=true` ONLY bypasses `!entry.has_validator`.
    if (readonly_denylist_.count(name) > 0) {
      if (err_out) {
        *err_out = "flag is startup read-only and cannot be changed at runtime: " +
                   name;
      }
      return false;
    }
    auto it = entries_.find(name);
    if (it == entries_.end()) {
      if (err_out) *err_out = "unknown flag: " + name;
      return false;
    }
    if (it->second.type == ValueType::kInt64) {
      std::string s(raw_val);
      char *ep = nullptr;
      errno = 0;
      long long v = std::strtoll(s.c_str(), &ep, 10);
      if (s.empty() || errno != 0 || ep != s.c_str() + s.size()) {
        if (err_out) *err_out = "invalid int64 value for " + name;
        return false;
      }
      if (v < it->second.min_val || v > it->second.max_val) {
        if (err_out) *err_out = "int64 value out of range for " + name;
        return false;
      }
      if (it->second.setter) it->second.setter(static_cast<int64_t>(v));
      return true;
    }
    if (it->second.str_validator &&
        !it->second.str_validator(raw_val, err_out)) {
      return false;
    }
    if (!it->second.has_validator && !force) {
      if (err_out) *err_out = "unvalidated flag requires --force: " + name;
      return false;
    }
    if (it->second.str_setter) it->second.str_setter(raw_val);
    return true;
  }

  static const char *type_name(ValueType t) {
    switch (t) {
      case ValueType::kInt64:
        return "int64";
      case ValueType::kBool:
        return "bool";
      case ValueType::kDouble:
        return "double";
      case ValueType::kString:
        return "string";
    }
    return "unknown";
  }

  std::string format_prefix_json(std::string_view prefix) const {
    auto esc = [](std::string_view s) {
      std::string o;
      o.reserve(s.size() + 4);
      for (char c : s) {
        if (c == '"' || c == '\\') o.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) o.push_back(c);
      }
      return o;
    };
    std::lock_guard<std::mutex> lk(mu_);
    std::string out = "{";
    bool first = true;
    for (const auto &kv : entries_) {
      if (!prefix.empty() && kv.first.compare(0, prefix.size(), prefix) != 0) {
        continue;
      }
      if (!first) out.push_back(',');
      first = false;
      const auto &e = kv.second;
      std::string cur;
      if (e.type == ValueType::kInt64) {
        int64_t v = e.getter ? e.getter() : 0;
        cur = std::to_string(v);
        out += "\"" + esc(kv.first) + "\":{\"type\":\"int64\",\"value\":" +
               cur + ",\"default_value\":\"" + esc(e.default_value) +
               "\",\"is_default\":" +
               (cur == e.default_value ? "true" : "false") +
               ",\"has_validator\":" + (e.has_validator ? "true" : "false") +
               ",\"min\":" + std::to_string(e.min_val) +
               ",\"max\":" + std::to_string(e.max_val) + "}";
      } else {
        cur = e.str_getter ? e.str_getter() : std::string();
        out += "\"" + esc(kv.first) + "\":{\"type\":\"" + type_name(e.type) +
               "\",\"value\":\"" + esc(cur) + "\",\"default_value\":\"" +
               esc(e.default_value) + "\",\"is_default\":" +
               (cur == e.default_value ? "true" : "false") +
               ",\"has_validator\":" + (e.has_validator ? "true" : "false") +
               "}";
      }
    }
    out.push_back('}');
    return out;
  }

  std::string format_list_json() const { return format_prefix_json({}); }

 private:
  mutable std::mutex mu_;
  std::map<std::string, Entry> entries_;
  std::set<std::string> readonly_denylist_;
};

}  // namespace OssFileSystem

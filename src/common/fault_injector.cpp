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

#include "fault_injector.h"

#include <errno.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <sstream>

std::unique_ptr<FaultInjector> g_fault_injector;

namespace OssFileSystem {

namespace {

std::string fault_json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (char c : sv) {
    if (c == '"' || c == '\\') out.push_back('\\');
    if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
  }
  return out;
}

}  // namespace

DynamicFaultRegistry &DynamicFaultRegistry::global() {
  static DynamicFaultRegistry inst;
  return inst;
}

uint64_t DynamicFaultRegistry::steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

void DynamicFaultRegistry::register_descriptor(DynamicFaultDesc desc) {
  std::lock_guard<std::mutex> lk(mu_);
  descs_[desc.name] = std::move(desc);
}

void DynamicFaultRegistry::recompute_active_locked(uint64_t now_ms) {
  uint64_t cnt = 0;
  for (auto &[k, r] : rules_) {
    (void)k;
    if (!r.enabled) continue;
    if (r.expire_at_ms > 0 && now_ms >= r.expire_at_ms) {
      r.enabled = false;
      continue;
    }
    if (r.max_trigger_count > 0 &&
        r.trigger_count_current >= r.max_trigger_count) {
      r.enabled = false;
      continue;
    }
    ++cnt;
  }
  active_rules_.store(cnt, std::memory_order_release);
}

int DynamicFaultRegistry::apply_rule(const std::string &name,
                                     DynamicFaultRule rule,
                                     bool strict_registered) {
  if (name.empty()) return -EINVAL;
  const uint64_t now_ms = steady_now_ms();
  rule.probability = std::clamp(rule.probability, 0.0, 1.0);
  if (rule.duration_ms > 0 && rule.expire_at_ms == 0) {
    rule.expire_at_ms = now_ms + rule.duration_ms;
  }
  rule.trigger_count_current = 0;
  rule.enabled = true;

  std::lock_guard<std::mutex> lk(mu_);
  if (strict_registered && descs_.find(name) == descs_.end()) {
    return -ENOENT;
  }
  rules_[name] = rule;
  recompute_active_locked(now_ms);
  return 0;
}

bool DynamicFaultRegistry::disable(const std::string &name) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = rules_.find(name);
  if (it == rules_.end()) return false;
  it->second.enabled = false;
  recompute_active_locked(steady_now_ms());
  return true;
}

void DynamicFaultRegistry::disable_all() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &[k, r] : rules_) {
    (void)k;
    r.enabled = false;
  }
  active_rules_.store(0, std::memory_order_release);
}

bool DynamicFaultRegistry::should_trigger(std::string_view name,
                                          uint64_t now_override_ms) {
  if (active_rules_.load(std::memory_order_relaxed) == 0) return false;
  const uint64_t now_ms =
      now_override_ms > 0 ? now_override_ms : steady_now_ms();
  uint64_t delay_to_sleep = 0;
  bool triggered = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = rules_.find(std::string(name));
    if (it == rules_.end() || !it->second.enabled) return false;
    auto &r = it->second;
    if (r.expire_at_ms > 0 && now_ms >= r.expire_at_ms) {
      r.enabled = false;
      recompute_active_locked(now_ms);
      return false;
    }
    if (r.max_trigger_count > 0 &&
        r.trigger_count_current >= r.max_trigger_count) {
      r.enabled = false;
      recompute_active_locked(now_ms);
      return false;
    }
    if (r.probability < 1.0) {
      if (r.probability <= 0.0) return false;
      // SplitMix64 fast lock-free PRNG step for probabilistic injection.
      uint64_t x =
          rng_state_.fetch_add(0x9e3779b97f4a7c15ULL, std::memory_order_relaxed);
      x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
      x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
      x = x ^ (x >> 31);
      const double u = static_cast<double>(x >> 11) * (1.0 / 9007199254740992.0);
      if (u >= r.probability) return false;
    }
    ++r.trigger_count_current;
    delay_to_sleep = r.delay_us;
    triggered = true;
    if (r.max_trigger_count > 0 &&
        r.trigger_count_current >= r.max_trigger_count) {
      r.enabled = false;
      recompute_active_locked(now_ms);
    }
  }
  if (triggered && delay_to_sleep > 0) {
    std::this_thread::sleep_for(std::chrono::microseconds(delay_to_sleep));
  }
  return triggered;
}

bool DynamicFaultRegistry::get_rule(const std::string &name,
                                    DynamicFaultRule *out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = rules_.find(name);
  if (it == rules_.end()) return false;
  if (out) *out = it->second;
  return true;
}

std::string DynamicFaultRegistry::list_json() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::ostringstream os;
  os << "{\"active_rules\":" << active_rules_.load(std::memory_order_relaxed)
     << ",\"descriptors\":[";
  bool first = true;
  for (const auto &[name, d] : descs_) {
    if (!first) os << ",";
    first = false;
    os << "{\"name\":\"" << fault_json_escape(name)
       << "\",\"module\":\"" << fault_json_escape(d.module)
       << "\",\"description\":\"" << fault_json_escape(d.description)
       << "\",\"may_io_jitter\":" << (d.may_io_jitter ? "true" : "false");
    auto rit = rules_.find(name);
    if (rit != rules_.end()) {
      os << ",\"enabled\":" << (rit->second.enabled ? "true" : "false")
         << ",\"probability\":" << rit->second.probability
         << ",\"trigger_count\":" << rit->second.trigger_count_current
         << ",\"max_trigger_count\":" << rit->second.max_trigger_count
         << ",\"delay_us\":" << rit->second.delay_us;
    } else {
      os << ",\"enabled\":false";
    }
    os << "}";
  }
  os << "]}";
  return os.str();
}

std::string DynamicFaultRegistry::handle_admin_command(std::string_view action,
                                                       std::string_view param) {
  if (action == "fault-list") {
    return list_json();
  }
  if (action == "fault-disable-all") {
    disable_all();
    return "{\"ok\":true,\"active_rules\":0}";
  }
  if (action == "fault-disable") {
    std::string name(param);
    while (!name.empty() && (name.front() == ' ' || name.front() == '\t')) {
      name.erase(name.begin());
    }
    while (!name.empty() && (name.back() == ' ' || name.back() == '\t')) {
      name.pop_back();
    }
    bool ok = disable(name);
    return std::string("{\"ok\":") + (ok ? "true" : "false") + ",\"name\":\"" +
           fault_json_escape(name) + "\"}";
  }
  if (action == "fault-apply") {
    std::istringstream iss{std::string(param)};
    std::string name;
    if (!(iss >> name) || name.empty()) {
      return "{\"ok\":false,\"error\":\"usage: fault-apply <name> [prob=1.0] "
             "[duration_ms=0] [max=0] [delay_us=0]\"}";
    }
    DynamicFaultRule r;
    std::string tok;
    while (iss >> tok) {
      auto eq = tok.find('=');
      if (eq == std::string::npos) continue;
      std::string k = tok.substr(0, eq);
      std::string v = tok.substr(eq + 1);
      if (k == "prob" || k == "probability") {
        r.probability = std::strtod(v.c_str(), nullptr);
      } else if (k == "duration_ms") {
        r.duration_ms = std::strtoull(v.c_str(), nullptr, 10);
      } else if (k == "max" || k == "max_trigger_count") {
        r.max_trigger_count = std::strtoull(v.c_str(), nullptr, 10);
      } else if (k == "delay_us") {
        r.delay_us = std::strtoull(v.c_str(), nullptr, 10);
      }
    }
    int rc = apply_rule(name, r, /*strict_registered=*/false);
    return std::string("{\"ok\":") + (rc == 0 ? "true" : "false") +
           ",\"name\":\"" + fault_json_escape(name) + "\"}";
  }
  return {};
}

}  // namespace OssFileSystem

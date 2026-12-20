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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace OssFileSystem {

// Runtime string-named chaos failpoint registry (inspired by TosFuse
// abort_on_failpoint / replace_on_failpoint_times in fuse/src/utils/abort.h).
// Zero-overhead fast path when inactive (single relaxed atomic check).
class FailpointRegistry {
 public:
  enum class Action {
    kNone = 0,
    kReturnErrno = 1,
    kDelayMs = 2,
    kAbort = 3,
  };

  struct Rule {
    Action action = Action::kNone;
    int value = 0;         // errno (negative) or delay_ms
    int remaining = -1;    // -1 = infinite, >0 = remaining triggers
    uint64_t hits = 0;
  };

  static FailpointRegistry &global() {
    static FailpointRegistry inst;
    return inst;
  }

  void set(const std::string &name, Action action, int value = 0,
           int times = -1) {
    std::lock_guard<std::mutex> lk(mu_);
    rules_[name] = Rule{action, value, times, 0};
    active_count_.store(rules_.size(), std::memory_order_release);
  }

  void clear(const std::string &name) {
    std::lock_guard<std::mutex> lk(mu_);
    rules_.erase(name);
    active_count_.store(rules_.size(), std::memory_order_release);
  }

  void clear_all() {
    std::lock_guard<std::mutex> lk(mu_);
    rules_.clear();
    active_count_.store(0, std::memory_order_release);
  }

  // Evaluates failpoint `name`. Returns negative errno if kReturnErrno fires,
  // sleeps if kDelayMs fires, aborts if kAbort fires, or returns 0 otherwise.
  int evaluate(const std::string &name) {
    if (__builtin_expect(active_count_.load(std::memory_order_relaxed) == 0,
                         1)) {
      return 0;
    }
    Action act = Action::kNone;
    int val = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = rules_.find(name);
      if (it == rules_.end()) return 0;
      if (it->second.remaining == 0) return 0;
      act = it->second.action;
      val = it->second.value;
      it->second.hits++;
      if (it->second.remaining > 0) {
        it->second.remaining--;
      }
    }
    if (act == Action::kDelayMs && val > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(val));
      return 0;
    }
    if (act == Action::kReturnErrno) {
      return val < 0 ? val : -EIO;
    }
    if (act == Action::kAbort) {
      std::abort();
    }
    return 0;
  }

  uint64_t hit_count(const std::string &name) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = rules_.find(name);
    return it == rules_.end() ? 0 : it->second.hits;
  }

  std::string format_status_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out = "{\"active\":" + std::to_string(rules_.size()) +
                      ",\"rules\":{";
    bool first = true;
    for (const auto &kv : rules_) {
      if (!first) out.push_back(',');
      first = false;
      out += "\"" + kv.first + "\":{\"action\":" +
             std::to_string(static_cast<int>(kv.second.action)) +
             ",\"value\":" + std::to_string(kv.second.value) +
             ",\"remaining\":" + std::to_string(kv.second.remaining) +
             ",\"hits\":" + std::to_string(kv.second.hits) + "}";
    }
    out += "}}";
    return out;
  }

 private:
  mutable std::mutex mu_;
  std::unordered_map<std::string, Rule> rules_;
  std::atomic<size_t> active_count_{0};
};

}  // namespace OssFileSystem

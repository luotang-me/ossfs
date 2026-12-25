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

#include "common/daemon_monitor.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <sstream>
#include <string_view>
#include <unordered_set>

#include "admin/http_server.h"

namespace OssFileSystem {

namespace {

std::string escape_prom_slot_label(std::string_view raw) {
  std::string out;
  out.reserve(raw.size() + 4);
  for (char c : raw) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '"') {
      out += "\\\"";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      continue;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

// Finds the closing `}` of a Prometheus label block starting at `brace_open`,
// skipping escaped characters inside quoted label values.
size_t find_label_block_end(std::string_view line, size_t brace_open) {
  bool in_str = false;
  bool esc = false;
  for (size_t i = brace_open + 1; i < line.size(); ++i) {
    char c = line[i];
    if (in_str) {
      if (esc) {
        esc = false;
      } else if (c == '\\') {
        esc = true;
      } else if (c == '"') {
        in_str = false;
      }
    } else {
      if (c == '"') {
        in_str = true;
      } else if (c == '}') {
        return i;
      }
    }
  }
  return std::string_view::npos;
}

// P74 (G71-P0-27): Idempotently injects or replaces `fsx_pool_slot="..."`
// with proper Prometheus label value escaping (`\\`, `\"`, `\n`).
std::string inject_pool_slot_label(const std::string &line,
                                   const std::string &slot_name) {
  if (line.empty() || line[0] == '#') return line;
  const std::string escaped = escape_prom_slot_label(slot_name);
  const std::string slot_kv = "fsx_pool_slot=\"" + escaped + "\"";

  size_t brace_open = line.find('{');
  size_t first_ws = line.find_first_of(" \t");
  if (first_ws == std::string::npos) return line;

  if (brace_open != std::string::npos && brace_open < first_ws) {
    size_t brace_close = find_label_block_end(line, brace_open);
    if (brace_close != std::string::npos) {
      std::string_view inner(line.data() + brace_open + 1,
                             brace_close - brace_open - 1);
      // Scan label pairs inside `{...}` to replace any existing fsx_pool_slot.
      std::string rebuilt;
      rebuilt.reserve(inner.size() + slot_kv.size() + 2);
      bool replaced = false;
      size_t p = 0;
      while (p < inner.size()) {
        while (p < inner.size() &&
               (inner[p] == ' ' || inner[p] == '\t' || inner[p] == ',')) {
          ++p;
        }
        if (p >= inner.size()) break;
        size_t key_start = p;
        while (p < inner.size() && inner[p] != '=' && inner[p] != ',') ++p;
        if (p >= inner.size() || inner[p] != '=') {
          // Malformed tail; preserve verbatim.
          if (!rebuilt.empty()) rebuilt.push_back(',');
          rebuilt.append(inner.substr(key_start));
          break;
        }
        size_t key_end = p;
        while (key_end > key_start &&
               (inner[key_end - 1] == ' ' || inner[key_end - 1] == '\t')) {
          --key_end;
        }
        std::string_view key = inner.substr(key_start, key_end - key_start);
        ++p;  // skip '='
        while (p < inner.size() && (inner[p] == ' ' || inner[p] == '\t')) ++p;
        size_t val_end = p;
        if (p < inner.size() && inner[p] == '"') {
          ++p;
          bool esc = false;
          while (p < inner.size()) {
            char c = inner[p++];
            if (esc) {
              esc = false;
            } else if (c == '\\') {
              esc = true;
            } else if (c == '"') {
              break;
            }
          }
          val_end = p;
        } else {
          while (p < inner.size() && inner[p] != ',') ++p;
          val_end = p;
        }
        if (key == "fsx_pool_slot") {
          if (!replaced) {
            if (!rebuilt.empty()) rebuilt.push_back(',');
            rebuilt += slot_kv;
            replaced = true;
          }
        } else {
          if (!rebuilt.empty()) rebuilt.push_back(',');
          rebuilt.append(inner.substr(key_start, val_end - key_start));
        }
      }
      if (!replaced) {
        if (!rebuilt.empty()) rebuilt.push_back(',');
        rebuilt += slot_kv;
      }
      return line.substr(0, brace_open + 1) + rebuilt +
             line.substr(brace_close);
    }
  }
  return line.substr(0, first_ws) + "{" + slot_kv + "}" +
         line.substr(first_ws);
}

std::string extract_header_family(std::string_view line, size_t prefix_len) {
  std::string_view rest = line.substr(prefix_len);
  while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
    rest.remove_prefix(1);
  }
  size_t sp = rest.find_first_of(" \t");
  return std::string(sp == std::string_view::npos ? rest : rest.substr(0, sp));
}

std::string extract_sample_metric_name(std::string_view line) {
  size_t end = line.find_first_of("{ \t");
  if (end == std::string_view::npos) return std::string(line);
  return std::string(line.substr(0, end));
}

}  // namespace

DaemonMonitor::DaemonMonitor(Config cfg)
    : cfg_(std::move(cfg)), pool_(cfg_.pool_cfg), guard_(cfg_.budget_cfg) {}

DaemonMonitor::~DaemonMonitor() { release_leader_lock(); }

bool DaemonMonitor::try_acquire_leader_lock(std::string *err_out) {
  if (lock_fd_ >= 0) return true;
  if (cfg_.lock_path.empty()) {
    if (err_out) *err_out = "empty lock_path";
    return false;
  }
  int fd = ::open(cfg_.lock_path.c_str(),
                  O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) {
    if (err_out) {
      *err_out = std::string("open lock failed: ") + std::strerror(errno);
    }
    return false;
  }
  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    int e = errno;
    ::close(fd);
    if (err_out) {
      *err_out = std::string("flock leader lock busy: ") + std::strerror(e);
    }
    return false;
  }
  lock_fd_ = fd;
  return true;
}

void DaemonMonitor::release_leader_lock() {
  if (lock_fd_ >= 0) {
    (void)::flock(lock_fd_, LOCK_UN);
    ::close(lock_fd_);
    lock_fd_ = -1;
  }
}

ResourceGuard::Decision DaemonMonitor::check_host_mount_admission(
    uint64_t observed_mem_bytes) const {
  size_t total_mounts = 0;
  for (const auto &slot : pool_.snapshot_slots()) {
    total_mounts += slot.active_mounts;
  }
  return guard_.admit_mount(total_mounts, observed_mem_bytes);
}

DaemonMonitor::ResizePlan DaemonMonitor::plan_resize() const {
  ResizePlan plan;
  auto slots = pool_.snapshot_slots();
  size_t total_mounts = 0;
  size_t running = 0;
  for (const auto &s : slots) {
    total_mounts += s.active_mounts;
    if (s.state == DaemonPool::SlotState::kRunning) running++;
  }
  const size_t soft = std::max<size_t>(1, cfg_.soft_mount_limit);
  size_t needed = (total_mounts + soft - 1) / soft;
  needed = std::max(needed, cfg_.min_slots);
  needed = std::min(needed, std::min(cfg_.max_slots, slots.size()));
  plan.desired_running = needed;

  if (running < needed) {
    size_t to_add = needed - running;
    for (const auto &s : slots) {
      if (to_add == 0) break;
      if (s.state == DaemonPool::SlotState::kStopped && !s.excluded) {
        plan.slots_to_start.push_back(s.slot_id);
        to_add--;
      }
    }
  } else if (running > needed) {
    size_t excess = running - needed;
    // Shrink highest-numbered idle running slots first.
    for (auto it = slots.rbegin(); it != slots.rend() && excess > 0; ++it) {
      if (it->state == DaemonPool::SlotState::kRunning &&
          it->active_mounts == 0) {
        plan.slots_to_shrink.push_back(it->slot_id);
        excess--;
      }
    }
  }
  return plan;
}

size_t DaemonMonitor::reap_idle_slots(
    const std::vector<size_t> &candidate_slots,
    std::function<bool(size_t)> freeze_hook,
    std::function<int(const DaemonPool::DaemonSlot &)> stop_hook) {
  size_t shrunk = 0;
  std::function<bool(const DaemonPool::DaemonSlot &)> wrapped;
  if (freeze_hook) {
    wrapped = [freeze_hook](const DaemonPool::DaemonSlot &slot) {
      return freeze_hook(slot.slot_id);
    };
  }
  for (size_t sid : candidate_slots) {
    auto cur = pool_.get_slot(sid);
    if (cur.active_mounts > 0) continue;
    int rc = pool_.try_shrink_slot(sid, wrapped, stop_hook);
    if (rc == 0) shrunk++;
  }
  return shrunk;
}

std::string DaemonMonitor::merge_prometheus_payloads(
    const std::vector<std::pair<std::string, std::string>> &slot_payloads) {
  // P74 (G71-P0-27): Group ALL `# HELP`, `# TYPE`, and sample lines by metric
  // family name so every family's header is immediately followed by ALL slots'
  // samples for that family (100% valid Prometheus text exposition format).
  struct FamilyBlock {
    std::string help_line;
    std::string type_line;
    std::vector<std::string> samples;
  };
  std::map<std::string, FamilyBlock> families;

  // Pass 1: Collect canonical `# HELP` and `# TYPE` declarations per family.
  for (const auto &kv : slot_payloads) {
    std::istringstream iss(kv.second);
    std::string line;
    while (std::getline(iss, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty()) continue;
      if (line.rfind("# HELP ", 0) == 0) {
        std::string fam = extract_header_family(line, 7);
        if (!fam.empty() && families[fam].help_line.empty()) {
          families[fam].help_line = line;
        }
      } else if (line.rfind("# TYPE ", 0) == 0) {
        std::string fam = extract_header_family(line, 7);
        if (!fam.empty() && families[fam].type_line.empty()) {
          families[fam].type_line = line;
        }
      }
    }
  }

  auto resolve_family = [&](const std::string &metric_name) -> std::string {
    if (families.count(metric_name) > 0) return metric_name;
    static constexpr std::string_view kSuffixes[] = {
        "_bucket", "_count", "_sum", "_created", "_info",
    };
    for (std::string_view sfx : kSuffixes) {
      if (metric_name.size() > sfx.size() &&
          metric_name.compare(metric_name.size() - sfx.size(), sfx.size(),
                              sfx) == 0) {
        std::string base = metric_name.substr(0, metric_name.size() - sfx.size());
        if (families.count(base) > 0) return base;
      }
    }
    return metric_name;
  };

  // Pass 2: Inject/replace `fsx_pool_slot` on each sample and bucket by family.
  for (const auto &kv : slot_payloads) {
    const std::string &slot_name = kv.first;
    std::istringstream iss(kv.second);
    std::string line;
    while (std::getline(iss, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty() || line[0] == '#') continue;
      std::string mname = extract_sample_metric_name(line);
      if (mname.empty()) continue;
      std::string fam = resolve_family(mname);
      families[fam].samples.push_back(inject_pool_slot_label(line, slot_name));
    }
  }

  std::string out;
  out.reserve(4096);
  for (const auto &kv : families) {
    const FamilyBlock &fb = kv.second;
    if (!fb.help_line.empty()) {
      out += fb.help_line;
      out.push_back('\n');
    }
    if (!fb.type_line.empty()) {
      out += fb.type_line;
      out.push_back('\n');
    }
    for (const auto &s : fb.samples) {
      out += s;
      out.push_back('\n');
    }
  }
  return out;
}

std::string DaemonMonitor::aggregate_prometheus_scrapes(
    SlotScraperFn scraper) const {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(cfg_.scrape_deadline_ms);
  std::vector<std::pair<std::string, std::string>> payloads;
  for (const auto &slot : pool_.snapshot_slots()) {
    if (slot.state != DaemonPool::SlotState::kRunning) continue;
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    std::string body;
    bool ok = false;
    if (scraper) {
      ok = scraper(slot, &body);
    } else if (!slot.uds_path.empty()) {
      int rem_ms = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      Admin::HttpUdsResponse resp;
      if (Admin::send_http_uds_request(slot.uds_path, "GET", "/metrics", "",
                                       "monitor-scrape", &resp,
                                       std::max(100, rem_ms)) == 0 &&
          resp.status == 200) {
        body = std::move(resp.body);
        ok = true;
      }
    }
    if (ok && !body.empty()) {
      payloads.emplace_back(slot.name, std::move(body));
    }
  }
  return merge_prometheus_payloads(payloads);
}

}  // namespace OssFileSystem

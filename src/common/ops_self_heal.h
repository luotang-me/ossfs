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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "common/persist_slot_table.h"
#include "fs/disk_cache.h"
#include "fs/mmap_node_table.h"
#include "fs/node_table_budget.h"

extern "C" {
extern char **environ;
}

namespace OssFileSystem {

// P19 (P2-5): Production Ops Self-Healing & Offline Diagnostics Suite:
//   1. NodeTableReclaimer: periodic hysteresis eviction sweep over NodeTableBudget.
//   2. LogCleaner: multi-dimensional log rotation (total bytes + max age +
//      minimum preserved files per severity level).
//   3. RestartEventCollector: parses kernel dmesg OOM / segfault / crash events.
//   4. PrefixMountOptionsCodec: compact CRC16-verified mount-option audit tag.
//   5. OfflineCacheInspector: offline validator & repair tool for DiskCache
//      framed dual-CRC pages, UnlinkIntentJournal WAL, and MmapPersistSlotTable.

class NodeTableReclaimer {
 public:
  using ReclaimFn =
      std::function<std::pair<uint64_t, uint64_t>(uint64_t target_nodes,
                                                  uint64_t target_bytes)>;

  struct Stats {
    uint64_t sweeps = 0;
    uint64_t skipped_interval = 0;
    uint64_t reclaimed_nodes = 0;
    uint64_t reclaimed_bytes = 0;
  };

  explicit NodeTableReclaimer(NodeTableBudget *budget = nullptr,
                              uint64_t min_interval_ms = 5000,
                              double high_pct = 0.85, double low_pct = 0.70)
      : budget_(budget ? budget : &NodeTableBudget::global()),
        min_interval_ms_(min_interval_ms),
        high_pct_(high_pct),
        low_pct_(low_pct) {}

  bool maybe_sweep(const ReclaimFn &reclaim_fn, uint64_t override_now_ms = 0) {
    if (!budget_ || !reclaim_fn) return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    uint64_t last = last_sweep_ms_.load(std::memory_order_acquire);
    if (last > 0 && now >= last && (now - last) < min_interval_ms_) {
      skipped_interval_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    auto snap = budget_->snapshot();
    uint64_t high_nodes = static_cast<uint64_t>(snap.max_nodes * high_pct_);
    uint64_t high_bytes = static_cast<uint64_t>(snap.max_bytes * high_pct_);
    if (snap.active_nodes <= high_nodes && snap.active_bytes <= high_bytes) {
      return false;
    }
    uint64_t low_nodes = static_cast<uint64_t>(snap.max_nodes * low_pct_);
    uint64_t low_bytes = static_cast<uint64_t>(snap.max_bytes * low_pct_);
    uint64_t target_nodes =
        (snap.active_nodes > low_nodes) ? (snap.active_nodes - low_nodes) : 0;
    uint64_t target_bytes =
        (snap.active_bytes > low_bytes) ? (snap.active_bytes - low_bytes) : 0;

    last_sweep_ms_.store(now, std::memory_order_release);
    sweeps_.fetch_add(1, std::memory_order_relaxed);
    auto [rn, rb] = reclaim_fn(target_nodes, target_bytes);
    reclaimed_nodes_.fetch_add(rn, std::memory_order_relaxed);
    reclaimed_bytes_.fetch_add(rb, std::memory_order_relaxed);
    return (rn > 0 || rb > 0);
  }

  Stats stats() const {
    return Stats{sweeps_.load(std::memory_order_relaxed),
                 skipped_interval_.load(std::memory_order_relaxed),
                 reclaimed_nodes_.load(std::memory_order_relaxed),
                 reclaimed_bytes_.load(std::memory_order_relaxed)};
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  NodeTableBudget *budget_;
  uint64_t min_interval_ms_;
  double high_pct_;
  double low_pct_;
  std::atomic<uint64_t> last_sweep_ms_{0};
  std::atomic<uint64_t> sweeps_{0};
  std::atomic<uint64_t> skipped_interval_{0};
  std::atomic<uint64_t> reclaimed_nodes_{0};
  std::atomic<uint64_t> reclaimed_bytes_{0};
};

class LogCleaner {
 public:
  struct Policy {
    uint64_t max_total_bytes = 512ULL * 1024 * 1024;
    uint64_t max_age_sec = 72ULL * 3600;
    size_t min_files_per_severity = 2;
    // P39-5: Inode quota cap on total log files (0 = unlimited) and optional
    // severity-flood prioritization (prune DEBUG/INFO before WARN/ERROR/FATAL).
    size_t max_file_count = 0;
    bool prefer_prune_low_severity = true;
  };

  struct Report {
    size_t files_scanned = 0;
    size_t files_deleted = 0;
    size_t preserved_by_min_keep = 0;
    uint64_t bytes_freed = 0;
  };

  static std::string classify_severity(std::string_view fname) {
    if (fname.find("FATAL") != std::string_view::npos) return "FATAL";
    if (fname.find("ERROR") != std::string_view::npos) return "ERROR";
    if (fname.find("WARN") != std::string_view::npos) return "WARN";
    if (fname.find("INFO") != std::string_view::npos) return "INFO";
    if (fname.find("DEBUG") != std::string_view::npos) return "DEBUG";
    return "OTHER";
  }

  static int severity_prune_priority(const std::string &sev) {
    // Lower number => pruned earlier under byte/inode pressure.
    if (sev == "DEBUG") return 0;
    if (sev == "OTHER") return 1;
    if (sev == "INFO") return 2;
    if (sev == "WARN") return 3;
    if (sev == "ERROR") return 4;
    if (sev == "FATAL") return 5;
    return 1;
  }

  static Report clean_directory(const std::string &dir_path,
                                const Policy &policy,
                                time_t override_now_sec = 0) {
    Report rep;
    DIR *dp = ::opendir(dir_path.c_str());
    if (!dp) return rep;
    const time_t now = (override_now_sec > 0) ? override_now_sec : ::time(nullptr);

    struct FileEntry {
      std::string full_path;
      std::string severity;
      uint64_t size = 0;
      time_t mtime = 0;
      bool deleted = false;
    };
    std::vector<FileEntry> files;
    uint64_t total_bytes = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
      if (de->d_name[0] == '.') continue;
      std::string name(de->d_name);
      if (name.find(".log") == std::string::npos) continue;
      std::string full = dir_path + "/" + name;
      struct stat st {};
      if (::lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
      files.push_back(FileEntry{full, classify_severity(name),
                                static_cast<uint64_t>(st.st_size),
                                st.st_mtim.tv_sec, false});
      total_bytes += static_cast<uint64_t>(st.st_size);
    }
    ::closedir(dp);
    rep.files_scanned = files.size();
    if (files.empty()) return rep;

    // Count files per severity so we never drop below min_files_per_severity.
    std::map<std::string, size_t> sev_counts;
    for (const auto &f : files) sev_counts[f.severity]++;
    size_t remaining_files = files.size();

    // Sort oldest-first by mtime (tie-break by path for determinism).
    std::sort(files.begin(), files.end(), [](const FileEntry &a,
                                             const FileEntry &b) {
      if (a.mtime != b.mtime) return a.mtime < b.mtime;
      return a.full_path < b.full_path;
    });

    auto try_delete = [&](FileEntry &f) {
      if (f.deleted) return;
      if (sev_counts[f.severity] <= policy.min_files_per_severity) {
        rep.preserved_by_min_keep++;
        return;
      }
      if (::unlink(f.full_path.c_str()) == 0) {
        f.deleted = true;
        sev_counts[f.severity]--;
        if (remaining_files > 0) remaining_files--;
        total_bytes = (total_bytes >= f.size) ? (total_bytes - f.size) : 0;
        rep.files_deleted++;
        rep.bytes_freed += f.size;
      }
    };

    // Pass 1: age-based retention cleanup.
    if (policy.max_age_sec > 0) {
      for (auto &f : files) {
        if (now > f.mtime &&
            static_cast<uint64_t>(now - f.mtime) > policy.max_age_sec) {
          try_delete(f);
        }
      }
    }
    // P39-5: For quota passes (bytes & file count), order low-severity flood
    // files (DEBUG/INFO) before critical WARN/ERROR/FATAL logs when enabled.
    if (policy.prefer_prune_low_severity) {
      std::stable_sort(files.begin(), files.end(),
                       [](const FileEntry &a, const FileEntry &b) {
                         int pa = severity_prune_priority(a.severity);
                         int pb = severity_prune_priority(b.severity);
                         if (pa != pb) return pa < pb;
                         if (a.mtime != b.mtime) return a.mtime < b.mtime;
                         return a.full_path < b.full_path;
                       });
    }
    // Pass 2: total-bytes cap cleanup.
    if (policy.max_total_bytes > 0 && total_bytes > policy.max_total_bytes) {
      for (auto &f : files) {
        if (total_bytes <= policy.max_total_bytes) break;
        try_delete(f);
      }
    }
    // Pass 3 (P39-5): total file-count (inode) cap cleanup.
    if (policy.max_file_count > 0 && remaining_files > policy.max_file_count) {
      for (auto &f : files) {
        if (remaining_files <= policy.max_file_count) break;
        try_delete(f);
      }
    }
    return rep;
  }
};

class RestartEventCollector {
 public:
  struct Event {
    std::string kind;  // "oom_kill" / "segfault" / "signal" / "clean"
    int64_t pid = 0;
    std::string raw_line;
  };

  static std::vector<Event> parse_dmesg(std::string_view dmesg_text,
                                        std::string_view proc_name = "ossfs2") {
    std::vector<Event> out;
    size_t pos = 0;
    while (pos < dmesg_text.size()) {
      size_t nl = dmesg_text.find('\n', pos);
      std::string_view line = (nl == std::string_view::npos)
                                  ? dmesg_text.substr(pos)
                                  : dmesg_text.substr(pos, nl - pos);
      pos = (nl == std::string_view::npos) ? dmesg_text.size() : (nl + 1);
      if (!proc_name.empty() && line.find(proc_name) == std::string_view::npos) {
        continue;
      }
      if (line.find("Killed process") != std::string_view::npos ||
          line.find("oom-kill") != std::string_view::npos ||
          line.find("Out of memory") != std::string_view::npos) {
        Event ev;
        ev.kind = "oom_kill";
        ev.pid = extract_pid_after(line, "Killed process ");
        if (ev.pid == 0) ev.pid = extract_pid_after(line, "pid=");
        ev.raw_line.assign(line.data(), line.size());
        out.push_back(std::move(ev));
      } else if (line.find("segfault at") != std::string_view::npos) {
        Event ev;
        ev.kind = "segfault";
        ev.pid = extract_pid_bracket(line);
        ev.raw_line.assign(line.data(), line.size());
        out.push_back(std::move(ev));
      }
    }
    return out;
  }

  static std::string format_events_json(const std::vector<Event> &events) {
    std::ostringstream oss;
    oss << "{\"events\":[";
    for (size_t i = 0; i < events.size(); ++i) {
      if (i > 0) oss << ',';
      oss << "{\"kind\":\"" << events[i].kind << "\",\"pid\":" << events[i].pid
          << "}";
    }
    oss << "],\"count\":" << events.size() << "}";
    return oss.str();
  }

 private:
  static int64_t extract_pid_after(std::string_view s, std::string_view key) {
    size_t p = s.find(key);
    if (p == std::string_view::npos) return 0;
    p += key.size();
    int64_t v = 0;
    while (p < s.size() && s[p] >= '0' && s[p] <= '9') {
      v = v * 10 + (s[p] - '0');
      ++p;
    }
    return v;
  }
  static int64_t extract_pid_bracket(std::string_view s) {
    size_t l = s.find('[');
    while (l != std::string_view::npos) {
      size_t r = s.find(']', l + 1);
      if (r == std::string_view::npos) break;
      // Match "[12345]" without decimal point (skip dmesg timestamp "[ 12.34]")
      std::string_view inner = s.substr(l + 1, r - l - 1);
      bool all_digits = !inner.empty();
      for (char c : inner) {
        if (c < '0' || c > '9') {
          all_digits = false;
          break;
        }
      }
      if (all_digits) {
        int64_t v = 0;
        for (char c : inner) v = v * 10 + (c - '0');
        return v;
      }
      l = s.find('[', r + 1);
    }
    return 0;
  }
};

// Compact mount-options audit tag encoder/decoder with CRC16-CCITT suffix
// (`k1=v1;k2=v2~XXXX`) for embedding in User-Agent, log prefixes, and metrics.
class PrefixMountOptionsCodec {
 public:
  static uint16_t crc16_ccitt(std::string_view s) {
    uint16_t crc = 0xFFFFu;
    for (unsigned char c : s) {
      crc ^= static_cast<uint16_t>(c) << 8;
      for (int i = 0; i < 8; ++i) {
        crc = (crc & 0x8000u) ? static_cast<uint16_t>((crc << 1) ^ 0x1021u)
                              : static_cast<uint16_t>(crc << 1);
      }
    }
    return crc;
  }

  static std::string encode(const std::map<std::string, std::string> &opts) {
    std::string body;
    for (const auto &[k, v] : opts) {
      if (k.empty()) continue;
      if (!body.empty()) body.push_back(';');
      body += k;
      body.push_back('=');
      body += v;
    }
    uint16_t crc = crc16_ccitt(body);
    char tail[8];
    std::snprintf(tail, sizeof(tail), "~%04x", static_cast<unsigned>(crc));
    body.append(tail);
    return body;
  }

  static constexpr size_t kMaxEncodedTagBytes = 512;
  static constexpr size_t kMaxKvPairs = 64;

  static bool persist_to_file(const std::string &path,
                              const std::string &encoded_tag) {
    if (path.empty() || encoded_tag.size() > kMaxEncodedTagBytes) return false;
    std::string tmp = path + ".tmp." + std::to_string(::getpid());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (fd < 0) return false;
    std::string line = encoded_tag + "\n";
    ssize_t wn = ::write(fd, line.data(), line.size());
    bool ok = (wn == static_cast<ssize_t>(line.size()));
    (void)::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
      (void)::unlink(tmp.c_str());
      return false;
    }
    return true;
  }

  static bool decode(std::string_view tag,
                     std::map<std::string, std::string> *out) {
    if (!out) return false;
    out->clear();
    if (tag.size() > kMaxEncodedTagBytes) return false;
    for (unsigned char c : tag) {
      if (c < 0x20 || c >= 0x7F) return false;
    }
    size_t tilde = tag.rfind('~');
    if (tilde == std::string_view::npos || tag.size() - tilde != 5) {
      return false;
    }
    std::string_view body = tag.substr(0, tilde);
    std::string_view hex = tag.substr(tilde + 1);
    uint16_t parsed_crc = 0;
    for (char c : hex) {
      uint16_t nib = 0;
      if (c >= '0' && c <= '9') nib = static_cast<uint16_t>(c - '0');
      else if (c >= 'a' && c <= 'f') nib = static_cast<uint16_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') nib = static_cast<uint16_t>(c - 'A' + 10);
      else return false;
      parsed_crc = static_cast<uint16_t>((parsed_crc << 4) | nib);
    }
    if (crc16_ccitt(body) != parsed_crc) return false;
    size_t pos = 0;
    size_t kv_count = 0;
    while (pos < body.size()) {
      if (++kv_count > kMaxKvPairs) return false;
      size_t sep = body.find(';', pos);
      std::string_view item = (sep == std::string_view::npos)
                                  ? body.substr(pos)
                                  : body.substr(pos, sep - pos);
      pos = (sep == std::string_view::npos) ? body.size() : (sep + 1);
      size_t eq = item.find('=');
      if (eq == std::string_view::npos || eq == 0) return false;
      (*out)[std::string(item.substr(0, eq))] = std::string(item.substr(eq + 1));
    }
    return true;
  }
};

// Offline cache/WAL/slot-table validator & repair engine (`ossfs2 cache-check`).
// P22 (P2-4): Supports inspect, verify, repair, seal, and abandon modes on
// both individual cache/sidecar/WAL/slot files and cache directories.
class OfflineCacheInspector {
 public:
  enum class Mode : uint8_t {
    kInspect = 0,
    kVerify = 1,
    kRepair = 2,
    kSeal = 3,
    kAbandon = 4,
    kExport = 5,
  };

  // P29 (NEW-P0-16): Dual-key safety & reconciliation options for cache-check.
  struct RunOptions {
    bool offline = false;
    bool authorize_abandon = false;
    std::string export_path;
    std::string expected_etag;
    uint64_t expected_crc64 = 0;
    bool has_expected_crc64 = false;
  };

  struct Report {
    std::string kind;  // "framed_disk_cache" / "disk_cache_crc_sidecar" / "unlink_wal" / "slot_table" / "cache_dir" / "unknown"
    std::string mode = "inspect";
    bool ok = false;
    bool sealed = false;
    bool abandoned = false;
    uint64_t total_records = 0;
    uint64_t valid_records = 0;
    uint64_t corrupt_records = 0;
    uint64_t repaired_bytes = 0;
    std::string detail;
  };

  static const char *mode_name(Mode m) {
    switch (m) {
      case Mode::kInspect:
        return "inspect";
      case Mode::kVerify:
        return "verify";
      case Mode::kRepair:
        return "repair";
      case Mode::kSeal:
        return "seal";
      case Mode::kAbandon:
        return "abandon";
      case Mode::kExport:
        return "export";
    }
    return "inspect";
  }

  static bool parse_mode(std::string_view s, Mode *out) {
    if (!out) return false;
    if (s == "inspect") {
      *out = Mode::kInspect;
      return true;
    }
    if (s == "verify") {
      *out = Mode::kVerify;
      return true;
    }
    if (s == "repair") {
      *out = Mode::kRepair;
      return true;
    }
    if (s == "seal") {
      *out = Mode::kSeal;
      return true;
    }
    if (s == "abandon") {
      *out = Mode::kAbandon;
      return true;
    }
    if (s == "export") {
      *out = Mode::kExport;
      return true;
    }
    return false;
  }

  // P29 (NEW-P0-16): Detect whether a live ossfs2 daemon holds an exclusive
  // flock on the cache directory or companion lockfile before destructive ops.
  static bool is_locked_by_live_daemon(const std::string &path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return false;
    std::vector<std::string> candidates;
    if (S_ISDIR(st.st_mode)) {
      candidates.push_back(path + "/.ossfs2.lock");
      candidates.push_back(path + "/.cache.lock");
      candidates.push_back(path + "/lock");
    } else {
      candidates.push_back(path);
      candidates.push_back(path + ".lock");
      size_t sl = path.rfind('/');
      if (sl != std::string::npos && sl > 0) {
        std::string parent = path.substr(0, sl);
        candidates.push_back(parent + "/.ossfs2.lock");
        candidates.push_back(parent + "/.cache.lock");
        candidates.push_back(parent + "/lock");
      }
    }
    for (const auto &c : candidates) {
      int fd = ::open(c.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      if (fd < 0) continue;
      bool locked = (::flock(fd, LOCK_EX | LOCK_NB) != 0 &&
                     (errno == EWOULDBLOCK || errno == EAGAIN));
      if (!locked) {
        (void)::flock(fd, LOCK_UN);
      }
      ::close(fd);
      if (locked) return true;
    }
    return false;
  }

  static Report run_mode(const std::string &path, Mode mode) {
    RunOptions default_opts;
    return run_mode(path, mode, default_opts);
  }

  static Report run_mode(const std::string &path, Mode mode,
                         const RunOptions &opts) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) {
      Report rep;
      rep.kind = "missing";
      rep.mode = mode_name(mode);
      rep.detail = "cannot stat path: " + path;
      return rep;
    }
    // P29 (NEW-P0-16): Dual-key confirmation + live-mount flock guard before
    // any destructive abandon/repair/seal action!
    if (mode == Mode::kAbandon) {
      if (!opts.offline || !opts.authorize_abandon) {
        Report rep;
        rep.kind = S_ISDIR(st.st_mode) ? "cache_dir" : "abandoned_file";
        rep.mode = "abandon";
        rep.ok = false;
        rep.detail =
            "abandon refused: requires both --offline and --authorize-abandon";
        return rep;
      }
      if (is_locked_by_live_daemon(path)) {
        Report rep;
        rep.kind = S_ISDIR(st.st_mode) ? "cache_dir" : "abandoned_file";
        rep.mode = "abandon";
        rep.ok = false;
        rep.detail = "abandon refused: live daemon holds cache flock";
        return rep;
      }
    } else if ((mode == Mode::kRepair || mode == Mode::kSeal) &&
               is_locked_by_live_daemon(path)) {
      Report rep;
      rep.kind = S_ISDIR(st.st_mode) ? "cache_dir" : "cache_file";
      rep.mode = mode_name(mode);
      rep.ok = false;
      rep.detail = std::string(mode_name(mode)) +
                   " refused: live daemon holds cache flock";
      return rep;
    }
    if (S_ISDIR(st.st_mode)) {
      return run_directory_mode(path, mode, opts);
    }
    if (mode == Mode::kExport) {
      return export_verified_framed_pages(path, opts.export_path);
    }
    if (mode == Mode::kAbandon) {
      Report rep;
      rep.kind = "abandoned_file";
      rep.mode = "abandon";
      rep.repaired_bytes = static_cast<uint64_t>(std::max<off_t>(0, st.st_size));
      if (::unlink(path.c_str()) == 0) {
        rep.ok = true;
        rep.abandoned = true;
        rep.detail = "abandoned and removed " + path;
      } else {
        rep.detail = "failed to unlink " + path;
      }
      return rep;
    }
    Report rep = inspect_file(path, mode == Mode::kRepair);
    rep.mode = mode_name(mode);
    if (rep.ok &&
        (!opts.expected_etag.empty() || opts.has_expected_crc64) &&
        (mode == Mode::kVerify || mode == Mode::kSeal)) {
      if (!verify_remote_reconcile(path, opts, &rep)) {
        return rep;
      }
    }
    if (mode == Mode::kSeal) {
      if (!rep.ok) {
        rep.detail += " (seal refused: corrupt records present)";
        return rep;
      }
      const std::string seal_path = path + ".sealed";
      std::string body = "OSSFS2_SEALED\npath=" + path +
                         "\nkind=" + rep.kind +
                         "\nvalid_records=" + std::to_string(rep.valid_records) +
                         "\n";
      if (!opts.expected_etag.empty()) {
        body += "reconciled_etag=" + opts.expected_etag + "\n";
      }
      if (opts.has_expected_crc64) {
        body += "reconciled_crc64=" + std::to_string(opts.expected_crc64) +
                "\n";
      }
      uint32_t crc = DiskCachePageCrcVerifier::crc32c(body.data(), body.size());
      body += "crc32c=" + std::to_string(crc) + "\n";
      std::ofstream ofs(seal_path, std::ios::binary | std::ios::trunc);
      if (ofs.is_open()) {
        ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
        ofs.close();
        rep.sealed = true;
        rep.detail += (rep.detail.empty() ? "" : "; ") +
                      std::string("sealed:") + seal_path;
      } else {
        rep.ok = false;
        rep.detail += " (failed to write seal marker)";
      }
    }
    return rep;
  }

  // P34-7: Standard 64-bit CRC64-ECMA (reflected polynomial 0xC96C5795D7870F42)
  // matching S3/OSS x-oss-hash-crc64ecma for true 64-bit remote reconciliation.
  static uint64_t crc64_ecma(const void *data, size_t len, uint64_t crc = 0) {
    static const std::array<uint64_t, 256> kTbl = []() {
      std::array<uint64_t, 256> t{};
      constexpr uint64_t kPoly = 0xC96C5795D7870F42ULL;
      for (uint64_t i = 0; i < 256; ++i) {
        uint64_t c = i;
        for (int j = 0; j < 8; ++j) {
          c = (c & 1ULL) ? ((c >> 1) ^ kPoly) : (c >> 1);
        }
        t[static_cast<size_t>(i)] = c;
      }
      return t;
    }();
    const auto *p = static_cast<const uint8_t *>(data);
    crc = ~crc;
    for (size_t i = 0; i < len; ++i) {
      crc = kTbl[static_cast<size_t>((crc ^ p[i]) & 0xFFu)] ^ (crc >> 8);
    }
    return ~crc;
  }

  static Report inspect_file(const std::string &path, bool repair = false) {
    Report rep;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
      rep.kind = "missing";
      rep.detail = "cannot open file: " + path;
      return rep;
    }
    std::string bytes((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
    ifs.close();
    if (bytes.size() >= 8 && std::memcmp(bytes.data(), "OSSFSPS1", 8) == 0) {
      return inspect_slot_table(bytes);
    }
    if (bytes.size() >= 8) {
      uint64_t magic64 = 0;
      std::memcpy(&magic64, bytes.data(), 8);
      if (magic64 == MmapNodeTable::kMagic ||
          std::memcmp(bytes.data(), "OSNDTBL1", 8) == 0) {
        return inspect_mmap_nodetable(bytes);
      }
    }
    if (bytes.size() >= 4) {
      uint32_t magic32 = 0;
      std::memcpy(&magic32, bytes.data(), 4);
      if (magic32 == MmapNodeTable::JournalRecord::kWalMagic ||
          std::memcmp(bytes.data(), "NJWL", 4) == 0) {
        return inspect_nodetable_wal(bytes);
      }
    }
    if (bytes.size() >= 4) {
      uint32_t magic = 0;
      std::memcpy(&magic, bytes.data(), 4);
      if (magic == DiskCachePageHeader::kMagic) {
        const bool is_sidecar =
            path.size() >= 9 &&
            path.compare(path.size() - 9, 9, ".odcp_crc") == 0;
        if (is_sidecar) {
          return inspect_crc_sidecar(path, bytes, repair);
        }
        return inspect_framed_pages(path, bytes, repair);
      }
    }
    if (bytes.rfind("PREPARE ", 0) == 0 || bytes.rfind("COMMIT ", 0) == 0 ||
        bytes.empty()) {
      return inspect_unlink_wal(bytes);
    }
    // P29 (NEW-P0-16): Recognize CloudDrive upload journal metadata files
    // (`cd_journal` JSON records).
    if (!bytes.empty() && bytes.front() == '{' &&
        (bytes.find("\"entry_id\"") != std::string::npos ||
         bytes.find("\"content_sha256\"") != std::string::npos ||
         path.find("journal") != std::string::npos)) {
      return inspect_cd_journal(bytes);
    }
    rep.kind = "unknown";
    rep.detail = "unrecognized cache/journal file magic";
    return rep;
  }

  static std::string format_report_json(const Report &r) {
    std::ostringstream oss;
    oss << "{\"kind\":\"" << r.kind << "\",\"mode\":\"" << r.mode
        << "\",\"ok\":" << (r.ok ? "true" : "false")
        << ",\"sealed\":" << (r.sealed ? "true" : "false")
        << ",\"abandoned\":" << (r.abandoned ? "true" : "false")
        << ",\"total_records\":" << r.total_records
        << ",\"valid_records\":" << r.valid_records
        << ",\"corrupt_records\":" << r.corrupt_records
        << ",\"repaired_bytes\":" << r.repaired_bytes
        << ",\"detail\":\"" << r.detail << "\"}";
    return oss.str();
  }

 private:
  static Report inspect_mmap_nodetable(const std::string &bytes) {
    Report rep;
    rep.kind = "mmap_nodetable";
    if (bytes.size() < MmapNodeTable::kDualHeaderBytes) {
      rep.corrupt_records = 1;
      rep.detail = "truncated OSNDTBL1 header";
      return rep;
    }
    // P37-24: Validate REAL MmapNodeTable::SuperHeader (little-endian kMagic,
    // offsets 0 & 4096, IEEE CRC32 via SuperHeader::compute_crc()), with
    // fallback for legacy ASCII headers.
    int valid_hdrs = 0;
    uint64_t best_seq = 0;
    uint64_t active_nodes = 0;
    for (size_t off : {size_t{0}, MmapNodeTable::kHeaderSlotBytes}) {
      if (bytes.size() < off + sizeof(MmapNodeTable::SuperHeader)) continue;
      MmapNodeTable::SuperHeader hdr{};
      std::memcpy(&hdr, bytes.data() + off, sizeof(hdr));
      if (hdr.magic != MmapNodeTable::kMagic) continue;
      rep.total_records++;
      if (hdr.version == MmapNodeTable::kVersion &&
          hdr.crc32 == hdr.compute_crc()) {
        valid_hdrs++;
        rep.valid_records++;
        if (hdr.seq >= best_seq) {
          best_seq = hdr.seq;
          active_nodes = hdr.active_nodes;
        }
      } else {
        rep.corrupt_records++;
      }
    }
    if (rep.total_records == 0) {
      for (size_t off : {size_t{0}, size_t{2048}}) {
        if (bytes.size() < off + 64) continue;
        if (std::memcmp(bytes.data() + off, "OSNDTBL1", 8) != 0) continue;
        uint32_t stored_crc = 0;
        std::memcpy(&stored_crc, bytes.data() + off + 60, 4);
        uint32_t calc = DiskCachePageCrcVerifier::crc32c(bytes.data() + off, 60);
        rep.total_records++;
        if (stored_crc == calc) {
          valid_hdrs++;
          rep.valid_records++;
        } else {
          rep.corrupt_records++;
        }
      }
    }
    rep.ok = (valid_hdrs >= 1);
    rep.detail = "valid_headers=" + std::to_string(valid_hdrs) +
                 " seq=" + std::to_string(best_seq) +
                 " active_nodes=" + std::to_string(active_nodes);
    return rep;
  }

  static Report inspect_nodetable_wal(const std::string &bytes) {
    Report rep;
    rep.kind = "nodetable_wal";
    // P37-24: Full sequential scan over EVERY JournalRecord frame in the WAL,
    // verifying kWalMagic, name_len bounds, and IEEE CRC32 (header + name).
    size_t pos = 0;
    while (pos < bytes.size()) {
      if (bytes.size() - pos < sizeof(MmapNodeTable::JournalRecord)) {
        rep.corrupt_records++;
        break;
      }
      MmapNodeTable::JournalRecord jr{};
      std::memcpy(&jr, bytes.data() + pos, sizeof(jr));
      if (jr.magic != MmapNodeTable::JournalRecord::kWalMagic) {
        rep.corrupt_records++;
        break;
      }
      const size_t rec_len = sizeof(jr) + static_cast<size_t>(jr.name_len);
      if (bytes.size() - pos < rec_len) {
        rep.corrupt_records++;
        break;
      }
      std::string_view name(bytes.data() + pos + sizeof(jr), jr.name_len);
      rep.total_records++;
      if (jr.crc32 == jr.compute_crc(name)) {
        rep.valid_records++;
      } else {
        rep.corrupt_records++;
      }
      pos += rec_len;
    }
    rep.ok = (rep.corrupt_records == 0 && rep.valid_records > 0);
    rep.detail = "nodetable_wal_records=" + std::to_string(rep.valid_records) +
                 " corrupt=" + std::to_string(rep.corrupt_records);
    return rep;
  }

  static bool is_valid_json_object_line(const std::string &line) {
    if (line.size() < 2 || line.front() != '{' || line.back() != '}') {
      return false;
    }
    int depth = 0;
    bool in_str = false;
    bool esc = false;
    bool saw_colon = false;
    bool saw_key = false;
    for (size_t i = 0; i < line.size(); ++i) {
      char c = line[i];
      if (in_str) {
        if (esc) {
          esc = false;
        } else if (c == '\\') {
          esc = true;
        } else if (c == '"') {
          in_str = false;
        }
        continue;
      }
      if (c == '"') {
        in_str = true;
        if (depth == 1 && !saw_colon) saw_key = true;
      } else if (c == '{' || c == '[') {
        ++depth;
      } else if (c == '}' || c == ']') {
        --depth;
        if (depth < 0) return false;
      } else if (c == ':' && depth == 1 && saw_key) {
        saw_colon = true;
      }
    }
    return !in_str && depth == 0 && saw_colon;
  }

  static Report inspect_cd_journal(const std::string &bytes) {
    Report rep;
    rep.kind = "cd_journal";
    std::istringstream iss(bytes);
    std::string line;
    while (std::getline(iss, line)) {
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
        line.pop_back();
      }
      if (line.empty()) continue;
      rep.total_records++;
      if (is_valid_json_object_line(line)) {
        rep.valid_records++;
      } else {
        rep.corrupt_records++;
      }
    }
    rep.ok = (rep.corrupt_records == 0 && rep.total_records > 0);
    rep.detail = "cd_journal records=" + std::to_string(rep.valid_records);
    return rep;
  }

  static Report export_verified_framed_pages(const std::string &src_path,
                                             const std::string &dst_path) {
    Report rep;
    rep.kind = "framed_disk_cache";
    rep.mode = "export";
    if (dst_path.empty()) {
      rep.detail = "export requires --export-to <output_path>";
      return rep;
    }
    std::ifstream ifs(src_path, std::ios::binary);
    if (!ifs.is_open()) {
      rep.detail = "cannot open source file: " + src_path;
      return rep;
    }
    std::string bytes((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
    // P34-7: Open export target with O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC (0600)
    // to prevent symlink clobber attacks, and unlink on any corrupt page.
    int out_fd = ::open(dst_path.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
    if (out_fd < 0) {
      rep.detail = "cannot safely create export target (O_EXCL|O_NOFOLLOW): " +
                   dst_path;
      return rep;
    }
    size_t off = 0;
    uint64_t exported = 0;
    bool write_failed = false;
    while (off < bytes.size()) {
      if (bytes.size() - off < sizeof(DiskCachePageHeader)) {
        rep.corrupt_records++;
        break;
      }
      DiskCachePageHeader hdr{};
      std::memcpy(&hdr, bytes.data() + off, sizeof(hdr));
      if (hdr.magic != DiskCachePageHeader::kMagic ||
          DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
              hdr.header_crc32c ||
          bytes.size() - off - sizeof(hdr) < hdr.data_len) {
        rep.corrupt_records++;
        break;
      }
      rep.total_records++;
      auto vr = DiskCachePageCrcVerifier::verify_page(
          hdr, hdr.page_idx, bytes.data() + off + sizeof(hdr), hdr.data_len);
      if (vr != DiskCachePageCrcVerifier::VerifyResult::kOk) {
        rep.corrupt_records++;
        break;
      }
      const char *p = bytes.data() + off + sizeof(hdr);
      size_t rem = hdr.data_len;
      while (rem > 0) {
        ssize_t w = ::write(out_fd, p, rem);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
          write_failed = true;
          break;
        }
        p += w;
        rem -= static_cast<size_t>(w);
      }
      if (write_failed) {
        rep.corrupt_records++;
        break;
      }
      exported += hdr.data_len;
      rep.valid_records++;
      off += sizeof(hdr) + hdr.data_len;
    }
    (void)::fdatasync(out_fd);
    ::close(out_fd);
    if (rep.corrupt_records > 0 || rep.valid_records == 0 || write_failed) {
      (void)::unlink(dst_path.c_str());
      rep.ok = false;
      rep.detail = "export aborted and unlinked partial target: " + dst_path;
      return rep;
    }
    rep.repaired_bytes = exported;
    rep.ok = true;
    rep.detail = "exported_bytes=" + std::to_string(exported) + " to " +
                 dst_path;
    return rep;
  }

  static bool verify_remote_reconcile(const std::string &path,
                                      const RunOptions &opts, Report *rep) {
    if (!opts.expected_etag.empty()) {
      std::ifstream ifs(path, std::ios::binary);
      if (!ifs.is_open()) {
        rep->ok = false;
        rep->detail += " (reconcile open failed)";
        return false;
      }
      std::string bytes((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
      if (bytes.find(opts.expected_etag) == std::string::npos &&
          rep->kind != "framed_disk_cache") {
        rep->ok = false;
        rep->detail +=
            " (remote ETag mismatch: expected " + opts.expected_etag + ")";
        return false;
      }
      rep->detail += "; etag_reconciled=" + opts.expected_etag;
    }
    if (opts.has_expected_crc64) {
      std::ifstream ifs(path, std::ios::binary);
      if (!ifs.is_open()) {
        rep->ok = false;
        return false;
      }
      std::string bytes((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
      // P34-7: Compute true 64-bit CRC64-ECMA over verified unframed payload
      // bytes for framed disk caches (or raw bytes for non-framed files).
      uint64_t calc = 0;
      if (rep->kind == "framed_disk_cache") {
        size_t off = 0;
        while (off + sizeof(DiskCachePageHeader) <= bytes.size()) {
          DiskCachePageHeader hdr{};
          std::memcpy(&hdr, bytes.data() + off, sizeof(hdr));
          if (hdr.magic != DiskCachePageHeader::kMagic ||
              bytes.size() - off - sizeof(hdr) < hdr.data_len) {
            break;
          }
          calc = crc64_ecma(bytes.data() + off + sizeof(hdr), hdr.data_len, calc);
          off += sizeof(hdr) + hdr.data_len;
        }
      } else {
        calc = crc64_ecma(bytes.data(), bytes.size(), 0);
      }
      if (calc != opts.expected_crc64) {
        rep->ok = false;
        rep->detail += " (remote crc64ecma mismatch: calc=" +
                       std::to_string(calc) + " expected=" +
                       std::to_string(opts.expected_crc64) + ")";
        return false;
      }
      rep->detail += "; crc64ecma_reconciled=" + std::to_string(calc);
    }
    return true;
  }

  static Report run_directory_mode(const std::string &dir_path, Mode mode,
                                   const RunOptions &opts) {
    Report agg;
    agg.kind = "cache_dir";
    agg.mode = mode_name(mode);
    if (mode == Mode::kAbandon && !opts.authorize_abandon) {
      agg.ok = false;
      agg.detail = "abandon refused: pass authorize_abandon=true";
      return agg;
    }
    std::vector<std::string> targets;
    std::vector<std::string> stack{dir_path};
    while (!stack.empty()) {
      std::string cur = std::move(stack.back());
      stack.pop_back();
      DIR *dp = ::opendir(cur.c_str());
      if (!dp) continue;
      struct dirent *de = nullptr;
      while ((de = ::readdir(dp)) != nullptr) {
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' ||
             (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
          continue;
        }
        std::string full = cur + "/" + std::string(de->d_name);
        struct stat st {};
        if (::lstat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
          stack.push_back(full);
        } else if (S_ISREG(st.st_mode)) {
          std::string_view n(de->d_name);
          if (n == ".cache_sealed" || n == ".cache_abandoned") continue;
          if ((n.size() >= 9 && n.substr(n.size() - 9) == ".odcp_crc") ||
              (n.size() >= 4 && n.substr(n.size() - 4) == ".wal") ||
              (n.size() >= 5 && n.substr(n.size() - 5) == ".slot") ||
              (n.size() >= 8 && n.substr(n.size() - 8) == ".journal") ||
              (n.size() >= 4 && n.substr(n.size() - 4) == ".bin")) {
            targets.push_back(full);
          }
        }
      }
      ::closedir(dp);
    }
    std::sort(targets.begin(), targets.end());
    size_t files_checked = 0;
    size_t files_abandoned = 0;
    for (const auto &f : targets) {
      if (mode == Mode::kAbandon) {
        struct stat fst {};
        if (::stat(f.c_str(), &fst) == 0 && ::unlink(f.c_str()) == 0) {
          agg.repaired_bytes +=
              static_cast<uint64_t>(std::max<off_t>(0, fst.st_size));
          files_abandoned++;
        }
        continue;
      }
      Report sub = inspect_file(f, mode == Mode::kRepair);
      if (sub.ok && (opts.has_expected_crc64 || !opts.expected_etag.empty())) {
        (void)verify_remote_reconcile(f, opts, &sub);
        if (!sub.ok) sub.corrupt_records++;
      }
      files_checked++;
      agg.total_records += sub.total_records;
      agg.valid_records += sub.valid_records;
      agg.corrupt_records += sub.corrupt_records;
      agg.repaired_bytes += sub.repaired_bytes;
    }
    if (mode == Mode::kAbandon) {
      const std::string mark = dir_path + "/.cache_abandoned";
      std::ofstream ofs(mark, std::ios::binary | std::ios::trunc);
      if (ofs.is_open()) {
        ofs << "abandoned_files=" << files_abandoned << "\n";
      }
      agg.ok = true;
      agg.abandoned = true;
      agg.detail = "abandoned_files=" + std::to_string(files_abandoned);
      return agg;
    }
    agg.ok = (agg.corrupt_records == 0);
    agg.detail = "files_checked=" + std::to_string(files_checked);
    if (mode == Mode::kSeal) {
      if (!agg.ok) {
        agg.detail += " (seal refused: corrupt records present)";
        return agg;
      }
      const std::string mark = dir_path + "/.cache_sealed";
      std::string body = "OSSFS2_DIR_SEALED\nfiles_checked=" +
                         std::to_string(files_checked) + "\nvalid_records=" +
                         std::to_string(agg.valid_records) + "\n";
      uint32_t crc = DiskCachePageCrcVerifier::crc32c(body.data(), body.size());
      body += "crc32c=" + std::to_string(crc) + "\n";
      std::ofstream ofs(mark, std::ios::binary | std::ios::trunc);
      if (ofs.is_open()) {
        ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
        agg.sealed = true;
        agg.detail += "; sealed:" + mark;
      } else {
        agg.ok = false;
        agg.detail += " (failed to write dir seal marker)";
      }
    }
    return agg;
  }
  static Report inspect_framed_pages(const std::string &path,
                                     const std::string &bytes, bool repair) {
    Report rep;
    rep.kind = "framed_disk_cache";
    size_t off = 0;
    size_t last_good_off = 0;
    while (off < bytes.size()) {
      if (bytes.size() - off < sizeof(DiskCachePageHeader)) {
        rep.corrupt_records++;
        rep.detail = "truncated trailing page header";
        break;
      }
      DiskCachePageHeader hdr{};
      std::memcpy(&hdr, bytes.data() + off, sizeof(hdr));
      if (hdr.magic != DiskCachePageHeader::kMagic ||
          DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
              hdr.header_crc32c) {
        rep.corrupt_records++;
        rep.detail = "header CRC32C mismatch";
        break;
      }
      if (bytes.size() - off - sizeof(hdr) < hdr.data_len) {
        rep.corrupt_records++;
        rep.detail = "truncated page payload";
        break;
      }
      rep.total_records++;
      auto vr = DiskCachePageCrcVerifier::verify_page(
          hdr, hdr.page_idx, bytes.data() + off + sizeof(hdr), hdr.data_len);
      if (vr != DiskCachePageCrcVerifier::VerifyResult::kOk) {
        rep.corrupt_records++;
        rep.detail = "data CRC32C mismatch on page " + std::to_string(hdr.page_idx);
        break;
      }
      rep.valid_records++;
      off += sizeof(hdr) + hdr.data_len;
      last_good_off = off;
    }
    if (rep.corrupt_records > 0 && repair) {
      if (::truncate(path.c_str(), static_cast<off_t>(last_good_off)) == 0) {
        rep.repaired_bytes = bytes.size() - last_good_off;
        rep.detail += " (truncated to last valid offset)";
      }
    }
    rep.ok = (rep.corrupt_records == 0);
    return rep;
  }

  static Report inspect_crc_sidecar(const std::string &path,
                                    const std::string &bytes, bool repair) {
    Report rep;
    rep.kind = "disk_cache_crc_sidecar";
    size_t off = 0;
    size_t last_good_off = 0;
    while (off < bytes.size()) {
      if (bytes.size() - off < sizeof(DiskCachePageHeader)) {
        rep.corrupt_records++;
        rep.detail = "truncated trailing sidecar header";
        break;
      }
      DiskCachePageHeader hdr{};
      std::memcpy(&hdr, bytes.data() + off, sizeof(hdr));
      rep.total_records++;
      if (hdr.magic != DiskCachePageHeader::kMagic ||
          DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
              hdr.header_crc32c) {
        rep.corrupt_records++;
        rep.detail = "sidecar header CRC32C mismatch at offset " +
                     std::to_string(off);
        break;
      }
      rep.valid_records++;
      off += sizeof(hdr);
      last_good_off = off;
    }
    if (rep.corrupt_records > 0 && repair) {
      if (::truncate(path.c_str(), static_cast<off_t>(last_good_off)) == 0) {
        rep.repaired_bytes = bytes.size() - last_good_off;
        rep.detail += " (truncated to last valid record)";
      }
    }
    rep.ok = (rep.corrupt_records == 0);
    return rep;
  }

  static uint32_t compute_ieee_crc32(const uint8_t *data, size_t len) {
    static const std::array<uint32_t, 256> kTbl = []() {
      std::array<uint32_t, 256> t{};
      for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
          c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        t[i] = c;
      }
      return t;
    }();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
      crc = kTbl[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
  }

  static bool validate_slot_copy_crc(const uint8_t *copy_bytes,
                                     uint64_t *seq_out,
                                     uint32_t *flags_out) {
    uint64_t seq = 0;
    uint32_t flags = 0;
    uint16_t path_len = 0, etag_len = 0;
    uint32_t stored_crc = 0;
    std::memcpy(&seq, copy_bytes + 0, 8);
    std::memcpy(&flags, copy_bytes + 52, 4);
    std::memcpy(&path_len, copy_bytes + 56, 2);
    std::memcpy(&etag_len, copy_bytes + 58, 2);
    std::memcpy(&stored_crc, copy_bytes + 60, 4);
    if (seq_out) *seq_out = seq;
    if (flags_out) *flags_out = flags;
    if (seq == 0) return false;
    if (path_len >= 384 || etag_len >= 64) return false;
    uint8_t buf[MmapPersistSlotTable::kSlotCopyBytes];
    std::memcpy(buf, copy_bytes, sizeof(buf));
    std::memset(buf + 60, 0, sizeof(uint32_t));
    return compute_ieee_crc32(buf, sizeof(buf)) == stored_crc;
  }

 public:
  static Report inspect_slot_table(const std::string &bytes) {
    Report rep;
    rep.kind = "slot_table";
    if (bytes.size() < MmapPersistSlotTable::kHeaderBytes) {
      rep.corrupt_records = 1;
      rep.detail = "slot table smaller than 4KiB header";
      return rep;
    }
    uint32_t format_version = 0;
    uint32_t slot_stride = 0;
    uint64_t slot_count = 0;
    uint64_t watermark = 0;
    std::memcpy(&format_version, bytes.data() + 8, 4);
    std::memcpy(&slot_stride, bytes.data() + 12, 4);
    std::memcpy(&slot_count, bytes.data() + 16, 8);
    std::memcpy(&watermark, bytes.data() + 24, 8);
    if (std::memcmp(bytes.data(), "OSSFSPS1", 8) != 0 ||
        format_version == 0 ||
        slot_stride != MmapPersistSlotTable::kSlotPairBytes) {
      rep.corrupt_records = 1;
      rep.detail = "invalid slot table header magic/version/stride";
      return rep;
    }
    // P23 (P0-12): Overflow-safe slot_count validation (prevents size_t wrap
    // and heap buffer over-read on corrupt/crafted slot_count >= 2^54).
    const size_t max_possible_slots =
        (bytes.size() - MmapPersistSlotTable::kHeaderBytes) /
        MmapPersistSlotTable::kSlotPairBytes;
    if (slot_count > static_cast<uint64_t>(max_possible_slots)) {
      rep.corrupt_records = 1;
      rep.detail = "truncated or overflowing slot table payload";
      return rep;
    }
    rep.total_records = slot_count;
    uint64_t torn_copies = 0;
    for (uint64_t i = 0; i < slot_count; ++i) {
      const size_t pair_off =
          MmapPersistSlotTable::kHeaderBytes +
          static_cast<size_t>(i) * MmapPersistSlotTable::kSlotPairBytes;
      const auto *c0 =
          reinterpret_cast<const uint8_t *>(bytes.data() + pair_off);
      const auto *c1 = reinterpret_cast<const uint8_t *>(
          bytes.data() + pair_off + MmapPersistSlotTable::kSlotCopyBytes);
      uint64_t seq0 = 0, seq1 = 0;
      uint32_t flags0 = 0, flags1 = 0;
      bool ok0 = validate_slot_copy_crc(c0, &seq0, &flags0);
      bool ok1 = validate_slot_copy_crc(c1, &seq1, &flags1);
      if (seq0 > 0 && !ok0) ++torn_copies;
      if (seq1 > 0 && !ok1) ++torn_copies;
      if ((seq0 > 0 || seq1 > 0) && !ok0 && !ok1) {
        rep.corrupt_records++;
        continue;
      }
      if (ok0 && ok1) {
        uint32_t best_flags = (seq1 > seq0) ? flags1 : flags0;
        if ((best_flags & 1u) != 0) rep.valid_records++;
      } else if (ok0) {
        if ((flags0 & 1u) != 0) rep.valid_records++;
      } else if (ok1) {
        if ((flags1 & 1u) != 0) rep.valid_records++;
      }
    }
    rep.ok = (rep.corrupt_records == 0);
    rep.detail = "slot table header & CRC32 records verified (v=" +
                 std::to_string(format_version) +
                 ", watermark=" + std::to_string(watermark) +
                 ", torn_copies=" + std::to_string(torn_copies) + ")";
    return rep;
  }

  static Report inspect_unlink_wal(const std::string &bytes) {
    Report rep;
    rep.kind = "unlink_wal";
    std::istringstream iss(bytes);
    std::string line;
    std::map<std::string, bool> uncommitted;
    while (std::getline(iss, line)) {
      if (line.empty()) continue;
      rep.total_records++;
      if (line.rfind("PREPARE ", 0) == 0) {
        uncommitted[line.substr(8)] = true;
        rep.valid_records++;
      } else if (line.rfind("COMMIT ", 0) == 0) {
        uncommitted.erase(line.substr(7));
        rep.valid_records++;
      } else {
        rep.corrupt_records++;
      }
    }
    rep.ok = (rep.corrupt_records == 0);
    rep.detail =
        "uncommitted_intents=" + std::to_string(uncommitted.size());
    return rep;
  }

  // P25 (P2-6): Per-record diagnostic dumper for `ossfs2 cache-check --dump-records`.
  static std::string dump_records_json(const std::string &path,
                                       size_t max_records = 1024) {
    std::string bytes;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
      return "{\"ok\":false,\"error\":\"cannot open file\",\"records\":[]}";
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    bytes = ss.str();

    std::ostringstream out;
    out << "{\"path\":\"";
    for (char c : path) {
      if (c == '"' || c == '\\') out << '\\';
      out << c;
    }
    out << "\",\"records\":[";
    size_t emitted = 0;

    if (bytes.size() >= MmapPersistSlotTable::kHeaderBytes &&
        std::memcmp(bytes.data(), "OSSFSPS1", 8) == 0) {
      uint64_t slot_count = 0;
      std::memcpy(&slot_count, bytes.data() + 16, 8);
      const size_t max_slots =
          (bytes.size() - MmapPersistSlotTable::kHeaderBytes) /
          MmapPersistSlotTable::kSlotPairBytes;
      const size_t limit =
          static_cast<size_t>(std::min<uint64_t>(slot_count, max_slots));
      for (size_t i = 0; i < limit && emitted < max_records; ++i) {
        const size_t off = MmapPersistSlotTable::kHeaderBytes +
                           i * MmapPersistSlotTable::kSlotPairBytes;
        const auto *c0 = reinterpret_cast<const uint8_t *>(bytes.data() + off);
        const auto *c1 = reinterpret_cast<const uint8_t *>(
            bytes.data() + off + MmapPersistSlotTable::kSlotCopyBytes);
        uint64_t s0 = 0, s1 = 0;
        uint32_t f0 = 0, f1 = 0;
        bool ok0 = validate_slot_copy_crc(c0, &s0, &f0);
        bool ok1 = validate_slot_copy_crc(c1, &s1, &f1);
        const uint8_t *best = nullptr;
        uint64_t bseq = 0;
        uint32_t bflags = 0;
        if (ok0 && ok1) {
          best = (s1 > s0) ? c1 : c0;
          bseq = (s1 > s0) ? s1 : s0;
          bflags = (s1 > s0) ? f1 : f0;
        } else if (ok0) {
          best = c0;
          bseq = s0;
          bflags = f0;
        } else if (ok1) {
          best = c1;
          bseq = s1;
          bflags = f1;
        }
        if (!best || (bflags & 1u) == 0) continue;
        uint64_t nodeid = 0, size = 0;
        uint16_t plen = 0;
        std::memcpy(&nodeid, best + 8, 8);
        std::memcpy(&size, best + 24, 8);
        std::memcpy(&plen, best + 56, 2);
        std::string rec_path(reinterpret_cast<const char *>(best + 64), plen);
        if (emitted > 0) out << ',';
        out << "{\"slot\":" << i << ",\"seq\":" << bseq
            << ",\"nodeid\":" << nodeid << ",\"size\":" << size
            << ",\"path\":\"";
        for (char c : rec_path) {
          if (c == '"' || c == '\\') out << '\\';
          if (static_cast<unsigned char>(c) >= 0x20) out << c;
        }
        out << "\"}";
        ++emitted;
      }
      out << "],\"kind\":\"slot_table\",\"emitted\":" << emitted << ",\"ok\":true}";
      return out.str();
    }

    if (bytes.rfind("PREPARE ", 0) == 0 || bytes.rfind("COMMIT ", 0) == 0) {
      std::istringstream iss(bytes);
      std::string line;
      while (std::getline(iss, line) && emitted < max_records) {
        if (line.empty()) continue;
        if (emitted > 0) out << ',';
        out << "{\"line\":\"";
        for (char c : line) {
          if (c == '"' || c == '\\') out << '\\';
          if (static_cast<unsigned char>(c) >= 0x20) out << c;
        }
        out << "\"}";
        ++emitted;
      }
      out << "],\"kind\":\"unlink_wal\",\"emitted\":" << emitted << ",\"ok\":true}";
      return out.str();
    }

    // Dual-CRC32C framed DiskCache pages
    size_t pos = 0;
    while (pos + sizeof(DiskCachePageHeader) <= bytes.size() &&
           emitted < max_records) {
      DiskCachePageHeader hdr{};
      std::memcpy(&hdr, bytes.data() + pos, sizeof(hdr));
      if (hdr.magic != DiskCachePageHeader::kMagic) break;
      size_t rec_len = sizeof(hdr) + hdr.data_len;
      bool intact = (pos + rec_len <= bytes.size()) &&
                    (DiskCachePageCrcVerifier::verify_page(
                         hdr, hdr.page_idx, bytes.data() + pos + sizeof(hdr),
                         hdr.data_len) ==
                     DiskCachePageCrcVerifier::VerifyResult::kOk);
      if (emitted > 0) out << ',';
      out << "{\"offset\":" << pos << ",\"page_index\":" << hdr.page_idx
          << ",\"data_len\":" << hdr.data_len << ",\"valid\":"
          << (intact ? "true" : "false") << "}";
      ++emitted;
      if (pos + rec_len > bytes.size()) break;
      pos += rec_len;
    }
    out << "],\"kind\":\"disk_cache_pages\",\"emitted\":" << emitted
        << ",\"ok\":true}";
    return out.str();
  }
};

// P25 (P2-3): Deterministic FNV-1a phase offset in [0, interval_sec) so
// hundreds of co-located mounts never fire periodic reporting storms together.
inline uint64_t stable_report_phase_sec(std::string_view mount_id,
                                        uint64_t interval_sec) {
  if (interval_sec <= 1) return 0;
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : mount_id) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h % interval_sec;
}

// P25 (P2-5): Range-validated hot-reloadable configuration value helper.
template <typename T>
class RangeValidatedFlag {
 public:
  RangeValidatedFlag(std::string name, T initial, T min_v, T max_v)
      : name_(std::move(name)),
        val_(initial),
        min_v_(min_v),
        max_v_(max_v) {}

  bool set(T v, std::string *err_out = nullptr) {
    if (v < min_v_ || v > max_v_) {
      if (err_out) {
        *err_out = name_ + " out of range [" + std::to_string(min_v_) + ", " +
                   std::to_string(max_v_) + "]";
      }
      return false;
    }
    val_.store(v, std::memory_order_release);
    return true;
  }
  T get() const { return val_.load(std::memory_order_acquire); }
  T min_val() const { return min_v_; }
  T max_val() const { return max_v_; }
  const std::string &name() const { return name_; }

 private:
  std::string name_;
  std::atomic<T> val_;
  T min_v_;
  T max_v_;
};

// P25 (P2-5) + P34-8 (ByteFuse 1f53336c0): Unified PeriodicTaskScheduler with
// pre-allocated RAII TaskHandle, CancelAndWait(), and live UpdateInterval().
class PeriodicTaskScheduler {
 public:
  struct TaskState {
    std::string name;
    uint64_t interval_ms = 1000;
    uint64_t next_run_ms = 0;
    std::function<void()> fn;
    uint64_t runs = 0;
    bool cancelled = false;
    uint32_t running_count = 0;
    std::thread::id running_tid{};
    std::mutex state_mu;
    std::condition_variable state_cv;
  };

  class Handle {
   public:
    Handle() = default;
    Handle(std::shared_ptr<TaskState> st, bool auto_cancel)
        : st_(std::move(st)), auto_cancel_(auto_cancel) {}
    Handle(Handle &&o) noexcept
        : st_(std::move(o.st_)), auto_cancel_(o.auto_cancel_) {
      o.auto_cancel_ = false;
    }
    Handle &operator=(Handle &&o) noexcept {
      if (this != &o) {
        if (auto_cancel_) cancel_and_wait();
        st_ = std::move(o.st_);
        auto_cancel_ = o.auto_cancel_;
        o.auto_cancel_ = false;
      }
      return *this;
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    ~Handle() {
      if (auto_cancel_) cancel_and_wait();
    }

    void cancel() {
      if (!st_) return;
      std::lock_guard<std::mutex> lk(st_->state_mu);
      st_->cancelled = true;
    }

    void cancel_and_wait() {
      if (!st_) return;
      {
        std::unique_lock<std::mutex> lk(st_->state_mu);
        st_->cancelled = true;
        // P37-22: Prevent self-deadlock when a periodic callback cancels its
        // own Handle from inside the callback thread!
        if (!(st_->running_count > 0 &&
              st_->running_tid == std::this_thread::get_id())) {
          st_->state_cv.wait(lk, [&]() { return st_->running_count == 0; });
        }
      }
      st_.reset();
    }

    void update_interval(uint64_t new_interval_ms, uint64_t now_ms = 0) {
      if (!st_ || new_interval_ms == 0) return;
      std::lock_guard<std::mutex> lk(st_->state_mu);
      st_->interval_ms = new_interval_ms;
      if (now_ms > 0) {
        st_->next_run_ms = now_ms + new_interval_ms;
      }
    }

    bool valid() const { return st_ != nullptr; }

   private:
    std::shared_ptr<TaskState> st_;
    bool auto_cancel_ = false;
  };

  Handle add_scoped_task(std::string name, uint64_t interval_ms,
                         std::function<void()> fn, uint64_t phase_offset_ms = 0,
                         uint64_t start_now_ms = 0) {
    if (!fn || interval_ms == 0) return Handle{};
    // Pre-allocate handle state BEFORE publishing into `tasks_` (OOM-safe).
    auto st = std::make_shared<TaskState>();
    st->name = std::move(name);
    st->interval_ms = interval_ms;
    st->next_run_ms = start_now_ms + (phase_offset_ms % interval_ms);
    st->fn = std::move(fn);
    {
      std::lock_guard<std::mutex> lk(mu_);
      tasks_.push_back(st);
    }
    return Handle(std::move(st), /*auto_cancel=*/true);
  }

  Handle add_task(std::string name, uint64_t interval_ms,
                  std::function<void()> fn, uint64_t phase_offset_ms = 0,
                  uint64_t start_now_ms = 0) {
    if (!fn || interval_ms == 0) return Handle{};
    auto st = std::make_shared<TaskState>();
    st->name = std::move(name);
    st->interval_ms = interval_ms;
    st->next_run_ms = start_now_ms + (phase_offset_ms % interval_ms);
    st->fn = std::move(fn);
    {
      std::lock_guard<std::mutex> lk(mu_);
      tasks_.push_back(st);
    }
    return Handle(std::move(st), /*auto_cancel=*/false);
  }

  size_t tick(uint64_t now_ms) {
    std::vector<std::shared_ptr<TaskState>> snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      snap.reserve(tasks_.size());
      for (auto it = tasks_.begin(); it != tasks_.end();) {
        auto &st = *it;
        std::lock_guard<std::mutex> slk(st->state_mu);
        if (st->cancelled) {
          it = tasks_.erase(it);
          continue;
        }
        if (now_ms >= st->next_run_ms) {
          st->running_count++;
          st->runs++;
          st->next_run_ms = now_ms + st->interval_ms;
          snap.push_back(st);
        }
        ++it;
      }
    }
    for (auto &st : snap) {
      std::function<void()> fn_copy;
      bool run_it = false;
      {
        std::lock_guard<std::mutex> slk(st->state_mu);
        if (!st->cancelled && st->fn) {
          fn_copy = st->fn;
          st->running_tid = std::this_thread::get_id();
          run_it = true;
        }
      }
      if (run_it) fn_copy();
      {
        std::lock_guard<std::mutex> slk(st->state_mu);
        if (st->running_count > 0) st->running_count--;
        if (st->running_count == 0) {
          st->running_tid = std::thread::id{};
          st->state_cv.notify_all();
        }
      }
    }
    return snap.size();
  }

  size_t task_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto &st : tasks_) {
      std::lock_guard<std::mutex> slk(st->state_mu);
      if (!st->cancelled) ++n;
    }
    return n;
  }

 private:
  mutable std::mutex mu_;
  std::vector<std::shared_ptr<TaskState>> tasks_;
};

// P28 (P2-5, ByteFuse subprocess.rs): Safe subprocess execution helper using
// pipe2(O_CLOEXEC) + posix_spawn with POSIX_SPAWN_SETSIGMASK |
// POSIX_SPAWN_SETSIGDEF (so daemon signal masks / SIG_IGN never leak to child
// helpers) plus UTF-8-boundary-safe tail truncation that strips broken leading
// continuation bytes `(b & 0xc0) == 0x80`.
class SubprocessRunner {
 public:
  struct Result {
    int exit_code = -1;
    int spawn_errno = 0;
    bool timed_out = false;
    bool truncated = false;
    std::string output;
  };

  // Keeps at most `max_bytes` from the tail of `raw`, advancing past any split
  // UTF-8 continuation bytes so the returned slice is always valid UTF-8.
  static std::string utf8_safe_tail_truncate(std::string_view raw,
                                             size_t max_bytes,
                                             bool *truncated_out = nullptr) {
    if (truncated_out) *truncated_out = false;
    if (raw.size() <= max_bytes) {
      return std::string(raw);
    }
    if (truncated_out) *truncated_out = true;
    if (max_bytes == 0) return {};
    size_t start = raw.size() - max_bytes;
    while (start < raw.size() &&
           (static_cast<unsigned char>(raw[start]) & 0xC0u) == 0x80u) {
      ++start;
    }
    return std::string(raw.substr(start));
  }

  static Result run(const std::vector<std::string> &argv,
                    uint64_t timeout_ms = 5000,
                    size_t max_output_bytes = 65536) {
    Result res;
    if (argv.empty()) {
      res.spawn_errno = EINVAL;
      return res;
    }
    int pipefd[2] = {-1, -1};
    if (::pipe2(pipefd, O_CLOEXEC) != 0) {
      res.spawn_errno = errno;
      return res;
    }
    (void)::fcntl(pipefd[0], F_SETFL,
                  ::fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK);

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pipefd[0]);
    posix_spawn_file_actions_addclose(&fa, pipefd[1]);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    sigset_t empty_mask, default_sigs;
    sigemptyset(&empty_mask);
    sigfillset(&default_sigs);
    posix_spawnattr_setsigmask(&attr, &empty_mask);
    posix_spawnattr_setsigdefault(&attr, &default_sigs);
    posix_spawnattr_setflags(
        &attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);

    std::vector<char *> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto &a : argv) cargv.push_back(const_cast<char *>(a.c_str()));
    cargv.push_back(nullptr);

    pid_t pid = -1;
    int sret =
        ::posix_spawnp(&pid, cargv[0], &fa, &attr, cargv.data(), ::environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    ::close(pipefd[1]);
    if (sret != 0) {
      ::close(pipefd[0]);
      res.spawn_errno = sret;
      return res;
    }

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);
    std::string raw;
    const size_t raw_cap =
        (max_output_bytes > 0) ? (max_output_bytes * 2 + 4096) : 65536;
    char buf[4096];
    bool eof = false;
    while (!eof) {
      auto now = std::chrono::steady_clock::now();
      int wait_ms = 0;
      if (timeout_ms > 0) {
        if (now >= deadline) {
          res.timed_out = true;
          (void)::kill(pid, SIGKILL);
          break;
        }
        wait_ms = static_cast<int>(
            std::min<int64_t>(
                100, std::chrono::duration_cast<std::chrono::milliseconds>(
                         deadline - now)
                         .count()));
      } else {
        wait_ms = 100;
      }
      struct pollfd pfd {};
      pfd.fd = pipefd[0];
      pfd.events = POLLIN;
      int pr = ::poll(&pfd, 1, std::max(1, wait_ms));
      if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
        while (true) {
          ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
          if (n > 0) {
            raw.append(buf, static_cast<size_t>(n));
            if (raw.size() > raw_cap) {
              raw.erase(0, raw.size() - raw_cap);
              res.truncated = true;
            }
          } else if (n == 0) {
            eof = true;
            break;
          } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          } else if (errno == EINTR) {
            continue;
          } else {
            eof = true;
            break;
          }
        }
      }
    }
    ::close(pipefd[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) {
      res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
      res.exit_code = 128 + WTERMSIG(status);
    }
    bool tail_trunc = false;
    res.output = utf8_safe_tail_truncate(raw, max_output_bytes, &tail_trunc);
    if (tail_trunc) res.truncated = true;
    return res;
  }
};

}  // namespace OssFileSystem

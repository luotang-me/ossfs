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
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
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
#include "fs/node_table_budget.h"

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
    return "OTHER";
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
    // Pass 2: total-bytes cap cleanup (oldest first).
    if (policy.max_total_bytes > 0 && total_bytes > policy.max_total_bytes) {
      for (auto &f : files) {
        if (total_bytes <= policy.max_total_bytes) break;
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

  static bool decode(std::string_view tag,
                     std::map<std::string, std::string> *out) {
    if (!out) return false;
    out->clear();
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
    while (pos < body.size()) {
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
class OfflineCacheInspector {
 public:
  struct Report {
    std::string kind;  // "framed_disk_cache" / "unlink_wal" / "slot_table" / "unknown"
    bool ok = false;
    uint64_t total_records = 0;
    uint64_t valid_records = 0;
    uint64_t corrupt_records = 0;
    uint64_t repaired_bytes = 0;
    std::string detail;
  };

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
    if (bytes.size() >= 4) {
      uint32_t magic = 0;
      std::memcpy(&magic, bytes.data(), 4);
      if (magic == DiskCachePageHeader::kMagic) {
        return inspect_framed_pages(path, bytes, repair);
      }
    }
    if (bytes.rfind("PREPARE ", 0) == 0 || bytes.rfind("COMMIT ", 0) == 0 ||
        bytes.empty()) {
      return inspect_unlink_wal(bytes);
    }
    rep.kind = "unknown";
    rep.detail = "unrecognized cache/journal file magic";
    return rep;
  }

  static std::string format_report_json(const Report &r) {
    std::ostringstream oss;
    oss << "{\"kind\":\"" << r.kind << "\",\"ok\":" << (r.ok ? "true" : "false")
        << ",\"total_records\":" << r.total_records
        << ",\"valid_records\":" << r.valid_records
        << ",\"corrupt_records\":" << r.corrupt_records
        << ",\"repaired_bytes\":" << r.repaired_bytes
        << ",\"detail\":\"" << r.detail << "\"}";
    return oss.str();
  }

 private:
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
    const size_t expected_min =
        MmapPersistSlotTable::kHeaderBytes +
        static_cast<size_t>(slot_count) * MmapPersistSlotTable::kSlotPairBytes;
    if (bytes.size() < expected_min) {
      rep.corrupt_records = 1;
      rep.detail = "truncated slot table payload";
      return rep;
    }
    rep.total_records = slot_count;
    for (uint64_t i = 0; i < slot_count; ++i) {
      const size_t pair_off =
          MmapPersistSlotTable::kHeaderBytes +
          static_cast<size_t>(i) * MmapPersistSlotTable::kSlotPairBytes;
      uint64_t seq0 = 0, seq1 = 0;
      uint32_t flags0 = 0, flags1 = 0;
      std::memcpy(&seq0, bytes.data() + pair_off, 8);
      std::memcpy(&flags0, bytes.data() + pair_off + 52, 4);
      std::memcpy(&seq1, bytes.data() + pair_off + MmapPersistSlotTable::kSlotCopyBytes, 8);
      std::memcpy(&flags1, bytes.data() + pair_off + MmapPersistSlotTable::kSlotCopyBytes + 52, 4);
      uint64_t best_seq = (seq1 > seq0) ? seq1 : seq0;
      uint32_t best_flags = (seq1 > seq0) ? flags1 : flags0;
      if (best_seq > 0 && (best_flags & 1u) != 0) {
        rep.valid_records++;
      }
    }
    rep.ok = true;
    rep.detail = "slot table header & records verified (v=" +
                 std::to_string(format_version) +
                 ", watermark=" + std::to_string(watermark) + ")";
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
};

}  // namespace OssFileSystem

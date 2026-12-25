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

#include "common/ops_self_heal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <system_error>
#include <unordered_set>

#include "common/oplog_persist_engine.h"
#include "common/persist_slot_table.h"
#include "common/persisted_dir_cursor.h"
#include "fs/disk_cache.h"
#include "fs/mmap_node_table.h"

extern "C" {
extern char **environ;
}

namespace OssFileSystem {

// ---------------------------------------------------------------------------
// NodeTableReclaimer
// ---------------------------------------------------------------------------
NodeTableReclaimer::NodeTableReclaimer(NodeTableBudget *budget,
                                       uint64_t min_interval_ms,
                                       double high_pct, double low_pct)
    : budget_(budget ? budget : &NodeTableBudget::global()),
      min_interval_ms_(min_interval_ms),
      high_pct_(high_pct),
      low_pct_(low_pct) {}

bool NodeTableReclaimer::maybe_sweep(const ReclaimFn &reclaim_fn,
                                     uint64_t override_now_ms) {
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

NodeTableReclaimer::Stats NodeTableReclaimer::stats() const {
  return Stats{sweeps_.load(std::memory_order_relaxed),
               skipped_interval_.load(std::memory_order_relaxed),
               reclaimed_nodes_.load(std::memory_order_relaxed),
               reclaimed_bytes_.load(std::memory_order_relaxed)};
}

uint64_t NodeTableReclaimer::now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// ---------------------------------------------------------------------------
// LogCleaner
// ---------------------------------------------------------------------------
std::string LogCleaner::classify_severity(std::string_view fname) {
  if (fname.find("FATAL") != std::string_view::npos) return "FATAL";
  if (fname.find("ERROR") != std::string_view::npos) return "ERROR";
  if (fname.find("WARN") != std::string_view::npos) return "WARN";
  if (fname.find("INFO") != std::string_view::npos) return "INFO";
  if (fname.find("DEBUG") != std::string_view::npos) return "DEBUG";
  return "OTHER";
}

int LogCleaner::severity_prune_priority(const std::string &sev) {
  if (sev == "DEBUG") return 0;
  if (sev == "OTHER") return 1;
  if (sev == "INFO") return 2;
  if (sev == "WARN") return 3;
  if (sev == "ERROR") return 4;
  if (sev == "FATAL") return 5;
  return 1;
}

LogCleaner::Report LogCleaner::clean_directory(const std::string &dir_path,
                                               const Policy &policy,
                                               time_t override_now_sec) {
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
    bool is_active = false;
  };
  std::vector<FileEntry> files;
  uint64_t total_bytes = 0;
  struct dirent *de = nullptr;
  // P70 (G63-P2-06): Resolve active log inode (following symlink if active log
  // is a symlink) so rotated hardlink/target of the currently open log is
  // never unlinked!
  ino_t active_ino = 0;
  dev_t active_dev = 0;
  if (!policy.active_log_basename.empty()) {
    struct stat ast {};
    std::string ap = dir_path + "/" + policy.active_log_basename;
    if (::stat(ap.c_str(), &ast) == 0 && S_ISREG(ast.st_mode)) {
      active_ino = ast.st_ino;
      active_dev = ast.st_dev;
    }
  }
  while ((de = ::readdir(dp)) != nullptr) {
    if (de->d_name[0] == '.') continue;
    std::string name(de->d_name);
    if (name.find(".log") == std::string::npos) continue;
    std::string full = dir_path + "/" + name;
    struct stat st {};
    if (::lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
    const bool active =
        (!policy.active_log_basename.empty() &&
         name == policy.active_log_basename) ||
        (active_ino != 0 && st.st_ino == active_ino && st.st_dev == active_dev);
    files.push_back(FileEntry{full, classify_severity(name),
                              static_cast<uint64_t>(st.st_size),
                              st.st_mtim.tv_sec, false, active});
    total_bytes += static_cast<uint64_t>(st.st_size);
  }
  ::closedir(dp);
  rep.files_scanned = files.size();
  if (files.empty()) return rep;

  std::map<std::string, size_t> sev_counts;
  for (const auto &f : files) sev_counts[f.severity]++;
  size_t remaining_files = files.size();

  std::sort(files.begin(), files.end(), [](const FileEntry &a,
                                           const FileEntry &b) {
    if (a.mtime != b.mtime) return a.mtime < b.mtime;
    return a.full_path < b.full_path;
  });

  auto try_delete = [&](FileEntry &f) {
    if (f.deleted || f.is_active) return;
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

  if (policy.max_age_sec > 0) {
    for (auto &f : files) {
      if (now > f.mtime &&
          static_cast<uint64_t>(now - f.mtime) > policy.max_age_sec) {
        try_delete(f);
      }
    }
  }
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
  if (policy.max_total_bytes > 0 && total_bytes > policy.max_total_bytes) {
    for (auto &f : files) {
      if (total_bytes <= policy.max_total_bytes) break;
      try_delete(f);
    }
  }
  if (policy.max_file_count > 0 && remaining_files > policy.max_file_count) {
    for (auto &f : files) {
      if (remaining_files <= policy.max_file_count) break;
      try_delete(f);
    }
  }
  return rep;
}

// ---------------------------------------------------------------------------
// RestartEventCollector
// ---------------------------------------------------------------------------
std::vector<RestartEventCollector::Event> RestartEventCollector::parse_dmesg(
    std::string_view dmesg_text, std::string_view proc_name) {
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

std::string RestartEventCollector::format_events_json(
    const std::vector<Event> &events) {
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

int64_t RestartEventCollector::extract_pid_after(std::string_view s,
                                                 std::string_view key) {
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

int64_t RestartEventCollector::extract_pid_bracket(std::string_view s) {
  size_t l = s.find('[');
  while (l != std::string_view::npos) {
    size_t r = s.find(']', l + 1);
    if (r == std::string_view::npos) break;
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

// ---------------------------------------------------------------------------
// PrefixMountOptionsCodec
// ---------------------------------------------------------------------------
uint16_t PrefixMountOptionsCodec::crc16_ccitt(std::string_view s) {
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

bool PrefixMountOptionsCodec::is_secret_option_key(std::string_view key) {
  std::string low;
  low.reserve(key.size());
  for (unsigned char c : key) {
    low.push_back(static_cast<char>(std::tolower(c)));
  }
  return low.find("secret") != std::string::npos ||
         low.find("token") != std::string::npos ||
         low.find("password") != std::string::npos ||
         low.find("passwd") != std::string::npos ||
         low.find("access_key") != std::string::npos ||
         low.find("sse_c_key") != std::string::npos ||
         low.find("credential") != std::string::npos;
}

static std::string b64url_encode_bytes(const uint8_t *data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                 (static_cast<uint32_t>(data[i + 1]) << 8) |
                 static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTab[(v >> 18) & 63]);
    out.push_back(kTab[(v >> 12) & 63]);
    out.push_back(kTab[(v >> 6) & 63]);
    out.push_back(kTab[v & 63]);
    i += 3;
  }
  if (i < len) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    out.push_back(kTab[(v >> 18) & 63]);
    out.push_back(kTab[(v >> 12) & 63]);
    if (i + 1 < len) out.push_back(kTab[(v >> 6) & 63]);
  }
  return out;
}

static bool b64url_decode_bytes(std::string_view in, std::string *out) {
  if (!out) return false;
  out->clear();
  auto dec = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  };
  uint32_t buf = 0;
  int bits = 0;
  for (char c : in) {
    if (c == '=') break;
    int v = dec(c);
    if (v < 0) return false;
    buf = (buf << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<char>((buf >> bits) & 0xFFu));
    }
  }
  return true;
}

std::string PrefixMountOptionsCodec::encode_v2_compressed(
    const std::map<std::string, std::string> &opts,
    bool has_dir_attr_metadata) {
  std::map<std::string, std::string> filtered;
  for (const auto &[k, v] : opts) {
    if (k.empty() || is_secret_option_key(k)) continue;
    filtered[k] = v;
  }
  if (has_dir_attr_metadata) {
    filtered["HasDirectoryAttrMetadata"] = "1";
  }
  std::string plain;
  for (const auto &[k, v] : filtered) {
    if (!plain.empty()) plain.push_back(';');
    plain += k;
    plain.push_back('=');
    plain += v;
  }
  uint64_t h = OfflineCacheInspector::crc64_ecma(plain.data(), plain.size());
  char hash12[16];
  std::snprintf(hash12, sizeof(hash12), "%012llx",
                static_cast<unsigned long long>(h & 0xFFFFFFFFFFFFULL));
  uLongf comp_bound = ::compressBound(static_cast<uLong>(plain.size()));
  std::vector<uint8_t> comp(comp_bound);
  uLongf comp_len = comp_bound;
  if (::compress2(comp.data(), &comp_len,
                  reinterpret_cast<const Bytef *>(plain.data()),
                  static_cast<uLong>(plain.size()), Z_BEST_COMPRESSION) != Z_OK) {
    return {};
  }
  std::string tag = "2.";
  tag += hash12;
  tag.push_back('.');
  tag += b64url_encode_bytes(comp.data(), static_cast<size_t>(comp_len));
  if (tag.size() > kMaxEncodedTagBytes) return {};
  return tag;
}

bool PrefixMountOptionsCodec::decode_v2_compressed(
    std::string_view tag, std::map<std::string, std::string> *out) {
  if (!out) return false;
  out->clear();
  if (tag.size() < 16 || tag.size() > kMaxEncodedTagBytes) return false;
  if (tag.compare(0, 2, "2.") != 0 || tag[14] != '.') return false;
  std::string_view hash12 = tag.substr(2, 12);
  for (char c : hash12) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  std::string comp_bytes;
  if (!b64url_decode_bytes(tag.substr(15), &comp_bytes) || comp_bytes.empty()) {
    return false;
  }
  std::string plain(8192, '\0');
  uLongf out_len = static_cast<uLongf>(plain.size());
  int zr = ::uncompress(reinterpret_cast<Bytef *>(plain.data()), &out_len,
                        reinterpret_cast<const Bytef *>(comp_bytes.data()),
                        static_cast<uLong>(comp_bytes.size()));
  if (zr != Z_OK) return false;
  plain.resize(static_cast<size_t>(out_len));
  uint64_t h = OfflineCacheInspector::crc64_ecma(plain.data(), plain.size());
  char expect12[16];
  std::snprintf(expect12, sizeof(expect12), "%012llx",
                static_cast<unsigned long long>(h & 0xFFFFFFFFFFFFULL));
  if (hash12 != expect12) return false;
  size_t pos = 0;
  size_t kv_count = 0;
  while (pos < plain.size()) {
    if (++kv_count > kMaxKvPairs) return false;
    size_t sep = plain.find(';', pos);
    std::string_view item = (sep == std::string::npos)
                                ? std::string_view(plain).substr(pos)
                                : std::string_view(plain).substr(pos, sep - pos);
    pos = (sep == std::string::npos) ? plain.size() : (sep + 1);
    size_t eq = item.find('=');
    if (eq == std::string_view::npos || eq == 0) return false;
    (*out)[std::string(item.substr(0, eq))] = std::string(item.substr(eq + 1));
  }
  return true;
}

std::string PrefixMountOptionsCodec::encode(
    const std::map<std::string, std::string> &opts) {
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

bool PrefixMountOptionsCodec::persist_to_file(const std::string &path,
                                              const std::string &encoded_tag) {
  if (path.empty() || encoded_tag.size() > kMaxEncodedTagBytes) return false;
  std::string tmp = path + ".tmp." + std::to_string(::getpid());
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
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

bool PrefixMountOptionsCodec::decode(std::string_view tag,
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

// ---------------------------------------------------------------------------
// OfflineCacheInspector
// ---------------------------------------------------------------------------
const char *OfflineCacheInspector::mode_name(Mode m) {
  switch (m) {
    case Mode::kInspect: return "inspect";
    case Mode::kVerify: return "verify";
    case Mode::kRepair: return "repair";
    case Mode::kSeal: return "seal";
    case Mode::kAbandon: return "abandon";
    case Mode::kExport: return "export";
  }
  return "inspect";
}

bool OfflineCacheInspector::parse_mode(std::string_view s, Mode *out) {
  if (!out) return false;
  if (s == "inspect") { *out = Mode::kInspect; return true; }
  if (s == "verify") { *out = Mode::kVerify; return true; }
  if (s == "repair") { *out = Mode::kRepair; return true; }
  if (s == "seal") { *out = Mode::kSeal; return true; }
  if (s == "abandon") { *out = Mode::kAbandon; return true; }
  if (s == "export") { *out = Mode::kExport; return true; }
  return false;
}

bool OfflineCacheInspector::is_locked_by_live_daemon(const std::string &path) {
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

OfflineCacheInspector::Report OfflineCacheInspector::run_mode(
    const std::string &path, Mode mode) {
  RunOptions default_opts;
  return run_mode(path, mode, default_opts);
}

OfflineCacheInspector::Report OfflineCacheInspector::run_mode(
    const std::string &path, Mode mode, const RunOptions &opts) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) {
    Report rep;
    rep.kind = "missing";
    rep.mode = mode_name(mode);
    rep.detail = "cannot stat path: " + path;
    return rep;
  }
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
      rep.healthy = true;
      rep.abandoned = true;
      rep.detail = "abandoned and removed " + path;
    } else {
      rep.detail = "failed to unlink " + path;
    }
    return rep;
  }
  Report rep = inspect_file(path, mode == Mode::kRepair);
  rep.mode = mode_name(mode);
  if (rep.ok && (!opts.expected_etag.empty() || opts.has_expected_crc64) &&
      (mode == Mode::kVerify || mode == Mode::kSeal)) {
    if (!verify_remote_reconcile(path, opts, &rep)) {
      rep.healthy = rep.ok;
      return rep;
    }
  }
  if (mode == Mode::kSeal) {
    if (!rep.ok) {
      rep.healthy = false;
      rep.detail += " (seal refused: corrupt records present)";
      return rep;
    }
    const std::string seal_path = path + ".sealed";
    std::string body = "OSSFS2_SEALED\npath=" + path + "\nkind=" + rep.kind +
                       "\nvalid_records=" + std::to_string(rep.valid_records) +
                       "\n";
    if (!opts.expected_etag.empty()) {
      body += "reconciled_etag=" + opts.expected_etag + "\n";
    }
    if (opts.has_expected_crc64) {
      body += "reconciled_crc64=" + std::to_string(opts.expected_crc64) + "\n";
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
  rep.healthy = rep.ok;
  return rep;
}

uint64_t OfflineCacheInspector::crc64_ecma(const void *data, size_t len,
                                           uint64_t crc) {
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

OfflineCacheInspector::Report OfflineCacheInspector::inspect_dir(
    const std::string &dir_path, bool repair) {
  RunOptions opts;
  return run_directory_mode(
      dir_path, repair ? Mode::kRepair : Mode::kInspect, opts);
}

namespace {

constexpr size_t kStreamChunkBytes = 65536;
constexpr uint32_t kMaxFramedPageBytes = 64u << 20;

bool read_exact_stream(std::ifstream &ifs, void *dst, size_t len) {
  if (len == 0) return true;
  ifs.read(static_cast<char *>(dst), static_cast<std::streamsize>(len));
  return static_cast<size_t>(ifs.gcount()) == len;
}

bool read_file_size(const std::string &path, uint64_t *size_out) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    return false;
  }
  if (size_out) *size_out = static_cast<uint64_t>(st.st_size);
  return true;
}

}  // namespace

OfflineCacheInspector::Report OfflineCacheInspector::inspect_file(
    const std::string &path, bool repair) {
  // P78 (G71-P2-07): Streaming bounded 64 KiB inspection (never loads entire
  // gigabyte cache/table/journal files into RAM!).
  Report rep;
  uint64_t file_size = 0;
  if (!read_file_size(path, &file_size)) {
    rep.kind = "missing";
    rep.detail = "cannot open file: " + path;
    return rep;
  }
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    rep.kind = "missing";
    rep.detail = "cannot open file: " + path;
    return rep;
  }

  // Read only the leading probe prefix (8208 bytes covers A/B headers).
  const size_t probe_want =
      static_cast<size_t>(std::min<uint64_t>(file_size, 8208ULL));
  std::string probe(probe_want, '\0');
  if (probe_want > 0) {
    ifs.read(probe.data(), static_cast<std::streamsize>(probe_want));
    probe.resize(static_cast<size_t>(ifs.gcount()));
  }
  const auto *raw = reinterpret_cast<const uint8_t *>(probe.data());

  // 1. MmapPersistSlotTable ("OSSFSPS1") — streaming 64 KiB slot batches.
  if (probe.size() >= 8 && std::memcmp(probe.data(), "OSSFSPS1", 8) == 0) {
    rep.kind = "slot_table";
    if (file_size < MmapPersistSlotTable::kHeaderBytes ||
        probe.size() < MmapPersistSlotTable::kHeaderBytes) {
      rep.corrupt_records = 1;
      rep.detail = "slot table smaller than 4KiB header";
      return rep;
    }
    uint32_t format_version = 0;
    uint32_t slot_stride = 0;
    uint64_t slot_count = 0;
    uint64_t watermark = 0;
    std::memcpy(&format_version, probe.data() + 8, 4);
    std::memcpy(&slot_stride, probe.data() + 12, 4);
    std::memcpy(&slot_count, probe.data() + 16, 8);
    std::memcpy(&watermark, probe.data() + 24, 8);
    if (format_version == 0 ||
        slot_stride != MmapPersistSlotTable::kSlotPairBytes) {
      rep.corrupt_records = 1;
      rep.detail = "invalid slot table header magic/version/stride";
      return rep;
    }
    const uint64_t max_possible_slots =
        (file_size - MmapPersistSlotTable::kHeaderBytes) /
        MmapPersistSlotTable::kSlotPairBytes;
    if (slot_count > max_possible_slots) {
      rep.corrupt_records = 1;
      rep.detail = "truncated or overflowing slot table payload";
      return rep;
    }
    ifs.clear();
    ifs.seekg(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes),
              std::ios::beg);
    const size_t slots_per_chunk =
        std::max<size_t>(1, kStreamChunkBytes / MmapPersistSlotTable::kSlotPairBytes);
    std::vector<uint8_t> buf(slots_per_chunk * MmapPersistSlotTable::kSlotPairBytes);
    rep.total_records = slot_count;
    uint64_t torn_copies = 0;
    uint64_t done = 0;
    while (done < slot_count) {
      size_t batch =
          static_cast<size_t>(std::min<uint64_t>(slots_per_chunk, slot_count - done));
      if (!read_exact_stream(ifs, buf.data(),
                             batch * MmapPersistSlotTable::kSlotPairBytes)) {
        rep.corrupt_records++;
        break;
      }
      for (size_t j = 0; j < batch; ++j) {
        const uint8_t *c0 = buf.data() + j * MmapPersistSlotTable::kSlotPairBytes;
        const uint8_t *c1 = c0 + MmapPersistSlotTable::kSlotCopyBytes;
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
      done += batch;
    }
    rep.format_magic = "OSSFSPS1";
    rep.format_version = format_version;
    rep.valid_slots = rep.valid_records;
    rep.corrupt_slots = rep.corrupt_records + torn_copies;
    rep.dual_corrupt_slots = rep.corrupt_records;
    rep.torn_copies = torn_copies;
    rep.ok = (rep.corrupt_records == 0);
    rep.healthy = rep.ok;
    rep.detail = "slot table header & CRC32 records verified (v=" +
                 std::to_string(format_version) +
                 ", watermark=" + std::to_string(watermark) +
                 ", torn_copies=" + std::to_string(torn_copies) + ")";
    return rep;
  }

  // 2. GlobalMetaStore / OpLogStore / PersistedDirCursorStore / MmapNodeTable.
  if (probe.size() >= 8) {
    const uint64_t magic_le = oplog_le::get_u64(raw);
    const uint64_t slot_b_meta_magic =
        (probe.size() >= GlobalMetaStore::kSlotBytes + 8)
            ? oplog_le::get_u64(raw + GlobalMetaStore::kSlotBytes)
            : 0ULL;
    if (magic_le == GlobalMetaStore::kMagic ||
        slot_b_meta_magic == GlobalMetaStore::kMagic ||
        std::memcmp(probe.data(), "OSGMETA1", 8) == 0) {
      // GlobalMetaStore is fixed 8 KiB already captured in `probe`.
      return inspect_global_meta(probe);
    }
    if (magic_le == OpLogStore::kTableMagic ||
        std::memcmp(probe.data(), "OSOPLOG1", 8) == 0) {
      if (file_size <= kStreamChunkBytes) {
        std::string small(static_cast<size_t>(file_size), '\0');
        ifs.clear();
        ifs.seekg(0, std::ios::beg);
        if (read_exact_stream(ifs, small.data(), small.size())) {
          return inspect_oplog_table(small);
        }
      }
      // Streaming OpLogStore scan for large tables.
      rep.kind = "oplog_table";
      rep.format_magic = "OSOPLOG1";
      if (probe.size() < OpLogStore::kTableHeaderBytes) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "truncated OSOPLOG1 table header (< 4096 bytes)";
        return rep;
      }
      const uint16_t ver = oplog_le::get_u16(raw + 8);
      const uint16_t slot_sz = oplog_le::get_u16(raw + 10);
      const uint32_t stored_crc = oplog_le::get_u32(raw + 12);
      const uint64_t mount_id = oplog_le::get_u64(raw + 16);
      const uint64_t capacity = oplog_le::get_u64(raw + 24);
      rep.format_version = ver;
      uint8_t htmp[32];
      std::memcpy(htmp, raw, 32);
      oplog_le::put_u32(htmp + 12, 0u);
      if (magic_le != OpLogStore::kTableMagic ||
          ver != OpLogStore::kFormatVersion ||
          slot_sz != static_cast<uint16_t>(OpLogStore::kSlotSize) ||
          oplog_le::crc32c_sw(htmp, 32) != stored_crc || capacity == 0) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "invalid OSOPLOG1 table header magic/version/CRC32C";
        return rep;
      }
      const uint64_t max_slots =
          (file_size - OpLogStore::kTableHeaderBytes) / OpLogStore::kSlotSize;
      if (capacity > max_slots) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "truncated OSOPLOG1 slot payload: capacity=" +
                     std::to_string(capacity) +
                     " avail_slots=" + std::to_string(max_slots);
        return rep;
      }
      ifs.clear();
      ifs.seekg(static_cast<std::streamoff>(OpLogStore::kTableHeaderBytes),
                std::ios::beg);
      const size_t slots_per_chunk =
          std::max<size_t>(1, kStreamChunkBytes / OpLogStore::kSlotSize);
      std::vector<uint8_t> buf(slots_per_chunk * OpLogStore::kSlotSize);
      std::unordered_set<OpLogStore::Key, OpLogStore::KeyHash> seen_active;
      uint64_t ready_cnt = 0, done_cnt = 0, scanned = 0;
      while (scanned < capacity) {
        size_t batch = static_cast<size_t>(
            std::min<uint64_t>(slots_per_chunk, capacity - scanned));
        if (!read_exact_stream(ifs, buf.data(), batch * OpLogStore::kSlotSize)) {
          rep.corrupt_records++;
          rep.corrupt_slots++;
          break;
        }
        for (size_t j = 0; j < batch; ++j) {
          const uint8_t *ca = buf.data() + j * OpLogStore::kSlotSize;
          const uint8_t *cb = ca + OpLogStore::kRecordSize;
          // Reuse inline decode logic via single-slot buffer validation:
          auto decode_rec = [](const uint8_t in[OpLogStore::kRecordSize],
                               OpLogStore::Record *rec_out, uint64_t *seq_out) {
            if (oplog_le::get_u16(in + 0) != OpLogStore::kFormatVersion) return false;
            const uint16_t raw_status = oplog_le::get_u16(in + 2);
            if (raw_status > static_cast<uint16_t>(OpLogStore::OpStatus::kAborted))
              return false;
            const uint32_t plen = oplog_le::get_u32(in + 40);
            if (plen > OpLogStore::kMaxPayloadSize) return false;
            const uint32_t sc = oplog_le::get_u32(in + 44);
            uint8_t tmp[OpLogStore::kRecordSize];
            std::memcpy(tmp, in, OpLogStore::kRecordSize);
            oplog_le::put_u32(tmp + 44, 0u);
            if (oplog_le::crc32c_sw(tmp, OpLogStore::kRecordSize) != sc) return false;
            const uint64_t seq = oplog_le::get_u64(in + 32);
            if (seq == 0) return false;
            if (seq_out) *seq_out = seq;
            if (rec_out) {
              rec_out->status = static_cast<OpLogStore::OpStatus>(raw_status);
              rec_out->key.slot_id = static_cast<int32_t>(oplog_le::get_u32(in + 8));
              rec_out->key.unique = oplog_le::get_u64(in + 16);
            }
            return true;
          };
          OpLogStore::Record ra{}, rb{};
          uint64_t sa = 0, sb = 0;
          const bool va = decode_rec(ca, &ra, &sa);
          const bool vb = decode_rec(cb, &rb, &sb);
          const bool za = oplog_le::is_all_zero(ca, OpLogStore::kRecordSize);
          const bool zb = oplog_le::is_all_zero(cb, OpLogStore::kRecordSize);
          if (!va && !vb) {
            if (za && zb) continue;
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if (va && vb && sa == sb) {
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if ((!va && !za) || (!vb && !zb)) {
            rep.torn_copies++;
            rep.corrupt_slots++;
          }
          const OpLogStore::Record &win = (va && (!vb || sa > sb)) ? ra : rb;
          rep.total_records++;
          if (win.status == OpLogStore::OpStatus::kReady ||
              win.status == OpLogStore::OpStatus::kDone) {
            if (!seen_active.insert(win.key).second) {
              rep.corrupt_records++;
              rep.corrupt_slots++;
              continue;
            }
            if (win.status == OpLogStore::OpStatus::kReady) ready_cnt++;
            else done_cnt++;
          }
          rep.valid_records++;
          rep.valid_slots++;
        }
        scanned += batch;
      }
      rep.ok = (rep.corrupt_records == 0 && rep.dual_corrupt_slots == 0);
      rep.healthy = rep.ok;
      rep.detail = "mount_id=" + std::to_string(mount_id) +
                   " capacity=" + std::to_string(capacity) +
                   " valid_slots=" + std::to_string(rep.valid_slots) +
                   " ready=" + std::to_string(ready_cnt) +
                   " done=" + std::to_string(done_cnt) +
                   " torn_copies=" + std::to_string(rep.torn_copies) +
                   " dual_corrupt_slots=" +
                   std::to_string(rep.dual_corrupt_slots);
      return rep;
    }
    if (magic_le == PersistedDirCursorStore::kFileMagic ||
        std::memcmp(probe.data(), "OSDIRCUR", 8) == 0) {
      if (file_size <= kStreamChunkBytes) {
        std::string small(static_cast<size_t>(file_size), '\0');
        ifs.clear();
        ifs.seekg(0, std::ios::beg);
        if (read_exact_stream(ifs, small.data(), small.size())) {
          return inspect_dir_cursor_store(small);
        }
      }
      rep.kind = "dir_cursor_store";
      rep.format_magic = "OSDIRCUR";
      if (probe.size() < PersistedDirCursorStore::kHeaderBytes) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "truncated OSDIRCUR header (< 4096 bytes)";
        return rep;
      }
      const uint64_t raw_cap = oplog_le::get_u64(raw + 8);
      const uint32_t hdr_ver = oplog_le::get_u32(raw + 16);
      const uint32_t stored_crc = oplog_le::get_u32(raw + 20);
      rep.format_version = hdr_ver;
      bool hdr_ok =
          (magic_le == PersistedDirCursorStore::kFileMagic && raw_cap > 0);
      if (hdr_ok) {
        if (hdr_ver == PersistedDirCursorStore::kHeaderVersion) {
          hdr_ok = (oplog_le::crc32c_sw(raw, 20) == stored_crc);
        } else if (!(hdr_ver == 0 && stored_crc == 0)) {
          hdr_ok = false;
        }
      }
      if (!hdr_ok) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "invalid OSDIRCUR header magic/version/CRC32C";
        return rep;
      }
      const uint64_t max_slots =
          (file_size - PersistedDirCursorStore::kHeaderBytes) /
          PersistedDirCursorStore::kSlotBytes;
      if (raw_cap > max_slots) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.detail = "truncated OSDIRCUR slot payload: capacity=" +
                     std::to_string(raw_cap) +
                     " avail_slots=" + std::to_string(max_slots);
        return rep;
      }
      ifs.clear();
      ifs.seekg(static_cast<std::streamoff>(PersistedDirCursorStore::kHeaderBytes),
                std::ios::beg);
      const size_t slots_per_chunk =
          std::max<size_t>(1, kStreamChunkBytes / PersistedDirCursorStore::kSlotBytes);
      std::vector<uint8_t> buf(slots_per_chunk * PersistedDirCursorStore::kSlotBytes);
      std::unordered_set<uint64_t> seen_active_fhs;
      uint64_t active_cursors = 0, scanned = 0;
      auto decode_cur = [](const uint8_t in[PersistedDirCursorStore::kCopyBytes],
                           uint64_t *fh_out, uint64_t *seq_out, bool *occ_out) {
        if (oplog_le::get_u32(in + 0) != PersistedDirCursorStore::kCopyMagic)
          return false;
        const uint32_t mlen = oplog_le::get_u32(in + 40);
        if (mlen > PersistedDirCursorStore::kMaxMarkerBytes) return false;
        const uint32_t sc = oplog_le::get_u32(in + 44);
        uint8_t tmp[PersistedDirCursorStore::kCopyBytes];
        std::memcpy(tmp, in, PersistedDirCursorStore::kCopyBytes);
        oplog_le::put_u32(tmp + 44, 0u);
        if (oplog_le::crc32c_sw(tmp, PersistedDirCursorStore::kCopyBytes) != sc)
          return false;
        const uint64_t seq = oplog_le::get_u64(in + 8);
        if (seq == 0) return false;
        const uint32_t flags = oplog_le::get_u32(in + 4);
        if (seq_out) *seq_out = seq;
        if (occ_out) *occ_out = (flags & 1u) != 0;
        if (fh_out) *fh_out = oplog_le::get_u64(in + 16);
        return true;
      };
      while (scanned < raw_cap) {
        size_t batch = static_cast<size_t>(
            std::min<uint64_t>(slots_per_chunk, raw_cap - scanned));
        if (!read_exact_stream(ifs, buf.data(),
                               batch * PersistedDirCursorStore::kSlotBytes)) {
          rep.corrupt_records++;
          rep.corrupt_slots++;
          break;
        }
        for (size_t j = 0; j < batch; ++j) {
          const uint8_t *ca = buf.data() + j * PersistedDirCursorStore::kSlotBytes;
          const uint8_t *cb = ca + PersistedDirCursorStore::kCopyBytes;
          uint64_t fha = 0, fhb = 0, sa = 0, sb = 0;
          bool oa = false, ob = false;
          const bool va = decode_cur(ca, &fha, &sa, &oa);
          const bool vb = decode_cur(cb, &fhb, &sb, &ob);
          const bool za = oplog_le::is_all_zero(ca, PersistedDirCursorStore::kCopyBytes);
          const bool zb = oplog_le::is_all_zero(cb, PersistedDirCursorStore::kCopyBytes);
          if (!va && !vb) {
            if (za && zb) continue;
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if (va && vb && sa == sb) {
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if ((!va && !za) || (!vb && !zb)) {
            rep.torn_copies++;
            rep.corrupt_slots++;
          }
          const bool a_wins = va && (!vb || sa > sb);
          const uint64_t fh = a_wins ? fha : fhb;
          const bool occ = a_wins ? oa : ob;
          rep.total_records++;
          if (occ) {
            if (fh == 0 || !seen_active_fhs.insert(fh).second) {
              rep.corrupt_records++;
              rep.corrupt_slots++;
              continue;
            }
            active_cursors++;
          }
          rep.valid_records++;
          rep.valid_slots++;
        }
        scanned += batch;
      }
      rep.ok = (rep.corrupt_records == 0 && rep.dual_corrupt_slots == 0);
      rep.healthy = rep.ok;
      rep.detail = "header_v=" + std::to_string(hdr_ver) +
                   " capacity=" + std::to_string(raw_cap) +
                   " valid_slots=" + std::to_string(rep.valid_slots) +
                   " active_cursors=" + std::to_string(active_cursors) +
                   " torn_copies=" + std::to_string(rep.torn_copies) +
                   " dual_corrupt_slots=" +
                   std::to_string(rep.dual_corrupt_slots);
      return rep;
    }

    uint64_t magic64 = 0;
    std::memcpy(&magic64, probe.data(), 8);
    uint64_t magic64_b = 0;
    if (probe.size() >= MmapNodeTable::kHeaderSlotBytes + 8) {
      std::memcpy(&magic64_b, probe.data() + MmapNodeTable::kHeaderSlotBytes,
                  8);
    }
    if (magic64 == MmapNodeTable::kMagic ||
        magic64_b == MmapNodeTable::kMagic ||
        std::memcmp(probe.data(), "OSNDTBL1", 8) == 0) {
      if (file_size <= kStreamChunkBytes) {
        std::string small(static_cast<size_t>(file_size), '\0');
        ifs.clear();
        ifs.seekg(0, std::ios::beg);
        if (read_exact_stream(ifs, small.data(), small.size())) {
          return inspect_mmap_nodetable(small);
        }
      }
      rep.kind = "mmap_nodetable";
      rep.format_magic = "OSNDTBL1";
      if (probe.size() < MmapNodeTable::kDualHeaderBytes) {
        rep.corrupt_records = 1;
        rep.corrupt_slots = 1;
        rep.dual_corrupt_slots = 1;
        rep.detail = "truncated OSNDTBL1 header";
        return rep;
      }
      MmapNodeTable::SuperHeader ha{}, hb{};
      std::memcpy(&ha, probe.data(), sizeof(ha));
      std::memcpy(&hb, probe.data() + MmapNodeTable::kHeaderSlotBytes,
                  sizeof(hb));
      const bool ha_zero = oplog_le::is_all_zero(raw, sizeof(ha));
      const bool hb_zero =
          oplog_le::is_all_zero(raw + MmapNodeTable::kHeaderSlotBytes, sizeof(hb));
      const bool va_ok = (ha.magic == MmapNodeTable::kMagic &&
                          ha.version == MmapNodeTable::kVersion && ha.seq > 0 &&
                          ha.crc32 == ha.compute_crc());
      const bool vb_ok = (hb.magic == MmapNodeTable::kMagic &&
                          hb.version == MmapNodeTable::kVersion && hb.seq > 0 &&
                          hb.crc32 == hb.compute_crc());
      if (!va_ok && !vb_ok) {
        return inspect_mmap_nodetable(probe);
      }
      if (va_ok && vb_ok && ha.seq == hb.seq) {
        rep.format_version = ha.version;
        rep.total_records = 2;
        rep.corrupt_records = 2;
        rep.corrupt_slots = 2;
        rep.dual_corrupt_slots = 1;
        rep.detail = "equal-seq OSNDTBL1 SuperHeader corruption: seq=" +
                     std::to_string(ha.seq);
        return rep;
      }
      int valid_hdrs = 0;
      if (va_ok) {
        valid_hdrs++;
        rep.total_records++;
        rep.valid_records++;
      } else if (!ha_zero) {
        rep.total_records++;
        rep.torn_copies++;
        rep.corrupt_slots++;
      }
      if (vb_ok) {
        valid_hdrs++;
        rep.total_records++;
        rep.valid_records++;
      } else if (!hb_zero) {
        rep.total_records++;
        rep.torn_copies++;
        rep.corrupt_slots++;
      }
      const MmapNodeTable::SuperHeader &chosen =
          (va_ok && (!vb_ok || ha.seq >= hb.seq)) ? ha : hb;
      rep.format_version = chosen.version;
      size_t page_sz = 4096;
      if (chosen.page_size >= 4096 &&
          (chosen.page_size & (chosen.page_size - 1u)) == 0) {
        page_sz = static_cast<size_t>(chosen.page_size);
      }
      const size_t header_region_bytes =
          ((MmapNodeTable::kDualHeaderBytes + page_sz - 1) / page_sz) * page_sz;
      const uint64_t avail_slots =
          (file_size > header_region_bytes)
              ? (file_size - header_region_bytes) /
                    sizeof(MmapNodeTable::NodeSlotAB)
              : 0;
      if (chosen.slot_capacity > avail_slots) {
        rep.corrupt_records++;
        rep.corrupt_slots++;
        rep.detail = "truncated OSNDTBL1 v2 NodeSlotAB payload: slot_capacity=" +
                     std::to_string(chosen.slot_capacity) +
                     " avail_slots=" + std::to_string(avail_slots);
        return rep;
      }
      ifs.clear();
      ifs.seekg(static_cast<std::streamoff>(header_region_bytes), std::ios::beg);
      const size_t slots_per_chunk =
          std::max<size_t>(1, kStreamChunkBytes / sizeof(MmapNodeTable::NodeSlotAB));
      std::vector<MmapNodeTable::NodeSlotAB> buf(slots_per_chunk);
      std::unordered_set<uint64_t> seen_live_nodeids;
      uint64_t occupied_slots = 0, scanned = 0;
      while (scanned < chosen.slot_capacity) {
        size_t batch = static_cast<size_t>(
            std::min<uint64_t>(slots_per_chunk, chosen.slot_capacity - scanned));
        if (!read_exact_stream(ifs, buf.data(),
                               batch * sizeof(MmapNodeTable::NodeSlotAB))) {
          rep.corrupt_records++;
          rep.corrupt_slots++;
          break;
        }
        for (size_t j = 0; j < batch; ++j) {
          const auto &ab = buf[j];
          const auto *c0 = reinterpret_cast<const uint8_t *>(&ab.copies[0]);
          const auto *c1 = reinterpret_cast<const uint8_t *>(&ab.copies[1]);
          const bool z0 = oplog_le::is_all_zero(c0, sizeof(MmapNodeTable::NodeSlot));
          const bool z1 = oplog_le::is_all_zero(c1, sizeof(MmapNodeTable::NodeSlot));
          const bool v0 = (ab.copies[0].slot_seq > 0 &&
                           ab.copies[0].crc32 == ab.copies[0].compute_crc());
          const bool v1 = (ab.copies[1].slot_seq > 0 &&
                           ab.copies[1].crc32 == ab.copies[1].compute_crc());
          if (!v0 && !v1) {
            if (z0 && z1) continue;
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if (v0 && v1 && ab.copies[0].slot_seq == ab.copies[1].slot_seq) {
            rep.total_records++;
            rep.corrupt_records++;
            rep.corrupt_slots++;
            rep.dual_corrupt_slots++;
            continue;
          }
          if ((!v0 && !z0) || (!v1 && !z1)) {
            rep.torn_copies++;
            rep.corrupt_slots++;
          }
          const MmapNodeTable::NodeSlot &win =
              (v0 && (!v1 || ab.copies[0].slot_seq > ab.copies[1].slot_seq))
                  ? ab.copies[0]
                  : ab.copies[1];
          rep.total_records++;
          if ((win.flags & MmapNodeTable::kFlagOccupied) != 0) {
            if (win.nodeid == 0 || !seen_live_nodeids.insert(win.nodeid).second) {
              rep.corrupt_records++;
              rep.corrupt_slots++;
              continue;
            }
            occupied_slots++;
          }
          rep.valid_records++;
          rep.valid_slots++;
        }
        scanned += batch;
      }
      rep.ok = (valid_hdrs >= 1 && rep.corrupt_records == 0 &&
                rep.dual_corrupt_slots == 0);
      rep.healthy = rep.ok;
      rep.detail = "valid_headers=" + std::to_string(valid_hdrs) +
                   " seq=" + std::to_string(chosen.seq) +
                   " active_nodes=" + std::to_string(chosen.active_nodes) +
                   " occupied_slots=" + std::to_string(occupied_slots) +
                   " valid_slots=" + std::to_string(rep.valid_slots) +
                   " torn_copies=" + std::to_string(rep.torn_copies) +
                   " dual_corrupt_slots=" +
                   std::to_string(rep.dual_corrupt_slots);
      return rep;
    }
  }

  // 3. MmapNodeTable WAL ("NJWL") — streaming record-by-record.
  if (probe.size() >= 4) {
    uint32_t magic32 = 0;
    std::memcpy(&magic32, probe.data(), 4);
    if (magic32 == MmapNodeTable::JournalRecord::kWalMagic ||
        std::memcmp(probe.data(), "NJWL", 4) == 0) {
      rep.kind = "nodetable_wal";
      rep.format_magic = "NJWL";
      rep.format_version = 1;
      ifs.clear();
      ifs.seekg(0, std::ios::beg);
      uint64_t pos = 0;
      std::string name_buf;
      while (pos < file_size) {
        if (file_size - pos < sizeof(MmapNodeTable::JournalRecord)) {
          rep.corrupt_records++;
          break;
        }
        MmapNodeTable::JournalRecord jr{};
        if (!read_exact_stream(ifs, &jr, sizeof(jr))) {
          rep.corrupt_records++;
          break;
        }
        if (jr.magic != MmapNodeTable::JournalRecord::kWalMagic) {
          rep.corrupt_records++;
          break;
        }
        const uint64_t rec_len = sizeof(jr) + static_cast<uint64_t>(jr.name_len);
        if (file_size - pos < rec_len || jr.name_len > kStreamChunkBytes) {
          rep.corrupt_records++;
          break;
        }
        name_buf.resize(jr.name_len);
        if (jr.name_len > 0 && !read_exact_stream(ifs, name_buf.data(), jr.name_len)) {
          rep.corrupt_records++;
          break;
        }
        rep.total_records++;
        if (jr.crc32 == jr.compute_crc(name_buf)) {
          rep.valid_records++;
        } else {
          rep.corrupt_records++;
        }
        pos += rec_len;
      }
      rep.ok = (rep.corrupt_records == 0 && rep.valid_records > 0);
      rep.healthy = rep.ok;
      rep.detail = "nodetable_wal_records=" + std::to_string(rep.valid_records) +
                   " corrupt=" + std::to_string(rep.corrupt_records);
      return rep;
    }
  }

  // 4. ODCP framed pages / `.odcp_crc` sidecar — 64 KiB streaming CRC32C.
  if (probe.size() >= 4) {
    uint32_t magic = 0;
    std::memcpy(&magic, probe.data(), 4);
    if (magic == DiskCachePageHeader::kMagic) {
      const bool is_sidecar =
          path.size() >= 9 && path.compare(path.size() - 9, 9, ".odcp_crc") == 0;
      ifs.clear();
      ifs.seekg(0, std::ios::beg);
      if (is_sidecar) {
        rep.kind = "disk_cache_crc_sidecar";
        rep.format_magic = "ODCP";
        rep.format_version = 1;
        uint64_t off = 0, last_good_off = 0;
        const size_t hdrs_per_chunk =
            std::max<size_t>(1, kStreamChunkBytes / sizeof(DiskCachePageHeader));
        std::vector<DiskCachePageHeader> hbuf(hdrs_per_chunk);
        while (off < file_size) {
          if (file_size - off < sizeof(DiskCachePageHeader)) {
            rep.corrupt_records++;
            rep.detail = "truncated trailing sidecar header";
            break;
          }
          size_t batch = static_cast<size_t>(std::min<uint64_t>(
              hdrs_per_chunk, (file_size - off) / sizeof(DiskCachePageHeader)));
          if (!read_exact_stream(ifs, hbuf.data(),
                                 batch * sizeof(DiskCachePageHeader))) {
            rep.corrupt_records++;
            rep.detail = "short read on sidecar header";
            break;
          }
          bool bad = false;
          for (size_t j = 0; j < batch; ++j) {
            const auto &hdr = hbuf[j];
            rep.total_records++;
            if (hdr.magic != DiskCachePageHeader::kMagic ||
                DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
                    hdr.header_crc32c) {
              rep.corrupt_records++;
              rep.detail = "sidecar header CRC32C mismatch at offset " +
                           std::to_string(off);
              bad = true;
              break;
            }
            rep.valid_records++;
            off += sizeof(hdr);
            last_good_off = off;
          }
          if (bad) break;
        }
        ifs.close();
        if (rep.corrupt_records > 0 && repair) {
          if (::truncate(path.c_str(), static_cast<off_t>(last_good_off)) == 0) {
            rep.repaired_bytes = file_size - last_good_off;
            rep.detail += " (truncated to last valid record)";
          }
        }
        rep.ok = (rep.corrupt_records == 0);
        rep.healthy = rep.ok;
        return rep;
      }

      // Framed disk cache pages — stream payload in 64 KiB chunks.
      rep.kind = "framed_disk_cache";
      rep.format_magic = "ODCP";
      rep.format_version = 1;
      uint64_t off = 0, last_good_off = 0;
      std::vector<char> chunk(kStreamChunkBytes);
      while (off < file_size) {
        if (file_size - off < sizeof(DiskCachePageHeader)) {
          rep.corrupt_records++;
          rep.detail = "truncated trailing page header";
          break;
        }
        DiskCachePageHeader hdr{};
        if (!read_exact_stream(ifs, &hdr, sizeof(hdr))) {
          rep.corrupt_records++;
          rep.detail = "short read on page header";
          break;
        }
        if (hdr.magic != DiskCachePageHeader::kMagic ||
            DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
                hdr.header_crc32c) {
          rep.corrupt_records++;
          rep.detail = "header CRC32C mismatch";
          break;
        }
        if (hdr.data_len > kMaxFramedPageBytes ||
            file_size - off - sizeof(hdr) < hdr.data_len) {
          rep.corrupt_records++;
          rep.detail = "truncated page payload";
          break;
        }
        rep.total_records++;
        uint32_t data_crc = 0;
        uint32_t rem = hdr.data_len;
        bool io_err = false;
        while (rem > 0) {
          size_t want = std::min<size_t>(rem, chunk.size());
          if (!read_exact_stream(ifs, chunk.data(), want)) {
            io_err = true;
            break;
          }
          data_crc = DiskCachePageCrcVerifier::crc32c(chunk.data(), want, data_crc);
          rem -= static_cast<uint32_t>(want);
        }
        if (io_err || data_crc != hdr.data_crc32c) {
          rep.corrupt_records++;
          rep.detail =
              "data CRC32C mismatch on page " + std::to_string(hdr.page_idx);
          break;
        }
        rep.valid_records++;
        off += sizeof(hdr) + hdr.data_len;
        last_good_off = off;
      }
      ifs.close();
      if (rep.corrupt_records > 0 && repair) {
        if (::truncate(path.c_str(), static_cast<off_t>(last_good_off)) == 0) {
          rep.repaired_bytes = file_size - last_good_off;
          rep.detail += " (truncated to last valid offset)";
        }
      }
      rep.ok = (rep.corrupt_records == 0);
      rep.healthy = rep.ok;
      return rep;
    }
  }

  // 5. Unlink intent WAL — line-by-line streaming.
  if (probe.rfind("PREPARE ", 0) == 0 || probe.rfind("COMMIT ", 0) == 0 ||
      probe.empty()) {
    rep.kind = "unlink_wal";
    ifs.clear();
    ifs.seekg(0, std::ios::beg);
    std::string line;
    std::map<std::string, bool> uncommitted;
    while (std::getline(ifs, line)) {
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
    rep.healthy = rep.ok;
    rep.detail = "uncommitted_intents=" + std::to_string(uncommitted.size());
    return rep;
  }

  // 6. CloudDrive JSONL journal — line-by-line streaming.
  if (!probe.empty() && probe.front() == '{' &&
      (probe.find("\"entry_id\"") != std::string::npos ||
       probe.find("\"content_sha256\"") != std::string::npos ||
       path.find("journal") != std::string::npos)) {
    rep.kind = "cd_journal";
    ifs.clear();
    ifs.seekg(0, std::ios::beg);
    std::string line;
    while (std::getline(ifs, line)) {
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
    rep.healthy = rep.ok;
    rep.detail = "cd_journal records=" + std::to_string(rep.valid_records);
    return rep;
  }

  rep.kind = "unknown";
  rep.detail = "unrecognized cache/journal file magic";
  return rep;
}

std::string OfflineCacheInspector::format_report_json(const Report &r) {
  std::ostringstream oss;
  oss << "{\"kind\":\"" << r.kind << "\",\"mode\":\"" << r.mode
      << "\",\"ok\":" << (r.ok ? "true" : "false")
      << ",\"healthy\":" << (r.healthy ? "true" : "false")
      << ",\"sealed\":" << (r.sealed ? "true" : "false")
      << ",\"abandoned\":" << (r.abandoned ? "true" : "false")
      << ",\"format_magic\":\"" << r.format_magic
      << "\",\"format_version\":" << r.format_version
      << ",\"total_records\":" << r.total_records
      << ",\"valid_records\":" << r.valid_records
      << ",\"corrupt_records\":" << r.corrupt_records
      << ",\"valid_slots\":" << r.valid_slots
      << ",\"corrupt_slots\":" << r.corrupt_slots
      << ",\"dual_corrupt_slots\":" << r.dual_corrupt_slots
      << ",\"torn_copies\":" << r.torn_copies
      << ",\"repaired_bytes\":" << r.repaired_bytes
      << ",\"detail\":\"" << r.detail << "\"}";
  return oss.str();
}

namespace {

bool decode_oplog_record_bytes(const uint8_t in[OpLogStore::kRecordSize],
                               OpLogStore::Record *rec_out,
                               uint64_t *seq_out) {
  if (oplog_le::get_u16(in + 0) != OpLogStore::kFormatVersion) return false;
  const uint16_t raw_status = oplog_le::get_u16(in + 2);
  if (raw_status > static_cast<uint16_t>(OpLogStore::OpStatus::kAborted)) {
    return false;
  }
  const uint32_t plen = oplog_le::get_u32(in + 40);
  if (plen > OpLogStore::kMaxPayloadSize) return false;
  const uint32_t stored = oplog_le::get_u32(in + 44);
  uint8_t tmp[OpLogStore::kRecordSize];
  std::memcpy(tmp, in, OpLogStore::kRecordSize);
  oplog_le::put_u32(tmp + 44, 0u);
  if (oplog_le::crc32c_sw(tmp, OpLogStore::kRecordSize) != stored) return false;
  const uint64_t seq = oplog_le::get_u64(in + 32);
  if (seq == 0) return false;
  if (seq_out) *seq_out = seq;
  if (rec_out) {
    rec_out->status = static_cast<OpLogStore::OpStatus>(raw_status);
    rec_out->opcode = oplog_le::get_u32(in + 4);
    rec_out->key.slot_id = static_cast<int32_t>(oplog_le::get_u32(in + 8));
    rec_out->result_err = static_cast<int32_t>(oplog_le::get_u32(in + 12));
    rec_out->key.unique = oplog_le::get_u64(in + 16);
    rec_out->epoch = oplog_le::get_u64(in + 24);
    rec_out->payload.assign(in + OpLogStore::kHeaderSize,
                            in + OpLogStore::kHeaderSize + plen);
  }
  return true;
}

bool decode_dir_cursor_copy_bytes(
    const uint8_t in[PersistedDirCursorStore::kCopyBytes],
    PersistedDirCursorStore::CursorRecord *rec_out, uint64_t *seq_out,
    bool *occupied_out) {
  if (oplog_le::get_u32(in + 0) != PersistedDirCursorStore::kCopyMagic) {
    return false;
  }
  const uint32_t mlen = oplog_le::get_u32(in + 40);
  if (mlen > PersistedDirCursorStore::kMaxMarkerBytes) return false;
  const uint32_t stored = oplog_le::get_u32(in + 44);
  uint8_t tmp[PersistedDirCursorStore::kCopyBytes];
  std::memcpy(tmp, in, PersistedDirCursorStore::kCopyBytes);
  oplog_le::put_u32(tmp + 44, 0u);
  if (oplog_le::crc32c_sw(tmp, PersistedDirCursorStore::kCopyBytes) != stored) {
    return false;
  }
  const uint64_t seq = oplog_le::get_u64(in + 8);
  if (seq == 0) return false;
  const uint32_t flags = oplog_le::get_u32(in + 4);
  if (seq_out) *seq_out = seq;
  if (occupied_out) *occupied_out = (flags & 1u) != 0;
  if (rec_out) {
    rec_out->fh = oplog_le::get_u64(in + 16);
    rec_out->dir_nodeid = oplog_le::get_u64(in + 24);
    rec_out->offset = oplog_le::get_u64(in + 32);
    rec_out->is_eof = (flags & 2u) != 0;
    rec_out->last_marker_name.assign(reinterpret_cast<const char *>(in + 64),
                                     mlen);
  }
  return true;
}

}  // namespace

OfflineCacheInspector::Report OfflineCacheInspector::inspect_global_meta(
    const std::string &bytes) {
  Report rep;
  rep.kind = "global_meta";
  rep.format_magic = "OSGMETA1";
  rep.format_version = GlobalMetaStore::kFormatVersion;
  if (bytes.size() < GlobalMetaStore::kFileBytes) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.dual_corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSGMETA1 meta file (< 8192 bytes)";
    return rep;
  }
  const auto *slot_a = reinterpret_cast<const uint8_t *>(bytes.data());
  const auto *slot_b = slot_a + GlobalMetaStore::kSlotBytes;

  GlobalMetaStore::MetaState sa{}, sb{};
  uint64_t seq_a = 0, seq_b = 0;
  const bool va = GlobalMetaStore::decode_meta(slot_a, &sa, &seq_a) && seq_a > 0;
  const bool vb = GlobalMetaStore::decode_meta(slot_b, &sb, &seq_b) && seq_b > 0;
  const bool a_zero = oplog_le::is_all_zero(slot_a, GlobalMetaStore::kSlotBytes);
  const bool b_zero = oplog_le::is_all_zero(slot_b, GlobalMetaStore::kSlotBytes);

  if (!va && !vb) {
    if (oplog_le::get_u64(slot_a) == GlobalMetaStore::kMagic) {
      rep.format_version = oplog_le::get_u32(slot_a + 8);
    } else if (oplog_le::get_u64(slot_b) == GlobalMetaStore::kMagic) {
      rep.format_version = oplog_le::get_u32(slot_b + 8);
    }
    uint64_t bad = (!a_zero ? 1u : 0u) + (!b_zero ? 1u : 0u);
    if (bad == 0) bad = 2;
    rep.total_records = bad;
    rep.corrupt_records = bad;
    rep.corrupt_slots = bad;
    rep.dual_corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "both OSGMETA1 A/B slots failed CRC32C/version verification";
    return rep;
  }
  if (va && vb && seq_a == seq_b) {
    rep.total_records = 2;
    rep.corrupt_records = 2;
    rep.corrupt_slots = 2;
    rep.dual_corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "equal-seq OSGMETA1 A/B corruption: seq=" +
                 std::to_string(seq_a);
    return rep;
  }

  if (va) {
    rep.total_records++;
    rep.valid_records++;
    rep.valid_slots++;
  } else if (!a_zero) {
    rep.total_records++;
    rep.corrupt_slots++;
    rep.torn_copies++;
  }
  if (vb) {
    rep.total_records++;
    rep.valid_records++;
    rep.valid_slots++;
  } else if (!b_zero) {
    rep.total_records++;
    rep.corrupt_slots++;
    rep.torn_copies++;
  }

  const bool a_wins = va && (!vb || seq_a > seq_b);
  const GlobalMetaStore::MetaState &win = a_wins ? sa : sb;
  const uint64_t win_seq = a_wins ? seq_a : seq_b;
  rep.ok = true;
  rep.healthy = true;
  rep.detail = "mount_id=" + std::to_string(win.mount_id) +
               " epoch=" + std::to_string(win.epoch) +
               " max_nodeid=" + std::to_string(win.max_nodeid) +
               " seq=" + std::to_string(win_seq) +
               " valid_slots=" + std::to_string(rep.valid_slots) +
               " torn_copies=" + std::to_string(rep.torn_copies);
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_oplog_table(
    const std::string &bytes) {
  Report rep;
  rep.kind = "oplog_table";
  rep.format_magic = "OSOPLOG1";
  if (bytes.size() < OpLogStore::kTableHeaderBytes) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSOPLOG1 table header (< 4096 bytes)";
    return rep;
  }

  const auto *h = reinterpret_cast<const uint8_t *>(bytes.data());
  const uint64_t magic = oplog_le::get_u64(h + 0);
  const uint16_t ver = oplog_le::get_u16(h + 8);
  const uint16_t slot_sz = oplog_le::get_u16(h + 10);
  const uint32_t stored_crc = oplog_le::get_u32(h + 12);
  const uint64_t mount_id = oplog_le::get_u64(h + 16);
  const uint64_t capacity = oplog_le::get_u64(h + 24);
  rep.format_version = ver;

  uint8_t htmp[32];
  std::memcpy(htmp, h, 32);
  oplog_le::put_u32(htmp + 12, 0u);
  if (magic != OpLogStore::kTableMagic || ver != OpLogStore::kFormatVersion ||
      slot_sz != static_cast<uint16_t>(OpLogStore::kSlotSize) ||
      oplog_le::crc32c_sw(htmp, 32) != stored_crc || capacity == 0) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "invalid OSOPLOG1 table header magic/version/CRC32C";
    return rep;
  }

  const size_t max_slots =
      (bytes.size() - OpLogStore::kTableHeaderBytes) / OpLogStore::kSlotSize;
  if (capacity > static_cast<uint64_t>(max_slots)) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSOPLOG1 slot payload: capacity=" +
                 std::to_string(capacity) +
                 " avail_slots=" + std::to_string(max_slots);
    return rep;
  }

  std::unordered_set<OpLogStore::Key, OpLogStore::KeyHash> seen_active;
  uint64_t ready_cnt = 0;
  uint64_t done_cnt = 0;
  for (uint64_t idx = 0; idx < capacity; ++idx) {
    const size_t base_off = OpLogStore::kTableHeaderBytes +
                            static_cast<size_t>(idx) * OpLogStore::kSlotSize;
    const uint8_t *copy_a = h + base_off;
    const uint8_t *copy_b = copy_a + OpLogStore::kRecordSize;
    OpLogStore::Record ra{}, rb{};
    uint64_t sa = 0, sb = 0;
    const bool va = decode_oplog_record_bytes(copy_a, &ra, &sa);
    const bool vb = decode_oplog_record_bytes(copy_b, &rb, &sb);
    const bool za = oplog_le::is_all_zero(copy_a, OpLogStore::kRecordSize);
    const bool zb = oplog_le::is_all_zero(copy_b, OpLogStore::kRecordSize);

    if (!va && !vb) {
      if (za && zb) continue;
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if (va && vb && sa == sb) {
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if ((!va && !za) || (!vb && !zb)) {
      rep.torn_copies++;
      rep.corrupt_slots++;
    }
    const OpLogStore::Record &win = (va && (!vb || sa > sb)) ? ra : rb;
    rep.total_records++;
    if (win.status == OpLogStore::OpStatus::kReady ||
        win.status == OpLogStore::OpStatus::kDone) {
      if (!seen_active.insert(win.key).second) {
        rep.corrupt_records++;
        rep.corrupt_slots++;
        continue;
      }
      if (win.status == OpLogStore::OpStatus::kReady) {
        ready_cnt++;
      } else {
        done_cnt++;
      }
    }
    rep.valid_records++;
    rep.valid_slots++;
  }

  rep.ok = (rep.corrupt_records == 0 && rep.dual_corrupt_slots == 0);
  rep.healthy = rep.ok;
  rep.detail = "mount_id=" + std::to_string(mount_id) +
               " capacity=" + std::to_string(capacity) +
               " valid_slots=" + std::to_string(rep.valid_slots) +
               " ready=" + std::to_string(ready_cnt) +
               " done=" + std::to_string(done_cnt) +
               " torn_copies=" + std::to_string(rep.torn_copies) +
               " dual_corrupt_slots=" +
               std::to_string(rep.dual_corrupt_slots);
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_dir_cursor_store(
    const std::string &bytes) {
  Report rep;
  rep.kind = "dir_cursor_store";
  rep.format_magic = "OSDIRCUR";
  if (bytes.size() < PersistedDirCursorStore::kHeaderBytes) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSDIRCUR header (< 4096 bytes)";
    return rep;
  }

  const auto *h = reinterpret_cast<const uint8_t *>(bytes.data());
  const uint64_t magic = oplog_le::get_u64(h + 0);
  const uint64_t raw_cap = oplog_le::get_u64(h + 8);
  const uint32_t hdr_ver = oplog_le::get_u32(h + 16);
  const uint32_t stored_crc = oplog_le::get_u32(h + 20);
  rep.format_version = hdr_ver;

  bool hdr_ok = (magic == PersistedDirCursorStore::kFileMagic && raw_cap > 0);
  if (hdr_ok) {
    if (hdr_ver == PersistedDirCursorStore::kHeaderVersion) {
      hdr_ok = (oplog_le::crc32c_sw(h, 20) == stored_crc);
    } else if (!(hdr_ver == 0 && stored_crc == 0)) {
      hdr_ok = false;
    }
  }
  if (!hdr_ok) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "invalid OSDIRCUR header magic/version/CRC32C";
    return rep;
  }

  const size_t max_slots =
      (bytes.size() - PersistedDirCursorStore::kHeaderBytes) /
      PersistedDirCursorStore::kSlotBytes;
  if (raw_cap > static_cast<uint64_t>(max_slots)) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSDIRCUR slot payload: capacity=" +
                 std::to_string(raw_cap) +
                 " avail_slots=" + std::to_string(max_slots);
    return rep;
  }

  std::unordered_set<uint64_t> seen_active_fhs;
  uint64_t active_cursors = 0;
  for (uint64_t idx = 0; idx < raw_cap; ++idx) {
    const size_t base = PersistedDirCursorStore::kHeaderBytes +
                        static_cast<size_t>(idx) *
                            PersistedDirCursorStore::kSlotBytes;
    const uint8_t *ca = h + base;
    const uint8_t *cb = ca + PersistedDirCursorStore::kCopyBytes;
    PersistedDirCursorStore::CursorRecord ra{}, rb{};
    uint64_t sa = 0, sb = 0;
    bool oa = false, ob = false;
    const bool va = decode_dir_cursor_copy_bytes(ca, &ra, &sa, &oa);
    const bool vb = decode_dir_cursor_copy_bytes(cb, &rb, &sb, &ob);
    const bool za = oplog_le::is_all_zero(ca, PersistedDirCursorStore::kCopyBytes);
    const bool zb = oplog_le::is_all_zero(cb, PersistedDirCursorStore::kCopyBytes);

    if (!va && !vb) {
      if (za && zb) continue;
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if (va && vb && sa == sb) {
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if ((!va && !za) || (!vb && !zb)) {
      rep.torn_copies++;
      rep.corrupt_slots++;
    }
    const bool a_wins = va && (!vb || sa > sb);
    const PersistedDirCursorStore::CursorRecord &win = a_wins ? ra : rb;
    const bool occ = a_wins ? oa : ob;
    rep.total_records++;
    if (occ) {
      if (win.fh == 0 || !seen_active_fhs.insert(win.fh).second) {
        rep.corrupt_records++;
        rep.corrupt_slots++;
        continue;
      }
      active_cursors++;
    }
    rep.valid_records++;
    rep.valid_slots++;
  }

  rep.ok = (rep.corrupt_records == 0 && rep.dual_corrupt_slots == 0);
  rep.healthy = rep.ok;
  rep.detail = "header_v=" + std::to_string(hdr_ver) +
               " capacity=" + std::to_string(raw_cap) +
               " valid_slots=" + std::to_string(rep.valid_slots) +
               " active_cursors=" + std::to_string(active_cursors) +
               " torn_copies=" + std::to_string(rep.torn_copies) +
               " dual_corrupt_slots=" +
               std::to_string(rep.dual_corrupt_slots);
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_mmap_nodetable(
    const std::string &bytes) {
  Report rep;
  rep.kind = "mmap_nodetable";
  rep.format_magic = "OSNDTBL1";
  if (bytes.size() < MmapNodeTable::kDualHeaderBytes) {
    rep.corrupt_records = 1;
    rep.corrupt_slots = 1;
    rep.dual_corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSNDTBL1 header";
    return rep;
  }

  MmapNodeTable::SuperHeader ha{}, hb{};
  std::memcpy(&ha, bytes.data(), sizeof(ha));
  std::memcpy(&hb, bytes.data() + MmapNodeTable::kHeaderSlotBytes, sizeof(hb));
  const auto *raw_a = reinterpret_cast<const uint8_t *>(bytes.data());
  const auto *raw_b = raw_a + MmapNodeTable::kHeaderSlotBytes;
  const bool ha_zero = oplog_le::is_all_zero(raw_a, sizeof(ha));
  const bool hb_zero = oplog_le::is_all_zero(raw_b, sizeof(hb));

  const bool va_ok = (ha.magic == MmapNodeTable::kMagic &&
                      ha.version == MmapNodeTable::kVersion && ha.seq > 0 &&
                      ha.crc32 == ha.compute_crc());
  const bool vb_ok = (hb.magic == MmapNodeTable::kMagic &&
                      hb.version == MmapNodeTable::kVersion && hb.seq > 0 &&
                      hb.crc32 == hb.compute_crc());

  if (!va_ok && !vb_ok) {
    const bool saw_magic =
        (ha.magic == MmapNodeTable::kMagic || hb.magic == MmapNodeTable::kMagic);
    if (saw_magic) {
      rep.format_version =
          (ha.magic == MmapNodeTable::kMagic) ? ha.version : hb.version;
      rep.total_records =
          (ha.magic == MmapNodeTable::kMagic ? 1u : 0u) +
          (hb.magic == MmapNodeTable::kMagic ? 1u : 0u);
      rep.corrupt_records = rep.total_records;
      rep.corrupt_slots = rep.total_records;
      rep.dual_corrupt_slots = 1;
      rep.ok = false;
      rep.healthy = false;
      rep.detail = "both OSNDTBL1 SuperHeaders failed version/CRC32 verification";
      return rep;
    }
    // Legacy ASCII "OSNDTBL1" 64-byte header compatibility fallback.
    int legacy_valid = 0;
    for (size_t off : {size_t{0}, size_t{2048}}) {
      if (bytes.size() < off + 64) continue;
      if (std::memcmp(bytes.data() + off, "OSNDTBL1", 8) != 0) continue;
      uint32_t stored_crc = 0;
      std::memcpy(&stored_crc, bytes.data() + off + 60, 4);
      uint32_t calc = DiskCachePageCrcVerifier::crc32c(bytes.data() + off, 60);
      rep.total_records++;
      if (stored_crc == calc) {
        legacy_valid++;
        rep.valid_records++;
      } else {
        rep.corrupt_records++;
      }
    }
    rep.format_version = 1;
    rep.ok = (legacy_valid >= 1);
    rep.healthy = rep.ok;
    rep.detail = "valid_headers=" + std::to_string(legacy_valid) +
                 " seq=0 active_nodes=0";
    return rep;
  }

  if (va_ok && vb_ok && ha.seq == hb.seq) {
    rep.format_version = ha.version;
    rep.total_records = 2;
    rep.corrupt_records = 2;
    rep.corrupt_slots = 2;
    rep.dual_corrupt_slots = 1;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "equal-seq OSNDTBL1 SuperHeader corruption: seq=" +
                 std::to_string(ha.seq);
    return rep;
  }

  int valid_hdrs = 0;
  if (va_ok) {
    valid_hdrs++;
    rep.total_records++;
    rep.valid_records++;
  } else if (!ha_zero) {
    rep.total_records++;
    rep.torn_copies++;
    rep.corrupt_slots++;
  }
  if (vb_ok) {
    valid_hdrs++;
    rep.total_records++;
    rep.valid_records++;
  } else if (!hb_zero) {
    rep.total_records++;
    rep.torn_copies++;
    rep.corrupt_slots++;
  }

  const MmapNodeTable::SuperHeader &chosen =
      (va_ok && (!vb_ok || ha.seq >= hb.seq)) ? ha : hb;
  rep.format_version = chosen.version;

  size_t page_sz = 4096;
  if (chosen.page_size >= 4096 &&
      (chosen.page_size & (chosen.page_size - 1u)) == 0) {
    page_sz = static_cast<size_t>(chosen.page_size);
  }
  const size_t header_region_bytes =
      ((MmapNodeTable::kDualHeaderBytes + page_sz - 1) / page_sz) * page_sz;
  const size_t avail_slots =
      (bytes.size() > header_region_bytes)
          ? (bytes.size() - header_region_bytes) /
                sizeof(MmapNodeTable::NodeSlotAB)
          : 0;
  if (chosen.slot_capacity > static_cast<uint64_t>(avail_slots)) {
    rep.corrupt_records++;
    rep.corrupt_slots++;
    rep.ok = false;
    rep.healthy = false;
    rep.detail = "truncated OSNDTBL1 v2 NodeSlotAB payload: slot_capacity=" +
                 std::to_string(chosen.slot_capacity) +
                 " avail_slots=" + std::to_string(avail_slots);
    return rep;
  }

  std::unordered_set<uint64_t> seen_live_nodeids;
  uint64_t occupied_slots = 0;
  for (uint64_t idx = 0; idx < chosen.slot_capacity; ++idx) {
    const size_t off =
        header_region_bytes +
        static_cast<size_t>(idx) * sizeof(MmapNodeTable::NodeSlotAB);
    MmapNodeTable::NodeSlotAB ab{};
    std::memcpy(&ab, bytes.data() + off, sizeof(ab));
    const auto *c0 = reinterpret_cast<const uint8_t *>(&ab.copies[0]);
    const auto *c1 = reinterpret_cast<const uint8_t *>(&ab.copies[1]);
    const bool z0 = oplog_le::is_all_zero(c0, sizeof(MmapNodeTable::NodeSlot));
    const bool z1 = oplog_le::is_all_zero(c1, sizeof(MmapNodeTable::NodeSlot));
    const bool v0 = (ab.copies[0].slot_seq > 0 &&
                     ab.copies[0].crc32 == ab.copies[0].compute_crc());
    const bool v1 = (ab.copies[1].slot_seq > 0 &&
                     ab.copies[1].crc32 == ab.copies[1].compute_crc());

    if (!v0 && !v1) {
      if (z0 && z1) continue;
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if (v0 && v1 && ab.copies[0].slot_seq == ab.copies[1].slot_seq) {
      rep.total_records++;
      rep.corrupt_records++;
      rep.corrupt_slots++;
      rep.dual_corrupt_slots++;
      continue;
    }
    if ((!v0 && !z0) || (!v1 && !z1)) {
      rep.torn_copies++;
      rep.corrupt_slots++;
    }
    const MmapNodeTable::NodeSlot &win =
        (v0 && (!v1 || ab.copies[0].slot_seq > ab.copies[1].slot_seq))
            ? ab.copies[0]
            : ab.copies[1];
    rep.total_records++;
    if ((win.flags & MmapNodeTable::kFlagOccupied) != 0) {
      if (win.nodeid == 0 || !seen_live_nodeids.insert(win.nodeid).second) {
        rep.corrupt_records++;
        rep.corrupt_slots++;
        continue;
      }
      occupied_slots++;
    }
    rep.valid_records++;
    rep.valid_slots++;
  }

  rep.ok = (valid_hdrs >= 1 && rep.corrupt_records == 0 &&
            rep.dual_corrupt_slots == 0);
  rep.healthy = rep.ok;
  rep.detail = "valid_headers=" + std::to_string(valid_hdrs) +
               " seq=" + std::to_string(chosen.seq) +
               " active_nodes=" + std::to_string(chosen.active_nodes) +
               " occupied_slots=" + std::to_string(occupied_slots) +
               " valid_slots=" + std::to_string(rep.valid_slots) +
               " torn_copies=" + std::to_string(rep.torn_copies) +
               " dual_corrupt_slots=" +
               std::to_string(rep.dual_corrupt_slots);
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_nodetable_wal(
    const std::string &bytes) {
  Report rep;
  rep.kind = "nodetable_wal";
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
  rep.format_magic = "NJWL";
  rep.format_version = 1;
  rep.ok = (rep.corrupt_records == 0 && rep.valid_records > 0);
  rep.healthy = rep.ok;
  rep.detail = "nodetable_wal_records=" + std::to_string(rep.valid_records) +
               " corrupt=" + std::to_string(rep.corrupt_records);
  return rep;
}

bool OfflineCacheInspector::is_valid_json_object_line(const std::string &line) {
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

OfflineCacheInspector::Report OfflineCacheInspector::inspect_cd_journal(
    const std::string &bytes) {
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
  rep.healthy = rep.ok;
  rep.detail = "cd_journal records=" + std::to_string(rep.valid_records);
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::export_verified_framed_pages(
    const std::string &src_path, const std::string &dst_path) {
  // P78 (G71-P2-07): Streaming 64 KiB verified page export (zero whole-file RAM).
  Report rep;
  rep.kind = "framed_disk_cache";
  rep.mode = "export";
  if (dst_path.empty()) {
    rep.detail = "export requires --export-to <output_path>";
    return rep;
  }
  uint64_t file_size = 0;
  if (!read_file_size(src_path, &file_size)) {
    rep.detail = "cannot open source file: " + src_path;
    return rep;
  }
  std::ifstream ifs(src_path, std::ios::binary);
  if (!ifs.is_open()) {
    rep.detail = "cannot open source file: " + src_path;
    return rep;
  }
  int out_fd = ::open(dst_path.c_str(),
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      0600);
  if (out_fd < 0) {
    rep.detail = "cannot safely create export target (O_EXCL|O_NOFOLLOW): " +
                 dst_path;
    return rep;
  }
  std::vector<char> chunk(kStreamChunkBytes);
  uint64_t off = 0;
  uint64_t exported = 0;
  bool write_failed = false;
  while (off < file_size) {
    if (file_size - off < sizeof(DiskCachePageHeader)) {
      rep.corrupt_records++;
      break;
    }
    DiskCachePageHeader hdr{};
    if (!read_exact_stream(ifs, &hdr, sizeof(hdr))) {
      rep.corrupt_records++;
      break;
    }
    if (hdr.magic != DiskCachePageHeader::kMagic ||
        DiskCachePageCrcVerifier::compute_header_crc(hdr) !=
            hdr.header_crc32c ||
        hdr.data_len > kMaxFramedPageBytes ||
        file_size - off - sizeof(hdr) < hdr.data_len) {
      rep.corrupt_records++;
      break;
    }
    rep.total_records++;
    uint32_t data_crc = 0;
    uint32_t rem = hdr.data_len;
    bool io_err = false;
    while (rem > 0) {
      size_t want = std::min<size_t>(rem, chunk.size());
      if (!read_exact_stream(ifs, chunk.data(), want)) {
        io_err = true;
        break;
      }
      data_crc = DiskCachePageCrcVerifier::crc32c(chunk.data(), want, data_crc);
      const char *p = chunk.data();
      size_t wrem = want;
      while (wrem > 0) {
        ssize_t w = ::write(out_fd, p, wrem);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
          write_failed = true;
          break;
        }
        p += w;
        wrem -= static_cast<size_t>(w);
      }
      if (write_failed) break;
      rem -= static_cast<uint32_t>(want);
    }
    if (io_err || write_failed || data_crc != hdr.data_crc32c) {
      rep.corrupt_records++;
      break;
    }
    exported += hdr.data_len;
    rep.valid_records++;
    off += sizeof(hdr) + hdr.data_len;
  }
  bool sync_ok = (::fdatasync(out_fd) == 0);
  bool close_ok = (::close(out_fd) == 0);
  if (rep.corrupt_records > 0 || rep.valid_records == 0 || write_failed ||
      !sync_ok || !close_ok) {
    (void)::unlink(dst_path.c_str());
    rep.ok = false;
    rep.detail = "export aborted and unlinked partial target: " + dst_path;
    return rep;
  }
  rep.repaired_bytes = exported;
  rep.ok = true;
  rep.healthy = true;
  rep.detail = "exported_bytes=" + std::to_string(exported) + " to " + dst_path;
  return rep;
}

bool OfflineCacheInspector::verify_remote_reconcile(const std::string &path,
                                                    const RunOptions &opts,
                                                    Report *rep) {
  // P70 (G63-P1-28): Streaming bounded verification (zero whole-file RAM OOM!)
  // and exact ETag sidecar / structured header key match (no raw payload
  // `bytes.find(etag)` false positives!).
  if (!opts.expected_etag.empty()) {
    auto trim_etag = [](std::string s) {
      while (!s.empty() && (s.back() == '\r' || s.back() == '\n' ||
                            s.back() == ' ' || s.back() == '\t' ||
                            s.back() == '"')) {
        s.pop_back();
      }
      size_t start = 0;
      while (start < s.size() &&
             (s[start] == ' ' || s[start] == '\t' || s[start] == '"')) {
        ++start;
      }
      return s.substr(start);
    };
    const std::string want_etag = trim_etag(opts.expected_etag);
    bool etag_matched = false;
    {
      std::ifstream efs(path + ".etag");
      if (efs.is_open()) {
        std::string sidecar_etag;
        std::getline(efs, sidecar_etag);
        etag_matched = (trim_etag(sidecar_etag) == want_etag);
      }
    }
    if (!etag_matched && rep->kind == "cd_journal") {
      // Only check structured JSON ETag fields line-by-line (bounded stream).
      std::ifstream ifs(path, std::ios::binary);
      std::string line;
      size_t lines_checked = 0;
      const std::string p1 = "\"etag\":\"" + want_etag + "\"";
      const std::string p2 = "\"remote_version\":\"" + want_etag + "\"";
      const std::string p3 = "\"expected_version\":\"" + want_etag + "\"";
      while (std::getline(ifs, line) && lines_checked++ < 100000) {
        if (line.find(p1) != std::string::npos ||
            line.find(p2) != std::string::npos ||
            line.find(p3) != std::string::npos) {
          etag_matched = true;
          break;
        }
      }
    }
    if (!etag_matched) {
      rep->ok = false;
      rep->detail +=
          " (remote ETag mismatch: expected " + opts.expected_etag + ")";
      return false;
    }
    rep->detail += "; etag_reconciled=" + want_etag;
  }
  if (opts.has_expected_crc64) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
      rep->ok = false;
      return false;
    }
    uint64_t calc = 0;
    std::vector<char> chunk(65536);
    if (rep->kind == "framed_disk_cache") {
      while (true) {
        DiskCachePageHeader hdr{};
        if (!ifs.read(reinterpret_cast<char *>(&hdr), sizeof(hdr))) break;
        if (hdr.magic != DiskCachePageHeader::kMagic ||
            hdr.data_len > (16ULL << 20)) {
          break;
        }
        uint32_t rem = hdr.data_len;
        while (rem > 0) {
          size_t to_read = std::min<size_t>(rem, chunk.size());
          if (!ifs.read(chunk.data(), static_cast<std::streamsize>(to_read))) {
            rem = 0;
            break;
          }
          calc = crc64_ecma(chunk.data(), to_read, calc);
          rem -= static_cast<uint32_t>(to_read);
        }
      }
    } else {
      while (ifs.read(chunk.data(), static_cast<std::streamsize>(chunk.size())) ||
             ifs.gcount() > 0) {
        calc = crc64_ecma(chunk.data(), static_cast<size_t>(ifs.gcount()), calc);
        if (ifs.eof()) break;
      }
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

OfflineCacheInspector::Report OfflineCacheInspector::run_directory_mode(
    const std::string &dir_path, Mode mode, const RunOptions &opts) {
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
        if (n == "meta" ||
            (n.size() >= 9 && n.substr(n.size() - 9) == ".odcp_crc") ||
            (n.size() >= 4 && n.substr(n.size() - 4) == ".wal") ||
            (n.size() >= 5 && n.substr(n.size() - 5) == ".slot") ||
            (n.size() >= 8 && n.substr(n.size() - 8) == ".journal") ||
            (n.size() >= 6 && n.substr(n.size() - 6) == ".table") ||
            (n.size() >= 5 && n.substr(n.size() - 5) == ".mmap") ||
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
  bool all_sub_ok = true;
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
    if (!sub.ok) all_sub_ok = false;
    files_checked++;
    agg.total_records += sub.total_records;
    agg.valid_records += sub.valid_records;
    agg.corrupt_records += sub.corrupt_records;
    agg.valid_slots += sub.valid_slots;
    agg.corrupt_slots += sub.corrupt_slots;
    agg.dual_corrupt_slots += sub.dual_corrupt_slots;
    agg.torn_copies += sub.torn_copies;
    agg.repaired_bytes += sub.repaired_bytes;
  }
  if (mode == Mode::kAbandon) {
    const std::string mark = dir_path + "/.cache_abandoned";
    std::ofstream ofs(mark, std::ios::binary | std::ios::trunc);
    if (ofs.is_open()) {
      ofs << "abandoned_files=" << files_abandoned << "\n";
    }
    agg.ok = true;
    agg.healthy = true;
    agg.abandoned = true;
    agg.detail = "abandoned_files=" + std::to_string(files_abandoned);
    return agg;
  }
  agg.ok = (agg.corrupt_records == 0 && agg.dual_corrupt_slots == 0 &&
            all_sub_ok);
  agg.healthy = agg.ok;
  agg.detail = "files_checked=" + std::to_string(files_checked) +
               " valid_slots=" + std::to_string(agg.valid_slots) +
               " corrupt_slots=" + std::to_string(agg.corrupt_slots) +
               " dual_corrupt_slots=" +
               std::to_string(agg.dual_corrupt_slots);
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
      agg.healthy = false;
      agg.detail += " (failed to write dir seal marker)";
    }
  }
  return agg;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_framed_pages(
    const std::string &path, const std::string &bytes, bool repair) {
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
  rep.format_magic = "ODCP";
  rep.format_version = 1;
  rep.ok = (rep.corrupt_records == 0);
  rep.healthy = rep.ok;
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_crc_sidecar(
    const std::string &path, const std::string &bytes, bool repair) {
  Report rep;
  rep.kind = "disk_cache_crc_sidecar";
  rep.format_magic = "ODCP";
  rep.format_version = 1;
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
  rep.healthy = rep.ok;
  return rep;
}

uint32_t OfflineCacheInspector::compute_ieee_crc32(const uint8_t *data,
                                                   size_t len) {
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

bool OfflineCacheInspector::validate_slot_copy_crc(const uint8_t *copy_bytes,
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

OfflineCacheInspector::Report OfflineCacheInspector::inspect_slot_table(
    const std::string &bytes) {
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
  if (std::memcmp(bytes.data(), "OSSFSPS1", 8) != 0 || format_version == 0 ||
      slot_stride != MmapPersistSlotTable::kSlotPairBytes) {
    rep.corrupt_records = 1;
    rep.detail = "invalid slot table header magic/version/stride";
    return rep;
  }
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
    const auto *c0 = reinterpret_cast<const uint8_t *>(bytes.data() + pair_off);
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
  rep.format_magic = "OSSFSPS1";
  rep.format_version = format_version;
  rep.valid_slots = rep.valid_records;
  rep.corrupt_slots = rep.corrupt_records + torn_copies;
  rep.dual_corrupt_slots = rep.corrupt_records;
  rep.torn_copies = torn_copies;
  rep.ok = (rep.corrupt_records == 0);
  rep.healthy = rep.ok;
  rep.detail = "slot table header & CRC32 records verified (v=" +
               std::to_string(format_version) +
               ", watermark=" + std::to_string(watermark) +
               ", torn_copies=" + std::to_string(torn_copies) + ")";
  return rep;
}

OfflineCacheInspector::Report OfflineCacheInspector::inspect_unlink_wal(
    const std::string &bytes) {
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
  rep.healthy = rep.ok;
  rep.detail = "uncommitted_intents=" + std::to_string(uncommitted.size());
  return rep;
}

std::string OfflineCacheInspector::dump_records_json(const std::string &path,
                                                     size_t max_records) {
  // P78 (G71-P2-07): Streaming bounded 64 KiB record dump (no whole-file RAM).
  uint64_t file_size = 0;
  if (!read_file_size(path, &file_size)) {
    return "{\"ok\":false,\"error\":\"cannot open file\",\"records\":[]}";
  }
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    return "{\"ok\":false,\"error\":\"cannot open file\",\"records\":[]}";
  }
  const size_t probe_want =
      static_cast<size_t>(std::min<uint64_t>(file_size, 4096ULL));
  std::string probe(probe_want, '\0');
  if (probe_want > 0) {
    ifs.read(probe.data(), static_cast<std::streamsize>(probe_want));
    probe.resize(static_cast<size_t>(ifs.gcount()));
  }

  std::ostringstream out;
  out << "{\"path\":\"";
  for (char c : path) {
    if (c == '"' || c == '\\') out << '\\';
    out << c;
  }
  out << "\",\"records\":[";
  size_t emitted = 0;

  if (file_size >= MmapPersistSlotTable::kHeaderBytes &&
      probe.size() >= MmapPersistSlotTable::kHeaderBytes &&
      std::memcmp(probe.data(), "OSSFSPS1", 8) == 0) {
    uint64_t slot_count = 0;
    std::memcpy(&slot_count, probe.data() + 16, 8);
    const uint64_t max_slots =
        (file_size - MmapPersistSlotTable::kHeaderBytes) /
        MmapPersistSlotTable::kSlotPairBytes;
    const uint64_t limit = std::min<uint64_t>(slot_count, max_slots);
    ifs.clear();
    ifs.seekg(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes),
              std::ios::beg);
    std::vector<uint8_t> pair_buf(MmapPersistSlotTable::kSlotPairBytes);
    for (uint64_t i = 0; i < limit && emitted < max_records; ++i) {
      if (!read_exact_stream(ifs, pair_buf.data(), pair_buf.size())) break;
      const uint8_t *c0 = pair_buf.data();
      const uint8_t *c1 = pair_buf.data() + MmapPersistSlotTable::kSlotCopyBytes;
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
      out << "{\"slot\":" << i << ",\"seq\":" << bseq << ",\"nodeid\":" << nodeid
          << ",\"size\":" << size << ",\"path\":\"";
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

  if (probe.rfind("PREPARE ", 0) == 0 || probe.rfind("COMMIT ", 0) == 0) {
    ifs.clear();
    ifs.seekg(0, std::ios::beg);
    std::string line;
    while (std::getline(ifs, line) && emitted < max_records) {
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

  ifs.clear();
  ifs.seekg(0, std::ios::beg);
  std::vector<char> chunk(kStreamChunkBytes);
  uint64_t pos = 0;
  while (pos + sizeof(DiskCachePageHeader) <= file_size &&
         emitted < max_records) {
    DiskCachePageHeader hdr{};
    if (!read_exact_stream(ifs, &hdr, sizeof(hdr))) break;
    if (hdr.magic != DiskCachePageHeader::kMagic) break;
    uint64_t rec_len = sizeof(hdr) + static_cast<uint64_t>(hdr.data_len);
    bool intact = false;
    if (hdr.data_len <= kMaxFramedPageBytes && pos + rec_len <= file_size &&
        DiskCachePageCrcVerifier::compute_header_crc(hdr) == hdr.header_crc32c) {
      uint32_t data_crc = 0;
      uint32_t rem = hdr.data_len;
      bool io_err = false;
      while (rem > 0) {
        size_t want = std::min<size_t>(rem, chunk.size());
        if (!read_exact_stream(ifs, chunk.data(), want)) {
          io_err = true;
          break;
        }
        data_crc = DiskCachePageCrcVerifier::crc32c(chunk.data(), want, data_crc);
        rem -= static_cast<uint32_t>(want);
      }
      intact = (!io_err && data_crc == hdr.data_crc32c);
    }
    if (emitted > 0) out << ',';
    out << "{\"offset\":" << pos << ",\"page_index\":" << hdr.page_idx
        << ",\"data_len\":" << hdr.data_len << ",\"valid\":"
        << (intact ? "true" : "false") << "}";
    ++emitted;
    if (pos + rec_len > file_size || hdr.data_len > kMaxFramedPageBytes) break;
    pos += rec_len;
  }
  out << "],\"kind\":\"disk_cache_pages\",\"emitted\":" << emitted
      << ",\"ok\":true}";
  return out.str();
}

// ---------------------------------------------------------------------------
// PeriodicTaskScheduler
// ---------------------------------------------------------------------------
void PeriodicTaskScheduler::Handle::cancel() {
  if (!st_) return;
  std::lock_guard<std::mutex> lk(st_->state_mu);
  st_->cancelled = true;
}

void PeriodicTaskScheduler::Handle::cancel_and_wait() {
  if (!st_) return;
  // P76 (G71-P1-23): First mark cancelled, then purge any queued copies from
  // `async_queue_` (decrementing `running_count`) AND check whether the caller
  // is an async worker thread so worker self-wait can NEVER deadlock!
  {
    std::lock_guard<std::mutex> lk(st_->state_mu);
    st_->cancelled = true;
  }
  bool caller_is_async_worker = false;
  uint32_t purged = 0;
  if (auto pool = st_->async_pool.lock()) {
    std::lock_guard<std::mutex> plk(pool->mu);
    const auto self_tid = std::this_thread::get_id();
    for (const auto &wtid : pool->worker_tids) {
      if (wtid == self_tid) {
        caller_is_async_worker = true;
        break;
      }
    }
    for (auto it = pool->queue.begin(); it != pool->queue.end();) {
      if (it->get() == st_.get()) {
        it = pool->queue.erase(it);
        ++purged;
      } else {
        ++it;
      }
    }
  }
  {
    std::unique_lock<std::mutex> lk(st_->state_mu);
    if (purged > 0) {
      st_->running_count =
          (st_->running_count > purged) ? (st_->running_count - purged) : 0u;
      if (st_->running_count == 0) {
        st_->running_tid = std::thread::id{};
        st_->state_cv.notify_all();
      }
    }
    const bool same_running_thread =
        (st_->running_count > 0 &&
         st_->running_tid == std::this_thread::get_id());
    if (!same_running_thread && !caller_is_async_worker) {
      st_->state_cv.wait(lk, [&]() { return st_->running_count == 0; });
    }
  }
  st_.reset();
}

void PeriodicTaskScheduler::Handle::update_interval(uint64_t new_interval_ms,
                                                    uint64_t now_ms,
                                                    bool run_soon) {
  if (!st_ || new_interval_ms == 0) return;
  std::lock_guard<std::mutex> lk(st_->state_mu);
  st_->interval_ms = new_interval_ms;
  if (run_soon) {
    st_->next_run_ms = now_ms;
  } else if (now_ms > 0) {
    st_->next_run_ms = now_ms + new_interval_ms;
  }
}

PeriodicTaskScheduler::~PeriodicTaskScheduler() {
  stop_async_workers();
}

void PeriodicTaskScheduler::enable_async_workers(size_t num_workers) {
  std::vector<std::thread> to_rollback;
  {
    std::lock_guard<std::mutex> lk(async_pool_->mu);
    if (!async_workers_.empty()) return;
    async_pool_->stopping = false;
    async_pool_->worker_tids.clear();
    const size_t nw = std::clamp<size_t>(num_workers, 1, 8);
    async_workers_.reserve(nw);
    try {
      for (size_t i = 0; i < nw; ++i) {
        async_workers_.emplace_back([this]() { async_worker_loop(); });
        async_pool_->worker_tids.push_back(async_workers_.back().get_id());
      }
      return;
    } catch (const std::system_error &) {
      // P76 (G71-P1-23): Roll back partially spawned workers cleanly on EAGAIN.
      async_pool_->stopping = true;
      async_pool_->worker_tids.clear();
      to_rollback.swap(async_workers_);
    }
  }
  async_pool_->cv.notify_all();
  for (auto &t : to_rollback) {
    if (t.joinable()) t.join();
  }
}

void PeriodicTaskScheduler::stop_async_workers() {
  std::vector<std::thread> to_join;
  {
    std::lock_guard<std::mutex> lk(async_pool_->mu);
    async_pool_->stopping = true;
    // Release running_count for any queued-but-unstarted tasks so
    // Handle::cancel_and_wait() never hangs on shutdown.
    while (!async_pool_->queue.empty()) {
      auto st = std::move(async_pool_->queue.front());
      async_pool_->queue.pop_front();
      if (st) {
        std::lock_guard<std::mutex> slk(st->state_mu);
        if (st->running_count > 0) st->running_count--;
        if (st->running_count == 0) {
          st->running_tid = std::thread::id{};
          st->state_cv.notify_all();
        }
      }
    }
    async_pool_->worker_tids.clear();
    to_join.swap(async_workers_);
  }
  async_pool_->cv.notify_all();
  for (auto &t : to_join) {
    if (t.joinable()) {
      if (t.get_id() == std::this_thread::get_id()) {
        t.detach();
      } else {
        t.join();
      }
    }
  }
}

void PeriodicTaskScheduler::async_worker_loop() {
#ifdef __linux__
  (void)::pthread_setname_np(::pthread_self(), "ossfs2-ptask");
#endif
  while (true) {
    std::shared_ptr<TaskState> st;
    {
      std::unique_lock<std::mutex> lk(async_pool_->mu);
      async_pool_->cv.wait(lk, [&]() {
        return async_pool_->stopping || !async_pool_->queue.empty();
      });
      if (async_pool_->stopping && async_pool_->queue.empty()) return;
      st = std::move(async_pool_->queue.front());
      async_pool_->queue.pop_front();
    }
    if (!st) continue;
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
    if (run_it) {
      try {
        fn_copy();
      } catch (...) {
      }
    }
    {
      std::lock_guard<std::mutex> slk(st->state_mu);
      if (st->running_count > 0) st->running_count--;
      if (st->running_count == 0) {
        st->running_tid = std::thread::id{};
        st->state_cv.notify_all();
      }
    }
  }
}

size_t PeriodicTaskScheduler::tick_async(uint64_t now_ms) {
  {
    std::lock_guard<std::mutex> lk(async_pool_->mu);
    if (async_workers_.empty()) {
      // Fallback to synchronous tick when async pool isn't enabled.
      return tick(now_ms);
    }
  }
  std::vector<std::shared_ptr<TaskState>> due;
  {
    std::lock_guard<std::mutex> lk(mu_);
    due.reserve(tasks_.size());
    for (auto it = tasks_.begin(); it != tasks_.end();) {
      auto &st = *it;
      std::lock_guard<std::mutex> slk(st->state_mu);
      if (st->cancelled) {
        it = tasks_.erase(it);
        continue;
      }
      // Non-overlapping guard: skip re-dispatching a task already in flight.
      if (now_ms >= st->next_run_ms && st->running_count == 0) {
        st->running_count++;
        st->runs++;
        st->next_run_ms = now_ms + st->interval_ms;
        due.push_back(st);
      }
      ++it;
    }
  }
  if (!due.empty()) {
    std::lock_guard<std::mutex> lk(async_pool_->mu);
    if (!async_pool_->stopping) {
      for (auto &st : due) {
        async_pool_->queue.push_back(std::move(st));
      }
      async_pool_->cv.notify_all();
    } else {
      for (auto &st : due) {
        std::lock_guard<std::mutex> slk(st->state_mu);
        if (st->running_count > 0) st->running_count--;
        if (st->running_count == 0) st->state_cv.notify_all();
      }
      return 0;
    }
  }
  return due.size();
}

PeriodicTaskScheduler::Handle PeriodicTaskScheduler::add_scoped_task(
    std::string name, uint64_t interval_ms, std::function<void()> fn,
    uint64_t phase_offset_ms, uint64_t start_now_ms) {
  if (!fn || interval_ms == 0) return Handle{};
  auto st = std::make_shared<TaskState>();
  st->name = std::move(name);
  st->interval_ms = interval_ms;
  st->next_run_ms = start_now_ms + (phase_offset_ms % interval_ms);
  st->fn = std::move(fn);
  st->async_pool = async_pool_;
  {
    std::lock_guard<std::mutex> lk(mu_);
    tasks_.push_back(st);
  }
  return Handle(std::move(st), /*auto_cancel=*/true);
}

PeriodicTaskScheduler::Handle PeriodicTaskScheduler::add_task(
    std::string name, uint64_t interval_ms, std::function<void()> fn,
    uint64_t phase_offset_ms, uint64_t start_now_ms) {
  if (!fn || interval_ms == 0) return Handle{};
  auto st = std::make_shared<TaskState>();
  st->name = std::move(name);
  st->interval_ms = interval_ms;
  st->next_run_ms = start_now_ms + (phase_offset_ms % interval_ms);
  st->fn = std::move(fn);
  st->async_pool = async_pool_;
  {
    std::lock_guard<std::mutex> lk(mu_);
    tasks_.push_back(st);
  }
  return Handle(std::move(st), /*auto_cancel=*/false);
}

size_t PeriodicTaskScheduler::tick(uint64_t now_ms) {
  // P63 (G63-P0-05): Do NOT pre-increment `running_count` for all due tasks
  // before running any of them — otherwise task A calling `B.cancel_and_wait()`
  // on the same thread deadlocks waiting for B's unstarted `running_count == 1`.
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
        st->next_run_ms = now_ms + st->interval_ms;
        snap.push_back(st);
      }
      ++it;
    }
  }
  size_t ran = 0;
  for (auto &st : snap) {
    std::function<void()> fn_copy;
    bool run_it = false;
    {
      std::lock_guard<std::mutex> slk(st->state_mu);
      if (!st->cancelled && st->fn) {
        fn_copy = st->fn;
        st->running_count++;
        st->runs++;
        st->running_tid = std::this_thread::get_id();
        run_it = true;
      }
    }
    if (!run_it) continue;
    ++ran;
    // P76 (G71-P1-23): RAII finish guard + exception isolation so a throwing
    // synchronous callback NEVER leaves `running_count > 0` and deadlocks
    // `Handle::cancel_and_wait()`!
    struct FinishGuard {
      TaskState *state;
      ~FinishGuard() {
        std::lock_guard<std::mutex> slk(state->state_mu);
        if (state->running_count > 0) state->running_count--;
        if (state->running_count == 0) {
          state->running_tid = std::thread::id{};
          state->state_cv.notify_all();
        }
      }
    } finish_guard{st.get()};
    try {
      fn_copy();
    } catch (...) {
    }
  }
  return ran;
}

size_t PeriodicTaskScheduler::task_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  size_t n = 0;
  for (const auto &st : tasks_) {
    std::lock_guard<std::mutex> slk(st->state_mu);
    if (!st->cancelled) ++n;
  }
  return n;
}

// ---------------------------------------------------------------------------
// SubprocessRunner
// ---------------------------------------------------------------------------
std::string SubprocessRunner::utf8_safe_tail_truncate(std::string_view raw,
                                                      size_t max_bytes,
                                                      bool *truncated_out) {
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

SubprocessRunner::Result SubprocessRunner::run(
    const std::vector<std::string> &argv, uint64_t timeout_ms,
    size_t max_output_bytes) {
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

  // P76 (G71-P1-24): Redirect STDIN to /dev/null and check EVERY posix_spawn_*
  // return code with full resource cleanup on failure.
  posix_spawn_file_actions_t fa;
  int rc = ::posix_spawn_file_actions_init(&fa);
  if (rc != 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    res.spawn_errno = rc;
    return res;
  }
  posix_spawnattr_t attr;
  rc = ::posix_spawnattr_init(&attr);
  if (rc != 0) {
    ::posix_spawn_file_actions_destroy(&fa);
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    res.spawn_errno = rc;
    return res;
  }
  sigset_t empty_mask, default_sigs;
  sigemptyset(&empty_mask);
  sigfillset(&default_sigs);
  if ((rc = ::posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
                                               O_RDONLY, 0)) != 0 ||
      (rc = ::posix_spawn_file_actions_adddup2(&fa, pipefd[1],
                                               STDOUT_FILENO)) != 0 ||
      (rc = ::posix_spawn_file_actions_adddup2(&fa, pipefd[1],
                                               STDERR_FILENO)) != 0 ||
      (rc = ::posix_spawn_file_actions_addclose(&fa, pipefd[0])) != 0 ||
      (rc = ::posix_spawn_file_actions_addclose(&fa, pipefd[1])) != 0 ||
      (rc = ::posix_spawnattr_setsigmask(&attr, &empty_mask)) != 0 ||
      (rc = ::posix_spawnattr_setsigdefault(&attr, &default_sigs)) != 0 ||
      (rc = ::posix_spawnattr_setpgroup(&attr, 0)) != 0 ||
      (rc = ::posix_spawnattr_setflags(
           &attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF |
                      POSIX_SPAWN_SETPGROUP)) != 0) {
    ::posix_spawn_file_actions_destroy(&fa);
    ::posix_spawnattr_destroy(&attr);
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    res.spawn_errno = rc;
    return res;
  }

  std::vector<char *> cargv;
  cargv.reserve(argv.size() + 1);
  for (const auto &a : argv) cargv.push_back(const_cast<char *>(a.c_str()));
  cargv.push_back(nullptr);

  pid_t pid = -1;
  int sret = ::posix_spawnp(&pid, cargv[0], &fa, &attr, cargv.data(), ::environ);
  ::posix_spawn_file_actions_destroy(&fa);
  ::posix_spawnattr_destroy(&attr);
  ::close(pipefd[1]);
  if (sret != 0) {
    ::close(pipefd[0]);
    res.spawn_errno = sret;
    return res;
  }

  auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  std::string raw;
  // Guard against `max_output_bytes * 2 + 4096` unsigned overflow.
  constexpr size_t kMaxRawCapBytes = 64ULL << 20;
  size_t raw_cap = 65536;
  if (max_output_bytes > 0) {
    if (max_output_bytes >= (kMaxRawCapBytes - 4096) / 2) {
      raw_cap = kMaxRawCapBytes;
    } else {
      raw_cap = max_output_bytes * 2 + 4096;
    }
  }
  char buf[4096];
  bool eof = false;
  bool killed_pg = false;
  int status = 0;
  bool reaped = false;
  auto kill_pg_escalated = [&]() {
    if (killed_pg) return;
    killed_pg = true;
    (void)::kill(-pid, SIGTERM);
    (void)::kill(pid, SIGTERM);
    for (int k = 0; k < 20; ++k) {
      pid_t w = ::waitpid(pid, &status, WNOHANG);
      if (w == pid) {
        reaped = true;
        return;
      }
      if (w < 0 && errno != EINTR) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    (void)::kill(-pid, SIGKILL);
    (void)::kill(pid, SIGKILL);
  };
  while (!eof) {
    auto now = std::chrono::steady_clock::now();
    int wait_ms = 0;
    if (timeout_ms > 0) {
      if (now >= deadline) {
        res.timed_out = true;
        // P59 (P2-8) + P76 (G71-P1-24): Kill ENTIRE child process group (-pid)
        // with SIGTERM -> SIGKILL escalation so grandchildren cannot hang wait!
        kill_pg_escalated();
        break;
      }
      wait_ms = static_cast<int>(
          std::min<int64_t>(100, std::chrono::duration_cast<
                                     std::chrono::milliseconds>(deadline - now)
                                     .count()));
    } else {
      wait_ms = 100;
    }
    struct pollfd pfd {};
    pfd.fd = pipefd[0];
    pfd.events = POLLIN;
    int pr = ::poll(&pfd, 1, std::max(1, wait_ms));
    if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL)) &&
        !(pfd.revents & POLLIN)) {
      // P67 (G63-P1-19): Exit immediately on broken/invalid pipe revents
      // instead of busy-looping until timeout.
      eof = true;
      break;
    }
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

  // P76 (G71-P1-24): Poll waitpid(WNOHANG) until deadline expires (in case the
  // child closed stdout/stderr early and kept running), escalating SIGTERM ->
  // SIGKILL to `-pid` on timeout instead of unbounded blocking waitpid(..., 0)!
  while (!reaped) {
    pid_t wr = ::waitpid(pid, &status, timeout_ms > 0 ? WNOHANG : 0);
    if (wr == pid) {
      reaped = true;
      break;
    }
    if (wr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (timeout_ms > 0 && std::chrono::steady_clock::now() >= deadline) {
      res.timed_out = true;
      if (!killed_pg) {
        kill_pg_escalated();
      } else {
        (void)::kill(-pid, SIGKILL);
        (void)::kill(pid, SIGKILL);
      }
      // Final blocking wait after SIGKILL to avoid leaving a zombie.
      while (true) {
        pid_t w2 = ::waitpid(pid, &status, 0);
        if (w2 == pid) {
          reaped = true;
          break;
        }
        if (w2 < 0 && errno == EINTR) continue;
        break;
      }
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  if (reaped) {
    if (WIFEXITED(status)) {
      res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
      res.exit_code = 128 + WTERMSIG(status);
    }
  }
  bool tail_trunc = false;
  res.output = utf8_safe_tail_truncate(raw, max_output_bytes, &tail_trunc);
  if (tail_trunc) res.truncated = true;
  return res;
}

AsyncRestartEventCollector::AsyncRestartEventCollector(size_t max_queue,
                                                       std::string proc_name)
    : max_queue_(max_queue > 0 ? max_queue : 16),
      proc_name_(std::move(proc_name)) {}

AsyncRestartEventCollector::~AsyncRestartEventCollector() { stop(); }

void AsyncRestartEventCollector::start() {
  std::lock_guard<std::mutex> lk(mu_);
  if (running_) return;
  running_ = true;
  try {
    worker_ = std::thread(&AsyncRestartEventCollector::worker_loop, this);
  } catch (const std::system_error &) {
    // P78 (G71-P2-08): Roll back running_ on thread spawn failure.
    running_ = false;
  }
}

void AsyncRestartEventCollector::stop() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!running_) return;
    running_ = false;
  }
  cv_.notify_all();
  if (worker_.joinable()) {
    if (worker_.get_id() == std::this_thread::get_id()) {
      worker_.detach();
    } else {
      worker_.join();
    }
  }
}

bool AsyncRestartEventCollector::enqueue_dmesg_sample(std::string dmesg_text) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!running_) return false;
  if (queue_.size() >= max_queue_) {
    dropped_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  queue_.push_back(std::move(dmesg_text));
  cv_.notify_one();
  return true;
}

std::vector<RestartEventCollector::Event>
AsyncRestartEventCollector::recent_events() const {
  std::lock_guard<std::mutex> lk(mu_);
  return events_;
}

void AsyncRestartEventCollector::worker_loop() {
#ifdef __linux__
  (void)::pthread_setname_np(::pthread_self(), "ossfs2-dmesg");
#endif
  while (true) {
    std::string sample;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [&]() { return !running_ || !queue_.empty(); });
      if (!running_ && queue_.empty()) break;
      sample = std::move(queue_.front());
      queue_.pop_front();
    }
    auto parsed = RestartEventCollector::parse_dmesg(sample, proc_name_);
    if (!parsed.empty()) {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto &ev : parsed) {
        // P69 (G63-P1-21): Parse optional leading dmesg `[  1234.567890]`
        // monotonic timestamp from `raw_line` to deduplicate repeated polls.
        double ev_ts = -1.0;
        if (!ev.raw_line.empty() && ev.raw_line.front() == '[') {
          size_t rb = ev.raw_line.find(']');
          if (rb != std::string::npos && rb > 1) {
            std::string ts_s = ev.raw_line.substr(1, rb - 1);
            char *ep = nullptr;
            double v = std::strtod(ts_s.c_str(), &ep);
            if (ep != ts_s.c_str() && v >= 0.0) ev_ts = v;
          }
        }
        if (ev_ts >= 0.0 && last_seen_dmesg_ts_ >= 0.0 &&
            ev_ts <= last_seen_dmesg_ts_) {
          continue;
        }
        if (ev_ts > last_seen_dmesg_ts_) last_seen_dmesg_ts_ = ev_ts;
        events_.push_back(std::move(ev));
        if (events_.size() > 256) {
          events_.erase(events_.begin());
        }
      }
    }
  }
}

KmodMonitor::Snapshot KmodMonitor::sample(
    const std::string &vduse_dev_dir, const std::string &kmod_version_file,
    const std::string &expected_version) {
  Snapshot s;
  // P58 (N-P1-28) + P69 (G63-P1-22): Exclude actively mounted virtiofs/vduse
  // tags AND `devname=` options from /proc/mounts, and scan both `/dev/vduse`
  // and `/dev/hpvs_vduse*` when using the default path.
  std::unordered_set<std::string> active_mounts;
  {
    std::ifstream mfs("/proc/mounts");
    std::string line;
    while (std::getline(mfs, line)) {
      std::istringstream iss(line);
      std::string src, dst, fstype, opts;
      if (iss >> src >> dst >> fstype >> opts) {
        if (fstype == "virtiofs" || fstype.find("fuse") != std::string::npos) {
          active_mounts.insert(src);
          size_t dp = opts.find("devname=");
          if (dp != std::string::npos) {
            size_t vs = dp + 8;
            size_t ve = opts.find(',', vs);
            std::string dn = opts.substr(
                vs, ve == std::string::npos ? std::string::npos : ve - vs);
            if (!dn.empty()) active_mounts.insert(dn);
          }
        }
      }
    }
  }
  auto scan_dev_dir = [&](const std::string &dir_path, bool hpvs_prefix_only) {
    if (DIR *dp = ::opendir(dir_path.c_str())) {
      while (struct dirent *de = ::readdir(dp)) {
        std::string name(de->d_name);
        if (name == "." || name == ".." || name == "control") continue;
        if (hpvs_prefix_only && name.rfind("hpvs_vduse", 0) != 0) continue;
        if (active_mounts.count(name) > 0) continue;
        s.vduse_devices.push_back(name);
      }
      ::closedir(dp);
    }
  };
  scan_dev_dir(vduse_dev_dir, /*hpvs_prefix_only=*/false);
  if (vduse_dev_dir == "/dev/vduse") {
    scan_dev_dir("/dev", /*hpvs_prefix_only=*/true);
  }
  std::sort(s.vduse_devices.begin(), s.vduse_devices.end());
  s.vduse_devices.erase(
      std::unique(s.vduse_devices.begin(), s.vduse_devices.end()),
      s.vduse_devices.end());
  s.remaining_vduse_num = s.vduse_devices.size();
  if (!kmod_version_file.empty()) {
    int fd = ::open(kmod_version_file.c_str(),
                    O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
      char buf[256] = {};
      ssize_t rn = ::read(fd, buf, sizeof(buf) - 1);
      ::close(fd);
      if (rn > 0) {
        std::string v(buf, static_cast<size_t>(rn));
        while (!v.empty() &&
               (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) {
          v.pop_back();
        }
        s.loaded_kmod_version = std::move(v);
      }
    } else if (errno != ENOENT) {
      s.sysfs_errors++;
    }
  }
  if (!expected_version.empty() && !s.loaded_kmod_version.empty() &&
      s.loaded_kmod_version != expected_version) {
    s.version_drift = true;
  }
  return s;
}

RuntimeMonitor::Snapshot RuntimeMonitor::scan_log_dirs(
    const std::vector<std::string> &dirs, size_t max_files) {
  Snapshot s;
  // P69 (G63-P1-22): Bounded recursive scan (depth <= 3, lstat, never follows
  // symlinks) so per-mount nested log directories are accurately accounted.
  std::function<void(const std::string &, int)> walk =
      [&](const std::string &d, int depth) {
        if (depth > 3 || s.log_files_counted >= max_files) return;
        DIR *dp = ::opendir(d.c_str());
        if (!dp) return;
        while (struct dirent *de = ::readdir(dp)) {
          if (s.log_files_counted >= max_files) break;
          std::string name(de->d_name);
          if (name == "." || name == "..") continue;
          struct stat st {};
          std::string full = d + "/" + name;
          if (::lstat(full.c_str(), &st) != 0) continue;
          if (S_ISLNK(st.st_mode)) continue;
          if (S_ISREG(st.st_mode)) {
            s.total_log_bytes +=
                static_cast<uint64_t>(std::max<off_t>(0, st.st_size));
            s.log_files_counted++;
          } else if (S_ISDIR(st.st_mode) && depth < 3) {
            walk(full, depth + 1);
          }
        }
        ::closedir(dp);
      };
  for (const auto &d : dirs) {
    if (s.log_files_counted >= max_files) break;
    walk(d, 0);
  }
  return s;
}

std::string HeartBeat::format_redacted_json(const Payload &p) {
  auto esc = [](std::string_view sv) {
    std::string out;
    out.reserve(sv.size() + 4);
    for (char c : sv) {
      if (c == '"' || c == '\\') out.push_back('\\');
      if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
    }
    return out;
  };
  std::ostringstream oss;
  oss << "{\"hostname\":\"" << esc(p.hostname) << "\",\"version\":\""
      << esc(p.version) << "\",\"pid\":" << p.pid
      << ",\"active_mounts\":" << p.active_mounts
      << ",\"remaining_vduse\":" << p.remaining_vduse
      << ",\"log_bytes\":" << p.log_bytes
      << ",\"uptime_sec\":" << p.uptime_sec << "}";
  return oss.str();
}

}  // namespace OssFileSystem

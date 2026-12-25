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
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// P21 (P1-14, ByteFuse MountRecordStore):
// Per-mount atomic JSON state record store (`<dir>/<mount_id>.json`) written
// via tmp + fdatasync + rename + parent-dir fsync so concurrent multi-mount
// processes never corrupt a shared global registry file.

struct MountRecord {
  std::string mount_id;
  int64_t pid = 0;
  std::string mountpoint;
  std::string bucket;
  std::string prefix;
  std::string backend;
  std::string transport;
  std::string state = "active";
  int64_t started_at_sec = 0;
  int64_t updated_at_sec = 0;
  std::string options_tag;
  // P29 (NEW-P0-15): Kernel boot epoch + /proc/<pid>/stat start_ticks prevent
  // cross-reboot or recycled-PID false liveness positives! Placed at the end
  // to preserve aggregate initialization compatibility for existing callers.
  std::string boot_id;
  uint64_t proc_start_ticks = 0;
};

class MountRecordStore {
 public:
  explicit MountRecordStore(std::string dir) : dir_(std::move(dir)) {}

  static std::string sanitize_id(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
      if (std::isalnum(c) || c == '-' || c == '_' || c == '.') {
        out.push_back(static_cast<char>(c));
      } else {
        out.push_back('_');
      }
    }
    return out.empty() ? std::string("mount") : out;
  }

  static std::string default_mount_records_dir() {
    return "/tmp/ossfs2_mounts_" + std::to_string(static_cast<unsigned long>(::geteuid()));
  }

  std::string record_path(const std::string &mount_id) const {
    return dir_ + "/" + sanitize_id(mount_id) + ".json";
  }

  static std::string current_boot_id() {
    std::ifstream ifs("/proc/sys/kernel/random/boot_id");
    std::string id;
    if (ifs.is_open()) {
      std::getline(ifs, id);
      while (!id.empty() &&
             (id.back() == '\n' || id.back() == '\r' || id.back() == ' ')) {
        id.pop_back();
      }
    }
    return id;
  }

  static uint64_t read_proc_start_ticks(pid_t pid) {
    if (pid <= 0) return 0;
    std::string p = "/proc/" + std::to_string(static_cast<long long>(pid)) +
                    "/stat";
    std::ifstream ifs(p);
    if (!ifs.is_open()) return 0;
    std::string line;
    std::getline(ifs, line);
    // Field 2 is `(comm)` which may contain spaces/parens; jump past last ')'.
    size_t rparen = line.rfind(')');
    if (rparen == std::string::npos || rparen + 2 >= line.size()) return 0;
    std::istringstream iss(line.substr(rparen + 2));
    // After ')': field 3 (state) is token #1; field 22 (starttime) is token #20.
    std::string tok;
    for (int i = 1; i <= 20; ++i) {
      if (!(iss >> tok)) return 0;
    }
    char *ep = nullptr;
    unsigned long long v = std::strtoull(tok.c_str(), &ep, 10);
    return (ep && *ep == '\0') ? static_cast<uint64_t>(v) : 0ULL;
  }

  static bool is_record_alive(const MountRecord &r,
                              const std::string &cur_boot = {}) {
    const std::string boot = cur_boot.empty() ? current_boot_id() : cur_boot;
    if (!r.boot_id.empty() && !boot.empty() && r.boot_id != boot) {
      return false;  // Stale record from an earlier host boot!
    }
    if (r.pid <= 1) return false;
    if (::kill(static_cast<pid_t>(r.pid), 0) < 0 && errno == ESRCH) {
      return false;
    }
    if (r.proc_start_ticks > 0) {
      uint64_t live_ticks =
          read_proc_start_ticks(static_cast<pid_t>(r.pid));
      if (live_ticks != 0 && live_ticks != r.proc_start_ticks) {
        return false;  // PID was recycled by an unrelated newer process!
      }
    }
    return true;
  }

  bool save(const MountRecord &rec_in, std::string *err_out = nullptr) const {
    MountRecord rec = rec_in;
    if (rec.boot_id.empty()) rec.boot_id = current_boot_id();
    if (rec.proc_start_ticks == 0 && rec.pid > 0) {
      rec.proc_start_ticks = read_proc_start_ticks(static_cast<pid_t>(rec.pid));
    }
    if (dir_.empty() || rec.mount_id.empty()) {
      if (err_out) *err_out = "empty dir or mount_id";
      return false;
    }
    (void)::mkdir(dir_.c_str(), 0700);
    const std::string dst = record_path(rec.mount_id);
    static std::atomic<uint64_t> tmp_seq{1};
    const uint64_t seq = tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const std::string tmp = dst + ".tmp." +
                            std::to_string(static_cast<long long>(::getpid())) +
                            "." + std::to_string(seq);

    std::string json = serialize_json(rec);
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
      if (err_out) {
        *err_out = std::string("open tmp failed: ") + std::string(strerror(errno));
      }
      return false;
    }
    size_t off = 0;
    while (off < json.size()) {
      ssize_t w = ::write(fd, json.data() + off, json.size() - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) {
        int e = errno;
        ::close(fd);
        ::unlink(tmp.c_str());
        if (err_out) {
          *err_out = std::string("write failed: ") + std::string(strerror(e));
        }
        return false;
      }
      off += static_cast<size_t>(w);
    }
    (void)::fdatasync(fd);
    ::close(fd);
    if (::rename(tmp.c_str(), dst.c_str()) != 0) {
      int e = errno;
      ::unlink(tmp.c_str());
      if (err_out) {
        *err_out = std::string("rename failed: ") + std::string(strerror(e));
      }
      return false;
    }
    int dfd = ::open(dir_.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
    return true;
  }

  bool load(const std::string &mount_id, MountRecord *out) const {
    if (!out || dir_.empty() || mount_id.empty()) return false;
    return load_file(record_path(mount_id), out);
  }

  bool remove(const std::string &mount_id) const {
    if (dir_.empty() || mount_id.empty()) return false;
    return ::unlink(record_path(mount_id).c_str()) == 0 || errno == ENOENT;
  }

  std::vector<MountRecord> list_all() const {
    std::vector<MountRecord> res;
    if (dir_.empty()) return res;
    DIR *dp = ::opendir(dir_.c_str());
    if (!dp) return res;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
      std::string_view name(de->d_name);
      if (name.size() <= 5 || name.substr(name.size() - 5) != ".json") continue;
      MountRecord rec;
      if (load_file(dir_ + "/" + std::string(name), &rec)) {
        res.push_back(std::move(rec));
      }
    }
    ::closedir(dp);
    return res;
  }

  // Removes records owned by dead PIDs, recycled PIDs (mismatched start_ticks),
  // or prior host boots (mismatched /proc/sys/kernel/random/boot_id).
  size_t prune_dead_pids() const {
    size_t removed = 0;
    const std::string boot = current_boot_id();
    for (const auto &r : list_all()) {
      if (r.pid > 1 && !is_record_alive(r, boot)) {
        if (remove(r.mount_id)) removed++;
      }
    }
    return removed;
  }

  // P39-4 + P43-5: Non-destructive archival of stale mount records (`<id>.json`
  // -> `<id>.json.stale.<boot_id>`) with bounded stale archive retention so
  // post-mortem diagnostics keep recent dead state without exhausting inodes.
  size_t archive_dead_pids(std::vector<std::string> *archived_paths_out = nullptr,
                           size_t max_stale_archives = 64) const {
    size_t archived = 0;
    const std::string boot = current_boot_id();
    const std::string boot_tag =
        boot.empty() ? std::string("unknown") : sanitize_id(boot.substr(0, 12));
    for (const auto &r : list_all()) {
      if (r.pid > 1 && !is_record_alive(r, boot)) {
        const std::string src = record_path(r.mount_id);
        const std::string dst = src + ".stale." + boot_tag;
        if (::rename(src.c_str(), dst.c_str()) == 0) {
          if (archived_paths_out) archived_paths_out->push_back(dst);
          archived++;
        }
      }
    }
    if (max_stale_archives > 0) {
      DIR *dp = ::opendir(dir_.c_str());
      if (dp) {
        std::vector<std::pair<time_t, std::string>> stales;
        while (struct dirent *de = ::readdir(dp)) {
          std::string_view name(de->d_name);
          if (name.find(".json.stale.") == std::string_view::npos) continue;
          std::string full = dir_ + "/" + std::string(name);
          struct stat st {};
          if (::lstat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            stales.emplace_back(st.st_mtim.tv_sec, std::move(full));
          }
        }
        ::closedir(dp);
        if (stales.size() > max_stale_archives) {
          std::sort(stales.begin(), stales.end());
          size_t to_prune = stales.size() - max_stale_archives;
          for (size_t i = 0; i < to_prune; ++i) {
            (void)::unlink(stales[i].second.c_str());
          }
        }
      }
    }
    return archived;
  }

  static std::string serialize_json(const MountRecord &r) {
    auto esc = [](std::string_view s) {
      std::string out;
      out.reserve(s.size() + 4);
      for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
      }
      return out;
    };
    std::ostringstream oss;
    oss << "{\"mount_id\":\"" << esc(r.mount_id) << "\""
        << ",\"pid\":" << r.pid
        << ",\"boot_id\":\"" << esc(r.boot_id) << "\""
        << ",\"proc_start_ticks\":" << r.proc_start_ticks
        << ",\"mountpoint\":\"" << esc(r.mountpoint) << "\""
        << ",\"bucket\":\"" << esc(r.bucket) << "\""
        << ",\"prefix\":\"" << esc(r.prefix) << "\""
        << ",\"backend\":\"" << esc(r.backend) << "\""
        << ",\"transport\":\"" << esc(r.transport) << "\""
        << ",\"state\":\"" << esc(r.state) << "\""
        << ",\"started_at_sec\":" << r.started_at_sec
        << ",\"updated_at_sec\":" << r.updated_at_sec
        << ",\"options_tag\":\"" << esc(r.options_tag) << "\"}\n";
    return oss.str();
  }

 private:
  static std::string extract_json_str(std::string_view s,
                                      std::string_view key) {
    std::string pat = "\"" + std::string(key) + "\":\"";
    size_t p = s.find(pat);
    if (p == std::string_view::npos) return {};
    p += pat.size();
    std::string out;
    while (p < s.size() && s[p] != '"') {
      if (s[p] == '\\' && p + 1 < s.size()) ++p;
      out.push_back(s[p++]);
    }
    return out;
  }

  static int64_t extract_json_i64(std::string_view s, std::string_view key) {
    std::string pat = "\"" + std::string(key) + "\":";
    size_t p = s.find(pat);
    if (p == std::string_view::npos) return 0;
    p += pat.size();
    char *ep = nullptr;
    std::string tail(s.substr(p, 32));
    return std::strtoll(tail.c_str(), &ep, 10);
  }

  static bool load_file(const std::string &path, MountRecord *out) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) return false;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    std::string body = ss.str();
    if (body.empty() || body.front() != '{') return false;
    out->mount_id = extract_json_str(body, "mount_id");
    if (out->mount_id.empty()) return false;
    out->pid = extract_json_i64(body, "pid");
    out->boot_id = extract_json_str(body, "boot_id");
    out->proc_start_ticks =
        static_cast<uint64_t>(std::max<int64_t>(0, extract_json_i64(body, "proc_start_ticks")));
    out->mountpoint = extract_json_str(body, "mountpoint");
    out->bucket = extract_json_str(body, "bucket");
    out->prefix = extract_json_str(body, "prefix");
    out->backend = extract_json_str(body, "backend");
    out->transport = extract_json_str(body, "transport");
    out->state = extract_json_str(body, "state");
    out->started_at_sec = extract_json_i64(body, "started_at_sec");
    out->updated_at_sec = extract_json_i64(body, "updated_at_sec");
    out->options_tag = extract_json_str(body, "options_tag");
    return true;
  }

  std::string dir_;
};

}  // namespace OssFileSystem

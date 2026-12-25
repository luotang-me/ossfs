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
#include <map>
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

    std::string json = serialize_json(rec);
    // P76 (G71-P1-25): Use unique O_CREAT|O_EXCL|O_NOFOLLOW temp files so
    // concurrent writers or symlink traps can never clobber an existing file.
    int fd = -1;
    std::string tmp_path;
    for (int attempt = 0; attempt < 16; ++attempt) {
      const uint64_t attempt_seq =
          (attempt == 0) ? seq : tmp_seq.fetch_add(1, std::memory_order_relaxed);
      tmp_path = dst + ".tmp." +
                 std::to_string(static_cast<long long>(::getpid())) + "." +
                 std::to_string(attempt_seq);
      fd = ::open(tmp_path.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
      if (fd >= 0 || errno != EEXIST) break;
    }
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
        ::unlink(tmp_path.c_str());
        if (err_out) {
          *err_out = std::string("write failed: ") + std::string(strerror(e));
        }
        return false;
      }
      off += static_cast<size_t>(w);
    }
    if (::fdatasync(fd) != 0) {
      int e = errno;
      ::close(fd);
      ::unlink(tmp_path.c_str());
      if (err_out) {
        *err_out = std::string("fdatasync failed: ") + std::string(strerror(e));
      }
      return false;
    }
    if (::close(fd) != 0) {
      int e = errno;
      ::unlink(tmp_path.c_str());
      if (err_out) {
        *err_out = std::string("close failed: ") + std::string(strerror(e));
      }
      return false;
    }
    if (::rename(tmp_path.c_str(), dst.c_str()) != 0) {
      int e = errno;
      ::unlink(tmp_path.c_str());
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

  // P55 (P3-02) + P76 (G71-P1-25 / G71-P2-13): Checked listing verifying
  // filename-to-mount_id binding, readdir() errno checking, damaged JSON count,
  // and deduplicating by (mountpoint, mount_id) keeping the most recent update.
  struct ListResult {
    std::vector<MountRecord> records;
    std::vector<std::string> invalid_files;
    size_t damaged = 0;
    size_t duplicates_removed = 0;
    size_t mountpoint_conflicts = 0;
    bool scan_failed = false;
  };

  ListResult list_all_checked() const {
    ListResult out;
    if (dir_.empty()) return out;
    DIR *dp = ::opendir(dir_.c_str());
    if (!dp) {
      out.scan_failed = (errno != ENOENT);
      return out;
    }
    std::map<std::pair<std::string, std::string>, MountRecord> dedup;
    std::map<std::string, std::string> mp_owner;
    while (true) {
      errno = 0;
      struct dirent *de = ::readdir(dp);
      if (de == nullptr) {
        if (errno != 0) out.scan_failed = true;
        break;
      }
      std::string_view name(de->d_name);
      if (name.size() <= 5 || name.substr(name.size() - 5) != ".json") continue;
      std::string full_path = dir_ + "/" + std::string(name);
      MountRecord rec;
      if (!load_file(full_path, &rec)) {
        out.damaged++;
        out.invalid_files.push_back(std::move(full_path));
        continue;
      }
      // P76 (G71-P1-25): Bind filename strictly to `record_path(rec.mount_id)`
      // so renamed/spoofed JSON files cannot impersonate another mount_id.
      if (record_path(rec.mount_id) != full_path) {
        out.damaged++;
        out.invalid_files.push_back(std::move(full_path));
        continue;
      }
      // P66 (G63-P1-24): Detect duplicate mountpoint claimed by two distinct
      // live mount_ids.
      if (!rec.mountpoint.empty()) {
        auto mit = mp_owner.find(rec.mountpoint);
        if (mit != mp_owner.end() && mit->second != rec.mount_id) {
          out.mountpoint_conflicts++;
        } else {
          mp_owner[rec.mountpoint] = rec.mount_id;
        }
      }
      auto key = std::make_pair(rec.mountpoint, rec.mount_id);
      auto it = dedup.find(key);
      if (it == dedup.end()) {
        dedup.emplace(std::move(key), std::move(rec));
      } else {
        out.duplicates_removed++;
        if (rec.updated_at_sec >= it->second.updated_at_sec) {
          it->second = std::move(rec);
        }
      }
    }
    ::closedir(dp);
    out.records.reserve(dedup.size());
    for (auto &kv : dedup) {
      out.records.push_back(std::move(kv.second));
    }
    return out;
  }

  std::vector<MountRecord> list_all() const {
    return list_all_checked().records;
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
  // P76 (G71-P1-25): Strict top-level JSON key-value tokenizer (skips string
  // literal contents and nested blocks so embedded `"pid":1` inside string
  // fields can NEVER shadow real top-level keys!).
  static void skip_json_ws(std::string_view s, size_t *pos) {
    while (*pos < s.size() && (s[*pos] == ' ' || s[*pos] == '\t' ||
                               s[*pos] == '\r' || s[*pos] == '\n')) {
      ++(*pos);
    }
  }

  static bool parse_json_string(std::string_view s, size_t *pos,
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
        char e = s[(*pos)++];
        switch (e) {
          case '"': val.push_back('"'); break;
          case '\\': val.push_back('\\'); break;
          case '/': val.push_back('/'); break;
          case 'b': val.push_back('\b'); break;
          case 'f': val.push_back('\f'); break;
          case 'n': val.push_back('\n'); break;
          case 'r': val.push_back('\r'); break;
          case 't': val.push_back('\t'); break;
          default: val.push_back(e); break;
        }
      } else {
        val.push_back(c);
      }
    }
    return false;
  }

  static bool skip_json_value(std::string_view s, size_t *pos) {
    skip_json_ws(s, pos);
    if (*pos >= s.size()) return false;
    char c = s[*pos];
    if (c == '"') return parse_json_string(s, pos, nullptr);
    if (c == '{' || c == '[') {
      int depth = 0;
      while (*pos < s.size()) {
        char ch = s[*pos];
        if (ch == '"') {
          if (!parse_json_string(s, pos, nullptr)) return false;
          continue;
        }
        if (ch == '{' || ch == '[') {
          ++depth;
        } else if (ch == '}' || ch == ']') {
          if (--depth == 0) {
            ++(*pos);
            return true;
          }
        }
        ++(*pos);
      }
      return false;
    }
    size_t start = *pos;
    while (*pos < s.size() && s[*pos] != ',' && s[*pos] != '}' &&
           s[*pos] != ']' && s[*pos] != ' ' && s[*pos] != '\t' &&
           s[*pos] != '\r' && s[*pos] != '\n') {
      ++(*pos);
    }
    return *pos > start;
  }

  static bool parse_top_level_object(
      std::string_view s, std::map<std::string, std::string> *str_fields,
      std::map<std::string, int64_t> *i64_fields) {
    size_t p = 0;
    skip_json_ws(s, &p);
    if (p >= s.size() || s[p] != '{') return false;
    ++p;
    bool expect_entry_or_close = true;
    while (p < s.size()) {
      skip_json_ws(s, &p);
      if (p >= s.size()) return false;
      if (s[p] == '}') {
        ++p;
        skip_json_ws(s, &p);
        return p == s.size();
      }
      if (!expect_entry_or_close) {
        if (s[p] != ',') return false;
        ++p;
        skip_json_ws(s, &p);
      }
      expect_entry_or_close = false;
      std::string key;
      if (!parse_json_string(s, &p, &key)) return false;
      skip_json_ws(s, &p);
      if (p >= s.size() || s[p] != ':') return false;
      ++p;
      skip_json_ws(s, &p);
      if (p >= s.size()) return false;
      if (s[p] == '"') {
        std::string val;
        if (!parse_json_string(s, &p, &val)) return false;
        if (str_fields) (*str_fields)[key] = std::move(val);
      } else if (s[p] == '-' || (s[p] >= '0' && s[p] <= '9')) {
        size_t vs = p;
        while (p < s.size() && s[p] != ',' && s[p] != '}' && s[p] != ' ' &&
               s[p] != '\t' && s[p] != '\r' && s[p] != '\n') {
          ++p;
        }
        std::string num_s(s.substr(vs, p - vs));
        char *ep = nullptr;
        errno = 0;
        long long v = std::strtoll(num_s.c_str(), &ep, 10);
        if (errno == 0 && ep == num_s.c_str() + num_s.size()) {
          if (i64_fields) (*i64_fields)[key] = static_cast<int64_t>(v);
        }
      } else {
        if (!skip_json_value(s, &p)) return false;
      }
    }
    return false;
  }

  static std::string extract_json_str(std::string_view s,
                                      std::string_view key) {
    std::map<std::string, std::string> strs;
    if (!parse_top_level_object(s, &strs, nullptr)) return {};
    auto it = strs.find(std::string(key));
    return (it != strs.end()) ? it->second : std::string{};
  }

  static int64_t extract_json_i64(std::string_view s, std::string_view key) {
    std::map<std::string, int64_t> ints;
    if (!parse_top_level_object(s, nullptr, &ints)) return 0;
    auto it = ints.find(std::string(key));
    return (it != ints.end()) ? it->second : 0;
  }

  static bool load_file(const std::string &path, MountRecord *out) {
    // P49 (P0-A26): Non-blocking bounded regular-file read (1 MiB cap) prevents
    // FIFO hangs and OOM when scanning mount records.
    int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > 1024LL * 1024LL) {
      ::close(fd);
      return false;
    }
    std::string body;
    body.reserve(static_cast<size_t>(st.st_size));
    char buf[4096];
    for (;;) {
      ssize_t rn = ::read(fd, buf, sizeof(buf));
      if (rn < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        return false;
      }
      if (rn == 0) break;
      if (body.size() + static_cast<size_t>(rn) > 1024ULL * 1024ULL) {
        ::close(fd);
        return false;
      }
      body.append(buf, static_cast<size_t>(rn));
    }
    ::close(fd);
    std::map<std::string, std::string> strs;
    std::map<std::string, int64_t> ints;
    if (!parse_top_level_object(body, &strs, &ints)) {
      return false;
    }
    auto get_s = [&](const char *k) -> std::string {
      auto it = strs.find(k);
      return (it != strs.end()) ? it->second : std::string{};
    };
    auto get_i = [&](const char *k) -> int64_t {
      auto it = ints.find(k);
      return (it != ints.end()) ? it->second : 0;
    };
    out->mount_id = get_s("mount_id");
    out->mountpoint = get_s("mountpoint");
    if (out->mount_id.empty() || out->mountpoint.empty()) return false;
    out->pid = get_i("pid");
    out->boot_id = get_s("boot_id");
    out->proc_start_ticks =
        static_cast<uint64_t>(std::max<int64_t>(0, get_i("proc_start_ticks")));
    out->bucket = get_s("bucket");
    out->prefix = get_s("prefix");
    out->backend = get_s("backend");
    out->transport = get_s("transport");
    out->state = get_s("state");
    out->started_at_sec = get_i("started_at_sec");
    out->updated_at_sec = get_i("updated_at_sec");
    out->options_tag = get_s("options_tag");
    return true;
  }

  std::string dir_;
};

}  // namespace OssFileSystem

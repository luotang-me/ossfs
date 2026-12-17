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
#include <linux/fuse.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "common/fuse.h"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "fs/fs.h"

namespace OssFileSystem {

struct FuseUpgradeOpenHandle {
  uint64_t old_fh = 0;
  uint64_t nodeid = 0;
  int32_t flags = 0;
  bool is_passthrough = false;
  bool dead = false;
};

struct FuseUpgradeOpenDirHandle {
  uint64_t old_fh = 0;
  uint64_t nodeid = 0;
  bool dead = false;
};

struct FuseUpgradePassthroughBacking {
  uint64_t nodeid = 0;
  int32_t backing_id = 0;
  std::string version;
  bool invalidated = false;
};

struct FuseUpgradeState {
  uint32_t version = 1;
  uint32_t proto_major = 7;
  uint32_t proto_minor = 38;
  uint32_t max_readahead = 64U * 1024U * 1024U;
  uint32_t max_write = 1024U * 1024U;
  uint32_t max_background = 256;
  uint32_t congestion_threshold = 192;
  bool splice_read = true;
  bool splice_write = true;
  bool explicit_inval_data = false;
  bool auto_inval_data = false;
  bool async_dio = true;
  bool writeback_cache = false;
  bool direct_io_allow_mmap = false;
  bool passthrough = false;
  bool io_uring = false;
  bool io_uring_bufpool = false;
  uint32_t io_uring_q_depth = 0;
  uint64_t next_nodeid = 2;
  std::vector<FuseUpgradeOpenHandle> open_handles;
  std::vector<FuseUpgradeOpenDirHandle> open_dir_handles;
  std::vector<FuseUpgradePassthroughBacking> passthrough_backings;
  std::vector<OssFs::UpgradeInodeSnapshot> inodes;
};

inline std::string default_upgrade_socket_path(pid_t pid) {
  return "/tmp/ossfs2_upgrade_" + std::to_string(pid) + ".sock";
}

// Removes stale /tmp/ossfs2_upgrade_<pid>.sock files left behind after abrupt
// SIGKILL/crash terminations. Only unlinks Unix domain sockets owned by the
// current effective UID whose numeric PID no longer exists (kill(pid, 0) ==
// -1 && errno == ESRCH), never following symlinks or touching live processes.
inline size_t sweep_stale_upgrade_sockets(const std::string &dir = "/tmp") {
  DIR *dp = ::opendir(dir.c_str());
  if (!dp) return 0;

  constexpr std::string_view kPrefix = "ossfs2_upgrade_";
  constexpr std::string_view kSuffix = ".sock";
  const uid_t self_uid = ::geteuid();
  const pid_t self_pid = ::getpid();
  size_t removed = 0;

  while (struct dirent *ent = ::readdir(dp)) {
    std::string_view name(ent->d_name);
    if (name.size() <= kPrefix.size() + kSuffix.size()) continue;
    if (name.rfind(kPrefix, 0) != 0) continue;
    if (name.substr(name.size() - kSuffix.size()) != kSuffix) continue;

    std::string_view pid_sv =
        name.substr(kPrefix.size(), name.size() - kPrefix.size() - kSuffix.size());
    bool all_digits = !pid_sv.empty();
    for (char c : pid_sv) {
      if (!std::isdigit(static_cast<unsigned char>(c))) {
        all_digits = false;
        break;
      }
    }
    if (!all_digits) continue;

    std::string pid_str(pid_sv);
    errno = 0;
    char *endp = nullptr;
    long long parsed = std::strtoll(pid_str.c_str(), &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || parsed <= 1 ||
        parsed > static_cast<long long>(std::numeric_limits<pid_t>::max())) {
      continue;
    }
    pid_t pid = static_cast<pid_t>(parsed);
    if (pid == self_pid) continue;

    std::string full_path = dir;
    if (!full_path.empty() && full_path.back() != '/') full_path.push_back('/');
    full_path.append(name.data(), name.size());

    struct stat st {};
    if (::lstat(full_path.c_str(), &st) != 0) continue;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != self_uid) continue;

    if (::kill(pid, 0) < 0 && errno == ESRCH) {
      if (::unlink(full_path.c_str()) == 0) {
        ++removed;
      }
    }
  }
  ::closedir(dp);
  return removed;
}

// Sends a short text message and one open file descriptor over a connected
// AF_UNIX stream socket via SCM_RIGHTS.
inline bool send_fd_over_uds(int sock_fd, int pass_fd,
                             const std::string &payload, std::string *err) {
  std::string msg = payload.empty() ? std::string("OK\n") : payload;
  struct iovec iov {};
  iov.iov_base = const_cast<char *>(msg.data());
  iov.iov_len = msg.size();

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));

  struct msghdr mh {};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  if (pass_fd >= 0) {
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mh);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
  }

  ssize_t n = 0;
  do {
    n = ::sendmsg(sock_fd, &mh, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    if (err) {
      *err = "sendmsg failed: ";
      err->append(strerror(errno));
    }
    return false;
  }
  return true;
}

// Receives a text message and optional SCM_RIGHTS fd from an AF_UNIX stream
// socket. Sets *out_fd to -1 if no fd was attached.
inline bool recv_fd_over_uds(int sock_fd, int *out_fd,
                             std::string *out_payload, std::string *err,
                             int timeout_ms = 30000) {
  if (out_fd) *out_fd = -1;
  if (out_payload) out_payload->clear();

  struct pollfd pfd {};
  pfd.fd = sock_fd;
  pfd.events = POLLIN;
  int pr = 0;
  do {
    pr = ::poll(&pfd, 1, timeout_ms);
  } while (pr < 0 && errno == EINTR);
  if (pr <= 0) {
    if (err) {
      if (pr == 0) {
        *err = "timed out waiting for upgrade UDS response";
      } else {
        *err = "poll failed: ";
        err->append(strerror(errno));
      }
    }
    return false;
  }

  char buf[4096];
  struct iovec iov {};
  iov.iov_base = buf;
  iov.iov_len = sizeof(buf);

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));

  struct msghdr mh {};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  mh.msg_control = cbuf;
  mh.msg_controllen = sizeof(cbuf);

  ssize_t n = 0;
  do {
    n = ::recvmsg(sock_fd, &mh, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n <= 0) {
    if (err) {
      if (n == 0) {
        *err = "upgrade UDS peer closed connection";
      } else {
        *err = "recvmsg failed: ";
        err->append(strerror(errno));
      }
    }
    return false;
  }
  if (out_payload) {
    out_payload->assign(buf, static_cast<size_t>(n));
  }
  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mh); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&mh, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int fd = -1;
      memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
      if (out_fd) {
        *out_fd = fd;
      } else if (fd >= 0) {
        ::close(fd);
      }
      break;
    }
  }
  return true;
}

inline bool verify_uds_peer_uid(int client_fd) {
  struct ucred cred {};
  socklen_t len = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
    return false;
  }
  return cred.uid == ::geteuid() || cred.uid == 0;
}

namespace upgrade_detail {

inline std::string json_escape_str(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char tmp[8];
          snprintf(tmp, sizeof(tmp), "\\u%04x", c);
          out += tmp;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

// Minimal self-contained JSON reader for FuseUpgradeState snapshots.
class MiniJson {
 public:
  explicit MiniJson(std::string_view src) : s_(src) {}

  void skip_ws() {
    while (p_ < s_.size() &&
           std::isspace(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
  }

  bool consume(char c) {
    skip_ws();
    if (p_ < s_.size() && s_[p_] == c) {
      ++p_;
      return true;
    }
    return false;
  }

  bool peek(char c) {
    skip_ws();
    return p_ < s_.size() && s_[p_] == c;
  }

  bool parse_string(std::string *out) {
    skip_ws();
    if (p_ >= s_.size() || s_[p_] != '"') return false;
    ++p_;
    out->clear();
    while (p_ < s_.size()) {
      char c = s_[p_++];
      if (c == '"') return true;
      if (c == '\\') {
        if (p_ >= s_.size()) return false;
        char e = s_[p_++];
        switch (e) {
          case '"':
          case '\\':
          case '/':
            out->push_back(e);
            break;
          case 'b':
            out->push_back('\b');
            break;
          case 'f':
            out->push_back('\f');
            break;
          case 'n':
            out->push_back('\n');
            break;
          case 'r':
            out->push_back('\r');
            break;
          case 't':
            out->push_back('\t');
            break;
          case 'u': {
            if (p_ + 4 > s_.size()) return false;
            unsigned int code = 0;
            for (int i = 0; i < 4; ++i) {
              char h = s_[p_++];
              code <<= 4;
              if (h >= '0' && h <= '9')
                code |= static_cast<unsigned int>(h - '0');
              else if (h >= 'a' && h <= 'f')
                code |= static_cast<unsigned int>(h - 'a' + 10);
              else if (h >= 'A' && h <= 'F')
                code |= static_cast<unsigned int>(h - 'A' + 10);
              else
                return false;
            }
            if (code < 0x80) {
              out->push_back(static_cast<char>(code));
            }
            break;
          }
          default:
            return false;
        }
      } else {
        out->push_back(c);
      }
    }
    return false;
  }

  bool parse_int64(int64_t *out) {
    skip_ws();
    size_t start = p_;
    if (p_ < s_.size() && (s_[p_] == '-' || s_[p_] == '+')) ++p_;
    while (p_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
    if (p_ == start) return false;
    std::string tok(s_.substr(start, p_ - start));
    char *end = nullptr;
    errno = 0;
    long long v = std::strtoll(tok.c_str(), &end, 10);
    if (errno != 0 || end != tok.c_str() + tok.size()) return false;
    *out = static_cast<int64_t>(v);
    return true;
  }

  bool parse_uint64(uint64_t *out) {
    skip_ws();
    size_t start = p_;
    while (p_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
    if (p_ == start) return false;
    std::string tok(s_.substr(start, p_ - start));
    char *end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(tok.c_str(), &end, 10);
    if (errno != 0 || end != tok.c_str() + tok.size()) return false;
    *out = static_cast<uint64_t>(v);
    return true;
  }

  bool parse_bool(bool *out) {
    skip_ws();
    if (s_.substr(p_, 4) == "true") {
      p_ += 4;
      *out = true;
      return true;
    }
    if (s_.substr(p_, 5) == "false") {
      p_ += 5;
      *out = false;
      return true;
    }
    return false;
  }

  bool skip_value() {
    skip_ws();
    if (p_ >= s_.size()) return false;
    char c = s_[p_];
    if (c == '"') {
      std::string dummy;
      return parse_string(&dummy);
    }
    if (c == '{') {
      ++p_;
      if (consume('}')) return true;
      while (true) {
        std::string k;
        if (!parse_string(&k) || !consume(':') || !skip_value()) return false;
        if (consume('}')) return true;
        if (!consume(',')) return false;
      }
    }
    if (c == '[') {
      ++p_;
      if (consume(']')) return true;
      while (true) {
        if (!skip_value()) return false;
        if (consume(']')) return true;
        if (!consume(',')) return false;
      }
    }
    if (c == 't') {
      bool b = false;
      return parse_bool(&b);
    }
    if (c == 'f') {
      bool b = false;
      return parse_bool(&b);
    }
    if (s_.substr(p_, 4) == "null") {
      p_ += 4;
      return true;
    }
    int64_t num = 0;
    return parse_int64(&num);
  }

 private:
  std::string_view s_;
  size_t p_ = 0;
};

}  // namespace upgrade_detail

inline bool save_upgrade_state_file(const std::string &path,
                                    const FuseUpgradeState &st,
                                    std::string *err) {
  std::ostringstream os;
  os << "{\n"
     << "  \"version\": " << st.version << ",\n"
     << "  \"proto_major\": " << st.proto_major << ",\n"
     << "  \"proto_minor\": " << st.proto_minor << ",\n"
     << "  \"max_readahead\": " << st.max_readahead << ",\n"
     << "  \"max_write\": " << st.max_write << ",\n"
     << "  \"max_background\": " << st.max_background << ",\n"
     << "  \"congestion_threshold\": " << st.congestion_threshold << ",\n"
     << "  \"splice_read\": " << (st.splice_read ? "true" : "false") << ",\n"
     << "  \"splice_write\": " << (st.splice_write ? "true" : "false") << ",\n"
     << "  \"explicit_inval_data\": "
     << (st.explicit_inval_data ? "true" : "false") << ",\n"
     << "  \"auto_inval_data\": " << (st.auto_inval_data ? "true" : "false")
     << ",\n"
     << "  \"async_dio\": " << (st.async_dio ? "true" : "false") << ",\n"
     << "  \"writeback_cache\": " << (st.writeback_cache ? "true" : "false")
     << ",\n"
     << "  \"direct_io_allow_mmap\": "
     << (st.direct_io_allow_mmap ? "true" : "false") << ",\n"
     << "  \"passthrough\": " << (st.passthrough ? "true" : "false") << ",\n"
     << "  \"io_uring\": " << (st.io_uring ? "true" : "false") << ",\n"
     << "  \"io_uring_bufpool\": " << (st.io_uring_bufpool ? "true" : "false")
     << ",\n"
     << "  \"io_uring_q_depth\": " << st.io_uring_q_depth << ",\n"
     << "  \"next_nodeid\": " << st.next_nodeid << ",\n"
     << "  \"open_handles\": [\n";
  for (size_t i = 0; i < st.open_handles.size(); ++i) {
    const auto &oh = st.open_handles[i];
    os << "    {\"old_fh\": " << oh.old_fh << ", \"nodeid\": " << oh.nodeid
       << ", \"flags\": " << oh.flags
       << ", \"is_passthrough\": " << (oh.is_passthrough ? "true" : "false")
       << ", \"dead\": " << (oh.dead ? "true" : "false") << "}"
       << (i + 1 < st.open_handles.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"open_dir_handles\": [\n";
  for (size_t i = 0; i < st.open_dir_handles.size(); ++i) {
    const auto &dh = st.open_dir_handles[i];
    os << "    {\"old_fh\": " << dh.old_fh << ", \"nodeid\": " << dh.nodeid
       << ", \"dead\": " << (dh.dead ? "true" : "false") << "}"
       << (i + 1 < st.open_dir_handles.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"passthrough_backings\": [\n";
  for (size_t i = 0; i < st.passthrough_backings.size(); ++i) {
    const auto &pb = st.passthrough_backings[i];
    os << "    {\"nodeid\": " << pb.nodeid
       << ", \"backing_id\": " << pb.backing_id << ", \"version\": \""
       << upgrade_detail::json_escape_str(pb.version)
       << "\", \"invalidated\": " << (pb.invalidated ? "true" : "false")
       << "}" << (i + 1 < st.passthrough_backings.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"inodes\": [\n";
  for (size_t i = 0; i < st.inodes.size(); ++i) {
    const auto &in = st.inodes[i];
    os << "    {\"nodeid\": " << in.nodeid
       << ", \"parent_nodeid\": " << in.parent_nodeid << ", \"name\": \""
       << upgrade_detail::json_escape_str(in.name)
       << "\", \"type\": " << static_cast<uint32_t>(in.type)
       << ", \"size\": " << in.size << ", \"mtime_sec\": " << in.mtime_sec
       << ", \"mtime_nsec\": " << in.mtime_nsec << ", \"mode\": " << in.mode
       << ", \"uid\": " << in.uid << ", \"gid\": " << in.gid
       << ", \"lookup_cnt\": " << in.lookup_cnt << ", \"etag\": \""
       << upgrade_detail::json_escape_str(in.etag) << "\"}"
       << (i + 1 < st.inodes.size() ? "," : "") << "\n";
  }
  os << "  ]\n}\n";

  std::string data = os.str();
  std::string tmp_path = path + ".tmp." + std::to_string(::getpid());
  ::unlink(tmp_path.c_str());
  int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                  0600);
  if (fd < 0) {
    if (err) {
      *err = "open tmp state file failed: ";
      err->append(strerror(errno));
    }
    return false;
  }
  size_t off = 0;
  while (off < data.size()) {
    ssize_t w = ::write(fd, data.data() + off, data.size() - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      if (err) {
        *err = "write state file failed: ";
        err->append(strerror(errno));
      }
      ::close(fd);
      ::unlink(tmp_path.c_str());
      return false;
    }
    off += static_cast<size_t>(w);
  }
  ::fdatasync(fd);
  ::close(fd);
  if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
    if (err) {
      *err = "rename state file failed: ";
      err->append(strerror(errno));
    }
    ::unlink(tmp_path.c_str());
    return false;
  }
  return true;
}

inline bool load_upgrade_state_file(const std::string &path,
                                    FuseUpgradeState *out, std::string *err) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    if (err) *err = "failed to open upgrade state file: " + path;
    return false;
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  std::string content = ss.str();

  FuseUpgradeState st;
  upgrade_detail::MiniJson jp(content);
  if (!jp.consume('{')) {
    if (err) *err = "invalid upgrade state JSON (expected '{')";
    return false;
  }
  if (!jp.peek('}')) {
    while (true) {
      std::string key;
      if (!jp.parse_string(&key) || !jp.consume(':')) {
        if (err) *err = "malformed key in upgrade state JSON";
        return false;
      }
      uint64_t uval = 0;
      bool bval = false;
      if (key == "version") {
        if (!jp.parse_uint64(&uval)) return false;
        st.version = static_cast<uint32_t>(uval);
      } else if (key == "proto_major") {
        if (!jp.parse_uint64(&uval)) return false;
        st.proto_major = static_cast<uint32_t>(uval);
      } else if (key == "proto_minor") {
        if (!jp.parse_uint64(&uval)) return false;
        st.proto_minor = static_cast<uint32_t>(uval);
      } else if (key == "max_readahead") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_readahead = static_cast<uint32_t>(uval);
      } else if (key == "max_write") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_write = static_cast<uint32_t>(uval);
      } else if (key == "max_background") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_background = static_cast<uint32_t>(uval);
      } else if (key == "congestion_threshold") {
        if (!jp.parse_uint64(&uval)) return false;
        st.congestion_threshold = static_cast<uint32_t>(uval);
      } else if (key == "splice_read") {
        if (!jp.parse_bool(&bval)) return false;
        st.splice_read = bval;
      } else if (key == "splice_write") {
        if (!jp.parse_bool(&bval)) return false;
        st.splice_write = bval;
      } else if (key == "explicit_inval_data") {
        if (!jp.parse_bool(&bval)) return false;
        st.explicit_inval_data = bval;
      } else if (key == "auto_inval_data") {
        if (!jp.parse_bool(&bval)) return false;
        st.auto_inval_data = bval;
      } else if (key == "async_dio") {
        if (!jp.parse_bool(&bval)) return false;
        st.async_dio = bval;
      } else if (key == "writeback_cache") {
        if (!jp.parse_bool(&bval)) return false;
        st.writeback_cache = bval;
      } else if (key == "direct_io_allow_mmap") {
        if (!jp.parse_bool(&bval)) return false;
        st.direct_io_allow_mmap = bval;
      } else if (key == "passthrough") {
        if (!jp.parse_bool(&bval)) return false;
        st.passthrough = bval;
      } else if (key == "io_uring") {
        if (!jp.parse_bool(&bval)) return false;
        st.io_uring = bval;
      } else if (key == "io_uring_bufpool") {
        if (!jp.parse_bool(&bval)) return false;
        st.io_uring_bufpool = bval;
      } else if (key == "io_uring_q_depth") {
        if (!jp.parse_uint64(&uval)) return false;
        st.io_uring_q_depth = static_cast<uint32_t>(uval);
      } else if (key == "next_nodeid") {
        if (!jp.parse_uint64(&uval)) return false;
        st.next_nodeid = uval;
      } else if (key == "open_handles") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradeOpenHandle oh;
            if (!jp.peek('}')) {
              while (true) {
                std::string ok;
                if (!jp.parse_string(&ok) || !jp.consume(':')) return false;
                if (ok == "old_fh") {
                  if (!jp.parse_uint64(&oh.old_fh)) return false;
                } else if (ok == "nodeid") {
                  if (!jp.parse_uint64(&oh.nodeid)) return false;
                } else if (ok == "flags") {
                  int64_t fv = 0;
                  if (!jp.parse_int64(&fv)) return false;
                  oh.flags = static_cast<int32_t>(fv);
                } else if (ok == "is_passthrough") {
                  if (!jp.parse_bool(&oh.is_passthrough)) return false;
                } else if (ok == "dead") {
                  if (!jp.parse_bool(&oh.dead)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.open_handles.push_back(oh);
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "open_dir_handles") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradeOpenDirHandle dh;
            if (!jp.peek('}')) {
              while (true) {
                std::string dk;
                if (!jp.parse_string(&dk) || !jp.consume(':')) return false;
                if (dk == "old_fh") {
                  if (!jp.parse_uint64(&dh.old_fh)) return false;
                } else if (dk == "nodeid") {
                  if (!jp.parse_uint64(&dh.nodeid)) return false;
                } else if (dk == "dead") {
                  if (!jp.parse_bool(&dh.dead)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.open_dir_handles.push_back(dh);
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "passthrough_backings") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradePassthroughBacking pb;
            if (!jp.peek('}')) {
              while (true) {
                std::string pk;
                if (!jp.parse_string(&pk) || !jp.consume(':')) return false;
                if (pk == "nodeid") {
                  if (!jp.parse_uint64(&pb.nodeid)) return false;
                } else if (pk == "backing_id") {
                  int64_t bv = 0;
                  if (!jp.parse_int64(&bv)) return false;
                  pb.backing_id = static_cast<int32_t>(bv);
                } else if (pk == "version") {
                  if (!jp.parse_string(&pb.version)) return false;
                } else if (pk == "invalidated") {
                  if (!jp.parse_bool(&pb.invalidated)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.passthrough_backings.push_back(std::move(pb));
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "inodes") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            OssFs::UpgradeInodeSnapshot in;
            if (!jp.peek('}')) {
              while (true) {
                std::string ik;
                if (!jp.parse_string(&ik) || !jp.consume(':')) return false;
                if (ik == "nodeid") {
                  if (!jp.parse_uint64(&in.nodeid)) return false;
                } else if (ik == "parent_nodeid") {
                  if (!jp.parse_uint64(&in.parent_nodeid)) return false;
                } else if (ik == "name") {
                  if (!jp.parse_string(&in.name)) return false;
                } else if (ik == "type") {
                  uint64_t tv = 0;
                  if (!jp.parse_uint64(&tv)) return false;
                  in.type = static_cast<uint8_t>(tv);
                } else if (ik == "size") {
                  if (!jp.parse_uint64(&in.size)) return false;
                } else if (ik == "mtime_sec") {
                  if (!jp.parse_int64(&in.mtime_sec)) return false;
                } else if (ik == "mtime_nsec") {
                  if (!jp.parse_int64(&in.mtime_nsec)) return false;
                } else if (ik == "mode") {
                  uint64_t mv = 0;
                  if (!jp.parse_uint64(&mv)) return false;
                  in.mode = static_cast<uint32_t>(mv);
                } else if (ik == "uid") {
                  uint64_t uv = 0;
                  if (!jp.parse_uint64(&uv)) return false;
                  in.uid = static_cast<uint32_t>(uv);
                } else if (ik == "gid") {
                  uint64_t gv = 0;
                  if (!jp.parse_uint64(&gv)) return false;
                  in.gid = static_cast<uint32_t>(gv);
                } else if (ik == "lookup_cnt") {
                  if (!jp.parse_uint64(&in.lookup_cnt)) return false;
                } else if (ik == "etag") {
                  if (!jp.parse_string(&in.etag)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.inodes.push_back(std::move(in));
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else {
        if (!jp.skip_value()) return false;
      }
      if (jp.consume('}')) break;
      if (!jp.consume(',')) {
        if (err) *err = "expected ',' or '}' in upgrade state JSON";
        return false;
      }
    }
  } else {
    jp.consume('}');
  }

  *out = std::move(st);
  return true;
}

// Replays a synthetic FUSE_INIT wire packet through libfuse's public
// fuse_session_process_buf() so the newly spawned process initializes
// se->conn and sets se->got_init = 1 on an already-mounted /dev/fuse fd
// without accessing any private libfuse struct offsets.
// Uses unknown non-zero unique (0xFFFFFFFFFFFFFFFEULL) so the kernel safely
// ignores the synthetic reply with -ENOENT without disturbing the live mount.
inline void replay_fuse_init_for_upgrade(struct fuse_session *se,
                                         const FuseUpgradeState &st) {
  struct {
    struct fuse_in_header hdr;
    struct fuse_init_in init;
  } pkt {};

  pkt.hdr.len = sizeof(pkt);
  pkt.hdr.opcode = FUSE_INIT;
  pkt.hdr.unique = 0xFFFFFFFFFFFFFFFEULL;
  pkt.hdr.nodeid = 0;

  pkt.init.major = st.proto_major ? st.proto_major : FUSE_KERNEL_VERSION;
  pkt.init.minor = st.proto_minor ? st.proto_minor : FUSE_KERNEL_MINOR_VERSION;
  pkt.init.max_readahead = st.max_readahead;

  uint32_t flags = FUSE_ASYNC_READ | FUSE_ATOMIC_O_TRUNC | FUSE_BIG_WRITES |
                   FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO |
                   FUSE_PARALLEL_DIROPS | FUSE_MAX_PAGES | FUSE_CACHE_SYMLINKS;
  if (st.splice_read) flags |= FUSE_SPLICE_READ;
  if (st.splice_write) flags |= FUSE_SPLICE_WRITE;
  if (st.async_dio) flags |= FUSE_ASYNC_DIO;
  if (st.explicit_inval_data) flags |= FUSE_EXPLICIT_INVAL_DATA;
  if (st.auto_inval_data) flags |= FUSE_AUTO_INVAL_DATA;
  if (st.writeback_cache) flags |= FUSE_WRITEBACK_CACHE;

  uint32_t flags2 = 0;
  // Kernel wire bits shifted by 32 (verified against Linux 7.3.5 & libfuse 3.19):
  //   FUSE_DIRECT_IO_ALLOW_MMAP = bit 36 -> flags2 bit 4  (1U << 4)
  //   FUSE_PASSTHROUGH          = bit 37 -> flags2 bit 5  (1U << 5)
  //   FUSE_OVER_IO_URING        = bit 41 -> flags2 bit 9  (1U << 9)
  //   FUSE_IO_URING_BUFPOOL     = bit 43 -> flags2 bit 11 (1U << 11)
  if (st.direct_io_allow_mmap) flags2 |= (1U << 4);
  if (st.passthrough && !st.writeback_cache) flags2 |= (1U << 5);
  if (st.io_uring) {
    flags2 |= (1U << 9);
    // Intentionally leave FUSE_IO_URING_BUFPOOL (bit 43 / flags2 bit 11) clear
    // across smooth upgrade: Linux 7.3.5 fs/fuse/dev_uring.c rejects a second
    // bufpool registration on an existing fuse_conn with -EEXIST / -EOPNOTSUPP,
    // whereas per-entry payload buffers (bufpool=off) re-register cleanly with
    // 100% FUSE_IO_URING continuity even when the old process used bufpool=on.
  }
  if (flags2 != 0) {
#ifdef FUSE_INIT_EXT
    flags |= FUSE_INIT_EXT;
    pkt.init.flags2 = flags2;
#endif
  }
  pkt.init.flags = flags;

  struct fuse_buf fbuf {};
  fbuf.size = sizeof(pkt);
  fbuf.mem = &pkt;
  fuse_session_process_buf(se, &fbuf);
}

}  // namespace OssFileSystem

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

#include "common/utils.h"

#include <city.h>
#include <fcntl.h>
#include <photon/common/utility.h>
#include <photon/net/utils.h>
#include <photon/thread/thread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/dir.h>
#include <sys/file.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wordexp.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <random>
#include <sstream>
#include <thread>

#include "common/logger.h"

extern char **environ;

std::string join_paths(const std::string &first, const std::string &second) {
  if (first.empty()) {
    return second;
  }
  if (second.empty()) {
    return first;
  }
  if ((first[first.size() - 1] == '/') || (second[0] == '/')) {
    return first + second;
  } else {
    return first + "/" + second;
  }
}

std::string remove_prepend_backslash(const std::string &path) {
  if (path.empty() || path[0] != '/') {
    return path;
  } else if (path == "/") {
    return "";
  } else {
    return path.substr(1, path.size() - 1);
  }
}

std::string add_backslash(const std::string &path) {
  if (path.empty()) {
    return path;
  } else if (path[path.size() - 1] == '/') {
    return path;
  } else {
    return path + "/";
  }
}

bool is_subdir(const std::string &parent, const std::string &child) {
  if (parent.empty() || child.empty()) return false;

  std::string parent_path = add_backslash(parent);
  std::string child_path = add_backslash(child);

  if (parent_path.size() >= child_path.size()) {
    return false;
  } else {
    return child_path.substr(0, parent_path.size()) == parent_path;
  }
}

int daemonize(int foreground, int pipefd[2], void (*log_exit_error)(char)) {
  int fd;
  char c;

  if (foreground) {
    if (chdir("/") != 0) {
      fprintf(stderr, "WARN: daemonize chdir(\"/\") failed: errno=%d (%s)\n",
              errno, strerror(errno));
    }
    return 0;
  }

  pid_t pid = fork();
  switch (pid) {
    case -1:
      return -1;
    case 0:
      // Do not close pipefd[0] here: the caller (main) closes both ends
      // after FUSE exits, and closing the read end here while the caller
      // still closes it later would be a double-close on a possibly
      // recycled fd number.
      break;
    default: {
      // Wait for the child to write its mount-completion status to the pipe.
      // Close the write end so that if the daemon child dies without
      // writing, read() gets EOF instead of blocking forever (the parent
      // inherited its own copy of the write end).
      close(pipefd[1]);
      ssize_t n = read(pipefd[0], &c, sizeof(c));
      if (n <= 0) {
        // EOF means the child died before reporting mount completion, which
        // is always a failure even if its exit code was 0.
        int status = 0;
        waitpid(pid, &status, 0);
        if (WIFSIGNALED(status)) {
          fprintf(stderr,
                  "ERROR: ossfs2 daemon process %d was killed by signal %d, "
                  "mount aborted\n",
                  pid, WTERMSIG(status));
          _exit(128 + WTERMSIG(status));
        }
        int exit_code = WEXITSTATUS(status);
        if (exit_code == 0) {
          exit_code = 1;
        }
        fprintf(stderr,
                "ERROR: ossfs2 daemon process %d exited unexpectedly with "
                "code %d before mount completed\n",
                pid, WEXITSTATUS(status));
        _exit(exit_code);
      }
      log_exit_error(c);
      _exit(c);
    }
  }

  if (setsid() == -1) {
    return -1;
  }

  if (chdir("/") != 0) {
    fprintf(stderr, "WARN: daemonize chdir(\"/\") failed: errno=%d (%s)\n",
            errno, strerror(errno));
  }
  if ((fd = open("/dev/null", O_RDWR, 0)) != -1) {
    dup2(fd, 0);
    dup2(fd, 1);
    dup2(fd, 2);
    if (fd > 2) {
      close(fd);
    }
  }
  return 0;
}

std::string_view trim_string_view(std::string_view s,
                                  std::function<bool(char)> pred) {
  auto ltrim = [pred](std::string_view s) {
    auto it = std::find_if(s.begin(), s.end(),
                           [pred](unsigned char ch) { return !pred(ch); });
    return s.substr(it - s.begin());
  };

  auto rtrim = [pred](std::string_view s) {
    auto it = std::find_if(s.rbegin(), s.rend(), [pred](unsigned char ch) {
                return !pred(ch);
              }).base();
    return s.substr(0, it - s.begin());
  };

  return rtrim(ltrim(s));
}

int64_t get_physical_memory_KiB() {
  FILE *file = fopen("/proc/self/status", "r");
  if (file == NULL) {
    return -1;
  }

  int64_t result = -1;
  char line[128];

  while (fgets(line, 128, file) != nullptr) {
    if (strncmp(line, "VmRSS:", 6) == 0) {
      int len = strlen(line);

      const char *p = line;
      for (; *p && !std::isdigit(*p); ++p) {
      }

      line[len - 3] = 0;
      result = atoll(p);
      break;
    }
  }

  fclose(file);
  return result;
}

void release_assert_fail(const char *file, int line, const char *expr) {
  LOG_ERROR("RELEASE_ASSERT failed at `:`: `", file, line, expr);
  __builtin_trap();
}

std::optional<uint64_t> parse_bytes_string(std::string_view s) {
  auto trimed = trim_string_view(s);
  if (trimed.empty()) return std::nullopt;

  // "-1" stands for unlimited (the max value).
  if (trimed == "-1") return UINT64_MAX;

  size_t num_end = 0;
  while (num_end < trimed.size() && std::isdigit(trimed[num_end])) {
    ++num_end;
  }

  if (num_end == 0) return std::nullopt;

  std::string_view num_str = trimed.substr(0, num_end);
  std::string_view unit_str = trimed.substr(num_end);

  uint64_t value = 0;
  for (char c : num_str) {
    int digit = c - '0';
    if (value > UINT64_MAX / 10) return std::nullopt;
    value *= 10;
    if (value > UINT64_MAX - digit) return std::nullopt;
    value += digit;
  }

  auto to_upper = [](char c) -> char {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
  };

  auto is_equal = [to_upper](std::string_view lhs, std::string_view rhs) {
    if (lhs.size() != rhs.size()) return false;
    for (size_t i = 0; i < lhs.size(); ++i) {
      if (to_upper(lhs[i]) != rhs[i]) return false;
    }
    return true;
  };

  if (!unit_str.empty() && (unit_str.back() == 'B' || unit_str.back() == 'b')) {
    unit_str.remove_suffix(1);
  }

  uint64_t multiplier = 1;
  if (unit_str.empty()) {
    // empty body
  } else if (is_equal(unit_str, "K") || is_equal(unit_str, "KI")) {
    multiplier = 1ULL << 10;
  } else if (is_equal(unit_str, "M") || is_equal(unit_str, "MI")) {
    multiplier = 1ULL << 20;
  } else if (is_equal(unit_str, "G") || is_equal(unit_str, "GI")) {
    multiplier = 1ULL << 30;
  } else if (is_equal(unit_str, "T") || is_equal(unit_str, "TI")) {
    multiplier = 1ULL << 40;
  } else if (is_equal(unit_str, "P") || is_equal(unit_str, "PI")) {
    multiplier = 1ULL << 50;
  } else {
    return std::nullopt;
  }

  if (value != 0 && multiplier > UINT64_MAX / value) {
    return std::nullopt;
  }

  return value * multiplier;
}

static void set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags != -1) {
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

int split_command_tokens(const std::string &command,
                         std::vector<std::string> &tokens) {
  tokens.clear();
  wordexp_t wexp;

  int r = wordexp(command.c_str(), &wexp, WRDE_NOCMD | WRDE_UNDEF);
  if (r != 0) {
    return -r;
  }

  for (size_t i = 0; i < wexp.we_wordc; i++) {
    tokens.push_back(wexp.we_wordv[i]);
  }

  wordfree(&wexp);
  return 0;
}

int run_process_safe(const std::vector<std::string> &args,
                     std::string &stdout_output, std::string &stderr_output,
                     size_t max_output_size, int timeout_sec,
                     bool fail_on_truncate) {
  if (args.empty()) return -EINVAL;

  stdout_output.clear();
  stderr_output.clear();

  // Build argv BEFORE spawning so no heap allocation ever runs between fork
  // and exec, and use pipe2(O_CLOEXEC) + posix_spawn() so multi-threaded
  // daemons neither deadlock on malloc locks nor leak /dev/fuse or pipes (H22).
  std::vector<char *> cargs;
  cargs.reserve(args.size() + 1);
  for (const auto &arg : args) {
    cargs.push_back(const_cast<char *>(arg.c_str()));
  }
  cargs.push_back(nullptr);

  int stdout_pipe[2] = {-1, -1};
  int stderr_pipe[2] = {-1, -1};

  if (::pipe2(stdout_pipe, O_CLOEXEC) == -1 ||
      ::pipe2(stderr_pipe, O_CLOEXEC) == -1) {
    if (stdout_pipe[0] != -1) {
      close(stdout_pipe[0]);
      close(stdout_pipe[1]);
    }
    if (stderr_pipe[0] != -1) {
      close(stderr_pipe[0]);
      close(stderr_pipe[1]);
    }
    return -1;
  }

  auto cleanup_pipes = [&]() {
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
  };
  posix_spawn_file_actions_t actions;
  posix_spawnattr_t attr;
  int fa_rc = ::posix_spawn_file_actions_init(&actions);
  if (fa_rc != 0) {
    cleanup_pipes();
    errno = fa_rc;
    return -1;
  }
  int at_rc = ::posix_spawnattr_init(&attr);
  if (at_rc != 0) {
    ::posix_spawn_file_actions_destroy(&actions);
    cleanup_pipes();
    errno = at_rc;
    return -1;
  }
  // P76 (G71-P1-24): Redirect STDIN to /dev/null and check EVERY posix_spawn_*
  // return code with clean resource rollback on failure.
  int prep_rc = 0;
  if ((prep_rc = ::posix_spawn_file_actions_addopen(
           &actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)) == 0 &&
      (prep_rc = ::posix_spawn_file_actions_adddup2(
           &actions, stdout_pipe[1], STDOUT_FILENO)) == 0 &&
      (prep_rc = ::posix_spawn_file_actions_adddup2(
           &actions, stderr_pipe[1], STDERR_FILENO)) == 0 &&
      (prep_rc = ::posix_spawn_file_actions_addclose(&actions, stdout_pipe[0])) ==
          0 &&
      (prep_rc = ::posix_spawn_file_actions_addclose(&actions, stdout_pipe[1])) ==
          0 &&
      (prep_rc = ::posix_spawn_file_actions_addclose(&actions, stderr_pipe[0])) ==
          0 &&
      (prep_rc = ::posix_spawn_file_actions_addclose(&actions, stderr_pipe[1])) ==
          0) {
    sigset_t empty_mask;
    sigemptyset(&empty_mask);
    sigset_t sigdef_set;
    sigemptyset(&sigdef_set);
    sigaddset(&sigdef_set, SIGPIPE);
    // P67 (G63-P1-19): Place child in its own process group so timeout kills
    // grandchildren cleanly without leaking zombie helpers or hanging pipes.
    if ((prep_rc = ::posix_spawnattr_setsigmask(&attr, &empty_mask)) == 0 &&
        (prep_rc = ::posix_spawnattr_setsigdefault(&attr, &sigdef_set)) == 0 &&
        (prep_rc = ::posix_spawnattr_setpgroup(&attr, 0)) == 0) {
      prep_rc = ::posix_spawnattr_setflags(
          &attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF |
                     POSIX_SPAWN_SETPGROUP);
    }
  }
  if (prep_rc != 0) {
    ::posix_spawn_file_actions_destroy(&actions);
    ::posix_spawnattr_destroy(&attr);
    cleanup_pipes();
    errno = prep_rc;
    return -1;
  }

  pid_t pid = -1;
  int sp_rc = ::posix_spawn(&pid, cargs[0], &actions, &attr, cargs.data(),
                            environ);
  ::posix_spawn_file_actions_destroy(&actions);
  ::posix_spawnattr_destroy(&attr);
  if (sp_rc != 0 || pid <= 0) {
    cleanup_pipes();
    errno = sp_rc ? sp_rc : errno;
    return -1;
  }

  // parent
  close(stdout_pipe[1]);
  close(stderr_pipe[1]);

  set_nonblocking(stdout_pipe[0]);
  set_nonblocking(stderr_pipe[0]);

  char buf[4096];
  auto start_time = std::chrono::steady_clock::now();

  // 0: stdout, 1: stderr
  bool eof[2] = {false, false};
  int read_fd[2] = {stdout_pipe[0], stderr_pipe[0]};
  std::string *output[2] = {&stdout_output, &stderr_output};
  bool timed_out = false;
  bool truncated = false;

  auto yield_us = [](uint64_t us) {
    if (photon::CURRENT != nullptr) {
      photon::thread_usleep(us);
    } else {
      ::usleep(static_cast<useconds_t>(us));
    }
  };

  while (!eof[0] || !eof[1]) {
    if (timeout_sec > 0) {
      auto now = std::chrono::steady_clock::now();
      auto elapsed =
          std::chrono::duration_cast<std::chrono::seconds>(now - start_time)
              .count();
      if (elapsed >= timeout_sec) {
        timed_out = true;
        goto exit;
      }
    }

    bool made_progress = false;
    for (int i = 0; i < 2; i++) {
      if (!eof[i]) {
        ssize_t n = read(read_fd[i], buf, sizeof(buf));
        if (n > 0) {
          made_progress = true;
          if (output[i]->size() < max_output_size) {
            size_t take = std::min<size_t>(
                static_cast<size_t>(n), max_output_size - output[i]->size());
            output[i]->append(buf, take);
            if (static_cast<size_t>(n) > take) {
              truncated = true;
              if (fail_on_truncate) goto exit;
            }
          } else {
            truncated = true;
            if (fail_on_truncate) goto exit;
          }
        } else if (n == -1) {
          if (errno != EAGAIN && errno != EWOULDBLOCK) {
            eof[i] = true;  // Error reading, treat as EOF
          }
        } else {
          // n == 0: EOF
          eof[i] = true;
          made_progress = true;
        }
      }
    }

    if (!made_progress && (!eof[0] || !eof[1])) {
      if (photon::CURRENT != nullptr) {
        // Yield Photon coroutine instead of blocking vCPU in ::usleep (H22).
        photon::thread_usleep(5000);
      } else {
        struct pollfd pfds[2] {};
        nfds_t nf = 0;
        for (int i = 0; i < 2; ++i) {
          if (!eof[i]) {
            pfds[nf].fd = read_fd[i];
            pfds[nf].events = POLLIN | POLLHUP | POLLERR;
            nf++;
          }
        }
        if (nf > 0) {
          (void)::poll(pfds, nf, 10);
        }
      }
    }
  }

exit:
  if (timed_out || (truncated && fail_on_truncate)) {
    (void)::kill(-pid, SIGTERM);
    (void)::kill(pid, SIGTERM);
    yield_us(10000);  // 10ms
    (void)::kill(-pid, SIGKILL);
    (void)::kill(pid, SIGKILL);
  }

  close(stdout_pipe[0]);
  close(stderr_pipe[0]);

  // P76 (G71-P1-24): After pipe EOF (including children that close stdout/stderr
  // early and keep running), poll waitpid(WNOHANG) against `timeout_sec` and
  // escalate SIGTERM -> SIGKILL to `-pid` instead of unbounded blocking waitpid!
  int status = 0;
  bool killed_after_eof = timed_out || (truncated && fail_on_truncate);
  const auto wait_deadline =
      (timeout_sec > 0)
          ? (start_time + std::chrono::seconds(timeout_sec))
          : std::chrono::steady_clock::time_point::max();
  while (true) {
    pid_t wr = ::waitpid(pid, &status, WNOHANG);
    if (wr == pid) break;
    if (wr < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (!killed_after_eof && timeout_sec > 0 &&
        std::chrono::steady_clock::now() >= wait_deadline) {
      timed_out = true;
      killed_after_eof = true;
      (void)::kill(-pid, SIGTERM);
      (void)::kill(pid, SIGTERM);
      for (int k = 0; k < 25; ++k) {
        yield_us(2000);
        pid_t r2 = ::waitpid(pid, &status, WNOHANG);
        if (r2 == pid) goto reaped;
        if (r2 < 0 && errno != EINTR) return -1;
      }
      (void)::kill(-pid, SIGKILL);
      (void)::kill(pid, SIGKILL);
    }
    yield_us(2000);
  }
reaped:

  if (timed_out) {
    return -ETIMEDOUT;
  }

  if (truncated && fail_on_truncate) {
    return -ENOMEM;
  }

  if (!WIFEXITED(status)) {
    return -1;
  }

  return WEXITSTATUS(status);
}

time_t parse_iso8601_time(std::string_view s) {
  if (s.size() < 20) return 0;

  struct tm tm;
  memset(&tm, 0, sizeof(tm));
  char *r = strptime(s.data(), "%Y-%m-%dT%H:%M:%SZ", &tm);
  return r ? timegm(&tm) : 0;
}

bool is_valid_fd(int fd) {
  if (fd < 0) {
    return false;
  }
  if (fcntl(fd, F_GETFD) == -1) {
    return false;
  }

  struct pollfd fdevents = {.fd = fd, .events = POLLIN};
  int ret = poll(&fdevents, 1, 1000);
  if (ret > 0 && fdevents.revents & POLLERR) {
    return false;
  }
  return true;
}

std::vector<std::string_view> split_string(std::string_view str,
                                           std::string_view delimiter) {
  std::vector<std::string_view> parts;

  if (delimiter.empty()) {
    if (!str.empty()) parts.push_back(str);
    return parts;
  }

  size_t pos = 0;
  while (true) {
    size_t next = str.find(delimiter, pos);
    if (next == std::string_view::npos) {
      parts.push_back(str.substr(pos));
      break;
    }
    parts.push_back(str.substr(pos, next - pos));
    pos = next + delimiter.size();
  }

  return parts;
}

bool parse_oss_additional_headers(
    std::string_view str,
    std::vector<std::pair<std::string, std::string>> *headers) {
  std::vector<std::pair<std::string, std::string>> result;
  auto is_space = [](char c) { return c == ' ' || c == '\t'; };
  for (char c : str) {
    if (c == '\r' || c == '\n' || c == '\0') return false;
  }
  if (trim_string_view(str, is_space).empty()) {
    headers->clear();
    return true;
  }
  for (auto item : split_string(str, ";")) {
    auto eq = item.find('=');
    if (eq == std::string_view::npos) return false;
    auto key = trim_string_view(item.substr(0, eq), is_space);
    if (key.empty() || key.find_first_of(" \t:") != std::string_view::npos) {
      return false;
    }
    std::string name(key);
    for (char &c : name) {
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    }
    auto encoded = trim_string_view(item.substr(eq + 1), is_space);
    std::string value;
    if (!encoded.empty() && !photon::net::Base64Decode(encoded, value)) {
      return false;
    }
    for (char c : value) {
      if (c == '\r' || c == '\n' || c == '\0') return false;
    }
    result.emplace_back(std::move(name), std::move(value));
  }
  *headers = std::move(result);
  return true;
}

std::string cityhash128_base64url(std::string_view data) {
  std::string ret;
  unsigned char hash[16];
  auto result = CityHash128(data.data(), data.size());
  std::memcpy(hash, &result.first, 8);
  std::memcpy(hash + 8, &result.second, 8);
  photon::net::Base64Encode({(char *)hash, 16}, ret);
  for (auto &c : ret) {
    if (c == '+')
      c = '-';
    else if (c == '/')
      c = '_';
  }
  while (!ret.empty() && ret.back() == '=') ret.pop_back();
  return ret;
}

std::string normalize_path(std::string_view path) {
  if (path.empty()) return {};
  std::error_code ec;
  std::filesystem::path abs =
      std::filesystem::absolute(std::filesystem::path(path), ec);
  if (ec) return {};
  std::string s = abs.lexically_normal().string();
  if (s.size() > 1 && s.back() == '/') s.pop_back();
  return s;
}

bool normalize_dir_flag(std::string &dir) {
  if (dir.empty()) return true;
  if (dir[0] != '/') {
    fprintf(stderr, "ERROR: directory must be an absolute path: %s\n",
            dir.c_str());
    return false;
  }
  std::string normalized = normalize_path(dir);
  if (normalized.empty()) {
    fprintf(stderr, "ERROR: cannot normalize directory: %s\n", dir.c_str());
    return false;
  }
  dir = normalized;
  return true;
}

// Fail to stderr (logger not up yet) and return false.
#define LOG_DIR_FAIL(...)         \
  do {                            \
    fprintf(stderr, __VA_ARGS__); \
    return false;                 \
  } while (0)

// lstat + type-check dir, mkdir(mode) if missing; re-stat after EEXIST race.
static bool stat_or_mkdir(const std::string &dir, mode_t mode,
                          struct stat *st) {
  if (lstat(dir.c_str(), st) != 0) {
    if (errno != ENOENT)
      LOG_DIR_FAIL("ERROR: cannot stat log dir %s: %s\n", dir.c_str(),
                   strerror(errno));
    if (mkdir(dir.c_str(), mode) != 0 && errno != EEXIST)
      LOG_DIR_FAIL("ERROR: cannot create log dir %s: %s\n", dir.c_str(),
                   strerror(errno));
    if (lstat(dir.c_str(), st) != 0)
      LOG_DIR_FAIL("ERROR: cannot stat log dir %s: %s\n", dir.c_str(),
                   strerror(errno));
  }
  if (S_ISLNK(st->st_mode) || !S_ISDIR(st->st_mode))
    LOG_DIR_FAIL("ERROR: log dir %s must be a real directory, not a %s\n",
                 dir.c_str(), S_ISLNK(st->st_mode) ? "symlink" : "file");
  return true;
}

// Pin, re-check, fchmod if changed; take_over also fchowns to root.
static bool set_log_dir_mode(const std::string &dir, mode_t want,
                             bool take_over) {
  int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  if (fd < 0)
    LOG_DIR_FAIL("ERROR: cannot open log dir %s for hardening: %s\n",
                 dir.c_str(), strerror(errno));
  // Deferred close runs after strerror(), preserving errno.
  DEFER(close(fd));
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      (!take_over && st.st_uid != geteuid()))
    LOG_DIR_FAIL("ERROR: log dir %s changed under us during hardening\n",
                 dir.c_str());
  if (take_over && fchown(fd, 0, (gid_t)-1) != 0)
    LOG_DIR_FAIL("ERROR: cannot take over log dir %s: %s\n", dir.c_str(),
                 strerror(errno));
  if (want != (st.st_mode & 07777) && fchmod(fd, want) != 0)
    LOG_DIR_FAIL("ERROR: cannot chmod log dir %s to %04o: %s\n", dir.c_str(),
                 (unsigned)want, strerror(errno));
  return true;
}

static bool writable_without_sticky(const struct stat &st) {
  return (st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX);
}

// lstat every ancestor of dir (excluding dir itself), creating missing ones.
static bool secure_log_dir_ancestors(const std::string &dir) {
  const bool root = geteuid() == 0;
  std::string path;
  size_t pos = 0;
  while ((pos = dir.find('/', pos + 1)) != std::string::npos) {
    path = dir.substr(0, pos);
    struct stat st;
    if (!stat_or_mkdir(path, 0755, &st)) return false;
    if (root && st.st_uid != 0 && (st.st_mode & (S_IWGRP | S_IWOTH)))
      LOG_DIR_FAIL(
          "ERROR: %s is owned by uid %d and writable by others, "
          "refusing to use it as log dir\n",
          path.c_str(), (int)st.st_uid);
    // No sticky on a g/o-writable ancestor allows symlink swaps.
    if (root && writable_without_sticky(st))
      LOG_DIR_FAIL(
          "ERROR: %s is writable by group/others without the sticky bit, "
          "refusing to use it as log dir\n",
          path.c_str());
    if (!root && ::access(path.c_str(), X_OK) != 0)
      LOG_DIR_FAIL("ERROR: %s is not accessible: %s\n", path.c_str(),
                   strerror(errno));
  }
  return true;
}

bool secure_shared_log_dir(const std::string &dir, bool is_default_path) {
  if (dir.empty()) return true;
  // Vet/create ancestors first so symlinks can't redirect the mkdir/chmod.
  if (!secure_log_dir_ancestors(dir)) return false;
  const bool root = geteuid() == 0;

  struct stat st;
  if (!stat_or_mkdir(dir, is_default_path ? 01777 : 0755, &st)) return false;

  bool take_over = false;
  if (st.st_uid != geteuid()) {
    if (!root) {
      // Multi-user layout: warn only when truly unwritable.
      if (::access(dir.c_str(), W_OK) != 0)
        fprintf(stderr,
                "WARN: log dir %s is owned by uid %d and not writable by the "
                "current user, file logging may be unavailable\n",
                dir.c_str(), (int)st.st_uid);
      return true;
    }
    if (!is_default_path)
      LOG_DIR_FAIL(
          "ERROR: log dir %s is owned by uid %d, please chown it to root\n",
          dir.c_str(), (int)st.st_uid);
    // Root takes over the default dir; per-user entries are vetted below.
    take_over = true;
  }

  // Default is a multi-user drop dir (1777 like /tmp); custom keeps its mode.
  mode_t want = st.st_mode & 07777;
  if (is_default_path) {
    want = 01777;
  } else if (want & (S_IWGRP | S_IWOTH)) {
    want |= S_ISVTX;
  }
  return set_log_dir_mode(dir, want, take_over);
}

bool secure_private_log_dir(const std::string &dir) {
  if (dir.empty()) return true;
  if (!secure_log_dir_ancestors(dir)) return false;

  struct stat st;
  if (!stat_or_mkdir(dir, 0755, &st)) return false;
  if (st.st_uid != geteuid())
    LOG_DIR_FAIL(
        "ERROR: log dir %s is owned by uid %d instead of the current "
        "user; it may have been pre-created by another user, refusing "
        "to use it (remove it manually if this is a false alarm)\n",
        dir.c_str(), (int)st.st_uid);
  // 0755: logs readable by all, writable only by the owner.
  return set_log_dir_mode(dir, 0755, false);
}

#undef LOG_DIR_FAIL

// Check that a directory exists (creating it if absent) and is accessible.
static bool ensure_dir(const std::string &dir) {
  std::error_code ec;
  if (::access(dir.c_str(), R_OK | W_OK | X_OK) == 0) {
    if (!std::filesystem::is_directory(dir, ec)) {
      if (ec) {
        fprintf(stderr, "ERROR: cannot check %s: %s\n", dir.c_str(),
                ec.message().c_str());
      } else {
        fprintf(stderr, "ERROR: %s is not a directory\n", dir.c_str());
      }
      return false;
    }
    return true;
  }
  bool created = std::filesystem::create_directories(dir, ec);
  if (!created && ec) {
    fprintf(stderr, "ERROR: cannot create directory %s: %s\n", dir.c_str(),
            ec.message().c_str());
    return false;
  }
  if (!created) {
    // Directory already exists (TOCTOU race), re-check accessibility.
    if (::access(dir.c_str(), R_OK | W_OK | X_OK) != 0) {
      fprintf(stderr, "ERROR: directory %s is not accessible: %s\n",
              dir.c_str(), strerror(errno));
      return false;
    }
  }
  return true;
}

// Reject if a and b are the same or nested in either direction.
static bool dir_conflict(const std::string &a, const std::string &b) {
  if (a.empty() || b.empty()) return false;
  if (a == b) {
    fprintf(stderr, "ERROR: %s cannot be the same as %s\n", a.c_str(),
            b.c_str());
    return true;
  }
  if (is_subdir(a, b) || is_subdir(b, a)) {
    fprintf(stderr, "ERROR: %s and %s cannot be nested\n", a.c_str(),
            b.c_str());
    return true;
  }
  return false;
}

bool validate_dir_params(std::string_view log_dir, std::string_view cache_dir,
                         std::string_view temp_dir,
                         std::string_view mountpoint) {
  std::string log(log_dir), cache(cache_dir), temp(temp_dir), mp(mountpoint);

  // Reject the root directory.
  for (const auto &dir : {log, cache, temp}) {
    if (dir == "/") {
      fprintf(stderr, "ERROR: directory cannot be the root directory\n");
      return false;
    }
  }

  // Any dir and mountpoint must not be the same or nested in either direction.
  if (dir_conflict(log, mp)) return false;
  if (dir_conflict(cache, mp)) return false;
  if (dir_conflict(temp, mp)) return false;

  // log_dir and cache_dir must not be the same or nested.
  if (dir_conflict(log, cache)) return false;

  // Create cache/temp dirs; the log dir is handled by the secure helpers.
  if (!cache.empty() && !ensure_dir(cache)) return false;
  if (!temp.empty() && !ensure_dir(temp)) return false;

  return true;
}

uint64_t safe_random_seed() noexcept {
  static std::atomic<uint64_t> counter{1};
  uint64_t fallback =
      static_cast<uint64_t>(
          std::chrono::steady_clock::now().time_since_epoch().count()) ^
      (static_cast<uint64_t>(::getpid()) << 32) ^
      static_cast<uint64_t>(
          std::hash<std::thread::id>{}(std::this_thread::get_id())) ^
      (counter.fetch_add(0x9e3779b97f4a7c15ULL, std::memory_order_relaxed) *
       0xbf58476d1ce4e5b9ULL);
  try {
    std::random_device rd;
    uint64_t hi = static_cast<uint64_t>(rd());
    uint64_t lo = static_cast<uint64_t>(rd());
    return (hi << 32) ^ lo ^ fallback;
  } catch (...) {
    return fallback;
  }
}

int open_or_create_with_flock_verified(const std::string &path, mode_t mode,
                                       int timeout_ms) {
  const auto deadline =
      (timeout_ms > 0)
          ? (std::chrono::steady_clock::now() +
             std::chrono::milliseconds(timeout_ms))
          : std::chrono::steady_clock::time_point{};
  constexpr int kMaxUnlinkRetries = 16;
  int unlink_retries = 0;
  while (unlink_retries < kMaxUnlinkRetries) {
    int fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW,
                    mode);
    if (fd < 0) return -1;

    while (true) {
      if (::flock(fd, LOCK_EX | LOCK_NB) == 0) break;
      int err = errno;
      if (err == EINTR) continue;
      if (err != EWOULDBLOCK && err != EAGAIN) {
        ::close(fd);
        errno = err;
        return -1;
      }
      if (timeout_ms <= 0 || std::chrono::steady_clock::now() >= deadline) {
        ::close(fd);
        errno = EWOULDBLOCK;
        return -1;
      }
      if (photon::CURRENT != nullptr) {
        photon::thread_usleep(5000);
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
    }

    struct stat fd_st {};
    struct stat path_st {};
    if (::fstat(fd, &fd_st) == 0 && ::lstat(path.c_str(), &path_st) == 0 &&
        fd_st.st_dev == path_st.st_dev && fd_st.st_ino == path_st.st_ino) {
      return fd;
    }
    // Path was unlinked/replaced between open() and flock(); retry on new inode.
    ::close(fd);
    ++unlink_retries;
  }
  errno = EAGAIN;
  return -1;
}

bool probe_uds_socket_alive(const std::string &path) {
  struct sockaddr_un addr {};
  if (path.empty() || path.size() >= sizeof(addr.sun_path)) return true;
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return true;
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.data(), path.size());
  addr.sun_path[path.size()] = '\0';
  int rc = ::connect(fd, reinterpret_cast<struct sockaddr *>(&addr),
                     sizeof(addr));
  int err = (rc == 0) ? 0 : errno;
  ::close(fd);
  if (rc == 0) return true;
  if (err == ECONNREFUSED || err == ENOENT) return false;
  // EAGAIN / EINPROGRESS / EACCES / etc. conservatively assume live listener.
  return true;
}

bool unlink_uds_if_same_inode(const std::string &path, dev_t expected_dev,
                              ino_t expected_ino) {
  if (path.empty() || expected_ino == 0) return false;
  struct stat st {};
  if (::lstat(path.c_str(), &st) != 0) return false;
  if (!S_ISSOCK(st.st_mode)) return false;
  if (st.st_dev != expected_dev || st.st_ino != expected_ino) return false;
  return ::unlink(path.c_str()) == 0;
}

bool uds_peer_closed(int fd) {
  if (fd < 0) return true;
  // On Linux AF_UNIX SOCK_STREAM, a client calling shutdown(SHUT_WR) after
  // writing its request sets POLLIN/POLLRDHUP (and recv(MSG_PEEK) == 0), while
  // still expecting our reply! Only POLLHUP / POLLERR / POLLNVAL indicates the
  // peer closed its read half (full disconnect).
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = 0;
  int pr = ::poll(&pfd, 1, 0);
  if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
    return true;
  }
  return false;
}

bool is_sensitive_option_key(std::string_view key) {
  if (key.empty()) return false;
  // P34-7: Unescape backslash / octal-escaped key characters (e.g. \163ecret,
  // sec\ret) so obfuscated option names cannot evade redaction.
  std::string low;
  low.reserve(key.size());
  for (size_t i = 0; i < key.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(key[i]);
    if (c == '\\' && i + 1 < key.size()) {
      unsigned char nxt = static_cast<unsigned char>(key[i + 1]);
      if (nxt >= '0' && nxt <= '7') {
        unsigned val = 0;
        size_t digits = 0;
        while (digits < 3 && i + 1 + digits < key.size()) {
          unsigned char d = static_cast<unsigned char>(key[i + 1 + digits]);
          if (d < '0' || d > '7') break;
          val = (val << 3) | static_cast<unsigned>(d - '0');
          ++digits;
        }
        c = static_cast<unsigned char>(val & 0xFFu);
        i += digits;
      } else if ((nxt == 'x' || nxt == 'X') && i + 3 < key.size()) {
        auto hex = [](unsigned char ch) -> int {
          if (ch >= '0' && ch <= '9') return ch - '0';
          if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
          if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
          return -1;
        };
        int hi = hex(static_cast<unsigned char>(key[i + 2]));
        int lo = hex(static_cast<unsigned char>(key[i + 3]));
        if (hi >= 0 && lo >= 0) {
          c = static_cast<unsigned char>((hi << 4) | lo);
          i += 3;
        } else {
          c = nxt;
          ++i;
        }
      } else {
        c = nxt;
        ++i;
      }
    }
    low.push_back(static_cast<char>(std::tolower(c)));
  }
  static constexpr std::string_view kPatterns[] = {
      "key",       "secret",     "token",   "password", "passwd", "auth",
      "sig",       "cred",       "cookie",  "sas",      "kms",    "sse_c",
      "sse-c",     "passphrase", "private", "bearer",   "proxy",
      "additional_headers",      "headers",
  };
  if (low == "sk" || low == "ak") return true;
  for (std::string_view p : kPatterns) {
    if (low.find(p) != std::string::npos) return true;
  }
  return false;
}

static std::string redact_url_userinfo(std::string_view val) {
  size_t scheme = val.find("://");
  if (scheme == std::string_view::npos) return std::string(val);
  size_t auth_start = scheme + 3;
  size_t path_start = val.find('/', auth_start);
  size_t at = val.find('@', auth_start);
  if (at == std::string_view::npos ||
      (path_start != std::string_view::npos && at > path_start)) {
    return std::string(val);
  }
  std::string out;
  out.reserve(val.size());
  out.append(val.data(), auth_start);
  out.append("<REDACTED>");
  out.append(val.data() + at, val.size() - at);
  return out;
}

std::string redact_mount_options(std::string_view raw_opts) {
  if (raw_opts.empty()) return {};
  auto decode_opt_escapes = [](std::string_view s) -> std::string {
    std::string dec;
    dec.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '\\' && i + 1 < s.size()) {
        if (i + 3 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '3' &&
            s[i + 2] >= '0' && s[i + 2] <= '7' && s[i + 3] >= '0' &&
            s[i + 3] <= '7') {
          unsigned v = static_cast<unsigned>(s[i + 1] - '0') * 64U +
                       static_cast<unsigned>(s[i + 2] - '0') * 8U +
                       static_cast<unsigned>(s[i + 3] - '0');
          dec.push_back(static_cast<char>(v));
          i += 3;
          continue;
        }
        dec.push_back(s[i + 1]);
        ++i;
        continue;
      }
      dec.push_back(s[i]);
    }
    return dec;
  };
  // Check whether a value fragment embeds a hidden `,sensitive_key=...`
  // smuggled via `\,` or `\054` / `\075` (ByteFuse MountInfoForLog defense).
  auto has_embedded_sensitive_kv = [&](const std::string &decoded) -> bool {
    size_t p = 0;
    while (p < decoded.size()) {
      size_t c = decoded.find(',', p);
      std::string_view part = (c == std::string::npos)
                                  ? std::string_view(decoded).substr(p)
                                  : std::string_view(decoded).substr(p, c - p);
      size_t eq = part.find('=');
      if (eq != std::string_view::npos) {
        std::string_view k = part.substr(0, eq);
        while (!k.empty() && (k.front() == '-' || k.front() == ' ')) {
          k.remove_prefix(1);
        }
        if (is_sensitive_option_key(k)) return true;
      }
      if (c == std::string::npos) break;
      p = c + 1;
    }
    return false;
  };

  std::string out;
  out.reserve(raw_opts.size());
  size_t pos = 0;
  bool redact_next_ws_value = false;
  while (pos < raw_opts.size()) {
    // Support both comma-separated (-o a=1,b=2) and whitespace-separated CLI
    // opts, tracking backslash parity so escaped commas/spaces never split
    // secrets while decoded embedded secrets are still detected and masked.
    size_t sep = pos;
    size_t backslashes = 0;
    while (sep < raw_opts.size()) {
      char ch = raw_opts[sep];
      if ((ch == ',' || ch == ' ' || ch == '\t' || ch == '\n') &&
          (backslashes % 2 == 0)) {
        break;
      }
      if (ch == '\\') {
        ++backslashes;
      } else {
        backslashes = 0;
      }
      ++sep;
    }
    std::string_view tok = raw_opts.substr(pos, sep - pos);
    if (redact_next_ws_value && !tok.empty()) {
      // Space-separated `--oss_access_key_secret <SECRET>` pair: redact value
      // token unless it starts a brand-new `--flag`.
      if (tok.rfind("--", 0) != 0) {
        out.append("<REDACTED>");
        redact_next_ws_value = false;
      } else {
        redact_next_ws_value = false;
        goto handle_tok;
      }
    } else {
    handle_tok:
      const std::string decoded_tok = decode_opt_escapes(tok);
      size_t raw_eq = tok.find('=');
      size_t dec_eq = decoded_tok.find('=');
      // Fail-closed if an octal/backslash escape hid `=` (e.g. `sk\075secret`)
      // or smuggled a sensitive `k=v` inside a value via `\,` / `\054`.
      if (dec_eq != std::string::npos && raw_eq == std::string_view::npos) {
        std::string_view dk = std::string_view(decoded_tok).substr(0, dec_eq);
        while (!dk.empty() && dk.front() == '-') dk.remove_prefix(1);
        if (is_sensitive_option_key(dk) ||
            has_embedded_sensitive_kv(decoded_tok)) {
          out.append(dk.data(), dk.size());
          out.append("=<REDACTED>");
        } else {
          out.append(redact_url_userinfo(tok));
        }
        redact_next_ws_value = false;
      } else if (raw_eq != std::string_view::npos) {
        std::string_view raw_k = tok.substr(0, raw_eq);
        std::string dec_k_str = decode_opt_escapes(raw_k);
        std::string_view k = dec_k_str;
        while (!k.empty() && k.front() == '-') k.remove_prefix(1);
        const bool backslash_before_eq =
            (raw_k.find('\\') != std::string_view::npos);
        if (is_sensitive_option_key(k) || backslash_before_eq ||
            has_embedded_sensitive_kv(decoded_tok)) {
          out.append(tok.data(), raw_eq + 1);
          out.append("<REDACTED>");
        } else {
          out.append(tok.data(), raw_eq + 1);
          out.append(redact_url_userinfo(tok.substr(raw_eq + 1)));
        }
        redact_next_ws_value = false;
      } else if (has_embedded_sensitive_kv(decoded_tok)) {
        out.append("<REDACTED>");
        redact_next_ws_value = false;
      } else {
        out.append(redact_url_userinfo(tok));
        if (!tok.empty() && tok.front() == '-' && sep < raw_opts.size() &&
            (raw_opts[sep] == ' ' || raw_opts[sep] == '\t')) {
          std::string_view k = decoded_tok;
          while (!k.empty() && k.front() == '-') k.remove_prefix(1);
          redact_next_ws_value = is_sensitive_option_key(k);
        } else {
          redact_next_ws_value = false;
        }
      }
    }
    if (sep < raw_opts.size()) {
      out.push_back(raw_opts[sep]);
      if (raw_opts[sep] == ',' || raw_opts[sep] == '\n') {
        redact_next_ws_value = false;
      }
      pos = sep + 1;
    } else {
      break;
    }
  }
  return out;
}

bool read_regular_file_bounded(const std::string &path, std::string *out,
                               size_t max_bytes, int *err_out) {
  if (out) out->clear();
  if (err_out) *err_out = 0;
  if (!out || path.empty()) {
    if (err_out) *err_out = EINVAL;
    return false;
  }
  int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (err_out) *err_out = errno;
    return false;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int e = errno;
    ::close(fd);
    if (err_out) *err_out = e;
    return false;
  }
  if (!S_ISREG(st.st_mode)) {
    ::close(fd);
    if (err_out) *err_out = EINVAL;
    return false;
  }
  if (max_bytes > 0 && st.st_size > 0 &&
      static_cast<uint64_t>(st.st_size) > max_bytes) {
    ::close(fd);
    if (err_out) *err_out = EFBIG;
    return false;
  }
  if (st.st_size > 0) {
    out->reserve(static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(st.st_size),
                           max_bytes > 0 ? max_bytes : 1024ULL * 1024ULL)));
  }
  char buf[8192];
  for (;;) {
    ssize_t rn = ::read(fd, buf, sizeof(buf));
    if (rn < 0) {
      if (errno == EINTR) continue;
      int e = errno;
      ::close(fd);
      out->clear();
      if (err_out) *err_out = e;
      return false;
    }
    if (rn == 0) break;
    if (max_bytes > 0 && out->size() + static_cast<size_t>(rn) > max_bytes) {
      ::close(fd);
      out->clear();
      if (err_out) *err_out = EFBIG;
      return false;
    }
    out->append(buf, static_cast<size_t>(rn));
  }
  ::close(fd);
  return true;
}

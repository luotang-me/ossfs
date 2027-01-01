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

#include "logger.h"

#include <fcntl.h>
#include <limits.h>
#include <photon/thread/thread.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/utils.h"

using namespace std;

ALogLogger *ossfs_logger_ptr = &default_logger;

static std::atomic<uint64_t> g_log_dropped_total{0};
static std::atomic<uint64_t> g_log_write_errors_total{0};

uint64_t ossfs_log_dropped_total() {
  return g_log_dropped_total.load(std::memory_order_relaxed);
}

uint64_t ossfs_log_write_errors_total() {
  return g_log_write_errors_total.load(std::memory_order_relaxed);
}

int set_ossfs_log_level(int log_level) {
  if (log_level < ALOG_DEBUG || log_level > ALOG_FATAL) return -EINVAL;
  if (ossfs_logger_ptr) ossfs_logger_ptr->log_level = log_level;
  default_logger.log_level = log_level;
  return 0;
}

int get_ossfs_log_level() {
  return ossfs_logger_ptr ? ossfs_logger_ptr->log_level : default_logger.log_level;
}

namespace {

// copied from photon alog.cpp, hardened for non-blocking Photon safety (P37-17)
// Placed in anonymous namespace to avoid ODR collision with PhotonLibOS's own
// BaseLogOutput / LogOutputFile in common/alog.cpp.
class BaseLogOutput : public ILogOutput {
 public:
  std::atomic<uint64_t> throttle{static_cast<uint64_t>(-1UL)};
  std::atomic<uint64_t> count{0};
  std::atomic<time_t> ts{0};
  int log_file_fd;

  BaseLogOutput(int fd = 0) : log_file_fd(fd) {}

  // P37-17: Drop-and-count rate limiting instead of blocking sleep_for(1s) on
  // Photon vCPU threads! Returns true if message may be written.
  bool throttle_allow() {
    const uint64_t lim = throttle.load(std::memory_order_relaxed);
    if (lim == static_cast<uint64_t>(-1UL)) return true;
    const time_t t = time(nullptr);
    time_t prev = ts.load(std::memory_order_relaxed);
    if (t > prev && ts.compare_exchange_strong(prev, t, std::memory_order_relaxed)) {
      count.store(0, std::memory_order_relaxed);
    }
    if (count.fetch_add(1, std::memory_order_relaxed) + 1 > lim) {
      g_log_dropped_total.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    return true;
  }

  void write(int, const char *begin, const char *end) override {
    if (!throttle_allow()) return;
    ssize_t wn = ::write(log_file_fd, begin, end - begin);
    if (wn < 0) {
      g_log_write_errors_total.fetch_add(1, std::memory_order_relaxed);
    }
  }
  virtual int get_log_file_fd() override {
    return __atomic_load_n(&log_file_fd, __ATOMIC_ACQUIRE);
  }
  virtual uint64_t set_throttle(uint64_t t = -1) override {
    throttle.store(t, std::memory_order_relaxed);
    return t;
  }
  virtual uint64_t get_throttle() override {
    return throttle.load(std::memory_order_relaxed);
  }
  virtual void destruct() override {}
};

// copied from photon alog.cpp, with recovery from externally deleted log dir
class LogOutputFile final : public BaseLogOutput {
 public:
  uint64_t log_file_size_limit = 0;
  char *log_file_name = nullptr;
  atomic<uint64_t> log_file_size{0};
  unsigned int log_file_max_cnt = 10;
  bool is_default_log_dir = false;
  atomic<int64_t> reopen_backoff_until_ns{0};
  atomic<int64_t> write_err_backoff_until_ns{0};

  // P43-7: Bounded async flusher ring so disk writes & log rotation never
  // stall FUSE worker / Photon vCPU threads.
  static constexpr size_t kMaxAsyncQueuedLines = 4096;
  static constexpr size_t kMaxAsyncQueuedBytes = 16ULL * 1024 * 1024;
  std::mutex io_mu_;
  std::mutex async_mu_;
  std::condition_variable async_cv_;
  std::condition_variable async_drain_cv_;
  std::deque<std::string> async_queue_;
  size_t async_queued_bytes_ = 0;
  bool async_stop_ = false;
  bool async_running_ = false;
  bool async_draining_ = false;
  std::thread async_thread_;

  ~LogOutputFile() { stop_async_flusher(); }

  void start_async_flusher() {
    std::lock_guard<std::mutex> lk(async_mu_);
    if (async_running_) return;
    async_stop_ = false;
    async_running_ = true;
    async_thread_ = std::thread([this]() { async_worker_loop(); });
  }

  void stop_async_flusher() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(async_mu_);
      if (!async_running_) return;
      async_stop_ = true;
      async_cv_.notify_all();
      th = std::move(async_thread_);
      async_running_ = false;
    }
    if (th.joinable()) th.join();
  }

  void flush_async_sync() {
    std::unique_lock<std::mutex> lk(async_mu_);
    if (!async_running_) return;
    async_cv_.notify_all();
    async_drain_cv_.wait(lk, [this]() {
      return async_queue_.empty() && !async_draining_;
    });
  }

  void write_direct_batch(const std::vector<std::string> &batch) {
    std::lock_guard<std::mutex> iolk(io_mu_);
    if (log_file_fd < 0 || batch.empty()) return;
    const int64_t err_until =
        write_err_backoff_until_ns.load(std::memory_order_relaxed);
    if (err_until > 0) {
      const int64_t now_ns =
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count();
      if (now_ns < err_until) {
        g_log_dropped_total.fetch_add(batch.size(), std::memory_order_relaxed);
        return;
      }
      write_err_backoff_until_ns.store(0, std::memory_order_relaxed);
    }
    std::vector<iovec> iovs;
    iovs.reserve(batch.size());
    for (const auto &s : batch) {
      if (!s.empty()) {
        iovs.push_back(iovec{const_cast<char *>(s.data()), s.size()});
      }
    }
    if (iovs.empty()) return;
    size_t idx = 0;
    uint64_t total_written = 0;
    while (idx < iovs.size()) {
      int cnt = static_cast<int>(std::min<size_t>(iovs.size() - idx, 64));
      ssize_t written = ::writev(log_file_fd, &iovs[idx], cnt);
      if (written < 0) {
        const int werr = errno;
        if (werr == EINTR) continue;
        g_log_write_errors_total.fetch_add(1, std::memory_order_relaxed);
        if (werr == ENOSPC || werr == EDQUOT || werr == EIO || werr == EPIPE) {
          const int64_t now_ns =
              std::chrono::duration_cast<std::chrono::nanoseconds>(
                  std::chrono::steady_clock::now().time_since_epoch())
                  .count();
          write_err_backoff_until_ns.store(now_ns + 1000000000LL,
                                           std::memory_order_relaxed);
        }
        break;
      }
      total_written += static_cast<uint64_t>(written);
      idx += static_cast<size_t>(cnt);
    }
    if (log_file_name && log_file_size_limit && total_written > 0) {
      log_file_size += total_written;
      if (log_file_size > log_file_size_limit) {
        int64_t backoff_until =
            reopen_backoff_until_ns.load(std::memory_order_relaxed);
        if (backoff_until > 0) {
          int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count();
          if (now_ns < backoff_until) return;
        }
        static mutex log_file_lock;
        lock_guard<mutex> guard(log_file_lock);
        if (log_file_size > log_file_size_limit) {
          log_file_rotate();
          reopen_log_output_file();
        }
      }
    }
  }

  void async_worker_loop() {
    std::vector<std::string> batch;
    batch.reserve(64);
    while (true) {
      batch.clear();
      {
        std::unique_lock<std::mutex> lk(async_mu_);
        async_draining_ = false;
        async_drain_cv_.notify_all();
        async_cv_.wait(lk, [this]() {
          return async_stop_ || !async_queue_.empty();
        });
        if (async_queue_.empty() && async_stop_) break;
        async_draining_ = true;
        while (!async_queue_.empty() && batch.size() < 64) {
          async_queued_bytes_ = (async_queued_bytes_ >= async_queue_.front().size())
                                    ? (async_queued_bytes_ - async_queue_.front().size())
                                    : 0;
          batch.push_back(std::move(async_queue_.front()));
          async_queue_.pop_front();
        }
      }
      write_direct_batch(batch);
    }
    std::lock_guard<std::mutex> lk(async_mu_);
    async_draining_ = false;
    async_drain_cv_.notify_all();
  }

  void destruct() override {
    log_output_file_close();
    delete this;
  }

  int fopen(const char *fn) {
    auto mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    // Reject symlinked/foreign files; O_NONBLOCK avoids reader-less FIFO hangs;
    // O_CLOEXEC prevents leaking log FDs into child processes.
    int fd = open(fn,
                  O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK |
                      O_CLOEXEC,
                  mode);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
      close(fd);
      errno = EACCES;
      return -1;
    }
    return fd;
  }

  void write(int level, const char *begin, const char *end) override {
    if (__atomic_load_n(&log_file_fd, __ATOMIC_ACQUIRE) < 0) return;
    if (!throttle_allow()) return;
    const size_t length = (end > begin) ? static_cast<size_t>(end - begin) : 0;
    if (length == 0) return;
    // P43-7: On Photon / FUSE worker coroutines, never stall the vCPU on disk
    // write or log rotation — enqueue into the bounded async flusher ring.
    // On plain OS threads (e.g. CLI / tests) or ALOG_FATAL, write synchronously
    // so deterministic rotation/reopen & fatal diagnostics complete immediately.
    if (photon::CURRENT != nullptr && level != ALOG_FATAL) {
      std::unique_lock<std::mutex> lk(async_mu_);
      if (async_running_) {
        if (async_queue_.size() >= kMaxAsyncQueuedLines ||
            async_queued_bytes_ + length > kMaxAsyncQueuedBytes) {
          g_log_dropped_total.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        async_queue_.emplace_back(begin, length);
        async_queued_bytes_ += length;
        async_cv_.notify_one();
        return;
      }
    }
    if (level == ALOG_FATAL) {
      flush_async_sync();
    }
    std::vector<std::string> single;
    single.emplace_back(begin, length);
    write_direct_batch(single);
  }

  static inline void add_generation(char *buf, int size,
                                    unsigned int generation) {
    if (generation == 0) {
      buf[0] = '\0';
    } else {
      snprintf(buf, size, ".%u", generation);
    }
  }

  void log_output_file_setting_locked(int fd) {
    if (log_file_fd > 2 && log_file_fd != fd) close(log_file_fd);

    __atomic_store_n(&log_file_fd, fd, __ATOMIC_RELEASE);
    off_t end_off = ::lseek(fd, 0, SEEK_END);
    log_file_size.store(end_off > 0 ? static_cast<uint64_t>(end_off) : 0ULL);
    free(log_file_name);
    log_file_name = nullptr;
    log_file_size_limit = 0;
  }

  void log_output_file_setting(int fd) {
    if (fd < 0) return;
    // P47-9: Stop async flusher OUTSIDE io_mu_ (avoiding join deadlock), then
    // hold io_mu_ across FD swap and log_file_name mutation so concurrent
    // write_direct_batch() calls never race on closed FDs or freed pointers.
    stop_async_flusher();
    std::lock_guard<std::mutex> iolk(io_mu_);
    log_output_file_setting_locked(fd);
  }

  int log_output_file_setting(const char *fn, uint64_t rotate_limit,
                              int max_log_files, bool is_default) {
    int fd = fopen(fn);
    if (fd < 0) return -1;

    stop_async_flusher();
    {
      std::lock_guard<std::mutex> iolk(io_mu_);
      log_output_file_setting_locked(fd);
      log_file_name = strdup(fn);
      log_file_size_limit = max(rotate_limit, (uint64_t)(1024 * 1024));
      log_file_max_cnt = static_cast<unsigned int>(std::max(1, max_log_files));
      reopen_backoff_until_ns.store(0, std::memory_order_relaxed);
      is_default_log_dir = is_default;
    }
    start_async_flusher();
    return 0;
  }

  // Rebuild via the secure helpers; shared first sets policy, private's
  // ancestor pass only re-vets it read-only (a deleted dir can't be swapped).
  void recreate_log_dir(const char *fn) {
    std::filesystem::path parent = std::filesystem::path(fn).parent_path();
    std::string shared = parent.parent_path().string();
    if (!secure_shared_log_dir(shared, is_default_log_dir)) return;
    secure_private_log_dir(parent.string());
  }

  void reopen_log_output_file() {
    int fd = fopen(log_file_name);
    if (fd < 0 && errno == ENOENT) {
      recreate_log_dir(log_file_name);
      fd = fopen(log_file_name);
    }
    if (fd < 0) {
      // Back off rotation retries for 5 seconds on failure to avoid lock spin
      // and log flooding when the log directory is read-only/full (H22).
      int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::steady_clock::now().time_since_epoch())
                           .count();
      reopen_backoff_until_ns.store(now_ns + 5LL * 1000 * 1000 * 1000,
                                    std::memory_order_relaxed);
      static char msg[] = "failed to open log output file: ";
      std::ignore = ::write(log_file_fd, msg, sizeof(msg) - 1);
      if (log_file_name)
        std::ignore =
            ::write(log_file_fd, log_file_name, strlen(log_file_name));
      std::ignore = ::write(log_file_fd, "\n", 1);
      return;
    }

    reopen_backoff_until_ns.store(0, std::memory_order_relaxed);
    log_file_size = 0;
    dup2(fd, log_file_fd);  // to make sure log_file_fd
    close(fd);              // doesn't change
  }

  void log_file_rotate() {
    if (!log_file_name || access(log_file_name, F_OK) != 0) return;

    size_t fn_length = strlen(log_file_name);
    if (fn_length + 16 >= PATH_MAX) return;
    char fn0[PATH_MAX], fn1[PATH_MAX];
    memcpy(fn0, log_file_name, fn_length + 1);
    memcpy(fn1, log_file_name, fn_length + 1);

    unsigned int last_generation = 1;  // not include
    while (true) {
      add_generation(fn0 + fn_length, sizeof(fn0) - fn_length, last_generation);
      if (0 != access(fn0, F_OK)) break;
      last_generation++;
    }

    while (last_generation >= 1) {
      add_generation(fn0 + fn_length, sizeof(fn0) - fn_length,
                     last_generation - 1);
      add_generation(fn1 + fn_length, sizeof(fn1) - fn_length, last_generation);

      if (last_generation >= log_file_max_cnt) {
        unlink(fn0);
      } else {
        rename(fn0, fn1);
      }
      last_generation--;
    }
  }

  int log_output_file_close() {
    // P47-9: Join async flusher before locking io_mu_ to avoid deadlock, then
    // guard FD close + buffer free under io_mu_ against concurrent writers.
    stop_async_flusher();
    std::lock_guard<std::mutex> iolk(io_mu_);
    if (log_file_fd < 0) {
      errno = EALREADY;
      return -1;
    }
    int fd_to_close = log_file_fd;
    __atomic_store_n(&log_file_fd, -1, __ATOMIC_RELEASE);
    close(fd_to_close);
    free(log_file_name);
    log_file_name = nullptr;
    log_file_size_limit = 0;
    return 0;
  }
};

class StdLogOutput final : public BaseLogOutput {
 public:
  void destruct() override {
    delete this;
  }

  void write(int level, const char *begin, const char *end) override {
    uint64_t length = end - begin;
    iovec iov{(void *)begin, length};
    if (level == ALOG_ERROR || level == ALOG_FATAL) {
      ::writev(2, &iov, 1);
    } else {
      ::writev(1, &iov, 1);
    }
  }
};

class SyslogLogOutput final : public BaseLogOutput {
 public:
  SyslogLogOutput() = default;

  ~SyslogLogOutput() {
    closelog();
  }

  void destruct() override {}

  void write(int level, const char *begin, const char *end) override {
    int priority;
    switch (level) {
      case ALOG_DEBUG:
        priority = LOG_DEBUG;
        break;
      case ALOG_INFO:
        priority = LOG_INFO;
        break;
      case ALOG_WARN:
        priority = LOG_WARNING;
        break;
      case ALOG_ERROR:
        priority = LOG_ERR;
        break;
      case ALOG_FATAL:
        priority = LOG_CRIT;
        break;
      default:
        priority = LOG_INFO;
        break;
    }
    syslog(priority, "%.*s", (int)(end - begin), begin);
  }
};

}  // namespace

static StdLogOutput _ossfs_log_output_stdout;
ILogOutput *const ossfs_log_output_stdout = &_ossfs_log_output_stdout;

ALogLogger ossfs_logger{ossfs_log_output_stdout, ALOG_DEBUG};

static LogOutputFile ossfs_log_output_file;

int set_ossfs_log_setting(const char *fn, uint64_t rotate_limit,
                          int max_log_files, uint64_t throttle, int log_level,
                          bool is_default_log_dir) {
  int ret = ossfs_log_output_file.log_output_file_setting(
      fn, rotate_limit, max_log_files, is_default_log_dir);
  if (ret < 0) LOG_ERROR_RETURN(0, -1, "Fail to open log file ", fn);
  ossfs_log_output_file.set_throttle(throttle);
  ossfs_logger.log_output = &ossfs_log_output_file;
  ossfs_logger.log_level = log_level;

  ossfs_logger_ptr = &ossfs_logger;
  return 0;
}

void set_ossfs_log_to_stdout(int log_level) {
  ossfs_log_output_file.flush_async_sync();
  ossfs_logger.log_output = ossfs_log_output_stdout;
  ossfs_logger.log_level = log_level;
  ossfs_logger_ptr = &ossfs_logger;
}

static SyslogLogOutput _ossfs_log_output_syslog;

void set_ossfs_log_to_syslog(int log_level) {
  ossfs_log_output_file.flush_async_sync();
  openlog("ossfs2", LOG_PID | LOG_NDELAY, LOG_USER);
  ossfs_logger.log_output = &_ossfs_log_output_syslog;
  ossfs_logger.log_level = log_level;
  ossfs_logger_ptr = &ossfs_logger;
}

void set_default_logger_output_to_syslog(int log_level) {
  default_logger.log_output = &_ossfs_log_output_syslog;
  default_logger.log_level = log_level;
}

void set_default_logger_output_to_ossfs_log_file(int log_level) {
  default_logger.log_output = &ossfs_log_output_file;
  default_logger.log_level = log_level;
}

bool set_ossfs_log_level(std::string_view level_name) {
  std::string low;
  low.reserve(level_name.size());
  for (unsigned char c : level_name) {
    low.push_back(static_cast<char>(std::tolower(c)));
  }
  int lvl = -1;
  if (low == "debug") {
    lvl = ALOG_DEBUG;
  } else if (low == "info") {
    lvl = ALOG_INFO;
  } else if (low == "warn" || low == "warning") {
    lvl = ALOG_WARN;
  } else if (low == "error") {
    lvl = ALOG_ERROR;
  } else if (low == "fatal") {
    lvl = ALOG_FATAL;
  } else {
    return false;
  }
  set_ossfs_log_level(lvl);
  return true;
}

const char *get_ossfs_log_level_name() {
  switch (get_ossfs_log_level()) {
    case ALOG_DEBUG:
      return "debug";
    case ALOG_INFO:
      return "info";
    case ALOG_WARN:
      return "warn";
    case ALOG_ERROR:
      return "error";
    case ALOG_FATAL:
      return "fatal";
    default:
      return "info";
  }
}

__attribute__((constructor)) static void __initial_timezone() {
  tzset();
}

struct OssfsTM : tm {
  uint64_t tsdelta = 0;
  uint32_t dayid = -1, minuteid = -1, tm_usec;
  OssfsTM() : tm{0} {}

  template <typename T>
  T cut(T &x, uint64_t mod) {
    T r = x % mod;
    x /= mod;
    return r;
  }

  void update(uint64_t now0) {
    auto now = now0 + tsdelta;
    tm_usec = cut(now, 1000000ul);
    time_t ts = now;
    tm_sec = cut(now, 60);
    if (unlikely(now != minuteid)) {  // calibrate wall time every minute
      struct timeval tv;
      gettimeofday(&tv, NULL);
      tv.tv_sec -= timezone;
      now = tv.tv_sec * 1000000ul + tv.tv_usec;
      tsdelta = now - now0;
      tm_usec = tv.tv_usec;
      now = ts = tv.tv_sec;
      tm_sec = cut(now, 60);
      minuteid = now;
    }
    tm_min = cut(now, 60);
    tm_hour = cut(now, 24);
    if (unlikely(now != dayid)) {
      dayid = now;
      gmtime_r(&ts, this);
      tm_year += 1900;
      tm_mon++;
    }
  }
};

static thread_local OssfsTM ossfs_alog_time;

LogBuffer &operator<<(LogBuffer &log, const OssfsPrologue &pro) {
  ossfs_alog_time.update(photon::__update_now());
  const auto t = &ossfs_alog_time;

#define DEC_W2P0(x) DEC(x).width(2).padding('0')
  log.printf(t->tm_year, '/');
  log.printf(DEC_W2P0(t->tm_mon), '/');
  log.printf(DEC_W2P0(t->tm_mday), ' ');
  log.printf(DEC_W2P0(t->tm_hour), ':');
  log.printf(DEC_W2P0(t->tm_min), ':');
  log.printf(DEC_W2P0(t->tm_sec), '.');
  log.printf(DEC(t->tm_usec).width(6).padding('0'));

  static const char levels[] = "|DEBUG|INFO |WARN |ERROR|FATAL|TEMP |AUDIT";
  static const pid_t pid = getpid();
  log.level = pro.level;
  log.printf(ALogString(&levels[pro.level * 6], 6));
  log.printf("|pid=", pid, "|th=");
  log.printf(photon::CURRENT, '|');
  if (pro.level != ALOG_AUDIT) {
    log.printf(ALogString(pro.addr_file, pro.len_file), ':');
    log.printf(pro.line, '|');
  }
  return log;
}

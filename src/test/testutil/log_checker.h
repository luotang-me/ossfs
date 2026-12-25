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

#include <fcntl.h>
#include <photon/common/alog.h>
#include <unistd.h>

#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {
namespace testutil {

// P55 (P2-38) + P70 (G63-P2-13): Deterministic in-process log & stdout/stderr
// capture utilities with a real `ILogOutput` Photon sink (`ScopedLogCheckerSink`)
// so unit tests can assert on live LOG_INFO/LOG_WARN/LOG_ERROR lines!
class LogChecker {
 public:
  void record(std::string_view line) {
    std::lock_guard<std::mutex> lk(mu_);
    lines_.emplace_back(line);
  }

  bool contains(std::string_view needle) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto &l : lines_) {
      if (l.find(needle) != std::string::npos) return true;
    }
    return false;
  }

  size_t count_containing(std::string_view needle) const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto &l : lines_) {
      if (l.find(needle) != std::string::npos) ++n;
    }
    return n;
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lines_.clear();
  }

  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return lines_.size();
  }

 private:
  mutable std::mutex mu_;
  std::vector<std::string> lines_;
};

// Real Photon ILogOutput sink that tees live log output into a LogChecker
// while preserving forwarding to the prior logger output.
class ScopedLogCheckerSink : public ILogOutput {
 public:
  explicit ScopedLogCheckerSink(LogChecker *checker,
                                ALogLogger *logger = &default_logger)
      : checker_(checker), logger_(logger) {
    if (logger_) {
      prev_output_ = logger_->log_output;
      logger_->log_output = this;
    }
  }
  ~ScopedLogCheckerSink() {
    if (logger_ && logger_->log_output == this) {
      logger_->log_output = prev_output_;
    }
  }
  void write(int level, const char *begin, const char *end) override {
    if (checker_ && begin && end && end >= begin) {
      checker_->record(std::string_view(begin, static_cast<size_t>(end - begin)));
    }
    if (prev_output_) {
      prev_output_->write(level, begin, end);
    }
  }
  int get_log_file_fd() override {
    return prev_output_ ? prev_output_->get_log_file_fd() : -1;
  }
  uint64_t set_throttle(uint64_t t) override {
    return prev_output_ ? prev_output_->set_throttle(t) : 0;
  }
  uint64_t get_throttle() override {
    return prev_output_ ? prev_output_->get_throttle() : 0;
  }
  void destruct() override {}

 private:
  LogChecker *checker_ = nullptr;
  ALogLogger *logger_ = nullptr;
  ILogOutput *prev_output_ = nullptr;
};

// Captures a POSIX file descriptor (e.g. STDOUT_FILENO / STDERR_FILENO) into a
// string for unit test assertions without leaving dangling redirects.
class ScopedFdCapture {
 public:
  explicit ScopedFdCapture(int target_fd = STDERR_FILENO)
      : target_fd_(target_fd) {
    if (::pipe2(pipe_fds_, O_CLOEXEC) == 0) {
      saved_fd_ = ::dup(target_fd_);
      if (saved_fd_ >= 0) {
        (void)::dup2(pipe_fds_[1], target_fd_);
        active_ = true;
      }
    }
  }

  ~ScopedFdCapture() { stop(); }

  std::string stop() {
    if (!active_) return captured_;
    active_ = false;
    (void)::fflush(nullptr);
    if (saved_fd_ >= 0) {
      (void)::dup2(saved_fd_, target_fd_);
      ::close(saved_fd_);
      saved_fd_ = -1;
    }
    if (pipe_fds_[1] >= 0) {
      ::close(pipe_fds_[1]);
      pipe_fds_[1] = -1;
    }
    char buf[1024];
    while (pipe_fds_[0] >= 0) {
      ssize_t rn = ::read(pipe_fds_[0], buf, sizeof(buf));
      if (rn <= 0) break;
      captured_.append(buf, static_cast<size_t>(rn));
    }
    if (pipe_fds_[0] >= 0) {
      ::close(pipe_fds_[0]);
      pipe_fds_[0] = -1;
    }
    return captured_;
  }

 private:
  int target_fd_ = -1;
  int saved_fd_ = -1;
  int pipe_fds_[2] = {-1, -1};
  bool active_ = false;
  std::string captured_;
};

}  // namespace testutil
}  // namespace OssFileSystem

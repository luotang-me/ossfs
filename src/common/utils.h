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

#include <photon/common/string_view.h>
#include <signal.h>
#include <stdint.h>

#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

std::string join_paths(const std::string &first, const std::string &second);
std::string remove_prepend_backslash(const std::string &path);
std::string add_backslash(const std::string &path);
int daemonize(int foreground, int pipefd[2], void (*log_exit_error)(char));

// Check if child is a subdirectory of parent.
// The inputs should be normalized paths.
bool is_subdir(const std::string &parent, const std::string &child);

std::string_view trim_string_view(
    std::string_view s,
    std::function<bool(char)> pred = [](char c) { return std::isspace(c); });

int64_t get_physical_memory_KiB();

[[noreturn]] __attribute__((noinline, cold)) void release_assert_fail(
    const char *file, int line, const char *expr);

std::optional<uint64_t> parse_bytes_string(std::string_view s);

int split_command_tokens(const std::string &command,
                         std::vector<std::string> &tokens);

int run_process_safe(const std::vector<std::string> &args,
                     std::string &stdout_output, std::string &stderr_output,
                     size_t max_output_size, int timeout_sec = -1,
                     bool fail_on_truncate = true);

time_t parse_iso8601_time(std::string_view s);

bool is_valid_fd(int fd);

std::vector<std::string_view> split_string(std::string_view str,
                                           std::string_view delimiter);

bool parse_oss_additional_headers(
    std::string_view str,
    std::vector<std::pair<std::string, std::string>> *headers);

std::string cityhash128_base64url(std::string_view data);

// Normalize a path to an absolute form with trailing slash stripped.
std::string normalize_path(std::string_view path);

// Normalize a directory flag in place; rejects relative paths.
bool normalize_dir_flag(std::string &dir);

// Prepare the shared log parent dir: default becomes 1777 (root takes over a
// foreign owner), custom keeps its mode and refuses a foreign owner.
bool secure_shared_log_dir(const std::string &dir, bool is_default_path);

// Prepare the per-user log dir: real dir owned by euid, 0755 (readable by all,
// writable only by owner); a foreign owner or symlink is fatal.
bool secure_private_log_dir(const std::string &dir);

// Validate dir params; cache/temp are created here, log dir by secure helpers.
bool validate_dir_params(std::string_view log_dir, std::string_view cache_dir,
                         std::string_view temp_dir,
                         std::string_view mountpoint);

// Async-signal-safe-friendly fallback random seed (never throws on EMFILE).
uint64_t safe_random_seed() noexcept;

// Race-free flock acquisition verifying that the locked fd still corresponds
// to the live path inode (defends against unlink-between-open-and-flock).
// timeout_ms == 0 means non-blocking (LOCK_NB); timeout_ms > 0 polls until
// timeout expires. Returns locked fd >= 0 on success, or -1 with errno set.
int open_or_create_with_flock_verified(const std::string &path, mode_t mode,
                                       int timeout_ms = 0);

// Non-blocking AF_UNIX connect probe: returns true if an active listener owns
// `path`, false only when definitively dead (ECONNREFUSED / ENOENT).
bool probe_uds_socket_alive(const std::string &path);

// Unlinks `path` only if it is still a socket matching (expected_dev, expected_ino).
bool unlink_uds_if_same_inode(const std::string &path, dev_t expected_dev,
                              ino_t expected_ino);

// Non-blocking poll probe returning true if the UDS peer has closed its read half.
bool uds_peer_closed(int fd);

// P30 (P1): Pattern-based mount option / CLI redactor matching sensitive keys
// (key/secret/token/password/auth/sig/cred/cookie/sas/kms/sse-c/passphrase).
bool is_sensitive_option_key(std::string_view key);
std::string redact_mount_options(std::string_view raw_opts);

// P49 (P0-A26, TosFuse utils/config_loader.cc): Safe non-blocking regular-file
// loader defending against readerless FIFO hangs and `/dev/zero`/oversized OOM.
// Uses O_RDONLY|O_NONBLOCK|O_CLOEXEC + fstat(S_ISREG) + bounded streaming read.
bool read_regular_file_bounded(const std::string &path, std::string *out,
                               size_t max_bytes = 1024ULL * 1024ULL,
                               int *err_out = nullptr);

// Blocks every blockable signal for the dynamic scope and restores the
// previous mask on exit. A new thread inherits its creator's mask, so wrap a
// spawn in this to keep signals off that thread -- blocking at the top of the
// new thread's routine instead would leave a window in which a signal could
// still reach it.
class ScopedBlockAllSignal {
 public:
  ScopedBlockAllSignal() {
    sigset_t all;
    sigfillset(&all);
    saved_ = pthread_sigmask(SIG_SETMASK, &all, &old_) == 0;
  }
  ~ScopedBlockAllSignal() {
    if (saved_) pthread_sigmask(SIG_SETMASK, &old_, nullptr);
  }
  ScopedBlockAllSignal(const ScopedBlockAllSignal &) = delete;
  ScopedBlockAllSignal &operator=(const ScopedBlockAllSignal &) = delete;

 private:
  sigset_t old_;
  bool saved_ = false;
};

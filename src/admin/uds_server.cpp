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

#include "uds_server.h"

#include <dirent.h>
#include <photon/net/http/client.h>
#include <photon/thread/thread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <vector>

#include "common/logger.h"
#include "common/utils.h"

namespace OssFileSystem {
namespace Admin {

ControlAdmissionGate &ControlAdmissionGate::global() {
  static ControlAdmissionGate gate;
  return gate;
}

bool ControlAdmissionGate::is_exempt_endpoint(
    std::string_view endpoint_or_action) {
  auto q = endpoint_or_action.find('?');
  if (q != std::string_view::npos) {
    endpoint_or_action = endpoint_or_action.substr(0, q);
  }
  return endpoint_or_action == "/metrics" ||
         endpoint_or_action == "/healthz" ||
         endpoint_or_action == "/readyz" ||
         endpoint_or_action == "cd-status" ||
         endpoint_or_action == "ping";
}

int ControlAdmissionGate::errno_to_http_status(int rc) {
  if (rc == 0) return 200;
  if (rc == -EBUSY) return 409;
  if (rc == -EAGAIN) return 429;
  if (rc == -ESHUTDOWN) return 503;
  return 500;
}

void ControlAdmissionGate::set_max_inflight(size_t max_inflight) {
  std::lock_guard<std::mutex> lk(mu_);
  max_inflight_ = (max_inflight > 0) ? max_inflight : 1;
}

size_t ControlAdmissionGate::max_inflight() const {
  std::lock_guard<std::mutex> lk(mu_);
  return max_inflight_;
}

int ControlAdmissionGate::try_acquire(std::string_view endpoint_or_action,
                                      std::string_view mount_key, bool mutating,
                                      Lease *lease_out) {
  if (lease_out) lease_out->release();
  std::lock_guard<std::mutex> lk(mu_);
  if (is_exempt_endpoint(endpoint_or_action)) {
    ++exempt_total_;
    if (lease_out) {
      *lease_out = Lease(this, std::string(), false, false);
    }
    return 0;
  }
  if (fenced_ && mutating) {
    ++rejected_fenced_total_;
    return -ESHUTDOWN;
  }
  if (active_inflight_ >= max_inflight_) {
    ++rejected_inflight_total_;
    return -EAGAIN;
  }
  std::string mkey(mount_key);
  if (mutating && !mkey.empty()) {
    if (inflight_mounts_.count(mkey) != 0) {
      ++rejected_busy_total_;
      return -EBUSY;
    }
    inflight_mounts_.insert(mkey);
  }
  ++active_inflight_;
  if (mutating) ++active_mutating_;
  ++admitted_total_;
  if (lease_out) {
    *lease_out = Lease(this, std::move(mkey), mutating, true);
  }
  return 0;
}

void ControlAdmissionGate::release_lease(const std::string &mount_key,
                                         bool mutating, bool counted_inflight) {
  if (!counted_inflight) return;
  bool should_notify = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (active_inflight_ > 0) --active_inflight_;
    if (mutating) {
      if (active_mutating_ > 0) --active_mutating_;
      if (!mount_key.empty()) inflight_mounts_.erase(mount_key);
    }
    should_notify = (active_inflight_ == 0 || active_mutating_ == 0);
  }
  if (should_notify) {
    drain_cv_.notify_all();
  }
}

void ControlAdmissionGate::fence() {
  std::lock_guard<std::mutex> lk(mu_);
  fenced_ = true;
}

void ControlAdmissionGate::unfence() {
  std::lock_guard<std::mutex> lk(mu_);
  fenced_ = false;
}

bool ControlAdmissionGate::is_fenced() const {
  std::lock_guard<std::mutex> lk(mu_);
  return fenced_;
}

bool ControlAdmissionGate::wait_drained(uint64_t timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
  std::unique_lock<std::mutex> lk(mu_);
  while (active_inflight_ > 0 || active_mutating_ > 0) {
    if (timeout_ms == 0) return false;
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    if (photon::CURRENT != nullptr) {
      uint64_t rem_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(deadline - now)
              .count());
      uint64_t sleep_us = std::min<uint64_t>(rem_us, 1000ULL);
      lk.unlock();
      photon::thread_usleep(std::max<uint64_t>(1ULL, sleep_us));
      lk.lock();
    } else {
      drain_cv_.wait_until(lk, deadline, [this]() {
        return active_inflight_ == 0 && active_mutating_ == 0;
      });
    }
  }
  return true;
}

ControlAdmissionGate::Stats ControlAdmissionGate::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  Stats s;
  s.active_inflight = active_inflight_;
  s.active_mutating = active_mutating_;
  s.max_inflight = max_inflight_;
  s.fenced = fenced_;
  s.admitted_total = admitted_total_;
  s.exempt_total = exempt_total_;
  s.rejected_busy_total = rejected_busy_total_;
  s.rejected_inflight_total = rejected_inflight_total_;
  s.rejected_fenced_total = rejected_fenced_total_;
  return s;
}

void ControlAdmissionGate::reset_for_test() {
  std::lock_guard<std::mutex> lk(mu_);
  max_inflight_ = kDefaultMaxInflight;
  active_inflight_ = 0;
  active_mutating_ = 0;
  fenced_ = false;
  inflight_mounts_.clear();
  admitted_total_ = 0;
  exempt_total_ = 0;
  rejected_busy_total_ = 0;
  rejected_inflight_total_ = 0;
  rejected_fenced_total_ = 0;
}

namespace {

void classify_uds_control_op(std::string_view action, std::string_view param,
                             bool *mutating_out, std::string *mount_key_out) {
  *mutating_out = false;
  mount_key_out->clear();
  auto first_tokens = [](std::string_view sv, size_t limit) {
    std::vector<std::string> toks;
    std::istringstream iss{std::string(sv)};
    std::string tok;
    while (toks.size() < limit && (iss >> tok)) {
      toks.push_back(std::move(tok));
    }
    return toks;
  };
  if (action == "cd-premount" || action == "cd-switch-backend" ||
      action == "cd-recover-mounts") {
    *mutating_out = true;
    auto toks = first_tokens(param, 1);
    *mount_key_out = toks.empty() ? std::string("__default__") : toks[0];
    return;
  }
  if (action == "mountpoint") {
    auto toks = first_tokens(param, 2);
    if (!toks.empty() &&
        (toks[0] == "preflush" || toks[0] == "update_opt")) {
      *mutating_out = true;
      *mount_key_out =
          (toks.size() >= 2) ? toks[1] : std::string("__default__");
    }
    return;
  }
  if (action == "cd-qos") {
    auto toks = first_tokens(param, 1);
    if (!toks.empty() && (toks[0] == "set" || toks[0] == "reset")) {
      *mutating_out = true;
    }
    return;
  }
  if (action == "cd-flags") {
    auto toks = first_tokens(param, 1);
    if (!toks.empty() && toks[0] == "set") {
      *mutating_out = true;
    }
    return;
  }
  if (action == "cd-accesslog") {
    auto toks = first_tokens(param, 1);
    if (!toks.empty() &&
        (toks[0] == "enable" || toks[0] == "on" || toks[0] == "disable" ||
         toks[0] == "off" || toks[0] == "clear" || toks[0] == "file")) {
      *mutating_out = true;
    }
    return;
  }
  if (action == "cd-failpoint") {
    auto toks = first_tokens(param, 1);
    if (!toks.empty() && (toks[0] == "set" || toks[0] == "clear")) {
      *mutating_out = true;
    }
    return;
  }
  if (action == "cd-mem-prof") {
    auto toks = first_tokens(param, 1);
    if (!toks.empty() &&
        (toks[0] == "start" || toks[0] == "on" || toks[0] == "stop" ||
         toks[0] == "off" || toks[0] == "dump")) {
      *mutating_out = true;
    }
    return;
  }
  if (action == "cd-mem-purge" || action == "set-log-level" ||
      action == "set-metrics" || action == "lock-clear" || action == "warmup") {
    *mutating_out = true;
    return;
  }
}

}  // namespace

static const uint32_t kUdsRecvSize = 1024;
static const uint32_t kUdsMessageLengthSize = 10;
static const size_t kMaxUdsRequestBytes = 64U * 1024U;
static const size_t kMaxUdsResponseBytes = 4U * 1024U * 1024U;
// P31: Adaptive UDS read timeout (>= 30s default; 60s for heavy diagnostics).
static const uint64_t kUdsIoTimeoutUs = 30ULL * 1000 * 1000;        // 30s
static const uint64_t kUdsSlowActionTimeoutUs = 60ULL * 1000 * 1000;  // 60s
static const std::string kUdsDir = "/run/ossfs2";

uint64_t compute_uds_read_timeout_us(std::string_view action) {
  if (action == "debug-bundle" || action == "debug-nodetable" ||
      action == "cd-mem-purge" || action == "cd-mem-prof" ||
      action == "warmup" || action == "dump-status") {
    return kUdsSlowActionTimeoutUs;
  }
  return kUdsIoTimeoutUs;
}

std::string discover_single_daemon_uds_path(const std::string &dir) {
  DIR *dp = ::opendir(dir.c_str());
  if (!dp) return {};
  std::string found;
  while (struct dirent *de = ::readdir(dp)) {
    std::string_view name(de->d_name);
    if (name.rfind("ossfs2_uds_", 0) != 0) continue;
    if (name.size() < 5 || name.substr(name.size() - 5) != ".sock") continue;
    std::string full = join_paths(dir, std::string(name));
    struct stat st {};
    if (::lstat(full.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) continue;
    if (!probe_uds_socket_alive(full)) continue;
    if (!found.empty()) {
      // Ambiguous: multiple live daemons running; caller must pass --pid.
      ::closedir(dp);
      return {};
    }
    found = std::move(full);
  }
  ::closedir(dp);
  return found;
}

// Context structure to hold the process function on the heap.
// This fixes a use-after-free bug where Photon's Delegate only stores
// the address of the handler lambda, which becomes invalid after
// create_uds_server returns.
struct UdsHandlerContext {
  std::function<std::string(std::string_view, std::string_view)> process;
  std::atomic<int> active_conns{0};
  std::atomic<bool> stopping{false};
  std::string socket_path;
  dev_t sock_dev = 0;
  ino_t sock_ino = 0;
  // P43-8 (ByteFuse control_worker.cc): Keep companion .lock flock open for
  // the entire UDS server lifetime and never unlink(".lock").
  int bind_lock_fd = -1;
};

// Static pointer to the context. Since each process has only one UDS server
// and create/destroy are called in the same thread, no lock is needed.
static UdsHandlerContext *g_uds_context = nullptr;

std::string generate_uds_path_from_pid(pid_t pid) {
  if (pid == 0) return "";
  return join_paths(kUdsDir, "ossfs2_uds_" + std::to_string(pid) + ".sock");
}

static bool send_exact(photon::net::ISocketStream *sock, const char *data,
                       size_t len) {
  size_t sent = 0;
  while (sent < len) {
    ssize_t n = sock->send(data + sent, len - sent);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

static bool recv_exact(photon::net::ISocketStream *sock, char *buf,
                       size_t len) {
  size_t got = 0;
  while (got < len) {
    ssize_t n = sock->recv(buf + got, len - got);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

static bool send_message(photon::net::ISocketStream *sock,
                         const std::string &data) {
  std::string length = std::to_string(data.size());
  if (length.size() > kUdsMessageLengthSize) return false;
  length += std::string(kUdsMessageLengthSize - length.size(), '\0');
  if (!send_exact(sock, length.c_str(), length.size())) return false;
  return send_exact(sock, data.c_str(), data.size());
}

static bool recv_message(photon::net::ISocketStream *sock, std::string &output,
                         size_t max_len, bool allow_empty = false) {
  output.clear();
  char length_buf[kUdsMessageLengthSize + 1] = {0};
  if (!recv_exact(sock, length_buf, kUdsMessageLengthSize)) {
    return false;
  }

  size_t digits = 0;
  while (digits < kUdsMessageLengthSize && length_buf[digits] != '\0') {
    if (length_buf[digits] < '0' || length_buf[digits] > '9') {
      return false;
    }
    ++digits;
  }
  if (digits == 0) return false;

  char *endp = nullptr;
  errno = 0;
  unsigned long long parsed = std::strtoull(length_buf, &endp, 10);
  if (errno != 0 || endp != length_buf + digits || parsed > max_len) {
    return false;
  }
  if (parsed == 0) {
    return allow_empty;
  }

  size_t remaining = static_cast<size_t>(parsed);
  output.reserve(remaining);
  char buf[kUdsRecvSize];
  while (remaining > 0) {
    size_t want = std::min<size_t>(kUdsRecvSize, remaining);
    ssize_t recv_size = sock->recv(buf, want);
    if (recv_size <= 0) {
      output.clear();
      return false;
    }
    output.append(buf, static_cast<size_t>(recv_size));
    remaining -= static_cast<size_t>(recv_size);
  }
  return true;
}

static int uds_connection_handler(UdsHandlerContext *ctx,
                                  photon::net::ISocketStream *sock) {
  if (!ctx || !sock) return -1;
  ctx->active_conns.fetch_add(1, std::memory_order_acq_rel);
  DEFER(ctx->active_conns.fetch_sub(1, std::memory_order_acq_rel));
  if (ctx->stopping.load(std::memory_order_acquire)) return -1;

  sock->timeout(kUdsIoTimeoutUs);
#ifdef SO_PEERCRED
  struct ucred cred {};
  socklen_t cred_len = sizeof(cred);
  if (sock->getsockopt(SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0 &&
      cred_len == sizeof(cred)) {
    const uid_t self_uid = ::geteuid();
    if (cred.uid != 0 && cred.uid != self_uid) {
      LOG_WARN("Reject unauthorized UDS peer uid=` (expected 0 or `)", cred.uid,
               self_uid);
      return -1;
    }
  }
#endif

  // P33-21: Dual-protocol UDS framing auto-detection!
  //   - If first byte is ASCII digit ('0'..'9'): 10-byte NUL-padded length
  //     prefix + `action,param` (legacy `ossfs2 stats/warmup/dump-status`).
  //   - If first byte is ASCII letter ('A'..'Z'|'a'..'z'): strictly printable
  //     newline-terminated `action [param...]\n` (unified with `ossfs2 admin`,
  //     `sysinfo_collector.sh`, `inject_ctl_fault.sh`). Any embedded NUL,
  //     control byte, non-alpha prefix (e.g. `-5`), or EOF without `\n` fails
  //     closed!
  char first = 0;
  if (!recv_exact(sock, &first, 1)) return -1;

  const bool is_digit_prefix = (first >= '0' && first <= '9');
  const bool is_alpha_prefix =
      (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z');
  if (!is_digit_prefix && !is_alpha_prefix) return -1;
  bool line_protocol = is_alpha_prefix;
  std::string input;
  if (!line_protocol) {
    char length_buf[kUdsMessageLengthSize + 1] = {0};
    length_buf[0] = first;
    if (!recv_exact(sock, length_buf + 1, kUdsMessageLengthSize - 1)) {
      return -1;
    }
    size_t digits = 0;
    while (digits < kUdsMessageLengthSize && length_buf[digits] != '\0') {
      if (length_buf[digits] < '0' || length_buf[digits] > '9') return -1;
      ++digits;
    }
    if (digits == 0) return -1;
    char *endp = nullptr;
    errno = 0;
    unsigned long long parsed = std::strtoull(length_buf, &endp, 10);
    if (errno != 0 || endp != length_buf + digits ||
        parsed == 0 || parsed > kMaxUdsRequestBytes) {
      return -1;
    }
    size_t remaining = static_cast<size_t>(parsed);
    input.reserve(remaining);
    char buf[kUdsRecvSize];
    while (remaining > 0) {
      size_t want = std::min<size_t>(kUdsRecvSize, remaining);
      ssize_t recv_size = sock->recv(buf, want);
      if (recv_size <= 0) return -1;
      input.append(buf, static_cast<size_t>(recv_size));
      remaining -= static_cast<size_t>(recv_size);
    }
  } else {
    input.push_back(first);
    bool got_newline = false;
    while (input.size() < kMaxUdsRequestBytes) {
      char ch = 0;
      ssize_t n = sock->recv(&ch, 1);
      if (n <= 0) return -1;  // Reject truncated / non-newline-terminated probe
      if (ch == '\n') {
        got_newline = true;
        break;
      }
      if (ch == '\r') continue;
      const unsigned char uc = static_cast<unsigned char>(ch);
      if (uc == 0 || (uc < 0x20 && uc != '\t') || uc == 0x7f) {
        return -1;  // Reject NUL / binary / control injection
      }
      input.push_back(ch);
    }
    if (!got_newline) return -1;
    while (!input.empty() && (input.back() == ' ' || input.back() == '\t')) {
      input.pop_back();
    }
    if (input.empty()) return -1;
  }

  std::string_view input_view = input;
  std::string_view action, param;
  if (!line_protocol) {
    auto pos = input.find(',');
    if (pos == std::string::npos) {
      action = input_view;
    } else {
      action = input_view.substr(0, pos);
      param = input_view.substr(pos + 1, input.size() - pos - 1);
    }
  } else {
    auto pos = input.find_first_of(" \t,");
    if (pos == std::string::npos) {
      action = input_view;
    } else {
      action = input_view.substr(0, pos);
      size_t pstart = input.find_first_not_of(" \t", pos + 1);
      if (pstart != std::string::npos) {
        param = input_view.substr(pstart);
      }
    }
  }

  sock->timeout(compute_uds_read_timeout_us(action));
  bool is_mutating = false;
  std::string mount_key;
  classify_uds_control_op(action, param, &is_mutating, &mount_key);
  ControlAdmissionGate::Lease admission_lease;
  int admit_rc = ControlAdmissionGate::global().try_acquire(
      action, mount_key, is_mutating, &admission_lease);
  std::string output;
  if (admit_rc != 0) {
    const int http_st = ControlAdmissionGate::errno_to_http_status(admit_rc);
    const char *reason = (admit_rc == -EBUSY)
                             ? "mount busy"
                             : ((admit_rc == -ESHUTDOWN)
                                    ? "control plane fenced for upgrade"
                                    : "control plane overloaded");
    output = std::string("{\"ok\":false,\"error\":\"") + std::string(reason) +
             "\",\"errno\":" + std::to_string(-admit_rc) +
             ",\"http_status\":" + std::to_string(http_st) + "}";
  } else {
    output = ctx->process(action, param);
  }
  if (line_protocol) {
    if (output.empty() || output.back() != '\n') output.push_back('\n');
    (void)send_exact(sock, output.data(), output.size());
  } else {
    (void)send_message(sock, output);
  }
  return 0;
}

void send_uds_request(const std::string &uds_path, const std::string &action,
                      const std::string &additional_param,
                      std::string &output) {
  auto client = photon::net::new_uds_client();
  if (client == nullptr) {
    std::cerr << "Failed to new_uds_client" << std::endl;
    return;
  }
  DEFER(delete client);
  const uint64_t io_timeout_us = compute_uds_read_timeout_us(action);
  client->timeout(kUdsIoTimeoutUs);
  auto stream = client->connect(uds_path.c_str(), uds_path.size());
  if (stream == nullptr) {
    std::cerr << "Failed to connect to " << uds_path << std::endl;
    return;
  }
  DEFER(delete stream);
  stream->timeout(io_timeout_us);

  std::string sent_content = action + "," + additional_param;
  if (!send_message(stream, sent_content)) {
    return;
  }

  (void)recv_message(stream, output, kMaxUdsResponseBytes,
                     /*allow_empty=*/true);
}

photon::net::ISocketServer *create_uds_server(
    const std::string &uds_path,
    std::function<std::string(std::string_view, std::string_view)> process) {
  photon::net::ISocketServer *uds_server = nullptr;
  bool ok = false;

  // Allocate context on heap to ensure it outlives this function.
  // Photon's Delegate stores the object address, not a copy, so the
  // object must remain valid for the server's entire lifetime.
  auto *ctx = new UdsHandlerContext{std::move(process)};

  DEFER({
    if (!ok) {
      if (uds_server) delete uds_server;
      if (ctx->bind_lock_fd >= 0) {
        ::close(ctx->bind_lock_fd);
        ctx->bind_lock_fd = -1;
      }
      delete ctx;
    }
  });

  uds_server = photon::net::new_uds_server();
  if (uds_server == nullptr) {
    LOG_ERROR("Failed to new_uds_server");
    return nullptr;
  }

  ::mkdir(kUdsDir.c_str(), 0755);
  // P29 (NEW-P0-14) + P43-8 (ByteFuse control_worker.cc): Hold companion
  // .lock flock for the ENTIRE UDS server lifetime (stored in ctx->bind_lock_fd)
  // and never unlink(".lock") so concurrent restarts always lock the same inode.
  const std::string lock_path = uds_path + ".lock";
  int bind_lock_fd = open_or_create_with_flock_verified(
      lock_path, 0600, /*timeout_ms=*/2000);
  if (bind_lock_fd < 0) {
    LOG_ERROR("Failed to acquire UDS bind lock ` (errno=`)", lock_path, errno);
    return nullptr;
  }
  ctx->bind_lock_fd = bind_lock_fd;

  int r = uds_server->bind(uds_path.c_str(), uds_path.size());
  if (r != 0) {
    if (errno == EADDRINUSE) {
      struct stat stale_st {};
      if (::lstat(uds_path.c_str(), &stale_st) == 0 &&
          S_ISSOCK(stale_st.st_mode) && !probe_uds_socket_alive(uds_path)) {
        LOG_WARN("Remove stale dead UDS file: `", uds_path);
        (void)unlink_uds_if_same_inode(uds_path, stale_st.st_dev,
                                       stale_st.st_ino);
        r = uds_server->bind(uds_path.c_str(), uds_path.size());
      } else {
        LOG_ERROR("Refusing to clobber active/non-socket UDS path `", uds_path);
        errno = EADDRINUSE;
        return nullptr;
      }
    }

    if (r != 0) {
      LOG_ERROR("Failed to bind Unix Domain Socket `", uds_path);
      return nullptr;
    }
  }
  (void)::chmod(uds_path.c_str(), 0600);
  struct stat bound_st {};
  if (::lstat(uds_path.c_str(), &bound_st) == 0 && S_ISSOCK(bound_st.st_mode)) {
    ctx->socket_path = uds_path;
    ctx->sock_dev = bound_st.st_dev;
    ctx->sock_ino = bound_st.st_ino;
  }

  // Use static handler with heap-allocated context.
  // Explicitly construct Handler (Delegate) with context pointer and function.
  photon::net::ISocketServer::Handler handler(ctx, uds_connection_handler);
  r = uds_server->set_handler(handler)->listen();
  if (r != 0) {
    LOG_ERROR("Failed to listen to Unix Domain Socket `", uds_path);
    return nullptr;
  }

  // Success: transfer context ownership to global pointer.
  ok = true;
  g_uds_context = ctx;
  return uds_server;
}

void destroy_uds_server(photon::net::ISocketServer *server) {
  if (server) {
    if (g_uds_context) {
      g_uds_context->stopping.store(true, std::memory_order_release);
    }
    server->terminate();
    if (g_uds_context) {
      // P38-5: Wait for any in-flight UDS handler coroutines to finish before
      // freeing UdsHandlerContext (bounded up to 61s to match 60s slow-command
      // timeout while keeping idle teardown instantaneous).
      for (int i = 0;
           i < 6100 &&
           g_uds_context->active_conns.load(std::memory_order_acquire) > 0;
           ++i) {
        photon::thread_usleep(10 * 1000);
      }
      if (!g_uds_context->socket_path.empty()) {
        if (g_uds_context->sock_ino != 0) {
          (void)unlink_uds_if_same_inode(g_uds_context->socket_path,
                                         g_uds_context->sock_dev,
                                         g_uds_context->sock_ino);
        }
      }
      // P43-8: Release .lock flock AFTER unlinking socket, and NEVER unlink
      // the .lock file itself so sibling restarts always synchronize on one inode.
      if (g_uds_context->bind_lock_fd >= 0) {
        ::close(g_uds_context->bind_lock_fd);
        g_uds_context->bind_lock_fd = -1;
      }
      if (g_uds_context->active_conns.load(std::memory_order_acquire) == 0) {
        delete g_uds_context;
      } else {
        LOG_WARN("UDS server still has ` active conn(s) on teardown; skipping ctx delete",
                 g_uds_context->active_conns.load(std::memory_order_acquire));
      }
      g_uds_context = nullptr;
    }
    delete server;
  }
}

}  // namespace Admin
}  // namespace OssFileSystem

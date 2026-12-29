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

#include "fuse_adapter_ll.h"

#include <fcntl.h>
#include <fuse3/fuse_opt.h>
#include <limits.h>
#include <linux/fs.h>
#include <photon/fs/filesystem.h>
#include <photon/photon.h>
#include <photon/thread/thread-pool.h>
#include <semaphore.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/access_log.h"
#include "common/control_error.h"
#include "common/filesystem.h"
#include "common/fsx_ioctl.h"
#include "common/mountpoint_qos.h"
#include "common/op_hang_monitor.h"
#include "common/shared_keyed_executor.h"
#include "metric/metrics_server.h"
#include "common/fuse_bdi.h"
#include "common/fuse_bpf_filter.h"
#include "common/fuse_iomap.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/numa_affinity.h"
#include "common/posix_lock_manager.h"
#include "fs/fs.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"
#include "fuse_passthrough.h"
#ifdef FUSE_CAP_OVER_IO_URING
#include <fcntl.h>
#include <poll.h>
#include "fuse_uring_pool.h"
#endif
#include "metric/metrics.h"
#include "options.h"

using OssFileSystem::Metric::MetricsType;

#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#ifndef FS_IOC_GETVERSION
#define FS_IOC_GETVERSION _IOR('v', 1, long)
#endif
#ifndef FS_IOC32_GETFLAGS
#define FS_IOC32_GETFLAGS _IOR('f', 1, int)
#endif
#ifndef FS_IOC32_GETVERSION
#define FS_IOC32_GETVERSION _IOR('v', 1, int)
#endif
#ifndef FUSE_IOCTL_UNRESTRICTED
#define FUSE_IOCTL_UNRESTRICTED (1u << 1)
#endif
#ifndef FUSE_IOCTL_DIR
#define FUSE_IOCTL_DIR (1u << 4)
#endif

static IFileSystemFuseLL *fuse_ll_fs = nullptr;
static OssFileSystem::OssFs *g_fuse_ll_oss_fs = nullptr;

// P47-4: Single relaxed atomic load fast-path for live FUSE premount guard
// interception and bijective wire<->backend nodeid proxy translation.
static inline OssFileSystem::PreMountGuardFs *active_premount_guard() {
  if (__builtin_expect(g_fuse_ll_oss_fs != nullptr, 1)) {
    auto &pmg = g_fuse_ll_oss_fs->premount_guard();
    if (__builtin_expect(pmg.is_intercepting(), 0)) {
      return &pmg;
    }
  }
  return nullptr;
}

static inline bool premount_translate_in_or_reply(
    fuse_req_t req, fuse_ino_t wire_ino, fuse_ino_t *backend_out,
    OssFileSystem::PreMountGuardFs **pmg_out = nullptr) {
  auto *pmg = active_premount_guard();
  if (pmg_out) *pmg_out = pmg;
  if (__builtin_expect(pmg == nullptr, 1)) {
    *backend_out = wire_ino;
    return true;
  }
  uint64_t bid = 0;
  int tr = pmg->translate_in_nodeid(wire_ino, &bid);
  if (tr != 0) {
    fuse_reply_err(req, -tr);
    return false;
  }
  *backend_out = static_cast<fuse_ino_t>(bid);
  return true;
}

static inline void premount_translate_out_stat(
    const OssFileSystem::PreMountGuardFs *pmg, struct stat *st) {
  if (__builtin_expect(pmg != nullptr, 0) && st != nullptr &&
      st->st_ino > OssFileSystem::PreMountGuardFs::kRootNodeId) {
    st->st_ino = pmg->translate_out_nodeid(st->st_ino);
  }
}

static inline void premount_translate_out_entry(
    const OssFileSystem::PreMountGuardFs *pmg, struct fuse_entry_param *fe) {
  if (__builtin_expect(pmg != nullptr, 0) && fe != nullptr) {
    if (fe->ino > OssFileSystem::PreMountGuardFs::kRootNodeId) {
      fe->ino = pmg->translate_out_nodeid(fe->ino);
    }
    premount_translate_out_stat(pmg, &fe->attr);
  }
}

static FuseLLOptions fuse_options;

static std::mutex g_caps_mu;
static FuseNegotiatedCaps g_negotiated_caps;

FuseNegotiatedCaps get_fuse_negotiated_caps() {
  std::lock_guard<std::mutex> lk(g_caps_mu);
  return g_negotiated_caps;
}

AdvancedFuseFeatures probe_advanced_fuse_features(
    const std::string &uring_sysfs_path) {
  AdvancedFuseFeatures f;
  struct utsname u {};
  if (::uname(&u) == 0) {
    (void)std::sscanf(u.release, "%d.%d", &f.kernel_major, &f.kernel_minor);
  }
#ifdef FUSE_CAP_PASSTHROUGH
  f.libfuse_passthrough_compiled = true;
#endif
#ifdef FUSE_CAP_OVER_IO_URING
  f.libfuse_io_uring_compiled = true;
#endif
#ifdef FUSE_CAP_IO_URING_BUFPOOL
  f.libfuse_kmbuf_compiled = true;
#endif
#ifdef FUSE_CAP_IOMAP
  f.libfuse_iomap_compiled = true;
#endif
  int ufd = ::open(uring_sysfs_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (ufd >= 0) {
    char c = 0;
    if (::read(ufd, &c, 1) == 1 && (c == 'Y' || c == 'y' || c == '1')) {
      f.kernel_fuse_uring_enabled = true;
    }
    ::close(ufd);
  }
  const bool k618_plus =
      (f.kernel_major > 6) || (f.kernel_major == 6 && f.kernel_minor >= 18);
  f.kernel_kmbuf_ready = k618_plus && f.kernel_fuse_uring_enabled;
  f.kernel_iomap_ready = k618_plus;
  LOG_INFO(
      "FUSE advanced capability probe: kernel=`.` libfuse_pt=` libfuse_uring=` libfuse_kmbuf=` libfuse_iomap=` sysfs_uring=` kmbuf_ready=` iomap_ready=`",
      f.kernel_major, f.kernel_minor, f.libfuse_passthrough_compiled ? 1 : 0,
      f.libfuse_io_uring_compiled ? 1 : 0, f.libfuse_kmbuf_compiled ? 1 : 0,
      f.libfuse_iomap_compiled ? 1 : 0, f.kernel_fuse_uring_enabled ? 1 : 0,
      f.kernel_kmbuf_ready ? 1 : 0, f.kernel_iomap_ready ? 1 : 0);
  return f;
}

// Smooth upgrade: live file handle tracking & legacy-fh remapping.
// Hot read/write paths pay only a single predicted-not-taken atomic load when
// no legacy upgraded handles are open.
static std::mutex g_live_fhs_mu;
static std::unordered_map<uint64_t, FuseLiveHandleInfo> g_live_fhs;
static std::shared_mutex g_upgraded_fhs_mu;
static std::unordered_map<uint64_t, void *> g_upgraded_fhs;
static std::atomic<bool> g_has_upgraded_fhs{false};

static std::mutex g_live_dir_fhs_mu;
static std::unordered_map<uint64_t, FuseLiveDirHandleInfo> g_live_dir_fhs;
static std::shared_mutex g_upgraded_dir_fhs_mu;
static std::unordered_map<uint64_t, void *> g_upgraded_dir_fhs;
static std::atomic<bool> g_has_upgraded_dir_fhs{false};
static std::atomic<bool> g_strict_live_handle_guard{false};
static std::atomic<bool> g_negotiated_no_opendir{false};
static std::atomic<bool> g_ioctl_dir_negotiated{false};
static std::atomic<bool> g_fuse_forced_abort{false};

// P49 (P0-A01): Pin-count registry for live directory handles so `releasedir`
// waits for any concurrent async `readdir`/`readdirplus` workers before
// deleting `OssDirHandle*` (eliminating concurrent readdir-vs-releasedir UAF).
struct DirFhPinState {
  void *ptr = nullptr;
  uint32_t inflight = 0;
  bool released = false;
};
static std::mutex g_dir_fh_pins_mu;
static std::condition_variable g_dir_fh_pins_cv;
static std::unordered_map<uint64_t, DirFhPinState> g_dir_fh_pins;
static std::mutex g_init_complete_cb_mu;
static std::function<void(const FuseNegotiatedCaps &)> g_init_complete_cb;

void set_fuse_strict_live_handle_guard(bool enabled) {
  g_strict_live_handle_guard.store(enabled, std::memory_order_release);
}

bool is_fuse_strict_live_handle_guard_enabled() {
  return g_strict_live_handle_guard.load(std::memory_order_acquire);
}

void set_fuse_init_complete_callback(
    std::function<void(const FuseNegotiatedCaps &)> cb) {
  std::lock_guard<std::mutex> lk(g_init_complete_cb_mu);
  g_init_complete_cb = std::move(cb);
}

static inline void register_live_dir_fh(uint64_t raw_fh, uint64_t nodeid) {
  // P55 (P3-08): Pre-reserve bucket capacity under both maps before mutating
  // so OOM cannot leave half-registered dir handles or leaked lookup_cnt.
  {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    g_live_dir_fhs.reserve(g_live_dir_fhs.size() + 1);
    g_live_dir_fhs[raw_fh] = FuseLiveDirHandleInfo{raw_fh, nodeid, false};
  }
  try {
    std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
    g_dir_fh_pins.reserve(g_dir_fh_pins.size() + 1);
    g_dir_fh_pins[raw_fh] =
        DirFhPinState{reinterpret_cast<void *>(raw_fh), 0U, false};
  } catch (const std::bad_alloc &) {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    g_live_dir_fhs.erase(raw_fh);
    throw;
  }
}

static inline bool unregister_live_dir_fh(uint64_t raw_fh) {
  bool erased = false;
  {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    erased = g_live_dir_fhs.erase(raw_fh) > 0;
  }
  {
    std::unique_lock<std::mutex> plk(g_dir_fh_pins_mu);
    auto it = g_dir_fh_pins.find(raw_fh);
    if (it != g_dir_fh_pins.end()) {
      it->second.released = true;
      // G71-P0-03: Never hold an unordered_map iterator across cv.wait()
      // because concurrent insertions can rehash and invalidate iterators.
      g_dir_fh_pins_cv.wait(plk, [raw_fh]() {
        auto cur = g_dir_fh_pins.find(raw_fh);
        return cur == g_dir_fh_pins.end() || cur->second.inflight == 0;
      });
      g_dir_fh_pins.erase(raw_fh);
    }
  }
  return erased;
}

static inline void *resolve_fuse_dir_fh(uint64_t raw_fh,
                                        bool *is_dead = nullptr) {
  if (is_dead) *is_dead = false;
  if (raw_fh == 0) {
    if (is_dead) *is_dead = true;
    return nullptr;
  }
  {
    std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
    auto it = g_dir_fh_pins.find(raw_fh);
    if (it != g_dir_fh_pins.end()) {
      if (it->second.released || it->second.ptr == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      return it->second.ptr;
    }
  }
  if (__builtin_expect(g_has_upgraded_dir_fhs.load(std::memory_order_acquire),
                       0)) {
    std::shared_lock<std::shared_mutex> lk(g_upgraded_dir_fhs_mu);
    auto it = g_upgraded_dir_fhs.find(raw_fh);
    if (it != g_upgraded_dir_fhs.end()) {
      if (it->second == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      return it->second;
    }
  }
  if (__builtin_expect(
          g_strict_live_handle_guard.load(std::memory_order_acquire), 0)) {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    if (g_live_dir_fhs.find(raw_fh) == g_live_dir_fhs.end()) {
      if (is_dead) *is_dead = true;
      return nullptr;
    }
  }
  return reinterpret_cast<void *>(raw_fh);
}

static inline void *pin_fuse_dir_fh(uint64_t raw_fh, bool *is_dead = nullptr) {
  if (is_dead) *is_dead = false;
  if (raw_fh == 0) {
    if (is_dead) *is_dead = true;
    return nullptr;
  }
  std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
  auto it = g_dir_fh_pins.find(raw_fh);
  if (it != g_dir_fh_pins.end()) {
    if (it->second.released || it->second.ptr == nullptr) {
      if (is_dead) *is_dead = true;
      return nullptr;
    }
    ++it->second.inflight;
    return it->second.ptr;
  }
  if (__builtin_expect(g_has_upgraded_dir_fhs.load(std::memory_order_acquire),
                       0)) {
    std::shared_lock<std::shared_mutex> lk(g_upgraded_dir_fhs_mu);
    auto uit = g_upgraded_dir_fhs.find(raw_fh);
    if (uit != g_upgraded_dir_fhs.end()) {
      if (uit->second == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      auto &st = g_dir_fh_pins[raw_fh];
      st.ptr = uit->second;
      st.inflight = 1;
      st.released = false;
      return st.ptr;
    }
  }
  // Unknown/already-released dir_fh is ALWAYS rejected with -EBADF (no UAF).
  if (is_dead) *is_dead = true;
  return nullptr;
}

static inline void unpin_fuse_dir_fh(uint64_t raw_fh) {
  if (raw_fh == 0) return;
  std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
  auto it = g_dir_fh_pins.find(raw_fh);
  if (it == g_dir_fh_pins.end()) return;
  if (it->second.inflight > 0) --it->second.inflight;
  if (it->second.inflight == 0 && it->second.released) {
    g_dir_fh_pins_cv.notify_all();
  }
}

static inline void *take_and_unregister_fuse_dir_fh(uint64_t raw_fh,
                                                    bool *is_dead = nullptr) {
  if (is_dead) *is_dead = false;
  void *pinned_ptr = nullptr;
  bool had_pin = false;
  {
    std::unique_lock<std::mutex> plk(g_dir_fh_pins_mu);
    auto it = g_dir_fh_pins.find(raw_fh);
    if (it != g_dir_fh_pins.end()) {
      if (it->second.released) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      had_pin = true;
      pinned_ptr = it->second.ptr;
      it->second.released = true;
      // G71-P0-03: Re-lookup by key across cv.wait() to avoid iterator
      // invalidation on concurrent rehash.
      g_dir_fh_pins_cv.wait(plk, [raw_fh]() {
        auto cur = g_dir_fh_pins.find(raw_fh);
        return cur == g_dir_fh_pins.end() || cur->second.inflight == 0;
      });
      g_dir_fh_pins.erase(raw_fh);
    }
  }
  bool was_live = false;
  {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    was_live = g_live_dir_fhs.erase(raw_fh) > 0;
  }
  if (__builtin_expect(g_has_upgraded_dir_fhs.load(std::memory_order_acquire),
                       0)) {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_dir_fhs_mu);
    auto it = g_upgraded_dir_fhs.find(raw_fh);
    if (it != g_upgraded_dir_fhs.end()) {
      void *real_fh = it->second;
      g_upgraded_dir_fhs.erase(it);
      if (g_upgraded_dir_fhs.empty()) {
        g_has_upgraded_dir_fhs.store(false, std::memory_order_release);
      }
      if (real_fh == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      return real_fh;
    }
  }
  if (had_pin) {
    if (pinned_ptr == nullptr && is_dead) *is_dead = true;
    return pinned_ptr;
  }
  if (!was_live) {
    if (is_dead) *is_dead = true;
    return nullptr;
  }
  return reinterpret_cast<void *>(raw_fh);
}

static inline void register_live_fh(uint64_t raw_fh, uint64_t nodeid,
                                    int32_t flags) {
  std::lock_guard<std::mutex> lk(g_live_fhs_mu);
  g_live_fhs[raw_fh] = FuseLiveHandleInfo{raw_fh, nodeid, flags, false};
}

static inline bool unregister_live_fh(uint64_t raw_fh) {
  std::lock_guard<std::mutex> lk(g_live_fhs_mu);
  return g_live_fhs.erase(raw_fh) > 0;
}

static inline void *resolve_fuse_fh(uint64_t raw_fh, bool *is_dead = nullptr) {
  if (is_dead) *is_dead = false;
  if (__builtin_expect(g_has_upgraded_fhs.load(std::memory_order_acquire), 0)) {
    std::shared_lock<std::shared_mutex> lk(g_upgraded_fhs_mu);
    auto it = g_upgraded_fhs.find(raw_fh);
    if (it != g_upgraded_fhs.end()) {
      if (it->second == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      return it->second;
    }
  }
  if (__builtin_expect(
          g_strict_live_handle_guard.load(std::memory_order_acquire), 0)) {
    std::lock_guard<std::mutex> lk(g_live_fhs_mu);
    if (g_live_fhs.find(raw_fh) == g_live_fhs.end()) {
      if (is_dead) *is_dead = true;
      return nullptr;
    }
  }
  return reinterpret_cast<void *>(raw_fh);
}

static inline void *take_and_unregister_fuse_fh(uint64_t raw_fh,
                                                bool *is_dead = nullptr) {
  if (is_dead) *is_dead = false;
  bool was_live = unregister_live_fh(raw_fh);
  if (__builtin_expect(g_has_upgraded_fhs.load(std::memory_order_acquire), 0)) {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_fhs_mu);
    auto it = g_upgraded_fhs.find(raw_fh);
    if (it != g_upgraded_fhs.end()) {
      void *real_fh = it->second;
      g_upgraded_fhs.erase(it);
      if (g_upgraded_fhs.empty()) {
        g_has_upgraded_fhs.store(false, std::memory_order_release);
      }
      if (real_fh == nullptr) {
        if (is_dead) *is_dead = true;
        return nullptr;
      }
      return real_fh;
    }
  }
  if (__builtin_expect(
          g_strict_live_handle_guard.load(std::memory_order_acquire), 0) &&
      !was_live) {
    if (is_dead) *is_dead = true;
    return nullptr;
  }
  return reinterpret_cast<void *>(raw_fh);
}

void *resolve_upgraded_fuse_fh_checked(uint64_t raw_fh, bool *is_dead) {
  return resolve_fuse_fh(raw_fh, is_dead);
}

void *take_upgraded_fuse_fh_checked(uint64_t raw_fh, bool *is_dead) {
  return take_and_unregister_fuse_fh(raw_fh, is_dead);
}

void *resolve_upgraded_fuse_dir_fh_checked(uint64_t raw_fh, bool *is_dead) {
  return resolve_fuse_dir_fh(raw_fh, is_dead);
}

void *take_upgraded_fuse_dir_fh_checked(uint64_t raw_fh, bool *is_dead) {
  return take_and_unregister_fuse_dir_fh(raw_fh, is_dead);
}

std::vector<FuseLiveHandleInfo> snapshot_fuse_live_handles() {
  std::lock_guard<std::mutex> lk(g_live_fhs_mu);
  std::vector<FuseLiveHandleInfo> out;
  out.reserve(g_live_fhs.size());
  for (const auto &kv : g_live_fhs) {
    out.push_back(kv.second);
  }
  return out;
}

void install_upgraded_fuse_handles(
    const std::unordered_map<uint64_t, void *> &remapped,
    const std::vector<FuseLiveHandleInfo> &live_info) {
  {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_fhs_mu);
    g_upgraded_fhs = remapped;
    g_has_upgraded_fhs.store(!g_upgraded_fhs.empty(),
                             std::memory_order_release);
  }
  {
    std::lock_guard<std::mutex> lk(g_live_fhs_mu);
    for (const auto &info : live_info) {
      g_live_fhs[info.fh] = info;
    }
  }
}

void clear_upgraded_fuse_handles() {
  {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_fhs_mu);
    g_upgraded_fhs.clear();
    g_has_upgraded_fhs.store(false, std::memory_order_release);
  }
  {
    std::lock_guard<std::mutex> lk(g_live_fhs_mu);
    g_live_fhs.clear();
  }
  {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_dir_fhs_mu);
    g_upgraded_dir_fhs.clear();
    g_has_upgraded_dir_fhs.store(false, std::memory_order_release);
  }
  {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    g_live_dir_fhs.clear();
  }
  {
    std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
    g_dir_fh_pins.clear();
    g_dir_fh_pins_cv.notify_all();
  }
}

std::vector<FuseLiveDirHandleInfo> snapshot_fuse_live_dir_handles() {
  std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
  std::vector<FuseLiveDirHandleInfo> out;
  out.reserve(g_live_dir_fhs.size());
  for (const auto &kv : g_live_dir_fhs) {
    out.push_back(kv.second);
  }
  return out;
}

void install_upgraded_fuse_dir_handles(
    const std::unordered_map<uint64_t, void *> &remapped,
    const std::vector<FuseLiveDirHandleInfo> &live_info) {
  {
    std::unique_lock<std::shared_mutex> lk(g_upgraded_dir_fhs_mu);
    g_upgraded_dir_fhs = remapped;
    g_has_upgraded_dir_fhs.store(!g_upgraded_dir_fhs.empty(),
                                 std::memory_order_release);
  }
  {
    std::lock_guard<std::mutex> lk(g_live_dir_fhs_mu);
    for (const auto &info : live_info) {
      g_live_dir_fhs[info.fh] = info;
    }
  }
  {
    std::lock_guard<std::mutex> plk(g_dir_fh_pins_mu);
    for (const auto &kv : remapped) {
      g_dir_fh_pins[kv.first] = DirFhPinState{kv.second, 0U, false};
    }
  }
}

// Smooth upgrade loop wake coordination (wakes sem_wait in FUSE loop via
// SIGUSR2 without invoking SIGTERM exit status).
static std::atomic<bool> g_fuse_handoff_requested{false};
static std::atomic<bool> g_fuse_loop_active{false};
static std::mutex g_fuse_loop_tid_mu;
static pthread_t g_fuse_loop_main_tid{};

static void fuse_handoff_wake_sig_handler(int /*sig*/) {
  // Intentionally empty: non-SA_RESTART interrupts sem_wait() with EINTR.
}

static void drain_fuse_uring_async_pools_for_handoff();

void request_fuse_loop_handoff(struct fuse_session *se) {
  g_fuse_handoff_requested.store(true, std::memory_order_release);
  // Drain offloaded FUSE_IO_URING worker pools BEFORE fuse_session_exit(se)
  // triggers libfuse's fuse_uring_stop(), ensuring zero in-flight fuse_req_t
  // pointers remain when ring->queues are destroyed.
  drain_fuse_uring_async_pools_for_handoff();
  if (se != nullptr) {
    fuse_session_exit(se);
  }
  for (int i = 0; i < 25; ++i) {
    if (!g_fuse_loop_active.load(std::memory_order_acquire)) break;
    {
      std::lock_guard<std::mutex> lk(g_fuse_loop_tid_mu);
      if (g_fuse_loop_active.load(std::memory_order_acquire)) {
        pthread_kill(g_fuse_loop_main_tid, SIGUSR2);
      }
    }
    usleep(20 * 1000);
  }
}

bool is_fuse_loop_handoff_requested() {
  return g_fuse_handoff_requested.load(std::memory_order_acquire);
}

void reset_fuse_loop_handoff_state() {
  g_fuse_handoff_requested.store(false, std::memory_order_release);
}

#ifdef FUSE_CAP_PASSTHROUGH
static std::atomic<bool> g_passthrough_active{false};
static OssFileSystem::FusePassthroughTracker g_passthrough_tracker;
#endif

bool begin_smooth_upgrade_write_pt_freeze() {
#ifdef FUSE_CAP_PASSTHROUGH
  if (!g_passthrough_active.load(std::memory_order_acquire)) {
    return true;
  }
  return g_passthrough_tracker.try_begin_write_pt_freeze();
#else
  return true;
#endif
}

void cancel_smooth_upgrade_write_pt_freeze() {
#ifdef FUSE_CAP_PASSTHROUGH
  g_passthrough_tracker.cancel_write_pt_freeze();
#endif
}

void snapshot_fuse_passthrough_for_upgrade(
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
        *backings,
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
        *handles) {
#ifdef FUSE_CAP_PASSTHROUGH
  if (g_passthrough_active.load(std::memory_order_acquire)) {
    g_passthrough_tracker.snapshot_for_upgrade(backings, handles);
    return;
  }
#endif
  if (backings) backings->clear();
  if (handles) handles->clear();
}

#ifdef FUSE_CAP_PASSTHROUGH
static std::atomic<bool> g_passthrough_upgrade_seeded{false};
#endif

void restore_fuse_passthrough_from_upgrade(
    const std::vector<
        OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
        &backings,
    const std::vector<
        OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
        &handles) {
#ifdef FUSE_CAP_PASSTHROUGH
  // Allow seeding the tracker BEFORE replay_fuse_init_for_upgrade() so there is
  // zero race window once FUSE_IO_URING ring threads begin accepting requests
  // inside _do_init() -> fuse_uring_start().
  g_passthrough_tracker.restore_from_upgrade(backings, handles);
  g_passthrough_upgrade_seeded.store(true, std::memory_order_release);
#else
  (void)backings;
  (void)handles;
#endif
}

static std::atomic<int> g_fuse_session_fd{-1};

static void close_fuse_backing_by_fd(int32_t bid) {
#ifdef FUSE_CAP_PASSTHROUGH
  int fd = g_fuse_session_fd.load(std::memory_order_acquire);
  if (fd >= 0 && bid > 0) {
    // FUSE_DEV_IOC_BACKING_CLOSE = _IOW(229, 2, uint32_t) in linux/fuse.h.
    constexpr unsigned long kFuseDevIocBackingClose = _IOW(229, 2, uint32_t);
    uint32_t id = static_cast<uint32_t>(bid);
    (void)::ioctl(fd, kFuseDevIocBackingClose, &id);
  }
#else
  (void)bid;
#endif
}

void drain_idle_fuse_passthrough_pool(int fuse_fd) {
#ifdef FUSE_CAP_PASSTHROUGH
  // FUSE_DEV_IOC_BACKING_CLOSE = _IOW(229, 2, uint32_t) in linux/fuse.h.
  constexpr unsigned long kFuseDevIocBackingClose = _IOW(229, 2, uint32_t);
  g_passthrough_tracker.drain_idle_pool([fuse_fd, kFuseDevIocBackingClose](
                                            int32_t bid) {
    if (fuse_fd >= 0 && bid > 0) {
      uint32_t id = static_cast<uint32_t>(bid);
      (void)::ioctl(fuse_fd, kFuseDevIocBackingClose, &id);
    }
  });
#else
  (void)fuse_fd;
#endif
}

void enable_fuse_passthrough_fdstore_persist(const std::string &state_path) {
#ifdef FUSE_CAP_PASSTHROUGH
  g_passthrough_tracker.set_fdstore_persist_path(state_path);
#else
  (void)state_path;
#endif
}

void disable_fuse_passthrough_fdstore_persist() {
#ifdef FUSE_CAP_PASSTHROUGH
  g_passthrough_tracker.set_fdstore_persist_path("");
#endif
}

void invalidate_fuse_passthrough_inode(uint64_t ino) {
#ifdef FUSE_CAP_PASSTHROUGH
  if (g_passthrough_active.load(std::memory_order_relaxed)) {
    g_passthrough_tracker.invalidate_inode(ino, close_fuse_backing_by_fd);
  }
#else
  (void)ino;
#endif
}

bool restore_fuse_passthrough_from_fdstore(const std::string &state_path,
                                           size_t *backings_restored,
                                           size_t *handles_restored) {
#ifdef FUSE_CAP_PASSTHROUGH
  size_t b = 0, h = 0;
  bool ok = g_passthrough_tracker.load_fdstore_state_file(state_path, &b, &h);
  if (backings_restored) *backings_restored = b;
  if (handles_restored) *handles_restored = h;
  if (ok && (b > 0 || h > 0)) {
    g_passthrough_upgrade_seeded.store(true, std::memory_order_release);
  }
  return ok;
#else
  (void)state_path;
  if (backings_restored) *backings_restored = 0;
  if (handles_restored) *handles_restored = 0;
  return false;
#endif
}

static std::atomic<uint64_t> g_fuse_uring_ops{0};
static std::atomic<uint64_t> g_fuse_dev_fuse_ops{0};

static inline void record_fuse_req_transport(fuse_req_t req) {
  if (!req) return;
#ifdef FUSE_CAP_OVER_IO_URING
  if (fuse_req_is_uring(req)) {
    g_fuse_uring_ops.fetch_add(1, std::memory_order_relaxed);
    return;
  }
#endif
  g_fuse_dev_fuse_ops.fetch_add(1, std::memory_order_relaxed);
}

OssFileSystem::FusePassthroughTracker::Stats get_fuse_passthrough_stats() {
#ifdef FUSE_CAP_PASSTHROUGH
  return g_passthrough_tracker.stats();
#else
  return {};
#endif
}

static std::atomic<bool> g_dont_mask_active{false};
static std::mutex g_fuse_qos_mu;
static std::unique_ptr<OssFileSystem::SharedKeyedExecutor> g_fuse_qos_exec;
static std::unique_ptr<OssFileSystem::MountpointQosWorker> g_fuse_qos_worker;

static OssFileSystem::MountpointQosWorker *get_fuse_qos_worker() {
  std::lock_guard<std::mutex> lk(g_fuse_qos_mu);
  return g_fuse_qos_worker ? g_fuse_qos_worker.get()
                           : &OssFileSystem::MountpointQosWorker::global();
}

static void start_fuse_qos_worker() {
  std::lock_guard<std::mutex> lk(g_fuse_qos_mu);
  if (g_fuse_qos_worker) return;
  g_fuse_qos_exec = std::make_unique<OssFileSystem::SharedKeyedExecutor>(
      4, 4,
      []() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
      },
      []() { photon::fini(); });
  g_fuse_qos_worker = std::make_unique<OssFileSystem::MountpointQosWorker>(
      g_fuse_qos_exec.get());
}

static void flush_fuse_qos_worker_and_drain() {
  OssFileSystem::MountpointQosWorker *w = nullptr;
  {
    std::lock_guard<std::mutex> lk(g_fuse_qos_mu);
    w = g_fuse_qos_worker.get();
  }
  if (w) {
    w->flush_due_now_and_drain();
  }
  OssFileSystem::MountpointQosWorker::global().flush_due_now_and_drain();
}

static void stop_fuse_qos_worker() {
  // Declare executor BEFORE worker so `w` is always destroyed before `ex`
  // (reverse stack unwind order) even if an early exit occurs.
  std::unique_ptr<OssFileSystem::SharedKeyedExecutor> ex;
  std::unique_ptr<OssFileSystem::MountpointQosWorker> w;
  {
    std::lock_guard<std::mutex> lk(g_fuse_qos_mu);
    w = std::move(g_fuse_qos_worker);
    ex = std::move(g_fuse_qos_exec);
  }
  if (w) {
    w->flush_due_now_and_drain();
    w->stop();
    w.reset();
  }
  if (ex) {
    ex->stop();
    ex.reset();
  }
}

#ifdef FUSE_CAP_OVER_IO_URING
static std::atomic<int> g_fuse_loop_threads{32};
static OssFileSystem::FuseUringAsyncPool g_uring_async_pool;
static OssFileSystem::FuseUringAsyncPool g_uring_meta_pool;

static void drain_async_forget_queue_for_handoff();

static void drain_fuse_uring_async_pools_for_handoff() {
  // P29 (P0-1) + P37-21: Drain delayed QoS callbacks, io_uring pools, AND
  // AsyncForgetQueue BEFORE exporting upgrade inodes or tearing down OssFs so
  // no stale forget inflates lookup_cnt or UAFs a destroyed OssFs*!
  OssFileSystem::MountpointQosController::global().stop();
  flush_fuse_qos_worker_and_drain();
  g_uring_meta_pool.stop_and_drain();
  g_uring_async_pool.stop_and_drain();
  drain_async_forget_queue_for_handoff();
}

void set_fuse_loop_threads_hint(int threads) {
  g_fuse_loop_threads.store(threads, std::memory_order_relaxed);
}
#else
static void drain_async_forget_queue_for_handoff();

static void drain_fuse_uring_async_pools_for_handoff() {
  OssFileSystem::MountpointQosController::global().stop();
  flush_fuse_qos_worker_and_drain();
  drain_async_forget_queue_for_handoff();
}
void set_fuse_loop_threads_hint(int /*threads*/) {}
#endif
#ifdef FUSE_CAP_OVER_IO_URING
static std::atomic<int> g_uring_sig_write_fd{-1};
static std::atomic<int> g_uring_sig_num{0};
static std::atomic<int> g_uring_sig_count{0};
static std::atomic<bool> g_uring_sig_notified{false};
static std::atomic<bool> g_uring_self_wake{false};

static void uring_drain_sig_handler(int sig) {
  int saved_errno = errno;
  // P63 (G63-P0-09): Ignore drain_watcher's self-sent pthread_kill wakeup so a
  // single clean SIGTERM never increments g_uring_sig_count to 2 and falsely
  // marks a clean shutdown as `g_fuse_forced_abort = true`!
  if (g_uring_self_wake.load(std::memory_order_acquire)) {
    errno = saved_errno;
    return;
  }
  int expected = 0;
  g_uring_sig_num.compare_exchange_strong(expected, sig,
                                          std::memory_order_acq_rel);
  int cnt = g_uring_sig_count.fetch_add(1, std::memory_order_acq_rel) + 1;
  int fd = g_uring_sig_write_fd.load(std::memory_order_acquire);
  if (!g_uring_sig_notified.exchange(true, std::memory_order_acq_rel)) {
    if (fd >= 0) {
      char b = 1;
      ssize_t n = ::write(fd, &b, 1);
      (void)n;
    }
  } else if (cnt >= 2 && fd >= 0) {
    // M3: Repeated SIGTERM/SIGINT signals a forced abort during slow drain.
    g_fuse_forced_abort.store(true, std::memory_order_release);
    char b = 3;
    ssize_t n = ::write(fd, &b, 1);
    (void)n;
  }
  errno = saved_errno;
}
#endif

FuseRuntimeTelemetry get_fuse_runtime_telemetry() {
  FuseRuntimeTelemetry t;
  t.uring_ops = g_fuse_uring_ops.load(std::memory_order_relaxed);
  t.dev_fuse_ops = g_fuse_dev_fuse_ops.load(std::memory_order_relaxed);
  const auto caps = get_fuse_negotiated_caps();
  t.uring_negotiated = caps.io_uring;
  t.uring_bufpool_negotiated = caps.io_uring_bufpool;
  t.uring_kmbuf_negotiated = caps.io_uring_kmbuf;
#ifdef FUSE_CAP_OVER_IO_URING
  const auto pst = g_uring_async_pool.stats();
  const auto mst = g_uring_meta_pool.stats();
  t.uring_async_offloaded = pst.offloaded + mst.offloaded;
  t.uring_async_inline_fallbacks = pst.inline_fallbacks + mst.inline_fallbacks;
  t.uring_async_workers = static_cast<uint32_t>(pst.workers + mst.workers);
  t.uring_async_in_flight = static_cast<uint32_t>(pst.in_flight + mst.in_flight);
#endif
  t.passthrough = get_fuse_passthrough_stats();
  return t;
}

// Unified 32-bit (libfuse <= 3.16) and 64-bit (libfuse >= 3.17) capability
// helpers so init() never mixes deprecated conn->want with conn->want_ext.
static inline bool fuse_cap_supported(const struct fuse_conn_info *conn,
                                      uint64_t flag) {
#ifdef FUSE_CAP_PASSTHROUGH
  return (conn->capable_ext & flag) != 0;
#else
  return (conn->capable & static_cast<uint32_t>(flag)) != 0;
#endif
}

static inline void fuse_cap_set(struct fuse_conn_info *conn, uint64_t flag) {
#ifdef FUSE_CAP_PASSTHROUGH
  fuse_set_feature_flag(conn, flag);
#else
  if (conn->capable & static_cast<uint32_t>(flag)) {
    conn->want |= static_cast<uint32_t>(flag);
  }
#endif
}

static inline void fuse_cap_unset(struct fuse_conn_info *conn, uint64_t flag) {
#ifdef FUSE_CAP_PASSTHROUGH
  fuse_unset_feature_flag(conn, flag);
#else
  conn->want &= ~static_cast<uint32_t>(flag);
#endif
}

static inline bool fuse_cap_wanted(const struct fuse_conn_info *conn,
                                   uint64_t flag) {
#ifdef FUSE_CAP_PASSTHROUGH
  // Read want_ext directly: upstream libfuse 3.18.x fuse_get_feature_flag()
  // inspects capable_ext rather than want_ext.
  return (conn->want_ext & flag) != 0;
#else
  return (conn->want & static_cast<uint32_t>(flag)) != 0;
#endif
}

// Lazily initializes a Photon vCPU on libfuse-managed worker threads (used when
// clone_fd=true runs via fuse_session_loop_mt). Fast path is a single predicted
// thread_local bool check (~0.5 ns). We intentionally do NOT call photon::fini
// in a thread_local destructor because libfuse cancels worker threads via
// pthread_cancel() on unmount (same invariant as fuse_do_work()).
static inline void ensure_photon_worker_thread() {
  thread_local bool photon_inited = false;
  if (__builtin_expect(!photon_inited, 0)) {
    photon::block_all_signal();
    if (photon::CURRENT == nullptr) {
      photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
    }
    photon_inited = true;
  }
}

// Initializes Photon on libfuse worker threads and defers POSIX thread
// cancellation across every C++ FUSE callback. libfuse 3.18's
// fuse_uring_thread() dispatches callbacks with PTHREAD_CANCEL_ENABLE active;
// without disabling cancellation here, fuse_session_destruct_uring() calling
// pthread_cancel() mid-callback (e.g. during async FUSE_RELEASE logging)
// unwinds __forced_unwind through noexcept C++ destructors and aborts with
// "terminate called without an active exception".
struct ScopedFuseCallbackGuard {
  int old_cancel_state = PTHREAD_CANCEL_DISABLE;
  int inflight_slot = -1;
  int prev_inflight_slot = -1;
  OssFileSystem::TrackedFuseOp tracked_op =
      OssFileSystem::TrackedFuseOp::kUnknown;
  uint64_t access_log_start_ns = 0;
  bool access_log_active = false;
  uint64_t log_nodeid = 0;
  uint64_t log_size = 0;
  int log_err = 0;
  std::string_view log_name;
  OssFileSystem::AccessLogStageAccumulator::ScopedRoot stage_root_{false};
  explicit ScopedFuseCallbackGuard(
      OssFileSystem::TrackedFuseOp op = OssFileSystem::TrackedFuseOp::kUnknown)
      : tracked_op(op),
        stage_root_(op != OssFileSystem::TrackedFuseOp::kUnknown &&
                    __builtin_expect(
                        OssFileSystem::FuseAccessLog::global().is_active(), 0)) {
    ensure_photon_worker_thread();
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
    if (op != OssFileSystem::TrackedFuseOp::kUnknown) {
      prev_inflight_slot =
          OssFileSystem::InflightOpTracker::current_thread_slot();
      inflight_slot =
          OssFileSystem::InflightOpTracker::global().acquire_slot(op);
      if (inflight_slot >= 0) {
        OssFileSystem::InflightOpTracker::set_current_thread_slot(
            inflight_slot);
        OssFileSystem::InflightOpTracker::global().set_fuse_stage(
            inflight_slot, OssFileSystem::FuseOpStage::kSubmitBackend);
      }
      const bool alog_on = stage_root_.active;
      if (alog_on || FLAGS_metrics_port > 0) {
        access_log_active = alog_on;
        access_log_start_ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
      }
    }
  }
  int detach_slot() {
    int s = inflight_slot;
    if (s >= 0) {
      inflight_slot = -1;
      OssFileSystem::InflightOpTracker::set_current_thread_slot(
          prev_inflight_slot);
    }
    return s;
  }

  void reattach_slot(int s) {
    if (s >= 0) {
      inflight_slot = s;
      OssFileSystem::InflightOpTracker::set_current_thread_slot(s);
    }
  }

  void suppress_metrics() { access_log_start_ns = 0; }

  void set_outcome(uint64_t nid, uint64_t sz, int err,
                   std::string_view name = {}) {
    log_nodeid = nid;
    log_size = sz;
    log_err = err;
    log_name = name;
  }

  ~ScopedFuseCallbackGuard() {
    if (__builtin_expect(access_log_start_ns != 0, 0)) {
      uint64_t now_ns = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      uint64_t lat_us =
          (now_ns >= access_log_start_ns) ? ((now_ns - access_log_start_ns) / 1000ULL) : 0;
      if (access_log_active) {
        OssFileSystem::AccessLogStageBreakdown al_st = stage_root_.current;
        const uint64_t sub_us = al_st.queue_us + al_st.cache_us +
                                al_st.prefetch_us + al_st.rpc_us;
        al_st.callback_us = (lat_us > sub_us) ? (lat_us - sub_us) : 0;
        OssFileSystem::FuseAccessLog::global().record_traced(
            tracked_op, log_nodeid, log_size, lat_us, log_err, al_st, log_name);
      }
      OssFileSystem::Metric::record_fuse_op_latency_us(
          OssFileSystem::fuse_op_name(tracked_op), "fuse", lat_us, log_err);
      if (tracked_op == OssFileSystem::TrackedFuseOp::kRead ||
          tracked_op == OssFileSystem::TrackedFuseOp::kWrite) {
        OssFileSystem::Metric::record_io_size_latency_us(log_size, lat_us);
      }
    }
    if (inflight_slot >= 0) {
      OssFileSystem::InflightOpTracker::global().release_slot(inflight_slot);
      OssFileSystem::InflightOpTracker::set_current_thread_slot(
          prev_inflight_slot);
    }
    if (__builtin_expect(old_cancel_state != PTHREAD_CANCEL_DISABLE, 0)) {
      pthread_setcancelstate(old_cancel_state, nullptr);
    }
  }
};

#ifdef FUSE_CAP_OVER_IO_URING
template <typename Fn>
static bool submit_uring_with_slot(OssFileSystem::FuseUringAsyncPool &pool,
                                   ScopedFuseCallbackGuard &guard, Fn &&fn,
                                   fuse_req_t cancel_req = nullptr,
                                   uint64_t affinity_key = 0) {
  int detached = guard.detach_slot();
  std::function<void()> on_cancel;
  if (cancel_req != nullptr) {
    on_cancel = [cancel_req, detached]() {
      OssFileSystem::ScopedSlotAttach attach(detached,
                                             /*take_ownership=*/true);
      fuse_reply_err(cancel_req, EINTR);
    };
  }
  if (pool.try_submit_with_affinity(
          affinity_key,
          [fn = std::forward<Fn>(fn), detached, cancel_req]() mutable {
            OssFileSystem::ScopedSlotAttach attach(detached,
                                                   /*take_ownership=*/true);
            try {
              fn();
            } catch (const std::bad_alloc &) {
              LOG_ERROR(
                  "io_uring FUSE worker caught std::bad_alloc; replying ENOMEM");
              if (cancel_req != nullptr) {
                fuse_reply_err(cancel_req, ENOMEM);
              }
            }
          },
          std::move(on_cancel), /*allow_inline_fast_path=*/false)) {
    return true;
  }
  guard.reattach_slot(detached);
  return false;
}
#endif

static std::atomic<bool> g_killpriv_v2_negotiated{false};

template <typename T, typename = void>
struct HasFuseFileInfoKillPriv : std::false_type {};
template <typename T>
struct HasFuseFileInfoKillPriv<
    T, std::void_t<decltype(std::declval<const T &>().kill_priv)>>
    : std::true_type {};

template <typename T>
static bool extract_write_kill_priv_impl(const T *fi) {
  if constexpr (HasFuseFileInfoKillPriv<T>::value) {
    return fi->kill_priv != 0;
  } else {
    (void)fi;
    return true;
  }
}

static bool extract_write_kill_priv(const struct fuse_file_info *fi) {
  if (!g_killpriv_v2_negotiated.load(std::memory_order_acquire) ||
      fi == nullptr) {
    return true;
  }
  return extract_write_kill_priv_impl(fi);
}

static inline uint64_t steady_now_us_adapter() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

static std::shared_ptr<OssFileSystem::MountpointQosController>
active_mount_qos_controller() {
  if (!fuse_options.mountpoint.empty()) {
    return OssFileSystem::MountpointQosController::for_mount(
        fuse_options.mountpoint);
  }
  return nullptr;
}

static bool active_data_write_disabled(uint64_t key_hash = 0) {
  if (OssFileSystem::ShardedRollbackSealGate::global().is_sealed(key_hash)) {
    return true;
  }
  if (OssFileSystem::MountpointQosController::global().is_data_write_disabled()) {
    return true;
  }
  auto mq = active_mount_qos_controller();
  return mq && mq->is_data_write_disabled();
}

static bool active_meta_write_disabled(uint64_t key_hash = 0) {
  if (OssFileSystem::ShardedRollbackSealGate::global().is_sealed(key_hash)) {
    return true;
  }
  if (OssFileSystem::MountpointQosController::global()
          .is_metadata_write_disabled()) {
    return true;
  }
  auto mq = active_mount_qos_controller();
  return mq && mq->is_metadata_write_disabled();
}

template <typename Fn>
static void dispatch_meta_op(fuse_req_t req, ScopedFuseCallbackGuard &guard,
                             OssFileSystem::MountpointQosController::Dim dim,
                             Fn &&fn, uint64_t affinity_key = 0) {
  guard.suppress_metrics();
  // P55 (P3-03) + P65 (G63-P0-27): Prefer per-mount MountpointQosController
  // when configured, falling back to global QoS controller.
  auto mq = active_mount_qos_controller();
  auto &qos = (mq && mq->is_dim_enabled(dim))
                  ? *mq
                  : OssFileSystem::MountpointQosController::global();
  const bool qos_on = qos.is_dim_enabled(dim);
  const uint64_t enq_us =
      (qos_on || OssFileSystem::FuseAccessLog::global().is_active())
          ? steady_now_us_adapter()
          : 0;
#ifdef FUSE_CAP_OVER_IO_URING
  const bool use_uring = g_uring_meta_pool.is_active() && fuse_req_is_uring(req);
#else
  const bool use_uring = false;
#endif
  if (qos_on) {
    // P38-5: Suppress outer synchronous guard metrics before offloading so
    // access logs never emit bogus `0 us` entries alongside the async completion.
    guard.suppress_metrics();
    int detached = guard.detach_slot();
    auto oom_cb = [req, detached]() {
      OssFileSystem::ScopedSlotAttach attach(detached,
                                             /*take_ownership=*/true);
      fuse_reply_err(req, ENOMEM);
    };
    if (use_uring) {
#ifdef FUSE_CAP_OVER_IO_URING
      // P29 (P0-1): On io_uring, NEVER execute `fn` inline on the fuse-ring-*
      // thread when tokens are immediately available (prevents H3 self-deadlock
      // on wait_for_passthrough_drain / CREATE / OPEN).
      auto sp_fn = std::make_shared<std::decay_t<Fn>>(std::forward<Fn>(fn));
      qos.acquire_single_async(
          dim, 1, "native-fuse",
          [sp_fn, req, detached, affinity_key, enq_us]() {
            if (g_uring_meta_pool.try_submit_with_affinity(
                    affinity_key,
                    [sp_fn, req, detached, enq_us]() {
                      OssFileSystem::ScopedSlotAttach attach(
                          detached, /*take_ownership=*/true);
                      if (enq_us > 0) {
                        uint64_t now_us = steady_now_us_adapter();
                        if (now_us > enq_us) {
                          OssFileSystem::AccessLogStageAccumulator::
                              set_pending_queue_us(now_us - enq_us);
                        }
                      }
                      try {
                        (*sp_fn)();
                      } catch (const std::bad_alloc &) {
                        fuse_reply_err(req, ENOMEM);
                      }
                    },
                    [req, detached]() {
                      OssFileSystem::ScopedSlotAttach attach(
                          detached, /*take_ownership=*/true);
                      fuse_reply_err(req, EINTR);
                    },
                    /*allow_inline_fast_path=*/false)) {
              return;
            }
            OssFileSystem::ScopedSlotAttach attach(detached,
                                                   /*take_ownership=*/true);
            if (enq_us > 0) {
              uint64_t now_us = steady_now_us_adapter();
              if (now_us > enq_us) {
                OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
                    now_us - enq_us);
              }
            }
            try {
              (*sp_fn)();
            } catch (const std::bad_alloc &) {
              fuse_reply_err(req, ENOMEM);
            }
          },
          get_fuse_qos_worker(), std::move(oom_cb));
      return;
#endif
    }
    auto sp_fn = std::make_shared<std::decay_t<Fn>>(std::forward<Fn>(fn));
    qos.acquire_single_async(
        dim, 1, "native-fuse",
        [sp_fn, req, detached, enq_us]() {
          OssFileSystem::ScopedSlotAttach attach(detached,
                                                 /*take_ownership=*/true);
          uint64_t exec_t0 = steady_now_us_adapter();
          if (enq_us > 0 && exec_t0 > enq_us) {
            uint64_t wait_us = exec_t0 - enq_us;
            OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
                wait_us);
            OssFileSystem::Metric::record_qos_queue_wait_us(wait_us);
          }
          try {
            (*sp_fn)();
          } catch (const std::bad_alloc &) {
            fuse_reply_err(req, ENOMEM);
          }
          uint64_t exec_t1 = steady_now_us_adapter();
          if (exec_t1 >= exec_t0) {
            OssFileSystem::Metric::record_qos_exec_latency_us(exec_t1 - exec_t0);
          }
        },
        get_fuse_qos_worker(), std::move(oom_cb));
    return;
  }
#ifdef FUSE_CAP_OVER_IO_URING
  if (use_uring) {
    auto wrapped_fn = [fn = std::forward<Fn>(fn), enq_us]() mutable {
      if (enq_us > 0) {
        uint64_t now_us = steady_now_us_adapter();
        if (now_us > enq_us) {
          OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
              now_us - enq_us);
        }
      }
      fn();
    };
    if (submit_uring_with_slot(g_uring_meta_pool, guard, std::move(wrapped_fn),
                               req, affinity_key)) {
      return;
    }
  }
#endif
  fn();
}

// P30 (P1): Non-blocking dual-dimension (IOPS + BW) QoS dispatcher for
// data-path READ / WRITE requests. Parks rate-limited continuations on
// MountpointQosWorker instead of stalling FUSE worker threads synchronously.
template <typename Fn>
static void dispatch_data_op(
    fuse_req_t req, ScopedFuseCallbackGuard &guard,
    OssFileSystem::MountpointQosController::Dim iops_dim,
    OssFileSystem::MountpointQosController::Dim bw_dim, uint64_t bytes,
    Fn &&fn, uint64_t affinity_key = 0) {
  const uint64_t enq_us = OssFileSystem::FuseAccessLog::global().is_active()
                              ? steady_now_us_adapter()
                              : 0;
  auto mq = active_mount_qos_controller();
  auto &qos =
      (mq && (mq->is_dim_enabled(iops_dim) || mq->is_dim_enabled(bw_dim)))
          ? *mq
          : OssFileSystem::MountpointQosController::global();
  const bool qos_on = qos.is_dim_enabled(iops_dim) || qos.is_dim_enabled(bw_dim);
#ifdef FUSE_CAP_OVER_IO_URING
  const bool use_uring = g_uring_async_pool.is_active() && fuse_req_is_uring(req);
#else
  const bool use_uring = false;
  (void)affinity_key;
#endif
  if (qos_on) {
    // P38-5: Suppress outer synchronous guard metrics before offloading so
    // access logs never emit bogus `0 us` entries alongside the async completion.
    guard.suppress_metrics();
    int detached = guard.detach_slot();
    auto oom_cb = [req, detached]() {
      OssFileSystem::ScopedSlotAttach attach(detached, /*take_ownership=*/true);
      fuse_reply_err(req, ENOMEM);
    };
    auto sp_fn = std::make_shared<std::decay_t<Fn>>(std::forward<Fn>(fn));
    if (use_uring) {
#ifdef FUSE_CAP_OVER_IO_URING
      qos.acquire_dual_async(
          iops_dim, 1, bw_dim, bytes, "native-fuse",
          [sp_fn, req, detached, affinity_key, enq_us]() {
            if (g_uring_async_pool.try_submit_with_affinity(
                    affinity_key,
                    [sp_fn, req, detached, enq_us]() {
                      OssFileSystem::ScopedSlotAttach attach(
                          detached, /*take_ownership=*/true);
                      if (enq_us > 0) {
                        uint64_t now_us = steady_now_us_adapter();
                        if (now_us > enq_us) {
                          OssFileSystem::AccessLogStageAccumulator::
                              set_pending_queue_us(now_us - enq_us);
                        }
                      }
                      try {
                        (*sp_fn)();
                      } catch (const std::bad_alloc &) {
                        fuse_reply_err(req, ENOMEM);
                      }
                    },
                    [req, detached]() {
                      OssFileSystem::ScopedSlotAttach attach(
                          detached, /*take_ownership=*/true);
                      fuse_reply_err(req, EINTR);
                    },
                    /*allow_inline_fast_path=*/false)) {
              return;
            }
            OssFileSystem::ScopedSlotAttach attach(detached,
                                                   /*take_ownership=*/true);
            if (enq_us > 0) {
              uint64_t now_us = steady_now_us_adapter();
              if (now_us > enq_us) {
                OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
                    now_us - enq_us);
              }
            }
            try {
              (*sp_fn)();
            } catch (const std::bad_alloc &) {
              fuse_reply_err(req, ENOMEM);
            }
          },
          get_fuse_qos_worker(), std::move(oom_cb));
      return;
#endif
    }
    qos.acquire_dual_async(
        iops_dim, 1, bw_dim, bytes, "native-fuse",
        [sp_fn, req, detached, enq_us]() {
          OssFileSystem::ScopedSlotAttach attach(detached,
                                                 /*take_ownership=*/true);
          uint64_t exec_t0 = steady_now_us_adapter();
          if (enq_us > 0 && exec_t0 > enq_us) {
            uint64_t wait_us = exec_t0 - enq_us;
            OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
                wait_us);
            OssFileSystem::Metric::record_qos_queue_wait_us(wait_us);
          }
          try {
            (*sp_fn)();
          } catch (const std::bad_alloc &) {
            fuse_reply_err(req, ENOMEM);
          }
          uint64_t exec_t1 = steady_now_us_adapter();
          if (exec_t1 >= exec_t0) {
            OssFileSystem::Metric::record_qos_exec_latency_us(exec_t1 - exec_t0);
          }
        },
        get_fuse_qos_worker(), std::move(oom_cb));
    return;
  }
#ifdef FUSE_CAP_OVER_IO_URING
  if (use_uring) {
    auto wrapped_fn = [fn = std::forward<Fn>(fn), enq_us]() mutable {
      if (enq_us > 0) {
        uint64_t now_us = steady_now_us_adapter();
        if (now_us > enq_us) {
          OssFileSystem::AccessLogStageAccumulator::set_pending_queue_us(
              now_us - enq_us);
        }
      }
      fn();
    };
    if (submit_uring_with_slot(g_uring_async_pool, guard, std::move(wrapped_fn),
                               req, affinity_key)) {
      guard.suppress_metrics();
      return;
    }
  }
#endif
  fn();
}

// P30 (P1): Time-sliced asynchronous FORGET / BATCH_FORGET worker queue so
// `echo 3 > /proc/sys/vm/drop_caches` bursts never stall foreground FUSE
// metadata threads, while draining cleanly before `ossfs2_destroy()`.
class AsyncForgetQueue {
 public:
  static constexpr size_t kMaxPending = 65536;
  static constexpr size_t kSliceBatch = 64;

  ~AsyncForgetQueue() { stop_and_drain(/*permanent=*/true); }

  void bind_fs(IFileSystemFuseLL *fs) {
    std::lock_guard<std::mutex> lk(mu_);
    fs_ptr_.store(fs, std::memory_order_release);
    if (fs != nullptr) {
      permanently_stopped_ = false;
      stopping_ = false;
      reply_on_close_.store(true, std::memory_order_release);
    }
  }

  // G71-P1-20: Shared completion state for FORGET_MULTI batches so
  // fuse_reply_none(req) fires strictly after every forget in the batch
  // finishes executing on `fs`, and can be suppressed on recoverable takeover.
  struct BatchReply {
    std::atomic<size_t> remaining{0};
    fuse_req_t req = nullptr;
    std::atomic<bool> suppress_reply{false};

    void complete_one(bool allow_reply) {
      if (!allow_reply) {
        suppress_reply.store(true, std::memory_order_release);
      }
      if (remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        if (req != nullptr &&
            !suppress_reply.load(std::memory_order_acquire)) {
          fuse_reply_none(req);
        }
      }
    }
  };

  struct ForgetReq {
    uint64_t ino = 0;
    uint64_t nlookup = 0;
    fuse_req_t req = nullptr;
    std::shared_ptr<BatchReply> batch;
  };
  bool enqueue(uint64_t ino, uint64_t nlookup, fuse_req_t req = nullptr) {
    std::lock_guard<std::mutex> lk(mu_);
    if (stopping_ || permanently_stopped_ || queue_.size() >= kMaxPending) {
      return false;
    }
    ensure_started_locked();
    queue_.push_back(ForgetReq{ino, nlookup, req, nullptr});
    cv_.notify_one();
    return true;
  }

  void enqueue_batch(const struct fuse_forget_data *forgets, size_t count,
                     fuse_req_t req = nullptr) {
    if (count == 0) {
      if (req != nullptr && reply_on_close_.load(std::memory_order_acquire)) {
        fuse_reply_none(req);
      }
      return;
    }
    std::shared_ptr<BatchReply> batch;
    if (req != nullptr) {
      try {
        batch = std::make_shared<BatchReply>();
        batch->remaining.store(count, std::memory_order_relaxed);
        batch->req = req;
      } catch (const std::bad_alloc &) {
        IFileSystemFuseLL *fs = fs_ptr_.load(std::memory_order_acquire);
        for (size_t i = 0; i < count; ++i) {
          if (fs) fs->forget(forgets[i].ino, forgets[i].nlookup);
        }
        if (reply_on_close_.load(std::memory_order_acquire)) {
          fuse_reply_none(req);
        }
        return;
      }
    }
    size_t enqueued = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!stopping_ && !permanently_stopped_) {
        const size_t avail =
            (queue_.size() < kMaxPending) ? (kMaxPending - queue_.size()) : 0;
        const size_t target = std::min(count, avail);
        if (target > 0) {
          ensure_started_locked();
          for (size_t i = 0; i < target; ++i) {
            try {
              queue_.push_back(ForgetReq{forgets[i].ino, forgets[i].nlookup,
                                         nullptr, batch});
              ++enqueued;
            } catch (const std::bad_alloc &) {
              break;
            }
          }
          if (enqueued > 0) {
            cv_.notify_one();
          }
        }
      }
    }
    IFileSystemFuseLL *fs = fs_ptr_.load(std::memory_order_acquire);
    for (size_t i = enqueued; i < count; ++i) {
      if (fs) fs->forget(forgets[i].ino, forgets[i].nlookup);
      if (batch) {
        batch->complete_one(reply_on_close_.load(std::memory_order_acquire));
      }
    }
  }

  void shutdown(bool reply_on_close = true) {
    stop_and_drain(/*permanent=*/true, reply_on_close);
  }

  void stop_and_drain(bool permanent = true, bool reply_on_close = true) {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!reply_on_close) {
        reply_on_close_.store(false, std::memory_order_release);
      }
      stopping_ = true;
      if (permanent) permanently_stopped_ = true;
      cv_.notify_all();
      if (worker_.joinable()) th = std::move(worker_);
    }
    if (th.joinable()) th.join();
    // Drain any items left if worker wasn't started.
    std::deque<ForgetReq> rem;
    {
      std::lock_guard<std::mutex> lk(mu_);
      rem.swap(queue_);
      if (!permanent) {
        stopping_ = false;
        reply_on_close_.store(true, std::memory_order_release);
      }
    }
    IFileSystemFuseLL *fs = fs_ptr_.load(std::memory_order_acquire);
    for (const auto &p : rem) {
      if (fs) fs->forget(p.ino, p.nlookup);
      if (p.batch) {
        p.batch->complete_one(reply_on_close);
      } else if (p.req && reply_on_close) {
        fuse_reply_none(p.req);
      }
    }
  }

 private:
  void ensure_started_locked() {
    if (worker_.joinable() || permanently_stopped_) return;
    worker_ = std::thread([this]() {
      photon::block_all_signal();
      bool photon_ok =
          (photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE) == 0);
      std::vector<ForgetReq> batch;
      batch.reserve(kSliceBatch);
      while (true) {
        batch.clear();
        {
          std::unique_lock<std::mutex> lk(mu_);
          cv_.wait(lk, [&]() { return stopping_ || !queue_.empty(); });
          if (queue_.empty() && stopping_) break;
          size_t n = std::min(kSliceBatch, queue_.size());
          for (size_t i = 0; i < n; ++i) {
            batch.push_back(std::move(queue_.front()));
            queue_.pop_front();
          }
        }
        IFileSystemFuseLL *fs = fs_ptr_.load(std::memory_order_acquire);
        for (const auto &p : batch) {
          if (fs) fs->forget(p.ino, p.nlookup);
          // P69 (G63-P1-17) + G71-P1-20: Complete deferred fuse_reply_none ONLY
          // after the forget (or full FORGET_MULTI batch) has actually executed
          // on `fs`, unless shutdown(reply_on_close=false) suppressed replies.
          const bool allow_reply =
              reply_on_close_.load(std::memory_order_acquire);
          if (p.batch) {
            p.batch->complete_one(allow_reply);
          } else if (p.req && allow_reply) {
            fuse_reply_none(p.req);
          }
        }
        // Time-slice yield so drop_caches bursts don't monopolize locks/CPU.
        if (batch.size() == kSliceBatch) {
          if (photon_ok) {
            photon::thread_usleep(500);
          } else {
            std::this_thread::yield();
          }
        }
      }
      if (photon_ok) photon::fini();
    });
  }

  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<ForgetReq> queue_;
  std::thread worker_;
  std::atomic<IFileSystemFuseLL *> fs_ptr_{nullptr};
  std::atomic<bool> reply_on_close_{true};
  bool stopping_ = false;
  bool permanently_stopped_ = false;
};

static AsyncForgetQueue g_async_forget_queue;

static void drain_async_forget_queue_for_handoff() {
  g_async_forget_queue.stop_and_drain(/*permanent=*/false);
}

void fuse_adapter_ll_shutdown_forgets(bool reply_on_close) {
  g_async_forget_queue.shutdown(reply_on_close);
}

void set_fuse_ll_fs(IFileSystemFuseLL *fs) {
  if (fs == nullptr) {
    g_async_forget_queue.stop_and_drain(/*permanent=*/true);
  }
  fuse_ll_fs = fs;
  g_fuse_ll_oss_fs = dynamic_cast<OssFileSystem::OssFs *>(fs);
  g_async_forget_queue.bind_fs(fs);
  if (fuse_ll_fs) {
    fuse_ll_fs->set_passthrough_invalidation_callback(
        [](uint64_t ino) { invalidate_fuse_passthrough_inode(ino); });
  }
}

void set_fuse_ll_options(const FuseLLOptions &opts) {
  fuse_options = opts;
}

static inline pid_t get_pid(fuse_req_t req) {
  return fuse_req_ctx(req)->pid;
}

struct readdir_ctx {
  fuse_req_t req;
  char *buf = nullptr;
  size_t size = 0;
  size_t pos = 0;
  bool plus = false;
  const OssFileSystem::PreMountGuardFs *pmg = nullptr;
  std::vector<uint64_t> plus_nodeids;
};

// Helper function to get uid/gid from fuse_req_ctx
static bool get_fuse_request_uid_gid(fuse_req_t req, uid_t *out_uid,
                                     gid_t *out_gid) {
  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  if (ctx != nullptr) {
    *out_uid = ctx->uid;
    *out_gid = ctx->gid;
    return true;
  }
  return false;
}

static void resolve_uid_gid_from_req(fuse_req_t req, struct stat *stbuf) {
  if (!fuse_options.replace_unresolved_uid_gid) {
    return;
  }

  uid_t req_uid;
  gid_t req_gid;
  if (get_fuse_request_uid_gid(req, &req_uid, &req_gid)) {
    resolve_unresolved_uid_gid(stbuf, req_uid, req_gid);
  }
}

static int dirent_filler(void *ctx, uint64_t nodeid, const char *name,
                         const struct stat *stbuf, off_t off) {
  struct readdir_ctx *c = (struct readdir_ctx *)ctx;

  size_t left = c->size - c->pos;
  size_t needed = 0;

  if (true == c->plus) {
    struct fuse_entry_param e;

    memset(&e, 0, sizeof(e));
    e.ino = (c->pmg && nodeid > OssFileSystem::PreMountGuardFs::kRootNodeId)
                ? c->pmg->translate_out_nodeid(nodeid)
                : nodeid;
    e.attr = *stbuf;
    premount_translate_out_stat(c->pmg, &e.attr);
    // P29 (NEW-P0-6): Name-only fallback entries (nodeid == 0) MUST carry zero
    // entry/attr TTL so the kernel never caches stale sizes or rolls back
    // concurrent O_APPEND offsets.
    if (nodeid == 0) {
      e.attr_timeout = 0.0;
      e.entry_timeout = 0.0;
    } else {
      e.attr_timeout = fuse_options.attr_timeout;
      e.entry_timeout = fuse_options.entry_timeout;
    }

    resolve_uid_gid_from_req(c->req, &e.attr);

    needed =
        fuse_add_direntry_plus(c->req, c->buf + c->pos, left, name, &e, off);
  } else {
    struct stat stbuf_copy = *stbuf;
    premount_translate_out_stat(c->pmg, &stbuf_copy);
    resolve_uid_gid_from_req(c->req, &stbuf_copy);
    needed = fuse_add_direntry(c->req, c->buf + c->pos, left, name, &stbuf_copy,
                               off);
  }

  if (needed > left) {
    return -ENOSPC;
  }

  if (c->plus && nodeid > 0 && name != nullptr &&
      !(name[0] == '.' &&
        (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))) {
    c->plus_nodeids.push_back(nodeid);
  }
  c->pos += needed;
  return 0;
}

struct interrupted_ctx {
  fuse_req_t req;
};

int is_interrupted(void *ctx) {
  struct interrupted_ctx *c = (struct interrupted_ctx *)ctx;
  int interrupted = fuse_req_interrupted(c->req);
  return interrupted != 0 ? true : false;
}

static void ossfs2_init(void *userdata, struct fuse_conn_info *conn) {
  const uint32_t max_bg =
      fuse_options.max_background > 0 ? fuse_options.max_background : 256U;
  const uint32_t cong =
      fuse_options.congestion_threshold > 0
          ? std::min(fuse_options.congestion_threshold, max_bg)
          : std::max<uint32_t>(1U, (max_bg * 3U) / 4U);
  conn->max_background = max_bg;
  conn->congestion_threshold = cong;
  conn->max_readahead = fuse_options.max_readahead;
  conn->max_write = fuse_options.max_write;
#ifdef FUSE_CAP_MAX_PAGES
  if (fuse_cap_supported(conn, FUSE_CAP_MAX_PAGES)) {
    fuse_cap_set(conn, FUSE_CAP_MAX_PAGES);
  }
#endif

  if (fuse_cap_supported(conn, FUSE_CAP_ASYNC_READ)) {
    fuse_cap_set(conn, FUSE_CAP_ASYNC_READ);
  }

#ifdef FUSE_CAP_ASYNC_DIO
  if (fuse_cap_supported(conn, FUSE_CAP_ASYNC_DIO)) {
    fuse_cap_set(conn, FUSE_CAP_ASYNC_DIO);
  }
#endif

  if (fuse_cap_supported(conn, FUSE_CAP_SPLICE_MOVE)) {
    // SPLICE_F_MOVE is ignored by Linux kernels > 2.6.21.
  }

#ifdef FUSE_CAP_PARALLEL_DIROPS
  if (fuse_cap_supported(conn, FUSE_CAP_PARALLEL_DIROPS)) {
    fuse_cap_set(conn, FUSE_CAP_PARALLEL_DIROPS);
  }
#endif

#ifdef FUSE_CAP_IOCTL_DIR
  if (fuse_cap_supported(conn, FUSE_CAP_IOCTL_DIR)) {
    fuse_cap_set(conn, FUSE_CAP_IOCTL_DIR);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_IOCTL_DIR);
  }
#endif

#ifdef FUSE_CAP_SPLICE_READ
  if (fuse_cap_supported(conn, FUSE_CAP_SPLICE_READ)) {
    fuse_cap_set(conn, FUSE_CAP_SPLICE_READ);
  }
#endif

#ifdef FUSE_CAP_SPLICE_WRITE
  if (fuse_options.splice_write &&
      fuse_cap_supported(conn, FUSE_CAP_SPLICE_WRITE)) {
    fuse_cap_set(conn, FUSE_CAP_SPLICE_WRITE);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_SPLICE_WRITE);
  }
#endif

#ifdef FUSE_CAP_CACHE_SYMLINKS
  if (fuse_cap_supported(conn, FUSE_CAP_CACHE_SYMLINKS)) {
    fuse_cap_set(conn, FUSE_CAP_CACHE_SYMLINKS);
  }
#endif

#ifdef FUSE_CAP_EXPLICIT_INVAL_DATA
  if (fuse_options.explicit_inval_data &&
      fuse_cap_supported(conn, FUSE_CAP_EXPLICIT_INVAL_DATA)) {
    fuse_cap_set(conn, FUSE_CAP_EXPLICIT_INVAL_DATA);
#ifdef FUSE_CAP_AUTO_INVAL_DATA
    // libfuse3 defaults FUSE_CAP_AUTO_INVAL_DATA on and lets it override
    // FUSE_CAP_EXPLICIT_INVAL_DATA unless explicitly cleared.
    fuse_cap_unset(conn, FUSE_CAP_AUTO_INVAL_DATA);
#endif
  } else {
    fuse_cap_unset(conn, FUSE_CAP_EXPLICIT_INVAL_DATA);
  }
#endif

#ifdef FUSE_CAP_WRITEBACK_CACHE
  if (fuse_options.writeback_cache &&
      fuse_cap_supported(conn, FUSE_CAP_WRITEBACK_CACHE)) {
    fuse_cap_set(conn, FUSE_CAP_WRITEBACK_CACHE);
  }
#endif

#ifdef FUSE_CAP_ATOMIC_O_TRUNC
  // Pass O_TRUNC directly in FUSE_OPEN to avoid a separate FUSE_SETATTR(size=0)
  // round-trip; disabled under writeback_cache where kernel manages truncate
  // sequencing via SETATTR.
  if (fuse_options.atomic_o_trunc && !fuse_options.writeback_cache &&
      fuse_cap_supported(conn, FUSE_CAP_ATOMIC_O_TRUNC)) {
    fuse_cap_set(conn, FUSE_CAP_ATOMIC_O_TRUNC);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_ATOMIC_O_TRUNC);
  }
#endif

#ifdef FUSE_CAP_EXPIRE_ONLY
  if (fuse_cap_supported(conn, FUSE_CAP_EXPIRE_ONLY)) {
    fuse_cap_set(conn, FUSE_CAP_EXPIRE_ONLY);
  }
#endif

#ifdef FUSE_CAP_ALLOW_IDMAP
  // Linux kernel requires -o default_permissions for FUSE_ALLOW_IDMAP;
  // requesting it without default_permissions aborts FUSE_INIT with EOPNOTSUPP.
  if (fuse_options.allow_idmap &&
      fuse_cap_supported(conn, FUSE_CAP_ALLOW_IDMAP)) {
    fuse_cap_set(conn, FUSE_CAP_ALLOW_IDMAP);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_ALLOW_IDMAP);
  }
#endif

#ifdef FUSE_CAP_DONT_MASK
  if (fuse_options.dont_mask &&
      fuse_cap_supported(conn, FUSE_CAP_DONT_MASK)) {
    fuse_cap_set(conn, FUSE_CAP_DONT_MASK);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_DONT_MASK);
  }
#endif

#ifdef FUSE_CAP_DIRECT_IO_ALLOW_MMAP
  if (fuse_options.direct_io_allow_mmap &&
      fuse_cap_supported(conn, FUSE_CAP_DIRECT_IO_ALLOW_MMAP)) {
    fuse_cap_set(conn, FUSE_CAP_DIRECT_IO_ALLOW_MMAP);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_DIRECT_IO_ALLOW_MMAP);
  }
#endif

#ifdef FUSE_CAP_NO_OPEN_SUPPORT
  const bool want_no_open = fuse_options.no_open && fuse_options.readonly &&
                            fuse_cap_supported(conn, FUSE_CAP_NO_OPEN_SUPPORT);
  if (want_no_open) {
    fuse_cap_set(conn, FUSE_CAP_NO_OPEN_SUPPORT);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_NO_OPEN_SUPPORT);
  }
#else
  const bool want_no_open = false;
#endif
  (void)want_no_open;

#ifdef FUSE_CAP_NO_OPENDIR_SUPPORT
  if (fuse_options.no_opendir && fuse_options.readonly &&
      fuse_cap_supported(conn, FUSE_CAP_NO_OPENDIR_SUPPORT)) {
    fuse_cap_set(conn, FUSE_CAP_NO_OPENDIR_SUPPORT);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_NO_OPENDIR_SUPPORT);
  }
#endif

#ifdef FUSE_CAP_PASSTHROUGH
  // Passthrough and writeback_cache (or stateless no_open) are conflicting
  // modes in Linux 6.9+ FUSE.
  if (fuse_options.passthrough && !fuse_options.writeback_cache &&
      !want_no_open && fuse_cap_supported(conn, FUSE_CAP_PASSTHROUGH)) {
    fuse_cap_set(conn, FUSE_CAP_PASSTHROUGH);
    // Allow backing cache files on either direct ext4/xfs/tmpfs or stacked
    // overlayfs (containers).
    conn->max_backing_stack_depth = FUSE_BACKING_STACKED_OVER;
    if (!g_passthrough_upgrade_seeded.exchange(false,
                                               std::memory_order_acq_rel)) {
      g_passthrough_tracker.reset();
    }
    g_passthrough_tracker.set_idle_pool_capacity(
        fuse_options.passthrough_backing_pool_size);
    g_passthrough_active.store(true, std::memory_order_release);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_PASSTHROUGH);
    g_passthrough_upgrade_seeded.store(false, std::memory_order_release);
    g_passthrough_tracker.reset();
    g_passthrough_active.store(false, std::memory_order_release);
  }
#endif

#ifdef FUSE_CAP_OVER_IO_URING
  if (fuse_options.io_uring == FuseIoUringMode::kOff) {
    fuse_cap_unset(conn, FUSE_CAP_OVER_IO_URING);
  } else if (fuse_cap_supported(conn, FUSE_CAP_OVER_IO_URING)) {
    fuse_cap_set(conn, FUSE_CAP_OVER_IO_URING);
  }
#endif

#ifdef FUSE_CAP_IO_URING_BUFPOOL
  if (fuse_options.io_uring == FuseIoUringMode::kOff ||
      fuse_options.io_uring_bufpool == FuseIoUringMode::kOff ||
      !fuse_cap_wanted(conn, FUSE_CAP_OVER_IO_URING)) {
    fuse_cap_unset(conn, FUSE_CAP_IO_URING_BUFPOOL);
  } else if (fuse_cap_supported(conn, FUSE_CAP_IO_URING_BUFPOOL)) {
    fuse_cap_set(conn, FUSE_CAP_IO_URING_BUFPOOL);
  }
#endif

#ifdef FUSE_CAP_IO_URING_KMBUF
  if (fuse_options.io_uring == FuseIoUringMode::kOff ||
      fuse_options.io_uring_kmbuf == FuseIoUringMode::kOff ||
      !fuse_cap_wanted(conn, FUSE_CAP_OVER_IO_URING)) {
    fuse_cap_unset(conn, FUSE_CAP_IO_URING_KMBUF);
  } else if (fuse_cap_supported(conn, FUSE_CAP_IO_URING_KMBUF)) {
    fuse_cap_set(conn, FUSE_CAP_IO_URING_KMBUF);
  }
#endif

#ifdef FUSE_CAP_IOMAP
  if (fuse_options.iomap == FuseIoUringMode::kOff) {
    fuse_cap_unset(conn, FUSE_CAP_IOMAP);
  } else if (fuse_cap_supported(conn, FUSE_CAP_IOMAP)) {
    fuse_cap_set(conn, FUSE_CAP_IOMAP);
  }
#endif

#ifdef FUSE_CONN_FLAG_NO_INTERRUPT
  if (fuse_options.no_interrupt) {
    fuse_set_conn_flag(conn, FUSE_CONN_FLAG_NO_INTERRUPT);
  }
#endif

  if (fuse_options.readdirplus != ReaddirplusMode::kOff &&
      fuse_cap_supported(conn, FUSE_CAP_READDIRPLUS)) {
    fuse_cap_set(conn, FUSE_CAP_READDIRPLUS);
    if (fuse_options.readdirplus == ReaddirplusMode::kAuto) {
      fuse_cap_set(conn, FUSE_CAP_READDIRPLUS_AUTO);
    } else {
      fuse_cap_unset(conn, FUSE_CAP_READDIRPLUS_AUTO);
    }
  } else {
    fuse_cap_unset(conn, FUSE_CAP_READDIRPLUS);
    fuse_cap_unset(conn, FUSE_CAP_READDIRPLUS_AUTO);
  }

#ifdef FUSE_CAP_HANDLE_KILLPRIV
  if (fuse_options.handle_killpriv) {
#ifdef FUSE_CAP_HANDLE_KILLPRIV_V2
    if (fuse_cap_supported(conn, FUSE_CAP_HANDLE_KILLPRIV_V2)) {
      fuse_cap_set(conn, FUSE_CAP_HANDLE_KILLPRIV_V2);
    } else
#endif
    if (fuse_cap_supported(conn, FUSE_CAP_HANDLE_KILLPRIV)) {
      fuse_cap_set(conn, FUSE_CAP_HANDLE_KILLPRIV);
    }
  }
#endif

  // Enable POSIX byte-range locks when getlk/setlk handlers are installed and
  // open/flush are active (for POSIX close-releases-locks semantics).
  struct fuse_lowlevel_ops *ll_ops = get_fuse_ll_oper();
  if (ll_ops->getlk != nullptr && ll_ops->setlk != nullptr &&
      !fuse_options.no_open && fuse_cap_supported(conn, FUSE_CAP_POSIX_LOCKS)) {
    fuse_cap_set(conn, FUSE_CAP_POSIX_LOCKS);
  } else {
    fuse_cap_unset(conn, FUSE_CAP_POSIX_LOCKS);
  }
  if (ll_ops->flock != nullptr && !fuse_options.no_open &&
      fuse_cap_supported(conn, FUSE_CAP_FLOCK_LOCKS)) {
    fuse_cap_set(conn, FUSE_CAP_FLOCK_LOCKS);
  } else if (!fuse_options.enable_flock &&
             fuse_cap_supported(conn, FUSE_CAP_FLOCK_LOCKS)) {
    fuse_cap_unset(conn, FUSE_CAP_FLOCK_LOCKS);
  }

  FuseNegotiatedCaps caps;
  caps.proto_major = conn->proto_major;
  caps.proto_minor = conn->proto_minor;
  caps.max_background = conn->max_background;
  caps.congestion_threshold = conn->congestion_threshold;
  caps.max_readahead = conn->max_readahead;
  caps.max_write = conn->max_write;
#ifdef FUSE_CAP_SPLICE_READ
  caps.splice_read = fuse_cap_wanted(conn, FUSE_CAP_SPLICE_READ);
#endif
#ifdef FUSE_CAP_SPLICE_WRITE
  caps.splice_write = fuse_cap_wanted(conn, FUSE_CAP_SPLICE_WRITE);
#endif
#ifdef FUSE_CAP_EXPLICIT_INVAL_DATA
  caps.explicit_inval_data = fuse_cap_wanted(conn, FUSE_CAP_EXPLICIT_INVAL_DATA);
#endif
#ifdef FUSE_CAP_AUTO_INVAL_DATA
  caps.auto_inval_data = fuse_cap_wanted(conn, FUSE_CAP_AUTO_INVAL_DATA);
#endif
#ifdef FUSE_CAP_ASYNC_DIO
  caps.async_dio = fuse_cap_wanted(conn, FUSE_CAP_ASYNC_DIO);
#endif
#ifdef FUSE_CAP_WRITEBACK_CACHE
  caps.writeback_cache = fuse_cap_wanted(conn, FUSE_CAP_WRITEBACK_CACHE);
#endif
#ifdef FUSE_CAP_DIRECT_IO_ALLOW_MMAP
  caps.direct_io_allow_mmap =
      fuse_cap_wanted(conn, FUSE_CAP_DIRECT_IO_ALLOW_MMAP);
#endif
#ifdef FUSE_CAP_PASSTHROUGH
  caps.passthrough = fuse_cap_wanted(conn, FUSE_CAP_PASSTHROUGH);
  if (caps.passthrough) {
    caps.max_backing_stack_depth = conn->max_backing_stack_depth;
    caps.passthrough_write = fuse_options.passthrough_write;
  }
#endif
#ifdef FUSE_CAP_NO_OPEN_SUPPORT
  caps.no_open = fuse_cap_wanted(conn, FUSE_CAP_NO_OPEN_SUPPORT);
#endif
#ifdef FUSE_CAP_NO_OPENDIR_SUPPORT
  caps.no_opendir = fuse_cap_wanted(conn, FUSE_CAP_NO_OPENDIR_SUPPORT);
#endif
  g_negotiated_no_opendir.store(caps.no_opendir, std::memory_order_release);
  g_fuse_forced_abort.store(false, std::memory_order_release);
#ifdef FUSE_CAP_HANDLE_KILLPRIV_V2
  const bool kv2 = fuse_cap_wanted(conn, FUSE_CAP_HANDLE_KILLPRIV_V2);
  const bool kv1 = fuse_cap_wanted(conn, FUSE_CAP_HANDLE_KILLPRIV);
  g_killpriv_v2_negotiated.store(kv2, std::memory_order_release);
  caps.handle_killpriv_v2 = kv2;
  caps.handle_killpriv_v1 = kv1;
  caps.handle_killpriv = kv2 || kv1;
#elif defined(FUSE_CAP_HANDLE_KILLPRIV)
  const bool kv1 = fuse_cap_wanted(conn, FUSE_CAP_HANDLE_KILLPRIV);
  g_killpriv_v2_negotiated.store(false, std::memory_order_release);
  caps.handle_killpriv_v1 = kv1;
  caps.handle_killpriv_v2 = false;
  caps.handle_killpriv = kv1;
#else
  g_killpriv_v2_negotiated.store(false, std::memory_order_release);
#endif
#ifdef FUSE_CAP_POSIX_LOCKS
  caps.posix_locks = fuse_cap_wanted(conn, FUSE_CAP_POSIX_LOCKS);
#endif
#ifdef FUSE_CAP_FLOCK_LOCKS
  caps.flock_locks = fuse_cap_wanted(conn, FUSE_CAP_FLOCK_LOCKS);
#endif
#ifdef FUSE_CAP_IOCTL_DIR
  caps.ioctl_dir = fuse_cap_wanted(conn, FUSE_CAP_IOCTL_DIR);
  g_ioctl_dir_negotiated.store(caps.ioctl_dir, std::memory_order_release);
#else
  g_ioctl_dir_negotiated.store(false, std::memory_order_release);
#endif
#ifdef FUSE_CAP_OVER_IO_URING
  caps.io_uring = fuse_cap_wanted(conn, FUSE_CAP_OVER_IO_URING);
  if (caps.io_uring && fuse_options.io_uring_async_workers != 0) {
    const size_t hw = std::max<size_t>(1, std::thread::hardware_concurrency());
    size_t async_workers = 0;
    if (fuse_options.io_uring_async_workers > 0) {
      async_workers =
          static_cast<size_t>(fuse_options.io_uring_async_workers);
    } else {
      const int loop_threads =
          g_fuse_loop_threads.load(std::memory_order_relaxed);
      const size_t hw_cap = std::clamp<size_t>(
          hw * std::max<uint32_t>(2U, fuse_options.io_uring_q_depth / 2), 4, 16);
      async_workers = static_cast<size_t>(
          std::clamp<size_t>(static_cast<size_t>(std::max(1, loop_threads)), 2,
                             hw_cap));
    }
    static std::atomic<size_t> g_uring_worker_seq{0};
    g_uring_async_pool.start(
        async_workers,
        []() {
          size_t idx = g_uring_worker_seq.fetch_add(1, std::memory_order_relaxed);
          OssFileSystem::NumaAffinityScheduler::instance().pin_current_thread(
              idx, "fuse_uring_async");
          photon::block_all_signal();
          photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        },
        []() { photon::fini(); });
    // Dedicated metadata lane prevents slow cloud LOOKUP/GETATTR/OPEN/CREATE
    // RPCs from head-of-line blocking FUSE_IO_URING ring threads without
    // over-multiplying threads on small-vCPU hosts (H1).
    const size_t meta_cap = std::clamp<size_t>(hw * 2, 4, 12);
    const size_t meta_workers = std::clamp<size_t>(async_workers, 2, meta_cap);
    g_uring_meta_pool.start(
        meta_workers,
        []() {
          size_t idx = g_uring_worker_seq.fetch_add(1, std::memory_order_relaxed);
          OssFileSystem::NumaAffinityScheduler::instance().pin_current_thread(
              idx, "fuse_uring_meta");
          photon::block_all_signal();
          photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        },
        []() { photon::fini(); });
    caps.io_uring_async_workers = static_cast<uint32_t>(async_workers);
  } else {
    g_uring_meta_pool.stop_and_drain();
    g_uring_async_pool.stop_and_drain();
    caps.io_uring_async_workers = 0;
#ifdef FUSE_CONN_FLAG_SINGLE_ISSUER
    if (caps.io_uring) {
      // With async slow-path offload disabled, every reply executes inline on
      // the owning ring thread, unlocking lockless SQ + registered ring fd.
      if (fuse_set_conn_flag(conn, FUSE_CONN_FLAG_SINGLE_ISSUER)) {
        caps.io_uring_single_issuer = true;
      }
    }
#endif
  }
#endif
#ifdef FUSE_CAP_IO_URING_BUFPOOL
  caps.io_uring_bufpool =
      caps.io_uring && fuse_cap_wanted(conn, FUSE_CAP_IO_URING_BUFPOOL);
#endif
#ifdef FUSE_CAP_IO_URING_KMBUF
  caps.io_uring_kmbuf =
      caps.io_uring && fuse_cap_wanted(conn, FUSE_CAP_IO_URING_KMBUF);
#else
  caps.io_uring_kmbuf = caps.io_uring_bufpool;
#endif
#ifdef FUSE_CAP_IOMAP
  caps.iomap = fuse_cap_wanted(conn, FUSE_CAP_IOMAP);
#endif
#ifdef FUSE_CONN_FLAG_NO_INTERRUPT
  caps.no_interrupt = fuse_options.no_interrupt;
#endif
  caps.clone_fd = fuse_options.clone_fd;
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
  caps.atomic_o_trunc = fuse_cap_wanted(conn, FUSE_CAP_ATOMIC_O_TRUNC);
#endif
#ifdef FUSE_CAP_EXPIRE_ONLY
  caps.expire_only = fuse_cap_wanted(conn, FUSE_CAP_EXPIRE_ONLY);
#endif
#ifdef FUSE_CAP_ALLOW_IDMAP
  caps.allow_idmap = fuse_cap_wanted(conn, FUSE_CAP_ALLOW_IDMAP);
#endif
#ifdef FUSE_CAP_DONT_MASK
  caps.dont_mask = fuse_cap_wanted(conn, FUSE_CAP_DONT_MASK);
  g_dont_mask_active.store(caps.dont_mask, std::memory_order_release);
#endif
  caps.skip_access = fuse_options.skip_access;
  caps.passthrough_backing_pool_size =
      caps.passthrough ? fuse_options.passthrough_backing_pool_size : 0;
  caps.notify_store = fuse_options.notify_store;
  caps.io_uring_sqpoll = caps.io_uring && fuse_options.io_uring_sqpoll;
  caps.ignore_open_flags = fuse_options.ignore_open_flags;
  if (fuse_ll_fs != nullptr) {
    fuse_ll_fs->set_fuse_expire_only(caps.expire_only);
  }
  {
    std::lock_guard<std::mutex> lk(g_caps_mu);
    g_negotiated_caps = caps;
  }

  // Schedule post-init Linux BDI auto-tuning (/sys/class/bdi/<maj>:<min>/)
  // asynchronously so we neither block FUSE_INIT nor get overwritten by kernel
  // fuse_init_reply() ra_pages clamping.
  if (!fuse_options.mountpoint.empty()) {
    OssFileSystem::FuseBdiTuningConfig bdi_cfg;
    bdi_cfg.read_ahead_kb = fuse_options.bdi_read_ahead_kb;
    bdi_cfg.max_ratio = fuse_options.bdi_max_ratio;
    bdi_cfg.min_ratio = fuse_options.bdi_min_ratio;
    bdi_cfg.strict_limit = fuse_options.bdi_strict_limit;
    OssFileSystem::schedule_post_init_fuse_bdi_tuning(
        fuse_options.mountpoint, bdi_cfg, caps.max_readahead,
        caps.writeback_cache);
  }

  {
    char init_buf[1024];
    std::snprintf(
        init_buf, sizeof(init_buf),
        "proto=%u.%u max_bg=%u cong=%u max_ra=%u max_write=%u "
        "splice_read=%d splice_write=%d passthrough=%d passthrough_write=%d "
        "max_stack=%u pt_pool=%u no_open=%d no_opendir=%d killpriv=%d "
        "io_uring=%d uring_async=%u uring_bufpool=%d uring_kmbuf=%d "
        "uring_single_issuer=%d uring_sqpoll=%d iomap=%d no_interrupt=%d "
        "direct_io_mmap=%d explicit_inval=%d auto_inval=%d async_dio=%d "
        "writeback=%d atomic_o_trunc=%d expire_only=%d allow_idmap=%d "
        "dont_mask=%d skip_access=%d notify_store=%d ignore_open_flags=%d "
        "clone_fd=%d",
        caps.proto_major, caps.proto_minor, caps.max_background,
        caps.congestion_threshold, caps.max_readahead, caps.max_write,
        caps.splice_read ? 1 : 0, caps.splice_write ? 1 : 0,
        caps.passthrough ? 1 : 0, caps.passthrough_write ? 1 : 0,
        caps.max_backing_stack_depth, caps.passthrough_backing_pool_size,
        caps.no_open ? 1 : 0, caps.no_opendir ? 1 : 0,
        caps.handle_killpriv ? 1 : 0, caps.io_uring ? 1 : 0,
        caps.io_uring_async_workers, caps.io_uring_bufpool ? 1 : 0,
        caps.io_uring_kmbuf ? 1 : 0, caps.io_uring_single_issuer ? 1 : 0,
        caps.io_uring_sqpoll ? 1 : 0, caps.iomap ? 1 : 0,
        caps.no_interrupt ? 1 : 0, caps.direct_io_allow_mmap ? 1 : 0,
        caps.explicit_inval_data ? 1 : 0, caps.auto_inval_data ? 1 : 0,
        caps.async_dio ? 1 : 0, caps.writeback_cache ? 1 : 0,
        caps.atomic_o_trunc ? 1 : 0, caps.expire_only ? 1 : 0,
        caps.allow_idmap ? 1 : 0, caps.dont_mask ? 1 : 0,
        caps.skip_access ? 1 : 0, caps.notify_store ? 1 : 0,
        caps.ignore_open_flags ? 1 : 0, caps.clone_fd ? 1 : 0);
    LOG_INFO("FUSE init negotiated: `", init_buf);
  }
  start_fuse_qos_worker();
  OssFileSystem::MountpointQosController::global().resume();
  if (fuse_options.slow_req_threshold_ms > 0) {
    OssFileSystem::InflightOpTracker::global().start_watchdog(
        fuse_options.slow_req_threshold_ms);
  }
  {
    std::function<void(const FuseNegotiatedCaps &)> cb;
    {
      std::lock_guard<std::mutex> lk(g_init_complete_cb_mu);
      cb = g_init_complete_cb;
    }
    if (cb) {
      cb(caps);
    }
  }
}

static void ossfs2_destroy(void *userdata) {
  OssFileSystem::MountpointQosController::global().stop();
  // P26 (P0-8) + P29 (P0-1) + P30 (P1): Drain async FORGET queue and stop
  // Photon QoS workers BEFORE fuse_session / fuse_ll_fs teardown so no delayed
  // callback can UAF session or inodes.
  g_async_forget_queue.stop_and_drain();
  stop_fuse_qos_worker();
  OssFileSystem::MountpointQosWorker::global().flush_due_now_and_drain();
  OssFileSystem::InflightOpTracker::global().stop_watchdog();
  OssFileSystem::cancel_post_init_fuse_bdi_tuning();
#ifdef FUSE_CAP_OVER_IO_URING
  g_uring_meta_pool.stop_and_drain();
  g_uring_async_pool.stop_and_drain();
#endif
#ifdef FUSE_CAP_PASSTHROUGH
  g_passthrough_active.store(false, std::memory_order_release);
  g_passthrough_tracker.reset();
#endif
  g_ioctl_dir_negotiated.store(false, std::memory_order_release);
  if (fuse_ll_fs != nullptr) {
    const bool drained =
        !g_fuse_forced_abort.load(std::memory_order_acquire) &&
        OssFileSystem::InflightOpTracker::global().active_count() == 0;
    fuse_ll_fs->set_shutdown_requests_drained(drained);
  }
}

static inline void common_reply_entry_backend(fuse_req_t req,
                                              struct fuse_entry_param *fe,
                                              uint64_t backend_ino) {
  // P29 (NEW-P0-6) + P47-4: Roll back kernel nlookup on ANY non-zero reply
  // error using the real BACKEND nodeid (never the wire-translated ID).
  if (fuse_reply_entry(req, fe) != 0 && backend_ino != 0) {
    LOG_INFO("reply_entry failed/interrupted, forgetting inode `", backend_ino);
    fuse_ll_fs->forget(backend_ino, 1);
  }
}

static inline void common_reply_entry(fuse_req_t req,
                                      struct fuse_entry_param *fe) {
  common_reply_entry_backend(req, fe, fe ? fe->ino : 0);
}

static void ossfs2_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kLookup);
  record_fuse_req_transport(req);
  LOG_DEBUG("LOOKUP. pid: `, parent: `, name: `", get_pid(req), parent, name);

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  fuse_ino_t backend_parent = parent;
  if (__builtin_expect(pmg != nullptr, 0)) {
    // P61 (N-P0-20): Allow read-only LOOKUP during kFreezing against the
    // placeholder tree (only mkdir/rmdir mutations block during kFreezing).
    if (pmg->is_placeholder_readable_phase()) {
      OssFileSystem::PreMountGuardFs::PlaceholderDir dir;
      int pr = pmg->lookup_placeholder(
          parent, name ? std::string_view(name) : std::string_view(), &dir);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      struct fuse_entry_param fe {};
      fe.ino = dir.wire_nodeid;
      pr = pmg->getattr_placeholder(dir.wire_nodeid, &fe.attr);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      resolve_uid_gid_from_req(req, &fe.attr);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      fuse_reply_entry(req, &fe);
      return;
    }
    uint64_t bp = 0;
    int tr = pmg->translate_in_nodeid(parent, &bp);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    backend_parent = static_cast<fuse_ino_t>(bp);
  }

  if (__builtin_expect(OssFileSystem::has_fuse_metadata_filters(), 0)) {
    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    auto dec = OssFileSystem::run_fuse_lookup_filters(
        backend_parent, name ? std::string_view(name) : std::string_view(),
        fctx ? fctx->uid : 0, fctx ? fctx->gid : 0);
    if (dec.action == OssFileSystem::FuseFilterAction::kDeny) {
      if (dec.err == ENOENT && fuse_options.negative_timeout > 0) {
        struct fuse_entry_param neg {};
        neg.ino = 0;
        neg.entry_timeout = fuse_options.negative_timeout;
        fuse_reply_entry(req, &neg);
      } else {
        fuse_reply_err(req, dec.err > 0 ? dec.err : ENOENT);
      }
      return;
    }
  }
  auto run_lookup = [req, backend_parent, pmg,
                     name_copy = std::string(name ? name : "")]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kLookup);
    DECLARE_METRIC_LATENCY(lookup, MetricsType::kFsMetrics);
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));
    int r = fuse_ll_fs->lookup(backend_parent, name_copy.c_str(), &fe.ino,
                               &fe.attr);
    const uint64_t backend_ino = fe.ino;
    cb_guard.set_outcome(backend_ino ? backend_ino : backend_parent,
                         static_cast<uint64_t>(fe.attr.st_size), r, name_copy);
    if (r == 0) {
      resolve_uid_gid_from_req(req, &fe.attr);
      premount_translate_out_entry(pmg, &fe);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      common_reply_entry_backend(req, &fe, backend_ino);
    } else {
      // TODO: optimize for cases we want to return ENOENT immediately.
      if (r == -ENOENT && fuse_options.negative_timeout > 0) {
        double clamp_sec = fuse_ll_fs->consume_lookup_negative_ttl_clamp_sec();
        double neg_ttl = fuse_options.negative_timeout;
        if (clamp_sec >= 0.0 && clamp_sec < neg_ttl) {
          neg_ttl = clamp_sec;
        }
        if (neg_ttl > 0.0) {
          fe.ino = 0;
          fe.entry_timeout = neg_ttl;
          fuse_reply_entry(req, &fe);
        } else {
          fuse_reply_err(req, ENOENT);
        }
      } else {
        (void)fuse_ll_fs->consume_lookup_negative_ttl_clamp_sec();
        fuse_reply_err(req, -r);
      }
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_lookup),
                   static_cast<uint64_t>(backend_parent));
}

static void ossfs2_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("FORGET. pid: `, nodeid: `, nlookup: `", get_pid(req), ino,
            nlookup);
  // P49 (P0-A07): Reject malformed/replayed nlookup values safely.
  if (nlookup == 0 || nlookup == std::numeric_limits<uint64_t>::max()) {
    LOG_WARN("FORGET ignoring malformed nlookup=` for ino=`", nlookup, ino);
    fuse_reply_none(req);
    return;
  }

  fuse_ino_t backend_ino = ino;
  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kGuardActive ||
        phase == OssFileSystem::PreMountGuardFs::Phase::kFreezing ||
        pmg->is_pinned_placeholder(ino)) {
      fuse_reply_none(req);
      return;
    }
    uint64_t bid = 0;
    if (pmg->translate_in_nodeid(ino, &bid) != 0) {
      fuse_reply_none(req);
      return;
    }
    backend_ino = static_cast<fuse_ino_t>(bid);
  }

  DECLARE_METRIC_LATENCY(forget, MetricsType::kFsMetrics);
#ifdef FUSE_CAP_PASSTHROUGH
  if (g_passthrough_active.load(std::memory_order_relaxed)) {
    g_passthrough_tracker.evict_idle_inode(backend_ino, [req](int32_t bid) {
      if (bid > 0) fuse_passthrough_close(req, bid);
    });
  }
#endif
  if (!g_async_forget_queue.enqueue(backend_ino, nlookup, req)) {
    fuse_ll_fs->forget(backend_ino, nlookup);
    fuse_reply_none(req);
  }
}

static void ossfs2_forget_multi(fuse_req_t req, size_t count,
                                struct fuse_forget_data *forgets) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("FORGET_MULTI. pid: `, count: `", get_pid(req), count);

  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kGuardActive ||
        phase == OssFileSystem::PreMountGuardFs::Phase::kFreezing) {
      fuse_reply_none(req);
      return;
    }
    std::vector<struct fuse_forget_data> translated;
    translated.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      if (forgets[i].nlookup == 0 ||
          forgets[i].nlookup == std::numeric_limits<uint64_t>::max()) {
        LOG_WARN("FORGET_MULTI ignoring malformed nlookup=` for ino=`",
                 forgets[i].nlookup, forgets[i].ino);
        continue;
      }
      if (pmg->is_pinned_placeholder(forgets[i].ino)) {
        // P61 (N-P0-20): Never forward BATCH_FORGET on pinned placeholder dirs
        // into backend nlookup accounting!
        continue;
      }
      uint64_t bid = 0;
      if (pmg->translate_in_nodeid(forgets[i].ino, &bid) == 0) {
        struct fuse_forget_data fd = forgets[i];
        fd.ino = static_cast<fuse_ino_t>(bid);
        translated.push_back(fd);
      }
    }
    DECLARE_METRIC_LATENCY(forget, MetricsType::kFsMetrics);
#ifdef FUSE_CAP_PASSTHROUGH
    if (g_passthrough_active.load(std::memory_order_relaxed)) {
      for (const auto &fd : translated) {
        g_passthrough_tracker.evict_idle_inode(fd.ino, [req](int32_t bid) {
          if (bid > 0) fuse_passthrough_close(req, bid);
        });
      }
    }
#endif
    if (!translated.empty()) {
      g_async_forget_queue.enqueue_batch(translated.data(), translated.size(),
                                         req);
    } else {
      fuse_reply_none(req);
    }
    return;
  }

  std::vector<struct fuse_forget_data> sanitized;
  sanitized.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    if (forgets[i].nlookup == 0 ||
        forgets[i].nlookup == std::numeric_limits<uint64_t>::max()) {
      LOG_WARN("FORGET_MULTI ignoring malformed nlookup=` for ino=`",
               forgets[i].nlookup, forgets[i].ino);
      continue;
    }
    sanitized.push_back(forgets[i]);
  }
  DECLARE_METRIC_LATENCY(forget, MetricsType::kFsMetrics);
#ifdef FUSE_CAP_PASSTHROUGH
  if (g_passthrough_active.load(std::memory_order_relaxed)) {
    for (const auto &fd : sanitized) {
      g_passthrough_tracker.evict_idle_inode(fd.ino,
                                             [req](int32_t bid) {
                                               if (bid > 0)
                                                 fuse_passthrough_close(req,
                                                                        bid);
                                             });
    }
  }
#endif
  if (!sanitized.empty()) {
    g_async_forget_queue.enqueue_batch(sanitized.data(), sanitized.size(), req);
  } else {
    fuse_reply_none(req);
  }
}

static void ossfs2_getattr(fuse_req_t req, fuse_ino_t ino,
                           struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kGetattr);
  record_fuse_req_transport(req);
  LOG_DEBUG("GETATTR. pid: `, ino: `", get_pid(req), ino);

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  fuse_ino_t backend_ino = ino;
  if (__builtin_expect(pmg != nullptr, 0)) {
    // P61 (N-P0-20): Allow read-only GETATTR during kFreezing against the
    // placeholder tree.
    if (pmg->is_placeholder_readable_phase()) {
      struct stat stbuf {};
      int pr = pmg->getattr_placeholder(ino, &stbuf);
      if (pr == 0) {
        resolve_uid_gid_from_req(req, &stbuf);
        fuse_reply_attr(req, &stbuf, fuse_options.attr_timeout);
      } else {
        fuse_reply_err(req, -pr);
      }
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    backend_ino = static_cast<fuse_ino_t>(bid);
  }

  if (__builtin_expect(OssFileSystem::has_fuse_metadata_filters(), 0)) {
    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    auto dec = OssFileSystem::run_fuse_getattr_filters(
        backend_ino, fctx ? fctx->uid : 0, fctx ? fctx->gid : 0);
    if (dec.action == OssFileSystem::FuseFilterAction::kDeny) {
      fuse_reply_err(req, dec.err > 0 ? dec.err : EACCES);
      return;
    }
  }
  // P30 (#8) + P65 (G63-P0-24): Validate FUSE_GETATTR_FH against BOTH file and
  // directory live handle tables so `fstat(dirfd)` after upgrade never false-ESTALEs.
  if (fi != nullptr && fi->fh != 0 &&
      (fi->fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) == 0) {
    bool dead_fh = false;
    (void)resolve_fuse_fh(fi->fh, &dead_fh);
    if (dead_fh) {
      bool dead_dir = false;
      void *dir_ptr = resolve_fuse_dir_fh(fi->fh, &dead_dir);
      if (dead_dir || dir_ptr == nullptr) {
        fuse_reply_err(req, ESTALE);
        return;
      }
    }
  }
  auto run_getattr = [req, backend_ino, pmg]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kGetattr);
    DECLARE_METRIC_LATENCY(getattr, MetricsType::kFsMetrics);
    struct stat stbuf;
    memset(&stbuf, 0, sizeof(stbuf));
    int r = fuse_ll_fs->getattr(backend_ino, &stbuf);
    cb_guard.set_outcome(backend_ino, static_cast<uint64_t>(stbuf.st_size), r);
    if (r == 0) {
      resolve_uid_gid_from_req(req, &stbuf);
      premount_translate_out_stat(pmg, &stbuf);
      fuse_reply_attr(req, &stbuf, fuse_options.attr_timeout);
    } else {
      fuse_reply_err(req, -r);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_getattr));
}

#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
static void ossfs2_statx(fuse_req_t req, fuse_ino_t ino, int flags, int mask,
                         struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kStatx);
  record_fuse_req_transport(req);
  (void)mask;
  LOG_DEBUG("STATX. pid: `, ino: `, flags: `, mask: `", get_pid(req), ino,
            flags, mask);

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  fuse_ino_t backend_ino = ino;
  if (__builtin_expect(pmg != nullptr, 0)) {
    // P61 (N-P0-20): Allow read-only GETATTR during kFreezing against the
    // placeholder tree.
    if (pmg->is_placeholder_readable_phase()) {
      struct stat stbuf {};
      int pr = pmg->getattr_placeholder(ino, &stbuf);
      if (pr != 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      resolve_uid_gid_from_req(req, &stbuf);
      struct statx stx {};
      stx.stx_mask = STATX_BASIC_STATS;
      stx.stx_blksize = static_cast<uint32_t>(stbuf.st_blksize);
      stx.stx_nlink = static_cast<uint32_t>(stbuf.st_nlink);
      stx.stx_uid = stbuf.st_uid;
      stx.stx_gid = stbuf.st_gid;
      stx.stx_mode = static_cast<uint16_t>(stbuf.st_mode);
      stx.stx_ino = stbuf.st_ino;
      stx.stx_size = static_cast<uint64_t>(stbuf.st_size);
      stx.stx_blocks = static_cast<uint64_t>(stbuf.st_blocks);
      fuse_reply_statx(req, 0, &stx, fuse_options.attr_timeout);
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    backend_ino = static_cast<fuse_ino_t>(bid);
  }

  if (fi != nullptr && fi->fh != 0 &&
      (fi->fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) == 0) {
    bool dead_fh = false;
    (void)resolve_fuse_fh(fi->fh, &dead_fh);
    if (dead_fh) {
      bool dead_dir = false;
      void *dir_ptr = resolve_fuse_dir_fh(fi->fh, &dead_dir);
      if (dead_dir || dir_ptr == nullptr) {
        fuse_reply_err(req, ESTALE);
        return;
      }
    }
  }

  if (__builtin_expect(OssFileSystem::has_fuse_metadata_filters(), 0)) {
    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    auto dec = OssFileSystem::run_fuse_getattr_filters(
        backend_ino, fctx ? fctx->uid : 0, fctx ? fctx->gid : 0);
    if (dec.action == OssFileSystem::FuseFilterAction::kDeny) {
      fuse_reply_err(req, dec.err > 0 ? dec.err : EACCES);
      return;
    }
  }
  auto run_statx = [req, backend_ino, flags, pmg]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kStatx);
    DECLARE_METRIC_LATENCY(getattr, MetricsType::kFsMetrics);
    struct stat stbuf {};
    struct timespec btime {};
    bool has_btime = false;
    const bool dont_sync = (flags & AT_STATX_DONT_SYNC) != 0;
    int r = fuse_ll_fs->getattr_statx(backend_ino, &stbuf, dont_sync, &btime,
                                      &has_btime);
    if (r != 0) {
      fuse_reply_err(req, -r);
      return;
    }

    resolve_uid_gid_from_req(req, &stbuf);
    premount_translate_out_stat(pmg, &stbuf);
    struct statx stx {};
    stx.stx_mask = STATX_BASIC_STATS | (has_btime ? STATX_BTIME : 0U);
    stx.stx_blksize = static_cast<uint32_t>(stbuf.st_blksize);
    stx.stx_nlink = static_cast<uint32_t>(stbuf.st_nlink);
    stx.stx_uid = stbuf.st_uid;
    stx.stx_gid = stbuf.st_gid;
    stx.stx_mode = static_cast<uint16_t>(stbuf.st_mode);
    stx.stx_ino = stbuf.st_ino;
    stx.stx_size = static_cast<uint64_t>(stbuf.st_size);
    stx.stx_blocks = static_cast<uint64_t>(stbuf.st_blocks);
    stx.stx_atime.tv_sec = stbuf.st_atim.tv_sec;
    stx.stx_atime.tv_nsec = static_cast<uint32_t>(stbuf.st_atim.tv_nsec);
    stx.stx_ctime.tv_sec = stbuf.st_ctim.tv_sec;
    stx.stx_ctime.tv_nsec = static_cast<uint32_t>(stbuf.st_ctim.tv_nsec);
    stx.stx_mtime.tv_sec = stbuf.st_mtim.tv_sec;
    stx.stx_mtime.tv_nsec = static_cast<uint32_t>(stbuf.st_mtim.tv_nsec);
    if (has_btime) {
      stx.stx_btime.tv_sec = btime.tv_sec;
      stx.stx_btime.tv_nsec = static_cast<uint32_t>(btime.tv_nsec);
    }
    stx.stx_rdev_major = major(stbuf.st_rdev);
    stx.stx_rdev_minor = minor(stbuf.st_rdev);
    stx.stx_dev_major = major(stbuf.st_dev);
    stx.stx_dev_minor = minor(stbuf.st_dev);
    fuse_reply_statx(req, 0, &stx, fuse_options.attr_timeout);
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_statx));
}
#endif

static void ossfs2_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
                           int to_set, struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kSetattr);
  record_fuse_req_transport(req);
  LOG_DEBUG("SETATTR. pid: `, ino: `, to_set: `", get_pid(req), ino, to_set);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  fuse_ino_t backend_ino = ino;
  if (!premount_translate_in_or_reply(req, ino, &backend_ino, &pmg)) {
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  struct stat attr_val {};
  if (attr != nullptr) attr_val = *attr;
  const bool has_fi = (fi != nullptr);
  struct fuse_file_info fi_val {};
  if (has_fi) fi_val = *fi;

  auto run_setattr = [req, backend_ino, pmg, attr_val, to_set, has_fi, fi_val,
                      req_uid, req_gid]() mutable {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kSetattr);
    DECLARE_METRIC_LATENCY(setattr, MetricsType::kFsMetrics);
    struct fuse_file_info *fi_to_pass = nullptr;
    if (has_fi) {
      if (fi_val.fh != 0) {
        bool dead_fh = false;
        void *real_fh = resolve_fuse_fh(fi_val.fh, &dead_fh);
        if (dead_fh) {
          cb_guard.set_outcome(backend_ino, 0, -ESTALE);
          fuse_reply_err(req, ESTALE);
          return;
        }
        fi_val.fh = reinterpret_cast<uint64_t>(real_fh);
      }
      fi_to_pass = &fi_val;
    }
    int r = fuse_ll_fs->setattr(backend_ino, &attr_val, to_set, fi_to_pass,
                                req_uid, req_gid);
    cb_guard.set_outcome(backend_ino, static_cast<uint64_t>(attr_val.st_size),
                         r);
    if (r == 0) {
#ifdef FUSE_CAP_PASSTHROUGH
      if ((to_set & FUSE_SET_ATTR_SIZE) &&
          g_passthrough_active.load(std::memory_order_relaxed)) {
        g_passthrough_tracker.invalidate_inode(backend_ino, [req](int32_t bid) {
          if (bid > 0) fuse_passthrough_close(req, bid);
        });
      }
#endif
      resolve_uid_gid_from_req(req, &attr_val);
      premount_translate_out_stat(pmg, &attr_val);
      fuse_reply_attr(req, &attr_val, fuse_options.attr_timeout);
    } else {
      fuse_reply_err(req, -r);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_setattr));
}

static void ossfs2_fallocate(fuse_req_t req, fuse_ino_t ino, int mode,
                             off_t offset, off_t length,
                             struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("FALLOCATE. pid: `, ino: `, mode: `, offset: `, length: `",
            get_pid(req), ino, OCT(mode), offset, length);
  if (active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }

  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = resolve_fuse_fh(raw_fh, &dead_fh);
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  auto run_fallocate = [req, ino, mode, offset, length, fh]() {
    DECLARE_METRIC_LATENCY(fallocate, MetricsType::kFsMetrics);
    int r = fuse_ll_fs->fallocate_mode(ino, mode, offset, length, fh);
    if (r < 0) {
      LOG_ERROR("fallocate failed, ino: `, mode: `, offset: `, length: `, r: `",
                ino, OCT(mode), offset, length, r);
      fuse_reply_err(req, -r);
      return;
    }
    fuse_reply_err(req, 0);
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard,
                               std::move(run_fallocate), req,
                               static_cast<uint64_t>(ino))) {
      return;
    }
  }
#endif
  run_fallocate();
}

static void ossfs2_readlink(fuse_req_t req, fuse_ino_t ino) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("READLINK. pid: `, ino: `", get_pid(req), ino);
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }

  DECLARE_METRIC_LATENCY(readlink, MetricsType::kFsMetrics);
  char buf[PATH_MAX + 1] = {0};
  ssize_t r = fuse_ll_fs->readlink(ino, buf, sizeof(buf) - 1);
  if (r >= 0) {
    buf[r] = '\0';
    fuse_reply_readlink(req, buf);
    return;
  }

  fuse_reply_err(req, -r);
}

// P45-11: Native `/dev/fuse` OpLog lifecycle guard wiring lookup -> ready ->
// exec -> done -> fuse_reply_* -> mark_reclaimable (strictly AFTER reply!).
constexpr uint32_t kNativeFuseOpSymlink = 6;
constexpr uint32_t kNativeFuseOpMknod = 8;
constexpr uint32_t kNativeFuseOpMkdir = 9;
constexpr uint32_t kNativeFuseOpUnlink = 10;
constexpr uint32_t kNativeFuseOpRmdir = 11;
constexpr uint32_t kNativeFuseOpRename = 12;
constexpr uint32_t kNativeFuseOpLink = 13;
constexpr uint32_t kNativeFuseOpCreate = 35;
constexpr uint32_t kNativeFuseOpRename2 = 45;

static uint64_t native_fuse_oplog_unique(fuse_req_t /*req*/) {
  // libfuse3 does not expose fuse_req_unique(); avoid pointer-value reuse
  // collisions across recycled fuse_req/ring entries via a monotonic sequence.
  static std::atomic<uint64_t> seq{1};
  return (1ULL << 62) | seq.fetch_add(1, std::memory_order_relaxed);
}

class NativeFuseOplogGuard {
 public:
  NativeFuseOplogGuard(fuse_req_t req, uint32_t opcode, uint64_t nodeid,
                       uint32_t slot_id = 0)
      : opcode_(opcode), slot_id_(slot_id) {
    oss_fs_ = dynamic_cast<OssFileSystem::OssFs *>(fuse_ll_fs);
    if (!oss_fs_) return;
    const bool open =
        (oss_fs_->oplog_store() && oss_fs_->oplog_store()->is_open()) ||
        (oss_fs_->mmap_node_table() != nullptr);
    if (!open) {
      oss_fs_ = nullptr;
      return;
    }
    unique_ = native_fuse_oplog_unique(req);
    // P65 (G63-P0-24): Keep NativeFuseOplogGuard active on /dev/fuse whenever
    // the persistent oplog store is explicitly opened so crash-window inflight
    // mutations are tracked in the oplog journal.
    active_ = true;
    if (oss_fs_->dedup_fuse_oplog_lookup(unique_, opcode_, &prior_, slot_id_)) {
      if (prior_.state == OssFileSystem::OplogState::kDone) {
        dedup_done_ = true;
      }
    } else {
      (void)oss_fs_->record_fuse_oplog_ready(unique_, opcode_, nodeid, 0,
                                             &oplog_slot_, slot_id_);
    }
  }

  bool dedup_done() const { return dedup_done_; }
  const OssFileSystem::DoneOplogMap::ResultEntry &prior() const {
    return prior_;
  }

  void record_done(int32_t err, uint64_t nodeid, uint64_t generation = 0) {
    if (!active_ || done_recorded_) return;
    oss_fs_->record_fuse_oplog_done(unique_, opcode_, err, nodeid, generation,
                                    oplog_slot_, slot_id_);
    done_recorded_ = true;
  }

  void mark_reclaimable() {
    if (!active_ || reclaimable_marked_) return;
    oss_fs_->mark_fuse_oplog_reclaimable(unique_, opcode_, oplog_slot_,
                                         slot_id_);
    reclaimable_marked_ = true;
  }

 private:
  OssFileSystem::OssFs *oss_fs_ = nullptr;
  uint64_t unique_ = 0;
  uint32_t opcode_ = 0;
  uint32_t slot_id_ = 0;
  uint32_t oplog_slot_ = UINT32_MAX;
  OssFileSystem::DoneOplogMap::ResultEntry prior_{};
  bool active_ = false;
  bool dedup_done_ = false;
  bool done_recorded_ = false;
  bool reclaimable_marked_ = false;
};

static void ossfs2_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
                         mode_t mode) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kMkdir);
  record_fuse_req_transport(req);
  LOG_DEBUG("MKDIR. pid: `, parent: `, name: `, mode: `", get_pid(req), parent,
            name, OCT(mode));
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  const mode_t req_umask = ctx ? ctx->umask : 0;

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  fuse_ino_t backend_parent = parent;
  if (__builtin_expect(pmg != nullptr, 0)) {
    // P65 (G63-P0-26): Allow read-only placeholder READDIR during kFreezing.
    if (pmg->is_placeholder_readable_phase()) {
      uint64_t wire_ino = 0;
      const mode_t eff_mode = (mode & ~req_umask) & 07777;
      int pr = pmg->mkdir_placeholder(
          parent, name ? std::string_view(name) : std::string_view(), eff_mode,
          &wire_ino);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      struct fuse_entry_param fe {};
      fe.ino = wire_ino;
      pr = pmg->getattr_placeholder(wire_ino, &fe.attr);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      resolve_uid_gid_from_req(req, &fe.attr);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      fuse_reply_entry(req, &fe);
      return;
    }
    uint64_t bp = 0;
    int tr = pmg->translate_in_nodeid(parent, &bp);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    backend_parent = static_cast<fuse_ino_t>(bp);
  }

  std::string name_str(name ? name : "");

  auto run_mkdir = [req, backend_parent, pmg, name_str = std::move(name_str),
                    mode, req_uid, req_gid, req_umask]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kMkdir);
    DECLARE_METRIC_LATENCY(mkdir, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpMkdir, backend_parent);
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));
    int r = fuse_ll_fs->mkdir(backend_parent, name_str, mode, req_uid, req_gid,
                              req_umask, &fe.ino, &fe.attr);
    const uint64_t backend_ino = fe.ino;
    oplog.record_done(r, r == 0 ? backend_ino : backend_parent, fe.generation);
    cb_guard.set_outcome(backend_ino ? backend_ino : backend_parent, 0, r,
                         name_str);
    if (r == 0) {
      resolve_uid_gid_from_req(req, &fe.attr);
      premount_translate_out_entry(pmg, &fe);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      common_reply_entry_backend(req, &fe, backend_ino);
    } else {
      fuse_reply_err(req, -r);
    }
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_mkdir));
}

static void ossfs2_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
                         mode_t mode, dev_t rdev) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("MKNOD. pid: `, parent: `, name: `, mode: 0o`, rdev: `",
            get_pid(req), parent, name, OCT(mode), rdev);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  if (!premount_translate_in_or_reply(req, parent, &parent, &pmg)) {
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  const mode_t req_umask = ctx ? ctx->umask : 0;
  std::string name_str(name ? name : "");
  auto run_mknod = [req, parent, pmg, name_str = std::move(name_str), mode,
                    req_uid, req_gid, req_umask, rdev]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard;
    DECLARE_METRIC_LATENCY(mknod, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpMknod, parent);
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));
    int r = 0;
    if (auto *oss_fs = dynamic_cast<OssFileSystem::OssFs *>(fuse_ll_fs)) {
      // G71-P1-07: Pass raw FUSE mode + caller umask so OssFs::mknod applies
      // POSIX.1e default ACL inheritance and conditional ~umask uniformly.
      r = oss_fs->mknod(parent, name_str, mode, req_uid, req_gid, &fe.ino,
                        &fe.attr, rdev, req_umask, /*apply_umask=*/true);
    } else {
      mode_t eff_mode = mode;
      if (g_dont_mask_active.load(std::memory_order_relaxed)) {
        eff_mode = (mode & ~static_cast<mode_t>(0777)) |
                   ((mode & static_cast<mode_t>(0777)) & ~req_umask);
      }
      r = fuse_ll_fs->mknod(parent, name_str, eff_mode, req_uid, req_gid,
                            &fe.ino, &fe.attr, rdev);
    }
    const uint64_t backend_ino = fe.ino;
    oplog.record_done(r, r == 0 ? backend_ino : parent, fe.generation);

    if (r == 0) {
      resolve_uid_gid_from_req(req, &fe.attr);
      premount_translate_out_entry(pmg, &fe);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      common_reply_entry_backend(req, &fe, backend_ino);
    } else {
      fuse_reply_err(req, -r);
    }
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_mknod));
}

static void ossfs2_path_interrupt_cb(fuse_req_t /*req*/, void *data) {
  auto *tok = static_cast<OssFileSystem::FuseInterruptToken *>(data);
  if (tok) tok->cancel();
}

static void ossfs2_unlink(fuse_req_t req, fuse_ino_t parent, const char *name) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kUnlink);
  record_fuse_req_transport(req);
  LOG_DEBUG("UNLINK. pid: `, parent: `, name: `", get_pid(req), parent, name);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, parent, &parent)) {
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  std::string name_str(name ? name : "");

  auto run_unlink = [req, parent, name_str = std::move(name_str), req_uid,
                     req_gid]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kUnlink);
    DECLARE_METRIC_LATENCY(unlink, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpUnlink, parent);
    int r = 0;
    if (oplog.dedup_done()) {
      r = oplog.prior().err;
    } else {
      auto cancel_tok = std::make_shared<OssFileSystem::FuseInterruptToken>();
      if (fuse_req_interrupted(req)) cancel_tok->cancel();
      fuse_req_interrupt_func(req, ossfs2_path_interrupt_cb, cancel_tok.get());
      {
        OssFileSystem::FuseInterruptRegistry::ScopedCurrentToken tok_guard(
            cancel_tok);
        r = fuse_ll_fs->unlink(parent, name_str, req_uid, req_gid);
      }
      fuse_req_interrupt_func(req, nullptr, nullptr);
      oplog.record_done(r, parent, 0);
    }
    cb_guard.set_outcome(parent, 0, r, name_str);
    fuse_reply_err(req, -r);
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_unlink));
}

static void ossfs2_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kRmdir);
  record_fuse_req_transport(req);
  LOG_DEBUG("RMDIR. pid: `, parent: `, name: `", get_pid(req), parent, name);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }

  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kFreezing) {
      fuse_reply_err(req, EAGAIN);
      return;
    }
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kGuardActive) {
      int pr = pmg->rmdir_placeholder(
          parent, name ? std::string_view(name) : std::string_view());
      fuse_reply_err(req, -pr);
      return;
    }
    uint64_t bp = 0;
    int tr = pmg->translate_in_nodeid(parent, &bp);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    parent = static_cast<fuse_ino_t>(bp);
  }

  std::string name_str(name ? name : "");
  auto run_rmdir = [req, parent, name_str = std::move(name_str)]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kRmdir);
    DECLARE_METRIC_LATENCY(rmdir, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpRmdir, parent);
    int r = 0;
    if (oplog.dedup_done()) {
      r = oplog.prior().err;
    } else {
      r = fuse_ll_fs->rmdir(parent, name_str);
      oplog.record_done(r, parent, 0);
    }
    cb_guard.set_outcome(parent, 0, r, name_str);
    fuse_reply_err(req, -r);
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_rmdir));
}

static void ossfs2_symlink(fuse_req_t req, const char *link, fuse_ino_t parent,
                           const char *name) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("SYMLINK. pid: `, link: `, parent: `, name: `", get_pid(req), link,
            parent, name);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  if (!premount_translate_in_or_reply(req, parent, &parent, &pmg)) {
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  std::string link_str(link ? link : "");
  std::string name_str(name ? name : "");
  auto run_symlink = [req, parent, pmg, link_str = std::move(link_str),
                      name_str = std::move(name_str), req_uid, req_gid]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard;
    DECLARE_METRIC_LATENCY(symlink, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpSymlink, parent);
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));
    int r = fuse_ll_fs->symlink(parent, name_str, link_str, req_uid, req_gid,
                                &fe.ino, &fe.attr);
    const uint64_t backend_ino = fe.ino;
    oplog.record_done(r, r == 0 ? backend_ino : parent, fe.generation);
    if (r == 0) {
      resolve_uid_gid_from_req(req, &fe.attr);
      premount_translate_out_entry(pmg, &fe);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      common_reply_entry_backend(req, &fe, backend_ino);
    } else {
      fuse_reply_err(req, -r);
    }
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_symlink));
}

static void ossfs2_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
                          fuse_ino_t newparent, const char *newname,
                          unsigned int flags) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kRename);
  record_fuse_req_transport(req);
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, parent, &parent) ||
      !premount_translate_in_or_reply(req, newparent, &newparent)) {
    return;
  }
  LOG_DEBUG(
      "RENAME. pid: `, parent: `, name: `, newparent: `, newname: `, flags: `",
      get_pid(req), parent, name, newparent, newname, flags);

  std::string old_name(name ? name : "");
  std::string new_name(newname ? newname : "");
  auto run_rename = [req, parent, old_name = std::move(old_name), newparent,
                     new_name = std::move(new_name), flags]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kRename);
    DECLARE_METRIC_LATENCY(rename, MetricsType::kFsMetrics);
    const uint32_t rename_op =
        (flags != 0) ? kNativeFuseOpRename2 : kNativeFuseOpRename;
    NativeFuseOplogGuard oplog(req, rename_op, parent);
    int r = 0;
    if (oplog.dedup_done()) {
      r = oplog.prior().err;
    } else {
      auto cancel_tok = std::make_shared<OssFileSystem::FuseInterruptToken>();
      if (fuse_req_interrupted(req)) cancel_tok->cancel();
      fuse_req_interrupt_func(req, ossfs2_path_interrupt_cb, cancel_tok.get());
      {
        OssFileSystem::FuseInterruptRegistry::ScopedCurrentToken tok_guard(
            cancel_tok);
        r = fuse_ll_fs->rename(parent, old_name, newparent, new_name, flags);
      }
      fuse_req_interrupt_func(req, nullptr, nullptr);
      oplog.record_done(r, parent, 0);
    }
    cb_guard.set_outcome(parent, 0, r, old_name);
    fuse_reply_err(req, -r);
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_rename));
}

static void ossfs2_create(fuse_req_t req, fuse_ino_t parent, const char *name,
                          mode_t mode, struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kCreate);
  record_fuse_req_transport(req);
  LOG_DEBUG("CREATE. pid: `, parent: `, name: `, mode: ` flags: `",
            get_pid(req), parent, name, OCT(mode), fi->flags);
  if (active_meta_write_disabled() || active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  if (!premount_translate_in_or_reply(req, parent, &parent, &pmg)) {
    return;
  }

  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  const uid_t req_uid = ctx ? ctx->uid : 0;
  const gid_t req_gid = ctx ? ctx->gid : 0;
  const mode_t req_umask = ctx ? ctx->umask : 0;
  std::string name_str(name ? name : "");

  // Offloading CREATE to g_uring_meta_pool prevents self-deadlock when
  // wait_for_passthrough_drain() awaits a FUSE_RELEASE queued on the same
  // fuse-ring-* thread (H3).
  auto run_create = [req, parent, pmg, name_str = std::move(name_str), mode,
                     fi_val = *fi, req_uid, req_gid, req_umask]() mutable {
    if (active_meta_write_disabled() || active_data_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kCreate);
    DECLARE_METRIC_LATENCY(create, MetricsType::kFsMetrics);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpCreate, parent);
    struct fuse_file_info *fi = &fi_val;
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));

    void *fh = nullptr;

    int r = fuse_ll_fs->creat(parent, name_str, fi->flags, mode, req_uid,
                              req_gid, req_umask, &fe.ino, &fe.attr, &fh);
    const uint64_t backend_ino = fe.ino;
    cb_guard.set_outcome(backend_ino ? backend_ino : parent, 0, r, name_str);
    if (r == 0) {
      resolve_uid_gid_from_req(req, &fe.attr);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      if (fuse_options.direct_io) {
        fi->direct_io = 1;
        if (fuse_options.parallel_direct_writes) {
          fi->parallel_direct_writes = 1;
        }
      }
      fi->fh = reinterpret_cast<uint64_t>(fh);
      register_live_fh(fi->fh, fe.ino, fi->flags);
#ifdef FUSE_CAP_PASSTHROUGH
      auto close_backing = [req](int32_t bid) {
        if (bid > 0) {
          fuse_passthrough_close(req, bid);
        }
      };
      if (g_passthrough_active.load(std::memory_order_relaxed)) {
        bool attached_write_pt = false;
        bool pt_conflict = false;
        if (fuse_options.passthrough_write &&
            !g_passthrough_tracker.is_disabled() &&
            !g_passthrough_tracker.is_write_pt_frozen() &&
            !(fi->flags & O_APPEND)) {
          int backing_fd = -1;
          std::string pt_ver;
          if (fuse_ll_fs->try_open_write_passthrough_backing_fd(
                  fe.ino, fh, fi->flags, &backing_fd, &pt_ver) == 0 &&
              backing_fd >= 0) {
            int32_t backing_id = 0;
            auto open_backing = [req, backing_fd](int32_t *bid_out,
                                                  int *err_out) -> bool {
              errno = 0;
              int bid = fuse_passthrough_open(req, backing_fd);
              if (bid > 0) {
                *bid_out = static_cast<int32_t>(bid);
                return true;
              }
              *err_out = errno;
              return false;
            };
            bool attached = g_passthrough_tracker.try_attach(
                fe.ino, fi->fh, pt_ver, open_backing, close_backing,
                &backing_id, /*is_write_pt=*/true, &pt_conflict);
            if (!attached && pt_conflict &&
                g_passthrough_tracker.wait_for_passthrough_drain(fe.ino, 50)) {
              attached = g_passthrough_tracker.try_attach(
                  fe.ino, fi->fh, pt_ver, open_backing, close_backing,
                  &backing_id, /*is_write_pt=*/true, &pt_conflict);
            }
            ::close(backing_fd);
            if (attached && backing_id > 0) {
              fi->backing_id = backing_id;
              fi->direct_io = 0;
              fi->parallel_direct_writes = 0;
              fi->keep_cache = 0;
              attached_write_pt = true;
              LOG_INFO("FUSE_PASSTHROUGH write attached: ino=` backing_id=`",
                       fe.ino, backing_id);
            } else {
              fuse_ll_fs->disable_write_passthrough(fe.ino, fh);
            }
          } else if (backing_fd >= 0) {
            ::close(backing_fd);
          }
        }
        if (!attached_write_pt) {
          if (!g_passthrough_tracker.try_register_non_passthrough(
                  fe.ino, fi->fh, close_backing)) {
            if (!g_passthrough_tracker.wait_for_passthrough_drain(fe.ino, 50) ||
                !g_passthrough_tracker.try_register_non_passthrough(
                    fe.ino, fi->fh, close_backing)) {
              unregister_live_fh(fi->fh);
              g_passthrough_tracker.record_conflict_ebusy(fe.ino);
              fuse_ll_fs->release(fe.ino, fh);
              fuse_ll_fs->forget(fe.ino, 1);
              oplog.record_done(-EBUSY, parent, 0);
              fuse_reply_err(req, EBUSY);
              oplog.mark_reclaimable();
              return;
            }
          }
          g_passthrough_tracker.invalidate_inode(fe.ino, close_backing);
        }
      }
#endif
      oplog.record_done(0, backend_ino, fe.generation);
      premount_translate_out_entry(pmg, &fe);
      if (fuse_reply_create(req, &fe, fi) != 0) {
        // P29 (NEW-P0-6) + P47-4: Clean up on ANY non-zero reply error using
        // real BACKEND nodeid; req has already been freed by libfuse.
        LOG_INFO("create reply failed/interrupted, releasing fh and forgetting inode `",
                 backend_ino);
        unregister_live_fh(fi->fh);
#ifdef FUSE_CAP_PASSTHROUGH
        if (g_passthrough_active.load(std::memory_order_relaxed)) {
          g_passthrough_tracker.on_release(fi->fh, close_fuse_backing_by_fd,
                                           /*allow_pool=*/false);
          fuse_ll_fs->disable_write_passthrough(backend_ino, fh);
        }
#endif
        fuse_ll_fs->release(backend_ino, fh);
        fuse_ll_fs->forget(backend_ino, 1);
      }
      oplog.mark_reclaimable();
    } else {
      oplog.record_done(r, parent, 0);
      fuse_reply_err(req, -r);
      oplog.mark_reclaimable();
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_create));
}

#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
static void ossfs2_tmpfile(fuse_req_t req, fuse_ino_t parent, mode_t mode,
                           struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);
  LOG_DEBUG("TMPFILE. pid: `, parent: `, mode: ` flags: `", get_pid(req),
            parent, OCT(mode), fi->flags);
  if (active_meta_write_disabled() || active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  if (!premount_translate_in_or_reply(req, parent, &parent, &pmg)) {
    return;
  }

  struct fuse_file_info fi_copy = *fi;
  const struct fuse_ctx *ctx_ptr = fuse_req_ctx(req);
  const uid_t req_uid = ctx_ptr ? ctx_ptr->uid : 0;
  const gid_t req_gid = ctx_ptr ? ctx_ptr->gid : 0;
  const mode_t req_umask = ctx_ptr ? ctx_ptr->umask : 0;
  auto run_tmpfile = [req, parent, pmg, mode, fi_copy, req_uid, req_gid,
                      req_umask]() mutable {
    ScopedFuseCallbackGuard cb_guard;
    DECLARE_METRIC_LATENCY(create, MetricsType::kFsMetrics);
    struct fuse_entry_param fe {};
    void *fh = nullptr;
    int r = fuse_ll_fs->tmpfile(parent, fi_copy.flags, mode, req_uid, req_gid,
                                req_umask, &fe.ino, &fe.attr, &fh);
    if (r != 0) {
      fuse_reply_err(req, -r);
      return;
    }
    const uint64_t backend_ino = fe.ino;

    resolve_uid_gid_from_req(req, &fe.attr);
    fe.attr_timeout = fuse_options.attr_timeout;
    fe.entry_timeout = 0;
    if (fuse_options.direct_io) {
      fi_copy.direct_io = 1;
      if (fuse_options.parallel_direct_writes) {
        fi_copy.parallel_direct_writes = 1;
      }
    }
    fi_copy.fh = reinterpret_cast<uint64_t>(fh);
    register_live_fh(fi_copy.fh, fe.ino, fi_copy.flags);
#ifdef FUSE_CAP_PASSTHROUGH
    auto close_backing = [req](int32_t bid) {
      if (bid > 0) fuse_passthrough_close(req, bid);
    };
    if (g_passthrough_active.load(std::memory_order_relaxed)) {
      bool attached_write_pt = false;
      if (fuse_options.passthrough_write &&
          !g_passthrough_tracker.is_disabled() &&
          !g_passthrough_tracker.is_write_pt_frozen() &&
          !(fi_copy.flags & O_APPEND)) {
        int backing_fd = -1;
        std::string pt_ver;
        if (fuse_ll_fs->try_open_write_passthrough_backing_fd(
                fe.ino, fh, fi_copy.flags, &backing_fd, &pt_ver) == 0 &&
            backing_fd >= 0) {
          int32_t backing_id = 0;
          bool pt_conflict = false;
          auto open_backing = [req, backing_fd](int32_t *bid_out,
                                                int *err_out) -> bool {
            errno = 0;
            int bid = fuse_passthrough_open(req, backing_fd);
            if (bid > 0) {
              *bid_out = static_cast<int32_t>(bid);
              return true;
            }
            *err_out = errno;
            return false;
          };
          bool attached = g_passthrough_tracker.try_attach(
              fe.ino, fi_copy.fh, pt_ver, open_backing, close_backing,
              &backing_id, /*is_write_pt=*/true, &pt_conflict);
          ::close(backing_fd);
          if (attached && backing_id > 0) {
            fi_copy.backing_id = backing_id;
            fi_copy.direct_io = 0;
            fi_copy.parallel_direct_writes = 0;
            fi_copy.keep_cache = 0;
            attached_write_pt = true;
          } else {
            fuse_ll_fs->disable_write_passthrough(fe.ino, fh);
          }
        } else if (backing_fd >= 0) {
          ::close(backing_fd);
        }
      }
      if (!attached_write_pt) {
        g_passthrough_tracker.on_non_passthrough_open(fe.ino, fi_copy.fh);
      }
    }
#endif
    premount_translate_out_entry(pmg, &fe);
    if (fuse_reply_create(req, &fe, &fi_copy) != 0) {
      unregister_live_fh(fi_copy.fh);
#ifdef FUSE_CAP_PASSTHROUGH
      if (g_passthrough_active.load(std::memory_order_relaxed)) {
        g_passthrough_tracker.on_release(fi_copy.fh, close_fuse_backing_by_fd,
                                         /*allow_pool=*/false);
        fuse_ll_fs->disable_write_passthrough(backend_ino, fh);
      }
#endif
      fuse_ll_fs->release(backend_ino, fh);
      fuse_ll_fs->forget(backend_ino, 1);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_tmpfile));
}
#endif

static void ossfs2_open(fuse_req_t req, fuse_ino_t ino,
                        struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kOpen);
  record_fuse_req_transport(req);
  LOG_DEBUG("OPEN. pid: `, ino: ` flags: `", get_pid(req), ino, fi->flags);
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }
  if ((((fi->flags & O_ACCMODE) != O_RDONLY) || (fi->flags & O_TRUNC)) &&
      active_data_write_disabled()) {
    fuse_cb_guard.set_outcome(ino, 0, ENOSPC);
    fuse_reply_err(req, ENOSPC);
    return;
  }

  if (__builtin_expect(OssFileSystem::has_fuse_metadata_filters(), 0)) {
    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    auto dec = OssFileSystem::run_fuse_open_filters(
        ino, fi->flags, fctx ? fctx->uid : 0, fctx ? fctx->gid : 0);
    if (dec.action == OssFileSystem::FuseFilterAction::kDeny) {
      int err = dec.err > 0 ? dec.err : EACCES;
      fuse_cb_guard.set_outcome(ino, 0, err);
      fuse_reply_err(req, err);
      return;
    }
  }
  // P33-16: Sample symlink split-epoch BEFORE async worker dispatch and path
  // locking so file->symlink replacements during queueing/lock wait cannot slip
  // past the fence.
  const bool open_is_writable =
      ((fi->flags & O_ACCMODE) != O_RDONLY) || ((fi->flags & O_TRUNC) != 0);
  const uint64_t entry_node_sym_epoch =
      open_is_writable ? fuse_ll_fs->snapshot_symlink_node_epoch(ino) : 0;
  const uint64_t entry_global_sym_epoch =
      open_is_writable ? fuse_ll_fs->snapshot_symlink_global_epoch() : 0;
  auto run_open = [req, ino, fi_val = *fi, entry_node_sym_epoch,
                   entry_global_sym_epoch]() mutable {
    // P34-4: Pass TrackedFuseOp::kOpen (not default kUnknown) so open metrics
    // and AccessLog OPEN entries are never dropped!
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kOpen);
    DECLARE_METRIC_LATENCY(open, MetricsType::kFsMetrics);
    struct fuse_file_info *fi = &fi_val;
    int open_flags = fi->flags;
    if (fuse_options.ignore_open_flags) {
      if (fuse_options.writeback_cache) {
        open_flags &= ~O_DIRECT;
      }
      if ((open_flags & O_APPEND) && fuse_options.passthrough_write) {
        open_flags &= ~O_APPEND;
      }
    }
#ifdef FUSE_CAP_PASSTHROUGH
    const bool pt_active =
        g_passthrough_active.load(std::memory_order_relaxed);
    const bool is_ro_passthrough_eligible =
        ((open_flags & O_ACCMODE) == O_RDONLY) &&
        !(open_flags & (O_TRUNC | O_CREAT | O_APPEND));
    // Linux 6.9+/7.x forbids mixing any non-passthrough open (cached or
    // direct_io) on an inode that currently holds an active FOPEN_PASSTHROUGH
    // backing, returning -EIO. For writable/mutating opens, atomically reserve
    // the inode BEFORE calling fuse_ll_fs->open() so no concurrent RO open can
    // attach passthrough in the TOCTOU gap before O_TRUNC or fh registration.
    bool mutating_pt_reserved = false;
    DEFER({
      if (mutating_pt_reserved) {
        g_passthrough_tracker.release_mutating_open_reservation(ino);
      }
    });
    auto close_backing_pre_reply = [req](int32_t bid) {
      if (bid > 0) {
        fuse_passthrough_close(req, bid);
      }
    };
    if (pt_active && !is_ro_passthrough_eligible) {
      if (!g_passthrough_tracker.try_reserve_mutating_open(
              ino, close_backing_pre_reply)) {
        if (!g_passthrough_tracker.wait_for_passthrough_drain(ino, 50) ||
            !g_passthrough_tracker.try_reserve_mutating_open(
                ino, close_backing_pre_reply)) {
          g_passthrough_tracker.record_conflict_ebusy(ino);
          LOG_WARN(
              "FUSE_PASSTHROUGH conflict: rejecting writable open (flags=`) on "
              "ino=` with EBUSY while passthrough handle(s) remain active",
              open_flags, ino);
          cb_guard.set_outcome(ino, 0, EBUSY);
          fuse_reply_err(req, EBUSY);
          return;
        }
      }
      mutating_pt_reserved = true;
    }
#endif
    bool keep_page_cache = false;
    void *fh = nullptr;
    int r = fuse_ll_fs->open_with_symlink_epoch(
        ino, open_flags, &fh, &keep_page_cache, entry_node_sym_epoch,
        entry_global_sym_epoch);
    if (fuse_options.direct_io) {
      fi->direct_io = 1;
      fi->keep_cache = 0;
      if (fuse_options.parallel_direct_writes) {
        fi->parallel_direct_writes = 1;
      }
    } else {
      fi->keep_cache = ((open_flags & O_TRUNC) == 0 && keep_page_cache) ? 1 : 0;
    }

    // P64 (G63-P0-20): Never set fi->noflush = 1 on O_RDONLY|O_TRUNC opens!
    if ((open_flags & O_ACCMODE) == O_RDONLY && (open_flags & O_TRUNC) == 0) {
      fi->noflush = 1;
    }

    if (r == 0) {
      fi->fh = reinterpret_cast<uint64_t>(fh);
      register_live_fh(fi->fh, ino, open_flags);
#ifdef FUSE_CAP_PASSTHROUGH
      auto close_backing = [req](int32_t bid) {
        if (bid > 0) {
          fuse_passthrough_close(req, bid);
        }
      };
      bool attached_write_pt = false;
      if (pt_active) {
        auto reject_pt_conflict = [&]() {
          g_passthrough_tracker.record_conflict_ebusy(ino);
          LOG_WARN(
              "FUSE_PASSTHROUGH conflict: rejecting open (flags=`) on ino=` "
              "with EBUSY while incompatible passthrough handle(s) remain active",
              open_flags, ino);
          unregister_live_fh(fi->fh);
          if (attached_write_pt) {
            fuse_ll_fs->disable_write_passthrough(ino, fh);
          }
          fuse_ll_fs->release(ino, fh);
          cb_guard.set_outcome(ino, 0, EBUSY);
          fuse_reply_err(req, EBUSY);
        };
        auto register_non_pt_or_reject = [&]() -> bool {
          if (g_passthrough_tracker.try_register_non_passthrough(
                  ino, fi->fh, close_backing)) {
            return true;
          }
          if (g_passthrough_tracker.wait_for_passthrough_drain(ino, 50) &&
              g_passthrough_tracker.try_register_non_passthrough(
                  ino, fi->fh, close_backing)) {
            return true;
          }
          reject_pt_conflict();
          return false;
        };

        if (is_ro_passthrough_eligible &&
            !g_passthrough_tracker.is_disabled() &&
            !g_passthrough_tracker.is_in_conflict_cooldown(ino)) {
          int backing_fd = -1;
          std::string content_version;
          if (fuse_ll_fs->try_open_passthrough_backing_fd(
                  ino, fh, &backing_fd, &content_version) == 0 &&
              backing_fd >= 0) {
            int32_t backing_id = 0;
            bool pt_conflict = false;
            auto open_backing = [req, backing_fd](int32_t *bid_out,
                                                  int *err_out) -> bool {
              errno = 0;
              int bid = fuse_passthrough_open(req, backing_fd);
              if (bid > 0) {
                *bid_out = static_cast<int32_t>(bid);
                return true;
              }
              *err_out = errno;
              return false;
            };
            bool attached = g_passthrough_tracker.try_attach(
                ino, fi->fh, content_version, open_backing, close_backing,
                &backing_id, /*is_write_pt=*/false, &pt_conflict);
            if (!attached && pt_conflict &&
                g_passthrough_tracker.wait_for_passthrough_drain(ino, 50)) {
              attached = g_passthrough_tracker.try_attach(
                  ino, fi->fh, content_version, open_backing, close_backing,
                  &backing_id, /*is_write_pt=*/false, &pt_conflict);
            }
            ::close(backing_fd);
            if (attached && backing_id > 0) {
              // FOPEN_PASSTHROUGH is set by libfuse when fi->backing_id > 0;
              // FOPEN_DIRECT_IO and FOPEN_KEEP_CACHE must be cleared per Linux
              // 6.9+ kernel passthrough rules.
              fi->backing_id = backing_id;
              fi->direct_io = 0;
              fi->parallel_direct_writes = 0;
              fi->keep_cache = 0;
              LOG_INFO(
                  "FUSE_PASSTHROUGH attached: ino=` backing_id=` version=`",
                  ino, backing_id, content_version);
            } else if (pt_conflict) {
              reject_pt_conflict();
              return;
            } else {
              if (g_passthrough_tracker.is_disabled()) {
                LOG_WARN(
                    "FUSE_PASSTHROUGH backing open rejected by kernel; falling "
                    "back to SPLICE_WRITE zero-copy read path for this mount");
              }
              if (!register_non_pt_or_reject()) return;
            }
          } else {
            if (backing_fd >= 0) ::close(backing_fd);
            // Even if the local cache file was evicted while an earlier RO
            // passthrough fd is still open, reuse the live kernel backing_id
            // ONLY when the current object version matches (never bypass
            // version checking with an empty wildcard) (H12).
            int32_t reused_bid = 0;
            if (!content_version.empty() &&
                g_passthrough_tracker.try_reuse_active_ro(
                    ino, fi->fh, content_version, &reused_bid) &&
                reused_bid > 0) {
              fi->backing_id = reused_bid;
              fi->direct_io = 0;
              fi->parallel_direct_writes = 0;
              fi->keep_cache = 0;
              LOG_INFO(
                  "FUSE_PASSTHROUGH reused active RO backing after cache miss: "
                  "ino=` backing_id=` version=`",
                  ino, reused_bid, content_version);
            } else if (!register_non_pt_or_reject()) {
              return;
            }
          }
        } else {
          if (!is_ro_passthrough_eligible && fuse_options.passthrough_write &&
              !g_passthrough_tracker.is_disabled() &&
              !g_passthrough_tracker.is_write_pt_frozen() &&
              !(open_flags & O_APPEND)) {
            int backing_fd = -1;
            std::string pt_ver;
            if (fuse_ll_fs->try_open_write_passthrough_backing_fd(
                    ino, fh, open_flags, &backing_fd, &pt_ver) == 0 &&
                backing_fd >= 0) {
              int32_t backing_id = 0;
              bool pt_conflict = false;
              auto open_backing = [req, backing_fd](int32_t *bid_out,
                                                    int *err_out) -> bool {
                errno = 0;
                int bid = fuse_passthrough_open(req, backing_fd);
                if (bid > 0) {
                  *bid_out = static_cast<int32_t>(bid);
                  return true;
                }
                *err_out = errno;
                return false;
              };
              bool attached = g_passthrough_tracker.try_attach(
                  ino, fi->fh, pt_ver, open_backing, close_backing, &backing_id,
                  /*is_write_pt=*/true, &pt_conflict);
              if (!attached && pt_conflict &&
                  g_passthrough_tracker.wait_for_passthrough_drain(ino, 50)) {
                attached = g_passthrough_tracker.try_attach(
                    ino, fi->fh, pt_ver, open_backing, close_backing,
                    &backing_id, /*is_write_pt=*/true, &pt_conflict);
              }
              ::close(backing_fd);
              if (attached && backing_id > 0) {
                fi->backing_id = backing_id;
                fi->direct_io = 0;
                fi->parallel_direct_writes = 0;
                fi->keep_cache = 0;
                attached_write_pt = true;
                LOG_INFO("FUSE_PASSTHROUGH write attached: ino=` backing_id=`",
                         ino, backing_id);
              } else {
                fuse_ll_fs->disable_write_passthrough(ino, fh);
                if (pt_conflict) {
                  reject_pt_conflict();
                  return;
                }
              }
            } else if (backing_fd >= 0) {
              ::close(backing_fd);
            }
          }
          if (!attached_write_pt) {
            if (!register_non_pt_or_reject()) return;
            if (!is_ro_passthrough_eligible) {
              g_passthrough_tracker.invalidate_inode(ino, close_backing);
            }
          }
        }
      }
#endif
      if (fuse_reply_open(req, fi) != 0) {
        cb_guard.set_outcome(ino, 0, EINTR);
        // P29 (NEW-P0-6): Release FH and backing_id on ANY non-zero reply
        // failure (not only -ENOENT), and never call maybe_notify_store_on_open.
        LOG_INFO("open reply failed/interrupted, releasing fh for ino: `", ino);
        unregister_live_fh(fi->fh);
#ifdef FUSE_CAP_PASSTHROUGH
        if (pt_active) {
          g_passthrough_tracker.on_release(fi->fh, close_fuse_backing_by_fd,
                                           /*allow_pool=*/false);
          if (attached_write_pt) {
            fuse_ll_fs->disable_write_passthrough(ino, fh);
          }
        }
#endif
        fuse_ll_fs->release(ino, fh);
      } else {
        cb_guard.set_outcome(ino, 0, 0);
        // M2: Only inject notify_store into kernel page cache when the handle
        // is neither FUSE_PASSTHROUGH nor direct_io.
        const bool has_backing =
#ifdef FUSE_CAP_PASSTHROUGH
            (fi->backing_id > 0);
#else
            false;
#endif
        if (!has_backing && fi->direct_io == 0) {
          fuse_ll_fs->maybe_notify_store_on_open(ino, open_flags);
        }
      }
    } else {
      cb_guard.set_outcome(ino, 0, -r);
      fuse_reply_err(req, -r);
    }
  };
  // P42-4: Route ossfs2_open() through dispatch_meta_op(kMetaReadIops) so
  // both Meta QoS and FUSE_IO_URING metadata offload apply consistently.
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_open), static_cast<uint64_t>(ino));
}

static void ossfs2_read(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off,
                        struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kRead);
  record_fuse_req_transport(req);
  auto time_before_req = std::chrono::steady_clock::now();
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = resolve_fuse_fh(raw_fh, &dead_fh);
  if (dead_fh) {
    fuse_cb_guard.set_outcome(ino, 0, ESTALE);
    fuse_reply_err(req, ESTALE);
    REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  int backing_fd = -1;
  off_t backing_off = 0;
  ssize_t splice_len = fuse_ll_fs->try_get_read_cache_fd(
      ino, fh, size, off, &backing_fd, &backing_off);
  if (splice_len >= 0 && backing_fd >= 0) {
    auto finish_cache_hit = [req, ino, backing_fd, backing_off, splice_len,
                             time_before_req]() {
      ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kRead);
      constexpr ssize_t kMinSpliceWriteBytes = 16 * 1024;
      if (splice_len == 0) {
        ::close(backing_fd);
        cb_guard.set_outcome(ino, 0, 0);
        fuse_reply_buf(req, nullptr, 0);
        REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                     time_before_req, 0);
        return;
      }
#ifdef FUSE_CAP_OVER_IO_URING
      char *uring_payload = nullptr;
      size_t uring_payload_sz = 0;
      if (fuse_req_get_payload(req, &uring_payload, &uring_payload_sz,
                               nullptr) == 0 &&
          uring_payload != nullptr &&
          uring_payload_sz >= static_cast<size_t>(splice_len)) {
        size_t total_read = 0;
        ssize_t got = 0;
        while (total_read < static_cast<size_t>(splice_len)) {
          got = ::pread(backing_fd, uring_payload + total_read,
                        static_cast<size_t>(splice_len) - total_read,
                        backing_off + static_cast<off_t>(total_read));
          if (got < 0) {
            if (errno == EINTR) continue;
            break;
          }
          if (got == 0) break;
          total_read += static_cast<size_t>(got);
        }
        ::close(backing_fd);
        if (got >= 0) {
          cb_guard.set_outcome(ino, total_read, 0);
          fuse_reply_buf(req, uring_payload, total_read);
          REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                       time_before_req, total_read);
          return;
        }
        cb_guard.set_outcome(ino, 0, EIO);
        fuse_reply_err(req, EIO);
        REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics, time_before_req);
        return;
      }
#endif
      if (splice_len < kMinSpliceWriteBytes) {
        char small_buf[kMinSpliceWriteBytes];
        ssize_t got = ::pread(backing_fd, small_buf,
                              static_cast<size_t>(splice_len), backing_off);
        ::close(backing_fd);
        if (got >= 0) {
          cb_guard.set_outcome(ino, static_cast<uint64_t>(got), 0);
          fuse_reply_buf(req, small_buf, static_cast<size_t>(got));
          REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                       time_before_req, got);
          return;
        }
        cb_guard.set_outcome(ino, 0, EIO);
        fuse_reply_err(req, EIO);
        REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics, time_before_req);
        return;
      }
      struct fuse_bufvec bufv =
          FUSE_BUFVEC_INIT(static_cast<size_t>(splice_len));
      bufv.buf[0].flags =
          static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
      bufv.buf[0].fd = backing_fd;
      bufv.buf[0].pos = backing_off;
      cb_guard.set_outcome(ino, static_cast<uint64_t>(splice_len), 0);
      fuse_reply_data(req, &bufv, FUSE_BUF_SPLICE_MOVE);
      ::close(backing_fd);
      REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                   time_before_req, splice_len);
    };

    // P42-4: Lock-free QoS fast-path check; if rate-limited, offload cache-hit
    // reply onto MountpointQosWorker via dispatch_data_op() so fuse-ring-*
    // threads never block synchronously!
    if (!OssFileSystem::MountpointQosController::global().try_acquire_dual_fast(
            OssFileSystem::MountpointQosController::Dim::kReadIops, 1,
            OssFileSystem::MountpointQosController::Dim::kReadBw, size)) {
      // RAII FD owner guarantees backing_fd is closed even if QoS worker drops
      // the continuation under OOM/shutdown.
      auto fd_holder = std::shared_ptr<int>(
          new int(backing_fd), [](int *p) {
            if (p) {
              if (*p >= 0) ::close(*p);
              delete p;
            }
          });
      dispatch_data_op(
          req, fuse_cb_guard,
          OssFileSystem::MountpointQosController::Dim::kReadIops,
          OssFileSystem::MountpointQosController::Dim::kReadBw, size,
          [req, ino, fd_holder, backing_off, splice_len, time_before_req]() {
            int bfd = *fd_holder;
            *fd_holder = -1;
            if (bfd < 0) {
              fuse_reply_err(req, EIO);
              return;
            }
            ScopedFuseCallbackGuard cb_guard(
                OssFileSystem::TrackedFuseOp::kRead);
            constexpr ssize_t kMinSpliceWriteBytes = 16 * 1024;
            if (splice_len == 0) {
              ::close(bfd);
              cb_guard.set_outcome(ino, 0, 0);
              fuse_reply_buf(req, nullptr, 0);
              REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                           time_before_req, 0);
              return;
            }
            if (splice_len < kMinSpliceWriteBytes) {
              char small_buf[kMinSpliceWriteBytes];
              ssize_t got = ::pread(bfd, small_buf,
                                    static_cast<size_t>(splice_len),
                                    backing_off);
              ::close(bfd);
              if (got >= 0) {
                cb_guard.set_outcome(ino, static_cast<uint64_t>(got), 0);
                fuse_reply_buf(req, small_buf, static_cast<size_t>(got));
                REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                             time_before_req, got);
              } else {
                cb_guard.set_outcome(ino, 0, EIO);
                fuse_reply_err(req, EIO);
                REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics,
                                         time_before_req);
              }
              return;
            }
            struct fuse_bufvec bufv =
                FUSE_BUFVEC_INIT(static_cast<size_t>(splice_len));
            bufv.buf[0].flags = static_cast<enum fuse_buf_flags>(
                FUSE_BUF_IS_FD | FUSE_BUF_FD_SEEK);
            bufv.buf[0].fd = bfd;
            bufv.buf[0].pos = backing_off;
            cb_guard.set_outcome(ino, static_cast<uint64_t>(splice_len), 0);
            fuse_reply_data(req, &bufv, FUSE_BUF_SPLICE_MOVE);
            ::close(bfd);
            REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                         time_before_req, splice_len);
          },
          fi ? fi->fh : static_cast<uint64_t>(ino));
      return;
    }
    fuse_cb_guard.suppress_metrics();
    finish_cache_hit();
    return;
  }
  // Use direct writev (fuse_reply_buf) for in-memory buffers so enabling
  // FUSE_CAP_SPLICE_WRITE gives zero-copy kernel splice for FUSE_BUF_IS_FD
  // backing-cache hits above without paying per-call pipe2/vmsplice overhead
  // on ordinary RAM reads. Under FUSE_IO_URING, read_into() writes directly
  // into libfuse's pinned ring_ent->op_payload (eliminating both data_buffers_
  // allocation and memcpy in send_reply_uring()).
  auto run_read = [req, ino, fh, size, off, time_before_req]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kRead);
#ifdef FUSE_CAP_OVER_IO_URING
    char *uring_payload = nullptr;
    size_t uring_payload_sz = 0;
    if (fuse_req_get_payload(req, &uring_payload, &uring_payload_sz, nullptr) ==
            0 &&
        uring_payload != nullptr && uring_payload_sz >= size) {
      ssize_t r = fuse_ll_fs->read_into(ino, fh, uring_payload, size, off);
      cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                           r < 0 ? static_cast<int>(r) : 0);
      if (r >= 0) {
        fuse_reply_buf(req, uring_payload, static_cast<size_t>(r));
        REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                     time_before_req, r);
        return;
      }
      if (r != -ENOSYS) {
        fuse_reply_err(req, -r);
        REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics,
                                 time_before_req);
        return;
      }
    }
#endif
    auto read_cb = [req](void *buf, size_t read_sz) {
      fuse_reply_buf(req, static_cast<const char *>(buf), read_sz);
    };
    ssize_t r = fuse_ll_fs->read(ino, fh, size, off, read_cb);
    cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                         r < 0 ? static_cast<int>(r) : 0);
    if (r >= 0) {
      REPORT_ALL_METRIC_SUCCESSFUL(read, MetricsType::kIoMetrics,
                                   time_before_req, r);
    } else {
      fuse_reply_err(req, -r);
      REPORT_ALL_METRIC_FAILED(read, MetricsType::kIoMetrics, time_before_req);
    }
  };
  fuse_cb_guard.suppress_metrics();
  dispatch_data_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kReadIops,
                   OssFileSystem::MountpointQosController::Dim::kReadBw, size,
                   std::move(run_read),
                   fi ? fi->fh : static_cast<uint64_t>(ino));
}

static void ossfs2_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
                         size_t size, off_t off, struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kWrite);
  record_fuse_req_transport(req);
  auto time_before_req = std::chrono::steady_clock::now();
  if (active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = resolve_fuse_fh(raw_fh, &dead_fh);
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  const bool kill_priv = extract_write_kill_priv(fi);
  // P45-6: Copy libfuse's stack/borrowed `buf` into an owned heap buffer before
  // offloading to dispatch_data_op() (async QoS / io_uring queues) so libfuse
  // reusing or freeing `buf` after callback return never causes heap UAF.
  auto owned_buf = std::make_shared<std::string>(
      (buf != nullptr && size > 0) ? buf : "",
      (buf != nullptr && size > 0) ? size : 0);
  auto run_write = [req, ino, fh, owned_buf, off, kill_priv,
                    time_before_req]() {
    if (active_data_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kWrite);
    ssize_t r = fuse_ll_fs->write_with_kill_priv(
        ino, fh, owned_buf->data(), owned_buf->size(), off, kill_priv);
    cb_guard.set_outcome(
        ino, r >= 0 ? static_cast<uint64_t>(r) : owned_buf->size(),
        r < 0 ? static_cast<int>(r) : 0);
    if (r >= 0) {
      fuse_reply_write(req, r);
      REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                   time_before_req, r);
    } else {
      fuse_reply_err(req, -r);
      REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    }
  };
  fuse_cb_guard.suppress_metrics();
  dispatch_data_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kWriteIops,
                   OssFileSystem::MountpointQosController::Dim::kWriteBw, size,
                   std::move(run_write),
                   fi ? fi->fh : static_cast<uint64_t>(ino));
}

static void ossfs2_write_buf(fuse_req_t req, fuse_ino_t ino,
                             struct fuse_bufvec *bufv, off_t off,
                             struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kWrite);
  const size_t total_write_sz = bufv ? fuse_buf_size(bufv) : 0;
  record_fuse_req_transport(req);
  auto time_before_req = std::chrono::steady_clock::now();
  if (active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = resolve_fuse_fh(raw_fh, &dead_fh);
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }

  const bool kill_priv = extract_write_kill_priv(fi);
  // P42-4: Route in-memory ossfs2_write_buf() through non-blocking
  // dispatch_data_op() (using MountpointQosWorker + io_uring async pool) so
  // write QoS throttling never blocks fuse-ring-* or FUSE worker threads.
  const bool single_in_mem_buf =
      (bufv != nullptr && bufv->count == 1 && bufv->idx == 0 &&
       !(bufv->buf[0].flags & FUSE_BUF_IS_FD) &&
       bufv->off <= bufv->buf[0].size);
  if (single_in_mem_buf) {
    const char *ptr = static_cast<const char *>(bufv->buf[0].mem) + bufv->off;
    const size_t len = bufv->buf[0].size - bufv->off;
    const bool uring_req =
#ifdef FUSE_CAP_OVER_IO_URING
        (g_uring_async_pool.is_active() && fuse_req_is_uring(req));
#else
        false;
#endif
    auto mq = active_mount_qos_controller();
    auto &qos =
        (mq && (mq->is_dim_enabled(
                    OssFileSystem::MountpointQosController::Dim::kWriteIops) ||
                mq->is_dim_enabled(
                    OssFileSystem::MountpointQosController::Dim::kWriteBw)))
            ? *mq
            : OssFileSystem::MountpointQosController::global();
    const bool write_qos_on =
        qos.is_dim_enabled(
            OssFileSystem::MountpointQosController::Dim::kWriteIops) ||
        qos.is_dim_enabled(
            OssFileSystem::MountpointQosController::Dim::kWriteBw);
    if (uring_req) {
      // Under FUSE_IO_URING, req owns ring_ent->op_payload until fuse_reply_*.
      auto run_write = [req, ino, fh, ptr, len, off, kill_priv,
                        time_before_req]() {
        if (active_data_write_disabled()) {
          fuse_reply_err(req, ENOSPC);
          REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                   time_before_req);
          return;
        }
        ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kWrite);
        ssize_t r =
            fuse_ll_fs->write_with_kill_priv(ino, fh, ptr, len, off, kill_priv);
        cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : len,
                             r < 0 ? static_cast<int>(r) : 0);
        if (r >= 0) {
          fuse_reply_write(req, r);
          REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                       time_before_req, r);
        } else {
          fuse_reply_err(req, -r);
          REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                   time_before_req);
        }
      };
      fuse_cb_guard.suppress_metrics();
      dispatch_data_op(req, fuse_cb_guard,
                       OssFileSystem::MountpointQosController::Dim::kWriteIops,
                       OssFileSystem::MountpointQosController::Dim::kWriteBw,
                       len, std::move(run_write),
                       raw_fh ? raw_fh : static_cast<uint64_t>(ino));
      return;
    }
    if (write_qos_on &&
        !qos.try_acquire_dual_fast(
            OssFileSystem::MountpointQosController::Dim::kWriteIops, 1,
            OssFileSystem::MountpointQosController::Dim::kWriteBw, len)) {
      // Non-uring worker throttled by write QoS: copy payload into an owned
      // buffer so libfuse's stack fuse_bufvec can safely return immediately.
      auto owned_buf = std::make_shared<std::string>(ptr, len);
      auto run_write = [req, ino, fh, owned_buf, off, kill_priv,
                        time_before_req]() {
        if (active_data_write_disabled()) {
          fuse_reply_err(req, ENOSPC);
          REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                   time_before_req);
          return;
        }
        ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kWrite);
        ssize_t r = fuse_ll_fs->write_with_kill_priv(
            ino, fh, owned_buf->data(), owned_buf->size(), off, kill_priv);
        cb_guard.set_outcome(
            ino, r >= 0 ? static_cast<uint64_t>(r) : owned_buf->size(),
            r < 0 ? static_cast<int>(r) : 0);
        if (r >= 0) {
          fuse_reply_write(req, r);
          REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                       time_before_req, r);
        } else {
          fuse_reply_err(req, -r);
          REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                   time_before_req);
        }
      };
      fuse_cb_guard.suppress_metrics();
      dispatch_data_op(req, fuse_cb_guard,
                       OssFileSystem::MountpointQosController::Dim::kWriteIops,
                       OssFileSystem::MountpointQosController::Dim::kWriteBw,
                       len, std::move(run_write),
                       raw_fh ? raw_fh : static_cast<uint64_t>(ino));
      return;
    }
    // Non-uring unthrottled fast path (QoS disabled or fast-acquired above).
    auto r = fuse_ll_fs->write_with_kill_priv(ino, fh, ptr, len, off, kill_priv);
    fuse_cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : len,
                              r < 0 ? static_cast<int>(r) : 0);
    if (r >= 0) {
      fuse_reply_write(req, r);
      REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                   time_before_req, r);
    } else {
      fuse_reply_err(req, -r);
      REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    }
    return;
  }

  // P63 (G63-P0-09) + G71-P1-21: Offload multi-buf write_buf off fuse-ring-*
  // threads with full metrics/guard parity, active_data_write_disabled check,
  // and per-fh serialization affinity.
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_async_pool.is_active() && fuse_req_is_uring(req)) {
    std::string flat_copy;
    flat_copy.resize(total_write_sz);
    struct fuse_bufvec dst_bv = FUSE_BUFVEC_INIT(total_write_sz);
    dst_bv.buf[0].mem = flat_copy.data();
    ssize_t copied = fuse_buf_copy(&dst_bv, bufv, static_cast<enum fuse_buf_copy_flags>(0));
    if (copied < 0) {
      fuse_reply_err(req, static_cast<int>(-copied));
      REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
      return;
    }
    flat_copy.resize(static_cast<size_t>(copied));
    auto payload = std::make_shared<std::string>(std::move(flat_copy));
    fuse_cb_guard.suppress_metrics();
    dispatch_data_op(
        req, fuse_cb_guard,
        OssFileSystem::MountpointQosController::Dim::kWriteIops,
        OssFileSystem::MountpointQosController::Dim::kWriteBw, payload->size(),
        [req, ino, fh, payload, off, kill_priv, time_before_req]() {
          if (active_data_write_disabled()) {
            fuse_reply_err(req, ENOSPC);
            REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                     time_before_req);
            return;
          }
          ScopedFuseCallbackGuard cb_guard(
              OssFileSystem::TrackedFuseOp::kWrite);
          auto r = fuse_ll_fs->write_with_kill_priv(
              ino, fh, payload->data(), payload->size(), off, kill_priv);
          cb_guard.set_outcome(
              ino, r >= 0 ? static_cast<uint64_t>(r) : payload->size(),
              r < 0 ? static_cast<int>(r) : 0);
          if (r >= 0) {
            fuse_reply_write(req, r);
            REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                         time_before_req, r);
          } else {
            fuse_reply_err(req, -r);
            REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics,
                                     time_before_req);
          }
        },
        raw_fh ? raw_fh : static_cast<uint64_t>(ino));
    return;
  }
#endif
  auto mq_wb = active_mount_qos_controller();
  auto &wb_qos =
      (mq_wb && (mq_wb->is_dim_enabled(
                     OssFileSystem::MountpointQosController::Dim::kWriteIops) ||
                 mq_wb->is_dim_enabled(
                     OssFileSystem::MountpointQosController::Dim::kWriteBw)))
          ? *mq_wb
          : OssFileSystem::MountpointQosController::global();
  wb_qos.acquire_dual(
      OssFileSystem::MountpointQosController::Dim::kWriteIops, 1,
      OssFileSystem::MountpointQosController::Dim::kWriteBw, total_write_sz);
  if (active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
    return;
  }
  auto r = fuse_ll_fs->write_buf_with_kill_priv(ino, fh, bufv, off, kill_priv);
  fuse_cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : total_write_sz,
                            r < 0 ? static_cast<int>(r) : 0);
  if (r >= 0) {
    fuse_reply_write(req, r);
    REPORT_ALL_METRIC_SUCCESSFUL(write, MetricsType::kIoMetrics,
                                 time_before_req, r);
  } else {
    fuse_reply_err(req, -r);
    REPORT_ALL_METRIC_FAILED(write, MetricsType::kIoMetrics, time_before_req);
  }
}

static void ossfs2_flush(fuse_req_t req, fuse_ino_t ino,
                         struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kFlush);
  record_fuse_req_transport(req);
  LOG_DEBUG("FLUSH. pid: `, ino: `", get_pid(req), ino);
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }

  size_t released_locks = 0;
  if (fi && fi->lock_owner != 0) {
    released_locks = OssFileSystem::PosixLockManager::global().release_owner(
        ino, fi->lock_owner);
  }

  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = (raw_fh != 0) ? resolve_fuse_fh(raw_fh, &dead_fh) : nullptr;
  if (released_locks > 0 && fi && fi->lock_owner != 0 && fuse_ll_fs &&
      !dead_fh) {
    // P63 (G63-P0-07): Release remote HDFS byte-range locks on FUSE_FLUSH!
    struct flock ul {};
    ul.l_type = F_UNLCK;
    ul.l_whence = SEEK_SET;
    ul.l_start = 0;
    ul.l_len = 0;
    (void)fuse_ll_fs->setlk(ino, fh, &ul, /*sleep=*/false, fi->lock_owner);
  }

  if (fuse_options.ignore_flush) {
    DECLARE_METRIC_LATENCY(flush, MetricsType::kFsMetrics);
    fuse_reply_err(req, 0);
    return;
  }

  if (dead_fh || fh == nullptr) {
    fuse_reply_err(req, 0);
    return;
  }
  auto run_flush = [req, ino, fh]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kFlush);
    DECLARE_METRIC_LATENCY(flush, MetricsType::kFsMetrics);
    int r = fuse_ll_fs->flush(ino, fh);
    // P29 (NEW-P0-1): NEVER pass ENOSYS back to kernel FUSE on flush; Linux
    // fs/fuse/file.c permanently sets fc->no_flush = 1 on a single ENOSYS.
    if (r < 0) {
      int err = (-r == ENOSYS) ? EIO : -r;
      cb_guard.set_outcome(ino, 0, -err);
      fuse_reply_err(req, err);
    } else {
      cb_guard.set_outcome(ino, 0, 0);
      fuse_reply_err(req, 0);
    }
  };
  fuse_cb_guard.suppress_metrics();
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_async_pool.is_active() && fuse_req_is_uring(req)) {
    const uint64_t flush_aff = fi ? fi->fh : static_cast<uint64_t>(ino);
    if (submit_uring_with_slot(g_uring_async_pool, fuse_cb_guard,
                               std::move(run_flush), req, flush_aff)) {
      return;
    }
  }
#endif
  run_flush();
}

static void ossfs2_release(fuse_req_t req, fuse_ino_t ino,
                           struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kRelease);
  record_fuse_req_transport(req);
  LOG_DEBUG("RELEASE. pid: `, ino: `", get_pid(req), ino);
  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kGuardActive ||
        phase == OssFileSystem::PreMountGuardFs::Phase::kFreezing) {
      fuse_reply_err(req, 0);
      return;
    }
    uint64_t bid = 0;
    if (pmg->translate_in_nodeid(ino, &bid) == 0) {
      ino = static_cast<fuse_ino_t>(bid);
    }
  }

  const uint64_t fh_id = fi ? fi->fh : 0;
  const uint64_t flock_owner = fi ? fi->lock_owner : 0;
  auto run_release = [req, ino, fh_id, flock_owner]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kRelease);
    DECLARE_METRIC_LATENCY(release, MetricsType::kFsMetrics);
    if (flock_owner != 0) {
      OssFileSystem::PosixLockManager::global().release_flock_owner(
          ino, flock_owner);
    }

    bool dead_fh = false;
    void *real_fh = take_and_unregister_fuse_fh(fh_id, &dead_fh);
    int r = 0;
    if (!dead_fh && real_fh != nullptr) {
      r = fuse_ll_fs->release(ino, real_fh);
    }
#ifdef FUSE_CAP_PASSTHROUGH
    // P41-6: Release passthrough tracking & wake drain waiters ONLY AFTER
    // fuse_ll_fs->release() completes write-passthrough upload, and strictly
    // BEFORE fuse_reply_err(req, ...) frees `req`!
    if (g_passthrough_active.load(std::memory_order_relaxed)) {
      g_passthrough_tracker.on_release(fh_id, [req](int32_t bid) {
        if (bid > 0) {
          fuse_passthrough_close(req, bid);
        }
      });
    }
#endif
    if (r == 0) {
      fuse_reply_err(req, 0);
    } else {
      fuse_reply_err(req, -r);
    }
  };
  fuse_cb_guard.suppress_metrics();
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_async_pool.is_active() && fuse_req_is_uring(req)) {
    const uint64_t rel_aff = fh_id ? fh_id : static_cast<uint64_t>(ino);
    if (submit_uring_with_slot(g_uring_async_pool, fuse_cb_guard,
                               std::move(run_release), req, rel_aff)) {
      return;
    }
  }
#endif
  run_release();
}

static void ossfs2_fsync(fuse_req_t req, fuse_ino_t ino, int datasync,
                         struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kFsync);
  record_fuse_req_transport(req);
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }
  if (fuse_options.ignore_fsync) {
    DECLARE_METRIC_LATENCY(fsync, MetricsType::kFsMetrics);
    fuse_reply_err(req, 0);
    return;
  }

  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = (raw_fh != 0) ? resolve_fuse_fh(raw_fh, &dead_fh) : nullptr;
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  if (fh == nullptr) {
    fuse_reply_err(req, 0);
    return;
  }
  auto run_fsync = [req, ino, fh, datasync]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kFsync);
    DECLARE_METRIC_LATENCY(fsync, MetricsType::kFsMetrics);
    int r = fuse_ll_fs->fsync(ino, fh, datasync);
    // P29 (NEW-P0-1): NEVER pass ENOSYS back to kernel FUSE on fsync; Linux
    // fs/fuse/file.c permanently sets fc->no_fsync = 1 on a single ENOSYS.
    if (r == 0) {
      cb_guard.set_outcome(ino, 0, 0);
      fuse_reply_err(req, 0);
    } else {
      int err = (-r == ENOSYS) ? EIO : -r;
      cb_guard.set_outcome(ino, 0, -err);
      fuse_reply_err(req, err);
    }
  };
  fuse_cb_guard.suppress_metrics();
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_async_pool.is_active() && fuse_req_is_uring(req)) {
    const uint64_t fsync_aff = fi ? fi->fh : static_cast<uint64_t>(ino);
    if (submit_uring_with_slot(g_uring_async_pool, fuse_cb_guard,
                               std::move(run_fsync), req, fsync_aff)) {
      return;
    }
  }
#endif
  run_fsync();
}

static void ossfs2_opendir(fuse_req_t req, fuse_ino_t ino,
                           struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("OPENDIR. pid: `, ino: `", get_pid(req), ino);

  if (auto *pmg = active_premount_guard()) {
    // P61 (N-P0-20): Allow read-only OPENDIR/READDIR during kFreezing.
    if (pmg->is_placeholder_readable_phase()) {
      int pr = pmg->opendir_placeholder(ino);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      fi->fh = OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag |
               static_cast<uint64_t>(ino);
      fuse_reply_open(req, fi);
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    ino = static_cast<fuse_ino_t>(bid);
  }

  DECLARE_METRIC_LATENCY(opendir, MetricsType::kFsMetrics);
  int r = fuse_ll_fs->opendir(ino, fi);
  if (r != 0) {
    fuse_reply_err(req, -r);
    return;
  }

  register_live_dir_fh(fi->fh, ino);
  if (fuse_reply_open(req, fi) != 0) {
    // P29 (NEW-P0-6): Release dir handle on ANY non-zero reply failure (e.g.
    // -ENOENT interrupt or -EIO), since the kernel will never send releasedir.
    LOG_INFO("opendir reply failed/interrupted, releasing dir handle for ino: `", ino);
    unregister_live_dir_fh(fi->fh);
    fuse_ll_fs->releasedir(ino, reinterpret_cast<void *>(fi->fh));
  }
}

static void ossfs2_do_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
                              off_t off, bool plus, struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kReaddir);
  LOG_DEBUG("READDIR. pid: `, ino: `, size: `, off: `, plus: `", get_pid(req),
            ino, size, off, plus);

  const uint64_t dir_fh = (fi && fi->fh) ? fi->fh : 0;
  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  fuse_ino_t backend_ino = ino;
  if (__builtin_expect(pmg != nullptr, 0)) {
    // P65 (G63-P0-26): Allow read-only placeholder READDIR during kFreezing.
    if (pmg->is_placeholder_readable_phase()) {
      struct stat self_st {};
      int pr = pmg->getattr_placeholder(ino, &self_st);
      if (pr < 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      struct stat parent_st {};
      const uint64_t parent_ino = pmg->parent_placeholder_ino(ino);
      if (pmg->getattr_placeholder(parent_ino, &parent_st) != 0) {
        parent_st = self_st;
        parent_st.st_ino = parent_ino;
      }
      auto children = pmg->list_children(ino);
      thread_local std::vector<char> tl_guard_buf;
      if (tl_guard_buf.size() < size) {
        tl_guard_buf.resize(size);
      }
      struct readdir_ctx rc;
      rc.req = req;
      rc.buf = tl_guard_buf.data();
      rc.size = size;
      rc.pos = 0;
      rc.plus = plus;
      rc.pmg = nullptr;
      const uint64_t start_idx =
          (off > 0) ? static_cast<uint64_t>(off) : 0ULL;
      bool full = false;
      if (start_idx == 0) {
        if (dirent_filler(&rc, ino, ".", &self_st, 1) < 0) full = true;
      }
      if (!full && start_idx <= 1) {
        if (dirent_filler(&rc, parent_ino, "..", &parent_st, 2) < 0) {
          full = true;
        }
      }
      for (size_t i = 0; !full && i < children.size(); ++i) {
        const uint64_t entry_idx = 2ULL + i;
        if (entry_idx < start_idx) continue;
        struct stat cst {};
        if (pmg->getattr_placeholder(children[i].wire_nodeid, &cst) != 0) {
          continue;
        }
        if (dirent_filler(&rc, children[i].wire_nodeid,
                          children[i].name.c_str(), &cst,
                          static_cast<off_t>(entry_idx + 1)) < 0) {
          break;
        }
      }
      fuse_reply_buf(req, rc.buf, rc.pos);
      return;
    }
    if ((dir_fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
      fuse_reply_err(req, ESTALE);
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    backend_ino = static_cast<fuse_ino_t>(bid);
  } else if ((dir_fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) !=
             0) {
    fuse_reply_err(req, ESTALE);
    return;
  }

  auto run_readdir = [req, backend_ino, pmg, size, off, plus, dir_fh]() {
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kReaddir);
    DECLARE_METRIC_LATENCY(readdir, MetricsType::kFsMetrics);
    void *d = nullptr;
    bool pinned_dir_fh = false;
    if (dir_fh != 0) {
      bool dead_dir = false;
      d = pin_fuse_dir_fh(dir_fh, &dead_dir);
      if (dead_dir || d == nullptr) {
        cb_guard.set_outcome(backend_ino, 0, -EBADF);
        fuse_reply_err(req, EBADF);
        return;
      }
      pinned_dir_fh = true;
    } else if (!g_negotiated_no_opendir.load(std::memory_order_acquire)) {
      // P49 (P0-A01): Never silently degrade dir_fh==0 to stateless readdir
      // unless FUSE_CAP_NO_OPENDIR_SUPPORT was actually negotiated!
      cb_guard.set_outcome(backend_ino, 0, -EBADF);
      fuse_reply_err(req, EBADF);
      return;
    }
    DEFER({
      if (pinned_dir_fh) unpin_fuse_dir_fh(dir_fh);
    });

    // Reuse per-worker scratch buffer across READDIR/READDIRPLUS calls to avoid
    // repeated heap allocations for 32-64 KiB kernel readdir buffers.
    thread_local std::vector<char> tl_readdir_buf;
    if (tl_readdir_buf.size() < size) {
      tl_readdir_buf.resize(size);
    }
    struct readdir_ctx rc;
    rc.req = req;
    rc.buf = tl_readdir_buf.data();
    rc.size = size;
    rc.pos = 0;
    rc.plus = plus;
    rc.pmg = pmg;
    // P37-10: Pre-reserve plus_nodeids before readdir() and guard rollback via
    // RAII DEFER so mid-buffer std::bad_alloc can NEVER leak lookup_cnt!
    if (plus) {
      rc.plus_nodeids.reserve(size / 96U + 16U);
    }
    bool reply_committed = false;
    DEFER({
      if (plus && !reply_committed && !rc.plus_nodeids.empty() && fuse_ll_fs) {
        for (uint64_t child_id : rc.plus_nodeids) {
          fuse_ll_fs->forget(child_id, 1);
        }
      }
    });

    struct interrupted_ctx ic;
    ic.req = req;

    int r = fuse_ll_fs->readdir(backend_ino, off, d, dirent_filler, &rc,
                                is_interrupted, plus, &ic);
    cb_guard.set_outcome(backend_ino, rc.pos, (r == -ENOSPC) ? 0 : r);
    if (r == 0 || r == -ENOSPC) {
      int rr = fuse_reply_buf(req, rc.buf, rc.pos);
      if (rr == 0) {
        reply_committed = true;
      }
    } else {
      fuse_reply_err(req, -r);
    }
    if (tl_readdir_buf.capacity() > 1024U * 1024U) {
      std::vector<char>().swap(tl_readdir_buf);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kReaddirIops,
                   std::move(run_readdir));
}

static void ossfs2_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
                           off_t off, struct fuse_file_info *fi) {
  record_fuse_req_transport(req);
  ossfs2_do_readdir(req, ino, size, off, false, fi);
}

static void ossfs2_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size,
                               off_t off, struct fuse_file_info *fi) {
  record_fuse_req_transport(req);
  ossfs2_do_readdir(req, ino, size, off, true, fi);
}

static void ossfs2_releasedir(fuse_req_t req, fuse_ino_t ino,
                              struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("RELEASEDIR. pid: `, ino: `", get_pid(req), ino);
  if (!fi || fi->fh == 0 ||
      (fi->fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
    fuse_reply_err(req, 0);
    return;
  }
  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == OssFileSystem::PreMountGuardFs::Phase::kGuardActive ||
        phase == OssFileSystem::PreMountGuardFs::Phase::kFreezing) {
      fuse_reply_err(req, 0);
      return;
    }
    uint64_t bid = 0;
    if (pmg->translate_in_nodeid(ino, &bid) == 0) {
      ino = static_cast<fuse_ino_t>(bid);
    }
  }
  bool dead_dir = false;
  void *d = take_and_unregister_fuse_dir_fh(fi->fh, &dead_dir);
  if (dead_dir || d == nullptr) {
    fuse_reply_err(req, 0);
    return;
  }
  int r = fuse_ll_fs->releasedir(ino, d);
  fuse_reply_err(req, -r);
}

static void ossfs2_statfs(fuse_req_t req, fuse_ino_t ino) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kStatfs);
  DECLARE_METRIC_LATENCY(statfs, MetricsType::kFsMetrics);
  struct statvfs stbuf;
  memset(&stbuf, 0, sizeof(stbuf));

  if (auto *pmg = active_premount_guard()) {
    if (pmg->is_placeholder_readable_phase()) {
      int pr = pmg->statfs_placeholder(&stbuf);
      if (pr == 0) {
        fuse_reply_statfs(req, &stbuf);
      } else {
        fuse_reply_err(req, -pr);
      }
      return;
    }
  }

  int r = 0;

  if (0 == (r = fuse_ll_fs->statfs(&stbuf))) {
    fuse_reply_statfs(req, &stbuf);
  } else {
    fuse_reply_err(req, -r);
  }
}

static void ossfs2_access(fuse_req_t req, fuse_ino_t ino, int mask) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  DECLARE_METRIC_LATENCY(access, MetricsType::kFsMetrics);
  if (auto *pmg = active_premount_guard()) {
    if (pmg->is_placeholder_readable_phase()) {
      struct stat st {};
      int pr = pmg->getattr_placeholder(ino, &st);
      fuse_reply_err(req, pr < 0 ? -pr : 0);
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    ino = static_cast<fuse_ino_t>(bid);
  }
  const struct fuse_ctx *ctx = fuse_req_ctx(req);
  // P68 (G63-P1-13): Propagate caller PID via ScopedCallerPid so OssFs::access
  // can inspect `/proc/<pid>/status` supplementary groups accurately.
  OssFileSystem::PosixLockManager::ScopedCallerPid pid_guard(
      ctx ? ctx->pid : 0);
  int r = fuse_ll_fs->access(ino, mask, ctx->uid, ctx->gid);
  if (r < 0) {
    fuse_reply_err(req, -r);
  } else {
    fuse_reply_err(req, 0);
  }
}

static void ossfs2_flock_interrupt_cb(fuse_req_t /*req*/, void *data) {
  auto *tok = static_cast<OssFileSystem::FuseInterruptToken *>(data);
  if (tok) tok->cancel();
  OssFileSystem::PosixLockManager::global().notify_interrupt();
}

static void ossfs2_flock(fuse_req_t req, fuse_ino_t ino,
                         struct fuse_file_info *fi, int op) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("FLOCK. pid: `, ino: `, op: `", get_pid(req), ino, op);
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;

  bool dead_fh = false;
  const uint64_t raw_fh = fi ? fi->fh : 0;
  void *fh = resolve_fuse_fh(raw_fh, &dead_fh);
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  const uint64_t lock_owner = fi ? fi->lock_owner : 0;
  const pid_t caller_pid = get_pid(req);
  auto run_flock = [req, ino, fh, op, lock_owner, caller_pid]() {
    DECLARE_METRIC_LATENCY(flock, MetricsType::kFsMetrics);
    auto cancel_tok = std::make_shared<OssFileSystem::FuseInterruptToken>();
    if (fuse_req_interrupted(req)) cancel_tok->cancel();
    fuse_req_interrupt_func(req, ossfs2_flock_interrupt_cb, cancel_tok.get());
    int r = 0;
    {
      OssFileSystem::PosixLockManager::ScopedCallerPid pid_scope(caller_pid);
      OssFileSystem::FuseInterruptRegistry::ScopedCurrentToken tok_guard(
          cancel_tok);
      r = fuse_ll_fs->flock(ino, fh, op, lock_owner);
    }
    fuse_req_interrupt_func(req, nullptr, nullptr);
    fuse_reply_err(req, r < 0 ? -r : 0);
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard,
                               std::move(run_flock), req,
                               static_cast<uint64_t>(ino))) {
      return;
    }
  }
#endif
  run_flock();
}

static void ossfs2_getlk(fuse_req_t req, fuse_ino_t ino,
                         struct fuse_file_info *fi, struct flock *lock) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("GETLK. pid: `, ino: `", get_pid(req), ino);
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;
  if (!lock) {
    fuse_reply_err(req, EINVAL);
    return;
  }
  bool dead_fh = false;
  void *fh = (fi && fi->fh) ? resolve_fuse_fh(fi->fh, &dead_fh) : nullptr;
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  struct flock in_lk = *lock;
  const uint64_t owner = fi ? fi->lock_owner : 0;
  auto run_getlk = [req, ino, fh, in_lk, owner]() {
    struct flock out_lk = in_lk;
    int r = fuse_ll_fs ? fuse_ll_fs->getlk(ino, fh, &out_lk, owner) : -ENOSYS;
    if (r == -ENOSYS) {
      r = OssFileSystem::PosixLockManager::global().getlk(ino, owner, &out_lk);
    }
    if (r < 0) {
      fuse_reply_err(req, -r);
    } else {
      fuse_reply_lock(req, &out_lk);
    }
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard,
                               std::move(run_getlk), req,
                               static_cast<uint64_t>(ino))) {
      return;
    }
  }
#endif
  run_getlk();
}

static void ossfs2_setlk(fuse_req_t req, fuse_ino_t ino,
                         struct fuse_file_info *fi, struct flock *lock,
                         int sleep) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("SETLK. pid: `, ino: `, sleep: `", get_pid(req), ino, sleep);
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;
  if (!lock) {
    fuse_reply_err(req, EINVAL);
    return;
  }
  bool dead_fh = false;
  void *fh = (fi && fi->fh) ? resolve_fuse_fh(fi->fh, &dead_fh) : nullptr;
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  const uint64_t owner = fi ? fi->lock_owner : 0;
  const pid_t caller_pid = get_pid(req);
  struct flock lk_copy = *lock;
  auto run_setlk = [req, ino, fh, lk_copy, sleep, owner, caller_pid]() {
    OssFileSystem::FuseInterruptTokenPtr cancel_tok;
    if (sleep) {
      cancel_tok = std::make_shared<OssFileSystem::FuseInterruptToken>();
      if (fuse_req_interrupted(req)) cancel_tok->cancel();
      fuse_req_interrupt_func(req, ossfs2_flock_interrupt_cb, cancel_tok.get());
    }
    int r = -ENOSYS;
    {
      OssFileSystem::PosixLockManager::ScopedCallerPid pid_scope(caller_pid);
      OssFileSystem::FuseInterruptRegistry::ScopedCurrentToken scope_tok(
          cancel_tok);
      if (fuse_ll_fs) {
        r = fuse_ll_fs->setlk(ino, fh, &lk_copy, sleep != 0, owner);
      }
    }
    if (r == -ENOSYS) {
      OssFileSystem::PosixLockManager::ScopedCallerPid pid_scope(caller_pid);
      r = OssFileSystem::PosixLockManager::global().setlk(
          ino, owner, lk_copy, sleep != 0, 0ULL, cancel_tok);
    }
    if (sleep) {
      fuse_req_interrupt_func(req, nullptr, nullptr);
    }
    fuse_reply_err(req, r < 0 ? -r : 0);
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard,
                               std::move(run_setlk), req,
                               static_cast<uint64_t>(ino))) {
      return;
    }
  }
#endif
  run_setlk();
}

static void ossfs2_setxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
                            const char *value, size_t size, int flags) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("SETXATTR. pid: `, ino: `, name: `, size: `", get_pid(req), ino,
            name, size);
  if (fuse_options.readonly) {
    fuse_reply_err(req, EROFS);
    return;
  }
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;

  std::string name_str(name ? name : "");
  std::string val_str(value ? value : "", size);
  auto run_setxattr = [req, ino, name_str = std::move(name_str),
                       val_str = std::move(val_str), flags]() {
    if (fuse_options.readonly) {
      fuse_reply_err(req, EROFS);
      return;
    }
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    DECLARE_METRIC_LATENCY(setxattr, MetricsType::kFsMetrics);
    int r = fuse_ll_fs->setxattr(ino, name_str.c_str(), val_str.data(),
                                 val_str.size(), flags);
    if (r < 0) {
      fuse_reply_err(req, -r);
    } else {
      fuse_reply_err(req, 0);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_setxattr));
}

static void ossfs2_getxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
                            size_t size) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);
  LOG_DEBUG("GETXATTR. pid: `, ino: `, name: `, size: `", get_pid(req), ino,
            name, size);
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;

  std::string name_str(name ? name : "");
  auto run_getxattr = [req, ino, name_str = std::move(name_str), size]() {
    ScopedFuseCallbackGuard cb_guard;
    DECLARE_METRIC_LATENCY(getxattr, MetricsType::kFsMetrics);
    if (size > 0) {
      char stack_buf[4096];
      std::vector<char> heap_buf;
      char *dst = stack_buf;
      if (size > sizeof(stack_buf)) {
        heap_buf.resize(size);
        dst = heap_buf.data();
      }
      int r = fuse_ll_fs->getxattr(ino, name_str.c_str(), dst, size);
      cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                           r < 0 ? r : 0, name_str);
      if (r < 0) {
        if (r != -ENODATA && r != -ERANGE && r != -ENOTSUP) {
          LOG_DEBUG("GETXATTR failed. ino: `, name: `, r: `", ino, name_str, r);
        }
        fuse_reply_err(req, -r);
      } else {
        fuse_reply_buf(req, dst, static_cast<size_t>(r));
      }
    } else {
      int r = fuse_ll_fs->getxattr(ino, name_str.c_str(), nullptr, 0);
      cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                           r < 0 ? r : 0, name_str);
      if (r < 0) {
        if (r != -ENODATA && r != -ERANGE && r != -ENOTSUP) {
          LOG_DEBUG("GETXATTR size query failed. ino: `, name: `, r: `", ino,
                    name_str, r);
        }
        fuse_reply_err(req, -r);
      } else {
        fuse_reply_xattr(req, static_cast<size_t>(r));
      }
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_getxattr), static_cast<uint64_t>(ino));
}

static void ossfs2_listxattr(fuse_req_t req, fuse_ino_t ino, size_t size) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);
  LOG_DEBUG("LISTXATTR. pid: `, ino: `, size: `", get_pid(req), ino, size);
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;

  auto run_listxattr = [req, ino, size]() {
    ScopedFuseCallbackGuard cb_guard;
    DECLARE_METRIC_LATENCY(listxattr, MetricsType::kFsMetrics);
    if (size > 0) {
      char stack_buf[4096];
      std::vector<char> heap_buf;
      char *dst = stack_buf;
      if (size > sizeof(stack_buf)) {
        heap_buf.resize(size);
        dst = heap_buf.data();
      }
      int r = fuse_ll_fs->listxattr(ino, dst, size);
      cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                           r < 0 ? r : 0);
      if (r < 0) {
        if (r != -ENODATA && r != -ERANGE && r != -ENOTSUP) {
          LOG_DEBUG("LISTXATTR failed. ino: `, r: `", ino, r);
        }
        fuse_reply_err(req, -r);
      } else {
        fuse_reply_buf(req, dst, static_cast<size_t>(r));
      }
    } else {
      int r = fuse_ll_fs->listxattr(ino, nullptr, 0);
      cb_guard.set_outcome(ino, r >= 0 ? static_cast<uint64_t>(r) : 0,
                           r < 0 ? r : 0);
      if (r < 0) {
        if (r != -ENODATA && r != -ERANGE && r != -ENOTSUP) {
          LOG_DEBUG("LISTXATTR size query failed. ino: `, r: `", ino, r);
        }
        fuse_reply_err(req, -r);
      } else {
        fuse_reply_xattr(req, static_cast<size_t>(r));
      }
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaReadIops,
                   std::move(run_listxattr), static_cast<uint64_t>(ino));
}

static void ossfs2_removexattr(fuse_req_t req, fuse_ino_t ino,
                               const char *name) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("REMOVEXATTR. pid: `, ino: `, name: `", get_pid(req), ino, name);
  if (fuse_options.readonly) {
    fuse_reply_err(req, EROFS);
    return;
  }
  if (active_meta_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino, &ino)) return;

  std::string name_str(name ? name : "");
  auto run_removexattr = [req, ino, name_str = std::move(name_str)]() {
    if (fuse_options.readonly) {
      fuse_reply_err(req, EROFS);
      return;
    }
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    DECLARE_METRIC_LATENCY(removexattr, MetricsType::kFsMetrics);
    int r = fuse_ll_fs->removexattr(ino, name_str.c_str());
    if (r < 0) {
      fuse_reply_err(req, -r);
    } else {
      fuse_reply_err(req, 0);
    }
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_removexattr));
}

static void ossfs2_copy_file_range(fuse_req_t req, fuse_ino_t ino_in,
                                   off_t off_in, struct fuse_file_info *fi_in,
                                   fuse_ino_t ino_out, off_t off_out,
                                   struct fuse_file_info *fi_out, size_t len,
                                   int flags) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("COPY_FILE_RANGE. pid: `, ino_in: `, off_in: `, ino_out: `, off_out: `, len: `",
            get_pid(req), ino_in, off_in, ino_out, off_out, len);
  if (active_data_write_disabled()) {
    fuse_reply_err(req, ENOSPC);
    return;
  }
  if (!premount_translate_in_or_reply(req, ino_in, &ino_in) ||
      !premount_translate_in_or_reply(req, ino_out, &ino_out)) {
    return;
  }

  bool dead_in = false, dead_out = false;
  void *fh_in = fi_in ? resolve_fuse_fh(fi_in->fh, &dead_in) : nullptr;
  void *fh_out = fi_out ? resolve_fuse_fh(fi_out->fh, &dead_out) : nullptr;
  if (dead_in || dead_out) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  // P63 (G63-P0-09 / G63-P1-15): Clamp len to UINT32_MAX (fuse_write_out.size
  // is uint32_t) and offload off fuse-ring-* threads.
  const size_t clamped_len =
      std::min<size_t>(len, static_cast<size_t>(UINT32_MAX));
  auto run_cfr = [req, ino_in, off_in, fh_in, ino_out, off_out, fh_out,
                  clamped_len, flags]() {
    ssize_t r = fuse_ll_fs->copy_file_range(ino_in, off_in, fh_in, ino_out,
                                            off_out, fh_out, clamped_len,
                                            flags);
    if (r < 0) {
      fuse_reply_err(req, static_cast<int>(-r));
    } else {
      fuse_reply_write(req, static_cast<size_t>(r));
    }
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_async_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_async_pool, fuse_cb_guard,
                               std::move(run_cfr), req,
                               static_cast<uint64_t>(ino_out))) {
      return;
    }
  }
#endif
  run_cfr();
}

static void ossfs2_lseek(fuse_req_t req, fuse_ino_t ino, off_t off, int whence,
                         struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  LOG_DEBUG("LSEEK. pid: `, ino: `, off: `, whence: `", get_pid(req), ino, off,
            whence);
  if (!premount_translate_in_or_reply(req, ino, &ino)) {
    return;
  }

  bool dead_fh = false;
  void *fh = (fi && fi->fh) ? resolve_fuse_fh(fi->fh, &dead_fh) : nullptr;
  if (dead_fh) {
    fuse_reply_err(req, ESTALE);
    return;
  }
  auto run_lseek = [req, ino, fh, off, whence]() {
    off_t r = fuse_ll_fs->lseek(ino, fh, off, whence);
    if (r < 0) {
      fuse_reply_err(req, static_cast<int>(-r));
    } else {
      fuse_reply_lseek(req, r);
    }
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    fuse_cb_guard.suppress_metrics();
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard,
                               std::move(run_lseek), req,
                               static_cast<uint64_t>(ino))) {
      return;
    }
  }
#endif
  run_lseek();
}

static void ossfs2_link(fuse_req_t req, fuse_ino_t ino, fuse_ino_t newparent,
                        const char *newname) {
  ScopedFuseCallbackGuard fuse_cb_guard(OssFileSystem::TrackedFuseOp::kCreate);
  record_fuse_req_transport(req);
  if (active_meta_write_disabled()) {
    fuse_cb_guard.set_outcome(ino, 0, ENOSPC);
    fuse_reply_err(req, ENOSPC);
    return;
  }
  OssFileSystem::PreMountGuardFs *pmg = nullptr;
  if (!premount_translate_in_or_reply(req, ino, &ino, &pmg) ||
      !premount_translate_in_or_reply(req, newparent, &newparent)) {
    return;
  }
  LOG_DEBUG("LINK. pid: `, ino: `, newparent: `, newname: `", get_pid(req), ino,
            newparent, newname);

  std::string link_name = newname ? newname : "";
  auto run_link = [req, ino, newparent, pmg,
                   link_name = std::move(link_name)]() {
    if (active_meta_write_disabled()) {
      fuse_reply_err(req, ENOSPC);
      return;
    }
    ScopedFuseCallbackGuard cb_guard(OssFileSystem::TrackedFuseOp::kCreate);
    NativeFuseOplogGuard oplog(req, kNativeFuseOpLink, newparent);
    struct fuse_entry_param fe;
    memset(&fe, 0, sizeof(fe));
    int r = fuse_ll_fs->link(ino, newparent, link_name, &fe.ino, &fe.attr);
    const uint64_t backend_ino = fe.ino;
    oplog.record_done(r, r == 0 ? backend_ino : newparent, fe.generation);
    if (r == 0) {
      cb_guard.set_outcome(backend_ino, 0, 0);
      resolve_uid_gid_from_req(req, &fe.attr);
      premount_translate_out_entry(pmg, &fe);
      fe.attr_timeout = fuse_options.attr_timeout;
      fe.entry_timeout = fuse_options.entry_timeout;
      common_reply_entry_backend(req, &fe, backend_ino);
    } else {
      cb_guard.set_outcome(ino, 0, -r);
      fuse_reply_err(req, -r);
    }
    oplog.mark_reclaimable();
  };
  dispatch_meta_op(req, fuse_cb_guard,
                   OssFileSystem::MountpointQosController::Dim::kMetaWriteIops,
                   std::move(run_link), static_cast<uint64_t>(newparent));
}

// P47-10: Deduce exact libfuse3 ioctl `cmd` parameter type (`int` vs
// `unsigned int` across libfuse3 <3.5 vs >=3.5 / FUSE_USE_VERSION 316) so
// ossfs2_ioctl compiles cleanly under `-Wall -Werror` on every libfuse3 header.
template <typename FnPtr>
struct FuseIoctlCmdTrait;

template <typename CmdT>
struct FuseIoctlCmdTrait<void (*)(fuse_req_t, fuse_ino_t, CmdT, void *,
                                  struct fuse_file_info *, unsigned,
                                  const void *, size_t, size_t)> {
  using type = CmdT;
};

using FuseIoctlCmdT =
    typename FuseIoctlCmdTrait<decltype(fuse_lowlevel_ops::ioctl)>::type;

static void ossfs2_ioctl(fuse_req_t req, fuse_ino_t ino, FuseIoctlCmdT cmd,
                         void *arg, struct fuse_file_info *fi, unsigned flags,
                         const void *in_buf, size_t in_bufsz,
                         size_t out_bufsz) {
  (void)arg;
  (void)in_buf;
  (void)in_bufsz;
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);

  if ((flags & FUSE_IOCTL_UNRESTRICTED) != 0) {
    fuse_reply_err(req, ENOTTY);
    return;
  }

  // G71-P0-25: Reject directory ioctls unless FUSE_CAP_IOCTL_DIR was negotiated.
  if ((flags & FUSE_IOCTL_DIR) != 0 &&
      !g_ioctl_dir_negotiated.load(std::memory_order_acquire)) {
    fuse_reply_err(req, ENOTTY);
    return;
  }

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  const bool in_placeholder =
      (pmg != nullptr && pmg->is_placeholder_readable_phase());

  if (fi != nullptr && fi->fh != 0) {
    if ((flags & FUSE_IOCTL_DIR) != 0) {
      const bool is_placeholder_fh =
          (fi->fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) != 0;
      if (is_placeholder_fh) {
        if (!in_placeholder) {
          fuse_reply_err(req, ESTALE);
          return;
        }
      } else {
        bool dead_dir = false;
        (void)resolve_fuse_dir_fh(fi->fh, &dead_dir);
        if (dead_dir) {
          fuse_reply_err(req, ESTALE);
          return;
        }
      }
    } else {
      bool dead_fh = false;
      (void)resolve_fuse_fh(fi->fh, &dead_fh);
      if (dead_fh) {
        fuse_reply_err(req, ESTALE);
        return;
      }
    }
  }

  const uint32_t ucmd = static_cast<uint32_t>(cmd);

  if (pmg != nullptr) {
    if (in_placeholder) {
      struct stat st {};
      int pr = pmg->getattr_placeholder(ino, &st);
      if (pr != 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      if (ucmd == static_cast<uint32_t>(FSX_IOC_GET_DIR_STATE)) {
        if (!S_ISDIR(st.st_mode)) {
          fuse_reply_err(req, ENOTDIR);
          return;
        }
        if (out_bufsz < sizeof(struct fsx_dir_state_info)) {
          fuse_reply_err(req, EINVAL);
          return;
        }
        struct fsx_dir_state_info info {};
        info.version = FSX_DIR_STATE_ABI_VERSION;
        info.nodeid = static_cast<uint64_t>(ino);
        info.flags =
            FSX_DIR_STATE_FLAG_IS_DIR | FSX_DIR_STATE_FLAG_CACHE_VALID;
        info.generation = 1;
        info.lookup_cnt = 1;
        fuse_reply_ioctl(req, 0, &info, sizeof(info));
        return;
      }
    } else {
      uint64_t bid = 0;
      int tr = pmg->translate_in_nodeid(ino, &bid);
      if (tr != 0) {
        fuse_reply_err(req, -tr);
        return;
      }
      ino = static_cast<fuse_ino_t>(bid);
    }
  }

  if (ucmd == static_cast<uint32_t>(FSX_IOC_GET_DIR_STATE)) {
    if (out_bufsz < sizeof(struct fsx_dir_state_info)) {
      fuse_reply_err(req, EINVAL);
      return;
    }
    struct fsx_dir_state_info info {};
    if (auto *oss_fs = dynamic_cast<OssFileSystem::OssFs *>(fuse_ll_fs)) {
      int rc = oss_fs->get_dir_state(ino, &info);
      if (rc != 0) {
        fuse_reply_err(req, -rc);
        return;
      }
    } else if (fuse_ll_fs != nullptr) {
      struct stat st {};
      int rc = fuse_ll_fs->getattr(ino, &st);
      if (rc != 0) {
        fuse_reply_err(req, -rc);
        return;
      }
      if (!S_ISDIR(st.st_mode)) {
        fuse_reply_err(req, ENOTDIR);
        return;
      }
      info.version = FSX_DIR_STATE_ABI_VERSION;
      info.nodeid = static_cast<uint64_t>(ino);
      info.flags = FSX_DIR_STATE_FLAG_IS_DIR;
      info.generation = static_cast<uint64_t>(st.st_ctim.tv_sec);
    } else {
      fuse_reply_err(req, ENODEV);
      return;
    }
    if (pmg != nullptr &&
        info.nodeid > OssFileSystem::PreMountGuardFs::kRootNodeId) {
      info.nodeid = pmg->translate_out_nodeid(info.nodeid);
    }
    fuse_reply_ioctl(req, 0, &info, sizeof(info));
    return;
  }
  const bool is_getflags =
      (ucmd == static_cast<uint32_t>(FS_IOC_GETFLAGS)) ||
      (ucmd == static_cast<uint32_t>(FS_IOC32_GETFLAGS));
  const bool is_getversion =
      (ucmd == static_cast<uint32_t>(FS_IOC_GETVERSION)) ||
      (ucmd == static_cast<uint32_t>(FS_IOC32_GETVERSION));
  if (!is_getflags && !is_getversion) {
    // Reject unknown/mutating ioctls with ENOTTY (never ENOSYS, which would
    // permanently disable FUSE_IOCTL for this mount in the kernel).
    fuse_reply_err(req, ENOTTY);
    return;
  }
  if (out_bufsz < sizeof(uint32_t)) {
    fuse_reply_err(req, EINVAL);
    return;
  }
  unsigned long zero_val = 0;
  const size_t reply_sz = std::min<size_t>(out_bufsz, sizeof(zero_val));
  fuse_reply_ioctl(req, 0, &zero_val, reply_sz);
}

// P23 (P0-13): Per-callback C++ OOM trampoline so std::bad_alloc is caught
// INSIDE each libfuse callback (never unwinding through C libfuse3.so or
// leaving the kernel FUSE caller stuck in uninterruptible D-state).
template <typename Sig, Sig *Fn>
struct FuseOomTrampoline;

template <typename... Args, void (*Fn)(fuse_req_t, Args...)>
struct FuseOomTrampoline<void(fuse_req_t, Args...), Fn> {
  static void invoke(fuse_req_t req, Args... args) {
    try {
      Fn(req, args...);
    } catch (const std::bad_alloc &) {
      LOG_ERROR("FUSE callback caught std::bad_alloc; replying ENOMEM");
      if (req != nullptr) fuse_reply_err(req, ENOMEM);
    }
  }
  static void invoke_noreply(fuse_req_t req, Args... args) {
    try {
      Fn(req, args...);
    } catch (const std::bad_alloc &) {
      LOG_ERROR("FUSE forget callback caught std::bad_alloc; replying none");
      if (req != nullptr) fuse_reply_none(req);
    }
  }
};

#define FUSE_OOM_WRAP(fn) &FuseOomTrampoline<decltype(fn), &(fn)>::invoke
#define FUSE_OOM_WRAP_NOREPLY(fn) \
  &FuseOomTrampoline<decltype(fn), &(fn)>::invoke_noreply

static void ossfs2_fsyncdir(fuse_req_t req, fuse_ino_t ino, int datasync,
                            struct fuse_file_info *fi) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);
  (void)datasync;

  OssFileSystem::PreMountGuardFs *pmg = active_premount_guard();
  const uint64_t dir_fh = (fi && fi->fh) ? fi->fh : 0;
  const bool has_placeholder_tag =
      (dir_fh & OssFileSystem::PreMountGuardFs::kPlaceholderDirFhTag) != 0;
  if (__builtin_expect(pmg != nullptr, 0)) {
    if (pmg->is_placeholder_readable_phase()) {
      struct stat st {};
      int pr = pmg->getattr_placeholder(ino, &st);
      if (pr != 0) {
        fuse_reply_err(req, -pr);
        return;
      }
      fuse_reply_err(req, 0);
      return;
    }
    if (has_placeholder_tag) {
      fuse_reply_err(req, ESTALE);
      return;
    }
    uint64_t bid = 0;
    int tr = pmg->translate_in_nodeid(ino, &bid);
    if (tr != 0) {
      fuse_reply_err(req, -tr);
      return;
    }
    ino = static_cast<fuse_ino_t>(bid);
  } else if (has_placeholder_tag) {
    fuse_reply_err(req, ESTALE);
    return;
  }

  if (dir_fh != 0 && !has_placeholder_tag) {
    bool dead_dir = false;
    (void)resolve_fuse_dir_fh(dir_fh, &dead_dir);
    if (dead_dir) {
      fuse_reply_err(req, ESTALE);
      return;
    }
  }

  auto run_fsyncdir = [req]() {
    ScopedFuseCallbackGuard cb_guard;
    if (auto *oss_fs = dynamic_cast<OssFileSystem::OssFs *>(fuse_ll_fs)) {
      oss_fs->flush_parent_meta_coalescer(/*force_all=*/true);
    }
    fuse_reply_err(req, 0);
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (g_uring_meta_pool.is_active() && fuse_req_is_uring(req)) {
    if (submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard, run_fsyncdir,
                               req,
                               dir_fh ? dir_fh : static_cast<uint64_t>(ino))) {
      fuse_cb_guard.suppress_metrics();
      return;
    }
  }
#endif
  run_fsyncdir();
}

#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
static void ossfs2_syncfs(fuse_req_t req, fuse_ino_t ino) {
  ScopedFuseCallbackGuard fuse_cb_guard;
  record_fuse_req_transport(req);
  if (auto *pmg = active_premount_guard()) {
    if (pmg->is_placeholder_readable_phase()) {
      fuse_reply_err(req, 0);
      return;
    }
  }
  auto run_syncfs = [req]() {
    ScopedFuseCallbackGuard cb_guard;
    auto *oss_fs = dynamic_cast<OssFileSystem::OssFs *>(fuse_ll_fs);
    int r = oss_fs ? oss_fs->flush_all_dirty_inodes() : 0;
    fuse_reply_err(req, r < 0 ? -r : 0);
  };
#ifdef FUSE_CAP_OVER_IO_URING
  if (fuse_req_is_uring(req)) {
    if (g_uring_async_pool.is_active() &&
        submit_uring_with_slot(g_uring_async_pool, fuse_cb_guard, run_syncfs,
                               req, static_cast<uint64_t>(ino))) {
      fuse_cb_guard.suppress_metrics();
      return;
    }
    if (g_uring_meta_pool.is_active() &&
        submit_uring_with_slot(g_uring_meta_pool, fuse_cb_guard, run_syncfs,
                               req, static_cast<uint64_t>(ino))) {
      fuse_cb_guard.suppress_metrics();
      return;
    }
  }
#endif
  (void)ino;
  run_syncfs();
}
#endif

struct fuse_lowlevel_ops fuse_ll_ops = {
    .init = ossfs2_init,
    .destroy = ossfs2_destroy,
    .lookup = FUSE_OOM_WRAP(ossfs2_lookup),
    .forget = FUSE_OOM_WRAP_NOREPLY(ossfs2_forget),
    .getattr = FUSE_OOM_WRAP(ossfs2_getattr),
    .setattr = FUSE_OOM_WRAP(ossfs2_setattr),
    .readlink = FUSE_OOM_WRAP(ossfs2_readlink),
    .mknod = FUSE_OOM_WRAP(ossfs2_mknod),
    .mkdir = FUSE_OOM_WRAP(ossfs2_mkdir),
    .unlink = FUSE_OOM_WRAP(ossfs2_unlink),
    .rmdir = FUSE_OOM_WRAP(ossfs2_rmdir),
    .symlink = FUSE_OOM_WRAP(ossfs2_symlink),
    .rename = FUSE_OOM_WRAP(ossfs2_rename),
    .link = FUSE_OOM_WRAP(ossfs2_link),
    .open = FUSE_OOM_WRAP(ossfs2_open),
    .read = FUSE_OOM_WRAP(ossfs2_read),
    .write = FUSE_OOM_WRAP(ossfs2_write),
    .flush = FUSE_OOM_WRAP(ossfs2_flush),
    .release = FUSE_OOM_WRAP(ossfs2_release),
    .fsync = FUSE_OOM_WRAP(ossfs2_fsync),
    .opendir = FUSE_OOM_WRAP(ossfs2_opendir),
    .readdir = FUSE_OOM_WRAP(ossfs2_readdir),
    .releasedir = FUSE_OOM_WRAP(ossfs2_releasedir),
    .fsyncdir = FUSE_OOM_WRAP(ossfs2_fsyncdir),
    .statfs = FUSE_OOM_WRAP(ossfs2_statfs),
    .setxattr = nullptr,
    .getxattr = nullptr,
    .listxattr = nullptr,
    .removexattr = nullptr,
    .access = FUSE_OOM_WRAP(ossfs2_access),
    .create = FUSE_OOM_WRAP(ossfs2_create),
    .getlk = nullptr,
    .setlk = nullptr,
    .bmap = nullptr,
    .ioctl = FUSE_OOM_WRAP(ossfs2_ioctl),
    .poll = nullptr,
    .write_buf = FUSE_OOM_WRAP(ossfs2_write_buf),
    .retrieve_reply = nullptr,
    .forget_multi = FUSE_OOM_WRAP_NOREPLY(ossfs2_forget_multi),
    .flock = nullptr,
    .fallocate = FUSE_OOM_WRAP(ossfs2_fallocate),
    .readdirplus = FUSE_OOM_WRAP(ossfs2_readdirplus),
    .copy_file_range = nullptr,
    .lseek = FUSE_OOM_WRAP(ossfs2_lseek),
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
    .tmpfile = FUSE_OOM_WRAP(ossfs2_tmpfile),
    .statx = FUSE_OOM_WRAP(ossfs2_statx),
    .syncfs = FUSE_OOM_WRAP(ossfs2_syncfs),
#endif
};

struct fuse_lowlevel_ops *get_fuse_ll_oper() {
  return &fuse_ll_ops;
};

void enable_fuse_ll_xattr_and_lock() {
  fuse_ll_ops.setxattr = FUSE_OOM_WRAP(ossfs2_setxattr);
  fuse_ll_ops.getxattr = FUSE_OOM_WRAP(ossfs2_getxattr);
  fuse_ll_ops.listxattr = FUSE_OOM_WRAP(ossfs2_listxattr);
  fuse_ll_ops.removexattr = FUSE_OOM_WRAP(ossfs2_removexattr);
  fuse_ll_ops.flock = FUSE_OOM_WRAP(ossfs2_flock);
  fuse_ll_ops.getlk = FUSE_OOM_WRAP(ossfs2_getlk);
  fuse_ll_ops.setlk = FUSE_OOM_WRAP(ossfs2_setlk);
}

void enable_fuse_ll_cloud_drive_ops() {
  fuse_ll_ops.setxattr = FUSE_OOM_WRAP(ossfs2_setxattr);
  fuse_ll_ops.getxattr = FUSE_OOM_WRAP(ossfs2_getxattr);
  fuse_ll_ops.listxattr = FUSE_OOM_WRAP(ossfs2_listxattr);
  fuse_ll_ops.removexattr = FUSE_OOM_WRAP(ossfs2_removexattr);
  fuse_ll_ops.copy_file_range = FUSE_OOM_WRAP(ossfs2_copy_file_range);
  fuse_ll_ops.flock = FUSE_OOM_WRAP(ossfs2_flock);
  fuse_ll_ops.getlk = FUSE_OOM_WRAP(ossfs2_getlk);
  fuse_ll_ops.setlk = FUSE_OOM_WRAP(ossfs2_setlk);
}

void enable_fuse_ll_locks_only() {
  fuse_ll_ops.flock = FUSE_OOM_WRAP(ossfs2_flock);
  fuse_ll_ops.getlk = FUSE_OOM_WRAP(ossfs2_getlk);
  fuse_ll_ops.setlk = FUSE_OOM_WRAP(ossfs2_setlk);
}

void enable_fuse_ll_oss_posix_ops(bool enable_xattr, bool enable_locks) {
  if (enable_xattr) {
    fuse_ll_ops.setxattr = FUSE_OOM_WRAP(ossfs2_setxattr);
    fuse_ll_ops.getxattr = FUSE_OOM_WRAP(ossfs2_getxattr);
    fuse_ll_ops.listxattr = FUSE_OOM_WRAP(ossfs2_listxattr);
    fuse_ll_ops.removexattr = FUSE_OOM_WRAP(ossfs2_removexattr);
  }
  fuse_ll_ops.copy_file_range = FUSE_OOM_WRAP(ossfs2_copy_file_range);
  if (enable_locks) {
    fuse_ll_ops.flock = FUSE_OOM_WRAP(ossfs2_flock);
    fuse_ll_ops.getlk = FUSE_OOM_WRAP(ossfs2_getlk);
    fuse_ll_ops.setlk = FUSE_OOM_WRAP(ossfs2_setlk);
  }
}

void enable_fuse_ll_no_open() {
  fuse_ll_ops.open = nullptr;
  fuse_ll_ops.flush = nullptr;
  fuse_ll_ops.release = nullptr;
}

void enable_fuse_ll_no_opendir() {
  fuse_ll_ops.opendir = nullptr;
  fuse_ll_ops.releasedir = nullptr;
}

void disable_fuse_ll_access() {
  fuse_ll_ops.access = nullptr;
}

static void do_fuse_loop(fuse_session *se) {
  struct fuse_buf fbuf;
  memset(&fbuf, 0, sizeof(fbuf));
  while (!fuse_session_exited(se)) {
    int res;
    pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
    res = fuse_session_receive_buf(se, &fbuf);
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    if (res == -EINTR) continue;
    if (res <= 0) {
      if (res < 0) {
        fuse_session_exit(se);
      }
      break;
    }

    // P20 (P0-12): OOM boundary around FUSE request dispatch so transient
    // std::bad_alloc never terminates the entire FUSE mount daemon.
    try {
      fuse_session_process_buf(se, &fbuf);
    } catch (const std::bad_alloc &) {
      LOG_ERROR("FUSE worker caught std::bad_alloc during request processing");
    }
  }

  if (fbuf.mem) {
    free(fbuf.mem);
    fbuf.mem = nullptr;
  }
}

struct fuse_loop_context {
  sem_t finish;
  fuse_session *se = nullptr;
};

static void *fuse_do_work(void *user_data) {
  static std::atomic<size_t> g_fuse_worker_seq{0};
  size_t idx = g_fuse_worker_seq.fetch_add(1, std::memory_order_relaxed);
  OssFileSystem::NumaAffinityScheduler::instance().pin_current_thread(
      idx, "fuse_worker");
  photon::block_all_signal();
  photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);

  fuse_loop_context *ctx = (fuse_loop_context *)user_data;
  do_fuse_loop(ctx->se);

  sem_post(&ctx->finish);

  // Calling photon::fini() after the thread has been pthread_cancel()-ed may
  // cause unexpected crashes, so we don't use DEFER to handle this.
  photon::fini();
  return nullptr;
}

int fuse_session_loop_mt_with_photon(struct fuse_session *se, int threads,
                                     bool clone_fd,
                                     void *pre_init(void *),
                                     void *cleanup(void *), void *user_data) {
  struct sigaction old_sigusr2 {};
  bool installed_sigusr2 = false;
  {
    struct sigaction sa_wake {};
    sa_wake.sa_handler = fuse_handoff_wake_sig_handler;
    sigemptyset(&sa_wake.sa_mask);
    sa_wake.sa_flags = 0;  // Must NOT set SA_RESTART so sem_wait gets EINTR.
    installed_sigusr2 = (::sigaction(SIGUSR2, &sa_wake, &old_sigusr2) == 0);
  }
  {
    std::lock_guard<std::mutex> lk(g_fuse_loop_tid_mu);
    g_fuse_loop_main_tid = pthread_self();
    g_fuse_loop_active.store(true, std::memory_order_release);
  }
  g_fuse_session_fd.store(se ? fuse_session_fd(se) : -1,
                          std::memory_order_release);
  DEFER({
    g_fuse_session_fd.store(-1, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lk(g_fuse_loop_tid_mu);
      g_fuse_loop_active.store(false, std::memory_order_release);
    }
    if (installed_sigusr2) {
      ::sigaction(SIGUSR2, &old_sigusr2, nullptr);
    }
  });

  // Always prefer libfuse's fuse_session_loop_mt() (with clone_fd=0 or 1) so
  // FUSE_IO_URING reliably invokes fuse_uring_stop() on exit and installs the
  // async-pool drain guard even when --fuse_clone_fd=false (H11).
  {
    struct fuse_loop_config *cfg = fuse_loop_cfg_create();
    if (cfg != nullptr) {
      const unsigned int max_th = static_cast<unsigned int>(std::max(1, threads));
      // When FUSE_IO_URING is active, /dev/fuse workers only service rare
      // control/fallback traffic; capping idle_threads to 2-4 avoids pinning
      // dozens of idle 1 MiB fuse_buf threads (H1).
      unsigned int idle_th = max_th;
#ifdef FUSE_CAP_OVER_IO_URING
      if (fuse_options.io_uring != FuseIoUringMode::kOff &&
          OssFileSystem::is_kernel_fuse_uring_enabled()) {
        const unsigned int hw_u =
            std::max<unsigned int>(1U, std::thread::hardware_concurrency());
        idle_th = std::min<unsigned int>(max_th, std::clamp(hw_u, 2U, 4U));
      }
#endif
      fuse_loop_cfg_set_clone_fd(cfg, clone_fd ? 1 : 0);
      fuse_loop_cfg_set_max_threads(cfg, max_th);
      fuse_loop_cfg_set_idle_threads(cfg, idle_th);
      LOG_INFO(
          "fuse_session_loop_mt starting with clone_fd=`, max_threads=`, idle_threads=`",
          clone_fd ? 1 : 0, max_th, idle_th);

#ifdef FUSE_CAP_OVER_IO_URING
      g_fuse_loop_threads.store(threads, std::memory_order_relaxed);
      const bool use_uring_drain_guard =
          (fuse_options.io_uring != FuseIoUringMode::kOff &&
           fuse_options.io_uring_async_workers != 0);
      int sig_pipe[2] = {-1, -1};
      struct sigaction old_sigterm {}, old_sigint {}, old_sighup {};
      bool installed_sigterm = false;
      bool installed_sigint = false;
      bool installed_sighup = false;
      std::atomic<bool> loop_exited{false};
      std::thread drain_watcher;
      const pthread_t main_tid = pthread_self();

      if (use_uring_drain_guard &&
          ::pipe2(sig_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
        g_uring_sig_num.store(0, std::memory_order_release);
        g_uring_sig_count.store(0, std::memory_order_release);
        g_uring_sig_notified.store(false, std::memory_order_release);
        g_uring_sig_write_fd.store(sig_pipe[1], std::memory_order_release);

        // Drain g_uring_async_pool BEFORE calling fuse_session_exit(se), so
        // in_flight reaches 0 before libfuse's fuse_uring_stop() frees
        // ring->queues (which embed struct fuse_req).
        drain_watcher = std::thread([se, read_fd = sig_pipe[0], main_tid,
                                     &loop_exited]() {
          sigset_t all_sigs;
          sigfillset(&all_sigs);
          pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);

          struct pollfd pfd {};
          pfd.fd = read_fd;
          pfd.events = POLLIN;
          while (!loop_exited.load(std::memory_order_acquire)) {
            int pr = ::poll(&pfd, 1, -1);
            if (pr < 0) {
              if (errno == EINTR) continue;
              break;
            }
            if (pr > 0 && (pfd.revents & POLLIN)) {
              char buf[16];
              ssize_t n = ::read(read_fd, buf, sizeof(buf));
              bool got_signal = false;
              bool got_exit = false;
              for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == 1) got_signal = true;
                if (buf[i] == 2) got_exit = true;
              }
              if (got_signal) {
                // P29 (P0-1): Stop and drain delayed QoS callbacks BEFORE
                // stopping io_uring pools so no timerfd callback can UAF freed
                // fuse_req_t pointers after fuse_session_exit(se).
                OssFileSystem::MountpointQosController::global().stop();
                flush_fuse_qos_worker_and_drain();
                const size_t workers = g_uring_async_pool.stats().workers +
                                       g_uring_meta_pool.stats().workers;
                auto force_abort = []() {
                  return g_uring_sig_count.load(std::memory_order_acquire) >= 2;
                };
                constexpr uint64_t kDrainTimeoutMs = 10000ULL;
                bool meta_ok =
                    g_uring_meta_pool.stop_and_drain(kDrainTimeoutMs,
                                                     force_abort);
                bool async_ok =
                    meta_ok && g_uring_async_pool.stop_and_drain(
                                   kDrainTimeoutMs, force_abort);
                int wake_sig = g_uring_sig_num.load(std::memory_order_acquire);
                if (wake_sig <= 0) wake_sig = SIGTERM;
                if (!meta_ok || !async_ok) {
                  LOG_ERROR(
                      "io_uring async pool drain aborted (timeout or repeated "
                      "signal=` count=`); forcing immediate exit to avoid UAF",
                      wake_sig,
                      g_uring_sig_count.load(std::memory_order_acquire));
                  ::_exit(128 + wake_sig);
                }
                const auto final_st = g_uring_async_pool.stats();
                const auto meta_st = g_uring_meta_pool.stats();
                LOG_INFO(
                    "io_uring async pools drained before session exit: workers=` offloaded=` cancelled=` inline_fallbacks=`",
                    workers, final_st.offloaded + meta_st.offloaded,
                    final_st.cancelled_on_stop + meta_st.cancelled_on_stop,
                    final_st.inline_fallbacks + meta_st.inline_fallbacks);
                fuse_session_exit(se);
                // P63 (G63-P0-09): Mark self-sent wakeups before pthread_kill
                // so uring_drain_sig_handler never mistakes them for a 2nd SIGTERM.
                g_uring_self_wake.store(true, std::memory_order_release);
                // Wake main thread out of sem_wait(&mt.finish); retry briefly
                // if the signal raced right before sem_wait() entry.
                while (!loop_exited.load(std::memory_order_acquire)) {
                  pthread_kill(main_tid, wake_sig);
                  int wpr = ::poll(&pfd, 1, 50);
                  if (wpr > 0 && (pfd.revents & POLLIN)) {
                    ssize_t wn = ::read(read_fd, buf, sizeof(buf));
                    (void)wn;
                  }
                }
                g_uring_self_wake.store(false, std::memory_order_release);
                break;
              }
              if (got_exit) break;
            }
          }
        });

        struct sigaction sa {};
        sa.sa_handler = uring_drain_sig_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;  // Must NOT set SA_RESTART so sem_wait gets EINTR.
        installed_sigterm = (::sigaction(SIGTERM, &sa, &old_sigterm) == 0);
        installed_sigint = (::sigaction(SIGINT, &sa, &old_sigint) == 0);
        // Preserve custom SA_RESTART SIGHUP handlers (e.g. CloudDrive cache
        // forget) and only intercept SIGHUP when libfuse registered an exit
        // handler.
        struct sigaction cur_sighup {};
        if (::sigaction(SIGHUP, nullptr, &cur_sighup) == 0 &&
            !(cur_sighup.sa_flags & SA_RESTART) &&
            cur_sighup.sa_handler != SIG_IGN &&
            cur_sighup.sa_handler != SIG_DFL) {
          installed_sighup = (::sigaction(SIGHUP, &sa, &old_sighup) == 0);
        }
      }
#endif

      int mt_res = fuse_session_loop_mt(se, cfg);

#ifdef FUSE_CAP_OVER_IO_URING
      const int drained_sig = g_uring_sig_num.load(std::memory_order_acquire);
      if (drain_watcher.joinable()) {
        loop_exited.store(true, std::memory_order_release);
        if (sig_pipe[1] >= 0) {
          char b = 2;
          ssize_t n = ::write(sig_pipe[1], &b, 1);
          (void)n;
        }
        drain_watcher.join();
      }
      if (installed_sigterm) ::sigaction(SIGTERM, &old_sigterm, nullptr);
      if (installed_sigint) ::sigaction(SIGINT, &old_sigint, nullptr);
      if (installed_sighup) ::sigaction(SIGHUP, &old_sighup, nullptr);
      g_uring_sig_write_fd.store(-1, std::memory_order_release);
      if (sig_pipe[0] >= 0) ::close(sig_pipe[0]);
      if (sig_pipe[1] >= 0) ::close(sig_pipe[1]);
      g_uring_meta_pool.stop_and_drain();
      g_uring_async_pool.stop_and_drain();
#endif

      fuse_loop_cfg_destroy(cfg);
      // libfuse returns positive signal numbers (e.g., SIGTERM/SIGINT) when
      // terminated cleanly by fuse_set_signal_handlers(), and -errno on error.
      if (mt_res > 0) {
        LOG_INFO("fuse_session_loop_mt exited cleanly on signal `", mt_res);
        return 0;
      }
#ifdef FUSE_CAP_OVER_IO_URING
      if ((drained_sig > 0 ||
           g_fuse_handoff_requested.load(std::memory_order_acquire)) &&
          (mt_res == 0 || mt_res == -ECANCELED || mt_res == -EINTR ||
           mt_res == -ENODEV)) {
        LOG_INFO(
            "fuse_session_loop_mt drained io_uring async pool and exited cleanly (sig=` handoff=` mt_res=`)",
            drained_sig,
            g_fuse_handoff_requested.load(std::memory_order_acquire) ? 1 : 0,
            mt_res);
        return 0;
      }
#endif
      if (mt_res < 0) {
        LOG_WARN("fuse_session_loop_mt exited with error mt_res=`", mt_res);
      }
      return mt_res;
    }
    LOG_WARN("fuse_loop_cfg_create failed; falling back to shared-fd loop");
  }

  int res = 0;

  std::mutex mtx;
  std::vector<pthread_t> th_pthread_ids;
  fuse_loop_context ctx;

  ctx.se = se;
  sem_init(&ctx.finish, 0, 0);

  for (int i = 0; i < threads; ++i) {
    pthread_t thread_id;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    res = pthread_create(&thread_id, &attr, fuse_do_work, &ctx);
    pthread_attr_destroy(&attr);
    if (res != 0) {
      LOG_ERROR("Fail to create thread: `", strerror(res));
      break;
    }

    th_pthread_ids.push_back(thread_id);
  }

  LOG_INFO("fuse_session_loop_mt_with_photon started threads: `", threads);

  if (res == 0) {
    while (!fuse_session_exited(se)) sem_wait(&ctx.finish);
  }

  for (auto &id : th_pthread_ids) pthread_cancel(id);
  for (auto &id : th_pthread_ids) pthread_join(id, nullptr);

  sem_destroy(&ctx.finish);
  return res;
}

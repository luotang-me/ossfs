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

#include <sys/prctl.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif
#ifndef PR_GET_THP_DISABLE
#define PR_GET_THP_DISABLE 42
#endif
#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#endif
#ifndef PR_GET_IO_FLUSHER
#define PR_GET_IO_FLUSHER 58
#endif

namespace OssFileSystem {

// Kernel runtime hardening status for FUSE/VDUSE filesystem daemons:
// 1. PR_SET_IO_FLUSHER (Linux 5.6+): marks the daemon as an I/O flusher so
//    kernel direct-reclaim skips recursing back into this FUSE filesystem
//    during page writeback (eliminates memory-reclaim deadlocks under OOM).
// 2. PR_SET_THP_DISABLE (Linux 3.15+): disables Transparent Huge Pages for the
//    daemon process to prevent khugepaged latency spikes and RSS inflation.
struct ProcessRuntimeGuardStatus {
  bool io_flusher_attempted = false;
  bool io_flusher_enabled = false;
  int io_flusher_errno = 0;

  bool thp_disable_attempted = false;
  bool thp_disabled = false;
  int thp_disable_errno = 0;

  std::string to_json() const {
    return "{\"io_flusher_attempted\":" +
           std::string(io_flusher_attempted ? "true" : "false") +
           ",\"io_flusher_enabled\":" +
           std::string(io_flusher_enabled ? "true" : "false") +
           ",\"io_flusher_errno\":" + std::to_string(io_flusher_errno) +
           ",\"thp_disable_attempted\":" +
           std::string(thp_disable_attempted ? "true" : "false") +
           ",\"thp_disabled\":" +
           std::string(thp_disabled ? "true" : "false") +
           ",\"thp_disable_errno\":" + std::to_string(thp_disable_errno) + "}";
  }
};

namespace detail {
inline std::mutex &process_guard_mutex() {
  static std::mutex mu;
  return mu;
}
inline ProcessRuntimeGuardStatus &process_guard_state() {
  static ProcessRuntimeGuardStatus st;
  return st;
}
}  // namespace detail

// Applies PR_SET_IO_FLUSHER and PR_SET_THP_DISABLE to the calling process.
// Best-effort: EPERM/EINVAL on unprivileged or older kernels is recorded cleanly
// without aborting startup.
// P74 (G71-P0-36): Respects operator opt-outs (`OSSFS2_KEEP_THP=1`,
// `OSSFS2_THP_OPT_OUT_FILE` / `/etc/ossfs2/disable_thp_prctl`, and
// `OSSFS2_DISABLE_IO_FLUSHER=1`) so `main()` never overrides `ossfs2-prctl-exec`.
inline ProcessRuntimeGuardStatus apply_process_runtime_guards(
    bool enable_io_flusher = true, bool disable_thp = true) {
  const char *no_iof = ::getenv("OSSFS2_DISABLE_IO_FLUSHER");
  if (no_iof && std::strcmp(no_iof, "1") == 0) {
    enable_io_flusher = false;
  }
  const char *keep_thp = ::getenv("OSSFS2_KEEP_THP");
  const char *thp_opt_out_file = ::getenv("OSSFS2_THP_OPT_OUT_FILE");
  if (!thp_opt_out_file || thp_opt_out_file[0] == '\0') {
    thp_opt_out_file = "/etc/ossfs2/disable_thp_prctl";
  }
  if ((keep_thp && std::strcmp(keep_thp, "1") == 0) ||
      ::access(thp_opt_out_file, F_OK) == 0) {
    disable_thp = false;
  }

  ProcessRuntimeGuardStatus st;
  if (enable_io_flusher) {
    st.io_flusher_attempted = true;
    if (::prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0) == 0) {
      st.io_flusher_enabled = true;
      st.io_flusher_errno = 0;
    } else {
      st.io_flusher_errno = errno;
      // Check if already set by parent/systemd wrapper.
      int cur = ::prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
      if (cur > 0) {
        st.io_flusher_enabled = true;
      }
    }
  }
  if (disable_thp) {
    st.thp_disable_attempted = true;
    if (::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) == 0) {
      st.thp_disabled = true;
      st.thp_disable_errno = 0;
    } else {
      st.thp_disable_errno = errno;
      int cur = ::prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
      if (cur > 0) {
        st.thp_disabled = true;
      }
    }
  }
  {
    std::lock_guard<std::mutex> lk(detail::process_guard_mutex());
    detail::process_guard_state() = st;
  }
  return st;
}

inline ProcessRuntimeGuardStatus get_process_runtime_guard_status() {
  std::lock_guard<std::mutex> lk(detail::process_guard_mutex());
  return detail::process_guard_state();
}

// Queries live kernel state via PR_GET_IO_FLUSHER and PR_GET_THP_DISABLE.
inline ProcessRuntimeGuardStatus query_live_process_runtime_guards() {
  ProcessRuntimeGuardStatus st = get_process_runtime_guard_status();
  int iof = ::prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
  if (iof >= 0) {
    st.io_flusher_enabled = (iof != 0);
  }
  int thp = ::prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
  if (thp >= 0) {
    st.thp_disabled = (thp != 0);
  }
  return st;
}

// P23 (P0-12, ByteFuse native_fuse_dev.cc): Temporarily clears
// PR_SET_IO_FLUSHER around mount(2) / fuse_session_mount() so kernel
// percpu_alloc() during mount does not fail with ENOMEM under PF_MEMALLOC_NOFS.
class ScopedSuspendIoFlusher {
 public:
  ScopedSuspendIoFlusher() {
    int cur = ::prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
    if (cur > 0) {
      if (::prctl(PR_SET_IO_FLUSHER, 0, 0, 0, 0) == 0) {
        suspended_ = true;
      }
    }
  }
  ~ScopedSuspendIoFlusher() {
    if (suspended_) {
      (void)::prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0);
    }
  }
  ScopedSuspendIoFlusher(const ScopedSuspendIoFlusher &) = delete;
  ScopedSuspendIoFlusher &operator=(const ScopedSuspendIoFlusher &) = delete;
  bool was_suspended() const { return suspended_; }

 private:
  bool suspended_ = false;
};

}  // namespace OssFileSystem

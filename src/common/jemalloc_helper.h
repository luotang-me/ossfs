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
#include <limits.h>
#include <malloc.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <random>
#include <string>
#include <vector>

#include "common/prctl_guard.h"

extern "C" int mallctl(const char *name, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen) __attribute__((weak));

namespace OssFileSystem {

// Unified allocator lifecycle & observability helper supporting jemalloc
// (when LD_PRELOAD'd or linked) and glibc malloc fallback:
// - Auto-enables jemalloc background_thread=true on startup for smooth
//   asynchronous page decay without latency spikes.
// - Concurrent-reclaim mutex guard (try_to_lock) so overlapping pressure
//   triggers never pile up redundant arena.4096.decay / arena.4096.purge calls.
// - Reports full 5-counter jemalloc telemetry: allocated, active, resident,
//   retained, mapped (plus background_thread state and VmRSS).
class JemallocHelper {
 public:
  // MALLCTL_ARENAS_ALL == 4096 in jemalloc 5.x ABI.
  static constexpr const char *kArenaAllDecay = "arena.4096.decay";
  static constexpr const char *kArenaAllPurge = "arena.4096.purge";

  using MallctlFn = int (*)(const char *name, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen);

  enum class ReclaimMode : uint8_t {
    kDecay = 0,
    kPurge = 1,
    kDecayAndPurge = 2,
  };

  struct ReclaimResult {
    bool busy_skipped = false;
    bool used_jemalloc = false;
    bool decay_ok = false;
    bool purge_ok = false;
    int malloc_trim_ret = 0;
    uint64_t duration_us = 0;
    std::string failed_key;
  };

  struct MemStats {
    bool is_jemalloc = false;
    bool background_thread = false;
    bool allocated_bytes_valid = false;
    bool config_prof = false;
    ssize_t opt_lg_prof_sample = -1;
    uint64_t rss_kb = 0;
    size_t allocated_bytes = 0;
    size_t allocated_bytes_raw = 0;
    size_t active_bytes = 0;
    size_t resident_bytes = 0;
    size_t retained_bytes = 0;
    size_t mapped_bytes = 0;
    size_t glibc_free_bytes = 0;
    size_t glibc_arena_bytes = 0;
    size_t glibc_mmap_bytes = 0;
    uint64_t reclaims_completed = 0;
    uint64_t reclaims_busy_skipped = 0;
  };

  // P19 (P2-2): Live jemalloc heap profiling status & controls (`prof.active`,
  // `prof.dump`, `opt.prof`) exposed over UDS `cd-mem-prof`.
  struct ProfStatus {
    bool is_jemalloc = false;
    bool config_prof = false;
    bool opt_prof = false;
    bool prof_active = false;
    ssize_t opt_lg_prof_sample = -1;
    uint64_t dumps_completed = 0;
    std::string last_dump_path;
  };

  static bool set_prof_active(bool enable, std::string *err_out = nullptr) {
    std::lock_guard<std::mutex> plk(process_wide_profile_mutex());
    MallctlFn fn = active_mallctl();
    if (!fn) {
      if (err_out) *err_out = "jemalloc not active";
      return false;
    }
    bool val = enable;
    int rc = fn("prof.active", nullptr, nullptr, &val, sizeof(val));
    if (rc != 0) {
      if (err_out) {
        *err_out = "mallctl(prof.active) failed rc=" + std::to_string(rc);
      }
      return false;
    }
    return true;
  }

  // P74 (G71-P0-34): Configure or query the confined 0700 heap profile dump
  // directory (defaults to `/var/run/ossfs2/heap_prof`, falling back to a
  // private 0700 subdir under `TMPDIR`/`/tmp` only when unprivileged).
  static void set_allowed_dump_dir(const std::string &dir) {
    std::lock_guard<std::mutex> lk(prof_meta_mutex());
    configured_dump_dir() = dir;
  }

  static std::string default_dump_dir(std::string *err_out = nullptr) {
    std::string cfg;
    {
      std::lock_guard<std::mutex> lk(prof_meta_mutex());
      cfg = configured_dump_dir();
    }
    if (!cfg.empty()) {
      if (ensure_private_0700_dir(cfg, err_out)) return cfg;
      return {};
    }
    std::string primary = "/var/run/ossfs2/heap_prof";
    if (ensure_private_0700_dir(primary, nullptr)) {
      return primary;
    }
    const char *tmpdir = ::getenv("TMPDIR");
    std::string base = (tmpdir && tmpdir[0] == '/') ? std::string(tmpdir)
                                                    : std::string("/tmp");
    while (base.size() > 1 && base.back() == '/') base.pop_back();
    std::string fallback =
        base + "/ossfs2_heap_prof_" +
        std::to_string(static_cast<unsigned long>(::geteuid()));
    if (ensure_private_0700_dir(fallback, err_out)) {
      return fallback;
    }
    return {};
  }

  static bool dump_heap_profile(const std::string &path = {},
                                std::string *actual_path_out = nullptr,
                                std::string *err_out = nullptr,
                                const std::string &allowed_dir = {}) {
    // P25 (P2-5) + P28 (P2-1) + P74 (G71-P0-34): Non-reentrant process-wide
    // profile dump guard, private 0700 directory confinement, symlink/traversal
    // rejection (`lstat`/`O_NOFOLLOW`), and unpredictable CSPRNG filenames.
    std::unique_lock<std::mutex> plk(process_wide_profile_mutex(),
                                     std::try_to_lock);
    if (!plk.owns_lock()) {
      if (err_out) *err_out = "heap profile dump already in progress";
      return false;
    }

    if (!path.empty()) {
      if (path[0] != '/' || has_dotdot_component(path) ||
          path.find("..") != std::string::npos) {
        if (err_out) {
          *err_out =
              "heap profile dump path must be an absolute path without '..'";
        }
        return false;
      }
      if (path.back() == '/') {
        if (err_out) *err_out = "heap profile dump path must name a file";
        return false;
      }
      for (unsigned char c : path) {
        if (c < 0x20u || c == 0x7Fu) {
          if (err_out) *err_out = "heap profile dump path contains control chars";
          return false;
        }
      }
    }

    MallctlFn fn = active_mallctl();
    if (!fn) {
      if (err_out) *err_out = "jemalloc not active";
      return false;
    }

    std::string base_dir;
    if (!allowed_dir.empty()) {
      if (allowed_dir[0] != '/' || has_dotdot_component(allowed_dir) ||
          !ensure_private_0700_dir(allowed_dir, err_out)) {
        if (err_out && err_out->empty()) {
          *err_out = "invalid allowed_dir for heap profile dump";
        }
        return false;
      }
      base_dir = strip_trailing_slashes(allowed_dir);
    } else {
      base_dir = default_dump_dir(err_out);
      if (base_dir.empty()) {
        if (err_out && err_out->empty()) {
          *err_out = "failed to prepare private 0700 heap profile directory";
        }
        return false;
      }
    }

    std::string canon_base = realpath_str(base_dir);
    if (canon_base.empty()) canon_base = base_dir;

    std::string target;
    bool auto_generated = false;
    std::string rel_under_base;
    if (path.empty()) {
      auto_generated = true;
      rel_under_base = "ossfs2_heap_" + std::to_string(::getpid()) + "_" +
                       random_hex_16bytes() + ".heap";
      target = base_dir + "/" + rel_under_base;
    } else {
      if (path.size() > base_dir.size() + 1 &&
          path.compare(0, base_dir.size(), base_dir) == 0 &&
          path[base_dir.size()] == '/') {
        rel_under_base = path.substr(base_dir.size() + 1);
        target = path;
      } else if (path.size() > canon_base.size() + 1 &&
                 path.compare(0, canon_base.size(), canon_base) == 0 &&
                 path[canon_base.size()] == '/') {
        rel_under_base = path.substr(canon_base.size() + 1);
        target = path;
      } else {
        if (err_out) {
          *err_out = "heap profile dump path must reside inside confined 0700 "
                     "directory: " +
                     base_dir;
        }
        return false;
      }
    }

    // Walk intermediate subdirectories strictly under `base_dir` via openat +
    // O_NOFOLLOW (rejecting any symlink component), then verify leaf is not a
    // symlink/directory.
    int cur_fd = ::open(base_dir.c_str(),
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur_fd < 0) {
      if (err_out) {
        *err_out = "failed to open confined heap profile directory safely";
      }
      return false;
    }
    struct stat base_st {};
    if (::fstat(cur_fd, &base_st) != 0 || !S_ISDIR(base_st.st_mode) ||
        base_st.st_uid != ::geteuid() || (base_st.st_mode & 0077) != 0) {
      ::close(cur_fd);
      if (err_out) {
        *err_out = "confined heap profile directory failed ownership/0700 check";
      }
      return false;
    }

    std::vector<std::string> segs;
    size_t pos = 0;
    while (pos < rel_under_base.size()) {
      size_t sl = rel_under_base.find('/', pos);
      std::string seg = (sl == std::string::npos)
                            ? rel_under_base.substr(pos)
                            : rel_under_base.substr(pos, sl - pos);
      if (seg.empty() || seg == "." || seg == "..") {
        ::close(cur_fd);
        if (err_out) *err_out = "invalid path segment in heap profile path";
        return false;
      }
      segs.push_back(std::move(seg));
      if (sl == std::string::npos) break;
      pos = sl + 1;
    }
    if (segs.empty()) {
      ::close(cur_fd);
      if (err_out) *err_out = "empty heap profile filename";
      return false;
    }

    for (size_t i = 0; i + 1 < segs.size(); ++i) {
      const std::string &seg = segs[i];
      if (::mkdirat(cur_fd, seg.c_str(), 0700) != 0 && errno != EEXIST) {
        ::close(cur_fd);
        if (err_out) *err_out = "failed to create confined heap profile subdir";
        return false;
      }
      int next_fd = ::openat(cur_fd, seg.c_str(),
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      ::close(cur_fd);
      if (next_fd < 0) {
        if (err_out) {
          *err_out = "refusing symlink or non-directory in heap profile path";
        }
        return false;
      }
      struct stat sst {};
      if (::fstat(next_fd, &sst) != 0 || !S_ISDIR(sst.st_mode) ||
          sst.st_uid != ::geteuid()) {
        ::close(next_fd);
        if (err_out) *err_out = "heap profile subdir failed ownership check";
        return false;
      }
      cur_fd = next_fd;
    }

    const std::string &leaf = segs.back();
    struct stat leaf_st {};
    if (::fstatat(cur_fd, leaf.c_str(), &leaf_st, AT_SYMLINK_NOFOLLOW) == 0) {
      if (auto_generated || S_ISLNK(leaf_st.st_mode) ||
          !S_ISREG(leaf_st.st_mode) || leaf_st.st_uid != ::geteuid()) {
        ::close(cur_fd);
        if (err_out) {
          *err_out = "refusing symlink, non-regular, or unowned target file";
        }
        return false;
      }
    }
    bool created_placeholder = false;
    if (fn == mallctl) {
      int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC;
      if (auto_generated) flags |= O_EXCL;
      int tfd = ::openat(cur_fd, leaf.c_str(), flags, 0600);
      if (tfd < 0) {
        ::close(cur_fd);
        if (err_out) {
          *err_out = "refusing unsafe heap profile target (O_NOFOLLOW failed)";
        }
        return false;
      }
      ::close(tfd);
      created_placeholder = auto_generated;
    }
    ::close(cur_fd);

    const char *cpath = target.c_str();
    int rc = fn("prof.dump", nullptr, nullptr, &cpath, sizeof(cpath));
    if (rc != 0) {
      if (created_placeholder) (void)::unlink(target.c_str());
      if (err_out) {
        *err_out = "mallctl(prof.dump) failed rc=" + std::to_string(rc);
      }
      return false;
    }
    prof_dumps_completed().fetch_add(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lk(prof_meta_mutex());
      last_prof_dump_path() = target;
    }
    if (actual_path_out) *actual_path_out = target;
    return true;
  }

  static ProfStatus read_prof_status() {
    ProfStatus st;
    st.dumps_completed =
        prof_dumps_completed().load(std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lk(prof_meta_mutex());
      st.last_dump_path = last_prof_dump_path();
    }
    MallctlFn fn = active_mallctl();
    if (!fn) return st;
    st.is_jemalloc = true;
    size_t sz = sizeof(bool);
    (void)fn("config.prof", &st.config_prof, &sz, nullptr, 0);
    sz = sizeof(bool);
    (void)fn("opt.prof", &st.opt_prof, &sz, nullptr, 0);
    sz = sizeof(bool);
    (void)fn("prof.active", &st.prof_active, &sz, nullptr, 0);
    sz = sizeof(ssize_t);
    (void)fn("opt.lg_prof_sample", &st.opt_lg_prof_sample, &sz, nullptr, 0);
    return st;
  }

  static std::string escape_json_bounded(std::string_view s,
                                         size_t max_len = 4096) {
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t n = std::min(s.size(), max_len);
    std::string out;
    out.reserve(n + 8);
    for (size_t i = 0; i < n; ++i) {
      unsigned char c = static_cast<unsigned char>(s[i]);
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
          if (c < 0x20u) {
            out += "\\u00";
            out.push_back(kHex[(c >> 4) & 0x0Fu]);
            out.push_back(kHex[c & 0x0Fu]);
          } else {
            out.push_back(static_cast<char>(c));
          }
          break;
      }
    }
    return out;
  }

  static std::string format_prof_status_json() {
    ProfStatus st = read_prof_status();
    return "{\"is_jemalloc\":" +
           std::string(st.is_jemalloc ? "true" : "false") +
           ",\"config_prof\":" +
           std::string(st.config_prof ? "true" : "false") +
           ",\"opt_prof\":" + std::string(st.opt_prof ? "true" : "false") +
           ",\"prof_active\":" +
           std::string(st.prof_active ? "true" : "false") +
           ",\"opt_lg_prof_sample\":" + std::to_string(st.opt_lg_prof_sample) +
           ",\"dumps_completed\":" + std::to_string(st.dumps_completed) +
           ",\"last_dump_path\":\"" + escape_json_bounded(st.last_dump_path) +
           "\"}";
  }

  static void set_mallctl_hook_for_test(MallctlFn fn) {
    test_hook().store(fn, std::memory_order_release);
  }

  static MallctlFn active_mallctl() {
    MallctlFn h = test_hook().load(std::memory_order_acquire);
    return h ? h : mallctl;
  }

  static bool is_jemalloc_active() { return active_mallctl() != nullptr; }

  // Enables jemalloc background_thread=true at startup so dirty/muzzy pages
  // decay smoothly in the background rather than stalling FUSE worker threads.
  static bool enable_background_thread() {
    MallctlFn fn = active_mallctl();
    if (!fn) return false;
    bool enable = true;
    int rc = fn("background_thread", nullptr, nullptr, &enable, sizeof(enable));
    if (rc == 0) {
      bg_thread_enabled().store(true, std::memory_order_release);
      return true;
    }
    bool cur = false;
    size_t sz = sizeof(cur);
    if (fn("background_thread", &cur, &sz, nullptr, 0) == 0 && cur) {
      bg_thread_enabled().store(true, std::memory_order_release);
      return true;
    }
    return false;
  }

  static bool background_thread_enabled() {
    MallctlFn fn = active_mallctl();
    if (!fn) return false;
    bool cur = bg_thread_enabled().load(std::memory_order_acquire);
    size_t sz = sizeof(cur);
    if (fn("background_thread", &cur, &sz, nullptr, 0) == 0) {
      return cur;
    }
    return bg_thread_enabled().load(std::memory_order_acquire);
  }

  static uint64_t read_vm_rss_kb() {
    FILE *fp = ::fopen("/proc/self/status", "r");
    if (!fp) return 0;
    char line[256];
    uint64_t rss = 0;
    while (::fgets(line, sizeof(line), fp)) {
      if (std::strncmp(line, "VmRSS:", 6) == 0) {
        rss = std::strtoull(line + 6, nullptr, 10);
        break;
      }
    }
    ::fclose(fp);
    return rss;
  }

  // Non-reentrant allocator reclaim guarded by try_to_lock so concurrent
  // pressure monitors or admin calls do not contend on global arena locks.
  static ReclaimResult reclaim(ReclaimMode mode = ReclaimMode::kDecayAndPurge) {
    ReclaimResult res;
    std::unique_lock<std::mutex> lk(reclaim_mutex(), std::try_to_lock);
    if (!lk.owns_lock()) {
      res.busy_skipped = true;
      busy_skipped_count().fetch_add(1, std::memory_order_relaxed);
      return res;
    }
    auto t0 = std::chrono::steady_clock::now();
    MallctlFn fn = active_mallctl();
    if (fn != nullptr) {
      res.used_jemalloc = true;
      if (mode == ReclaimMode::kDecay || mode == ReclaimMode::kDecayAndPurge) {
        res.decay_ok = (fn(kArenaAllDecay, nullptr, nullptr, nullptr, 0) == 0);
      }
      if (mode == ReclaimMode::kPurge || mode == ReclaimMode::kDecayAndPurge) {
        res.purge_ok = (fn(kArenaAllPurge, nullptr, nullptr, nullptr, 0) == 0);
      }
      res.malloc_trim_ret = (res.decay_ok || res.purge_ok) ? 1 : 0;
    } else {
#ifdef __GLIBC__
      res.malloc_trim_ret = ::malloc_trim(0);
#endif
    }
    auto t1 = std::chrono::steady_clock::now();
    res.duration_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
    reclaim_completed_count().fetch_add(1, std::memory_order_relaxed);
    return res;
  }

  static MemStats read_stats() {
    MemStats st;
    st.rss_kb = read_vm_rss_kb();
    st.reclaims_completed =
        reclaim_completed_count().load(std::memory_order_relaxed);
    st.reclaims_busy_skipped =
        busy_skipped_count().load(std::memory_order_relaxed);

    MallctlFn fn = active_mallctl();
    if (fn != nullptr) {
      st.is_jemalloc = true;
      st.background_thread = background_thread_enabled();
      {
        size_t bsz = sizeof(bool);
        (void)fn("config.prof", &st.config_prof, &bsz, nullptr, 0);
        size_t lsz = sizeof(ssize_t);
        ssize_t lg_sample = -1;
        if (fn("opt.lg_prof_sample", &lg_sample, &lsz, nullptr, 0) == 0) {
          st.opt_lg_prof_sample = lg_sample;
        }
      }
      uint64_t epoch = 1;
      size_t sz = sizeof(epoch);
      for (int attempt = 0; attempt < 3; ++attempt) {
        (void)fn("epoch", &epoch, &sz, &epoch, sz);
        size_t ssz = sizeof(size_t);
        int r_alloc = fn("stats.allocated", &st.allocated_bytes, &ssz, nullptr, 0);
        st.allocated_bytes_raw = st.allocated_bytes;
        ssz = sizeof(size_t);
        int r_act = fn("stats.active", &st.active_bytes, &ssz, nullptr, 0);
        ssz = sizeof(size_t);
        (void)fn("stats.resident", &st.resident_bytes, &ssz, nullptr, 0);
        ssz = sizeof(size_t);
        (void)fn("stats.retained", &st.retained_bytes, &ssz, nullptr, 0);
        ssz = sizeof(size_t);
        (void)fn("stats.mapped", &st.mapped_bytes, &ssz, nullptr, 0);
        if (r_alloc == 0 && r_act == 0 && st.allocated_bytes <= st.active_bytes) {
          st.allocated_bytes_valid = true;
          break;
        }
      }
      // P39-2: When jemalloc allocated > active consistency check fails (e.g.
      // cross-thread signed wraparound yielding ~18 EB), clamp exported
      // allocated_bytes to 0 while keeping allocated_bytes_raw for diagnostics.
      if (!st.allocated_bytes_valid) {
        st.allocated_bytes = 0;
      }
      return st;
    }

#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
    struct mallinfo2 mi = ::mallinfo2();
    st.allocated_bytes = mi.uordblks;
    st.allocated_bytes_raw = mi.uordblks;
    st.allocated_bytes_valid = true;
    st.glibc_free_bytes = mi.fordblks;
    st.glibc_arena_bytes = mi.arena;
    st.glibc_mmap_bytes = mi.hblkhd;
#endif
    return st;
  }

  static std::string format_stats_json() {
    MemStats st = read_stats();
    auto pr = query_live_process_runtime_guards();
    if (st.is_jemalloc) {
      return "{\"allocator\":\"jemalloc\""
             ",\"background_thread\":" +
             std::string(st.background_thread ? "true" : "false") +
             ",\"config_prof\":" +
             std::string(st.config_prof ? "true" : "false") +
             ",\"opt_lg_prof_sample\":" +
             std::to_string(st.opt_lg_prof_sample) +
             ",\"allocated_bytes_valid\":" +
             std::string(st.allocated_bytes_valid ? "true" : "false") +
             ",\"rss_kb\":" + std::to_string(st.rss_kb) +
             ",\"allocated_bytes\":" + std::to_string(st.allocated_bytes) +
             ",\"allocated_bytes_raw\":" +
             std::to_string(st.allocated_bytes_raw) +
             ",\"active_bytes\":" + std::to_string(st.active_bytes) +
             ",\"resident_bytes\":" + std::to_string(st.resident_bytes) +
             ",\"retained_bytes\":" + std::to_string(st.retained_bytes) +
             ",\"mapped_bytes\":" + std::to_string(st.mapped_bytes) +
             ",\"reclaims_completed\":" +
             std::to_string(st.reclaims_completed) +
             ",\"reclaims_busy_skipped\":" +
             std::to_string(st.reclaims_busy_skipped) +
             ",\"prctl\":" + pr.to_json() + "}";
    }
    return "{\"allocator\":\"glibc\""
           ",\"config_prof\":false"
           ",\"opt_lg_prof_sample\":-1"
           ",\"allocated_bytes_valid\":" +
           std::string(st.allocated_bytes_valid ? "true" : "false") +
           ",\"rss_kb\":" +
           std::to_string(st.rss_kb) +
           ",\"allocated_bytes\":" + std::to_string(st.allocated_bytes) +
           ",\"allocated_bytes_raw\":" +
           std::to_string(st.allocated_bytes_raw) +
           ",\"free_bytes\":" + std::to_string(st.glibc_free_bytes) +
           ",\"arena_bytes\":" + std::to_string(st.glibc_arena_bytes) +
           ",\"mmap_bytes\":" + std::to_string(st.glibc_mmap_bytes) +
           ",\"reclaims_completed\":" + std::to_string(st.reclaims_completed) +
           ",\"reclaims_busy_skipped\":" +
           std::to_string(st.reclaims_busy_skipped) +
           ",\"prctl\":" + pr.to_json() + "}";
  }

  // Exposed for concurrent-guard unit tests to hold the reclaim/profile locks.
  static std::mutex &reclaim_mutex() {
    static std::mutex mu;
    return mu;
  }
  static std::mutex &process_wide_profile_mutex() {
    static std::mutex mu;
    return mu;
  }

 private:
  static std::atomic<MallctlFn> &test_hook() {
    static std::atomic<MallctlFn> hook{nullptr};
    return hook;
  }
  static std::atomic<bool> &bg_thread_enabled() {
    static std::atomic<bool> en{false};
    return en;
  }
  static std::atomic<uint64_t> &reclaim_completed_count() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &busy_skipped_count() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &prof_dumps_completed() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::mutex &prof_meta_mutex() {
    static std::mutex mu;
    return mu;
  }
  static std::string &last_prof_dump_path() {
    static std::string s;
    return s;
  }
  static std::string &configured_dump_dir() {
    static std::string s;
    return s;
  }

  static std::string strip_trailing_slashes(std::string p) {
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
  }

  static bool has_dotdot_component(std::string_view p) {
    size_t i = 0;
    while (i < p.size()) {
      size_t sl = p.find('/', i);
      if (sl == std::string_view::npos) sl = p.size();
      if (p.substr(i, sl - i) == "..") return true;
      i = sl + 1;
    }
    return false;
  }

  static std::string realpath_str(const std::string &p) {
    char buf[PATH_MAX] = {};
    if (::realpath(p.c_str(), buf) != nullptr) {
      return strip_trailing_slashes(std::string(buf));
    }
    return {};
  }

  static std::string random_hex_16bytes() {
    uint8_t bytes[16] = {};
    bool got_urandom = false;
    int ufd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (ufd >= 0) {
      size_t got = 0;
      while (got < sizeof(bytes)) {
        ssize_t r = ::read(ufd, bytes + got, sizeof(bytes) - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += static_cast<size_t>(r);
      }
      ::close(ufd);
      got_urandom = (got == sizeof(bytes));
    }
    if (!got_urandom) {
      std::random_device rd;
      for (size_t i = 0; i < sizeof(bytes); i += 4) {
        uint32_t v = rd();
        std::memcpy(bytes + i, &v, 4);
      }
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (uint8_t b : bytes) {
      out.push_back(kHex[(b >> 4) & 0x0Fu]);
      out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
  }

  static bool ensure_private_0700_dir(const std::string &dir_raw,
                                      std::string *err_out) {
    std::string dir = strip_trailing_slashes(dir_raw);
    if (dir.empty() || dir[0] != '/' || dir == "/" ||
        has_dotdot_component(dir)) {
      if (err_out) *err_out = "invalid heap profile base directory";
      return false;
    }
    // Create parent directory chain if missing, then strictly enforce 0700 +
    // non-symlink + current-euid ownership on the leaf directory.
    size_t sl = dir.rfind('/');
    if (sl != std::string::npos && sl > 0) {
      std::string parent = dir.substr(0, sl);
      size_t pos = 1;
      while (pos < parent.size()) {
        size_t next = parent.find('/', pos);
        std::string sub =
            (next == std::string::npos) ? parent : parent.substr(0, next);
        struct stat st {};
        if (::stat(sub.c_str(), &st) != 0) {
          if (::mkdir(sub.c_str(), 0700) != 0 && errno != EEXIST) {
            if (err_out) {
              *err_out = "mkdir(" + sub + ") failed: " +
                         std::string(std::strerror(errno));
            }
            return false;
          }
        }
        if (next == std::string::npos) break;
        pos = next + 1;
      }
    }
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
      if (err_out) {
        *err_out =
            "mkdir(" + dir + ") failed: " + std::string(std::strerror(errno));
      }
      return false;
    }
    struct stat lst {};
    if (::lstat(dir.c_str(), &lst) != 0 || S_ISLNK(lst.st_mode) ||
        !S_ISDIR(lst.st_mode) || lst.st_uid != ::geteuid()) {
      if (err_out) {
        *err_out = "heap profile directory is symlink, non-dir, or unowned: " +
                   dir;
      }
      return false;
    }
    if ((lst.st_mode & 0077) != 0) {
      if (::chmod(dir.c_str(), 0700) != 0) {
        if (err_out) {
          *err_out = "chmod(0700) failed on heap profile directory: " + dir;
        }
        return false;
      }
    }
    return true;
  }
};

}  // namespace OssFileSystem

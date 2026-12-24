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

#include <malloc.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>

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
    bool opt_prof = false;
    bool prof_active = false;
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

  static bool dump_heap_profile(const std::string &path = {},
                                std::string *actual_path_out = nullptr,
                                std::string *err_out = nullptr) {
    // P25 (P2-5) + P28 (P2-1): Non-reentrant process-wide profile dump guard +
    // absolute-path validation + automatic parent directory creation.
    std::unique_lock<std::mutex> plk(process_wide_profile_mutex(),
                                     std::try_to_lock);
    if (!plk.owns_lock()) {
      if (err_out) *err_out = "heap profile dump already in progress";
      return false;
    }
    std::string target = path;
    if (target.empty()) {
      auto now_s = static_cast<long long>(
          std::chrono::duration_cast<std::chrono::seconds>(
              std::chrono::system_clock::now().time_since_epoch())
              .count());
      target = "/tmp/ossfs2_heap_" + std::to_string(::getpid()) + "_" +
               std::to_string(now_s) + ".heap";
    } else if (target[0] != '/' || target.find("..") != std::string::npos) {
      if (err_out) {
        *err_out = "heap profile dump path must be an absolute path without '..'";
      }
      return false;
    }
    MallctlFn fn = active_mallctl();
    if (!fn) {
      if (err_out) *err_out = "jemalloc not active";
      return false;
    }
    {
      size_t sl = target.rfind('/');
      if (sl != std::string::npos && sl > 0) {
        std::string pdir = target.substr(0, sl);
        size_t pos = 1;
        while (pos < pdir.size()) {
          size_t next = pdir.find('/', pos);
          std::string sub =
              (next == std::string::npos) ? pdir : pdir.substr(0, next);
          (void)::mkdir(sub.c_str(), 0755);
          if (next == std::string::npos) break;
          pos = next + 1;
        }
      }
    }
    const char *cpath = target.c_str();
    int rc = fn("prof.dump", nullptr, nullptr, &cpath, sizeof(cpath));
    if (rc != 0) {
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
    (void)fn("opt.prof", &st.opt_prof, &sz, nullptr, 0);
    sz = sizeof(bool);
    (void)fn("prof.active", &st.prof_active, &sz, nullptr, 0);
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
           ",\"opt_prof\":" + std::string(st.opt_prof ? "true" : "false") +
           ",\"prof_active\":" +
           std::string(st.prof_active ? "true" : "false") +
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
};

}  // namespace OssFileSystem

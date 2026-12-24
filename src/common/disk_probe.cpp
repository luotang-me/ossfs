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

#include "disk_probe.h"

#include <fcntl.h>
#include <photon/thread/thread.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <limits>

namespace OssFileSystem {

uint64_t DiskQuotaProbeService::steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool DiskQuotaProbeService::is_abnormal_locked(const CachedEntry &e,
                                               uint64_t now_ms,
                                               uint64_t timeout_ms) {
  return e.inflight && e.io_started_ms > 0 && now_ms >= e.io_started_ms &&
         (now_ms - e.io_started_ms) >= timeout_ms;
}

bool DiskQuotaProbeService::probe_with_pinned_fd(const std::string &path,
                                                 int *pinned_fd,
                                                 uint64_t *dev_id_out,
                                                 unsigned long *fs_magic_out,
                                                 uint64_t *total,
                                                 uint64_t *avail) {
  int fd = (pinned_fd && *pinned_fd >= 0) ? *pinned_fd : -1;
  bool opened_here = false;
  if (fd < 0) {
    fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    opened_here = true;
  }
  struct stat st {};
  struct statvfs svfs {};
  struct statfs sfs {};
  int sr = ::fstat(fd, &st);
  int vr = (sr == 0) ? ::fstatvfs(fd, &svfs) : -1;
  int fr_rc = (vr == 0) ? ::fstatfs(fd, &sfs) : -1;
  if (sr != 0 || vr != 0 || fr_rc != 0) {
    if (opened_here) {
      ::close(fd);
    } else if (pinned_fd) {
      ::close(fd);
      *pinned_fd = -1;
      fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (fd < 0) return false;
      sr = ::fstat(fd, &st);
      vr = (sr == 0) ? ::fstatvfs(fd, &svfs) : -1;
      fr_rc = (vr == 0) ? ::fstatfs(fd, &sfs) : -1;
      if (sr != 0 || vr != 0 || fr_rc != 0) {
        ::close(fd);
        return false;
      }
      *pinned_fd = fd;
    } else {
      return false;
    }
  } else if (opened_here) {
    if (pinned_fd) {
      *pinned_fd = fd;
    } else {
      ::close(fd);
    }
  }
  if (dev_id_out) *dev_id_out = static_cast<uint64_t>(st.st_dev);
  if (fs_magic_out) *fs_magic_out = static_cast<unsigned long>(sfs.f_type);
  uint64_t fr = svfs.f_frsize > 0 ? svfs.f_frsize : svfs.f_bsize;
  auto sat_mul = [](uint64_t a, uint64_t b) -> uint64_t {
    if (a == 0 || b == 0) return 0;
    unsigned __int128 p = static_cast<unsigned __int128>(a) * b;
    return p > std::numeric_limits<uint64_t>::max()
               ? std::numeric_limits<uint64_t>::max()
               : static_cast<uint64_t>(p);
  };
  *total = sat_mul(static_cast<uint64_t>(svfs.f_blocks), fr);
  *avail = sat_mul(static_cast<uint64_t>(svfs.f_bavail), fr);
  return true;
}

DiskQuotaProbeService::DiskQuotaProbeService(uint64_t cache_ttl_ms,
                                             uint64_t timeout_ms,
                                             ProbeFn custom_probe)
    : state_(std::make_shared<State>()) {
  state_->cache_ttl_ms = cache_ttl_ms;
  state_->timeout_ms = timeout_ms > 0 ? timeout_ms : 1000;
  state_->using_custom_probe = static_cast<bool>(custom_probe);
  state_->probe_fn = std::move(custom_probe);
  auto st = state_;
  worker_ = std::thread([st = std::move(st)]() { worker_loop(st); });
}

DiskQuotaProbeService::~DiskQuotaProbeService() {
  std::vector<int> fds_to_close;
  {
    std::lock_guard<std::mutex> lk(state_->mu);
    state_->stopping = true;
  }
  state_->req_cv.notify_all();
  state_->done_cv.notify_all();
  if (worker_.joinable()) {
    std::unique_lock<std::mutex> lk(state_->mu);
    bool exited = state_->exit_cv.wait_for(
        lk, std::chrono::milliseconds(200),
        [this]() { return state_->worker_exited; });
    if (exited) {
      for (auto &kv : state_->cache) {
        if (kv.second.dir_fd >= 0) {
          fds_to_close.push_back(kv.second.dir_fd);
          kv.second.dir_fd = -1;
        }
      }
    }
    lk.unlock();
    if (exited) {
      worker_.join();
    } else {
      // A real probe is genuinely hung on a dead NFS/NVMe mount; detach
      // safely (worker holds its own shared_ptr<State> so zero UAF).
      worker_.detach();
    }
  }
  for (int fd : fds_to_close) {
    ::close(fd);
  }
}

DiskQuotaProbeService &DiskQuotaProbeService::global() {
  static DiskQuotaProbeService instance;
  return instance;
}

void DiskQuotaProbeService::run_single_probe(const std::shared_ptr<State> &st,
                                             const PendingReq &target,
                                             bool on_main_worker) {
  int pinned_fd = -1;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    auto it = st->cache.find(target.cache_key);
    if (it != st->cache.end()) {
      it->second.io_started_ms = steady_now_ms();
      if (on_main_worker && it->second.dir_fd >= 0) {
        pinned_fd = it->second.dir_fd;
        it->second.dir_fd = -1;
      }
    }
    if (on_main_worker) {
      st->worker_busy = true;
      st->worker_busy_since_ms = steady_now_ms();
      st->worker_busy_key = target.cache_key;
    }
  }

  uint64_t total = 0;
  uint64_t avail = 0;
  uint64_t dev_id = 0;
  unsigned long fs_magic = 0;
  st->probe_runs.fetch_add(1, std::memory_order_relaxed);
  bool ok = false;
  if (st->using_custom_probe && st->probe_fn) {
    ok = st->probe_fn(target.dir_path, &total, &avail);
  } else {
    ok = probe_with_pinned_fd(target.dir_path,
                              on_main_worker ? &pinned_fd : nullptr, &dev_id,
                              &fs_magic, &total, &avail);
  }
  uint64_t now = steady_now_ms();

  int fd_to_close_off_lock = -1;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    if (on_main_worker) {
      st->worker_busy = false;
      st->worker_busy_since_ms = 0;
      st->worker_busy_key.clear();
    }
    auto &e = st->cache[target.cache_key];
    e.inflight = false;
    e.io_started_ms = 0;
    e.last_ok = ok;
    ++e.generation;
    if (on_main_worker && pinned_fd >= 0) {
      if (st->stopping) {
        fd_to_close_off_lock = pinned_fd;
      } else {
        if (e.dir_fd >= 0) fd_to_close_off_lock = e.dir_fd;
        e.dir_fd = pinned_fd;
      }
    }
    if (ok) {
      e.total_bytes = total;
      e.avail_bytes = avail;
      e.updated_ms = now;
      e.valid = true;
      if (fs_magic != 0) e.fs_magic = fs_magic;
      if (dev_id != 0) {
        e.dev_id = dev_id;
        st->dev_to_primary_key[dev_id] = target.cache_key;
        // Propagate fresh probe stats to sibling paths already known on dev_id.
        for (auto &kv : st->cache) {
          if (kv.first != target.cache_key && kv.second.dev_id == dev_id) {
            kv.second.total_bytes = total;
            kv.second.avail_bytes = avail;
            kv.second.updated_ms = now;
            kv.second.valid = true;
            kv.second.last_ok = true;
            if (fs_magic != 0) kv.second.fs_magic = fs_magic;
          }
        }
      }
    }
  }
  if (fd_to_close_off_lock >= 0) {
    ::close(fd_to_close_off_lock);
  }
  st->done_cv.notify_all();
}

void DiskQuotaProbeService::worker_loop(std::shared_ptr<State> st) {
  while (true) {
    PendingReq target;
    {
      std::unique_lock<std::mutex> lk(st->mu);
      st->req_cv.wait(lk, [&]() {
        return st->stopping || !st->pending_queue.empty();
      });
      if (st->stopping) break;
      target = std::move(st->pending_queue.front());
      st->pending_queue.pop_front();
    }
    run_single_probe(st, target, /*on_main_worker=*/true);
  }

  std::vector<int> leftover_fds;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    for (auto &kv : st->cache) {
      if (kv.second.dir_fd >= 0) {
        leftover_fds.push_back(kv.second.dir_fd);
        kv.second.dir_fd = -1;
      }
    }
    st->worker_exited = true;
  }
  for (int fd : leftover_fds) {
    ::close(fd);
  }
  st->exit_cv.notify_all();
}

DiskProbeResult DiskQuotaProbeService::probe(const std::string &dir_path,
                                             bool force_refresh) {
  const uint64_t now = steady_now_ms();
  // P26 (P0-12): NEVER invoke synchronous `::stat(dir_path)` on the FUSE caller
  // thread! Key strictly by path on the caller side; `st_dev` deduplication and
  // O_DIRECTORY fd pinning happen exclusively inside the isolated probe worker.
  const std::string ckey = "path:" + dir_path;
  std::unique_lock<std::mutex> lk(state_->mu);
  auto &ent = state_->cache[ckey];
  static constexpr unsigned long kFuseSuperMagic = 0x65735546UL;
  static constexpr unsigned long kTmpfsSuperMagic = 0x01021994UL;
  auto make_res = [](const CachedEntry &ce, bool abnormal, bool from_cache) {
    DiskProbeResult r;
    r.total_bytes = ce.total_bytes;
    r.avail_bytes = ce.avail_bytes;
    r.dev_id = ce.dev_id;
    r.fs_magic = ce.fs_magic;
    r.is_fuse_fs = (ce.fs_magic == kFuseSuperMagic);
    r.is_tmpfs = (ce.fs_magic == kTmpfsSuperMagic);
    r.abnormal = abnormal;
    r.from_cache = from_cache;
    return r;
  };
  if (!force_refresh && ent.valid &&
      now - ent.updated_ms <= state_->cache_ttl_ms) {
    state_->cache_hits.fetch_add(1, std::memory_order_relaxed);
    return make_res(ent, false, true);
  }
  // If this path shares a known st_dev with a sibling already refreshed within
  // TTL, serve immediately with zero syscall!
  if (!force_refresh && ent.dev_id != 0) {
    auto dit = state_->dev_to_primary_key.find(ent.dev_id);
    if (dit != state_->dev_to_primary_key.end()) {
      auto pit = state_->cache.find(dit->second);
      if (pit != state_->cache.end() && pit->second.valid &&
          now - pit->second.updated_ms <= state_->cache_ttl_ms) {
        ent.total_bytes = pit->second.total_bytes;
        ent.avail_bytes = pit->second.avail_bytes;
        ent.updated_ms = pit->second.updated_ms;
        ent.fs_magic = pit->second.fs_magic;
        ent.valid = true;
        state_->cache_hits.fetch_add(1, std::memory_order_relaxed);
        return make_res(ent, false, true);
      }
    }
  }
  // Real-time abnormal detection: if a probe for this exact path is already
  // hung past timeout_ms, fail-fast immediately without stalling the caller.
  if (is_abnormal_locked(ent, now, state_->timeout_ms)) {
    state_->abnormal_count.fetch_add(1, std::memory_order_relaxed);
    if (ent.valid) {
      return make_res(ent, true, true);
    }
    DiskProbeResult fb;
    fb.total_bytes = kConservativeFallbackAvailBytes;
    fb.avail_bytes = kConservativeFallbackAvailBytes;
    fb.abnormal = true;
    fb.from_cache = false;
    return fb;
  }

  bool spawn_escape_thread = false;
  if (!ent.inflight) {
    ent.inflight = true;
    ent.io_started_ms = now;
    // P29 (P0-15): Whenever the main probe worker is busy on a DIFFERENT path
    // (which may be a hung NFS/NVMe mount), dispatch immediately on a one-shot
    // helper thread if the main worker has been busy at all (>= 25ms or
    // >= timeout_ms/8) so a hung disk NEVER poisons or starves a healthy disk!
    const uint64_t escape_thresh_ms =
        std::min<uint64_t>(25ULL, std::max<uint64_t>(1ULL, state_->timeout_ms / 8));
    if (state_->worker_busy && state_->worker_busy_key != ckey &&
        state_->worker_busy_since_ms > 0 &&
        now >= state_->worker_busy_since_ms &&
        (now - state_->worker_busy_since_ms) >= escape_thresh_ms) {
      spawn_escape_thread = true;
    } else {
      state_->pending_queue.push_back(PendingReq{ckey, dir_path});
      state_->req_cv.notify_one();
    }
  }

  const uint64_t start_gen = ent.generation;
  if (spawn_escape_thread) {
    auto st = state_;
    PendingReq req{ckey, dir_path};
    lk.unlock();
    std::thread([st = std::move(st), req = std::move(req)]() {
      run_single_probe(st, req, /*on_main_worker=*/false);
    }).detach();
    lk.lock();
  }

  auto is_done_locked = [&]() -> bool {
    if (state_->stopping) return true;
    auto it = state_->cache.find(ckey);
    if (it == state_->cache.end()) return true;
    return !it->second.inflight && it->second.generation != start_gen;
  };

  // P29 (P0-15): Wait cooperatively via photon::thread_usleep when called
  // from a Photon fiber so OS vCPU threads never block on disk probes!
  // Also rescue queued requests onto an escape helper thread if the main
  // worker stalls on a different hung path mid-wait.
  const uint64_t wait_deadline_ms = steady_now_ms() + state_->timeout_ms;
  bool escaped_mid_wait = spawn_escape_thread;
  bool completed = is_done_locked();
  while (!completed) {
    const uint64_t cur_now = steady_now_ms();
    if (cur_now >= wait_deadline_ms) break;
    if (!escaped_mid_wait && state_->worker_busy &&
        state_->worker_busy_key != ckey) {
      // Remove from pending_queue if still queued behind a hung disk and run
      // immediately on an escape thread!
      bool pulled = false;
      for (auto qit = state_->pending_queue.begin();
           qit != state_->pending_queue.end(); ++qit) {
        if (qit->cache_key == ckey) {
          state_->pending_queue.erase(qit);
          pulled = true;
          break;
        }
      }
      if (pulled) {
        escaped_mid_wait = true;
        auto st = state_;
        PendingReq req{ckey, dir_path};
        lk.unlock();
        std::thread([st = std::move(st), req = std::move(req)]() {
          run_single_probe(st, req, /*on_main_worker=*/false);
        }).detach();
        lk.lock();
        completed = is_done_locked();
        if (completed) break;
      }
    }
    const uint64_t rem_ms = wait_deadline_ms - cur_now;
    const uint64_t slice_ms = std::min<uint64_t>(rem_ms, 20ULL);
    if (photon::CURRENT != nullptr) {
      lk.unlock();
      photon::thread_usleep(std::min<uint64_t>(slice_ms * 1000ULL, 5000ULL));
      lk.lock();
      completed = is_done_locked();
    } else {
      completed = state_->done_cv.wait_for(
          lk, std::chrono::milliseconds(slice_ms), is_done_locked);
    }
  }

  auto it = state_->cache.find(ckey);
  if (completed && it != state_->cache.end() && it->second.valid &&
      it->second.last_ok &&
      steady_now_ms() - it->second.updated_ms <=
          state_->cache_ttl_ms + state_->timeout_ms) {
    return make_res(it->second, false, false);
  }

  state_->abnormal_count.fetch_add(1, std::memory_order_relaxed);
  if (it != state_->cache.end() && it->second.valid) {
    return make_res(it->second, true, true);
  }
  DiskProbeResult fb;
  fb.total_bytes = kConservativeFallbackAvailBytes;
  fb.avail_bytes = kConservativeFallbackAvailBytes;
  fb.abnormal = true;
  fb.from_cache = false;
  return fb;
}

size_t DiskQuotaProbeService::release_idle_fds(uint64_t max_idle_ms) {
  const uint64_t now = steady_now_ms();
  std::vector<int> fds_to_close;
  {
    std::lock_guard<std::mutex> lk(state_->mu);
    for (auto &kv : state_->cache) {
      auto &e = kv.second;
      if (e.dir_fd >= 0 && !e.inflight &&
          (max_idle_ms == 0 ||
           (now >= e.updated_ms && (now - e.updated_ms) >= max_idle_ms))) {
        fds_to_close.push_back(e.dir_fd);
        e.dir_fd = -1;
      }
    }
  }
  for (int fd : fds_to_close) {
    ::close(fd);
  }
  return fds_to_close.size();
}

}  // namespace OssFileSystem

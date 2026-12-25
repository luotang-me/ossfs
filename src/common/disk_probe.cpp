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
#include <pthread.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <system_error>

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
                                                 uint64_t *avail,
                                                 uint64_t *total_inodes_out,
                                                 uint64_t *avail_inodes_out,
                                                 bool *mount_drifted_out) {
  if (mount_drifted_out) *mount_drifted_out = false;
  const uint64_t prev_dev = dev_id_out ? *dev_id_out : 0;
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
  // P49 (P0-A19, TosFuse disk_probe.cc:258-259): Also detect mountpoint drift
  // by checking path's current st_dev against the pinned fd's st_dev!
  if (sr == 0 && !opened_here && pinned_fd) {
    struct stat path_st {};
    if (::stat(path.c_str(), &path_st) == 0 && path_st.st_dev != st.st_dev) {
      if (mount_drifted_out) *mount_drifted_out = true;
      sr = -1;  // Force reopen onto new mountpoint.
    }
  }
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
      if (prev_dev != 0 && static_cast<uint64_t>(st.st_dev) != prev_dev &&
          mount_drifted_out) {
        *mount_drifted_out = true;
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
  if (prev_dev != 0 && static_cast<uint64_t>(st.st_dev) != prev_dev &&
      mount_drifted_out) {
    *mount_drifted_out = true;
  }
  if (dev_id_out) *dev_id_out = static_cast<uint64_t>(st.st_dev);
  if (fs_magic_out) *fs_magic_out = static_cast<unsigned long>(sfs.f_type);
  // P68 (G63-P1-06): Validate statvfs geometry (reject corrupted f_blocks==0 or
  // f_bavail > f_blocks) and populate both total_inodes & avail_inodes.
  if (svfs.f_blocks == 0 || svfs.f_bavail > svfs.f_blocks) {
    return false;
  }
  if (total_inodes_out) *total_inodes_out = static_cast<uint64_t>(svfs.f_files);
  if (avail_inodes_out) *avail_inodes_out = static_cast<uint64_t>(svfs.f_favail);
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
  try {
    worker_ = std::thread([st = std::move(st)]() { worker_loop(st); });
  } catch (const std::system_error &) {
    // P78 (G71-P2-08): Degrade gracefully if OS thread budget is exhausted.
    std::lock_guard<std::mutex> lk(state_->mu);
    state_->worker_exited = true;
  }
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
  uint64_t dev_id = 0;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    auto it = st->cache.find(target.cache_key);
    if (it != st->cache.end()) {
      it->second.io_started_ms = steady_now_ms();
      dev_id = it->second.dev_id;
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
  uint64_t total_inodes = 0;
  uint64_t avail_inodes = 0;
  unsigned long fs_magic = 0;
  bool mount_drifted = false;
  st->probe_runs.fetch_add(1, std::memory_order_relaxed);
  bool ok = false;
  if (st->using_custom_probe && st->probe_fn) {
    ok = st->probe_fn(target.dir_path, &total, &avail);
  } else {
    ok = probe_with_pinned_fd(target.dir_path,
                              on_main_worker ? &pinned_fd : nullptr, &dev_id,
                              &fs_magic, &total, &avail, &total_inodes,
                              &avail_inodes, &mount_drifted);
  }
  // P49 (P0-A19): Clamp probed budget to explicit container storage limit.
  const uint64_t storage_cap =
      st->storage_limit_bytes.load(std::memory_order_acquire);
  if (ok && storage_cap > 0) {
    total = std::min<uint64_t>(total, storage_cap);
    avail = std::min<uint64_t>(avail, storage_cap);
  }
  uint64_t now = steady_now_ms();

  int fd_to_close_off_lock = -1;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    auto &e = st->cache[target.cache_key];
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
      e.total_inodes = total_inodes;
      e.avail_inodes = avail_inodes;
      e.updated_ms = now;
      e.valid = true;
      e.mount_drifted = mount_drifted;
      if (fs_magic != 0) e.fs_magic = fs_magic;
      if (dev_id != 0) {
        e.dev_id = dev_id;
        st->dev_to_primary_key[dev_id] = target.cache_key;
        // Propagate fresh probe stats to sibling paths already known on dev_id.
        for (auto &kv : st->cache) {
          if (kv.first != target.cache_key && kv.second.dev_id == dev_id) {
            kv.second.total_bytes = total;
            kv.second.avail_bytes = avail;
            kv.second.total_inodes = total_inodes;
            kv.second.avail_inodes = avail_inodes;
            kv.second.updated_ms = now;
            kv.second.valid = true;
            kv.second.last_ok = true;
            if (fs_magic != 0) kv.second.fs_magic = fs_magic;
          }
        }
      }
    }
    e.last_ok = ok;
    // P49 (P0-A19, TosFuse disk_probe.cc:119-129): Keep `inflight` &
    // `worker_busy` active across `::close(fd_to_close_off_lock)` so a hung
    // NFS/FUSE close() is properly caught by abnormal-timeout detection!
    if (fd_to_close_off_lock < 0) {
      if (on_main_worker) {
        st->worker_busy = false;
        st->worker_busy_since_ms = 0;
        st->worker_busy_key.clear();
      }
      e.inflight = false;
      e.io_started_ms = 0;
      ++e.generation;
    } else {
      e.io_started_ms = now;
    }
  }
  if (fd_to_close_off_lock >= 0) {
    ::close(fd_to_close_off_lock);
    std::lock_guard<std::mutex> lk(st->mu);
    if (on_main_worker) {
      st->worker_busy = false;
      st->worker_busy_since_ms = 0;
      st->worker_busy_key.clear();
    }
    auto it = st->cache.find(target.cache_key);
    if (it != st->cache.end()) {
      it->second.inflight = false;
      it->second.io_started_ms = 0;
      ++it->second.generation;
    }
  }
  st->done_cv.notify_all();
}

void DiskQuotaProbeService::worker_loop(std::shared_ptr<State> st) {
#ifdef __linux__
  (void)::pthread_setname_np(::pthread_self(), "ossfs2-dprobe");
#endif
  while (true) {
    PendingReq target;
    bool has_target = false;
    std::vector<int> fds_to_close;
    {
      std::unique_lock<std::mutex> lk(st->mu);
      st->req_cv.wait(lk, [&]() {
        return st->stopping || !st->pending_queue.empty() ||
               !st->pending_close_fds.empty();
      });
      if (!st->pending_close_fds.empty()) {
        fds_to_close.swap(st->pending_close_fds);
      }
      if (!st->stopping && !st->pending_queue.empty()) {
        target = std::move(st->pending_queue.front());
        st->pending_queue.pop_front();
        has_target = true;
      } else if (st->stopping && fds_to_close.empty()) {
        break;
      }
    }
    for (int fd : fds_to_close) {
      ::close(fd);
    }
    if (has_target) {
      run_single_probe(st, target, /*on_main_worker=*/true);
    }
  }

  std::vector<int> leftover_fds;
  {
    std::lock_guard<std::mutex> lk(st->mu);
    leftover_fds.swap(st->pending_close_fds);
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
  auto make_res = [cap = state_->storage_limit_bytes.load(
                       std::memory_order_acquire)](const CachedEntry &ce,
                                                   bool abnormal,
                                                   bool from_cache) {
    DiskProbeResult r;
    r.total_bytes = cap > 0 ? std::min<uint64_t>(ce.total_bytes, cap)
                            : ce.total_bytes;
    r.avail_bytes = cap > 0 ? std::min<uint64_t>(ce.avail_bytes, cap)
                            : ce.avail_bytes;
    r.total_inodes = ce.total_inodes;
    r.avail_inodes = ce.avail_inodes;
    r.dev_id = ce.dev_id;
    r.fs_magic = ce.fs_magic;
    r.is_fuse_fs = (ce.fs_magic == kFuseSuperMagic);
    r.is_tmpfs = (ce.fs_magic == kTmpfsSuperMagic);
    r.abnormal = abnormal;
    r.from_cache = from_cache;
    r.mount_drifted = ce.mount_drifted;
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
        ent.total_inodes = pit->second.total_inodes;
        ent.avail_inodes = pit->second.avail_inodes;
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
    for (auto qit = state_->pending_queue.begin();
         qit != state_->pending_queue.end();) {
      if (qit->cache_key == ckey) {
        qit = state_->pending_queue.erase(qit);
        ent.inflight = false;
        ent.io_started_ms = 0;
      } else {
        ++qit;
      }
    }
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

  auto try_claim_escape_slot = [&]() -> bool {
    uint32_t cur = state_->active_escape_threads.load(std::memory_order_acquire);
    while (cur < State::kMaxEscapeThreads) {
      if (state_->active_escape_threads.compare_exchange_weak(
              cur, cur + 1, std::memory_order_acq_rel)) {
        return true;
      }
    }
    return false;
  };

  bool spawn_escape_thread = false;
  if (!ent.inflight) {
    ent.inflight = true;
    ent.io_started_ms = now;
    // P29 (P0-15) + P57 (N-P0-10): When the main probe worker is busy on a
    // different path, rescue onto a STRICTLY BOUNDED escape thread slot (max 2)
    // so hung multi-disk mounts can NEVER leak unbounded D-state threads!
    const uint64_t escape_thresh_ms =
        std::min<uint64_t>(25ULL, std::max<uint64_t>(1ULL, state_->timeout_ms / 8));
    if (state_->worker_busy && state_->worker_busy_key != ckey &&
        state_->worker_busy_since_ms > 0 &&
        now >= state_->worker_busy_since_ms &&
        (now - state_->worker_busy_since_ms) >= escape_thresh_ms &&
        try_claim_escape_slot()) {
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
    try {
      std::thread([st = std::move(st), req = std::move(req)]() {
        struct EscapeSlotRelease {
          std::shared_ptr<State> s;
          ~EscapeSlotRelease() {
            s->active_escape_threads.fetch_sub(1, std::memory_order_release);
          }
        } rel{st};
        run_single_probe(st, req, /*on_main_worker=*/false);
      }).detach();
      lk.lock();
    } catch (const std::system_error &) {
      // P78 (G71-P2-08): Roll back escape slot and re-queue on main worker so
      // `ent.inflight` never wedges permanently on EAGAIN thread exhaustion.
      state_->active_escape_threads.fetch_sub(1, std::memory_order_release);
      lk.lock();
      spawn_escape_thread = false;
      state_->pending_queue.push_back(PendingReq{ckey, dir_path});
      state_->req_cv.notify_one();
    }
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
      if (pulled && try_claim_escape_slot()) {
        escaped_mid_wait = true;
        auto st = state_;
        PendingReq req{ckey, dir_path};
        lk.unlock();
        try {
          std::thread([st = std::move(st), req = std::move(req)]() {
            struct EscapeSlotRelease {
              std::shared_ptr<State> s;
              ~EscapeSlotRelease() {
                s->active_escape_threads.fetch_sub(1, std::memory_order_release);
              }
            } rel{st};
            run_single_probe(st, req, /*on_main_worker=*/false);
          }).detach();
          lk.lock();
        } catch (const std::system_error &) {
          state_->active_escape_threads.fetch_sub(1, std::memory_order_release);
          lk.lock();
          state_->pending_queue.push_front(PendingReq{ckey, dir_path});
          state_->req_cv.notify_one();
        }
        completed = is_done_locked();
        if (completed) break;
      } else if (pulled) {
        // Escape thread cap reached: keep queued on main worker rather than
        // spawning unbounded D-state threads.
        state_->pending_queue.push_front(PendingReq{ckey, dir_path});
        escaped_mid_wait = true;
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
  // P68 (G63-P1-06): Purge timed-out queued entry so stale requests do not
  // accumulate indefinitely behind a wedged filesystem.
  for (auto qit = state_->pending_queue.begin();
       qit != state_->pending_queue.end();) {
    if (qit->cache_key == ckey) {
      qit = state_->pending_queue.erase(qit);
      if (it != state_->cache.end()) {
        it->second.inflight = false;
        it->second.io_started_ms = 0;
      }
    } else {
      ++qit;
    }
  }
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
  size_t queued = 0;
  {
    std::lock_guard<std::mutex> lk(state_->mu);
    for (auto &kv : state_->cache) {
      auto &e = kv.second;
      if (e.dir_fd >= 0 && !e.inflight &&
          (max_idle_ms == 0 ||
           (now >= e.updated_ms && (now - e.updated_ms) >= max_idle_ms))) {
        // P57 (N-P0-10): Offload ::close(fd) to the isolated background probe
        // worker so maintenance callers never block in D-state on a hung mount.
        state_->pending_close_fds.push_back(e.dir_fd);
        e.dir_fd = -1;
        ++queued;
      }
    }
  }
  if (queued > 0) {
    state_->req_cv.notify_one();
  }
  return queued;
}

}  // namespace OssFileSystem

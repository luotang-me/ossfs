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
#include <sys/statvfs.h>
#include <unistd.h>

#include <chrono>

namespace OssFileSystem {

uint64_t DiskQuotaProbeService::steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool DiskQuotaProbeService::default_fstatvfs_probe(const std::string &path,
                                                   uint64_t *total,
                                                   uint64_t *avail) {
  int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  struct statvfs st {};
  int r = ::fstatvfs(fd, &st);
  ::close(fd);
  if (r != 0) return false;
  uint64_t fr = st.f_frsize > 0 ? st.f_frsize : st.f_bsize;
  *total = static_cast<uint64_t>(st.f_blocks) * fr;
  *avail = static_cast<uint64_t>(st.f_bavail) * fr;
  return true;
}

DiskQuotaProbeService::DiskQuotaProbeService(uint64_t cache_ttl_ms,
                                             uint64_t timeout_ms,
                                             ProbeFn custom_probe)
    : state_(std::make_shared<State>()) {
  state_->cache_ttl_ms = cache_ttl_ms;
  state_->timeout_ms = timeout_ms > 0 ? timeout_ms : 1000;
  state_->probe_fn =
      custom_probe ? std::move(custom_probe) : &default_fstatvfs_probe;
  auto st = state_;
  worker_ = std::thread([st = std::move(st)]() { worker_loop(st); });
}

DiskQuotaProbeService::~DiskQuotaProbeService() {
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
    lk.unlock();
    if (exited) {
      worker_.join();
    } else {
      // A real probe is genuinely hung on a dead NFS/NVMe mount; detach
      // safely (worker holds its own shared_ptr<State> so zero UAF).
      worker_.detach();
    }
  }
}

DiskQuotaProbeService &DiskQuotaProbeService::global() {
  static DiskQuotaProbeService instance;
  return instance;
}

void DiskQuotaProbeService::worker_loop(std::shared_ptr<State> st) {
  while (true) {
    std::string target;
    {
      std::unique_lock<std::mutex> lk(st->mu);
      st->req_cv.wait(lk, [&]() {
        return st->stopping || !st->pending_queue.empty();
      });
      if (st->stopping) break;
      target = std::move(st->pending_queue.front());
      st->pending_queue.pop_front();
    }

    uint64_t total = 0;
    uint64_t avail = 0;
    st->probe_runs.fetch_add(1, std::memory_order_relaxed);
    bool ok = st->probe_fn(target, &total, &avail);
    uint64_t now = steady_now_ms();

    {
      std::lock_guard<std::mutex> lk(st->mu);
      auto &e = st->cache[target];
      e.inflight = false;
      if (ok) {
        e.total_bytes = total;
        e.avail_bytes = avail;
        e.updated_ms = now;
        e.valid = true;
      }
    }
    st->done_cv.notify_all();
  }

  {
    std::lock_guard<std::mutex> lk(st->mu);
    st->worker_exited = true;
  }
  st->exit_cv.notify_all();
}

DiskProbeResult DiskQuotaProbeService::probe(const std::string &dir_path,
                                             bool force_refresh) {
  const uint64_t now = steady_now_ms();
  std::unique_lock<std::mutex> lk(state_->mu);
  auto &ent = state_->cache[dir_path];
  if (!force_refresh && ent.valid &&
      now - ent.updated_ms <= state_->cache_ttl_ms) {
    state_->cache_hits.fetch_add(1, std::memory_order_relaxed);
    return DiskProbeResult{ent.total_bytes, ent.avail_bytes, false, true};
  }

  if (!ent.inflight) {
    ent.inflight = true;
    state_->pending_queue.push_back(dir_path);
    state_->req_cv.notify_one();
  }

  const uint64_t start_updated = ent.updated_ms;
  const bool completed = state_->done_cv.wait_for(
      lk, std::chrono::milliseconds(state_->timeout_ms), [&]() {
        if (state_->stopping) return true;
        auto it = state_->cache.find(dir_path);
        if (it == state_->cache.end()) return true;
        return !it->second.inflight &&
               (it->second.updated_ms != start_updated || !it->second.valid);
      });

  auto it = state_->cache.find(dir_path);
  if (completed && it != state_->cache.end() && it->second.valid &&
      steady_now_ms() - it->second.updated_ms <=
          state_->cache_ttl_ms + state_->timeout_ms) {
    return DiskProbeResult{it->second.total_bytes, it->second.avail_bytes,
                           false, false};
  }

  state_->abnormal_count.fetch_add(1, std::memory_order_relaxed);
  if (it != state_->cache.end() && it->second.valid) {
    return DiskProbeResult{it->second.total_bytes, it->second.avail_bytes, true,
                           true};
  }
  return DiskProbeResult{kConservativeFallbackAvailBytes,
                         kConservativeFallbackAvailBytes, true, false};
}

}  // namespace OssFileSystem

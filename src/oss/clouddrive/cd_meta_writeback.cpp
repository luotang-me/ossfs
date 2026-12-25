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

#include "oss/clouddrive/cd_meta_writeback.h"

#include <photon/thread/thread.h>

#include <algorithm>
#include <chrono>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

DirectoryRenameScheduler::Result DirectoryRenameScheduler::execute(
    const std::string &src_marker, const std::string &dst_marker,
    const std::vector<std::pair<std::string, std::string>> &child_moves,
    size_t total_workers, const MarkerFn &create_dst_marker,
    const MoveChildFn &move_child, const MarkerFn &delete_src_marker,
    const ParallelRunFn &parallel_run) {
  return execute_with_nested_barriers(
      src_marker, dst_marker, /*nested_dir_markers=*/{}, child_moves,
      total_workers, /*has_live_open_descendants=*/false, create_dst_marker,
      move_child, delete_src_marker, &DirectoryRenamePool::global(),
      parallel_run);
}

DirectoryRenameScheduler::Result
DirectoryRenameScheduler::execute_with_nested_barriers(
    const std::string &src_marker, const std::string &dst_marker,
    const std::vector<std::pair<std::string, std::string>> &nested_dir_markers,
    const std::vector<std::pair<std::string, std::string>> &child_moves,
    size_t total_workers, bool has_live_open_descendants,
    const MarkerFn &create_dst_marker, const MoveChildFn &move_child,
    const MarkerFn &delete_src_marker, DirectoryRenamePool *shared_pool,
    const ParallelRunFn &parallel_run) {
  Result res;
  // Barrier 1a: create destination root directory marker BEFORE children.
  if (create_dst_marker && !dst_marker.empty()) {
    int mr = create_dst_marker(dst_marker);
    if (mr < 0) {
      res.err = mr;
      return res;
    }
    res.dst_marker_created = true;
  }

  // Barrier 1b: create nested destination subdirectory markers shallow-to-deep
  // so every child's destination parent prefix is visible before copy.
  std::vector<std::pair<std::string, std::string>> sorted_nested =
      nested_dir_markers;
  auto path_depth = [](const std::string &p) -> size_t {
    return static_cast<size_t>(std::count(p.begin(), p.end(), '/'));
  };
  std::sort(sorted_nested.begin(), sorted_nested.end(),
            [&](const auto &a, const auto &b) {
              size_t da = path_depth(a.second);
              size_t db = path_depth(b.second);
              if (da != db) return da < db;
              return a.second < b.second;
            });
  if (create_dst_marker) {
    for (const auto &nm : sorted_nested) {
      if (nm.second.empty()) continue;
      int mr = create_dst_marker(nm.second);
      if (mr < 0) {
        res.err = mr;
        return res;
      }
      res.nested_dst_markers_created++;
    }
  }

  // Phase 2: bounded parallel child moves via process-shared DirectoryRenamePool
  // quota, or synchronous sequential fallback when live open descendants exist.
  const size_t bound = compute_worker_bound(total_workers);
  const size_t k =
      has_live_open_descendants
          ? 1u
          : std::min<size_t>(std::max<size_t>(1, child_moves.size()), bound);
  if (has_live_open_descendants) {
    res.sync_fallback_used = true;
  }
  DirectoryRenamePool *pool =
      shared_pool ? shared_pool : &DirectoryRenamePool::global();

  std::atomic<size_t> next_idx{0};
  std::atomic<int> first_err{0};
  std::atomic<size_t> moved{0};
  std::atomic<size_t> active{0};
  std::atomic<size_t> peak_active{0};

  auto worker = [&]() {
    while (first_err.load(std::memory_order_acquire) == 0) {
      size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
      if (i >= child_moves.size()) break;
      pool->acquire_slot();
      size_t cur = active.fetch_add(1, std::memory_order_acq_rel) + 1;
      size_t prev_peak = peak_active.load(std::memory_order_relaxed);
      while (cur > prev_peak &&
             !peak_active.compare_exchange_weak(prev_peak, cur,
                                                std::memory_order_relaxed)) {
      }
      int r = move_child ? move_child(child_moves[i].first,
                                      child_moves[i].second)
                         : 0;
      active.fetch_sub(1, std::memory_order_acq_rel);
      pool->release_slot();
      if (r < 0) {
        int exp = 0;
        first_err.compare_exchange_strong(exp, r, std::memory_order_acq_rel);
        break;
      }
      moved.fetch_add(1, std::memory_order_relaxed);
    }
  };

  if (k <= 1 || child_moves.size() <= 1) {
    worker();
  } else if (parallel_run) {
    parallel_run(k, worker);
  } else {
    std::vector<std::thread> threads;
    threads.reserve(k);
    for (size_t w = 0; w < k; ++w) {
      threads.emplace_back(worker);
    }
    for (auto &t : threads) t.join();
  }

  res.children_moved = moved.load(std::memory_order_relaxed);
  res.max_concurrency_used = peak_active.load(std::memory_order_relaxed);
  res.err = first_err.load(std::memory_order_acquire);
  if (res.err < 0) {
    return res;
  }

  // Barrier 3a: delete nested source subdirectory markers deep-to-shallow ONLY
  // AFTER all leaf children have succeeded.
  if (delete_src_marker) {
    for (auto it = sorted_nested.rbegin(); it != sorted_nested.rend(); ++it) {
      if (it->first.empty()) continue;
      int dr = delete_src_marker(it->first);
      if (dr < 0) {
        res.err = dr;
        return res;
      }
      res.nested_src_markers_deleted++;
    }
  }

  // Barrier 3b: delete source root marker LAST.
  if (delete_src_marker && !src_marker.empty()) {
    int dr = delete_src_marker(src_marker);
    if (dr < 0) {
      res.err = dr;
      return res;
    }
    res.src_marker_deleted = true;
  }
  return res;
}

uint64_t MetadataWritebackCache::steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

MetadataWritebackCache::MetadataWritebackCache(FlushFn flush_fn,
                                               uint64_t flush_delay_ms,
                                               uint64_t max_memory_bytes,
                                               ThreadWrapFn thread_wrap)
    : flush_fn_(std::move(flush_fn)),
      flush_delay_ms_(flush_delay_ms),
      entry_budget_bytes_((max_memory_bytes * 80ULL) / 100ULL),
      inflight_budget_bytes_(std::max<uint64_t>(
          4096ULL, (max_memory_bytes * 20ULL) / 100ULL)) {
  worker_ = std::thread([this, wrap = std::move(thread_wrap)]() {
    if (wrap) {
      wrap([this]() { worker_loop(); });
    } else {
      worker_loop();
    }
  });
}

MetadataWritebackCache::~MetadataWritebackCache() {
  if (!abort_on_stop_.load(std::memory_order_acquire)) {
    (void)drain_all();
  }
  stop();
}

void MetadataWritebackCache::stop() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    stopping_ = true;
  }
  cv_.notify_all();
  done_cv_.notify_all();
  if (worker_.joinable()) {
    worker_.join();
  }
}

void MetadataWritebackCache::set_full_flush_fn(FullFlushFn fn) {
  std::lock_guard<std::mutex> lk(mu_);
  full_flush_fn_ = std::move(fn);
}

bool MetadataWritebackCache::enqueue_delta_locked(
    const std::string &path, const std::function<void(FullMetaDelta &)> &apply,
    uint64_t extra_bytes) {
  if (stopping_) return false;
  abort_on_stop_.store(false, std::memory_order_release);
  const uint64_t now = steady_now_ms();
  const uint64_t cur_dep =
      data_epochs_.count(path) ? data_epochs_.at(path) : 0ULL;
  auto it = pending_.find(path);
  if (it != pending_.end()) {
    if (extra_bytes > 0 && entry_budget_bytes_ > 0 &&
        entry_bytes_ + extra_bytes > entry_budget_bytes_) {
      // P41-12: Wake worker immediately when entry budget pressure rejects writes!
      cv_.notify_all();
      return false;
    }
    const uint64_t old_est = it->second.est_bytes;
    apply(it->second.meta);
    it->second.generation = next_gen_++;
    it->second.data_epoch = cur_dep;
    it->second.due_ms = now + flush_delay_ms_;
    // P57 (N-P1-16): Recompute exact entry byte footprint so repeated
    // overwrites of the same xattr key never leak entry_bytes_!
    uint64_t new_est = path.size() + sizeof(PendingDelta) + 64;
    for (const auto &kv : it->second.meta.xattr_sets) {
      new_est += kv.first.size() + kv.second.size() + 32;
    }
    for (const auto &k : it->second.meta.xattr_removes) {
      new_est += k.size() + 16;
    }
    entry_bytes_ = (entry_bytes_ >= old_est) ? (entry_bytes_ - old_est) : 0;
    it->second.est_bytes = new_est;
    entry_bytes_ += new_est;
    coalesced_.fetch_add(1, std::memory_order_relaxed);
    cv_.notify_one();
    return true;
  }
  const uint64_t est = path.size() + sizeof(PendingDelta) + 64 + extra_bytes;
  if (entry_budget_bytes_ > 0 && entry_bytes_ + est > entry_budget_bytes_) {
    cv_.notify_all();
    return false;
  }
  PendingDelta pd;
  apply(pd.meta);
  pd.generation = next_gen_++;
  pd.data_epoch = cur_dep;
  pd.due_ms = now + flush_delay_ms_;
  pd.est_bytes = est;
  pending_.emplace(path, std::move(pd));
  entry_bytes_ += est;
  enqueued_.fetch_add(1, std::memory_order_relaxed);
  cv_.notify_one();
  return true;
}

bool MetadataWritebackCache::enqueue_times(const std::string &path,
                                           int64_t mtime_ms,
                                           int64_t atime_ms) {
  if (path.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [mtime_ms, atime_ms, g](FullMetaDelta &d) {
        const bool had_times = d.has_times;
        d.has_times = true;
        if (!had_times || mtime_ms >= 0) {
          d.mtime_ms = mtime_ms;
        }
        if (!had_times || atime_ms > 0) {
          d.atime_ms = atime_ms;
        }
        d.times_gen = g;
        struct timespec cnow {};
        clock_gettime(CLOCK_REALTIME, &cnow);
        d.has_ctime = true;
        d.ctime_ms = static_cast<int64_t>(cnow.tv_sec) * 1000LL +
                     cnow.tv_nsec / 1000000LL;
        d.ctime_gen = g;
      },
      0);
}

bool MetadataWritebackCache::enqueue_mode(const std::string &path,
                                          mode_t mode) {
  if (path.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [mode, g](FullMetaDelta &d) {
        d.has_mode = true;
        d.mode = mode;
        d.mode_gen = g;
        struct timespec cnow {};
        clock_gettime(CLOCK_REALTIME, &cnow);
        d.has_ctime = true;
        d.ctime_ms = static_cast<int64_t>(cnow.tv_sec) * 1000LL +
                     cnow.tv_nsec / 1000000LL;
        d.ctime_gen = g;
      },
      0);
}

bool MetadataWritebackCache::enqueue_owner(const std::string &path, uid_t uid,
                                           gid_t gid) {
  if (path.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [uid, gid, g](FullMetaDelta &d) {
        d.has_owner = true;
        d.uid = uid;
        d.gid = gid;
        d.owner_gen = g;
        struct timespec cnow {};
        clock_gettime(CLOCK_REALTIME, &cnow);
        d.has_ctime = true;
        d.ctime_ms = static_cast<int64_t>(cnow.tv_sec) * 1000LL +
                     cnow.tv_nsec / 1000000LL;
        d.ctime_gen = g;
      },
      0);
}

bool MetadataWritebackCache::enqueue_xattr_set(const std::string &path,
                                               const std::string &key,
                                               const std::string &value) {
  if (path.empty() || key.empty()) return false;
  // P64 (G63-P0-13): Pre-check 8 KiB wire-header budget before queuing so
  // oversized xattr sets fail fast instead of failing asynchronously later.
  constexpr size_t kMaxXattrWireBudget = 8192ULL;
  if (key.size() + value.size() > kMaxXattrWireBudget) return false;
  std::lock_guard<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    size_t est = key.size() + value.size();
    for (const auto &kv : pit->second.meta.xattr_sets) {
      if (kv.first == key) continue;
      est += kv.first.size() + kv.second.size();
    }
    if (est > kMaxXattrWireBudget) return false;
  }
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [&key, &value, g](FullMetaDelta &d) {
        d.xattr_removes.erase(key);
        d.xattr_sets[key] = value;
        d.xattr_gen = g;
        struct timespec cnow {};
        clock_gettime(CLOCK_REALTIME, &cnow);
        d.has_ctime = true;
        d.ctime_ms = static_cast<int64_t>(cnow.tv_sec) * 1000LL +
                     cnow.tv_nsec / 1000000LL;
        d.ctime_gen = g;
      },
      key.size() + value.size() + 32);
}

bool MetadataWritebackCache::enqueue_xattr_remove(const std::string &path,
                                                  const std::string &key) {
  if (path.empty() || key.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [&key, g](FullMetaDelta &d) {
        d.xattr_sets.erase(key);
        d.xattr_removes.insert(key);
        d.xattr_gen = g;
        struct timespec cnow {};
        clock_gettime(CLOCK_REALTIME, &cnow);
        d.has_ctime = true;
        d.ctime_ms = static_cast<int64_t>(cnow.tv_sec) * 1000LL +
                     cnow.tv_nsec / 1000000LL;
        d.ctime_gen = g;
      },
      key.size() + 16);
}

bool MetadataWritebackCache::enqueue_dir_marker(const std::string &path) {
  if (path.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [g](FullMetaDelta &d) {
        d.has_dir_marker = true;
        d.dir_marker_gen = g;
      },
      0);
}

uint64_t MetadataWritebackCache::advance_data_epoch(const std::string &path) {
  std::lock_guard<std::mutex> lk(mu_);
  // P33-17: Bound `data_epochs_` map so long-lived daemons never leak memory.
  if (data_epochs_.size() > 65536 && data_epochs_.find(path) == data_epochs_.end()) {
    for (auto it = data_epochs_.begin();
         it != data_epochs_.end() && data_epochs_.size() > 32768;) {
      if (pending_.find(it->first) == pending_.end() &&
          inflight_gen_.find(it->first) == inflight_gen_.end()) {
        it = data_epochs_.erase(it);
      } else {
        ++it;
      }
    }
  }
  return ++data_epochs_[path];
}

uint64_t MetadataWritebackCache::current_data_epoch(
    const std::string &path) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = data_epochs_.find(path);
  return (it == data_epochs_.end()) ? 0ULL : it->second;
}

bool MetadataWritebackCache::peek_pending(const std::string &path,
                                          FullMetaDelta *out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  auto iit = inflight_meta_.find(path);
  if (pit == pending_.end() && iit == inflight_meta_.end()) return false;
  if (!out) return true;
  if (iit != inflight_meta_.end() && pit == pending_.end()) {
    *out = iit->second;
    return true;
  }
  if (pit != pending_.end() && iit == inflight_meta_.end()) {
    *out = pit->second.meta;
    return true;
  }
  // P29 (NEW-P0-10): Merge in-flight delta underneath newer pending delta so
  // RYOW stat()/getxattr() never observes stale values during HTTP RTT!
  FullMetaDelta merged = iit->second;
  const FullMetaDelta &p = pit->second.meta;
  if (p.has_times && (!merged.has_times || p.times_gen >= merged.times_gen)) {
    const bool had_times = merged.has_times;
    merged.has_times = true;
    if (!had_times || p.mtime_ms >= 0) {
      merged.mtime_ms = p.mtime_ms;
    }
    if (!had_times || p.atime_ms > 0) {
      merged.atime_ms = p.atime_ms;
    }
    merged.times_gen = p.times_gen;
  }
  if (p.has_ctime && (!merged.has_ctime || p.ctime_gen >= merged.ctime_gen)) {
    merged.has_ctime = true;
    merged.ctime_ms = p.ctime_ms;
    merged.ctime_gen = p.ctime_gen;
  }
  if (p.has_mode && (!merged.has_mode || p.mode_gen >= merged.mode_gen)) {
    merged.has_mode = true;
    merged.mode = p.mode;
    merged.mode_gen = p.mode_gen;
  }
  if (p.has_owner && (!merged.has_owner || p.owner_gen >= merged.owner_gen)) {
    merged.has_owner = true;
    merged.uid = p.uid;
    merged.gid = p.gid;
    merged.owner_gen = p.owner_gen;
  }
  if (p.has_dir_marker) {
    merged.has_dir_marker = true;
    merged.dir_marker_gen = std::max(merged.dir_marker_gen, p.dir_marker_gen);
  }
  for (const auto &kv : p.xattr_sets) {
    merged.xattr_removes.erase(kv.first);
    merged.xattr_sets[kv.first] = kv.second;
  }
  for (const auto &rk : p.xattr_removes) {
    merged.xattr_sets.erase(rk);
    merged.xattr_removes.insert(rk);
  }
  *out = std::move(merged);
  return true;
}

bool MetadataWritebackCache::peek_queued_only(const std::string &path,
                                              FullMetaDelta *out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit == pending_.end()) return false;
  if (out) *out = pit->second.meta;
  return true;
}

static void wait_done_cooperative(std::condition_variable &cv,
                                  std::unique_lock<std::mutex> &lk,
                                  const std::function<bool()> &pred) {
  if (photon::CURRENT != nullptr) {
    uint64_t sleep_us = 200;
    while (!pred()) {
      lk.unlock();
      photon::thread_usleep(sleep_us);
      if (sleep_us < 2000) sleep_us = std::min<uint64_t>(sleep_us * 2, 2000);
      lk.lock();
    }
  } else {
    cv.wait(lk, pred);
  }
}

static bool wait_done_cooperative_for(std::condition_variable &cv,
                                      std::unique_lock<std::mutex> &lk,
                                      uint64_t timeout_ms,
                                      const std::function<bool()> &pred) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  if (photon::CURRENT != nullptr) {
    uint64_t sleep_us = 200;
    while (!pred()) {
      if (std::chrono::steady_clock::now() >= deadline) return false;
      lk.unlock();
      photon::thread_usleep(sleep_us);
      if (sleep_us < 2000) sleep_us = std::min<uint64_t>(sleep_us * 2, 2000);
      lk.lock();
    }
    return true;
  }
  return cv.wait_until(lk, deadline, pred);
}

static uint64_t estimate_delta_bytes(const std::string &path,
                                     const FullMetaDelta &m) {
  uint64_t est = path.size() + sizeof(FullMetaDelta) + 64;
  for (const auto &kv : m.xattr_sets) {
    est += kv.first.size() + kv.second.size() + 32;
  }
  for (const auto &k : m.xattr_removes) {
    est += k.size() + 16;
  }
  return est;
}

bool MetadataWritebackCache::freeze_for_put(const std::string &path,
                                            FullMetaDelta *frozen_out,
                                            uint64_t *new_data_epoch_out,
                                            uint64_t timeout_ms) {
  if (frozen_out) *frozen_out = FullMetaDelta{};
  if (path.empty()) return false;
  std::unique_lock<std::mutex> lk(mu_);
  // Fence any in-flight metadata-only flush first so an older CopyObject
  // REPLACE cannot race with the upcoming PutObject/MPU.
  const uint64_t new_epoch = ++data_epochs_[path];
  if (new_data_epoch_out) *new_data_epoch_out = new_epoch;
  (void)wait_done_cooperative_for(done_cv_, lk, timeout_ms, [&]() {
    return stopping_ || inflight_gen_.find(path) == inflight_gen_.end();
  });
  auto pit = pending_.find(path);
  if (pit == pending_.end()) return false;
  if (frozen_out) *frozen_out = std::move(pit->second.meta);
  entry_bytes_ = (entry_bytes_ >= pit->second.est_bytes)
                     ? (entry_bytes_ - pit->second.est_bytes)
                     : 0;
  pending_.erase(pit);
  return true;
}

void MetadataWritebackCache::mark_data_dirty(const std::string &path) {
  if (path.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  data_dirty_paths_[path]++;
}

void MetadataWritebackCache::mark_data_clean(const std::string &path) {
  if (path.empty()) return;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = data_dirty_paths_.find(path);
    if (it != data_dirty_paths_.end()) {
      if (it->second <= 1) {
        data_dirty_paths_.erase(it);
      } else {
        it->second--;
      }
    }
  }
  cv_.notify_all();
}

void MetadataWritebackCache::restore_frozen_delta(const std::string &path,
                                                  const FullMetaDelta &frozen,
                                                  bool include_times) {
  if (path.empty()) return;
  const bool any_field =
      (include_times && (frozen.has_times || frozen.has_ctime)) ||
      frozen.has_mode || frozen.has_owner || !frozen.xattr_sets.empty() ||
      !frozen.xattr_removes.empty();
  if (!any_field) return;
  std::lock_guard<std::mutex> lk(mu_);
  if (stopping_) return;
  const uint64_t now = steady_now_ms();
  const uint64_t cur_dep =
      data_epochs_.count(path) ? data_epochs_.at(path) : 0ULL;
  auto it = pending_.find(path);
  if (it == pending_.end()) {
    FullMetaDelta filtered;
    if (include_times && frozen.has_times) {
      filtered.has_times = true;
      filtered.mtime_ms = frozen.mtime_ms;
      filtered.atime_ms = frozen.atime_ms;
      filtered.times_gen = frozen.times_gen;
    }
    if (include_times && frozen.has_ctime) {
      filtered.has_ctime = true;
      filtered.ctime_ms = frozen.ctime_ms;
      filtered.ctime_gen = frozen.ctime_gen;
    }
    if (frozen.has_mode) {
      filtered.has_mode = true;
      filtered.mode = frozen.mode;
      filtered.mode_gen = frozen.mode_gen;
    }
    if (frozen.has_owner) {
      filtered.has_owner = true;
      filtered.uid = frozen.uid;
      filtered.gid = frozen.gid;
      filtered.owner_gen = frozen.owner_gen;
    }
    filtered.xattr_sets = frozen.xattr_sets;
    filtered.xattr_removes = frozen.xattr_removes;
    filtered.xattr_gen = frozen.xattr_gen;
    PendingDelta pd;
    pd.est_bytes = estimate_delta_bytes(path, filtered);
    pd.meta = std::move(filtered);
    pd.generation = next_gen_++;
    pd.data_epoch = cur_dep;
    pd.due_ms = now;
    entry_bytes_ += pd.est_bytes;
    pending_.emplace(path, std::move(pd));
  } else {
    auto &dst = it->second.meta;
    if (include_times && frozen.has_times) {
      if (!dst.has_times || frozen.times_gen > dst.times_gen) {
        const bool had_times = dst.has_times;
        dst.has_times = true;
        if (!had_times || frozen.mtime_ms >= 0) {
          dst.mtime_ms = frozen.mtime_ms;
        }
        if (!had_times || frozen.atime_ms > 0) {
          dst.atime_ms = frozen.atime_ms;
        }
        dst.times_gen = frozen.times_gen;
      } else {
        if (dst.mtime_ms < 0 && frozen.mtime_ms >= 0) {
          dst.mtime_ms = frozen.mtime_ms;
        }
        if (dst.atime_ms <= 0 && frozen.atime_ms > 0) {
          dst.atime_ms = frozen.atime_ms;
        }
      }
    }
    if (include_times && frozen.has_ctime &&
        (!dst.has_ctime || frozen.ctime_gen > dst.ctime_gen)) {
      dst.has_ctime = true;
      dst.ctime_ms = frozen.ctime_ms;
      dst.ctime_gen = frozen.ctime_gen;
    }
    if (frozen.has_mode && (!dst.has_mode || frozen.mode_gen > dst.mode_gen)) {
      dst.has_mode = true;
      dst.mode = frozen.mode;
      dst.mode_gen = frozen.mode_gen;
    }
    if (frozen.has_owner &&
        (!dst.has_owner || frozen.owner_gen > dst.owner_gen)) {
      dst.has_owner = true;
      dst.uid = frozen.uid;
      dst.gid = frozen.gid;
      dst.owner_gen = frozen.owner_gen;
    }
    for (const auto &kv : frozen.xattr_sets) {
      if (dst.xattr_sets.find(kv.first) == dst.xattr_sets.end() &&
          dst.xattr_removes.find(kv.first) == dst.xattr_removes.end()) {
        dst.xattr_sets[kv.first] = kv.second;
      }
    }
    for (const auto &rk : frozen.xattr_removes) {
      if (dst.xattr_sets.find(rk) == dst.xattr_sets.end()) {
        dst.xattr_removes.insert(rk);
      }
    }
    const uint64_t old_est = it->second.est_bytes;
    const uint64_t new_est = estimate_delta_bytes(path, dst);
    entry_bytes_ = (entry_bytes_ >= old_est) ? (entry_bytes_ - old_est) : 0;
    it->second.est_bytes = new_est;
    entry_bytes_ += new_est;
    it->second.data_epoch = cur_dep;
    it->second.due_ms = std::min(it->second.due_ms, now);
  }
  cv_.notify_one();
}

bool MetadataWritebackCache::is_path_blocked_by_rename_locked(
    const std::string &path) const {
  auto matches_target = [&](const std::string &t, bool is_dir) -> bool {
    if (t.empty()) return false;
    if (path == t) return true;
    if (!is_dir) return false;
    std::string pfx = t;
    while (pfx.size() > 1 && pfx.back() == '/') pfx.pop_back();
    if (path == pfx) return true;
    return path.size() > pfx.size() && path.compare(0, pfx.size(), pfx) == 0 &&
           path[pfx.size()] == '/';
  };
  for (const auto &rb : active_renames_) {
    if (matches_target(rb.src, rb.is_dir) || matches_target(rb.dst, rb.is_dir)) {
      return true;
    }
  }
  return false;
}

int MetadataWritebackCache::drain_path(const std::string &path,
                                       uint64_t timeout_ms) {
  std::unique_lock<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    pit->second.due_ms = 0;
    cv_.notify_all();
  }
  // P33-17: Bounded drain timeout (default 30s) prevents sustained network
  // blips from hanging FUSE rename/unlink/fsync threads indefinitely while
  // keeping the pending dirty delta safely queued for retry!
  const uint64_t eff_timeout = (timeout_ms > 0) ? timeout_ms : 30000ULL;
  const bool drained = wait_done_cooperative_for(
      done_cv_, lk, eff_timeout, [&]() {
        return stopping_ ||
               (pending_.find(path) == pending_.end() &&
                inflight_gen_.find(path) == inflight_gen_.end());
      });
  if (!drained) {
    auto eit = last_error_.find(path);
    return (eit != last_error_.end() && eit->second < 0) ? eit->second
                                                         : -ETIMEDOUT;
  }
  auto eit = last_error_.find(path);
  if (eit != last_error_.end()) {
    int err = eit->second;
    last_error_.erase(eit);
    return err;
  }
  return 0;
}

int MetadataWritebackCache::drain_prefix(const std::string &prefix,
                                         uint64_t timeout_ms) {
  if (prefix.empty()) return 0;
  std::string norm_p = prefix;
  while (norm_p.size() > 1 && norm_p.back() == '/') norm_p.pop_back();
  const std::string slash = norm_p + "/";
  auto matches = [&](const std::string &p) -> bool {
    return p == norm_p ||
           (p.size() > slash.size() && p.compare(0, slash.size(), slash) == 0);
  };
  std::unique_lock<std::mutex> lk(mu_);
  for (auto &kv : pending_) {
    if (matches(kv.first)) kv.second.due_ms = 0;
  }
  cv_.notify_all();
  auto has_any_locked = [&]() -> bool {
    for (const auto &kv : pending_) {
      if (matches(kv.first)) return true;
    }
    for (const auto &kv : inflight_gen_) {
      if (matches(kv.first)) return true;
    }
    return false;
  };
  // P49 (P0-A10): Strictly bound drain_prefix() so a backend outage during
  // rename_dir() can NEVER hold exclusive directory locks indefinitely!
  const uint64_t eff_timeout = (timeout_ms > 0) ? timeout_ms : 30000ULL;
  const bool drained = wait_done_cooperative_for(
      done_cv_, lk, eff_timeout,
      [&]() { return stopping_ || !has_any_locked(); });
  int first_err = 0;
  for (auto it = last_error_.begin(); it != last_error_.end();) {
    if (matches(it->first)) {
      if (first_err == 0) first_err = it->second;
      it = last_error_.erase(it);
    } else {
      ++it;
    }
  }
  if (!drained) {
    return (first_err < 0) ? first_err : -ETIMEDOUT;
  }
  return first_err;
}

int MetadataWritebackCache::begin_rename(const std::string &src_path,
                                         const std::string &dst_path,
                                         bool is_dir, uint64_t timeout_ms) {
  // P57 (N-P0-05): Drain BOTH src and dst (bounded) before installing the
  // dual-path RenameBlock barrier so worker_loop never races remote rename!
  int sr = is_dir ? drain_prefix(src_path, timeout_ms)
                  : drain_path(src_path, timeout_ms);
  if (sr < 0 && sr != -ENOENT) return sr;
  if (!dst_path.empty() && dst_path != src_path) {
    int dr = is_dir ? drain_prefix(dst_path, timeout_ms)
                    : drain_path(dst_path, timeout_ms);
    if (dr < 0 && dr != -ENOENT) return dr;
  }
  std::unique_lock<std::mutex> lk(mu_);
  active_renames_.push_back(RenameBlock{src_path, dst_path, is_dir});
  // Wait cooperatively for any newly started in-flight flush on src/dst.
  const uint64_t eff_timeout = (timeout_ms > 0) ? timeout_ms : 30000ULL;
  auto has_inflight = [&]() -> bool {
    for (const auto &kv : inflight_gen_) {
      if (is_path_blocked_by_rename_locked(kv.first)) return true;
    }
    return false;
  };
  (void)wait_done_cooperative_for(done_cv_, lk, eff_timeout, [&]() {
    return stopping_ || !has_inflight();
  });
  return 0;
}

void MetadataWritebackCache::end_rename(const std::string &src_path,
                                        const std::string &dst_path,
                                        bool is_dir, bool succeeded,
                                        bool uncertain) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = active_renames_.begin(); it != active_renames_.end(); ++it) {
      if (it->src == src_path && it->dst == dst_path && it->is_dir == is_dir) {
        active_renames_.erase(it);
        break;
      }
    }
    if (!succeeded && uncertain) {
      // Seal ALL fields (times/mode/owner/xattrs/dir_marker) for uncertain
      // rename targets so stale pre-rename deltas cannot resurrect over either
      // endpoint!
      const uint64_t seal_gen = next_gen_++;
      if (!src_path.empty()) uncertain_seal_gen_[src_path] = seal_gen;
      if (!dst_path.empty()) uncertain_seal_gen_[dst_path] = seal_gen;
    }
  }
  if (succeeded) {
    if (is_dir) {
      retire_prefix(dst_path);
      relocate_prefix(src_path, dst_path);
    } else {
      retire_path(dst_path);
      relocate_path(src_path, dst_path);
    }
  } else if (uncertain) {
    if (is_dir) {
      retire_prefix(src_path);
      retire_prefix(dst_path);
    } else {
      (void)advance_data_epoch(src_path);
      (void)advance_data_epoch(dst_path);
    }
  }
  cv_.notify_all();
}

void MetadataWritebackCache::retire_prefix(const std::string &prefix) {
  if (prefix.empty()) return;
  std::string norm_p = prefix;
  while (norm_p.size() > 1 && norm_p.back() == '/') norm_p.pop_back();
  const std::string slash = norm_p + "/";
  auto matches = [&](const std::string &p) -> bool {
    return p == norm_p ||
           (p.size() > slash.size() && p.compare(0, slash.size(), slash) == 0);
  };
  std::vector<std::string> targets;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto &kv : pending_) {
      if (matches(kv.first)) targets.push_back(kv.first);
    }
    for (const auto &kv : inflight_gen_) {
      if (matches(kv.first) &&
          std::find(targets.begin(), targets.end(), kv.first) == targets.end()) {
        targets.push_back(kv.first);
      }
    }
  }
  if (targets.empty()) {
    retire_path(norm_p);
    return;
  }
  for (const auto &t : targets) {
    retire_path(t);
  }
}

void MetadataWritebackCache::retire_path(const std::string &path) {
  std::unique_lock<std::mutex> lk(mu_);
  // P41-12: Fence in-flight jobs BEFORE waiting so transient failures on an
  // in-flight flush NEVER resurrect the retired/deleted path into pending_!
  retired_gen_[path] = next_gen_++;
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    entry_bytes_ = (entry_bytes_ >= pit->second.est_bytes)
                       ? (entry_bytes_ - pit->second.est_bytes)
                       : 0;
    pending_.erase(pit);
    retired_.fetch_add(1, std::memory_order_relaxed);
  }
  data_epochs_.erase(path);
  last_error_.erase(path);
  wait_done_cooperative(done_cv_, lk, [&]() {
    return stopping_ || inflight_gen_.find(path) == inflight_gen_.end();
  });
  retired_gen_.erase(path);
}

void MetadataWritebackCache::relocate_path(const std::string &old_path,
                                           const std::string &new_path) {
  if (old_path.empty() || new_path.empty() || old_path == new_path) return;
  std::unique_lock<std::mutex> lk(mu_);
  // Wait cooperatively (bounded) for any in-flight flush on old_path.
  (void)wait_done_cooperative_for(done_cv_, lk, 30000ULL, [&]() {
    return stopping_ || inflight_gen_.find(old_path) == inflight_gen_.end();
  });
  // P49 (P0-A10): Preserve and advance data_epochs_ across path relocation!
  auto de_it = data_epochs_.find(old_path);
  if (de_it != data_epochs_.end()) {
    uint64_t moved_ep = de_it->second;
    data_epochs_.erase(de_it);
    auto &dst_ep = data_epochs_[new_path];
    dst_ep = std::max(dst_ep, moved_ep) + 1;
  }
  auto pit = pending_.find(old_path);
  if (pit == pending_.end()) return;
  PendingDelta moved = std::move(pit->second);
  pending_.erase(pit);
  auto dst = pending_.find(new_path);
  if (dst == pending_.end()) {
    uint64_t new_est = estimate_delta_bytes(new_path, moved.meta);
    entry_bytes_ = (entry_bytes_ >= moved.est_bytes)
                       ? (entry_bytes_ - moved.est_bytes)
                       : 0;
    moved.est_bytes = new_est;
    moved.data_epoch = data_epochs_[new_path];
    entry_bytes_ += new_est;
    pending_.emplace(new_path, std::move(moved));
  } else {
    // Merge older fields without clobbering newer generations at new_path.
    auto &dm = dst->second.meta;
    if (moved.meta.has_times &&
        (!dm.has_times || moved.meta.times_gen > dm.times_gen)) {
      dm.has_times = true;
      dm.mtime_ms = moved.meta.mtime_ms;
      dm.atime_ms = moved.meta.atime_ms;
      dm.times_gen = moved.meta.times_gen;
    }
    if (moved.meta.has_ctime &&
        (!dm.has_ctime || moved.meta.ctime_gen > dm.ctime_gen)) {
      dm.has_ctime = true;
      dm.ctime_ms = moved.meta.ctime_ms;
      dm.ctime_gen = moved.meta.ctime_gen;
    }
    if (moved.meta.has_mode &&
        (!dm.has_mode || moved.meta.mode_gen > dm.mode_gen)) {
      dm.has_mode = true;
      dm.mode = moved.meta.mode;
      dm.mode_gen = moved.meta.mode_gen;
    }
    if (moved.meta.has_owner &&
        (!dm.has_owner || moved.meta.owner_gen > dm.owner_gen)) {
      dm.has_owner = true;
      dm.uid = moved.meta.uid;
      dm.gid = moved.meta.gid;
      dm.owner_gen = moved.meta.owner_gen;
    }
    if (moved.meta.has_dir_marker) {
      dm.has_dir_marker = true;
    }
    for (const auto &kv : moved.meta.xattr_sets) {
      if (dm.xattr_sets.find(kv.first) == dm.xattr_sets.end() &&
          dm.xattr_removes.find(kv.first) == dm.xattr_removes.end()) {
        dm.xattr_sets[kv.first] = kv.second;
      }
    }
    for (const auto &rk : moved.meta.xattr_removes) {
      if (dm.xattr_sets.find(rk) == dm.xattr_sets.end()) {
        dm.xattr_removes.insert(rk);
      }
    }
    dst->second.due_ms = std::min(dst->second.due_ms, moved.due_ms);
    const uint64_t old_sum = dst->second.est_bytes + moved.est_bytes;
    const uint64_t new_est = estimate_delta_bytes(new_path, dm);
    entry_bytes_ = (entry_bytes_ >= old_sum) ? (entry_bytes_ - old_sum) : 0;
    dst->second.est_bytes = new_est;
    entry_bytes_ += new_est;
  }
  cv_.notify_one();
}

void MetadataWritebackCache::relocate_prefix(const std::string &old_prefix,
                                             const std::string &new_prefix) {
  if (old_prefix.empty() || new_prefix.empty() || old_prefix == new_prefix) {
    return;
  }
  std::string pfx = old_prefix;
  if (pfx.back() != '/') pfx.push_back('/');
  std::string dst_pfx = new_prefix;
  if (dst_pfx.back() != '/') dst_pfx.push_back('/');

  std::vector<std::string> targets;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto &kv : pending_) {
      if (kv.first == old_prefix ||
          (kv.first.size() > pfx.size() &&
           kv.first.compare(0, pfx.size(), pfx) == 0)) {
        targets.push_back(kv.first);
      }
    }
    for (const auto &kv : inflight_gen_) {
      if (kv.first == old_prefix ||
          (kv.first.size() > pfx.size() &&
           kv.first.compare(0, pfx.size(), pfx) == 0)) {
        if (std::find(targets.begin(), targets.end(), kv.first) ==
            targets.end()) {
          targets.push_back(kv.first);
        }
      }
    }
  }
  for (const auto &src_p : targets) {
    std::string dst_p =
        (src_p == old_prefix) ? new_prefix : (dst_pfx + src_p.substr(pfx.size()));
    relocate_path(src_p, dst_p);
  }
}

bool MetadataWritebackCache::is_transient_flush_error(int err) {
  if (err >= 0) return false;
  switch (err) {
    case -ENOENT:
    case -EROFS:
    case -EACCES:
    case -EPERM:
    case -EINVAL:
    case -ENOTSUP:
    case -ENOSYS:
      return false;
    default:
      return true;  // EAGAIN, ETIMEDOUT, EIO, ECONNRESET, 503/429, etc.
  }
}

void MetadataWritebackCache::restore_after_failure_locked(
    const std::string &path, const FullMetaDelta &failed_meta,
    uint64_t failed_est_bytes, uint32_t failed_retries,
    uint64_t failed_data_epoch) {
  uint32_t next_retries = failed_retries + 1;
  uint32_t shift = std::min<uint32_t>(next_retries, 10U);
  uint64_t delay_ms =
      std::min<uint64_t>(kMaxRetryBackoffMs, retry_base_ms_ << shift);
  uint64_t due = steady_now_ms() + delay_ms;
  auto it = pending_.find(path);
  if (it == pending_.end()) {
    PendingDelta pd;
    pd.meta = failed_meta;
    pd.generation = next_gen_++;
    pd.data_epoch = failed_data_epoch;
    pd.due_ms = due;
    pd.est_bytes = failed_est_bytes;
    pd.retries = next_retries;
    entry_bytes_ += failed_est_bytes;
    pending_.emplace(path, std::move(pd));
  } else {
    // Selective field restore: restore ONLY fields not superseded by newer
    // pending mutations that arrived while the failed RPC was in flight.
    auto &dst = it->second.meta;
    if (failed_meta.has_times) {
      if (!dst.has_times || failed_meta.times_gen > dst.times_gen) {
        const bool had_times = dst.has_times;
        dst.has_times = true;
        if (!had_times || failed_meta.mtime_ms >= 0) {
          dst.mtime_ms = failed_meta.mtime_ms;
        }
        if (!had_times || failed_meta.atime_ms > 0) {
          dst.atime_ms = failed_meta.atime_ms;
        }
        dst.times_gen = failed_meta.times_gen;
      } else {
        if (dst.mtime_ms < 0 && failed_meta.mtime_ms >= 0) {
          dst.mtime_ms = failed_meta.mtime_ms;
        }
        if (dst.atime_ms <= 0 && failed_meta.atime_ms > 0) {
          dst.atime_ms = failed_meta.atime_ms;
        }
      }
    }
    if (failed_meta.has_ctime &&
        (!dst.has_ctime || failed_meta.ctime_gen > dst.ctime_gen)) {
      dst.has_ctime = true;
      dst.ctime_ms = failed_meta.ctime_ms;
      dst.ctime_gen = failed_meta.ctime_gen;
    }
    if (failed_meta.has_mode &&
        (!dst.has_mode || failed_meta.mode_gen > dst.mode_gen)) {
      dst.has_mode = true;
      dst.mode = failed_meta.mode;
      dst.mode_gen = failed_meta.mode_gen;
    }
    if (failed_meta.has_owner &&
        (!dst.has_owner || failed_meta.owner_gen > dst.owner_gen)) {
      dst.has_owner = true;
      dst.uid = failed_meta.uid;
      dst.gid = failed_meta.gid;
      dst.owner_gen = failed_meta.owner_gen;
    }
    if (failed_meta.has_dir_marker &&
        (!dst.has_dir_marker ||
         failed_meta.dir_marker_gen > dst.dir_marker_gen)) {
      dst.has_dir_marker = true;
      dst.dir_marker_gen = failed_meta.dir_marker_gen;
    }
    for (const auto &kv : failed_meta.xattr_sets) {
      if (dst.xattr_sets.find(kv.first) == dst.xattr_sets.end() &&
          dst.xattr_removes.find(kv.first) == dst.xattr_removes.end()) {
        dst.xattr_sets[kv.first] = kv.second;
      }
    }
    for (const auto &rm : failed_meta.xattr_removes) {
      if (dst.xattr_sets.find(rm) == dst.xattr_sets.end()) {
        dst.xattr_removes.insert(rm);
      }
    }
    // P41-12: Re-account est_bytes / entry_bytes_ after merging xattrs.
    uint64_t old_est = it->second.est_bytes;
    uint64_t new_est = estimate_delta_bytes(path, dst);
    entry_bytes_ = (entry_bytes_ >= old_est) ? (entry_bytes_ - old_est) : 0;
    it->second.est_bytes = new_est;
    entry_bytes_ += new_est;
    it->second.retries = std::max(it->second.retries, next_retries);
    it->second.due_ms = std::min(it->second.due_ms, due);
  }
  retried_.fetch_add(1, std::memory_order_relaxed);
  cv_.notify_one();
}

bool MetadataWritebackCache::drain_all(uint64_t no_progress_escape_ms) {
  std::unique_lock<std::mutex> lk(mu_);
  for (auto &kv : pending_) {
    kv.second.due_ms = 0;
  }
  cv_.notify_all();
  auto remaining_locked = [&]() -> size_t {
    return pending_.size() + inflight_gen_.size();
  };
  size_t min_remaining = remaining_locked();
  uint64_t last_progress_ms = steady_now_ms();
  while (!stopping_ && (!pending_.empty() || !inflight_gen_.empty())) {
    if (no_progress_escape_ms == 0) {
      done_cv_.wait(lk);
      continue;
    }
    uint64_t step_ms = std::min<uint64_t>(no_progress_escape_ms, 50ULL);
    done_cv_.wait_for(lk, std::chrono::milliseconds(step_ms));
    const size_t cur_remaining = remaining_locked();
    const uint64_t now = steady_now_ms();
    // P46-10: Only a strict decrease in net remaining queue items counts as
    // forward progress — never treat failed/re-queued RPCs (`flush_errors_++`)
    // as progress that perpetually resets the 5s escape timer!
    if (cur_remaining < min_remaining) {
      min_remaining = cur_remaining;
      last_progress_ms = now;
    } else if (now >= last_progress_ms &&
               (now - last_progress_ms) >= no_progress_escape_ms) {
      // 5s no-progress escape hatch: arm `abort_on_stop_` so subsequent
      // `stop()` / destructor exits `worker_loop` immediately without issuing
      // blocking synchronous RPCs per remaining entry against a dead backend.
      drain_escapes_.fetch_add(1, std::memory_order_relaxed);
      abort_on_stop_.store(true, std::memory_order_release);
      return false;
    }
  }
  const bool drained = pending_.empty() && inflight_gen_.empty();
  if (drained) {
    abort_on_stop_.store(false, std::memory_order_release);
  }
  return drained;
}

MetadataWritebackCache::Stats MetadataWritebackCache::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  return Stats{
      enqueued_.load(std::memory_order_relaxed),
      coalesced_.load(std::memory_order_relaxed),
      flushed_.load(std::memory_order_relaxed),
      flush_errors_.load(std::memory_order_relaxed),
      retired_.load(std::memory_order_relaxed),
      drain_escapes_.load(std::memory_order_relaxed),
      pending_.size(),
      entry_bytes_,
      retried_.load(std::memory_order_relaxed),
      inflight_bytes_,
  };
}

void MetadataWritebackCache::worker_loop() {
  while (true) {
    struct FlushJob {
      std::string path;
      FullMetaDelta meta;
      uint64_t gen = 0;
      uint64_t data_epoch = 0;
      uint64_t est_bytes = 0;
      uint32_t retries = 0;
    };
    std::vector<FlushJob> batch;
    FullFlushFn full_cb;
    {
      std::unique_lock<std::mutex> lk(mu_);
      uint64_t stop_blocked_since_ms = 0;
      while (true) {
        if (stopping_ &&
            (pending_.empty() ||
             abort_on_stop_.load(std::memory_order_acquire))) {
          return;
        }
        const uint64_t now = steady_now_ms();
        // P41-12: Flush early when entry_bytes_ reaches 80% of entry budget so
        // memory-pressure rejections drain promptly without stalling flush_delay_ms_.
        const bool under_pressure =
            (entry_budget_bytes_ > 0 &&
             entry_bytes_ * 10ULL >= entry_budget_bytes_ * 8ULL);
        uint64_t earliest_due = UINT64_MAX;
        bool any_blocked = false;
        for (auto it = pending_.begin(); it != pending_.end();) {
          if (inflight_gen_.find(it->first) != inflight_gen_.end() ||
              data_dirty_paths_.find(it->first) != data_dirty_paths_.end() ||
              is_path_blocked_by_rename_locked(it->first)) {
            any_blocked = true;
            ++it;
            continue;
          }
          // P57 (N-P1-16): Under >=80% pressure, only flush fresh entries
          // (retries == 0) early — never bypass exponential retry backoff on
          // failing entries and spin-loop!
          const bool pressure_eligible =
              under_pressure && (it->second.retries == 0);
          if (it->second.due_ms <= now || stopping_ || pressure_eligible) {
            if (!batch.empty() && !stopping_ &&
                inflight_bytes_ + it->second.est_bytes >
                    inflight_budget_bytes_) {
              break;
            }
            const uint64_t eb = it->second.est_bytes;
            // P29 (NEW-P0-10): Keep a live copy in `inflight_meta_` across the
            // HTTP RTT so `peek_pending()` preserves RYOW without gap!
            inflight_meta_[it->first] = it->second.meta;
            batch.push_back(FlushJob{it->first, std::move(it->second.meta),
                                     it->second.generation,
                                     it->second.data_epoch, eb,
                                     it->second.retries});
            inflight_gen_[it->first] = it->second.generation;
            entry_bytes_ = (entry_bytes_ >= eb) ? (entry_bytes_ - eb) : 0;
            inflight_bytes_ += eb;
            it = pending_.erase(it);
            if (batch.size() >= 32) break;
          } else {
            if (it->second.due_ms < earliest_due) {
              earliest_due = it->second.due_ms;
            }
            ++it;
          }
        }
        if (!batch.empty()) {
          full_cb = full_flush_fn_;
          break;
        }
        // P63 (G63-P0-02): Avoid 100%-CPU busy-spin when pending_ contains
        // entries blocked by data_dirty_paths_/active_renames_/inflight_gen_,
        // and bound shutdown wait so stop()/destructor never hangs forever!
        if (stopping_) {
          if (inflight_gen_.empty()) {
            if (stop_blocked_since_ms == 0) {
              stop_blocked_since_ms = now;
            } else if (now >= stop_blocked_since_ms &&
                       (now - stop_blocked_since_ms) >= 1000ULL) {
              return;
            }
          }
          cv_.wait_for(lk, std::chrono::milliseconds(20));
        } else if (earliest_due == UINT64_MAX) {
          if (any_blocked) {
            cv_.wait_for(lk, std::chrono::milliseconds(50));
          } else {
            cv_.wait(lk, [&]() { return stopping_ || !pending_.empty(); });
          }
        } else {
          uint64_t wait_ms = (earliest_due > now) ? (earliest_due - now) : 1;
          cv_.wait_for(lk, std::chrono::milliseconds(wait_ms));
        }
      }
    }

    for (const auto &job : batch) {
      if (abort_on_stop_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(mu_);
        if (stopping_) {
          // P46-10: Backend was unreachable during drain_all() escape; drop
          // remaining dequeued batch entries without issuing blocking RPCs.
          inflight_gen_.erase(job.path);
          inflight_meta_.erase(job.path);
          inflight_bytes_ = (inflight_bytes_ >= job.est_bytes)
                                ? (inflight_bytes_ - job.est_bytes)
                                : 0;
          done_cv_.notify_all();
          continue;
        }
      }
      // P29 (NEW-P0-10) + P33-17: If a newer data write advanced data_epoch,
      // skip only superseded mtime/dir_marker updates — NEVER silently drop
      // explicit user chmod/chown/xattr edits unless already carried on PUT!
      FullMetaDelta eff_meta = job.meta;
      bool skip_entirely = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        auto sit = uncertain_seal_gen_.find(job.path);
        if (sit != uncertain_seal_gen_.end() && job.gen < sit->second) {
          // P57 (N-P0-05): Uncertain rename barrier seals ALL pre-rename
          // fields (times, mode, owner, xattrs, dir_marker) cleanly.
          skip_entirely = true;
        }
        auto dit = data_epochs_.find(job.path);
        if (!skip_entirely && dit != data_epochs_.end() &&
            dit->second != job.data_epoch) {
          eff_meta.has_times = false;
          eff_meta.has_dir_marker = false;
          if (!eff_meta.has_mode && !eff_meta.has_owner &&
              eff_meta.xattr_sets.empty() && eff_meta.xattr_removes.empty()) {
            skip_entirely = true;
          }
        }
      }
      int r = 0;
      if (!skip_entirely) {
        if (full_cb) {
          r = full_cb(job.path, eff_meta);
        } else if (flush_fn_ && eff_meta.has_times) {
          r = flush_fn_(job.path, eff_meta.mtime_ms, eff_meta.atime_ms);
        }
      }
      std::lock_guard<std::mutex> lk(mu_);
      inflight_gen_.erase(job.path);
      inflight_meta_.erase(job.path);
      inflight_bytes_ = (inflight_bytes_ >= job.est_bytes)
                            ? (inflight_bytes_ - job.est_bytes)
                            : 0;
      if (r == 0) {
        last_error_.erase(job.path);
        flushed_.fetch_add(1, std::memory_order_relaxed);
      } else {
        flush_errors_.fetch_add(1, std::memory_order_relaxed);
        last_error_[job.path] = r;
        // P23 (P0-5) + P29 (NEW-P0-10) + P41-12: Retry transient errors with
        // filtered eff_meta (no superseded flags), and NEVER resurrect a path
        // that was retired/deleted while the RPC was in flight!
        auto rit = retired_gen_.find(job.path);
        const bool is_retired =
            (rit != retired_gen_.end() && rit->second > job.gen);
        if (!stopping_ && !is_retired && is_transient_flush_error(r)) {
          uint64_t eff_est = estimate_delta_bytes(job.path, eff_meta);
          restore_after_failure_locked(job.path, eff_meta, eff_est,
                                       job.retries, job.data_epoch);
        }
      }
      done_cv_.notify_all();
    }
  }
}

}  // namespace clouddrive
}  // namespace OssFileSystem

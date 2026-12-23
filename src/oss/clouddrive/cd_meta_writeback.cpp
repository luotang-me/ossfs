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
  Result res;
  // Barrier 1: create destination directory marker BEFORE any child moves.
  if (create_dst_marker && !dst_marker.empty()) {
    int mr = create_dst_marker(dst_marker);
    if (mr < 0) {
      res.err = mr;
      return res;
    }
    res.dst_marker_created = true;
  }

  // Phase 2: bounded parallel child moves (K = max(1, W/4)).
  const size_t k = std::min<size_t>(
      std::max<size_t>(1, child_moves.size()),
      compute_worker_bound(total_workers));
  std::atomic<size_t> next_idx{0};
  std::atomic<int> first_err{0};
  std::atomic<size_t> moved{0};
  std::atomic<size_t> active{0};
  std::atomic<size_t> peak_active{0};

  auto worker = [&]() {
    while (first_err.load(std::memory_order_acquire) == 0) {
      size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
      if (i >= child_moves.size()) break;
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

  // Barrier 3: delete source directory marker ONLY AFTER all children moved.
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
      entry_budget_bytes_((max_memory_bytes * 80ULL) / 100ULL) {
  worker_ = std::thread([this, wrap = std::move(thread_wrap)]() {
    if (wrap) {
      wrap([this]() { worker_loop(); });
    } else {
      worker_loop();
    }
  });
}

MetadataWritebackCache::~MetadataWritebackCache() {
  (void)drain_all();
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
  const uint64_t now = steady_now_ms();
  auto it = pending_.find(path);
  if (it != pending_.end()) {
    if (extra_bytes > 0 && entry_budget_bytes_ > 0 &&
        entry_bytes_ + extra_bytes > entry_budget_bytes_) {
      return false;
    }
    apply(it->second.meta);
    it->second.generation = next_gen_++;
    it->second.due_ms = now + flush_delay_ms_;
    it->second.est_bytes += extra_bytes;
    entry_bytes_ += extra_bytes;
    coalesced_.fetch_add(1, std::memory_order_relaxed);
    cv_.notify_one();
    return true;
  }
  const uint64_t est = path.size() + sizeof(PendingDelta) + 64 + extra_bytes;
  if (entry_budget_bytes_ > 0 && entry_bytes_ + est > entry_budget_bytes_) {
    return false;
  }
  PendingDelta pd;
  apply(pd.meta);
  pd.generation = next_gen_++;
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
        d.has_times = true;
        d.mtime_ms = mtime_ms;
        d.atime_ms = atime_ms;
        d.times_gen = g;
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
      },
      0);
}

bool MetadataWritebackCache::enqueue_xattr_set(const std::string &path,
                                               const std::string &key,
                                               const std::string &value) {
  if (path.empty() || key.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t g = next_gen_;
  return enqueue_delta_locked(
      path,
      [&key, &value, g](FullMetaDelta &d) {
        d.xattr_removes.erase(key);
        d.xattr_sets[key] = value;
        d.xattr_gen = g;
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

bool MetadataWritebackCache::peek_pending(const std::string &path,
                                          FullMetaDelta *out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = pending_.find(path);
  if (it == pending_.end()) return false;
  if (out) *out = it->second.meta;
  return true;
}

int MetadataWritebackCache::drain_path(const std::string &path) {
  std::unique_lock<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    pit->second.due_ms = 0;
    cv_.notify_all();
  }
  done_cv_.wait(lk, [&]() {
    return stopping_ ||
           (pending_.find(path) == pending_.end() &&
            inflight_gen_.find(path) == inflight_gen_.end());
  });
  auto eit = last_error_.find(path);
  if (eit != last_error_.end()) {
    int err = eit->second;
    last_error_.erase(eit);
    return err;
  }
  return 0;
}

void MetadataWritebackCache::retire_path(const std::string &path) {
  std::unique_lock<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    entry_bytes_ = (entry_bytes_ >= pit->second.est_bytes)
                       ? (entry_bytes_ - pit->second.est_bytes)
                       : 0;
    pending_.erase(pit);
    retired_.fetch_add(1, std::memory_order_relaxed);
  }
  last_error_.erase(path);
  done_cv_.wait(lk, [&]() {
    return stopping_ || inflight_gen_.find(path) == inflight_gen_.end();
  });
}

bool MetadataWritebackCache::drain_all(uint64_t no_progress_escape_ms) {
  std::unique_lock<std::mutex> lk(mu_);
  for (auto &kv : pending_) {
    kv.second.due_ms = 0;
  }
  cv_.notify_all();
  uint64_t last_done = flushed_.load(std::memory_order_relaxed) +
                       flush_errors_.load(std::memory_order_relaxed);
  uint64_t last_progress_ms = steady_now_ms();
  while (!stopping_ && (!pending_.empty() || !inflight_gen_.empty())) {
    if (no_progress_escape_ms == 0) {
      done_cv_.wait(lk);
      continue;
    }
    uint64_t step_ms = std::min<uint64_t>(no_progress_escape_ms, 50ULL);
    done_cv_.wait_for(lk, std::chrono::milliseconds(step_ms));
    uint64_t cur_done = flushed_.load(std::memory_order_relaxed) +
                        flush_errors_.load(std::memory_order_relaxed);
    uint64_t now = steady_now_ms();
    if (cur_done != last_done) {
      last_done = cur_done;
      last_progress_ms = now;
    } else if (now >= last_progress_ms &&
               (now - last_progress_ms) >= no_progress_escape_ms) {
      // 5s no-progress escape hatch: abort waiting on stuck backend during
      // unmount so daemon exits cleanly instead of hanging indefinitely.
      drain_escapes_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
  }
  return pending_.empty() && inflight_gen_.empty();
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
  };
}

void MetadataWritebackCache::worker_loop() {
  while (true) {
    struct FlushJob {
      std::string path;
      FullMetaDelta meta;
      uint64_t gen = 0;
    };
    std::vector<FlushJob> batch;
    FullFlushFn full_cb;
    {
      std::unique_lock<std::mutex> lk(mu_);
      while (true) {
        if (stopping_ && pending_.empty()) return;
        const uint64_t now = steady_now_ms();
        uint64_t earliest_due = UINT64_MAX;
        for (auto it = pending_.begin(); it != pending_.end();) {
          if (inflight_gen_.find(it->first) != inflight_gen_.end()) {
            ++it;
            continue;
          }
          if (it->second.due_ms <= now || stopping_) {
            batch.push_back(FlushJob{it->first, std::move(it->second.meta),
                                     it->second.generation});
            inflight_gen_[it->first] = it->second.generation;
            entry_bytes_ = (entry_bytes_ >= it->second.est_bytes)
                               ? (entry_bytes_ - it->second.est_bytes)
                               : 0;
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
        if (earliest_due == UINT64_MAX) {
          cv_.wait(lk, [&]() { return stopping_ || !pending_.empty(); });
        } else {
          uint64_t wait_ms = (earliest_due > now) ? (earliest_due - now) : 1;
          cv_.wait_for(lk, std::chrono::milliseconds(wait_ms));
        }
      }
    }

    for (const auto &job : batch) {
      int r = 0;
      if (full_cb) {
        r = full_cb(job.path, job.meta);
      } else if (flush_fn_ && job.meta.has_times) {
        r = flush_fn_(job.path, job.meta.mtime_ms, job.meta.atime_ms);
      }
      std::lock_guard<std::mutex> lk(mu_);
      inflight_gen_.erase(job.path);
      if (r == 0) {
        flushed_.fetch_add(1, std::memory_order_relaxed);
      } else {
        flush_errors_.fetch_add(1, std::memory_order_relaxed);
        last_error_[job.path] = r;
      }
      done_cv_.notify_all();
    }
  }
}

}  // namespace clouddrive
}  // namespace OssFileSystem

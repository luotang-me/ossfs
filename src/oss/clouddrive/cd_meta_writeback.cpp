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

#include <chrono>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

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
  drain_all();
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

bool MetadataWritebackCache::enqueue_times(const std::string &path,
                                           int64_t mtime_ms,
                                           int64_t atime_ms) {
  if (path.empty()) return false;
  const uint64_t now = steady_now_ms();
  const uint64_t est = path.size() + sizeof(PendingDelta) + 64;
  std::lock_guard<std::mutex> lk(mu_);
  if (stopping_) return false;
  auto it = pending_.find(path);
  if (it != pending_.end()) {
    it->second.mtime_ms = mtime_ms;
    it->second.atime_ms = atime_ms;
    it->second.generation = next_gen_++;
    it->second.due_ms = now + flush_delay_ms_;
    coalesced_.fetch_add(1, std::memory_order_relaxed);
    cv_.notify_one();
    return true;
  }
  if (entry_budget_bytes_ > 0 && entry_bytes_ + est > entry_budget_bytes_) {
    return false;
  }
  pending_.emplace(
      path, PendingDelta{mtime_ms, atime_ms, next_gen_++,
                         now + flush_delay_ms_, est});
  entry_bytes_ += est;
  enqueued_.fetch_add(1, std::memory_order_relaxed);
  cv_.notify_one();
  return true;
}

int MetadataWritebackCache::drain_path(const std::string &path) {
  std::unique_lock<std::mutex> lk(mu_);
  auto pit = pending_.find(path);
  if (pit != pending_.end()) {
    // Accelerate due time so worker flushes immediately.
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

void MetadataWritebackCache::drain_all() {
  std::unique_lock<std::mutex> lk(mu_);
  for (auto &kv : pending_) {
    kv.second.due_ms = 0;
  }
  cv_.notify_all();
  done_cv_.wait(lk, [&]() {
    return (pending_.empty() && inflight_gen_.empty()) || stopping_;
  });
}

MetadataWritebackCache::Stats MetadataWritebackCache::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  return Stats{
      enqueued_.load(std::memory_order_relaxed),
      coalesced_.load(std::memory_order_relaxed),
      flushed_.load(std::memory_order_relaxed),
      flush_errors_.load(std::memory_order_relaxed),
      retired_.load(std::memory_order_relaxed),
      pending_.size(),
      entry_bytes_,
  };
}

void MetadataWritebackCache::worker_loop() {
  while (true) {
    struct FlushJob {
      std::string path;
      int64_t mtime_ms = 0;
      int64_t atime_ms = 0;
      uint64_t gen = 0;
    };
    std::vector<FlushJob> batch;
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
            batch.push_back(FlushJob{it->first, it->second.mtime_ms,
                                     it->second.atime_ms,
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
        if (!batch.empty()) break;
        if (earliest_due == UINT64_MAX) {
          cv_.wait(lk, [&]() { return stopping_ || !pending_.empty(); });
        } else {
          uint64_t wait_ms = (earliest_due > now) ? (earliest_due - now) : 1;
          cv_.wait_for(lk, std::chrono::milliseconds(wait_ms));
        }
      }
    }

    for (const auto &job : batch) {
      int r = flush_fn_ ? flush_fn_(job.path, job.mtime_ms, job.atime_ms) : 0;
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

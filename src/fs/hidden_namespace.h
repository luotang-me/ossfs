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
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <fstream>
#include <functional>
#include <list>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {

// P16-C1: Lifecycle & Overwrite Consistency Primitives (inspired by ByteFuse
// + TosFuse):
//   1. Mount-Scoped Isolated Hidden Namespace (`.ossfs2-hidden/<mount_id>/`):
//      Keeps user directories free of `.fuse_hidden*` clutter and isolates
//      concurrent mounts sharing the same S3 bucket.
//   2. OverwriteRetentionTable (`kRetainedRead`, 128-slot bounded cap):
//      Retains overwritten files with `lookup_cnt > 0 && open_ref_cnt == 0`
//      under a hidden object key so an in-flight `lookup() -> open(O_RDONLY)`
//      does not fail with spurious -ESTALE during atomic rename-overwrite.
//   3. Crash-Safe UnlinkIntentJournal + 1s..30s Exponential Backoff
//      HiddenDeleteQueue + Clean-Umount Sweep.
//   4. RenameCopyEtagHandoff (`AcceptRenameCopyETag`): carries the new ETag
//      produced by Copy+Delete fallback into the destination inode cleanly.

class MountHiddenNamespace {
 public:
  static constexpr const char kHiddenRootPrefix[] = ".ossfs2-hidden";

  explicit MountHiddenNamespace(std::string mount_id = {})
      : mount_id_(mount_id.empty() ? generate_mount_id() : std::move(mount_id)) {
  }

  static std::string generate_mount_id() {
    char host[64] = {};
    if (::gethostname(host, sizeof(host) - 1) != 0) {
      std::snprintf(host, sizeof(host), "host");
    }
    host[sizeof(host) - 1] = '\0';
    // Sanitize hostname to [A-Za-z0-9_-].
    std::string h;
    for (char c : std::string_view(host)) {
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '-' || c == '_') {
        h.push_back(c);
      }
      if (h.size() >= 24) break;
    }
    if (h.empty()) h = "host";
    std::random_device rd;
    uint64_t r = (static_cast<uint64_t>(rd()) << 32) ^ rd();
    char buf[96];
    std::snprintf(buf, sizeof(buf), "%s-%d-%016llx", h.c_str(),
                  static_cast<int>(::getpid()),
                  static_cast<unsigned long long>(r));
    return std::string(buf);
  }

  const std::string &mount_id() const { return mount_id_; }

  std::string mount_prefix() const {
    return std::string(kHiddenRootPrefix) + "/" + mount_id_ + "/";
  }

  std::string make_hidden_key(uint64_t nodeid, uint64_t seq) const {
    char name[64];
    std::snprintf(name, sizeof(name), "n%016llx-%08llx",
                  static_cast<unsigned long long>(nodeid),
                  static_cast<unsigned long long>(seq));
    return mount_prefix() + std::string(name);
  }

  bool is_own_hidden_key(std::string_view key) const {
    std::string pfx = mount_prefix();
    if (!key.empty() && key.front() == '/') key.remove_prefix(1);
    return key.size() > pfx.size() && key.compare(0, pfx.size(), pfx) == 0;
  }

 private:
  std::string mount_id_;
};

// Bounded 128-slot Lookup-to-Open overwrite retention table (`kRetainedRead`).
struct RetainedReadEntry {
  uint64_t nodeid = 0;
  std::string original_path;
  std::string hidden_key;
  std::string etag;
  uint64_t size = 0;
  uint64_t retained_ms = 0;
};

class OverwriteRetentionTable {
 public:
  static constexpr size_t kDefaultMaxSlots = 128;

  explicit OverwriteRetentionTable(size_t max_slots = kDefaultMaxSlots)
      : max_slots_(max_slots > 0 ? max_slots : kDefaultMaxSlots) {}

  // Retains `entry` for potential follow-up O_RDONLY open(). If the 128-slot
  // cap is exceeded, evicts the oldest entry into `*evicted_out` so caller can
  // schedule deferred deletion of its hidden object.
  void retain(RetainedReadEntry entry, RetainedReadEntry *evicted_out = nullptr,
              bool *did_evict_out = nullptr) {
    if (did_evict_out) *did_evict_out = false;
    entry.retained_ms = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(entry.nodeid);
    if (it != index_.end()) {
      *(it->second) = std::move(entry);
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    if (lru_.size() >= max_slots_) {
      RetainedReadEntry oldest = std::move(lru_.back());
      index_.erase(oldest.nodeid);
      lru_.pop_back();
      evictions_.fetch_add(1, std::memory_order_relaxed);
      if (evicted_out) *evicted_out = std::move(oldest);
      if (did_evict_out) *did_evict_out = true;
    }
    uint64_t nid = entry.nodeid;
    lru_.push_front(std::move(entry));
    index_[nid] = lru_.begin();
    retained_total_.fetch_add(1, std::memory_order_relaxed);
  }

  bool find(uint64_t nodeid, RetainedReadEntry *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it == index_.end()) return false;
    if (out) *out = *(it->second);
    return true;
  }

  // Claims a retained entry (e.g. when open(O_RDONLY) activates it or forget()
  // releases it).
  bool take(uint64_t nodeid, RetainedReadEntry *out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it == index_.end()) return false;
    if (out) *out = std::move(*(it->second));
    lru_.erase(it->second);
    index_.erase(it);
    return true;
  }

  std::vector<RetainedReadEntry> drain_all() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<RetainedReadEntry> out;
    out.reserve(lru_.size());
    for (auto &e : lru_) out.push_back(std::move(e));
    lru_.clear();
    index_.clear();
    return out;
  }

  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return lru_.size();
  }
  uint64_t retained_total() const {
    return retained_total_.load(std::memory_order_relaxed);
  }
  uint64_t evictions() const {
    return evictions_.load(std::memory_order_relaxed);
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  size_t max_slots_;
  mutable std::mutex mu_;
  std::list<RetainedReadEntry> lru_;
  std::unordered_map<uint64_t, std::list<RetainedReadEntry>::iterator> index_;
  std::atomic<uint64_t> retained_total_{0};
  std::atomic<uint64_t> evictions_{0};
};

// Crash-safe append-only UnlinkIntent WAL recording hidden object keys before
// hide-rename (PREPARE) and after remote delete succeeds (COMMIT), enabling
// deterministic orphan sweep after SIGKILL or clean unmount.
class UnlinkIntentJournal {
 public:
  explicit UnlinkIntentJournal(std::string path = {}) : path_(std::move(path)) {}

  bool open(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    path_ = path;
    int fd = ::open(path_.c_str(), O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    ::close(fd);
    return true;
  }

  bool record_prepare(std::string_view hidden_key) {
    return append_line("P", hidden_key);
  }

  bool record_commit(std::string_view hidden_key) {
    return append_line("C", hidden_key);
  }

  // Replays the journal and returns all PREPAREd keys that were never COMMITted.
  std::vector<std::string> recover_uncommitted() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out;
    if (path_.empty()) return out;
    std::ifstream ifs(path_);
    if (!ifs.is_open()) return out;
    std::unordered_set<std::string> pending;
    std::string line;
    while (std::getline(ifs, line)) {
      if (line.size() < 3 || line[1] != '\t') continue;
      char op = line[0];
      std::string key = line.substr(2);
      if (op == 'P') {
        pending.insert(std::move(key));
      } else if (op == 'C') {
        pending.erase(key);
      }
    }
    out.assign(pending.begin(), pending.end());
    std::sort(out.begin(), out.end());
    return out;
  }

  bool is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return !path_.empty();
  }

  std::string path() const {
    std::lock_guard<std::mutex> lk(mu_);
    return path_;
  }

  // Compacts/truncates the journal once all pending intents are swept.
  void truncate_clean() {
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty()) return;
    int fd = ::open(path_.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      (void)::fsync(fd);
      ::close(fd);
    }
  }

 private:
  bool append_line(const char *tag, std::string_view key) {
    while (!key.empty() && key.front() == '/') key.remove_prefix(1);
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty() || key.empty()) return false;
    int fd = ::open(path_.c_str(), O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    std::string rec;
    rec.reserve(key.size() + 3);
    rec.append(tag);
    rec.push_back('\t');
    rec.append(key.data(), key.size());
    rec.push_back('\n');
    ssize_t wn = ::write(fd, rec.data(), rec.size());
    (void)::fsync(fd);
    ::close(fd);
    return wn == static_cast<ssize_t>(rec.size());
  }

  mutable std::mutex mu_;
  std::string path_;
};

// Deferred hidden-object deletion queue with 1s -> 2s -> 4s -> 8s -> 16s -> 30s
// capped exponential backoff and clean-umount full sweep.
class HiddenDeleteQueue {
 public:
  static constexpr uint64_t kInitialBackoffMs = 1000;
  static constexpr uint64_t kMaxBackoffMs = 30000;
  static constexpr uint64_t kForbiddenFreezeMs = 60000;
  static constexpr uint64_t kDefaultUmountBudgetMs = 3000;
  static constexpr uint32_t kDefaultMaxRetries = 12;

  struct Item {
    std::string hidden_key;
    uint32_t attempts = 0;
    uint64_t next_retry_ms = 0;
  };

  struct Stats {
    size_t pending = 0;
    uint64_t enqueued = 0;
    uint64_t deleted = 0;
    uint64_t retries = 0;
    uint64_t abandoned = 0;
    uint64_t forbidden_freezes = 0;
  };

  static uint64_t backoff_ms_for_attempt(uint32_t failed_attempts) {
    if (failed_attempts == 0) return 0;
    uint32_t shift = std::min<uint32_t>(failed_attempts - 1, 5);
    uint64_t delay = kInitialBackoffMs << shift;
    return std::min<uint64_t>(delay, kMaxBackoffMs);
  }

  void attach_journal(UnlinkIntentJournal *journal) {
    std::lock_guard<std::mutex> lk(mu_);
    journal_ = journal;
  }

  void enqueue(std::string hidden_key, uint64_t override_now_ms = 0) {
    if (hidden_key.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (journal_) (void)journal_->record_prepare(hidden_key);
    queue_.push_back(
        Item{std::move(hidden_key), 0,
             override_now_ms > 0 ? override_now_ms : now_ms()});
    enqueued_.fetch_add(1, std::memory_order_relaxed);
  }

  // Replays all uncommitted PREPAREd hidden keys from the attached
  // UnlinkIntentJournal (without duplicating PREPARE records) and runs one
  // immediate delete pass.
  size_t replay_from_journal(
      const std::function<int(const std::string &)> &delete_fn,
      uint64_t override_now_ms = 0) {
    std::vector<std::string> uncommitted;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!journal_ || !journal_->is_open()) return 0;
      uncommitted = journal_->recover_uncommitted();
      if (uncommitted.empty()) return 0;
      const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
      std::unordered_set<std::string> already_queued;
      for (const auto &it : queue_) already_queued.insert(it.hidden_key);
      for (auto &k : uncommitted) {
        if (already_queued.insert(k).second) {
          queue_.push_back(Item{std::move(k), 0, now});
          enqueued_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
    return delete_fn ? process_due(delete_fn, override_now_ms) : 0;
  }

  // Processes all due entries (`next_retry_ms <= now`) using `delete_fn`,
  // re-queuing transient failures with 1s..30s exponential backoff and applying
  // a 60s freeze backoff on HTTP 403 (-EACCES/-EPERM).
  // Returns number of objects successfully deleted in this pass.
  size_t process_due(const std::function<int(const std::string &)> &delete_fn,
                     uint64_t override_now_ms = 0,
                     uint32_t max_retries = kDefaultMaxRetries) {
    if (!delete_fn) return 0;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::vector<Item> due;
    {
      std::lock_guard<std::mutex> lk(mu_);
      std::deque<Item> remain;
      while (!queue_.empty()) {
        Item it = std::move(queue_.front());
        queue_.pop_front();
        if (it.next_retry_ms <= now) {
          due.push_back(std::move(it));
        } else {
          remain.push_back(std::move(it));
        }
      }
      queue_.swap(remain);
    }

    size_t ok_cnt = 0;
    for (auto &it : due) {
      int r = delete_fn(it.hidden_key);
      if (r == 0 || r == -ENOENT) {
        ok_cnt++;
        deleted_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(mu_);
        if (journal_) (void)journal_->record_commit(it.hidden_key);
      } else {
        it.attempts++;
        if (it.attempts < max_retries) {
          if (r == -EACCES || r == -EPERM) {
            it.next_retry_ms = now + kForbiddenFreezeMs;
            forbidden_freezes_.fetch_add(1, std::memory_order_relaxed);
          } else {
            it.next_retry_ms = now + backoff_ms_for_attempt(it.attempts);
          }
          retries_.fetch_add(1, std::memory_order_relaxed);
          std::lock_guard<std::mutex> lk(mu_);
          queue_.push_back(std::move(it));
        } else {
          abandoned_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
    return ok_cnt;
  }

  // Clean-umount sweep with bounded budget (default 3s, P0-10): attempts
  // immediate deletion of queued hidden keys while within `budget_ms`. If the
  // budget expires before draining all keys, re-queues untouched keys and
  // PRESERVES the UnlinkIntentJournal (never truncating uncommitted intents).
  size_t sweep_all_on_umount(
      const std::function<int(const std::string &)> &delete_fn,
      uint64_t budget_ms = kDefaultUmountBudgetMs,
      bool *timed_out_out = nullptr) {
    if (timed_out_out) *timed_out_out = false;
    if (!delete_fn) return 0;
    std::vector<Item> all;
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (!queue_.empty()) {
        all.push_back(std::move(queue_.front()));
        queue_.pop_front();
      }
    }
    const uint64_t start_ms = now_ms();
    size_t ok_cnt = 0;
    bool all_ok = true;
    bool timed_out = false;
    size_t idx = 0;
    for (; idx < all.size(); ++idx) {
      if (budget_ms > 0 && idx > 0 && (now_ms() - start_ms) >= budget_ms) {
        timed_out = true;
        all_ok = false;
        break;
      }
      auto &it = all[idx];
      int r = delete_fn(it.hidden_key);
      if (r == 0 || r == -ENOENT) {
        ok_cnt++;
        deleted_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(mu_);
        if (journal_) (void)journal_->record_commit(it.hidden_key);
      } else {
        all_ok = false;
      }
      if (budget_ms > 0 && (now_ms() - start_ms) >= budget_ms &&
          idx + 1 < all.size()) {
        timed_out = true;
        all_ok = false;
        ++idx;
        break;
      }
    }
    if (timed_out) {
      std::lock_guard<std::mutex> lk(mu_);
      for (; idx < all.size(); ++idx) {
        queue_.push_back(std::move(all[idx]));
      }
      if (timed_out_out) *timed_out_out = true;
      return ok_cnt;
    }
    if (all_ok) {
      std::lock_guard<std::mutex> lk(mu_);
      if (journal_ && queue_.empty()) journal_->truncate_clean();
    }
    return ok_cnt;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{
        queue_.size(),
        enqueued_.load(std::memory_order_relaxed),
        deleted_.load(std::memory_order_relaxed),
        retries_.load(std::memory_order_relaxed),
        abandoned_.load(std::memory_order_relaxed),
        forbidden_freezes_.load(std::memory_order_relaxed),
    };
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  mutable std::mutex mu_;
  std::deque<Item> queue_;
  UnlinkIntentJournal *journal_ = nullptr;
  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> deleted_{0};
  std::atomic<uint64_t> retries_{0};
  std::atomic<uint64_t> abandoned_{0};
  std::atomic<uint64_t> forbidden_freezes_{0};
};

// Handoff cache for Copy+Delete fallback rename ETags (`AcceptRenameCopyETag`):
// when a rename falls back to CopyObject + DeleteObject, the destination object
// receives a new ETag from S3; handing that exact ETag to the destination inode
// avoids false 412 invalidations and spurious page-cache flushes on next open.
class RenameCopyEtagHandoff {
 public:
  void publish(std::string_view dst_path, std::string_view new_etag) {
    if (dst_path.empty() || new_etag.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (map_.size() >= 1024) map_.clear();
    map_[std::string(dst_path)] = std::string(new_etag);
  }

  bool consume(std::string_view dst_path, std::string *etag_out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(std::string(dst_path));
    if (it == map_.end()) return false;
    if (etag_out) *etag_out = std::move(it->second);
    map_.erase(it);
    handoffs_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  uint64_t handoffs() const {
    return handoffs_.load(std::memory_order_relaxed);
  }

 private:
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::string> map_;
  std::atomic<uint64_t> handoffs_{0};
};

}  // namespace OssFileSystem

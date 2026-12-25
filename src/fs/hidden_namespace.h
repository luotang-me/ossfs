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

#include "common/utils.h"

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
    // P29 (NEW-P0-8): Never call raw std::random_device (throws on EMFILE).
    uint64_t r = safe_random_seed();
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

  // P29 (NEW-P0-13): Guard `.ossfs2-hidden` and all descendants against
  // user-initiated unlink/rmdir/rename/create/link destruction across mounts.
  static bool is_hidden_namespace_path(std::string_view path) {
    while (!path.empty() && path.front() == '/') path.remove_prefix(1);
    while (!path.empty() && path.back() == '/') path.remove_suffix(1);
    constexpr std::string_view kRoot(kHiddenRootPrefix);
    if (path == kRoot) return true;
    return path.size() > kRoot.size() &&
           path.compare(0, kRoot.size(), kRoot) == 0 &&
           path[kRoot.size()] == '/';
  }

  static bool overlaps_hidden_dir(std::string_view path) {
    return is_hidden_namespace_path(path);
  }

  static bool is_internal_key(std::string_view key) {
    return is_hidden_namespace_path(key);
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
  uint64_t binding_epoch = 0;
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

  // P37-8: Non-evicting retain (TosFuse lookup-overwrite-read.md:77) — when at
  // the 128-slot cap, refuses new retention instead of evicting an active
  // pinned lookup->open object!
  bool try_retain_no_evict(RetainedReadEntry entry) {
    entry.retained_ms = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(entry.nodeid);
    if (it != index_.end()) {
      *(it->second) = std::move(entry);
      lru_.splice(lru_.begin(), lru_, it->second);
      return true;
    }
    if (lru_.size() >= max_slots_) {
      return false;
    }
    uint64_t nid = entry.nodeid;
    lru_.push_front(std::move(entry));
    index_[nid] = lru_.begin();
    retained_total_.fetch_add(1, std::memory_order_relaxed);
    return true;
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

  std::unordered_set<std::string> snapshot_hidden_keys() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::unordered_set<std::string> out;
    out.reserve(lru_.size());
    for (const auto &e : lru_) {
      if (!e.hidden_key.empty()) out.insert(e.hidden_key);
    }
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
// hide-rename (PREPARE), remote delete submission (SUBMIT), uncertain network
// failures (QUARANTINE), and completion (COMMIT), with ETag / VersionId /
// mount_id binding so cross-mount recovery never deletes another mount's
// in-flight or uncertain objects (P30 Group 8).
enum class UnlinkIntentState : uint8_t {
  kPrepared = 0,
  kSubmitted = 1,
  kQuarantined = 2,
  kCommitted = 3,
};

struct UnlinkIntentRecord {
  std::string hidden_key;
  std::string mount_id;
  std::string etag;
  std::string version_id;
  UnlinkIntentState state = UnlinkIntentState::kPrepared;
  std::string quarantine_reason;
};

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

  bool record_prepare_v2(std::string_view hidden_key, std::string_view mount_id,
                         std::string_view etag,
                         std::string_view version_id = {}) {
    return append_v2_line("P2", hidden_key, mount_id, etag, version_id, {});
  }

  bool record_submitted(std::string_view hidden_key,
                        std::string_view mount_id = {}) {
    return append_v2_line("S", hidden_key, mount_id, {}, {}, {});
  }

  bool record_quarantine(std::string_view hidden_key,
                         std::string_view reason,
                         std::string_view mount_id = {}) {
    return append_v2_line("Q", hidden_key, mount_id, {}, {}, reason);
  }

  bool record_commit(std::string_view hidden_key) {
    return append_line("C", hidden_key);
  }

  // Replays the journal into full state-machine records (excluding COMMITted).
  std::vector<UnlinkIntentRecord> recover_records() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<UnlinkIntentRecord> out;
    if (path_.empty()) return out;
    std::ifstream ifs(path_);
    if (!ifs.is_open()) return out;
    std::unordered_map<std::string, UnlinkIntentRecord> table;
    std::string line;
    while (std::getline(ifs, line)) {
      if (line.size() < 3) continue;
      // P33-15: Verify trailing CRC32 checksum when present (`\tCRC=<8hex>`),
      // dropping torn/corrupted tail lines instead of aliasing truncated keys.
      std::string_view payload(line);
      const size_t crc_pos = payload.rfind("\tCRC=");
      if (crc_pos != std::string_view::npos) {
        std::string_view body = payload.substr(0, crc_pos);
        std::string_view hex = payload.substr(crc_pos + 5);
        if (hex.size() != 8) continue;
        uint32_t expected_crc = 0;
        if (!parse_hex32(hex, &expected_crc)) continue;
        if (crc32_ieee(body.data(), body.size()) != expected_crc) continue;
        payload = body;
      }
      std::vector<std::string> cols;
      size_t start = 0;
      while (true) {
        size_t tab = payload.find('\t', start);
        if (tab == std::string_view::npos) {
          cols.emplace_back(payload.substr(start));
          break;
        }
        cols.emplace_back(payload.substr(start, tab - start));
        start = tab + 1;
      }
      if (cols.size() < 2 || cols[1].empty()) {
        // P62: Backward-compatible v1 space-delimited PREPARE/COMMIT format
        // (verified against frozen test/fixtures/recovery/unlink_wal_v1.wal).
        // Strictly reject lines with trailing garbage/corrupt tokens (e.g.
        // `crc=deadbeef` without valid `\tCRC=` trailer).
        if (payload.compare(0, 8, "PREPARE ") == 0 && payload.size() > 8) {
          std::string_view key_sv = payload.substr(8);
          if (key_sv.find_first_of(" \t") == std::string_view::npos) {
            std::string key(key_sv);
            auto &r = table[key];
            r.hidden_key = key;
            r.state = UnlinkIntentState::kPrepared;
          }
        } else if (payload.compare(0, 7, "COMMIT ") == 0 && payload.size() > 7) {
          std::string_view key_sv = payload.substr(7);
          if (key_sv.find_first_of(" \t") == std::string_view::npos) {
            table.erase(std::string(key_sv));
          }
        }
        continue;
      }
      const std::string &op = cols[0];
      const std::string &key = cols[1];
      if (op == "P") {
        auto &r = table[key];
        r.hidden_key = key;
        r.state = UnlinkIntentState::kPrepared;
      } else if (op == "P2") {
        auto &r = table[key];
        r.hidden_key = key;
        if (cols.size() > 2) r.mount_id = cols[2];
        if (cols.size() > 3) r.etag = cols[3];
        if (cols.size() > 4) r.version_id = cols[4];
        r.state = UnlinkIntentState::kPrepared;
      } else if (op == "S") {
        auto &r = table[key];
        r.hidden_key = key;
        if (cols.size() > 2 && !cols[2].empty()) r.mount_id = cols[2];
        r.state = UnlinkIntentState::kSubmitted;
      } else if (op == "Q") {
        auto &r = table[key];
        r.hidden_key = key;
        if (cols.size() > 2 && !cols[2].empty()) r.mount_id = cols[2];
        if (cols.size() > 5) r.quarantine_reason = cols[5];
        r.state = UnlinkIntentState::kQuarantined;
      } else if (op == "C") {
        table.erase(key);
      }
    }
    out.reserve(table.size());
    for (auto &kv : table) out.push_back(std::move(kv.second));
    std::sort(out.begin(), out.end(),
              [](const UnlinkIntentRecord &a, const UnlinkIntentRecord &b) {
                return a.hidden_key < b.hidden_key;
              });
    return out;
  }

  // Returns true if a new mount with `new_mount_id` must reject automatic
  // startup cleanup because another mount has quarantined or uncertain
  // submitted intents in this journal (prevents cross-mount data deletion!).
  bool should_reject_new_mount(std::string_view new_mount_id,
                               std::string *reason_out = nullptr) const {
    auto recs = recover_records();
    for (const auto &r : recs) {
      const bool foreign_mount =
          !r.mount_id.empty() && !new_mount_id.empty() &&
          r.mount_id != new_mount_id;
      if (r.state == UnlinkIntentState::kQuarantined) {
        if (reason_out) {
          *reason_out = "quarantined unlink intent for " + r.hidden_key +
                        " (" + r.quarantine_reason + ")";
        }
        return true;
      }
      if (foreign_mount && r.state == UnlinkIntentState::kSubmitted) {
        if (reason_out) {
          *reason_out = "foreign mount " + r.mount_id +
                        " has submitted uncertain unlink intent for " +
                        r.hidden_key;
        }
        return true;
      }
    }
    return false;
  }

  // Replays the journal and returns all PREPAREd keys that were never COMMITted
  // (excluding quarantined records which require explicit operator/ETag verify).
  // P49 (P0-A04): When `mount_id_filter` is non-empty, returns ONLY records
  // owned by `mount_id_filter` (or legacy v1 records with empty mount_id) so a
  // sibling mount sharing `--temp_dir` NEVER deletes another mount's live
  // hidden objects!
  std::vector<std::string> recover_uncommitted(
      std::string_view mount_id_filter = {}) const {
    std::vector<std::string> out;
    for (const auto &r : recover_records()) {
      if (r.state == UnlinkIntentState::kQuarantined) continue;
      if (!mount_id_filter.empty() && !r.mount_id.empty() &&
          r.mount_id != mount_id_filter) {
        continue;
      }
      out.push_back(r.hidden_key);
    }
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
  static uint32_t crc32_ieee(const void *data, size_t len) {
    const auto *p = static_cast<const uint8_t *>(data);
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
      crc ^= p[i];
      for (int b = 0; b < 8; ++b) {
        crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
      }
    }
    return ~crc;
  }

  static std::string format_hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", v);
    return std::string(buf, 8);
  }

  static bool parse_hex32(std::string_view sv, uint32_t *out) {
    if (sv.size() != 8) return false;
    uint32_t v = 0;
    for (char c : sv) {
      uint32_t d = 0;
      if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(10 + c - 'a');
      else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(10 + c - 'A');
      else return false;
      v = (v << 4) | d;
    }
    if (out) *out = v;
    return true;
  }

  static std::string sanitize_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
      if (c == '\t' || c == '\n' || c == '\r') {
        out.push_back(' ');
      } else {
        out.push_back(c);
      }
    }
    return out;
  }

  bool append_v2_line(const char *tag, std::string_view key,
                      std::string_view mount_id, std::string_view etag,
                      std::string_view version_id, std::string_view reason) {
    while (!key.empty() && key.front() == '/') key.remove_prefix(1);
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty() || key.empty()) return false;
    int fd = ::open(path_.c_str(), O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    std::string body = std::string(tag) + "\t" + sanitize_field(key) + "\t" +
                       sanitize_field(mount_id) + "\t" + sanitize_field(etag) +
                       "\t" + sanitize_field(version_id) + "\t" +
                       sanitize_field(reason);
    std::string rec = body + "\tCRC=" +
                      format_hex32(crc32_ieee(body.data(), body.size())) + "\n";
    ssize_t wn = ::write(fd, rec.data(), rec.size());
    (void)::fsync(fd);
    ::close(fd);
    return wn == static_cast<ssize_t>(rec.size());
  }

  bool append_line(const char *tag, std::string_view key) {
    while (!key.empty() && key.front() == '/') key.remove_prefix(1);
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty() || key.empty()) return false;
    int fd = ::open(path_.c_str(), O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    std::string body = std::string(tag) + "\t" + sanitize_field(key);
    std::string rec = body + "\tCRC=" +
                      format_hex32(crc32_ieee(body.data(), body.size())) + "\n";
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
  // P49 (P0-A04): Filters strictly by `mount_id_filter` AND excludes any key
  // currently pinned by a live open or hot-upgraded hidden inode!
  size_t replay_from_journal(
      const std::function<int(const std::string &)> &delete_fn,
      uint64_t override_now_ms = 0, std::string_view mount_id_filter = {},
      const std::unordered_set<std::string> *live_hidden_keys = nullptr) {
    std::vector<std::string> uncommitted;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!journal_ || !journal_->is_open()) return 0;
      uncommitted = journal_->recover_uncommitted(mount_id_filter);
      if (uncommitted.empty()) return 0;
      const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
      std::unordered_set<std::string> already_queued;
      for (const auto &it : queue_) already_queued.insert(it.hidden_key);
      for (auto &k : uncommitted) {
        if (live_hidden_keys) {
          std::string with_slash =
              (!k.empty() && k.front() == '/') ? k : ("/" + k);
          std::string no_slash =
              (!k.empty() && k.front() == '/') ? k.substr(1) : k;
          if (live_hidden_keys->count(k) != 0 ||
              live_hidden_keys->count(with_slash) != 0 ||
              live_hidden_keys->count(no_slash) != 0) {
            continue;
          }
        }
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

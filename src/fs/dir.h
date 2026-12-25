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

#include <cstddef>
#include <functional>
#include <map>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "attr_cache.h"
#include "common/macros.h"
#include "inode.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/oss_store.h"
#include "test/class_declarations.h"

namespace OssFileSystem {

class OssFs;
struct PersistedDirCursorRecord;

// P30 (P1): Readdirplus PageEvidenceSpan — records the lexicographic key range
// `[first_name, last_name]` and directory mutation epoch covered by one remote
// listing page so ghost-entry pruning and negative lookups only trust entries
// strictly inside an un-mutated page span.
struct PageEvidenceSpan {
  std::string first_name;
  std::string last_name;
  bool starts_at_beginning = false;
  bool reaches_eof = false;
  uint64_t dir_epoch = 0;

  bool covers_name(std::string_view name) const {
    if (name.empty()) return false;
    if (!starts_at_beginning && !first_name.empty() && name < first_name) {
      return false;
    }
    if (!reaches_eof && !last_name.empty() && name > last_name) {
      return false;
    }
    return true;
  }

  bool is_valid_at(uint64_t current_dir_epoch) const {
    return dir_epoch == current_dir_epoch;
  }
};

class OssDirHandle {
 public:
  // Dir handle lock. Protect the fill_cnt_, cur_list_res_ and
  // dirty_children_ when multiple threads access the dir stream with the same
  // dir handle.
  std::mutex dir_lock_;

  OssDirHandle(OssFs *fs, DirInode *inode, const std::string &path,
               uint32_t last_resp_cap)
      : fs_(fs),
        inode_(inode),
        full_path_(path),
        has_tried_listing_(false),
        pos_(0),
        fill_cnt_(0),
        last_response_cap_(last_resp_cap),
        session_cache_(std::make_unique<clouddrive::ReadDirSessionCache>(
            &clouddrive::ReadDirSessionLimiter::global())) {
    if (session_cache_->mode() ==
            clouddrive::ReadDirCacheMode::kLatestEntryOnly ||
        GlobalReplyNamesBudget::global().over_soft_limit()) {
      effective_last_response_cap_ = 1;
    } else {
      effective_last_response_cap_ = last_resp_cap;
    }
  }

  ~OssDirHandle() {
    if (charged_name_guard_bytes_ > 0) {
      GlobalReplyNamesBudget::global().release(charged_name_guard_bytes_);
      charged_name_guard_bytes_ = 0;
    }
    if (charged_reply_bytes_ > 0) {
      GlobalReplyNamesBudget::global().release(charged_reply_bytes_);
      charged_reply_bytes_ = 0;
    }
  }

  const clouddrive::ReadDirSessionCache *session_cache() const {
    return session_cache_.get();
  }
  clouddrive::ReadDirSessionCache *session_cache_mutable() {
    return session_cache_.get();
  }

  DirInode *inode() const {
    return inode_;
  }

  // get() is always preceded by a refresh_dir() or a next()
  const ObjDirent *get() const {
    if (dirty_child_iter_ != dirty_children_.end()) {
      return &(dirty_child_iter_->second);
    }

    if (pos_ < cur_list_res_.size()) {
      return &cur_list_res_[pos_];
    }
    return nullptr;
  }
  int next(bool *need_construct_inodes = nullptr);

  off_t telldir() const {
    return fill_cnt_;
  }

  int refresh_dir(std::map<estring, ObjDirent> &dirty_children);

  bool insert_pending_fill_nodeids(uint64_t nodeid) {
    auto it = pending_fill_nodeids_.find(nodeid);
    if (it != pending_fill_nodeids_.end()) {
      return false;
    }

    pending_fill_nodeids_.insert(nodeid);
    return true;
  }

  bool erase_pending_fill_nodeids(uint64_t nodeid) {
    auto it = pending_fill_nodeids_.find(nodeid);
    if (it == pending_fill_nodeids_.end()) {
      return false;
    }

    pending_fill_nodeids_.erase(it);
    return true;
  }

  void get_pending_fill_nodeids(std::unordered_set<uint64_t> &nodeids) {
    pending_fill_nodeids_.swap(nodeids);
  }

  bool out_of_order(off_t off, bool *need_construct_inodes = nullptr);

  void increment_fill_cnt() {
    ++fill_cnt_;
  }

  void get_cur_list_res(std::vector<ObjDirent> &ents) const {
    ents = cur_list_res_;
  }

  std::string_view get_full_path() const {
    return full_path_;
  }

  size_t get_list_pos() const {
    return pos_;
  }

  // P38-4: Attach a DirectoryNameCache::ReaddirGuard to the dir handle so both
  // plain readdir() and multi-page readdirplus() accumulate entries across all
  // pages and publish on EOF without losing snapshots across page boundaries.
  void begin_name_cache_guard(DirectoryNameCache *cache) {
    abort_name_cache_guard();
    if (!cache || GlobalReplyNamesBudget::global().over_soft_limit()) {
      return;
    }
    name_cache_guard_ = std::make_unique<DirectoryNameCache::ReaddirGuard>(cache);
  }
  void observe_name_cache_entry(std::string_view name) {
    if (name_cache_guard_ && !name.empty()) {
      const size_t cost = name.size() + sizeof(std::string);
      if (!GlobalReplyNamesBudget::global().try_charge(cost)) {
        abort_name_cache_guard();
        return;
      }
      charged_name_guard_bytes_ += cost;
      if (!name_cache_guard_->add_entry(name)) {
        abort_name_cache_guard();
      }
    }
  }
  void commit_name_cache_guard(uint64_t ttl_ms) {
    if (name_cache_guard_) {
      if (ttl_ms > 0) {
        name_cache_guard_->commit(ttl_ms);
      }
      name_cache_guard_.reset();
    }
    if (charged_name_guard_bytes_ > 0) {
      GlobalReplyNamesBudget::global().release(charged_name_guard_bytes_);
      charged_name_guard_bytes_ = 0;
    }
  }
  void abort_name_cache_guard() {
    name_cache_guard_.reset();
    if (charged_name_guard_bytes_ > 0) {
      GlobalReplyNamesBudget::global().release(charged_name_guard_bytes_);
      charged_name_guard_bytes_ = 0;
    }
  }

  // G71-P1-08: Track subdirectory count across full readdir/readdirplus scans
  // along with the starting DirectoryNlinkTracker mutation epoch so we can
  // reconcile directory st_nlink accurately at terminal EOF.
  void begin_nlink_scan(uint64_t start_epoch) {
    nlink_scan_active_ = true;
    nlink_start_epoch_ = start_epoch;
    nlink_seen_subdirs_.clear();
  }
  void observe_nlink_entry(std::string_view name, uint8_t d_type) {
    if (!nlink_scan_active_ || d_type != DT_DIR || name.empty()) return;
    if (name == "." || name == "..") return;
    if (nlink_seen_subdirs_.size() >= 262144ULL) {
      nlink_scan_active_ = false;
      nlink_seen_subdirs_.clear();
      return;
    }
    nlink_seen_subdirs_.emplace(name);
  }
  void abort_nlink_scan() {
    nlink_scan_active_ = false;
    nlink_seen_subdirs_.clear();
  }
  bool finish_nlink_scan(uint64_t *subdir_count_out,
                         uint64_t *start_epoch_out) {
    if (!nlink_scan_active_) return false;
    if (subdir_count_out) *subdir_count_out = nlink_seen_subdirs_.size();
    if (start_epoch_out) *start_epoch_out = nlink_start_epoch_;
    nlink_scan_active_ = false;
    nlink_seen_subdirs_.clear();
    return true;
  }

  // G71-P1-28: Synchronize buffered directory reply entry bytes on this handle
  // with GlobalReplyNamesBudget, shedding optional lookback cache under budget
  // pressure. Caller must hold `dir_lock_`.
  void sync_reply_names_budget_locked() {
    size_t cur_bytes = 0;
    for (const auto &e : cur_list_res_) {
      cur_bytes += e.name().size() + sizeof(ObjDirent);
    }
    for (const auto &e : last_response_) {
      cur_bytes += e.name().size() + sizeof(ObjDirent);
    }
    for (const auto &kv : dirty_children_) {
      cur_bytes += kv.first.size() + sizeof(ObjDirent);
    }
    auto &budget = GlobalReplyNamesBudget::global();
    if (cur_bytes > charged_reply_bytes_) {
      const size_t delta = cur_bytes - charged_reply_bytes_;
      if (budget.try_charge(delta)) {
        charged_reply_bytes_ = cur_bytes;
      } else {
        effective_last_response_cap_ = 1;
        abort_name_cache_guard();
        size_t freed = 0;
        for (const auto &e : last_response_) {
          freed += e.name().size() + sizeof(ObjDirent);
        }
        last_response_.clear();
        const size_t trimmed_bytes = (cur_bytes > freed) ? (cur_bytes - freed) : 0;
        if (trimmed_bytes > charged_reply_bytes_) {
          if (budget.try_charge(trimmed_bytes - charged_reply_bytes_)) {
            charged_reply_bytes_ = trimmed_bytes;
          }
        } else if (trimmed_bytes < charged_reply_bytes_) {
          budget.release(charged_reply_bytes_ - trimmed_bytes);
          charged_reply_bytes_ = trimmed_bytes;
        }
      }
    } else if (cur_bytes < charged_reply_bytes_) {
      budget.release(charged_reply_bytes_ - cur_bytes);
      charged_reply_bytes_ = cur_bytes;
    }
    if (budget.over_soft_limit() ||
        (session_cache_ && session_cache_->mode() ==
                               clouddrive::ReadDirCacheMode::kLatestEntryOnly)) {
      effective_last_response_cap_ = 1;
    } else {
      effective_last_response_cap_ = last_response_cap_;
    }
  }

  // P41-10 + P45-8: Track parent DirInode::name_mutation_epoch and per-child
  // AttrFetchTokens at listing snapshot time so both seek_dir_plus() and
  // forward readdir_fill_plus() never resurrect deleted children or roll back
  // recently mutated file attributes from stale LIST snapshots.
  void record_snapshot_mutation_epoch(uint64_t ep) {
    snapshot_mutation_epoch_ = ep;
  }
  uint64_t snapshot_mutation_epoch() const { return snapshot_mutation_epoch_; }

  bool attributes_valid() const { return attributes_valid_; }
  void set_attributes_valid(bool v) { attributes_valid_ = v; }

  bool will_next_fetch_remote_page() const {
    if (dirty_child_iter_ != dirty_children_.end()) {
      auto nxt = dirty_child_iter_;
      ++nxt;
      if (nxt != dirty_children_.end()) return false;
    }
    for (size_t i = pos_ + 1; i < cur_list_res_.size(); ++i) {
      if (dirty_children_.count(cur_list_res_[i].name()) == 0) {
        return false;
      }
    }
    return !has_tried_listing_ || !last_marker_.empty();
  }

  void capture_child_attr_tokens(const DirInode *parent_inode) {
    child_attr_tokens_.clear();
    child_tokens_captured_ = true;
    if (!parent_inode) return;
    constexpr size_t kMaxCapturedChildTokens = 65536;
    parent_inode->children.for_each([this](Inode *child) {
      if (!child || child->is_stale.load(std::memory_order_acquire)) return;
      if (child_attr_tokens_.size() >= kMaxCapturedChildTokens) return;
      child_attr_tokens_.emplace(
          child->nodeid, VersionedAttrCacheCoordinator::begin_fetch(*child));
    });
  }

  bool has_captured_child_tokens() const { return child_tokens_captured_; }

  bool lookup_child_attr_token(uint64_t nodeid,
                               AttrFetchToken *tok_out) const {
    auto it = child_attr_tokens_.find(nodeid);
    if (it == child_attr_tokens_.end()) return false;
    if (tok_out) *tok_out = it->second;
    return true;
  }

  // P42-8 + P48-3: Opt-in bounded PageEvidenceSpan tracking for remotely listed
  // pages. Disabled by default so hot-path directory listing incurs zero string
  // or vector allocations when page evidence spans are not consumed.
  static constexpr size_t kDefaultMaxPageEvidenceSpans = 64;

  void set_track_page_evidence(bool enable,
                               size_t max_spans = kDefaultMaxPageEvidenceSpans) {
    track_page_evidence_ = enable;
    max_page_evidence_spans_ = max_spans;
    if (!enable) {
      std::vector<PageEvidenceSpan>().swap(page_evidence_spans_);
    } else if (max_spans > 0 && page_evidence_spans_.size() > max_spans) {
      page_evidence_spans_.erase(
          page_evidence_spans_.begin(),
          page_evidence_spans_.begin() +
              static_cast<std::ptrdiff_t>(page_evidence_spans_.size() -
                                          max_spans));
    }
  }
  bool track_page_evidence() const { return track_page_evidence_; }

  const std::vector<PageEvidenceSpan> &page_evidence_spans() const {
    return page_evidence_spans_;
  }

  bool is_name_covered_by_valid_evidence(std::string_view name,
                                         uint64_t current_dir_epoch) const {
    for (const auto &span : page_evidence_spans_) {
      if (span.is_valid_at(current_dir_epoch) && span.covers_name(name)) {
        return true;
      }
    }
    return false;
  }

  // P30 (P1): Records empty-terminal EOF offset so repeated readdir() at or
  // beyond terminal EOF skips redundant remote ListObjects RPCs.
  bool is_at_terminal_eof(off_t off) const {
    return has_terminal_eof_ && off >= terminal_eof_offset_;
  }

  // P52 (P2-15, ByteFuse DirectoryReplyNames): Global byte hysteresis budget
  // bounding total cached directory reply entry bytes across all open handles.
  class GlobalReplyNamesBudget {
   public:
    static GlobalReplyNamesBudget &global() {
      static GlobalReplyNamesBudget inst;
      return inst;
    }
    void set_limits(size_t soft_bytes, size_t hard_bytes) {
      soft_bytes_.store(soft_bytes, std::memory_order_release);
      hard_bytes_.store(std::max(soft_bytes, hard_bytes),
                        std::memory_order_release);
    }
    bool try_charge(size_t bytes) {
      if (bytes == 0) return true;
      const size_t hard = hard_bytes_.load(std::memory_order_acquire);
      size_t cur = used_bytes_.load(std::memory_order_relaxed);
      while (true) {
        if (cur > std::numeric_limits<size_t>::max() - bytes ||
            (hard > 0 && cur + bytes > hard)) {
          rejects_.fetch_add(1, std::memory_order_relaxed);
          return false;
        }
        if (used_bytes_.compare_exchange_weak(cur, cur + bytes,
                                              std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
          return true;
        }
      }
    }
    void release(size_t bytes) {
      if (bytes == 0) return;
      size_t cur = used_bytes_.load(std::memory_order_relaxed);
      while (cur > 0) {
        size_t next = (cur > bytes) ? (cur - bytes) : 0;
        if (used_bytes_.compare_exchange_weak(cur, next,
                                              std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
          break;
        }
      }
    }
    bool over_soft_limit() const {
      const size_t soft = soft_bytes_.load(std::memory_order_acquire);
      return soft > 0 && used_bytes_.load(std::memory_order_acquire) >= soft;
    }
    size_t used_bytes() const {
      return used_bytes_.load(std::memory_order_acquire);
    }
    uint64_t rejects() const {
      return rejects_.load(std::memory_order_relaxed);
    }

   private:
    std::atomic<size_t> used_bytes_{0};
    std::atomic<size_t> soft_bytes_{64ULL * 1024 * 1024};
    std::atomic<size_t> hard_bytes_{96ULL * 1024 * 1024};
    std::atomic<uint64_t> rejects_{0};
  };

  // P47-3: Stable monotonic persistent directory handle ID, fail-closed cursor
  // poisoning on persistence I/O errors, and export/restore cursor state for
  // crash recovery and zero-rescan smooth upgrades.
  uint64_t persistent_fh_id() const { return persistent_fh_id_; }
  void set_persistent_fh_id(uint64_t id) { persistent_fh_id_ = id; }

  bool cursor_persist_failed() const { return cursor_persist_failed_; }
  int cursor_persist_error() const { return cursor_persist_err_; }
  void mark_cursor_persist_failed(int err) {
    cursor_persist_failed_ = true;
    cursor_persist_err_ = (err < 0) ? err : -EIO;
  }

  PersistedDirCursorRecord export_cursor() const;
  PersistedDirCursorRecord export_cursor_locked() const;
  bool restore_cursor(const PersistedDirCursorRecord &rec);
  int commit_cursor_locked();

 private:
  OssFs *fs_ = nullptr;
  DirInode *inode_ = nullptr;
  const std::string full_path_;
  uint64_t persistent_fh_id_ = 0;
  bool cursor_persist_failed_ = false;
  int cursor_persist_err_ = 0;
  bool has_terminal_eof_ = false;
  off_t terminal_eof_offset_ = 0;

  // cur_list_res_ saves the results of the last ListObj req,
  // and is cleared when readdir has filled all the entries.
  std::vector<ObjDirent> cur_list_res_;
  std::string last_marker_;
  std::string cur_page_start_marker_;
  off_t cur_page_start_offset_ = 0;
  bool has_restored_cursor_ = false;
  bool suppress_cursor_persist_ = false;
  bool has_tried_listing_ = false;

  size_t pos_ = 0;
  off_t fill_cnt_ = 0;

  void ingest_page_to_session_cache(const std::string &page_start_marker);

  std::vector<ObjDirent> last_response_;
  const size_t last_response_cap_ = 100;
  size_t effective_last_response_cap_ = 100;
  std::unique_ptr<clouddrive::ReadDirSessionCache> session_cache_;
  uint64_t next_cache_offset_ = 0;

  std::map<estring, ObjDirent> dirty_children_;
  std::map<estring, ObjDirent>::iterator dirty_child_iter_;

  std::unordered_set<uint64_t> pending_fill_nodeids_;
  std::unique_ptr<DirectoryNameCache::ReaddirGuard> name_cache_guard_;
  size_t charged_name_guard_bytes_ = 0;
  size_t charged_reply_bytes_ = 0;
  bool nlink_scan_active_ = false;
  uint64_t nlink_start_epoch_ = 0;
  std::unordered_set<std::string> nlink_seen_subdirs_;
  uint64_t snapshot_mutation_epoch_ = 0;
  bool attributes_valid_ = true;
  bool child_tokens_captured_ = false;
  std::unordered_map<uint64_t, AttrFetchToken> child_attr_tokens_;
  bool track_page_evidence_ = true;
  size_t max_page_evidence_spans_ = kDefaultMaxPageEvidenceSpans;
  std::vector<PageEvidenceSpan> page_evidence_spans_;

  DECLARE_TEST_FRIENDS_CLASSES;
};

};  // namespace OssFileSystem

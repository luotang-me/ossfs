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

#include <functional>
#include <map>
#include <mutex>
#include <unordered_set>
#include <vector>

#include "common/macros.h"
#include "inode.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/oss_store.h"
#include "test/class_declarations.h"

namespace OssFileSystem {

class OssFs;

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
        clouddrive::ReadDirCacheMode::kLatestEntryOnly) {
      effective_last_response_cap_ = 1;
    } else {
      effective_last_response_cap_ = last_resp_cap;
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
    if (!cache) {
      name_cache_guard_.reset();
      return;
    }
    name_cache_guard_ = std::make_unique<DirectoryNameCache::ReaddirGuard>(cache);
  }
  void observe_name_cache_entry(std::string_view name) {
    if (name_cache_guard_ && !name.empty()) {
      if (!name_cache_guard_->add_entry(name)) {
        name_cache_guard_.reset();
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
  }
  void abort_name_cache_guard() { name_cache_guard_.reset(); }

  // P41-10: Track parent DirInode::name_mutation_epoch at listing snapshot time
  // so seek_dir_plus() never resurrects deleted children as ghost inodes.
  void record_snapshot_mutation_epoch(uint64_t ep) {
    snapshot_mutation_epoch_ = ep;
  }
  uint64_t snapshot_mutation_epoch() const { return snapshot_mutation_epoch_; }

  // P42-8: PageEvidenceSpan records for each remotely listed page.
  const std::vector<PageEvidenceSpan> &page_evidence_spans() const {
    return page_evidence_spans_;
  }

  // P30 (P1): Records empty-terminal EOF offset so repeated readdir() at or
  // beyond terminal EOF skips redundant remote ListObjects RPCs.
  bool is_at_terminal_eof(off_t off) const {
    return has_terminal_eof_ && off >= terminal_eof_offset_;
  }

 private:
  OssFs *fs_ = nullptr;
  DirInode *inode_ = nullptr;
  const std::string full_path_;
  bool has_terminal_eof_ = false;
  off_t terminal_eof_offset_ = 0;

  // cur_list_res_ saves the results of the last ListObj req,
  // and is cleared when readdir has filled all the entries.
  std::vector<ObjDirent> cur_list_res_;
  std::string last_marker_;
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
  uint64_t snapshot_mutation_epoch_ = 0;
  std::vector<PageEvidenceSpan> page_evidence_spans_;

  DECLARE_TEST_FRIENDS_CLASSES;
};

};  // namespace OssFileSystem

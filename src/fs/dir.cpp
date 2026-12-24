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

#include "dir.h"

#include "fs.h"

namespace OssFileSystem {

void OssDirHandle::ingest_page_to_session_cache(
    const std::string &page_start_marker) {
  // P42-8: Record PageEvidenceSpan interval [first_name, last_name] +
  // directory mutation epoch for every fetched page.
  if (inode_) {
    PageEvidenceSpan span;
    span.starts_at_beginning = page_start_marker.empty();
    span.reaches_eof = last_marker_.empty();
    span.dir_epoch =
        inode_->name_mutation_epoch.load(std::memory_order_acquire);
    if (!cur_list_res_.empty()) {
      span.first_name.assign(cur_list_res_.front().name().data(),
                             cur_list_res_.front().name().size());
      span.last_name.assign(cur_list_res_.back().name().data(),
                            cur_list_res_.back().name().size());
    }
    if (page_evidence_spans_.size() < 256) {
      page_evidence_spans_.push_back(std::move(span));
    }
  }
  if (!session_cache_ || cur_list_res_.empty()) return;
  const uint64_t page_start_off = next_cache_offset_;
  if (!page_start_marker.empty()) {
    session_cache_->record_page_token(page_start_off, page_start_marker);
  }
  for (const auto &ent : cur_list_res_) {
    // P37-10: Skip entries shadowed by dirty_children_ so remote cache offsets
    // stay 1:1 aligned with `off - dirty_cnt` in out_of_order().
    if (dirty_children_.count(ent.name()) > 0) continue;
    clouddrive::ReadDirCachedEntry ce;
    ce.offset = next_cache_offset_++;
    ce.name.assign(ent.name().data(), ent.name().size());
    ce.size = ent.size();
    ce.mtime_sec = static_cast<int64_t>(ent.mtime().tv_sec);
    ce.is_dir = (ent.type() == DT_DIR);
    session_cache_->append_entry(ce, page_start_marker, page_start_off);
  }
}

bool OssDirHandle::out_of_order(off_t off, bool *is_offset_tuned) {
  if (is_offset_tuned) *is_offset_tuned = false;

  if (off == fill_cnt_) return false;

  // P42-8: Abort any active ReaddirGuard immediately on non-sequential seekdir
  // jump so a partial or re-ordered directory scan can never publish a
  // truncated DirectoryNameCache snapshot!
  abort_name_cache_guard();

  if (dirty_child_iter_ != dirty_children_.end()) return true;
  if (unlikely(off > fill_cnt_)) return true;

  // Only jumping backwards is supported.
  auto diff = fill_cnt_ - off;
  int index = (int)pos_ - 1;
  for (; index >= 0; index--) {
    if (!dirty_children_.count(cur_list_res_[index].name()) && (--diff == 0)) {
      // clang-format off
      LOG_INFO("[cur_list_res] Jump backwards to `, fill_cnt: `, cur_list_res size: `, pos_: `, last_response size: `",
          off, fill_cnt_, cur_list_res_.size(), pos_, last_response_.size());
      // clang-format on
      break;
    }
  }

  if (diff > 0 && !last_response_.empty()) {
    index = last_response_.size() - 1;
    for (; index >= 0; index--) {
      if (!dirty_children_.count(last_response_[index].name()) &&
          (--diff == 0)) {
        // clang-format off
        LOG_INFO("[last_response] Jump backwards to `, fill_cnt: `, cur_list_res size: `, pos_: `, last_response size: `",
            off, fill_cnt_, cur_list_res_.size(), pos_, last_response_.size());
        // clang-format on
        cur_list_res_.insert(cur_list_res_.begin(),
                             last_response_.begin() + index,
                             last_response_.end());
        // P37-10: Erase the entire moved suffix [index, end()), not just a
        // single element, to avoid duplicating entries on repeated backward seeks.
        last_response_.erase(last_response_.begin() + index,
                             last_response_.end());
        index = 0;
        break;
      }
    }
  }

  if (0 == diff) {
    pos_ = index;
    fill_cnt_ = off;
    if (is_offset_tuned) *is_offset_tuned = true;
    return false;
  }
  if (session_cache_ && off >= 0) {
    if (is_at_terminal_eof(off)) {
      fill_cnt_ = off;
      cur_list_res_.clear();
      pos_ = 0;
      if (is_offset_tuned) *is_offset_tuned = true;
      return false;
    }
    const off_t dirty_cnt = static_cast<off_t>(dirty_children_.size());
    if (off >= dirty_cnt) {
      const uint64_t target_remote_off = static_cast<uint64_t>(off - dirty_cnt);
      uint64_t page_off = 0;
      std::string tok;
      bool have_anchor = false;
      // P30 (P1): Probe Tier-2 ReadDirSessionCache::find_sparse_anchor first
      // (stride-16 checkpoints with embedded page_token) before falling back to
      // Tier-3 page-boundary continuation tokens.
      clouddrive::ReadDirSparseAnchor sparse_anchor;
      if (session_cache_->find_sparse_anchor(target_remote_off, &sparse_anchor) &&
          !sparse_anchor.page_token.empty() &&
          sparse_anchor.page_start_offset <= target_remote_off) {
        // P37-10: Start advancing from page_start_offset (matching page_token),
        // NOT mid-page sparse_anchor.offset!
        page_off = sparse_anchor.page_start_offset;
        tok = sparse_anchor.page_token;
        have_anchor = true;
      } else if (session_cache_->find_page_token(target_remote_off, &page_off,
                                                 &tok) &&
                 !tok.empty() && page_off <= target_remote_off) {
        have_anchor = true;
      }
      if (have_anchor) {
        // P21 (P1-3) / P23 (P0-11): Resume cleanly from the matched page token
        // without silent EOF at `target_remote_off == page_off` or off-by-one
        // duplication when `target_remote_off > page_off`. Save state so any
        // transient fetch failure rolls back intact before falling back to 0.
        LOG_DEBUG(
            "[ReadDirSessionCache] out-of-order seek off=` (remote=`) resumed "
            "from page token at remote_off=`",
            off, target_remote_off, page_off);
        std::string saved_marker = last_marker_;
        auto saved_cur = cur_list_res_;
        auto saved_last = last_response_;
        auto saved_dirty_it = dirty_child_iter_;
        size_t saved_pos = pos_;
        off_t saved_fill = fill_cnt_;
        uint64_t saved_next_cache = next_cache_offset_;
        bool saved_tried = has_tried_listing_;

        dirty_child_iter_ = dirty_children_.end();
        last_marker_ = std::move(tok);
        cur_list_res_.clear();
        last_response_.clear();
        pos_ = 0;
        has_tried_listing_ = true;
        next_cache_offset_ = page_off;

        // First next() loads the page starting at `page_off` and positions
        // `cur_list_res_[pos_]` at exact remote entry `page_off`.
        int nr = next(nullptr);
        bool positioned = (nr > 0);
        uint64_t cur_remote = page_off;
        while (positioned && cur_remote < target_remote_off) {
          nr = next(nullptr);
          if (nr <= 0) {
            positioned = false;
            break;
          }
          cur_remote++;
        }
        if (positioned && cur_remote == target_remote_off && get() != nullptr) {
          fill_cnt_ = off;
          if (is_offset_tuned) *is_offset_tuned = true;
          return false;
        }
        // Roll back mutated cursor state cleanly before caller refreshes from 0.
        last_marker_ = std::move(saved_marker);
        cur_list_res_ = std::move(saved_cur);
        last_response_ = std::move(saved_last);
        dirty_child_iter_ = saved_dirty_it;
        pos_ = saved_pos;
        fill_cnt_ = saved_fill;
        next_cache_offset_ = saved_next_cache;
        has_tried_listing_ = saved_tried;
      }
    }
  }
  return true;
}

// If next() returns 0, the next get() will not return nullptr.
int OssDirHandle::next(bool *need_construct_inodes) {
  if (need_construct_inodes) *need_construct_inodes = false;

  // Case 1: there still are dirty children not loaded.
  if (dirty_child_iter_ != dirty_children_.end() &&
      (++dirty_child_iter_) != dirty_children_.end()) {
    return 1;
  }

  std::string_view entry_name;
  int r = 0;
  do {
    // Case 2: not list over, keep consuming cur_list_res_.
    ++pos_;
    if (pos_ < cur_list_res_.size()) {
      entry_name = cur_list_res_[pos_].name();
      continue;
    }

    // Case 3: cur_list_res_ has been all consumed.
    // Need to trigger a new ListObj req.
    pos_ = 0;
    // Must clear cur_list_res_ here. If the list is over and last marker is
    // empty, readdir() will return 0 this time. And we need to make sure the
    // next readdir() won't get anything.
    auto start_iter = cur_list_res_.begin();
    const size_t resp_cap = std::max<size_t>(1, effective_last_response_cap_);
    if (cur_list_res_.size() > resp_cap) {
      start_iter += cur_list_res_.size() - resp_cap;
    }
    last_response_.assign(start_iter, cur_list_res_.end());

    cur_list_res_.clear();
    if (!has_tried_listing_ || !last_marker_.empty()) {
      if (need_construct_inodes) *need_construct_inodes = false;
      std::string page_start_marker;
      std::unordered_set<std::string> seen_markers;
      do {
        page_start_marker = last_marker_;
        r = fs_->get_one_list_results(full_path_, cur_list_res_, last_marker_);
        if (r < 0) return r;
        // P29 (NEW-P0-9): Abort on repeated/stalled pagination marker across
        // empty filtered pages instead of spinning forever.
        if (!last_marker_.empty() && cur_list_res_.empty() &&
            !seen_markers.insert(last_marker_).second) {
          LOG_ERROR("readdir stalled on repeated pagination marker ` for `",
                    last_marker_, full_path_);
          last_marker_.clear();
          return -EIO;
        }
      } while (!last_marker_.empty() && cur_list_res_.empty());
      has_tried_listing_ = true;
      ingest_page_to_session_cache(page_start_marker);
      if (last_marker_.empty() && cur_list_res_.empty()) {
        has_terminal_eof_ = true;
        terminal_eof_offset_ = fill_cnt_;
      }

      if (!cur_list_res_.empty()) {
        if (need_construct_inodes) *need_construct_inodes = true;
        entry_name = cur_list_res_[pos_].name();
        continue;
      }
    }

    // Case 4: list is over, readdir is completed now.
    return 0;
  } while (dirty_children_.count(entry_name));
  return 1;
}

// Called every time when offset == 0.
// Make sure the next get() will not return nullptr if
// dirty_children_ is not empty or the list result is not empty.
int OssDirHandle::refresh_dir(std::map<estring, ObjDirent> &dirty_children) {
  dirty_children_.swap(dirty_children);
  dirty_child_iter_ = dirty_children_.begin();
  fill_cnt_ = 0;
  pos_ = 0;

  last_marker_.clear();  // list from the beginning
  last_response_.clear();
  cur_list_res_.clear();
  has_tried_listing_ = false;
  next_cache_offset_ = 0;
  has_terminal_eof_ = false;
  terminal_eof_offset_ = 0;
  page_evidence_spans_.clear();

  if (!dirty_children_.empty()) return 0;

  // The order is seek_dir(refresh_dir) -> get() -> next(), so we should make
  // sure the next get() right after refresh_dir() can get a valid entry.
  // Therefore, if there are no dirty children, we should trigger a new ListObj
  // req to make sure the next get() can read from cur_list_res_[0].
  int r = 0;
  // Maybe the obj name is invalid and we get an empty cur_list_res_ (e.g.
  // max_keys=1). Retry until we get a non-empty cur_list_res_.
  std::string page_start_marker;
  std::unordered_set<std::string> seen_markers;
  do {
    page_start_marker = last_marker_;
    r = fs_->get_one_list_results(full_path_, cur_list_res_, last_marker_);
    if (r < 0) return r;
    // P29 (NEW-P0-9): Abort on repeated/stalled pagination marker.
    if (!last_marker_.empty() && cur_list_res_.empty() &&
        !seen_markers.insert(last_marker_).second) {
      LOG_ERROR("refresh_dir stalled on repeated pagination marker ` for `",
                last_marker_, full_path_);
      last_marker_.clear();
      return -EIO;
    }
  } while (!last_marker_.empty() && cur_list_res_.empty());
  has_tried_listing_ = true;
  ingest_page_to_session_cache(page_start_marker);
  if (last_marker_.empty() && cur_list_res_.empty()) {
    has_terminal_eof_ = true;
    terminal_eof_offset_ = 0;
  }

  return r;
}

}  // namespace OssFileSystem

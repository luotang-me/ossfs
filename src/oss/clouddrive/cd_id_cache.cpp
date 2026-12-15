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

#include "cd_id_cache.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <unordered_set>
#include <vector>

#include "cd_api.h"
#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

static bool is_in_subtree(const std::string &key, const std::string &root) {
  if (root == "/") return true;
  if (key.size() < root.size() || key.compare(0, root.size(), root) != 0) {
    return false;
  }
  return key.size() == root.size() || key[root.size()] == '/';
}

constexpr uint64_t kMaxNegativeTtlUs = 2ULL * 1000 * 1000;

IdPathCache::IdPathCache(uint64_t dir_ttl_us, uint64_t file_ttl_us,
                         size_t max_entries, bool retain_expired,
                         bool case_insensitive, uint64_t negative_ttl_us,
                         bool block_norm_dupes, uint64_t max_bytes)
    : dir_ttl_us_(dir_ttl_us),
      file_ttl_us_(file_ttl_us),
      negative_ttl_us_(negative_ttl_us > 0
                           ? negative_ttl_us
                           : std::min(file_ttl_us, kMaxNegativeTtlUs)),
      max_entries_(max_entries),
      max_bytes_(max_bytes),
      retain_expired_(retain_expired),
      case_insensitive_(case_insensitive),
      block_norm_dupes_(block_norm_dupes) {}

uint64_t IdPathCache::estimate_entry_bytes(const std::string &path,
                                           const Entry &e) {
  uint64_t sz = sizeof(Entry) + 64 + path.size();
  if (!e.is_negative) {
    sz += e.item.id.size() + e.item.name.size() + e.item.parent_id.size() +
          e.item.etag.size() + e.item.version.size() +
          e.item.content_hash.size() + e.item.local_content_md5.size() +
          e.item.remote_drive_id.size() + e.item.sha1_hash.size() +
          e.item.sha256_hash.size() + e.item.export_mime.size() +
          e.item.shortcut_target_id.size() + e.item.resource_key.size() +
          e.item.owner.size() + e.item.permissions.size() +
          e.item.labels.size() + e.item.web_url.size();
  }
  return sz;
}

uint64_t IdPathCache::now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void IdPathCache::erase_id_index_locked(const std::string &path,
                                        const Entry &e) {
  if (e.is_negative) return;
  if (!e.item.id.empty()) {
    auto id_it = id_to_path_.find(e.item.id);
    if (id_it != id_to_path_.end() && id_it->second == path) {
      id_to_path_.erase(id_it);
    }
  }
  if (!e.item.shortcut_target_id.empty()) {
    auto sit = shortcut_target_to_paths_.find(e.item.shortcut_target_id);
    if (sit != shortcut_target_to_paths_.end()) {
      sit->second.erase(path);
      if (sit->second.empty()) shortcut_target_to_paths_.erase(sit);
    }
  }
}

void IdPathCache::erase_entry_locked(std::map<std::string, Entry>::iterator it) {
  uint64_t eb = estimate_entry_bytes(it->first, it->second);
  estimated_bytes_ = (estimated_bytes_ >= eb) ? (estimated_bytes_ - eb) : 0;
  erase_id_index_locked(it->first, it->second);
  map_.erase(it);
}

void IdPathCache::drop_complete_dir_for_parent_locked(const std::string &path) {
  if (path == "/" || complete_dirs_.empty()) return;
  std::string_view parent_sv, name_sv;
  split_path(path, &parent_sv, &name_sv);
  auto cit = complete_dirs_.find(parent_sv);
  if (cit != complete_dirs_.end()) complete_dirs_.erase(cit);
}

uint64_t IdPathCache::dir_gen_locked(std::string_view dir_path) const {
  auto it = dir_gen_.find(dir_path);
  uint64_t g = (it != dir_gen_.end()) ? it->second : 0;
  return g > global_gen_ ? g : global_gen_;
}

void IdPathCache::bump_global_gen_locked() {
  global_gen_ = ++gen_seq_;
  dir_gen_.clear();
}

void IdPathCache::bump_dir_gen_locked(std::string_view dir_path) {
  if (dir_path.empty()) return;
  auto it = dir_gen_.find(dir_path);
  if (it != dir_gen_.end()) {
    it->second = ++gen_seq_;
    return;
  }
  if (dir_gen_.size() >= max_entries_) {
    bump_global_gen_locked();
    return;
  }
  dir_gen_.emplace(std::string(dir_path), ++gen_seq_);
}

void IdPathCache::bump_parent_dir_gen_locked(const std::string &path) {
  if (path == "/") return;
  std::string_view parent_sv, name_sv;
  split_path(path, &parent_sv, &name_sv);
  bump_dir_gen_locked(parent_sv);
}

void IdPathCache::bump_subtree_dir_gen_locked(const std::string &path) {
  if (path == "/") {
    bump_global_gen_locked();
    return;
  }
  bump_parent_dir_gen_locked(path);
  const uint64_t next_gen = ++gen_seq_;
  auto existing = dir_gen_.find(path);
  if (existing != dir_gen_.end()) {
    existing->second = next_gen;
  } else if (dir_gen_.size() >= max_entries_) {
    bump_global_gen_locked();
    return;
  } else {
    dir_gen_.emplace(path, next_gen);
  }
  const std::string prefix = path + "/";
  for (auto it = dir_gen_.lower_bound(prefix);
       it != dir_gen_.end() &&
       it->first.compare(0, prefix.size(), prefix) == 0;
       ++it) {
    it->second = next_gen;
  }
}

uint64_t IdPathCache::dir_generation(const std::string &dir_path) {
  std::shared_lock<std::shared_mutex> l(mu_);
  return dir_gen_locked(dir_path);
}

static bool is_revalidatable(const DriveItem &item) {
  return !item.id.empty() &&
         (!item.etag.empty() || item.fs_id > 0 || !item.version.empty());
}

IdPathCache::LookupStatus IdPathCache::lookup(const std::string &path,
                                              DriveItem *out) {
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto it = map_.find(path);
  if (it != map_.end()) {
    if (it->second.expire_at_us > now) {
      if (it->second.is_negative) {
        DECLARE_METRIC_VALUE(cd_id_cache_neg_hit, Metric::kInternalMetrics, 0,
                             0, 1);
        return LookupStatus::kNegative;
      }
      if (out) *out = it->second.item;
      DECLARE_METRIC_VALUE(cd_id_cache_hit, Metric::kInternalMetrics, 0, 0, 1);
      return LookupStatus::kHit;
    }
  }
  if (case_insensitive_ && path != "/") {
    std::string_view parent_sv, name_sv;
    split_path(path, &parent_sv, &name_sv);
    std::string prefix = (parent_sv == "/") ? "/" : (std::string(parent_sv) + "/");
    for (auto cit = map_.lower_bound(prefix); cit != map_.end(); ++cit) {
      if (cit->first.compare(0, prefix.size(), prefix) != 0) break;
      if (cit->first.size() == prefix.size()) continue;
      if (cit->first.find('/', prefix.size()) != std::string::npos) continue;
      if (cit->second.is_negative || cit->second.expire_at_us <= now) continue;
      std::string_view cname(cit->first.data() + prefix.size(),
                             cit->first.size() - prefix.size());
      if (ascii_equals_ignore_case(cname, name_sv)) {
        if (out) *out = cit->second.item;
        DECLARE_METRIC_VALUE(cd_id_cache_hit, Metric::kInternalMetrics, 0, 0, 1);
        return LookupStatus::kHit;
      }
    }
  }
  if (path != "/" && !complete_dirs_.empty()) {
    std::string_view parent_sv, name_sv;
    split_path(path, &parent_sv, &name_sv);
    auto cit = complete_dirs_.find(parent_sv);
    if (cit != complete_dirs_.end() && cit->second > now) {
      DECLARE_METRIC_VALUE(cd_id_cache_neg_hit, Metric::kInternalMetrics, 0, 0,
                           1);
      return LookupStatus::kNegative;
    }
  }
  DECLARE_METRIC_VALUE(cd_id_cache_miss, Metric::kInternalMetrics, 0, 0, 1);
  return LookupStatus::kMiss;
}

bool IdPathCache::get(const std::string &path, DriveItem *out) {
  return lookup(path, out) == LookupStatus::kHit;
}

bool IdPathCache::get_stale(const std::string &path, DriveItem *out) {
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto it = map_.find(path);
  if (it == map_.end() || it->second.is_negative ||
      it->second.expire_at_us > now || !is_revalidatable(it->second.item)) {
    return false;
  }
  if (out) *out = it->second.item;
  return true;
}

bool IdPathCache::get_stale_any(const std::string &path, DriveItem *out) {
  std::shared_lock<std::shared_mutex> l(mu_);
  auto it = map_.find(path);
  if (it == map_.end() || it->second.is_negative) return false;
  if (out) *out = it->second.item;
  return true;
}

bool IdPathCache::list_cached_dir_any(const std::string &dir_path,
                                      std::vector<DriveItem> *out) {
  out->clear();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto dir_it = map_.find(dir_path);
  bool known_dir = (dir_it != map_.end() && !dir_it->second.is_negative &&
                    dir_it->second.item.is_dir) ||
                   complete_dirs_.count(dir_path) != 0;
  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  for (auto it = map_.lower_bound(prefix); it != map_.end(); ++it) {
    if (it->first.compare(0, prefix.size(), prefix) != 0) break;
    if (it->first.size() == prefix.size()) continue;
    if (it->first.find('/', prefix.size()) != std::string::npos) continue;
    if (!it->second.is_negative) {
      out->push_back(it->second.item);
    }
  }
  return known_dir || !out->empty();
}

bool IdPathCache::lookup_case_insensitive(const std::string &parent_path,
                                          std::string_view name,
                                          std::string *matched_path_out,
                                          DriveItem *out) {
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  std::string prefix = (parent_path == "/") ? "/" : (parent_path + "/");
  for (auto it = map_.lower_bound(prefix); it != map_.end(); ++it) {
    if (it->first.compare(0, prefix.size(), prefix) != 0) break;
    if (it->first.size() == prefix.size()) continue;
    if (it->first.find('/', prefix.size()) != std::string::npos) continue;
    if (it->second.is_negative || it->second.expire_at_us <= now) continue;
    std::string_view child_name(it->first.data() + prefix.size(),
                                it->first.size() - prefix.size());
    if (ascii_equals_ignore_case(child_name, name)) {
      if (matched_path_out) *matched_path_out = it->first;
      if (out) *out = it->second.item;
      return true;
    }
  }
  return false;
}

void IdPathCache::ensure_capacity_locked(const std::string &path,
                                         uint64_t now) {
  const bool over_entries =
      (map_.size() >= max_entries_ && map_.find(path) == map_.end());
  const bool over_bytes = (max_bytes_ > 0 && estimated_bytes_ >= max_bytes_);
  if (over_entries || over_bytes) {
    for (auto it = map_.begin(); it != map_.end();) {
      if (it->first != "/" && it->second.expire_at_us <= now) {
        auto next = std::next(it);
        drop_complete_dir_for_parent_locked(it->first);
        erase_entry_locked(it);
        it = next;
      } else {
        ++it;
      }
    }
    const bool still_over_entries = (map_.size() >= max_entries_);
    const uint64_t target_bytes = (max_bytes_ * 8ULL) / 10ULL;
    const bool still_over_bytes =
        (max_bytes_ > 0 && estimated_bytes_ >= max_bytes_);
    if (still_over_entries || still_over_bytes) {
      struct Candidate {
        bool is_positive;
        uint64_t expire_at_us;
        std::string key;
      };
      std::vector<Candidate> victims;
      victims.reserve(map_.size());
      for (const auto &kv : map_) {
        if (kv.first == "/") continue;
        victims.push_back({!kv.second.is_negative, kv.second.expire_at_us,
                           kv.first});
      }
      if (!victims.empty()) {
        std::sort(victims.begin(), victims.end(),
                  [](const Candidate &a, const Candidate &b) {
                    if (a.is_positive != b.is_positive) {
                      return !a.is_positive;
                    }
                    return a.expire_at_us < b.expire_at_us;
                  });
        size_t min_drop =
            still_over_entries ? std::max<size_t>(1, victims.size() / 5) : 0;
        for (size_t i = 0; i < victims.size(); i++) {
          if (i >= min_drop &&
              (max_bytes_ == 0 || estimated_bytes_ <= target_bytes)) {
            break;
          }
          auto it = map_.find(victims[i].key);
          if (it != map_.end()) {
            drop_complete_dir_for_parent_locked(it->first);
            complete_dirs_.erase(it->first);
            erase_entry_locked(it);
          }
        }
      }
    }
  }
}

void IdPathCache::put_locked(const std::string &path, const DriveItem &item,
                             uint64_t now) {
  uint64_t ttl = item.is_dir ? dir_ttl_us_ : file_ttl_us_;
  if (ttl == 0) {
    auto it = map_.find(path);
    if (it != map_.end()) {
      erase_entry_locked(it);
      mutation_version_.fetch_add(1, std::memory_order_relaxed);
    }
    return;
  }
  ensure_capacity_locked(path, now);
  Entry next_ent{item, now + ttl, false};
  uint64_t new_eb = estimate_entry_bytes(path, next_ent);
  auto it = map_.find(path);
  if (it != map_.end()) {
    uint64_t old_eb = estimate_entry_bytes(it->first, it->second);
    estimated_bytes_ =
        (estimated_bytes_ >= old_eb) ? (estimated_bytes_ - old_eb) : 0;
    erase_id_index_locked(it->first, it->second);
    it->second = std::move(next_ent);
  } else {
    map_.emplace(path, std::move(next_ent));
  }
  estimated_bytes_ += new_eb;
  if (!item.id.empty()) {
    id_to_path_[item.id] = path;
  }
  if (!item.shortcut_target_id.empty()) {
    shortcut_target_to_paths_[item.shortcut_target_id].insert(path);
  }
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

void IdPathCache::put(const std::string &path, const DriveItem &item,
                      bool bump_dir_gen) {
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  put_locked(path, item, now);
  if (bump_dir_gen) {
    bump_parent_dir_gen_locked(path);
  }
}

bool IdPathCache::put_if_gen(const std::string &path, const DriveItem &item,
                             uint64_t expected_parent_gen) {
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  if (path != "/") {
    std::string_view parent_sv, name_sv;
    split_path(path, &parent_sv, &name_sv);
    if (dir_gen_locked(parent_sv) != expected_parent_gen) {
      return false;
    }
  }
  put_locked(path, item, now);
  return true;
}

bool IdPathCache::put_negative(const std::string &path,
                               uint64_t expected_parent_gen, bool check_gen) {
  if (path == "/") return false;
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  if (check_gen) {
    std::string_view parent_sv, name_sv;
    split_path(path, &parent_sv, &name_sv);
    if (dir_gen_locked(parent_sv) != expected_parent_gen) {
      return false;
    }
  } else {
    bump_parent_dir_gen_locked(path);
  }
  if (negative_ttl_us_ == 0) return true;
  ensure_capacity_locked(path, now);
  Entry neg_ent{DriveItem{}, now + negative_ttl_us_, true};
  uint64_t new_eb = estimate_entry_bytes(path, neg_ent);
  auto it = map_.find(path);
  if (it != map_.end()) {
    uint64_t old_eb = estimate_entry_bytes(it->first, it->second);
    estimated_bytes_ =
        (estimated_bytes_ >= old_eb) ? (estimated_bytes_ - old_eb) : 0;
    erase_id_index_locked(it->first, it->second);
    it->second = std::move(neg_ent);
  } else {
    map_.emplace(path, std::move(neg_ent));
  }
  estimated_bytes_ += new_eb;
  return true;
}

void IdPathCache::erase(const std::string &path) {
  std::unique_lock<std::shared_mutex> l(mu_);
  drop_complete_dir_for_parent_locked(path);
  complete_dirs_.erase(path);
  bump_parent_dir_gen_locked(path);
  bump_dir_gen_locked(path);
  auto it = map_.find(path);
  if (it != map_.end()) {
    erase_entry_locked(it);
    mutation_version_.fetch_add(1, std::memory_order_relaxed);
  }
}

void IdPathCache::erase_complete_dirs_subtree_locked(const std::string &path) {
  if (path == "/") {
    complete_dirs_.clear();
    return;
  }
  for (auto it = complete_dirs_.begin(); it != complete_dirs_.end();) {
    it = is_in_subtree(it->first, path) ? complete_dirs_.erase(it)
                                        : std::next(it);
  }
}

void IdPathCache::erase_subtree_locked(const std::string &path) {
  erase_complete_dirs_subtree_locked(path);
  bump_subtree_dir_gen_locked(path);
  if (path == "/") {
    map_.clear();
    estimated_bytes_ = 0;
    id_to_path_.clear();
    shortcut_target_to_paths_.clear();
    mutation_version_.fetch_add(1, std::memory_order_relaxed);
    return;
  }
  bool changed = false;
  auto it = map_.lower_bound(path);
  while (it != map_.end() && is_in_subtree(it->first, path)) {
    auto next = std::next(it);
    erase_entry_locked(it);
    it = next;
    changed = true;
  }
  // Keys such as "/a b" sort between "/a" and "/a/", so scan from "/a/" too.
  it = map_.lower_bound(path + "/");
  while (it != map_.end() && is_in_subtree(it->first, path)) {
    auto next = std::next(it);
    erase_entry_locked(it);
    it = next;
    changed = true;
  }
  if (changed) mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

void IdPathCache::erase_subtree(const std::string &path) {
  std::unique_lock<std::shared_mutex> l(mu_);
  erase_subtree_locked(path);
}

void IdPathCache::move_subtree_locked(const std::string &from,
                                      const std::string &to) {
  if (from == to || from == "/") return;

  std::vector<std::pair<std::string, Entry>> moved;
  for (const auto &start : {from, from + "/"}) {
    for (auto it = map_.lower_bound(start);
         it != map_.end() && is_in_subtree(it->first, from);) {
      auto next = std::next(it);
      uint64_t old_eb = estimate_entry_bytes(it->first, it->second);
      estimated_bytes_ =
          (estimated_bytes_ >= old_eb) ? (estimated_bytes_ - old_eb) : 0;
      erase_id_index_locked(it->first, it->second);
      if (!it->second.is_negative) {
        moved.emplace_back(to + it->first.substr(from.size()),
                           std::move(it->second));
      }
      map_.erase(it);
      it = next;
    }
  }

  erase_complete_dirs_subtree_locked(from);
  bump_subtree_dir_gen_locked(from);
  erase_subtree_locked(to);
  size_t slash = to.rfind('/');
  std::string new_name = to.substr(slash + 1);
  for (auto &kv : moved) {
    if (kv.first == to) kv.second.item.name = new_name;
    if (!kv.second.is_negative && !kv.second.item.id.empty()) {
      id_to_path_[kv.second.item.id] = kv.first;
    }
    if (!kv.second.is_negative && !kv.second.item.shortcut_target_id.empty()) {
      shortcut_target_to_paths_[kv.second.item.shortcut_target_id].insert(
          kv.first);
    }
    uint64_t new_eb = estimate_entry_bytes(kv.first, kv.second);
    auto existing = map_.find(kv.first);
    if (existing != map_.end()) {
      uint64_t prev_eb = estimate_entry_bytes(existing->first, existing->second);
      estimated_bytes_ =
          (estimated_bytes_ >= prev_eb) ? (estimated_bytes_ - prev_eb) : 0;
      existing->second = std::move(kv.second);
    } else {
      map_.emplace(kv.first, std::move(kv.second));
    }
    estimated_bytes_ += new_eb;
  }
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

void IdPathCache::move_subtree(const std::string &from, const std::string &to) {
  std::unique_lock<std::shared_mutex> l(mu_);
  move_subtree_locked(from, to);
}

bool IdPathCache::sync_dir_children(const std::string &dir_path,
                                    const std::vector<DriveItem> &children,
                                    uint64_t expected_dir_gen, bool check_gen) {
  // Optional --vfs-block-norm-dupes guard: reject duplicate filenames that
  // collide under Unicode NFC / ASCII case-folding instead of silently
  // overwriting the earlier sibling.
  std::vector<const DriveItem *> accepted;
  accepted.reserve(children.size());
  std::unordered_set<std::string> live_names;
  live_names.reserve(children.size());
  std::unordered_set<std::string> seen_norm;
  if (block_norm_dupes_) seen_norm.reserve(children.size());
  for (const auto &it : children) {
    if (block_norm_dupes_) {
      std::string norm = normalize_utf8_nfc(it.name);
      if (case_insensitive_) norm = to_lower_ascii(norm);
      if (!seen_norm.insert(norm).second) {
        LOG_WARN("vfs_block_norm_dupes: hiding normalized duplicate '`' in '`'",
                 it.name, dir_path);
        continue;
      }
    }
    accepted.push_back(&it);
    live_names.insert(it.name);
  }

  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  if (check_gen && dir_gen_locked(dir_path) != expected_dir_gen) {
    return false;
  }
  for (auto it = map_.lower_bound(prefix);
       it != map_.end() &&
       it->first.compare(0, prefix.size(), prefix) == 0;) {
    if (it->first.size() == prefix.size()) {
      ++it;
      continue;
    }
    size_t next_slash = it->first.find('/', prefix.size());
    std::string child_name =
        (next_slash == std::string::npos)
            ? it->first.substr(prefix.size())
            : it->first.substr(prefix.size(), next_slash - prefix.size());
    if (live_names.count(child_name) == 0) {
      auto next = std::next(it);
      erase_entry_locked(it);
      it = next;
    } else {
      ++it;
    }
  }

  for (const DriveItem *item_ptr : accepted) {
    const DriveItem &item = *item_ptr;
    std::string child_path = join_path(dir_path, item.name);
    put_locked(child_path, item, now);
    if (item.is_dir && item.is_empty_dir && file_ttl_us_ > 0) {
      complete_dirs_[child_path] = now + file_ttl_us_;
    }
  }
  if (file_ttl_us_ > 0) {
    if (complete_dirs_.size() >= max_entries_ &&
        complete_dirs_.find(dir_path) == complete_dirs_.end()) {
      for (auto it = complete_dirs_.begin(); it != complete_dirs_.end();) {
        it = it->second <= now ? complete_dirs_.erase(it) : std::next(it);
      }
      if (complete_dirs_.size() >= max_entries_) {
        std::vector<std::pair<uint64_t, std::string>> victims;
        victims.reserve(complete_dirs_.size());
        for (const auto &kv : complete_dirs_) {
          victims.emplace_back(kv.second, kv.first);
        }
        size_t drop_n = std::max<size_t>(1, victims.size() / 5);
        std::nth_element(victims.begin(), victims.begin() + drop_n,
                         victims.end(),
                         [](const auto &a, const auto &b) {
                           return a.first < b.first;
                         });
        for (size_t i = 0; i < drop_n; i++) {
          complete_dirs_.erase(victims[i].second);
        }
      }
    }
    complete_dirs_[dir_path] = now + file_ttl_us_;
  }
  bump_dir_gen_locked(dir_path);
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

void IdPathCache::mark_dir_complete(const std::string &dir_path) {
  if (file_ttl_us_ == 0) return;
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  if (complete_dirs_.size() >= max_entries_ &&
      complete_dirs_.find(dir_path) == complete_dirs_.end()) {
    for (auto it = complete_dirs_.begin(); it != complete_dirs_.end();) {
      it = it->second <= now ? complete_dirs_.erase(it) : std::next(it);
    }
    if (complete_dirs_.size() >= max_entries_) {
      std::vector<std::pair<uint64_t, std::string>> victims;
      victims.reserve(complete_dirs_.size());
      for (const auto &kv : complete_dirs_) {
        victims.emplace_back(kv.second, kv.first);
      }
      size_t drop_n = std::max<size_t>(1, victims.size() / 5);
      std::nth_element(victims.begin(), victims.begin() + drop_n, victims.end(),
                       [](const auto &a, const auto &b) {
                         return a.first < b.first;
                       });
      for (size_t i = 0; i < drop_n; i++) {
        complete_dirs_.erase(victims[i].second);
      }
    }
  }
  complete_dirs_[dir_path] = now + file_ttl_us_;
  bump_dir_gen_locked(dir_path);
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

bool IdPathCache::list_complete_dir(const std::string &dir_path,
                                    std::vector<DriveItem> *out) {
  if (file_ttl_us_ == 0) return false;
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto cit = complete_dirs_.find(dir_path);
  if (cit == complete_dirs_.end() || cit->second <= now) return false;

  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  std::vector<DriveItem> result;
  for (auto it = map_.lower_bound(prefix);
       it != map_.end() &&
       it->first.compare(0, prefix.size(), prefix) == 0;
       ++it) {
    if (it->first.size() == prefix.size()) continue;
    if (it->first.find('/', prefix.size()) != std::string::npos) continue;
    if (it->second.is_negative) continue;
    if (it->second.expire_at_us <= now) {
      return false;
    }
    result.push_back(it->second.item);
  }
  *out = std::move(result);
  return true;
}

bool IdPathCache::list_complete_dir_stale(const std::string &dir_path,
                                          std::vector<DriveItem> *out,
                                          bool *is_stale_out,
                                          uint64_t stale_grace_us) {
  if (is_stale_out) *is_stale_out = false;
  if (file_ttl_us_ == 0) return false;
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto cit = complete_dirs_.find(dir_path);
  if (cit == complete_dirs_.end()) return false;
  bool stale = (cit->second <= now);
  if (stale && (now - cit->second) > stale_grace_us) {
    return false;
  }

  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  std::vector<DriveItem> result;
  for (auto it = map_.lower_bound(prefix);
       it != map_.end() &&
       it->first.compare(0, prefix.size(), prefix) == 0;
       ++it) {
    if (it->first.size() == prefix.size()) continue;
    if (it->first.find('/', prefix.size()) != std::string::npos) continue;
    if (it->second.is_negative) continue;
    if (it->second.expire_at_us <= now) {
      if ((now - it->second.expire_at_us) > stale_grace_us) {
        return false;
      }
      stale = true;
    }
    result.push_back(it->second.item);
  }
  if (is_stale_out) *is_stale_out = stale;
  *out = std::move(result);
  return true;
}

void IdPathCache::list_cached_dir_children(const std::string &dir_path,
                                           std::vector<DriveItem> *out,
                                           size_t max_items) {
  list_cached_dir_children_after(dir_path, "", out, max_items);
}

void IdPathCache::list_cached_dir_children_after(const std::string &dir_path,
                                                 const std::string &after_name,
                                                 std::vector<DriveItem> *out,
                                                 size_t max_items) {
  if (!out || max_items == 0) return;
  uint64_t now = now_us();
  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  std::shared_lock<std::shared_mutex> l(mu_);
  auto it = after_name.empty() ? map_.lower_bound(prefix)
                               : map_.upper_bound(prefix + after_name);
  while (it != map_.end() &&
         it->first.compare(0, prefix.size(), prefix) == 0 &&
         out->size() < max_items) {
    if (it->first.size() == prefix.size()) {
      ++it;
      continue;
    }
    size_t slash = it->first.find('/', prefix.size());
    if (slash != std::string::npos) {
      // Jump over all descendants of this subdirectory in O(log N):
      // every key inside "<dir>/<sub>/" has '/' (0x2F) at index `slash`, so
      // "<dir>/<sub>0" (0x30) is the first possible key after the subtree.
      std::string next_key = it->first.substr(0, slash);
      next_key.push_back('0');
      it = map_.lower_bound(next_key);
      continue;
    }
    if (!it->second.is_negative && it->second.expire_at_us > now) {
      out->push_back(it->second.item);
    }
    ++it;
  }
}

void IdPathCache::list_stale_dir_children(
    const std::string &dir_path,
    std::vector<std::pair<std::string, DriveItem>> *out, size_t max_items) {
  if (!out || max_items == 0) return;
  uint64_t now = now_us();
  std::string prefix = (dir_path == "/") ? "/" : (dir_path + "/");
  std::shared_lock<std::shared_mutex> l(mu_);
  for (auto it = map_.lower_bound(prefix);
       it != map_.end() &&
       it->first.compare(0, prefix.size(), prefix) == 0 &&
       out->size() < max_items;
       ++it) {
    if (it->first.size() == prefix.size()) continue;
    if (it->first.find('/', prefix.size()) != std::string::npos) continue;
    if (it->second.is_negative || it->second.expire_at_us > now) continue;
    if (!is_revalidatable(it->second.item)) continue;
    out->emplace_back(it->first, it->second.item);
  }
}

void IdPathCache::apply_remote_change(
    const DriveChange &ch, bool provider_allows_dups,
    std::vector<std::string> *invalidated_paths,
    const std::function<bool(const std::string &)> &is_protected_path) {
  if (ch.item_id.empty()) return;
  uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);

  auto is_protected = [&](const std::string &p) -> bool {
    return is_protected_path && !p.empty() && is_protected_path(p);
  };
  auto record = [&](const std::string &p) {
    if (invalidated_paths && !p.empty() && !is_protected(p)) {
      invalidated_paths->push_back(p);
    }
  };

  // Invalidate any cached shortcuts whose shortcut_target_id matches ch.item_id
  // so edits or deletions of a shortcut's target refresh the shortcut's cached
  // size/version/dangling status immediately.
  {
    auto sit = shortcut_target_to_paths_.find(ch.item_id);
    if (sit != shortcut_target_to_paths_.end()) {
      std::vector<std::string> sc_paths(sit->second.begin(), sit->second.end());
      for (const auto &sp : sc_paths) {
        if (sp == "/" || is_protected(sp)) continue;
        record(sp);
        drop_complete_dir_for_parent_locked(sp);
        erase_subtree_locked(sp);
      }
    }
  }

  std::string old_path;
  auto old_it = id_to_path_.find(ch.item_id);
  if (old_it != id_to_path_.end()) {
    old_path = old_it->second;
  }

  std::string new_parent_path;
  if (!ch.parent_id.empty()) {
    auto pit = id_to_path_.find(ch.parent_id);
    if (pit != id_to_path_.end()) {
      new_parent_path = pit->second;
    }
  }

  if (ch.deleted) {
    if (!old_path.empty()) {
      if (old_path == "/") {
        complete_dirs_.clear();
        bump_global_gen_locked();
      } else if (!is_protected(old_path)) {
        record(old_path);
        drop_complete_dir_for_parent_locked(old_path);
        erase_subtree_locked(old_path);
      }
    }
    if (!new_parent_path.empty()) {
      complete_dirs_.erase(new_parent_path);
      bump_dir_gen_locked(new_parent_path);
    }
    return;
  }

  if (!ch.has_item) return;

  if (!old_path.empty()) {
    if (old_path == "/") {
      put_locked("/", ch.item, now);
      return;
    }
    std::string_view old_parent_sv, old_name_sv;
    split_path(old_path, &old_parent_sv, &old_name_sv);
    std::string old_parent_path(old_parent_sv);

    if (!new_parent_path.empty() && !provider_allows_dups &&
        is_valid_posix_name(ch.item.name)) {
      std::string new_path = join_path(new_parent_path, ch.item.name);
      if (new_path == old_path) {
        if (!is_protected(old_path)) {
          put_locked(old_path, ch.item, now);
          bump_dir_gen_locked(old_parent_path);
          record(old_path);
        }
      } else {
        complete_dirs_.erase(old_parent_path);
        complete_dirs_.erase(new_parent_path);
        bump_dir_gen_locked(old_parent_path);
        bump_dir_gen_locked(new_parent_path);
        if (!is_protected(old_path)) {
          record(old_path);
          if (ch.item.is_dir) {
            move_subtree_locked(old_path, new_path);
            if (!is_protected(new_path)) {
              put_locked(new_path, ch.item, now);
              record(new_path);
            }
          } else {
            erase_subtree_locked(old_path);
            if (!is_protected(new_path)) {
              put_locked(new_path, ch.item, now);
              record(new_path);
            }
          }
        } else if (!is_protected(new_path)) {
          put_locked(new_path, ch.item, now);
          record(new_path);
        }
      }
    } else {
      // Moved out of cached tree, or Google Drive (disambiguation may change).
      complete_dirs_.erase(old_parent_path);
      bump_dir_gen_locked(old_parent_path);
      if (!new_parent_path.empty()) {
        complete_dirs_.erase(new_parent_path);
        bump_dir_gen_locked(new_parent_path);
      }
      if (!is_protected(old_path)) {
        record(old_path);
        erase_subtree_locked(old_path);
      }
    }
    return;
  }

  // Item not currently in cache: if its parent folder is cached, invalidate
  // that folder's complete-dir snapshot and pre-warm (for unique-name drives).
  if (!new_parent_path.empty()) {
    complete_dirs_.erase(new_parent_path);
    bump_dir_gen_locked(new_parent_path);
    if (is_valid_posix_name(ch.item.name)) {
      std::string new_path = join_path(new_parent_path, ch.item.name);
      if (!is_protected(new_path)) {
        if (!provider_allows_dups) {
          put_locked(new_path, ch.item, now);
        } else {
          auto nit = map_.find(new_path);
          if (nit != map_.end() && nit->second.is_negative) {
            erase_entry_locked(nit);
          }
        }
        record(new_path);
      }
    }
  }
}

void IdPathCache::clear_keeping_root() {
  std::unique_lock<std::shared_mutex> l(mu_);
  Entry root_entry;
  bool has_root = false;
  auto it = map_.find("/");
  if (it != map_.end() && !it->second.is_negative) {
    root_entry = it->second;
    has_root = true;
  }
  map_.clear();
  estimated_bytes_ = 0;
  id_to_path_.clear();
  shortcut_target_to_paths_.clear();
  complete_dirs_.clear();
  bump_global_gen_locked();
  if (has_root) {
    estimated_bytes_ += estimate_entry_bytes("/", root_entry);
    map_.emplace("/", root_entry);
    if (!root_entry.item.id.empty()) {
      id_to_path_[root_entry.item.id] = "/";
    }
  }
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

bool IdPathCache::find_path_by_id(const std::string &id,
                                  std::string *path_out) {
  if (id.empty()) return false;
  uint64_t now = now_us();
  std::shared_lock<std::shared_mutex> l(mu_);
  auto id_it = id_to_path_.find(id);
  if (id_it == id_to_path_.end()) return false;
  auto it = map_.find(id_it->second);
  if (it == map_.end() || it->second.is_negative ||
      it->second.expire_at_us <= now) {
    return false;
  }
  if (path_out) *path_out = id_it->second;
  return true;
}

void IdPathCache::clear() {
  std::unique_lock<std::shared_mutex> l(mu_);
  map_.clear();
  estimated_bytes_ = 0;
  id_to_path_.clear();
  shortcut_target_to_paths_.clear();
  complete_dirs_.clear();
  bump_global_gen_locked();
  mutation_version_.fetch_add(1, std::memory_order_relaxed);
}

size_t IdPathCache::size() {
  std::shared_lock<std::shared_mutex> l(mu_);
  return map_.size();
}

namespace {

constexpr uint8_t kSnapMagic[4] = {'C', 'D', 'M', 'C'};
constexpr uint32_t kSnapVersion = 5;
constexpr size_t kMaxSnapBytes = 256ULL * 1024 * 1024;

uint32_t compute_crc32(const uint8_t *data, size_t len) {
  static uint32_t table[256];
  static bool inited = []() {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++) {
        c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      }
      table[i] = c;
    }
    return true;
  }();
  (void)inited;
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; i++) {
    crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
  }
  return crc ^ 0xFFFFFFFFu;
}

template <typename T>
void append_le(std::string &buf, T v) {
  uint8_t tmp[sizeof(T)];
  std::make_unsigned_t<T> u = static_cast<std::make_unsigned_t<T>>(v);
  for (size_t i = 0; i < sizeof(T); i++) {
    tmp[i] = static_cast<uint8_t>((u >> (i * 8)) & 0xFFu);
  }
  buf.append(reinterpret_cast<const char *>(tmp), sizeof(T));
}

void append_str(std::string &buf, const std::string &s) {
  append_le<uint32_t>(buf, static_cast<uint32_t>(s.size()));
  buf.append(s.data(), s.size());
}

struct BufReader {
  const uint8_t *p = nullptr;
  size_t len = 0;
  size_t off = 0;

  template <typename T>
  bool read_le(T *out) {
    if (off + sizeof(T) > len) return false;
    std::make_unsigned_t<T> u = 0;
    for (size_t i = 0; i < sizeof(T); i++) {
      u |= static_cast<std::make_unsigned_t<T>>(p[off + i]) << (i * 8);
    }
    off += sizeof(T);
    *out = static_cast<T>(u);
    return true;
  }

  bool read_str(std::string *out, size_t max_len = 64 * 1024) {
    uint32_t n = 0;
    if (!read_le<uint32_t>(&n) || n > max_len || off + n > len) return false;
    out->assign(reinterpret_cast<const char *>(p + off), n);
    off += n;
    return true;
  }
};

int mkdir_p_meta(const std::string &dir, mode_t mode) {
  if (dir.empty() || dir == "/") return 0;
  struct stat st {};
  if (::stat(dir.c_str(), &st) == 0) {
    return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
  }
  size_t slash = dir.rfind('/');
  if (slash != std::string::npos && slash > 0) {
    int r = mkdir_p_meta(dir.substr(0, slash), mode);
    if (r < 0) return r;
  }
  if (::mkdir(dir.c_str(), mode) != 0 && errno != EEXIST) {
    return -errno;
  }
  return 0;
}

}  // namespace

int IdPathCache::save_snapshot(const std::string &file_path, Provider provider,
                               const std::string &scope_key,
                               const std::string &change_token) {
  if (file_path.empty()) return -EINVAL;

  std::vector<std::pair<std::string, DriveItem>> snap_entries;
  std::vector<std::string> snap_complete;
  uint64_t now = now_us();
  {
    std::shared_lock<std::shared_mutex> l(mu_);
    snap_entries.reserve(map_.size());
    for (const auto &[path, e] : map_) {
      if (e.is_negative || e.expire_at_us <= now) continue;
      // Skip synthetic unsynced async entries; UploadJournal persists them.
      if (e.item.version.compare(0, 6, "local:") == 0) continue;
      snap_entries.emplace_back(path, e.item);
    }
    snap_complete.reserve(complete_dirs_.size());
    for (const auto &[dir_path, deadline] : complete_dirs_) {
      if (deadline > now) snap_complete.push_back(dir_path);
    }
  }

  std::string buf;
  buf.reserve(64 + snap_entries.size() * 96 + snap_complete.size() * 32);
  buf.append(reinterpret_cast<const char *>(kSnapMagic), 4);
  append_le<uint32_t>(buf, kSnapVersion);
  append_le<uint32_t>(buf, static_cast<uint32_t>(provider));
  append_le<int64_t>(buf, static_cast<int64_t>(::time(nullptr)));
  append_str(buf, scope_key);
  append_str(buf, change_token);
  append_le<uint32_t>(buf, static_cast<uint32_t>(snap_entries.size()));
  for (const auto &[path, item] : snap_entries) {
    append_str(buf, path);
    append_str(buf, item.id);
    append_str(buf, item.name);
    append_str(buf, item.parent_id);
    append_str(buf, item.version);
    uint8_t flags = (item.is_dir ? 1u : 0u) | (item.read_only ? 2u : 0u) |
                    (item.skip_checksum ? 4u : 0u);
    append_le<uint8_t>(buf, flags);
    append_le<uint64_t>(buf, item.size);
    append_le<int64_t>(buf, static_cast<int64_t>(item.mtime.tv_sec));
    append_le<int64_t>(buf, static_cast<int64_t>(item.mtime.tv_nsec));
    append_le<uint64_t>(buf, item.fs_id);
    append_str(buf, item.content_hash);
    append_str(buf, item.etag);
    append_str(buf, item.remote_drive_id);
    append_str(buf, item.local_content_md5);
    append_str(buf, item.export_mime);
    append_str(buf, item.shortcut_target_id);
    append_str(buf, item.resource_key);
    append_str(buf, item.sha1_hash);
    append_str(buf, item.sha256_hash);
  }
  append_le<uint32_t>(buf, static_cast<uint32_t>(snap_complete.size()));
  for (const auto &d : snap_complete) {
    append_str(buf, d);
  }
  uint32_t crc =
      compute_crc32(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
  append_le<uint32_t>(buf, crc);

  size_t slash = file_path.rfind('/');
  if (slash != std::string::npos && slash > 0) {
    int mr = mkdir_p_meta(file_path.substr(0, slash), 0700);
    if (mr < 0) return mr;
  }

  static std::atomic<uint64_t> tmp_seq{0};
  std::string tmp = file_path + ".tmp." + std::to_string(::getpid()) + "." +
                    std::to_string(++tmp_seq);
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  size_t done = 0;
  bool ok = true;
  while (done < buf.size()) {
    ssize_t n = ::write(fd, buf.data() + done, buf.size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      ok = false;
      break;
    }
    done += static_cast<size_t>(n);
  }
  ok = ok && (::fsync(fd) == 0);
  int save_err = ok ? 0 : errno;
  ::fchmod(fd, 0600);
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), file_path.c_str()) != 0) {
    int e = save_err ? save_err : errno;
    ::unlink(tmp.c_str());
    LOG_WARN("failed to save cloud drive meta cache snapshot `: errno `",
             file_path, e);
    return -e;
  }
  LOG_INFO("saved cloud drive meta cache snapshot ` (entries=`, complete_dirs=`)",
           file_path, snap_entries.size(), snap_complete.size());
  return 0;
}

int IdPathCache::load_snapshot(const std::string &file_path, Provider provider,
                               const std::string &scope_key,
                               uint64_t max_age_sec, bool allow_delta_resume,
                               std::string *change_token_out) {
  if (change_token_out) change_token_out->clear();
  if (file_path.empty()) return -EINVAL;

  int fd = ::open(file_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -errno;
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int e = errno;
    ::close(fd);
    return -e;
  }
  if (st.st_size < 16 || static_cast<size_t>(st.st_size) > kMaxSnapBytes) {
    ::close(fd);
    LOG_WARN("ignoring invalid-size meta cache snapshot ` (` bytes)", file_path,
             st.st_size);
    return -EIO;
  }

  std::string raw(static_cast<size_t>(st.st_size), '\0');
  size_t done = 0;
  while (done < raw.size()) {
    ssize_t n = ::read(fd, raw.data() + done, raw.size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    done += static_cast<size_t>(n);
  }
  ::close(fd);
  if (done != raw.size()) return -EIO;

  const uint8_t *bytes = reinterpret_cast<const uint8_t *>(raw.data());
  size_t payload_len = raw.size() - 4;
  uint32_t expected_crc = 0;
  {
    BufReader crc_r{bytes + payload_len, 4, 0};
    if (!crc_r.read_le<uint32_t>(&expected_crc)) return -EIO;
  }
  if (compute_crc32(bytes, payload_len) != expected_crc) {
    LOG_WARN("ignoring corrupt meta cache snapshot ` (CRC32 mismatch)",
             file_path);
    return -EIO;
  }

  BufReader r{bytes, payload_len, 0};
  if (payload_len < 4 || memcmp(bytes, kSnapMagic, 4) != 0) return -EIO;
  r.off = 4;

  uint32_t version = 0, snap_prov = 0;
  int64_t saved_wall_sec = 0;
  std::string snap_scope, snap_token;
  if (!r.read_le<uint32_t>(&version) || version < 1 ||
      version > kSnapVersion || !r.read_le<uint32_t>(&snap_prov) ||
      !r.read_le<int64_t>(&saved_wall_sec) || !r.read_str(&snap_scope) ||
      !r.read_str(&snap_token)) {
    return -EIO;
  }
  if (snap_prov != static_cast<uint32_t>(provider) || snap_scope != scope_key) {
    LOG_WARN("ignoring meta cache snapshot ` (provider/scope mismatch)",
             file_path);
    return -EIO;
  }

  int64_t wall_now = static_cast<int64_t>(::time(nullptr));
  int64_t age_sec = wall_now - saved_wall_sec;
  bool delta_resumable = allow_delta_resume && !snap_token.empty();
  if (!delta_resumable) {
    if (age_sec < -60 ||
        (max_age_sec > 0 && age_sec > static_cast<int64_t>(max_age_sec))) {
      LOG_INFO("ignoring expired meta cache snapshot ` (age=`s, max=`s)",
               file_path, age_sec, max_age_sec);
      return 0;
    }
  }

  uint32_t entry_count = 0;
  if (!r.read_le<uint32_t>(&entry_count) || entry_count > max_entries_) {
    return -EIO;
  }
  std::vector<std::pair<std::string, DriveItem>> loaded_entries;
  loaded_entries.reserve(entry_count);
  for (uint32_t i = 0; i < entry_count; i++) {
    std::string path;
    DriveItem item;
    uint8_t flags = 0;
    int64_t mt_sec = 0, mt_nsec = 0;
    if (!r.read_str(&path) || !r.read_str(&item.id) || !r.read_str(&item.name) ||
        !r.read_str(&item.parent_id) || !r.read_str(&item.version) ||
        !r.read_le<uint8_t>(&flags) || !r.read_le<uint64_t>(&item.size) ||
        !r.read_le<int64_t>(&mt_sec) || !r.read_le<int64_t>(&mt_nsec) ||
        !r.read_le<uint64_t>(&item.fs_id)) {
      return -EIO;
    }
    if (version >= 2 && !r.read_str(&item.content_hash)) {
      return -EIO;
    }
    if (version >= 3 && !r.read_str(&item.etag)) {
      return -EIO;
    }
    if (version >= 4) {
      if (!r.read_str(&item.remote_drive_id) ||
          !r.read_str(&item.local_content_md5) ||
          !r.read_str(&item.export_mime) ||
          !r.read_str(&item.shortcut_target_id)) {
        return -EIO;
      }
    }
    if (version >= 5) {
      if (!r.read_str(&item.resource_key) || !r.read_str(&item.sha1_hash) ||
          !r.read_str(&item.sha256_hash)) {
        return -EIO;
      }
    }
    item.is_dir = (flags & 1u) != 0;
    item.read_only = (flags & 2u) != 0;
    item.skip_checksum = (flags & 4u) != 0;
    item.mtime.tv_sec = static_cast<time_t>(mt_sec);
    item.mtime.tv_nsec = static_cast<long>(mt_nsec);
    loaded_entries.emplace_back(std::move(path), std::move(item));
  }

  uint32_t complete_count = 0;
  if (!r.read_le<uint32_t>(&complete_count) || complete_count > max_entries_) {
    return -EIO;
  }
  std::vector<std::string> loaded_complete;
  loaded_complete.reserve(complete_count);
  for (uint32_t i = 0; i < complete_count; i++) {
    std::string dpath;
    if (!r.read_str(&dpath)) return -EIO;
    loaded_complete.push_back(std::move(dpath));
  }

  uint64_t now = now_us();
  uint64_t rem_cap_us =
      (!delta_resumable && max_age_sec > 0 && age_sec > 0)
          ? (max_age_sec - static_cast<uint64_t>(age_sec)) * 1000000ULL
          : std::max(dir_ttl_us_, file_ttl_us_);
  uint64_t eff_dir_ttl =
      delta_resumable ? dir_ttl_us_ : std::min(dir_ttl_us_, rem_cap_us);
  uint64_t eff_file_ttl =
      delta_resumable ? file_ttl_us_ : std::min(file_ttl_us_, rem_cap_us);

  {
    std::unique_lock<std::shared_mutex> l(mu_);
    map_.clear();
    estimated_bytes_ = 0;
    id_to_path_.clear();
    shortcut_target_to_paths_.clear();
    complete_dirs_.clear();
    bump_global_gen_locked();
    for (auto &[path, item] : loaded_entries) {
      uint64_t ttl = item.is_dir ? eff_dir_ttl : eff_file_ttl;
      if (ttl == 0) continue;
      if (!item.id.empty()) id_to_path_[item.id] = path;
      if (!item.shortcut_target_id.empty()) {
        shortcut_target_to_paths_[item.shortcut_target_id].insert(path);
      }
      Entry ent{std::move(item), now + ttl, false};
      estimated_bytes_ += estimate_entry_bytes(path, ent);
      map_.emplace(std::move(path), std::move(ent));
    }
    if (eff_file_ttl > 0) {
      for (auto &d : loaded_complete) {
        complete_dirs_[std::move(d)] = now + eff_file_ttl;
      }
    }
  }

  if (change_token_out && delta_resumable) {
    *change_token_out = std::move(snap_token);
  }
  LOG_INFO("loaded cloud drive meta cache snapshot ` (entries=`, complete_dirs=`, delta_token=`)",
           file_path, loaded_entries.size(), loaded_complete.size(),
           delta_resumable ? "yes" : "no");
  return static_cast<int>(loaded_entries.size());
}

size_t IdPathCache::trim_for_memory_pressure(double evict_fraction) {
  if (evict_fraction <= 0.0) return 0;
  if (evict_fraction > 1.0) evict_fraction = 1.0;
  const uint64_t now = now_us();
  std::unique_lock<std::shared_mutex> l(mu_);
  size_t evicted = 0;

  // Phase 1: Drop expired complete_dirs_ and expired/negative entries.
  for (auto it = complete_dirs_.begin(); it != complete_dirs_.end();) {
    it = (it->second <= now) ? complete_dirs_.erase(it) : std::next(it);
  }
  for (auto it = map_.begin(); it != map_.end();) {
    if (it->first != "/" &&
        (it->second.is_negative || it->second.expire_at_us <= now)) {
      auto next = std::next(it);
      erase_entry_locked(it);
      it = next;
      ++evicted;
    } else {
      ++it;
    }
  }

  // Phase 2: Evict oldest-expiring non-root file entries up to target fraction.
  size_t target = static_cast<size_t>(
      static_cast<double>(map_.size()) * evict_fraction);
  if (evicted < target && map_.size() > 1) {
    size_t want = target - evicted;
    std::vector<std::pair<uint64_t, std::string>> candidates;
    candidates.reserve(map_.size());
    for (const auto &[p, ent] : map_) {
      if (p == "/" || ent.item.is_dir) continue;
      candidates.emplace_back(ent.expire_at_us, p);
    }
    if (!candidates.empty()) {
      size_t drop_n = std::min(want, candidates.size());
      std::nth_element(candidates.begin(), candidates.begin() + drop_n,
                       candidates.end(),
                       [](const auto &a, const auto &b) {
                         return a.first < b.first;
                       });
      for (size_t i = 0; i < drop_n; ++i) {
        auto it = map_.find(candidates[i].second);
        if (it != map_.end()) {
          drop_complete_dir_for_parent_locked(it->first);
          erase_entry_locked(it);
          ++evicted;
        }
      }
    }
  }
  if (evicted > 0) {
    mutation_version_.fetch_add(1, std::memory_order_relaxed);
  }
  return evicted;
}

uint64_t IdPathCache::estimated_bytes() {
  std::shared_lock<std::shared_mutex> l(mu_);
  return estimated_bytes_;
}

uint64_t IdPathCache::total_cached_file_bytes() {
  std::shared_lock<std::shared_mutex> l(mu_);
  const uint64_t now = now_us();
  uint64_t total = 0;
  for (const auto &[path, ent] : map_) {
    if (!ent.is_negative && !ent.item.is_dir && ent.expire_at_us > now) {
      total += ent.item.size;
    }
  }
  return total;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

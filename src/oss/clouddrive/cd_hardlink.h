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

#include <errno.h>
#include <photon/thread/thread.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// POSIX object hardlink Anchor/Alias protocol, deadlock-free sorted
// GroupLockManager, exact URL-encoded 8 KiB S3 wire-header budget validator,
// UploadMetadataMutex::ObserveRelease fencing, and SymlinkSplitEpochFence
// seqlock (inspired by TosFuse hardlink.{h,cc} & ByteFuse concurrency fences).
class GroupLockManager {
 public:
  class ScopedGroupLocks {
   public:
    ScopedGroupLocks() = default;
    explicit ScopedGroupLocks(
        std::vector<std::pair<std::shared_ptr<std::mutex>,
                              std::unique_lock<std::mutex>>>
            locks)
        : locks_(std::move(locks)) {}
    ScopedGroupLocks(ScopedGroupLocks &&) = default;
    ScopedGroupLocks &operator=(ScopedGroupLocks &&) = default;
    ScopedGroupLocks(const ScopedGroupLocks &) = delete;
    ScopedGroupLocks &operator=(const ScopedGroupLocks &) = delete;

    size_t locked_count() const { return locks_.size(); }

   private:
    std::vector<
        std::pair<std::shared_ptr<std::mutex>, std::unique_lock<std::mutex>>>
        locks_;
  };

  GroupLockManager() : table_(std::make_shared<LockTable>()) {}

  // Acquires per-group mutexes in strictly sorted lexicographical order after
  // deduplication, eliminating AB-BA deadlocks across cross-group mutations.
  // P29 (P0-16): Uses cooperative Photon try_lock+yield when inside a Photon
  // fiber AND automatically erases expired weak_ptr entries from LockTable!
  ScopedGroupLocks acquire(std::vector<std::string> group_ids) {
    group_ids.erase(std::remove_if(group_ids.begin(), group_ids.end(),
                                   [](const std::string &s) { return s.empty(); }),
                    group_ids.end());
    std::sort(group_ids.begin(), group_ids.end());
    group_ids.erase(std::unique(group_ids.begin(), group_ids.end()),
                    group_ids.end());

    std::vector<std::shared_ptr<std::mutex>> mutexes;
    mutexes.reserve(group_ids.size());
    {
      std::lock_guard<std::mutex> lk(table_->mu);
      for (const auto &gid : group_ids) {
        auto &wp = table_->locks[gid];
        auto sp = wp.lock();
        if (!sp) {
          std::weak_ptr<LockTable> wtbl = table_;
          std::string key_copy = gid;
          sp = std::shared_ptr<std::mutex>(
              new std::mutex(),
              [wtbl, key_copy](std::mutex *m) {
                delete m;
                if (auto tbl = wtbl.lock()) {
                  std::lock_guard<std::mutex> dlk(tbl->mu);
                  auto it = tbl->locks.find(key_copy);
                  if (it != tbl->locks.end() && it->second.expired()) {
                    tbl->locks.erase(it);
                  }
                }
              });
          wp = sp;
        }
        mutexes.push_back(std::move(sp));
      }
    }

    std::vector<
        std::pair<std::shared_ptr<std::mutex>, std::unique_lock<std::mutex>>>
        held;
    held.reserve(mutexes.size());
    for (auto &m : mutexes) {
      std::unique_lock<std::mutex> ulk(*m, std::defer_lock);
      if (photon::CURRENT != nullptr) {
        uint64_t sleep_us = 100;
        while (!ulk.try_lock()) {
          photon::thread_usleep(sleep_us);
          if (sleep_us < 2000) sleep_us = std::min<uint64_t>(sleep_us * 2, 2000);
        }
      } else {
        ulk.lock();
      }
      held.emplace_back(std::move(m), std::move(ulk));
    }
    acquisitions_.fetch_add(1, std::memory_order_relaxed);
    return ScopedGroupLocks(std::move(held));
  }

  size_t active_table_entries() const {
    std::lock_guard<std::mutex> lk(table_->mu);
    return table_->locks.size();
  }

  uint64_t acquisitions() const {
    return acquisitions_.load(std::memory_order_relaxed);
  }

 private:
  struct LockTable {
    mutable std::mutex mu;
    std::unordered_map<std::string, std::weak_ptr<std::mutex>> locks;
  };
  std::shared_ptr<LockTable> table_;
  std::atomic<uint64_t> acquisitions_{0};
};

// Coordinates in-flight upload metadata commits against concurrent release /
// unlink / rename events so stale post-release metadata commits are fenced.
class UploadMetadataMutex {
 public:
  uint64_t begin_upload(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &st = states_[path];
    st.active_uploads++;
    return ++st.generation;
  }

  bool can_commit(const std::string &path, uint64_t upload_gen) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = states_.find(path);
    if (it == states_.end()) return false;
    return it->second.generation == upload_gen && !it->second.released;
  }

  void end_upload(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = states_.find(path);
    if (it == states_.end()) return;
    if (it->second.active_uploads > 0) it->second.active_uploads--;
    if (it->second.active_uploads == 0 && it->second.released) {
      states_.erase(it);
    }
  }

  // Called on file release/unlink/rename to fence any older in-flight upload's
  // metadata commit. Returns true if an upload was active when observed.
  bool observe_release(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = states_.find(path);
    if (it == states_.end()) return false;
    it->second.generation++;
    it->second.released = true;
    const bool had_active = it->second.active_uploads > 0;
    if (!had_active) {
      states_.erase(it);
    }
    observed_releases_.fetch_add(1, std::memory_order_relaxed);
    return had_active;
  }

  uint64_t observed_releases() const {
    return observed_releases_.load(std::memory_order_relaxed);
  }

 private:
  struct State {
    uint64_t generation = 0;
    uint32_t active_uploads = 0;
    bool released = false;
  };
  mutable std::mutex mu_;
  std::unordered_map<std::string, State> states_;
  std::atomic<uint64_t> observed_releases_{0};
};

// Striped 64-slot seqlock fencing symlink create/replace/unlink against
// concurrent readlink/stat so readers never observe split symlink state.
class SymlinkSplitEpochFence {
 public:
  static constexpr size_t kStripes = 64;

  uint64_t begin_write(std::string_view path) {
    global_epoch_.fetch_add(1, std::memory_order_acq_rel);
    auto &ep = stripe(path).epoch;
    // Odd epoch = write in progress.
    return ep.fetch_add(1, std::memory_order_acq_rel) + 1;
  }

  void end_write(std::string_view path) {
    auto &ep = stripe(path).epoch;
    // Even epoch = write finished.
    ep.fetch_add(1, std::memory_order_release);
    global_epoch_.fetch_add(1, std::memory_order_release);
  }

  // P33-16: NodeID-indexed overloads and global epoch so `ossfs2_open()` can
  // sample the symlink fence BEFORE async worker queueing and path locking.
  uint64_t begin_write(uint64_t nodeid) {
    global_epoch_.fetch_add(1, std::memory_order_acq_rel);
    auto &ep = stripe(nodeid).epoch;
    return ep.fetch_add(1, std::memory_order_acq_rel) + 1;
  }

  void end_write(uint64_t nodeid) {
    auto &ep = stripe(nodeid).epoch;
    ep.fetch_add(1, std::memory_order_release);
    global_epoch_.fetch_add(1, std::memory_order_release);
  }

  // Returns an even snapshot epoch (spinning briefly only if a writer is
  // mid-update on the same stripe).
  uint64_t read_begin(std::string_view path) const {
    const auto &ep = stripe(path).epoch;
    for (int spin = 0; spin < 1000; ++spin) {
      uint64_t v = ep.load(std::memory_order_acquire);
      if ((v & 1ULL) == 0) return v;
    }
    return ep.load(std::memory_order_acquire);
  }

  uint64_t read_begin(uint64_t nodeid) const {
    const auto &ep = stripe(nodeid).epoch;
    for (int spin = 0; spin < 1000; ++spin) {
      uint64_t v = ep.load(std::memory_order_acquire);
      if ((v & 1ULL) == 0) return v;
    }
    return ep.load(std::memory_order_acquire);
  }

  uint64_t read_begin_global() const {
    for (int spin = 0; spin < 1000; ++spin) {
      uint64_t v = global_epoch_.load(std::memory_order_acquire);
      if ((v & 1ULL) == 0) return v;
    }
    return global_epoch_.load(std::memory_order_acquire);
  }

  bool read_validate(std::string_view path, uint64_t start_epoch) const {
    if ((start_epoch & 1ULL) != 0) return false;
    std::atomic_thread_fence(std::memory_order_acquire);
    return stripe(path).epoch.load(std::memory_order_acquire) == start_epoch;
  }

  bool read_validate(uint64_t nodeid, uint64_t start_epoch) const {
    if ((start_epoch & 1ULL) != 0) return false;
    std::atomic_thread_fence(std::memory_order_acquire);
    return stripe(nodeid).epoch.load(std::memory_order_acquire) == start_epoch;
  }

  bool read_validate_global(uint64_t start_epoch) const {
    if ((start_epoch & 1ULL) != 0) return false;
    std::atomic_thread_fence(std::memory_order_acquire);
    return global_epoch_.load(std::memory_order_acquire) == start_epoch;
  }

 private:
  struct alignas(64) Stripe {
    std::atomic<uint64_t> epoch{0};
  };

  static size_t stripe_idx(std::string_view path) {
    return std::hash<std::string_view>{}(path) & (kStripes - 1);
  }
  static size_t stripe_idx(uint64_t nodeid) {
    uint64_t x = nodeid * 0x9e3779b97f4a7c15ULL;
    return static_cast<size_t>((x ^ (x >> 32)) & (kStripes - 1));
  }
  Stripe &stripe(std::string_view path) { return stripes_[stripe_idx(path)]; }
  const Stripe &stripe(std::string_view path) const {
    return stripes_[stripe_idx(path)];
  }
  Stripe &stripe(uint64_t nodeid) { return node_stripes_[stripe_idx(nodeid)]; }
  const Stripe &stripe(uint64_t nodeid) const {
    return node_stripes_[stripe_idx(nodeid)];
  }

  std::array<Stripe, kStripes> stripes_;
  std::array<Stripe, kStripes> node_stripes_;
  alignas(64) std::atomic<uint64_t> global_epoch_{0};
};

class HardlinkRegistry {
 public:
  static constexpr size_t kMaxLinkCount = 32;
  // P29 (P0-16): Decode up to 128 remote hardlink refs without silent
  // truncation while capping new local link admission at kMaxLinkCount (32).
  static constexpr size_t kMaxDecodedLinkCount = 128;
  static constexpr size_t kMaxMetadataBytes = 8192;

  static constexpr const char kHdrGroup[] = "x-amz-meta-ossfs-hardlink-group";
  static constexpr const char kHdrRole[] = "x-amz-meta-ossfs-hardlink-role";
  static constexpr const char kHdrAnchor[] = "x-amz-meta-ossfs-hardlink-anchor";
  static constexpr const char kHdrRefs[] = "x-amz-meta-ossfs-hardlink-refs";

  // Computes exact URL/RFC-3986 percent-encoded wire length of a metadata
  // value (S3 counts every `%XX` escape toward the 2 KiB / 8 KiB user-metadata
  // header budget).
  static size_t url_encoded_wire_len(std::string_view s) {
    size_t n = 0;
    for (unsigned char c : s) {
      const bool unreserved =
          (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
          c == '~' || c == '/';
      n += unreserved ? 1 : 3;
    }
    return n;
  }

  // Exact wire-header budget validator for arbitrary user metadata headers
  // (S3 enforces <= 8 KiB total across all x-amz-meta-* key+value wire bytes).
  static bool validate_wire_header_budget(
      const std::vector<std::pair<std::string, std::string>> &meta_headers,
      size_t limit_bytes = kMaxMetadataBytes) {
    size_t total = 0;
    for (const auto &kv : meta_headers) {
      // Account for header name (excluding "x-amz-meta-" prefix or full line
      // conservatively) + ": " + URL-encoded value + "\r\n".
      total += kv.first.size() + 4 + url_encoded_wire_len(kv.second);
      if (total > limit_bytes) return false;
    }
    return total <= limit_bytes;
  }

  // Validates that adding `new_ref` to `refs` stays within link cap and exact
  // URL-encoded 8 KiB wire-header budget (including existing xattr overhead).
  static bool validate_metadata_growth(const std::vector<std::string> &refs,
                                       std::string_view new_ref,
                                       size_t existing_xattr_wire_bytes = 0) {
    if (refs.size() + 1 > kMaxLinkCount) return false;
    if (existing_xattr_wire_bytes >= kMaxMetadataBytes) return false;
    std::vector<std::string> next = refs;
    next.emplace_back(new_ref);
    std::string encoded = encode_refs(next);
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {kHdrGroup, "hl-0000000000"},
        {kHdrRole, "anchor"},
        {kHdrAnchor, next.front()},
        {kHdrRefs, encoded},
    };
    return validate_wire_header_budget(
        hdrs, kMaxMetadataBytes - existing_xattr_wire_bytes);
  }

  static std::string encode_refs(const std::vector<std::string> &refs) {
    std::string out;
    for (size_t i = 0; i < refs.size(); ++i) {
      if (i > 0) out.push_back(',');
      for (char c : refs[i]) {
        if (c == ',' || c == '%') {
          char hex[4];
          std::snprintf(hex, sizeof(hex), "%%%02X",
                        static_cast<unsigned char>(c));
          out.append(hex);
        } else {
          out.push_back(c);
        }
      }
    }
    return out;
  }

  static std::vector<std::string> decode_refs(std::string_view encoded) {
    std::vector<std::string> out;
    if (encoded.empty()) return out;
    size_t pos = 0;
    while (pos <= encoded.size()) {
      size_t comma = encoded.find(',', pos);
      std::string_view tok =
          (comma == std::string_view::npos)
              ? encoded.substr(pos)
              : encoded.substr(pos, comma - pos);
      std::string item;
      item.reserve(tok.size());
      for (size_t i = 0; i < tok.size(); ++i) {
        if (tok[i] == '%' && i + 2 < tok.size()) {
          auto hex_val = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
          };
          int hi = hex_val(tok[i + 1]);
          int lo = hex_val(tok[i + 2]);
          if (hi >= 0 && lo >= 0) {
            item.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
            continue;
          }
        }
        item.push_back(tok[i]);
      }
      if (!item.empty()) out.push_back(std::move(item));
      if (comma == std::string_view::npos) break;
      pos = comma + 1;
    }
    return out;
  }

  // Registers a hardlink between `src_path` and `dst_path`.
  // In Anchor/Alias mode, `src_path` (or its existing group anchor) owns the
  // data payload while `dst_path` becomes a 0-byte pointer alias pointing to
  // the anchor. Returns 0 on success, or -EMLINK if link/header budget fails.
  int register_link(const std::string &src_path, const std::string &dst_path,
                    std::string *group_id_out,
                    std::vector<std::string> *refs_out,
                    std::string *anchor_path_out = nullptr,
                    size_t existing_xattr_wire_bytes = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string gid;
    auto git = path_to_group_.find(src_path);
    if (git != path_to_group_.end()) {
      gid = git->second;
    } else {
      gid = "hl-" + std::to_string(next_group_id_.fetch_add(
                        1, std::memory_order_relaxed));
      auto &gs = groups_[gid];
      gs.anchor_path = src_path;
      gs.refs.push_back(src_path);
      path_to_group_[src_path] = gid;
    }
    auto &gs = groups_[gid];
    if (gs.anchor_path.empty()) gs.anchor_path = src_path;
    if (std::find(gs.refs.begin(), gs.refs.end(), dst_path) == gs.refs.end()) {
      if (!validate_metadata_growth(gs.refs, dst_path,
                                    existing_xattr_wire_bytes)) {
        return -EMLINK;
      }
      gs.refs.push_back(dst_path);
      std::sort(gs.refs.begin(), gs.refs.end());
      path_to_group_[dst_path] = gid;
    }
    if (group_id_out) *group_id_out = gid;
    if (refs_out) *refs_out = gs.refs;
    if (anchor_path_out) *anchor_path_out = gs.anchor_path;
    total_links_created_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  // Returns true if `path` is a 0-byte pointer alias whose backing data lives
  // at `*anchor_out`.
  bool is_alias(const std::string &path, std::string *anchor_out = nullptr) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return false;
    auto it = groups_.find(git->second);
    if (it == groups_.end() || it->second.anchor_path.empty()) return false;
    if (it->second.anchor_path == path) return false;
    if (anchor_out) *anchor_out = it->second.anchor_path;
    return true;
  }

  // Returns the backing anchor path if `path` is an alias, otherwise `path`.
  std::string resolve_data_path(const std::string &path) const {
    std::string anchor;
    return is_alias(path, &anchor) ? anchor : path;
  }

  std::string anchor_for_group(const std::string &group_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = groups_.find(group_id);
    return (it == groups_.end()) ? std::string() : it->second.anchor_path;
  }

  struct UnlinkOutcome {
    std::string group_id;
    bool was_anchor = false;
    std::string old_anchor;
    std::string promoted_new_anchor;  // non-empty iff anchor unlinked & survivor exists
    std::vector<std::string> remaining_refs;
  };

  // Unregisters a path on unlink with Anchor promotion semantics: if the anchor
  // itself is unlinked while aliases survive, promotes the first surviving
  // alias to be the new anchor so data survives zero-copy-alias deletion.
  UnlinkOutcome unregister_path_with_promotion(const std::string &path) {
    UnlinkOutcome out;
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return out;
    out.group_id = git->second;
    path_to_group_.erase(git);
    auto it = groups_.find(out.group_id);
    if (it == groups_.end()) return out;
    auto &gs = it->second;
    out.was_anchor = (gs.anchor_path == path);
    out.old_anchor = gs.anchor_path;
    gs.refs.erase(std::remove(gs.refs.begin(), gs.refs.end(), path),
                  gs.refs.end());
    out.remaining_refs = gs.refs;
    if (out.was_anchor && !gs.refs.empty()) {
      out.promoted_new_anchor = gs.refs.front();
      gs.anchor_path = out.promoted_new_anchor;
      anchor_promotions_.fetch_add(1, std::memory_order_relaxed);
    }
    if (gs.refs.size() <= 1) {
      for (const auto &p : gs.refs) path_to_group_.erase(p);
      groups_.erase(it);
    }
    return out;
  }

  std::vector<std::string> unregister_path(const std::string &path) {
    return unregister_path_with_promotion(path).remaining_refs;
  }

  std::vector<std::string> unregister_path_with_group(
      const std::string &path, std::string *group_id_out) {
    auto res = unregister_path_with_promotion(path);
    if (group_id_out) *group_id_out = std::move(res.group_id);
    return res.remaining_refs;
  }

  bool rename_path(const std::string &old_path, const std::string &new_path,
                   std::string *group_id_out = nullptr,
                   std::vector<std::string> *refs_out = nullptr) {
    if (old_path == new_path) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(old_path);
    if (git == path_to_group_.end()) return false;
    std::string gid = git->second;
    auto dst_git = path_to_group_.find(new_path);
    if (dst_git != path_to_group_.end() && dst_git->second != gid) {
      auto dit = groups_.find(dst_git->second);
      if (dit != groups_.end()) {
        auto &dgs = dit->second;
        dgs.refs.erase(std::remove(dgs.refs.begin(), dgs.refs.end(), new_path),
                       dgs.refs.end());
        if (dgs.anchor_path == new_path && !dgs.refs.empty()) {
          dgs.anchor_path = dgs.refs.front();
        }
        if (dgs.refs.size() <= 1) {
          for (const auto &p : dgs.refs) path_to_group_.erase(p);
          groups_.erase(dit);
        }
      }
      path_to_group_.erase(dst_git);
    }
    path_to_group_.erase(git);
    auto it = groups_.find(gid);
    if (it == groups_.end()) return false;
    auto &gs = it->second;
    if (gs.anchor_path == old_path) {
      gs.anchor_path = new_path;
    }
    gs.refs.erase(std::remove(gs.refs.begin(), gs.refs.end(), old_path),
                  gs.refs.end());
    if (std::find(gs.refs.begin(), gs.refs.end(), new_path) == gs.refs.end()) {
      gs.refs.push_back(new_path);
    }
    std::sort(gs.refs.begin(), gs.refs.end());
    path_to_group_[new_path] = gid;
    if (group_id_out) *group_id_out = gid;
    if (refs_out) *refs_out = gs.refs;
    return true;
  }

  // P37-3: Relocates all hardlink paths under a renamed directory prefix so
  // `rename_dir()` never strands hardlink groups or aliases on stale prefixes.
  std::vector<std::pair<std::string, std::vector<std::string>>> rename_prefix(
      const std::string &old_prefix, const std::string &new_prefix) {
    std::vector<std::pair<std::string, std::vector<std::string>>> affected;
    if (old_prefix.empty() || new_prefix.empty() || old_prefix == new_prefix) {
      return affected;
    }
    const std::string old_slash =
        (old_prefix.back() == '/') ? old_prefix : (old_prefix + "/");
    const std::string new_slash =
        (new_prefix.back() == '/') ? new_prefix : (new_prefix + "/");
    auto rewrite = [&](const std::string &p) -> std::pair<bool, std::string> {
      if (p.size() > old_slash.size() &&
          p.compare(0, old_slash.size(), old_slash) == 0) {
        return {true, new_slash + p.substr(old_slash.size())};
      }
      return {false, p};
    };
    std::lock_guard<std::mutex> lk(mu_);
    std::unordered_set<std::string> touched_groups;
    std::vector<std::pair<std::string, std::string>> moved_keys;
    for (auto it = path_to_group_.begin(); it != path_to_group_.end();) {
      auto [matched, np] = rewrite(it->first);
      if (matched) {
        touched_groups.insert(it->second);
        moved_keys.emplace_back(std::move(np), it->second);
        it = path_to_group_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto &kv : moved_keys) {
      path_to_group_[kv.first] = kv.second;
    }
    for (const auto &gid : touched_groups) {
      auto git = groups_.find(gid);
      if (git == groups_.end()) continue;
      auto &gs = git->second;
      auto [am, na] = rewrite(gs.anchor_path);
      if (am) gs.anchor_path = std::move(na);
      for (auto &ref : gs.refs) {
        auto [rm, nr] = rewrite(ref);
        if (rm) ref = std::move(nr);
      }
      std::sort(gs.refs.begin(), gs.refs.end());
      gs.refs.erase(std::unique(gs.refs.begin(), gs.refs.end()), gs.refs.end());
      affected.emplace_back(gid, gs.refs);
    }
    return affected;
  }

  std::string group_id_for(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    return git == path_to_group_.end() ? std::string() : git->second;
  }

  bool restore_from_remote_meta(const std::string &path,
                                const std::string &group_id,
                                const std::vector<std::string> &refs,
                                const std::string &anchor_path = {}) {
    if (group_id.empty() || refs.size() < 2) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (group_id.size() > 3 && group_id.compare(0, 3, "hl-") == 0) {
      uint64_t parsed = 0;
      bool valid = true;
      for (size_t i = 3; i < group_id.size(); ++i) {
        char c = group_id[i];
        if (c < '0' || c > '9') {
          valid = false;
          break;
        }
        parsed = parsed * 10 + static_cast<uint64_t>(c - '0');
      }
      if (valid && parsed > 0) {
        uint64_t cur = next_group_id_.load(std::memory_order_relaxed);
        while (cur <= parsed &&
               !next_group_id_.compare_exchange_weak(
                   cur, parsed + 1, std::memory_order_relaxed)) {
        }
      }
    }

    auto &gs = groups_[group_id];
    if (!anchor_path.empty()) {
      gs.anchor_path = anchor_path;
    } else if (gs.anchor_path.empty()) {
      gs.anchor_path = path;
    }
    bool changed = false;
    auto insert_path = [&](const std::string &p) {
      if (p.empty()) return;
      if (gs.refs.size() >= kMaxDecodedLinkCount) return;
      if (std::find(gs.refs.begin(), gs.refs.end(), p) == gs.refs.end()) {
        gs.refs.push_back(p);
        changed = true;
      }
      path_to_group_[p] = group_id;
    };
    insert_path(path);
    for (const auto &r : refs) insert_path(r);
    if (changed) {
      std::sort(gs.refs.begin(), gs.refs.end());
      restored_groups_.fetch_add(1, std::memory_order_relaxed);
    }
    return changed;
  }

  std::vector<std::string> peer_paths(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return {};
    auto it = groups_.find(git->second);
    if (it == groups_.end()) return {};
    return it->second.refs;
  }

  uint32_t link_count(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return 1;
    auto it = groups_.find(git->second);
    if (it == groups_.end() || it->second.refs.empty()) return 1;
    return static_cast<uint32_t>(it->second.refs.size());
  }

  uint64_t total_links_created() const {
    return total_links_created_.load(std::memory_order_relaxed);
  }
  uint64_t restored_groups() const {
    return restored_groups_.load(std::memory_order_relaxed);
  }
  uint64_t peer_syncs() const {
    return peer_syncs_.load(std::memory_order_relaxed);
  }
  uint64_t anchor_promotions() const {
    return anchor_promotions_.load(std::memory_order_relaxed);
  }
  void record_peer_sync() {
    peer_syncs_.fetch_add(1, std::memory_order_relaxed);
  }

  // P23 (P0-9, TosFuse NoteRelationConflict): Latches sticky remote validation
  // whenever cross-mount hardlink metadata disagrees with cached group state.
  void note_relation_conflict() {
    remote_validation_required_.store(true, std::memory_order_release);
    relation_conflicts_.fetch_add(1, std::memory_order_relaxed);
  }
  bool remote_validation_required() const {
    return remote_validation_required_.load(std::memory_order_acquire);
  }
  uint64_t relation_conflicts() const {
    return relation_conflicts_.load(std::memory_order_relaxed);
  }

  GroupLockManager &group_locks() { return group_locks_; }
  UploadMetadataMutex &upload_meta_mutex() { return upload_meta_mu_; }
  SymlinkSplitEpochFence &symlink_split_epochs() { return symlink_epochs_; }

 private:
  struct GroupState {
    std::string anchor_path;
    std::vector<std::string> refs;
  };

  mutable std::mutex mu_;
  std::unordered_map<std::string, std::string> path_to_group_;
  std::unordered_map<std::string, GroupState> groups_;
  std::atomic<uint64_t> next_group_id_{1};
  std::atomic<uint64_t> total_links_created_{0};
  std::atomic<uint64_t> restored_groups_{0};
  std::atomic<uint64_t> peer_syncs_{0};
  std::atomic<uint64_t> anchor_promotions_{0};
  std::atomic<bool> remote_validation_required_{false};
  std::atomic<uint64_t> relation_conflicts_{0};

  GroupLockManager group_locks_;
  UploadMetadataMutex upload_meta_mu_;
  SymlinkSplitEpochFence symlink_epochs_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

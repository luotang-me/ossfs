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

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// POSIX object hardlink metadata protocol & deadlock-free group tracker
// (inspired by TosFuse hardlink.{h,cc} Anchor/Alias protocol + GroupLockManager).
class HardlinkRegistry {
 public:
  static constexpr size_t kMaxLinkCount = 32;
  static constexpr size_t kMaxMetadataBytes = 8192;

  static constexpr const char kHdrGroup[] = "x-amz-meta-ossfs-hardlink-group";
  static constexpr const char kHdrRole[] = "x-amz-meta-ossfs-hardlink-role";
  static constexpr const char kHdrAnchor[] = "x-amz-meta-ossfs-hardlink-anchor";
  static constexpr const char kHdrRefs[] = "x-amz-meta-ossfs-hardlink-refs";

  // Validates that adding `extra_bytes` of ref metadata does not exceed S3's
  // 8 KiB user-metadata header ceiling.
  static bool validate_metadata_growth(const std::vector<std::string> &refs,
                                       std::string_view new_ref) {
    if (refs.size() + 1 > kMaxLinkCount) return false;
    size_t total = 256;  // baseline headers overhead
    for (const auto &r : refs) total += r.size() + 4;
    total += new_ref.size() + 4;
    return total <= kMaxMetadataBytes;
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

  // Registers a hardlink relationship between `src_path` and `dst_path`.
  // Returns 0 on success (filling *group_id_out and *refs_out), -EMLINK if
  // link count > kMaxLinkCount or metadata > 8 KiB.
  int register_link(const std::string &src_path, const std::string &dst_path,
                    std::string *group_id_out,
                    std::vector<std::string> *refs_out) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string gid;
    auto git = path_to_group_.find(src_path);
    if (git != path_to_group_.end()) {
      gid = git->second;
    } else {
      gid = "hl-" + std::to_string(next_group_id_.fetch_add(
                        1, std::memory_order_relaxed));
      groups_[gid].push_back(src_path);
      path_to_group_[src_path] = gid;
    }
    auto &refs = groups_[gid];
    if (std::find(refs.begin(), refs.end(), dst_path) == refs.end()) {
      if (!validate_metadata_growth(refs, dst_path)) {
        return -EMLINK;
      }
      refs.push_back(dst_path);
      std::sort(refs.begin(), refs.end());
      path_to_group_[dst_path] = gid;
    }
    if (group_id_out) *group_id_out = gid;
    if (refs_out) *refs_out = refs;
    total_links_created_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  // Unregisters a path on unlink; returns remaining peer paths in the group.
  std::vector<std::string> unregister_path(const std::string &path) {
    return unregister_path_with_group(path, nullptr);
  }

  // P9-5: Unregisters a path on unlink and optionally outputs its prior group ID
  // so callers can refresh or clear remote hardlink headers on surviving peers.
  std::vector<std::string> unregister_path_with_group(
      const std::string &path, std::string *group_id_out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return {};
    std::string gid = git->second;
    if (group_id_out) *group_id_out = gid;
    path_to_group_.erase(git);
    auto it = groups_.find(gid);
    if (it == groups_.end()) return {};
    auto &refs = it->second;
    refs.erase(std::remove(refs.begin(), refs.end(), path), refs.end());
    std::vector<std::string> rem = refs;
    if (refs.size() <= 1) {
      for (const auto &p : refs) path_to_group_.erase(p);
      groups_.erase(it);
    }
    return rem;
  }

  // P9-5: Updates a hardlink member's path in-place on rename(), preserving the
  // hardlink group and re-sorting peer refs deterministically. Returns true if
  // `old_path` belonged to a hardlink group.
  bool rename_path(const std::string &old_path, const std::string &new_path,
                   std::string *group_id_out = nullptr,
                   std::vector<std::string> *refs_out = nullptr) {
    if (old_path == new_path) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(old_path);
    if (git == path_to_group_.end()) return false;
    std::string gid = git->second;
    // If new_path belonged to a different group (rename overwrite), detach it.
    auto dst_git = path_to_group_.find(new_path);
    if (dst_git != path_to_group_.end() && dst_git->second != gid) {
      auto dit = groups_.find(dst_git->second);
      if (dit != groups_.end()) {
        auto &drefs = dit->second;
        drefs.erase(std::remove(drefs.begin(), drefs.end(), new_path),
                    drefs.end());
        if (drefs.size() <= 1) {
          for (const auto &p : drefs) path_to_group_.erase(p);
          groups_.erase(dit);
        }
      }
      path_to_group_.erase(dst_git);
    }
    path_to_group_.erase(git);
    auto it = groups_.find(gid);
    if (it == groups_.end()) return false;
    auto &refs = it->second;
    refs.erase(std::remove(refs.begin(), refs.end(), old_path), refs.end());
    if (std::find(refs.begin(), refs.end(), new_path) == refs.end()) {
      refs.push_back(new_path);
    }
    std::sort(refs.begin(), refs.end());
    path_to_group_[new_path] = gid;
    if (group_id_out) *group_id_out = gid;
    if (refs_out) *refs_out = refs;
    return true;
  }

  // Returns the group ID owning `path`, or empty if `path` is not hardlinked.
  std::string group_id_for(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    return git == path_to_group_.end() ? std::string() : git->second;
  }

  // P6-2: Lazily rebuilds hardlink group state after a cold restart using
  // `x-amz-meta-ossfs-hardlink-group` and `x-amz-meta-ossfs-hardlink-refs`
  // parsed from remote object HEAD headers. Idempotent and safe to call on
  // every stat()/resolve_path().
  bool restore_from_remote_meta(const std::string &path,
                                const std::string &group_id,
                                const std::vector<std::string> &refs) {
    if (group_id.empty() || refs.size() < 2) return false;
    std::lock_guard<std::mutex> lk(mu_);
    // Advance next_group_id_ past any numeric "hl-<N>" suffix so subsequent
    // link() calls after restart never collide with persisted group IDs.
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

    auto &dst_refs = groups_[group_id];
    bool changed = false;
    auto insert_path = [&](const std::string &p) {
      if (p.empty()) return;
      if (dst_refs.size() >= kMaxLinkCount) return;
      if (std::find(dst_refs.begin(), dst_refs.end(), p) == dst_refs.end()) {
        dst_refs.push_back(p);
        changed = true;
      }
      path_to_group_[p] = group_id;
    };
    insert_path(path);
    for (const auto &r : refs) insert_path(r);
    if (changed) {
      std::sort(dst_refs.begin(), dst_refs.end());
      restored_groups_.fetch_add(1, std::memory_order_relaxed);
    }
    return changed;
  }

  // Returns all peer paths (including `path` itself) in sorted order (used for
  // deadlock-free ordered multi-key propagation on write/update).
  std::vector<std::string> peer_paths(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return {};
    auto it = groups_.find(git->second);
    if (it == groups_.end()) return {};
    return it->second;
  }

  uint32_t link_count(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto git = path_to_group_.find(path);
    if (git == path_to_group_.end()) return 1;
    auto it = groups_.find(git->second);
    if (it == groups_.end() || it->second.empty()) return 1;
    return static_cast<uint32_t>(it->second.size());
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
  void record_peer_sync() {
    peer_syncs_.fetch_add(1, std::memory_order_relaxed);
  }

 private:
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::string> path_to_group_;
  std::unordered_map<std::string, std::vector<std::string>> groups_;
  std::atomic<uint64_t> next_group_id_{1};
  std::atomic<uint64_t> total_links_created_{0};
  std::atomic<uint64_t> restored_groups_{0};
  std::atomic<uint64_t> peer_syncs_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

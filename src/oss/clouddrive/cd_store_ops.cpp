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

#include "cd_store.h"
#include "cd_zerocopy_net.h"
#include "common/io_priority.h"
#include "common/numa_affinity.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <malloc.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <photon/common/iovector.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <queue>
#include <unordered_set>
#include <vector>

#include "cd_rdma_http.h"
#include "cd_readdir_cache.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/idle_preupload.h"
#include "common/live_config.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/pool_monitor.h"
#include "common/posix_acl_inherit.h"
#include "common/virtiofs_transport.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"

#include "cd_store_internal.h"

namespace OssFileSystem {
namespace clouddrive {
using namespace store_detail;

namespace {

bool parse_bool_xattr(std::string_view v, bool *out) {
  if (v == "1" || ascii_equals_ignore_case(v, "true") ||
      ascii_equals_ignore_case(v, "yes")) {
    *out = true;
    return true;
  }
  if (v == "0" || ascii_equals_ignore_case(v, "false") ||
      ascii_equals_ignore_case(v, "no")) {
    *out = false;
    return true;
  }
  return false;
}

}  // namespace

static std::vector<std::pair<std::string, std::string>> build_cloud_xattrs(
    Provider provider, const DriveItem &item,
    UploadJournal *journal, const std::string &norm_path) {
  std::vector<std::pair<std::string, std::string>> attrs;
  attrs.emplace_back("user.clouddrive.provider", provider_name(provider));
  if (!item.id.empty()) {
    attrs.emplace_back("user.clouddrive.id", item.id);
  }
  if (!item.version.empty()) {
    attrs.emplace_back("user.clouddrive.version", item.version);
  }
  if (!item.content_hash.empty()) {
    attrs.emplace_back("user.clouddrive.hash", item.content_hash);
  }
  if (!item.sha1_hash.empty()) {
    attrs.emplace_back("user.clouddrive.sha1", item.sha1_hash);
  }
  if (!item.sha256_hash.empty()) {
    attrs.emplace_back("user.clouddrive.sha256", item.sha256_hash);
  }
  if (!item.crc32_hash.empty()) {
    attrs.emplace_back("user.clouddrive.crc32", item.crc32_hash);
  }
  if (item.has_malware) {
    attrs.emplace_back("user.clouddrive.malware",
                       item.malware_desc.empty() ? "true" : item.malware_desc);
  }
  if (item.btime.tv_sec > 0) {
    attrs.emplace_back("user.clouddrive.btime",
                       format_rfc3339_utc(item.btime.tv_sec));
  }
  if (!item.description.empty()) {
    attrs.emplace_back("user.clouddrive.description", item.description);
  }
  if (item.starred) {
    attrs.emplace_back("user.clouddrive.starred", "true");
  }
  if (!item.folder_color_rgb.empty()) {
    attrs.emplace_back("user.clouddrive.folder_color", item.folder_color_rgb);
  }
  if (item.content_restricted) {
    attrs.emplace_back("user.clouddrive.locked", "true");
    if (!item.content_restriction_reason.empty()) {
      attrs.emplace_back("user.clouddrive.content_restriction_reason",
                         item.content_restriction_reason);
    }
  }
  for (const auto &[pk, pv] : item.properties) {
    attrs.emplace_back("user.clouddrive.prop." + pk, pv);
  }
  for (const auto &[ak, av] : item.app_properties) {
    attrs.emplace_back("user.clouddrive.app_prop." + ak, av);
  }
  for (const auto &[xk, xv] : item.user_xattrs) {
    attrs.emplace_back(xk, xv);
  }
  if (!item.resource_key.empty()) {
    attrs.emplace_back("user.clouddrive.resource_key", item.resource_key);
  }
  if (item.fs_id > 0) {
    attrs.emplace_back("user.clouddrive.fs_id", std::to_string(item.fs_id));
  }
  if (!item.export_mime.empty()) {
    attrs.emplace_back("user.clouddrive.export_mime", item.export_mime);
  }
  if (!item.shortcut_target_id.empty()) {
    attrs.emplace_back("user.clouddrive.shortcut_target_id",
                       item.shortcut_target_id);
  }
  if (!item.remote_drive_id.empty()) {
    attrs.emplace_back("user.clouddrive.remote_drive_id", item.remote_drive_id);
  }
  if (item.read_only) {
    attrs.emplace_back("user.clouddrive.read_only", "true");
  }
  if (!item.owner.empty()) {
    attrs.emplace_back("user.clouddrive.owner", item.owner);
  }
  if (!item.permissions.empty()) {
    attrs.emplace_back("user.clouddrive.permissions", item.permissions);
  }
  if (!item.labels.empty()) {
    attrs.emplace_back("user.clouddrive.labels", item.labels);
  }
  if (!item.web_url.empty()) {
    attrs.emplace_back("user.clouddrive.web_url", item.web_url);
  }
  std::string jstate = "clean";
  if (journal) {
    UploadJournalEntry entry;
    if (journal->find_active_for_path(norm_path, &entry)) {
      jstate = journal_state_name(entry.state);
    } else {
      for (const auto &e : journal->list_entries()) {
        if (e.path == norm_path) {
          jstate = journal_state_name(e.state);
          break;
        }
      }
    }
  }
  attrs.emplace_back("user.clouddrive.journal_state", std::move(jstate));
  return attrs;
}

int CloudDriveStore::set_xattr(std::string_view path, const char *name,
                               const char *value, size_t size, int flags) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) {
    return -EROFS;
  }
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  std::string_view nsv(name);
  std::string_view vsv(value ? value : "", size);

  for (int stale_try = 0; stale_try < 2; ++stale_try) {
    DriveItem item;
    int r = -ENOENT;
    if (prefer_dir && api_->provider() == Provider::kS3) {
      r = api_->get_dir_metadata(norm, &item);
      if (r == 0) {
        item.is_dir = true;
      } else if (r == -ENOENT) {
        // P72 (G71-P0-15): Never fall back to a coexisting regular file `p`
        // when caller explicitly targeted directory `p/`; target/materialize
        // directory marker `p/`.
        std::string_view p_sv, n_sv;
        split_path(norm, &p_sv, &n_sv);
        item = DriveItem{};
        item.id = norm;
        item.parent_id = std::string(p_sv);
        item.name = std::string(n_sv);
        item.is_dir = true;
        item.user_xattrs_loaded = true;
        r = 0;
      } else {
        return r;
      }
    } else {
      r = resolve_path(norm, &item, /*bypass_cache=*/stale_try > 0);
      if (r < 0) return r;
      if (prefer_dir && !item.is_dir) return -ENOTDIR;
    }

    std::string target_norm;
    DriveItem target_item;
    std::string hl_gid;
    r = resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                     &hl_gid);
    if (r < 0) return r;
    auto hl_guard = hl_gid.empty()
                        ? GroupLockManager::ScopedGroupLocks{}
                        : shared_->hardlinks.group_locks().acquire({hl_gid});
    // P57 (N-P0-04): Drain any queued metadata writeback before reading/patching
    // xattrs so direct CopyObject REPLACE never clobbers pending chmod/chown/times!
    if (shared_->meta_writeback) {
      int dr = shared_->meta_writeback->drain_path(target_norm);
      if (dr < 0 && dr != -ENOENT) return dr;
    }

    DriveMetadataPatch patch;
    if (nsv == "user.clouddrive.description") {
      patch.has_description = true;
      patch.description = std::string(vsv);
    } else if (nsv == "user.clouddrive.starred") {
      bool b = false;
      if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
      patch.has_starred = true;
      patch.starred = b;
    } else if (nsv == "user.clouddrive.folder_color") {
      patch.has_folder_color = true;
      patch.folder_color_rgb = std::string(vsv);
    } else if (nsv == "user.clouddrive.copy_requires_writer") {
      bool b = false;
      if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
      patch.has_copy_requires_writer = true;
      patch.copy_requires_writer = b;
    } else if (nsv == "user.clouddrive.writers_can_share") {
      bool b = false;
      if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
      patch.has_writers_can_share = true;
      patch.writers_can_share = b;
    } else if (nsv == "user.clouddrive.locked") {
      bool b = false;
      if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
      patch.has_content_restriction = true;
      patch.content_restriction_read_only = b;
      patch.content_restriction_reason = b ? "Locked via ossfs2 xattr" : "";
    } else if (nsv.size() > 21 &&
               nsv.compare(0, 21, "user.clouddrive.prop.") == 0) {
      patch.properties[std::string(nsv.substr(21))] = std::string(vsv);
    } else if (nsv.size() > 25 &&
               nsv.compare(0, 25, "user.clouddrive.app_prop.") == 0) {
      patch.app_properties[std::string(nsv.substr(25))] = std::string(vsv);
    } else if (api_->provider() == Provider::kS3 &&
               (nsv == "system.posix_acl_access" ||
                nsv == "system.posix_acl_default")) {
      // P18 (P1-1): POSIX.1e binary ACL persistence on S3/RustFS.
      if (nsv == "system.posix_acl_default" && !target_item.is_dir) {
        return -EACCES;
      }
      std::vector<PosixAclEntry> parsed;
      if (!PosixAclHelper::parse_xattr(vsv, &parsed)) {
        return -EINVAL;
      }
      if (!target_item.user_xattrs_loaded) {
        DriveItem fresh;
        int fr = target_item.is_dir
                     ? api_->get_dir_metadata(target_item.id, &fresh)
                     : api_->get_item(target_item.id, &fresh);
        if (fr == 0) {
          target_item = std::move(fresh);
        } else if (target_item.is_dir && fr == -ENOENT) {
          target_item.user_xattrs.clear();
          target_item.user_xattrs_loaded = true;
        } else {
          return fr;
        }
      }
      std::string acl_key(nsv);
      const bool exists = (target_item.user_xattrs.count(acl_key) != 0);
      if ((flags & 0x1) && exists) return -EEXIST;
      if ((flags & 0x2) && !exists) return -ENODATA;
      if (nsv == "system.posix_acl_access") {
        patch.has_posix_acl_access = true;
        patch.posix_acl_access = std::string(vsv);
      } else {
        patch.has_posix_acl_default = true;
        patch.posix_acl_default = std::string(vsv);
      }
    } else if (api_->provider() == Provider::kS3 &&
               nsv.compare(0, 16, "user.clouddrive.") != 0 &&
               ((nsv.size() > 5 && nsv.compare(0, 5, "user.") == 0) ||
                (nsv.size() > 8 && nsv.compare(0, 8, "trusted.") == 0) ||
                (nsv.size() > 9 && nsv.compare(0, 9, "security.") == 0))) {
      // P16-D / P17 (P0-9) / P20 (P0-11) / P60 (N-P1-10 / N-P1-15):
      // Always read-before-modify via a fresh HEAD on S3 (for BOTH files and
      // directories) and never swallow non-ENOENT transient HEAD failures.
      {
        DriveItem fresh;
        int fr = target_item.is_dir
                     ? api_->get_dir_metadata(target_item.id, &fresh)
                     : api_->get_item(target_item.id, &fresh);
        if (fr == 0) {
          target_item = std::move(fresh);
        } else if (target_item.is_dir && fr == -ENOENT) {
          // Implicit S3 directory (no `/` marker yet): start with empty xattrs;
          // S3Api::update_metadata() will materialize the `/` marker on PUT.
          target_item.user_xattrs.clear();
          target_item.user_xattrs_loaded = true;
        } else {
          return fr;
        }
      }
      std::string exact_key(nsv);
      std::string legacy_key =
          (nsv.compare(0, 5, "user.") == 0)
              ? ("user." + to_lower_ascii(nsv.substr(5)))
              : exact_key;
      const bool exists = (target_item.user_xattrs.count(exact_key) != 0) ||
                          (target_item.user_xattrs.count(legacy_key) != 0);
      // XATTR_CREATE == 0x1, XATTR_REPLACE == 0x2 on Linux.
      if ((flags & 0x1) && exists) return -EEXIST;
      if ((flags & 0x2) && !exists) return -ENODATA;
      patch.set_user_xattrs[std::move(exact_key)] = std::string(vsv);
    } else {
      return -EOPNOTSUPP;
    }

    DriveItem updated;
    r = api_->update_metadata(target_item, patch, &updated);
    if (r == -ESTALE && stale_try == 0) {
      shared_->id_cache->erase(norm);
      if (target_norm != norm) shared_->id_cache->erase(target_norm);
      continue;
    }
    if (r < 0) return r;
    propagate_hardlink_meta_cache(target_norm, norm, updated);
    return 0;
  }
  return -ESTALE;
}

int CloudDriveStore::remove_xattr(std::string_view path, const char *name) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) {
    return -EROFS;
  }
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  std::string_view nsv(name);

  for (int stale_try = 0; stale_try < 2; ++stale_try) {
    DriveItem item;
    int r = -ENOENT;
    if (prefer_dir && api_->provider() == Provider::kS3) {
      r = api_->get_dir_metadata(norm, &item);
      if (r == 0) {
        item.is_dir = true;
      } else if (r == -ENOENT) {
        // P72 (G71-P0-15): Never fall back to a coexisting regular file `p`
        // when caller explicitly targeted directory `p/`.
        return -ENODATA;
      } else {
        return r;
      }
    } else {
      r = resolve_path(norm, &item, /*bypass_cache=*/stale_try > 0);
      if (r < 0) return r;
      if (prefer_dir && !item.is_dir) return -ENOTDIR;
    }

    std::string target_norm;
    DriveItem target_item;
    std::string hl_gid;
    r = resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                     &hl_gid);
    if (r < 0) return r;
    auto hl_guard = hl_gid.empty()
                        ? GroupLockManager::ScopedGroupLocks{}
                        : shared_->hardlinks.group_locks().acquire({hl_gid});
    // P57 (N-P0-04): Drain any queued metadata writeback before reading/patching
    // xattrs so direct CopyObject REPLACE never clobbers pending chmod/chown/times!
    if (shared_->meta_writeback) {
      int dr = shared_->meta_writeback->drain_path(target_norm);
      if (dr < 0 && dr != -ENOENT) return dr;
    }

    DriveMetadataPatch patch;
    if (nsv == "user.clouddrive.description") {
      patch.has_description = true;
      patch.description.clear();
    } else if (nsv == "user.clouddrive.starred") {
      patch.has_starred = true;
      patch.starred = false;
    } else if (nsv == "user.clouddrive.locked") {
      patch.has_content_restriction = true;
      patch.content_restriction_read_only = false;
    } else if (nsv.size() > 21 &&
               nsv.compare(0, 21, "user.clouddrive.prop.") == 0) {
      patch.delete_properties.emplace_back(nsv.substr(21));
    } else if (nsv.size() > 25 &&
               nsv.compare(0, 25, "user.clouddrive.app_prop.") == 0) {
      patch.delete_app_properties.emplace_back(nsv.substr(25));
    } else if (api_->provider() == Provider::kS3 &&
               (nsv == "system.posix_acl_access" ||
                nsv == "system.posix_acl_default")) {
      if (!target_item.user_xattrs_loaded) {
        DriveItem fresh;
        int fr = target_item.is_dir
                     ? api_->get_dir_metadata(target_item.id, &fresh)
                     : api_->get_item(target_item.id, &fresh);
        if (fr == 0) {
          target_item = std::move(fresh);
        } else if (target_item.is_dir && fr == -ENOENT) {
          return -ENODATA;
        } else {
          return fr;
        }
      }
      if (target_item.user_xattrs.count(std::string(nsv)) == 0) {
        return -ENODATA;
      }
      if (nsv == "system.posix_acl_access") {
        patch.has_posix_acl_access = true;
        patch.posix_acl_access.clear();
      } else {
        patch.has_posix_acl_default = true;
        patch.posix_acl_default.clear();
      }
    } else if (api_->provider() == Provider::kS3 &&
               nsv.compare(0, 16, "user.clouddrive.") != 0 &&
               ((nsv.size() > 5 && nsv.compare(0, 5, "user.") == 0) ||
                (nsv.size() > 8 && nsv.compare(0, 8, "trusted.") == 0) ||
                (nsv.size() > 9 && nsv.compare(0, 9, "security.") == 0))) {
      // P20 (P0-11) / P60 (N-P1-10 / N-P1-15): Always refresh from remote before
      // removing an xattr, propagating non-ENOENT HEAD errors.
      {
        DriveItem fresh;
        int fr = target_item.is_dir
                     ? api_->get_dir_metadata(target_item.id, &fresh)
                     : api_->get_item(target_item.id, &fresh);
        if (fr == 0) {
          target_item = std::move(fresh);
        } else if (target_item.is_dir && fr == -ENOENT) {
          return -ENODATA;
        } else {
          return fr;
        }
      }
      patch.remove_user_xattrs.emplace_back(nsv);
    } else {
      return -EOPNOTSUPP;
    }

    DriveItem updated;
    r = api_->update_metadata(target_item, patch, &updated);
    if (r == -ESTALE && stale_try == 0) {
      shared_->id_cache->erase(norm);
      if (target_norm != norm) shared_->id_cache->erase(target_norm);
      continue;
    }
    if (r < 0) return r;
    propagate_hardlink_meta_cache(target_norm, norm, updated);
    return 0;
  }
  return -ESTALE;
}

bool CloudDriveStore::drain_pending_invalidations(
    std::vector<std::string> *paths) {
  return shared_ ? shared_->drain_pending_invalidations(paths) : false;
}

int CloudDriveStore::refresh_dir_recursive(std::string_view path,
                                           size_t max_dirs) {
  std::string root = canonicalize_path(path);
  if (root.empty()) root = "/";
  if (max_dirs == 0) max_dirs = 256;

  std::queue<std::string> q;
  q.push(root);
  int visited = 0;
  while (!q.empty() && static_cast<size_t>(visited) < max_dirs) {
    if (shared_->shutting_down.load(std::memory_order_acquire)) break;
    std::string dir = std::move(q.front());
    q.pop();
    DriveItem dir_item;
    int r = resolve_path(dir, &dir_item, /*bypass_cache=*/visited == 0);
    if (r < 0) {
      if (visited == 0) return r;
      continue;
    }
    if (!dir_item.is_dir) {
      if (visited == 0) return -ENOTDIR;
      continue;
    }
    std::vector<DriveItem> children;
    r = list_all_children_disambiguated(dir, dir_item.effective_id(),
                                        &children);
    if (r < 0) {
      if (visited == 0) return r;
      continue;
    }
    visited++;
    for (const auto &ch : children) {
      if (ch.is_dir) {
        q.push(join_path(dir, ch.name));
      }
    }
  }
  return visited;
}

int CloudDriveStore::get_xattr(std::string_view path, const char *name,
                               char *value, size_t size) {
  if (!name || name[0] == '\0') return -EINVAL;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) {
      item.is_dir = true;
    } else if (r == -ENOENT) {
      // P72 (G71-P0-15): Implicit directory without marker has no xattrs;
      // never fall back to a coexisting regular file `p`.
      return -ENODATA;
    } else {
      return r;
    }
  } else {
    r = resolve_path(norm, &item);
    if (r == -ENOENT && !prefer_dir && shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
        r = 0;
      }
    }
    if (r < 0) return r;
    if (prefer_dir && !item.is_dir) return -ENOTDIR;
  }

  if (std::string_view(name) == "user.clouddrive.permissions" &&
      item.permissions.empty() && shared_->config.metadata_permissions) {
    std::string perms;
    if (api_->get_item_permissions(item, &perms) == 0 && !perms.empty()) {
      item.permissions = std::move(perms);
      shared_->id_cache->put(norm, item);
    }
  }

  std::string_view nsv(name);
  std::string wb_norm = norm;
  const bool is_posix_acl_xattr =
      (nsv == "system.posix_acl_access" || nsv == "system.posix_acl_default");
  const bool is_s3_hydratable_xattr =
      (api_->provider() == Provider::kS3 &&
       ((nsv.size() > 5 && nsv.compare(0, 5, "user.") == 0 &&
         nsv.compare(0, 16, "user.clouddrive.") != 0) ||
        (nsv.size() > 8 && nsv.compare(0, 8, "trusted.") == 0) ||
        (nsv.size() > 9 && nsv.compare(0, 9, "security.") == 0)));
  if (api_->provider() == Provider::kS3 &&
      (is_posix_acl_xattr || is_s3_hydratable_xattr)) {
    if (!item.user_xattrs_loaded) {
      DriveItem fresh;
      int fr = item.is_dir ? api_->get_dir_metadata(item.id, &fresh)
                           : api_->get_item(item.id, &fresh);
      if (fr == 0) {
        item = std::move(fresh);
        if (!item.is_dir) maybe_restore_hardlink_meta(norm, item);
        shared_->id_cache->put(norm, item);
      } else if (item.is_dir && fr == -ENOENT) {
        // Implicit S3 directory has no marker object yet -> empty remote xattrs.
        item.user_xattrs.clear();
        item.user_xattrs_loaded = true;
      } else {
        // P72 (G71-P0-15): Propagate non-ENOENT hydration errors instead of
        // swallowing them into -ENODATA.
        return fr;
      }
    }
    if (!item.is_dir) {
      std::string target_norm;
      DriveItem target_item;
      std::string hl_gid;
      if (resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                       &hl_gid) == 0 &&
          target_norm != norm) {
        item.user_xattrs = target_item.user_xattrs;
        item.user_xattrs_loaded = target_item.user_xattrs_loaded;
        wb_norm = std::move(target_norm);
      }
    }
  }
  const std::string exact_name(nsv);
  const std::string lower_fallback =
      (api_->provider() == Provider::kS3 && nsv.size() > 5 &&
       nsv.compare(0, 5, "user.") == 0 &&
       nsv.compare(0, 16, "user.clouddrive.") != 0)
          ? ("user." + to_lower_ascii(nsv.substr(5)))
          : std::string();

  // P49 (P0-A10) + P72 (G71-P0-15): Apply RYOW pending xattr sets/removes from
  // MetadataWritebackCache using resolved hardlink anchor `wb_norm`.
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(wb_norm, &wb)) {
      for (const auto &rk : wb.xattr_removes) {
        item.user_xattrs.erase(rk);
      }
      for (const auto &kv : wb.xattr_sets) {
        item.user_xattrs[kv.first] = kv.second;
      }
    }
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  // P64 (G63-P0-13): Exact-match mixed-case user.* names FIRST before falling
  // back to legacy lowercased S3 metadata names!
  for (const auto &kv : attrs) {
    if (kv.first == exact_name) {
      if (size == 0) return static_cast<int>(kv.second.size());
      if (size < kv.second.size()) return -ERANGE;
      if (!kv.second.empty()) {
        memcpy(value, kv.second.data(), kv.second.size());
      }
      return static_cast<int>(kv.second.size());
    }
  }
  if (!lower_fallback.empty() && lower_fallback != exact_name) {
    for (const auto &kv : attrs) {
      if (kv.first == lower_fallback) {
        if (size == 0) return static_cast<int>(kv.second.size());
        if (size < kv.second.size()) return -ERANGE;
        if (!kv.second.empty()) {
          memcpy(value, kv.second.data(), kv.second.size());
        }
        return static_cast<int>(kv.second.size());
      }
    }
  }
  return -ENODATA;
}

int CloudDriveStore::list_xattr(std::string_view path, char *list,
                                size_t size) {
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) {
      item.is_dir = true;
    } else if (r == -ENOENT) {
      // P72 (G71-P0-15): Implicit directory without marker has no xattrs;
      // never fall back to a coexisting regular file `p`.
      return 0;
    } else {
      return r;
    }
  } else {
    r = resolve_path(norm, &item);
    if (r == -ENOENT && !prefer_dir && shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
        r = 0;
      }
    }
    if (r < 0) return r;
    if (prefer_dir && !item.is_dir) return -ENOTDIR;
  }

  if (item.permissions.empty() && shared_->config.metadata_permissions &&
      api_->provider() == Provider::kOneDrive) {
    std::string perms;
    if (api_->get_item_permissions(item, &perms) == 0 && !perms.empty()) {
      item.permissions = std::move(perms);
      shared_->id_cache->put(norm, item);
    }
  }

  std::string wb_norm = norm;
  if (api_->provider() == Provider::kS3) {
    if (!item.user_xattrs_loaded) {
      DriveItem fresh;
      int fr = item.is_dir ? api_->get_dir_metadata(item.id, &fresh)
                           : api_->get_item(item.id, &fresh);
      if (fr == 0) {
        item = std::move(fresh);
        if (!item.is_dir) maybe_restore_hardlink_meta(norm, item);
        shared_->id_cache->put(norm, item);
      } else if (item.is_dir && fr == -ENOENT) {
        item.user_xattrs.clear();
        item.user_xattrs_loaded = true;
      } else {
        // P72 (G71-P0-15): Propagate non-ENOENT hydration errors instead of
        // returning a silently truncated/empty list.
        return fr;
      }
    }
    if (!item.is_dir) {
      std::string target_norm;
      DriveItem target_item;
      std::string hl_gid;
      if (resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                       &hl_gid) == 0 &&
          target_norm != norm) {
        item.user_xattrs = target_item.user_xattrs;
        item.user_xattrs_loaded = target_item.user_xattrs_loaded;
        wb_norm = std::move(target_norm);
      }
    }
  }
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(wb_norm, &wb)) {
      for (const auto &rk : wb.xattr_removes) {
        item.user_xattrs.erase(rk);
      }
      for (const auto &kv : wb.xattr_sets) {
        item.user_xattrs[kv.first] = kv.second;
      }
    }
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  std::string buf;
  for (const auto &kv : attrs) {
    buf.append(kv.first);
    buf.push_back('\0');
  }
  if (size == 0) return static_cast<int>(buf.size());
  if (size < buf.size()) return -ERANGE;
  if (!buf.empty()) {
    memcpy(list, buf.data(), buf.size());
  }
  return static_cast<int>(buf.size());
}

int CloudDriveStore::create_public_link(std::string_view path,
                                        std::string *url_out) {
  ShareLinkOptions opts;
  return create_public_link(path, opts, url_out, nullptr);
}

int CloudDriveStore::create_public_link(std::string_view path,
                                        const ShareLinkOptions &opts,
                                        std::string *url_out,
                                        std::string *permission_id_out) {
  if (!url_out) return -EINVAL;
  url_out->clear();
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
    if (r < 0) return r;
  } else {
    r = resolve_path(norm, &item);
    if (r < 0) return r;
    if (prefer_dir && !item.is_dir) return -ENOTDIR;
  }
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->create_public_link(item, opts, url_out, permission_id_out);
}

int CloudDriveStore::revoke_permission(std::string_view path,
                                       const std::string &permission_id) {
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
    if (r < 0) return r;
  } else {
    r = resolve_path(norm, &item);
    if (r < 0) return r;
    if (prefer_dir && !item.is_dir) return -ENOTDIR;
  }
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->revoke_permission(item, permission_id);
}

int CloudDriveStore::invite_permission(std::string_view path,
                                       const ShareLinkOptions &opts,
                                       std::string *permission_id_out) {
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
    if (r < 0) return r;
  } else {
    r = resolve_path(norm, &item);
    if (r < 0) return r;
    if (prefer_dir && !item.is_dir) return -ENOTDIR;
  }
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->invite_permission(item, opts.email, opts.role,
                                 opts.send_notification, permission_id_out);
}

int CloudDriveStore::create_folders_batch(
    std::string_view parent_path, const std::vector<std::string> &names) {
  if (names.empty()) return 0;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm_parent = canonicalize_path(parent_path);
  DriveItem parent;
  int r = resolve_path(norm_parent, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }
  std::vector<DriveItem> created;
  r = api_->create_folder_batch(parent.effective_id(), names, &created);
  note_network_result(r);
  for (size_t i = 0; i < created.size() && i < names.size(); i++) {
    if (!created[i].id.empty()) {
      shared_->id_cache->put(join_path(norm_parent, names[i]), created[i]);
    }
  }
  shared_->save_meta_cache_if_dirty(false);
  return r;
}

int CloudDriveStore::set_times_batch(
    const std::vector<std::pair<std::string, int64_t>> &path_mtime_ms) {
  if (path_mtime_ms.empty()) return 0;
  if (shared_->config.no_modtime) return 0;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::vector<std::pair<DriveItem, struct timespec>> updates;
  std::vector<std::string> resolved_paths;
  updates.reserve(path_mtime_ms.size());
  resolved_paths.reserve(path_mtime_ms.size());
  for (const auto &[raw_p, mtime_ms] : path_mtime_ms) {
    if (mtime_ms < 0) continue;
    std::string norm = canonicalize_path(raw_p);
    DriveItem item;
    int r = resolve_path(norm, &item);
    if (r < 0) return r;
    struct timespec ts {};
    ts.tv_sec = mtime_ms / 1000;
    ts.tv_nsec = (mtime_ms % 1000) * 1000000L;
    updates.emplace_back(std::move(item), ts);
    resolved_paths.push_back(std::move(norm));
  }
  if (updates.empty()) return 0;
  std::vector<DriveItem> updated;
  int r = api_->set_mtime_batch(updates, &updated);
  note_network_result(r);
  for (size_t i = 0; i < updated.size() && i < resolved_paths.size(); i++) {
    if (!updated[i].id.empty()) {
      shared_->id_cache->put(resolved_paths[i], updated[i]);
    }
  }
  shared_->save_meta_cache_if_dirty(false);
  return r;
}

int CloudDriveStore::prefetch_permissions_batch(
    const std::vector<std::string> &paths) {
  if (paths.empty()) return 0;
  if (!shared_->config.metadata_permissions) return -ENODATA;
  std::vector<DriveItem> items;
  std::vector<std::string> resolved_paths;
  items.reserve(paths.size());
  resolved_paths.reserve(paths.size());
  for (const auto &raw_p : paths) {
    std::string norm = canonicalize_path(raw_p);
    DriveItem item;
    if (resolve_path(norm, &item) == 0 && item.permissions.empty()) {
      items.push_back(std::move(item));
      resolved_paths.push_back(std::move(norm));
    }
  }
  if (items.empty()) return 0;
  std::vector<std::string> perms;
  int r = api_->get_permissions_batch(items, &perms);
  note_network_result(r);
  for (size_t i = 0; i < perms.size() && i < resolved_paths.size(); i++) {
    if (!perms[i].empty()) {
      items[i].permissions = std::move(perms[i]);
      shared_->id_cache->put(resolved_paths[i], items[i]);
    }
  }
  return r;
}

int CloudDriveStore::list_versions(std::string_view path,
                                   std::vector<DriveFileVersion> *out) {
  if (!out) return -EINVAL;
  out->clear();
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  r = api_->list_versions(item, out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::restore_version(std::string_view path,
                                     const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (shared_->journal) {
    wait_or_drain_path(norm);
  }
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  r = api_->restore_version(item, version_id);
  note_network_result(r);
  if (r < 0) return r;

  if (shared_->id_cache) shared_->id_cache->erase(norm);
  if (shared_->download_urls) shared_->download_urls->erase(item.id);
  if (shared_->read_cache && !item.effective_id().empty()) {
    shared_->read_cache->invalidate_item(item.effective_id());
  }
  shared_->save_meta_cache_if_dirty(false);
  return 0;
}

int CloudDriveStore::empty_trash() {
  if (is_offline()) return -EROFS;
  int r = api_->empty_trash();
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->config.trashed_only) {
    shared_->forget_all_caches();
  }
  return 0;
}

int CloudDriveStore::untrash_item(const std::string &item_id, DriveItem *out) {
  if (item_id.empty()) return -EINVAL;
  if (is_offline()) return -EROFS;
  DriveItem restored;
  int r = api_->untrash_item(item_id, &restored);
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->id_cache) {
    std::string old_path;
    if (shared_->id_cache->find_path_by_id(item_id, &old_path)) {
      shared_->id_cache->erase(old_path);
    }
    if (!restored.parent_id.empty() && !restored.name.empty()) {
      std::string ppath;
      if (shared_->id_cache->find_path_by_id(restored.parent_id, &ppath)) {
        shared_->id_cache->put(join_path(ppath, restored.name), restored);
      }
    } else if (shared_->config.trashed_only) {
      shared_->id_cache->clear_keeping_root();
    }
  }
  if (out) *out = std::move(restored);
  shared_->save_meta_cache_if_dirty(false);
  return 0;
}

int CloudDriveStore::delete_version(std::string_view path,
                                    const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  r = api_->delete_version(item, version_id);
  note_network_result(r);
  return r;
}

int CloudDriveStore::update_version_keep_forever(std::string_view path,
                                                 const std::string &version_id,
                                                 bool keep_forever) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  r = api_->update_version_keep_forever(item, version_id, keep_forever);
  note_network_result(r);
  return r;
}

int CloudDriveStore::update_permission(std::string_view path,
                                       const std::string &permission_id,
                                       const std::string &role,
                                       const std::string &expiration_iso) {
  if (permission_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->update_permission(item, permission_id, role, expiration_iso);
  note_network_result(r);
  return r;
}

int CloudDriveStore::modify_labels(std::string_view path,
                                   const std::string &label_id,
                                   bool remove_label) {
  if (label_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->modify_labels(item, label_id, remove_label);
  note_network_result(r);
  if (r == 0 && shared_->id_cache) shared_->id_cache->erase(norm);
  return r;
}

int CloudDriveStore::checkout_item(std::string_view path) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->checkout_item(item);
  note_network_result(r);
  return r;
}

int CloudDriveStore::checkin_item(std::string_view path,
                                  const std::string &comment) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->checkin_item(item, comment);
  note_network_result(r);
  if (r == 0 && shared_->id_cache) shared_->id_cache->erase(norm);
  return r;
}

int CloudDriveStore::search_items(const std::string &query,
                                  std::vector<DriveItem> *out) {
  if (query.empty() || !out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->search_items(query, out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::rapid_upload(std::string_view path,
                                  const std::string &content_md5,
                                  const std::string &slice_md5, uint64_t size,
                                  DriveItem *out) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  std::string_view psv, nsv;
  split_path(norm, &psv, &nsv);
  if (!is_valid_posix_name(nsv)) return -EINVAL;
  DriveItem parent;
  int r = resolve_path(std::string(psv), &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  DriveItem created;
  r = api_->rapid_upload(parent.effective_id(), nsv, content_md5, slice_md5,
                         size, &created);
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->id_cache) shared_->id_cache->put(norm, created);
  if (out) *out = std::move(created);
  return 0;
}

int CloudDriveStore::cloud_dl_action(const std::string &method,
                                     const std::string &source_or_task_id,
                                     const std::string &save_path,
                                     std::string *result_out) {
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->cloud_dl_action(method, source_or_task_id, save_path,
                                result_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::get_thumbnails(std::string_view path,
                                    std::string *json_out) {
  if (!json_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->get_thumbnails(item, json_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::export_pdf(std::string_view path, std::string *bytes_out) {
  if (!bytes_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->export_pdf(item, bytes_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::transfer_share(const std::string &share_id,
                                    const std::string &from_uk,
                                    const std::string &randsk,
                                    const std::vector<uint64_t> &fs_ids,
                                    const std::string &dst_dir) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  if (share_id.empty() || from_uk.empty() || fs_ids.empty()) return -EINVAL;
  int r = api_->transfer_share(share_id, from_uk, randsk, fs_ids, dst_dir);
  note_network_result(r);
  if (r == 0) {
    std::string norm =
        dst_dir.empty() ? std::string("/") : canonicalize_path(dst_dir);
    if (shared_->id_cache) shared_->id_cache->erase_subtree(norm);
    shared_->record_pending_invalidation(norm);
  }
  return r;
}

int CloudDriveStore::get_streaming_url(std::string_view path,
                                       const std::string &transcode_type,
                                       std::string *m3u8_out) {
  if (!m3u8_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  const bool prefer_dir = (path.size() > 1 && path.back() == '/');
  DriveItem item;
  int r = -ENOENT;
  if (prefer_dir && api_->provider() == Provider::kS3) {
    r = api_->get_dir_metadata(norm, &item);
    if (r == 0) item.is_dir = true;
  }
  if (r < 0) r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->get_streaming_url(item, transcode_type, m3u8_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::list_by_category(int category, std::vector<DriveItem> *out,
                                      int limit) {
  if (!out || category < 1 || category > 7) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->list_by_category(category, out, limit);
  note_network_result(r);
  return r;
}

int CloudDriveStore::list_shared_drives(
    std::vector<std::pair<std::string, std::string>> *out) {
  if (!out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->list_shared_drives(out);
  note_network_result(r);
  return r;
}

ssize_t CloudDriveStore::try_get_cached_read_fd(std::string_view path,
                                                off_t offset, size_t size,
                                                int *fd_out,
                                                off_t *fd_off_out) {
  if (!shared_ || offset < 0 || size == 0 || !fd_out || !fd_off_out) {
    return -ENOENT;
  }
  if (shared_->tiered_cache && shared_->tiered_cache->is_local_ssd_bypassed()) {
    return -ENOENT;
  }
  std::string norm = canonicalize_path(path);
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      if (pending.file_size == 0 ||
          static_cast<uint64_t>(offset) >= pending.file_size) {
        return -ENOENT;
      }
      std::string dpath = shared_->journal->data_path(pending.entry_id);
      int jfd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
      if (jfd < 0) return -ENOENT;
      struct stat jst {};
      if (::fstat(jfd, &jst) != 0 ||
          static_cast<uint64_t>(jst.st_size) != pending.file_size) {
        ::close(jfd);
        return -ENOENT;
      }
      size_t clamped = static_cast<size_t>(std::min<uint64_t>(
          size, pending.file_size - static_cast<uint64_t>(offset)));
      *fd_out = jfd;
      *fd_off_out = offset;
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(clamped),
                                        std::memory_order_relaxed);
      shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
      return static_cast<ssize_t>(clamped);
    }
  }
  if (!shared_->read_cache) {
    return -ENOENT;
  }
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
      item.version.empty() || item.effective_id().empty()) {
    return -ENOENT;
  }
  // Check tiered_cache LocalSsdTier key first when tiered_cache is active so
  // blocks cached via TieredCachePipeline hit FUSE_BUF_IS_FD zero-copy splice.
  if (shared_->ssd_tier) {
    tiered_cache::TierCacheKey tk;
    tk.scope = shared_->tiered_cache_scope;
    tk.path = norm;
    tk.version = item.version;
    tk.file_size = item.size;
    tk.block_size = shared_->ssd_tier->block_size();
    ssize_t tgot = shared_->ssd_tier->open_cached_range_fd(
        tk, static_cast<uint64_t>(offset), size, fd_out, fd_off_out);
    if (tgot > 0) {
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(tgot),
                                        std::memory_order_relaxed);
      shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
      return tgot;
    }
  }
  std::string key = SparseReadCache::make_key(
      api_->provider(), item.effective_id(), item.version);
  ssize_t got = shared_->read_cache->open_cached_range_fd(
      key, item.size, static_cast<uint64_t>(offset), size, fd_out, fd_off_out,
      true);
  if (got > 0) {
    shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(got),
                                      std::memory_order_relaxed);
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
  }
  return got;
}

int CloudDriveStore::try_open_full_read_cache_fd(std::string_view path,
                                                 int *fd_out,
                                                 std::string *version_out) {
  if (!shared_ || !fd_out || !version_out) {
    return -ENOENT;
  }
  if (shared_->tiered_cache && shared_->tiered_cache->is_local_ssd_bypassed()) {
    return -ENOENT;
  }
  *fd_out = -1;
  version_out->clear();
  std::string norm = canonicalize_path(path);
  // Active async_writeback journal entries are immutable per entry_id on local
  // ext4; expose their backing FD directly to FUSE_PASSTHROUGH so immediate
  // post-write reads achieve native kernel speed instead of stalling until
  // background upload completes.
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      if (pending.file_size == 0) return -ENOENT;
      std::string dpath = shared_->journal->data_path(pending.entry_id);
      int jfd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
      if (jfd < 0) return -ENOENT;
      struct stat jst {};
      if (::fstat(jfd, &jst) != 0 ||
          static_cast<uint64_t>(jst.st_size) != pending.file_size) {
        ::close(jfd);
        return -ENOENT;
      }
      *fd_out = jfd;
      *version_out =
          UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      return 0;
    }
  }
  if (!shared_->read_cache) {
    return -ENOENT;
  }
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
      item.version.empty() || item.effective_id().empty()) {
    return -ENOENT;
  }
  // Always populate the authoritative current version even on local read-cache
  // miss so FUSE_PASSTHROUGH try_reuse_active_ro() can strictly verify versions
  // rather than falling back to an empty wildcard (H12).
  *version_out = item.version;
  // Check tiered_cache LocalSsdTier key first so 100%-cached blocks filled by
  // TieredCachePipeline unlock Linux 6.9+ FUSE_PASSTHROUGH cleanly.
  if (shared_->ssd_tier) {
    tiered_cache::TierCacheKey tk;
    tk.scope = shared_->tiered_cache_scope;
    tk.path = norm;
    tk.version = item.version;
    tk.file_size = item.size;
    tk.block_size = shared_->ssd_tier->block_size();
    const std::string tkey = tk.file_key();
    if (shared_->read_cache->is_fully_cached(tkey, item.size) &&
        verify_full_cache_if_needed(item, tkey) == 0 &&
        shared_->ssd_tier->open_fully_cached_fd(tk, fd_out) == 0) {
      return 0;
    }
  }
  std::string key = SparseReadCache::make_key(
      api_->provider(), item.effective_id(), item.version);
  if (shared_->read_cache->is_fully_cached(key, item.size) &&
      verify_full_cache_if_needed(item, key) < 0) {
    return -ENOENT;
  }
  return shared_->read_cache->open_fully_cached_fd(key, item.size, fd_out,
                                                   true);
}

int CloudDriveStore::try_get_cached_xattr(std::string_view path,
                                          const char *name, char *value,
                                          size_t size) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (!shared_ || !shared_->id_cache) return -EAGAIN;
  std::string norm = canonicalize_path(path);

  // Hidden read-only bypass xattr (intentionally omitted from listxattr):
  // returns the canonical path of the immutable 100%-cached .sparse backing
  // file for libossfs2_bypass.so on kernels lacking FUSE_PASSTHROUGH.
  if (std::string_view(name) == "user.clouddrive.local_cache_path") {
    if (!shared_->read_cache) return -ENODATA;
    if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
      return -ENODATA;
    }
    DriveItem item;
    if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
        item.version.empty() || item.effective_id().empty()) {
      return -ENODATA;
    }
    std::string local_path;
    bool have_local = false;
    if (shared_->ssd_tier) {
      tiered_cache::TierCacheKey tk;
      tk.scope = shared_->tiered_cache_scope;
      tk.path = norm;
      tk.version = item.version;
      tk.file_size = item.size;
      tk.block_size = shared_->ssd_tier->block_size();
      const std::string tkey = tk.file_key();
      if (shared_->read_cache->is_fully_cached(tkey, item.size) &&
          verify_full_cache_if_needed(item, tkey) == 0 &&
          shared_->ssd_tier->get_fully_cached_file_path(tk, &local_path)) {
        have_local = true;
      }
    }
    if (!have_local) {
      std::string key = SparseReadCache::make_key(
          api_->provider(), item.effective_id(), item.version);
      if (shared_->read_cache->is_fully_cached(key, item.size) &&
          verify_full_cache_if_needed(item, key) < 0) {
        return -ENODATA;
      }
      if (!shared_->read_cache->get_fully_cached_file_path(
              key, item.size, &local_path, true)) {
        return -ENODATA;
      }
    }
    if (size == 0) return static_cast<int>(local_path.size());
    if (size < local_path.size()) return -ERANGE;
    memcpy(value, local_path.data(), local_path.size());
    return static_cast<int>(local_path.size());
  }

  DriveItem item;
  if (!shared_->id_cache->get(norm, &item)) {
    if (shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      } else {
        return -EAGAIN;
      }
    } else {
      return -EAGAIN;
    }
  }
  if (std::string_view(name) == "user.clouddrive.permissions" &&
      item.permissions.empty() && shared_->config.metadata_permissions) {
    return -EAGAIN;
  }
  std::string_view nsv(name);
  if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded &&
      ((nsv == "system.posix_acl_access" || nsv == "system.posix_acl_default") ||
       (nsv.size() > 8 && nsv.compare(0, 8, "trusted.") == 0) ||
       (nsv.size() > 9 && nsv.compare(0, 9, "security.") == 0) ||
       (!item.is_dir && nsv.size() > 5 && nsv.compare(0, 5, "user.") == 0 &&
        nsv.compare(0, 16, "user.clouddrive.") != 0))) {
    return -EAGAIN;
  }
  const std::string exact_name(nsv);
  const std::string lower_fallback =
      (api_->provider() == Provider::kS3 && nsv.size() > 5 &&
       nsv.compare(0, 5, "user.") == 0 &&
       nsv.compare(0, 16, "user.clouddrive.") != 0)
          ? ("user." + to_lower_ascii(nsv.substr(5)))
          : std::string();

  // P49 (P0-A10): Apply RYOW pending xattr sets/removes from
  // MetadataWritebackCache so get_xattr observes queued writes immediately.
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(norm, &wb)) {
      for (const auto &rk : wb.xattr_removes) {
        item.user_xattrs.erase(rk);
      }
      for (const auto &kv : wb.xattr_sets) {
        item.user_xattrs[kv.first] = kv.second;
      }
    }
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  for (const auto &kv : attrs) {
    if (kv.first == exact_name) {
      if (size == 0) return static_cast<int>(kv.second.size());
      if (size < kv.second.size()) return -ERANGE;
      if (!kv.second.empty()) {
        memcpy(value, kv.second.data(), kv.second.size());
      }
      return static_cast<int>(kv.second.size());
    }
  }
  if (!lower_fallback.empty() && lower_fallback != exact_name) {
    for (const auto &kv : attrs) {
      if (kv.first == lower_fallback) {
        if (size == 0) return static_cast<int>(kv.second.size());
        if (size < kv.second.size()) return -ERANGE;
        if (!kv.second.empty()) {
          memcpy(value, kv.second.data(), kv.second.size());
        }
        return static_cast<int>(kv.second.size());
      }
    }
  }
  return -ENODATA;
}

int CloudDriveStore::try_list_cached_xattr(std::string_view path, char *list,
                                           size_t size) {
  if (!shared_ || !shared_->id_cache) return -EAGAIN;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item)) {
    if (shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      } else {
        return -EAGAIN;
      }
    } else {
      return -EAGAIN;
    }
  }
  if (item.permissions.empty() && shared_->config.metadata_permissions &&
      api_->provider() == Provider::kOneDrive) {
    return -EAGAIN;
  }
  if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded) {
    return -EAGAIN;
  }
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(norm, &wb)) {
      for (const auto &rk : wb.xattr_removes) {
        item.user_xattrs.erase(rk);
      }
      for (const auto &kv : wb.xattr_sets) {
        item.user_xattrs[kv.first] = kv.second;
      }
    }
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  std::string buf;
  for (const auto &kv : attrs) {
    buf.append(kv.first);
    buf.push_back('\0');
  }
  if (size == 0) return static_cast<int>(buf.size());
  if (size < buf.size()) return -ERANGE;
  if (!buf.empty()) {
    memcpy(list, buf.data(), buf.size());
  }
  return static_cast<int>(buf.size());
}

bool CloudDriveStore::try_get_cached_btime(std::string_view path,
                                           struct timespec *btime_out) {
  if (!btime_out || !shared_ || !shared_->id_cache) return false;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  if (shared_->id_cache->get(norm, &item) && item.btime.tv_sec > 0) {
    *btime_out = item.btime;
    return true;
  }
  return false;
}

int CloudDriveStore::try_is_cached_present(std::string_view path) {
  if (!shared_ || !shared_->id_cache) return -1;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return 1;
  DriveItem item;
  if (shared_->id_cache->get(norm, &item)) return 1;
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    return 1;
  }
  return 0;
}

int CloudDriveStore::list_dir_descendants(std::string_view path,
                                          std::vector<std::string> &results,
                                          std::function<bool()> checker,
                                          bool *is_dirobj) {
  if (is_dirobj) *is_dirobj = false;
  std::string norm = canonicalize_path(path);
  DriveItem root;
  int r = resolve_path(norm, &root);
  if (r == -ENOENT) return 0;
  if (r < 0) return r;
  if (!root.is_dir) return 0;
  if (is_dirobj) *is_dirobj = true;

  struct QueueNode {
    std::string full_path;
    std::string rel_prefix;
    DriveItem item;
  };
  std::queue<QueueNode> q;
  q.push({norm, "", root});
  std::unordered_set<std::string> visited_ids;
  if (!root.effective_id().empty()) {
    visited_ids.insert(root.effective_id());
  }

  bool stopped = false;
  while (!q.empty() && !stopped) {
    if (checker && !checker()) {
      stopped = true;
      break;
    }
    QueueNode cur = std::move(q.front());
    q.pop();

    std::vector<DriveItem> children;
    bool from_cache = false;
    if (shared_->config.change_poll_interval_sec > 0 ||
        shared_->config.persist_meta_cache || shared_->config.fast_list) {
      from_cache =
          shared_->id_cache->list_complete_dir(cur.full_path, &children);
    }
    if (!from_cache) {
      if (!cur.item.remote_drive_id.empty() ||
          !cur.item.resource_key.empty()) {
        api_->register_item_context(cur.item);
      }
      r = list_all_children_disambiguated(
          cur.full_path, cur.item.effective_id(), &children);
      if (r == -ENOENT) continue;
      if (r < 0) return r;
    }

    for (const auto &ch : children) {
      if (!is_valid_posix_name(ch.name)) continue;
      std::string rel =
          cur.rel_prefix.empty() ? ch.name : (cur.rel_prefix + "/" + ch.name);
      if (ch.is_dir) {
        results.push_back(rel + "/");
        if (checker && !checker()) {
          stopped = true;
          break;
        }
        if (ch.shortcut_target_id.empty()) {
          const std::string &eid = ch.effective_id();
          if (eid.empty() || visited_ids.insert(eid).second) {
            std::string child_full = join_path(cur.full_path, ch.name);
            q.push({std::move(child_full), std::move(rel), ch});
          }
        }
      } else {
        results.push_back(std::move(rel));
        if (checker && !checker()) {
          stopped = true;
          break;
        }
      }
    }
  }

  std::sort(results.begin(), results.end());
  return 0;
}

int CloudDriveStore::truncate_object(std::string_view path, size_t to_size) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string orig_norm = canonicalize_path(path);
  if (shared_->is_ignored_path(orig_norm)) return -EACCES;
  if (orig_norm == "/") return -EISDIR;

  // P37-11: Redirect hardlink alias -> backing anchor on truncate (including
  // cold mounts and to_size == 0) so truncating via an alias mutates the
  // anchor data object instead of overwriting the 0-byte alias!
  std::string norm = orig_norm;
  DriveItem item;
  int r = resolve_path(orig_norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded &&
      shared_->config.s3_hardlink_anchor_alias) {
    DriveItem fresh;
    if (api_->get_item(item.id, &fresh) == 0 && !fresh.is_dir) {
      item = std::move(fresh);
      shared_->id_cache->put(orig_norm, item);
      maybe_restore_hardlink_meta(orig_norm, item);
    }
  }
  std::string target_norm;
  DriveItem target_item;
  std::string hl_gid;
  r = resolve_hardlink_meta_target(orig_norm, &item, &target_norm, &target_item,
                                   &hl_gid);
  if (r < 0) return r;
  norm = std::move(target_norm);
  item = std::move(target_item);
  std::string_view eff_path = norm;

  if (to_size == 0) {
    if (shared_->config.large_file_read_only > 0 &&
        item.size > shared_->config.large_file_read_only) {
      return -EROFS;
    }
    struct iovec iov {
      nullptr, 0
    };
    ssize_t pr = put_object(eff_path, &iov, 1);
    if (pr < 0) return static_cast<int>(pr);
    if (norm != orig_norm) {
      shared_->create_baseline.invalidate(orig_norm);
      invalidate_cached_meta(orig_norm);
    }
    return 0;
  }

  if (shared_->journal) {
    wait_or_drain_path(norm);
  }
  if (!item.export_mime.empty()) return -EROFS;
  if (shared_->config.large_file_read_only > 0 &&
      item.size > shared_->config.large_file_read_only) {
    return -EROFS;
  }
  if (item.size == to_size) return 0;

  // P23 (P0-5) + P34-3: For ANY server-side shrink (`0 < to_size < item.size`)
  // on S3-compatible backends, rewrite via UploadPartCopy instead of
  // downloading to /tmp! S3 allows a 1-part MPU of any size in [1B, 5 GiB],
  // while multi-part MPUs keep every non-final part >= 5 MiB.
  constexpr size_t kServerSideMultiPartMinBytes = 5ULL * 1024 * 1024;
  if (to_size > 0 && to_size < item.size &&
      supports_multipart_upload_copy() && !shared_->crypt) {
    void *mpu_ctx = nullptr;
    int mr = init_multipart_upload(eff_path, &mpu_ctx);
    if (mr == 0 && mpu_ctx != nullptr) {
      // P33-5: Pin CopySourceIfMatch to the resolved source object ETag so
      // concurrent external overwrite fails atomically with -ESTALE.
      if (!item.version.empty()) {
        set_mpu_copy_source_etag(mpu_ctx, item.version);
      }
      constexpr size_t kCopyPartBytes = 64ULL * 1024 * 1024;
      constexpr uint64_t kMaxS3Parts = 10000ULL;
      // P27 (P1-10): Dynamically upsize part_sz when to_size > 640 GiB so we
      // never exceed S3's 10,000-part limit.
      size_t part_sz = kCopyPartBytes;
      if (to_size / part_sz >= kMaxS3Parts) {
        size_t min_part = (to_size + kMaxS3Parts - 1) / kMaxS3Parts;
        part_sz = ((min_part + (1ULL << 20) - 1) >> 20) << 20;
      }
      size_t off = 0;
      int part_num = 1;
      int copy_err = 0;
      int complete_err = 0;
      while (off < to_size) {
        size_t rem = to_size - off;
        size_t step = (rem > part_sz && rem - part_sz < kServerSideMultiPartMinBytes)
                          ? rem
                          : std::min(rem, part_sz);
        copy_err = upload_part_copy(mpu_ctx, static_cast<off_t>(off), step,
                                    part_num, nullptr);
        if (copy_err < 0) break;
        off += step;
        part_num++;
      }
      if (copy_err == 0) {
        // P26 (P0-2): complete_multipart_upload() unconditionally takes
        // ownership and destroys `mpu_ctx` on every outcome (including error).
        // Null `mpu_ctx` first so we never UAF / double-free via abort!
        void *ctx_to_complete = mpu_ctx;
        mpu_ctx = nullptr;
        complete_err = complete_multipart_upload(ctx_to_complete, nullptr, nullptr);
        if (complete_err == 0) {
          shared_->create_baseline.invalidate(norm);
          invalidate_cached_meta(eff_path);
          if (norm != orig_norm) {
            shared_->create_baseline.invalidate(orig_norm);
            invalidate_cached_meta(orig_norm);
          }
          return 0;
        }
      }
      if (mpu_ctx != nullptr) {
        (void)abort_multipart_upload(mpu_ctx);
      }
      int term_err = (copy_err < 0) ? copy_err : complete_err;
      if (term_err == -ESTALE || term_err == -EACCES || term_err == -EPERM ||
          term_err == -ENOSPC || term_err == -EROFS || term_err == -EINVAL ||
          term_err == -EFBIG) {
        shared_->create_baseline.invalidate(norm);
        invalidate_cached_meta(eff_path);
        return term_err;
      }
    }
  }
  shared_->create_baseline.invalidate(norm);

  if (shared_->journal) {
    int fsr = shared_->journal->check_free_space(to_size);
    if (fsr < 0) return fsr;
  }
  std::string tmp_dir =
      shared_->journal ? shared_->journal->dir() : std::string("/tmp");
  std::string tmpl = tmp_dir + "/cd_trunc_XXXXXX";
  std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
  tmpl_buf.push_back('\0');
  int tmp_fd = ::mkstemp(tmpl_buf.data());
  if (tmp_fd < 0) return -errno;
  ::unlink(tmpl_buf.data());
  bool tmp_fd_closed = false;
  DEFER({
    if (!tmp_fd_closed && tmp_fd >= 0) (void)::close(tmp_fd);
  });

  uint64_t copy_len = std::min<uint64_t>(to_size, item.size);
  if (copy_len > 0) {
    ssize_t got = get_object_range_to_fd(eff_path, tmp_fd, 0, 0, copy_len);
    if (got < 0) return static_cast<int>(got);
    if (static_cast<uint64_t>(got) != copy_len) return -EIO;
  }
  if (::ftruncate(tmp_fd, static_cast<off_t>(to_size)) != 0) {
    return -errno;
  }

  FdUploadSource src(tmp_fd, 0, to_size);
  const std::string *exp_etag =
      (!item.version.empty() && item.version.compare(0, 6, "local:") != 0)
          ? &item.version
          : nullptr;
  ssize_t ur = upload_from_source(eff_path, &src, nullptr, exp_etag);
  // P28 (P2-5): Propagate explicit ::close(tmp_fd) error (e.g. delayed EIO/ENOSPC
  // on local staging filesystem) rather than silently discarding it in DEFER.
  int close_rc = ::close(tmp_fd);
  int close_errno = errno;
  tmp_fd_closed = true;
  if (ur < 0) return static_cast<int>(ur);
  if (close_rc != 0) return -close_errno;
  if (norm != orig_norm) {
    shared_->create_baseline.invalidate(orig_norm);
    invalidate_cached_meta(orig_norm);
  }
  return 0;
}

int CloudDriveStore::copy_object(std::string_view src_path,
                                 std::string_view dst_path,
                                 bool /*set_mime*/, bool /*dst_exists*/) {
  DECLARE_METRIC_LATENCY(cd_copy, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == "/" || dst_norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  if (src_norm == dst_norm) return 0;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    wait_or_drain_path(src_norm);
    bool dst_in_flight = false;
    shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                               &dst_in_flight);
    if (dst_in_flight) {
      shared_->journal->cancel_in_flight_for_path(dst_norm);
      wait_or_drain_path(dst_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (src.is_dir) return -EISDIR;

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  DriveItem dst_existing;
  bool has_dst_existing = false;
  const bool defer_dst_delete = provider_allows_duplicate_names(api_->provider());
  r = resolve_path(dst_norm, &dst_existing);
  if (r == 0) {
    if (dst_existing.is_dir) return -EISDIR;
    if (dst_existing.id != src.id) {
      has_dst_existing = true;
      if (!defer_dst_delete) {
        int dr = api_->remove(dst_existing);
        if (dr < 0 && dr != -ENOENT) return dr;
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        shared_->id_cache->erase(dst_norm);
      }
    }
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem copied;
  r = api_->copy(src, dst_parent.effective_id(), dst_name, &copied);
  if (r < 0) return r;
  if (defer_dst_delete && has_dst_existing) {
    int dr = api_->remove(dst_existing);
    if (dr < 0 && dr != -ENOENT) {
      LOG_WARN("failed to remove replaced destination ` after copy: `",
               dst_norm, dr);
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(dst_existing.effective_id());
    }
  }
  shared_->create_baseline.invalidate(dst_norm);
  shared_->id_cache->put(dst_norm, copied);
  return 0;
}

int CloudDriveStore::set_times(std::string_view path, int64_t mtime_ms,
                               int64_t atime_ms) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/" && !has_bucket_prefix()) return -EOPNOTSUPP;
  auto ms_to_ts = [](int64_t ms) -> struct timespec {
    struct timespec ts {};
    ts.tv_sec = static_cast<time_t>(ms / 1000);
    ts.tv_nsec = static_cast<long>((ms % 1000) * 1000000);
    if (ts.tv_nsec < 0) {
      ts.tv_sec -= 1;
      ts.tv_nsec += 1000000000L;
    }
    return ts;
  };
  const bool has_mtime = (mtime_ms >= 0);
  const bool has_atime = (atime_ms > 0);
  const bool supports_remote_atime = (api_->provider() == Provider::kS3);
  const bool need_remote_atime = has_atime && supports_remote_atime;
  struct timespec mt = has_mtime ? ms_to_ts(mtime_ms) : timespec{};
  struct timespec at = has_atime ? ms_to_ts(atime_ms) : timespec{};
  if (shared_->config.no_modtime && !need_remote_atime) {
    shared_->create_baseline.invalidate(norm);
    DriveItem cached;
    if (shared_->id_cache->get(norm, &cached)) {
      if (has_mtime) cached.mtime = mt;
      shared_->id_cache->put(norm, cached);
    }
    return 0;
  }
  if (has_mtime && !need_remote_atime && mt.tv_sec > 0 && shared_->journal &&
      shared_->journal->has_active_for_path(norm)) {
    shared_->create_baseline.invalidate(norm);
    if (shared_->journal->set_desired_mtime_for_path(norm, mt.tv_sec)) {
      DriveItem cached;
      if (shared_->id_cache->get(norm, &cached)) {
        cached.mtime = mt;
        shared_->id_cache->put(norm, cached);
      }
      return 0;
    }
  }
  // P75 (G71-P1-03): Allow atime-only utimensat (`has_mtime || has_atime`) to
  // coalesce through MetadataWritebackCache without clobbering existing mtime.
  if (shared_->config.async_meta_writeback && (has_mtime || has_atime)) {
    shared_->create_baseline.invalidate(norm);
    shared_->ensure_meta_writeback_started();
    if (shared_->meta_writeback &&
        shared_->meta_writeback->enqueue_times(
            norm, has_mtime ? mtime_ms : -1, has_atime ? atime_ms : 0)) {
      DriveItem cached;
      if (shared_->id_cache->get(norm, &cached)) {
        if (has_mtime) cached.mtime = mt;
        if (has_atime) {
          cached.has_posix_atime = true;
          cached.posix_atime = at;
        }
        shared_->id_cache->put(norm, cached);
      }
      return 0;
    }
  }
  if (need_remote_atime) {
    if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
      wait_or_drain_path(norm);
    }
    FullMetaDelta delta;
    delta.has_times = true;
    delta.mtime_ms = mtime_ms;
    delta.atime_ms = atime_ms;
    return flush_full_meta_sync(norm, delta);
  }
  if (!has_mtime) return 0;
  return flush_times_sync(norm, mtime_ms);
}

int CloudDriveStore::flush_times_sync(const std::string &norm,
                                      int64_t mtime_ms) {
  struct timespec mt {};
  mt.tv_sec = static_cast<time_t>(mtime_ms / 1000);
  mt.tv_nsec = static_cast<long>((mtime_ms % 1000) * 1000000);
  if (mt.tv_nsec < 0) {
    mt.tv_sec -= 1;
    mt.tv_nsec += 1000000000L;
  }
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    wait_or_drain_path(norm);
  }
  for (int stale_try = 0; stale_try < 2; ++stale_try) {
    DriveItem item;
    int r = resolve_path(norm, &item, /*bypass_cache=*/stale_try > 0);
    if (r < 0) return r;
    if (item.effective_id().empty()) {
      if (stale_try == 0) {
        if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
          wait_or_drain_path(norm);
        }
        shared_->id_cache->erase(norm);
        continue;
      }
      return -ESTALE;
    }
    std::string target_norm;
    DriveItem target_item;
    std::string hl_gid;
    r = resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                     &hl_gid);
    if (r < 0) return r;
    auto hl_guard = hl_gid.empty()
                        ? GroupLockManager::ScopedGroupLocks{}
                        : shared_->hardlinks.group_locks().acquire({hl_gid});
    // P57 (N-P0-04): Drain any queued metadata writeback before reading/patching
    // xattrs so direct CopyObject REPLACE never clobbers pending chmod/chown/times!
    if (shared_->meta_writeback) {
      int dr = shared_->meta_writeback->drain_path(target_norm);
      if (dr < 0 && dr != -ENOENT) return dr;
    }
    DriveItem updated;
    r = api_->set_mtime(target_item, mt, &updated);
    if (r == -ESTALE && stale_try == 0) {
      shared_->id_cache->erase(norm);
      if (target_norm != norm) shared_->id_cache->erase(target_norm);
      continue;
    }
    if (r < 0) return r;
    if (updated.is_symlink && updated.symlink_target.empty() &&
        !target_item.symlink_target.empty()) {
      updated.symlink_target = target_item.symlink_target;
    }
    propagate_hardlink_meta_cache(target_norm, norm, updated);
    return 0;
  }
  return -ESTALE;
}

int CloudDriveStore::flush_full_meta_sync(const std::string &norm,
                                          const FullMetaDelta &delta) {
  if (delta.has_dir_marker) {
    std::string_view p_sv, n_sv;
    split_path(norm, &p_sv, &n_sv);
    if (!n_sv.empty()) {
      DriveItem parent;
      int pr = resolve_path(std::string(p_sv), &parent);
      if (pr == 0 && parent.is_dir) {
        DriveItem created;
        int cr = api_->create_folder(parent.effective_id(), n_sv, &created);
        if (cr == 0) {
          shared_->id_cache->put(norm, created);
          shared_->dir_nlink_tracker.set_baseline_if_absent(norm, 0);
        }
      }
    }
  }

  const bool has_atime_only = delta.has_times && delta.atime_ms > 0;
  const bool has_extended = delta.has_mode || delta.has_owner || has_atime_only ||
                            !delta.xattr_sets.empty() ||
                            !delta.xattr_removes.empty();
  if (!has_extended) {
    if (delta.has_times && delta.mtime_ms >= 0) {
      return flush_times_sync(norm, delta.mtime_ms);
    }
    return 0;
  }

  for (int stale_try = 0; stale_try < 2; ++stale_try) {
    DriveItem item;
    int r = resolve_path(norm, &item, /*bypass_cache=*/stale_try > 0);
    if (r < 0) return r;
    std::string target_norm;
    DriveItem target_item;
    std::string hl_gid;
    r = resolve_hardlink_meta_target(norm, &item, &target_norm, &target_item,
                                     &hl_gid);
    if (r < 0) return r;
    auto hl_guard = hl_gid.empty()
                        ? GroupLockManager::ScopedGroupLocks{}
                        : shared_->hardlinks.group_locks().acquire({hl_gid});
    // P57 (N-P0-04): Drain any queued metadata writeback before reading/patching
    // xattrs so direct CopyObject REPLACE never clobbers pending chmod/chown/times!
    if (shared_->meta_writeback) {
      int dr = shared_->meta_writeback->drain_path(target_norm);
      if (dr < 0 && dr != -ENOENT) return dr;
    }

    DriveMetadataPatch patch;
    patch.ignore_missing_xattr_removes = true;
    if (delta.has_times && delta.mtime_ms >= 0) {
      patch.has_mtime = true;
      patch.mtime.tv_sec = static_cast<time_t>(delta.mtime_ms / 1000);
      patch.mtime.tv_nsec =
          static_cast<long>((delta.mtime_ms % 1000) * 1000000);
      if (patch.mtime.tv_nsec < 0) {
        patch.mtime.tv_sec -= 1;
        patch.mtime.tv_nsec += 1000000000L;
      }
    }
    if (delta.has_times && delta.atime_ms > 0) {
      patch.has_atime = true;
      patch.atime.tv_sec = static_cast<time_t>(delta.atime_ms / 1000);
      patch.atime.tv_nsec =
          static_cast<long>((delta.atime_ms % 1000) * 1000000);
      if (patch.atime.tv_nsec < 0) {
        patch.atime.tv_sec -= 1;
        patch.atime.tv_nsec += 1000000000L;
      }
    }
    if (delta.has_mode) {
      patch.has_posix_mode = true;
      patch.posix_mode = static_cast<uint32_t>(delta.mode & 07777U);
    }
    if (delta.has_owner) {
      patch.has_posix_owner = true;
      patch.posix_uid = static_cast<uint32_t>(delta.uid);
      patch.posix_gid = static_cast<uint32_t>(delta.gid);
    }
    for (const auto &[k, v] : delta.xattr_sets) {
      if (k == "system.posix_acl_access") {
        patch.has_posix_acl_access = true;
        patch.posix_acl_access = v;
      } else if (k == "system.posix_acl_default") {
        patch.has_posix_acl_default = true;
        patch.posix_acl_default = v;
      } else {
        patch.set_user_xattrs[k] = v;
      }
    }
    for (const auto &rm : delta.xattr_removes) {
      if (rm == "system.posix_acl_access") {
        patch.has_posix_acl_access = true;
        patch.posix_acl_access.clear();
      } else if (rm == "system.posix_acl_default") {
        patch.has_posix_acl_default = true;
        patch.posix_acl_default.clear();
      } else {
        // P64 (G63-P0-13): Forward security.capability removals cleanly to S3
        // update_metadata() (with ignore_missing_xattr_removes = true) so write/
        // chown/truncate reliably clear persisted Linux file capabilities!
        patch.remove_user_xattrs.push_back(rm);
      }
    }

    DriveItem updated;
    r = api_->update_metadata(target_item, patch, &updated);
    if (r == -ESTALE && stale_try == 0) {
      shared_->id_cache->erase(norm);
      if (target_norm != norm) shared_->id_cache->erase(target_norm);
      continue;
    }
    if (r == -EOPNOTSUPP && delta.has_times && delta.mtime_ms >= 0) {
      return flush_times_sync(norm, delta.mtime_ms);
    }
    if (r < 0) return r;
    propagate_hardlink_meta_cache(target_norm, norm, updated);
    return 0;
  }
  return -ESTALE;
}

int CloudDriveStore::batch_set_meta(std::string_view path,
                                    const BatchMetaUpdate &upd) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) {
    return -EROFS;
  }
  if (api_->provider() != Provider::kS3) return -ENOSYS;
  std::string norm = canonicalize_path(path);
  if (norm == "/" && !has_bucket_prefix()) return -EOPNOTSUPP;
  shared_->create_baseline.invalidate(norm);

  FullMetaDelta delta;
  if (upd.has_mode) {
    delta.has_mode = true;
    delta.mode = upd.mode & 07777;
  }
  if (upd.has_owner && upd.owner_flags != 0) {
    DriveItem existing;
    int r = resolve_path(norm, &existing);
    if (r < 0) return r;
    // P75 (G71-P1-03): Honor configured mount default_uid/default_gid instead
    // of raw geteuid()/getegid().
    const uid_t fallback_uid =
        shared_->config.has_default_uid
            ? static_cast<uid_t>(shared_->config.default_uid)
            : ::geteuid();
    const gid_t fallback_gid =
        shared_->config.has_default_gid
            ? static_cast<gid_t>(shared_->config.default_gid)
            : ::getegid();
    delta.has_owner = true;
    delta.uid = (upd.owner_flags & kSetUid)
                    ? upd.uid
                    : (existing.has_posix_uid ? existing.posix_uid
                                              : fallback_uid);
    delta.gid = (upd.owner_flags & kSetGid)
                    ? upd.gid
                    : (existing.has_posix_gid ? existing.posix_gid
                                              : fallback_gid);
  }
  if (upd.has_times) {
    delta.has_times = true;
    delta.mtime_ms = upd.mtime_ms;
    delta.atime_ms = upd.atime_ms;
  }
  for (const auto &kv : upd.xattr_sets) {
    delta.xattr_sets[kv.first] = kv.second;
  }
  for (const auto &rm : upd.xattr_removes) {
    delta.xattr_removes.insert(rm);
  }
  if (!delta.has_mode && !delta.has_owner && !delta.has_times &&
      delta.xattr_sets.empty() && delta.xattr_removes.empty()) {
    return 0;
  }
  return flush_full_meta_sync(norm, delta);
}

int CloudDriveStore::set_permission(std::string_view path, mode_t mode) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) {
    return -EROFS;
  }
  if (api_->provider() != Provider::kS3) return -ENOSYS;
  std::string norm = canonicalize_path(path);
  if (norm == "/" && !has_bucket_prefix()) return -EOPNOTSUPP;
  shared_->create_baseline.invalidate(norm);
  if (shared_->config.async_meta_writeback) {
    shared_->ensure_meta_writeback_started();
    if (shared_->meta_writeback &&
        shared_->meta_writeback->enqueue_mode(norm, mode & 07777)) {
      DriveItem cached;
      if (shared_->id_cache->get(norm, &cached)) {
        cached.has_posix_mode = true;
        // P33-3 (TosFuse 79b946d43): Preserve S_IFMT file-type bits so async
        // chmod never turns a FIFO/socket/device into a regular file.
        uint32_t fmt = cached.posix_mode & S_IFMT;
        if (fmt == 0) {
          fmt = cached.is_dir
                    ? static_cast<uint32_t>(S_IFDIR)
                    : (cached.is_symlink ? static_cast<uint32_t>(S_IFLNK)
                                         : static_cast<uint32_t>(S_IFREG));
        }
        cached.posix_mode = fmt | static_cast<uint32_t>(mode & 07777);
        shared_->id_cache->put(norm, cached);
      }
      return 0;
    }
  }
  FullMetaDelta delta;
  delta.has_mode = true;
  delta.mode = mode & 07777;
  return flush_full_meta_sync(norm, delta);
}

int CloudDriveStore::set_owner(std::string_view path, uid_t uid, gid_t gid,
                               int to_set) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) {
    return -EROFS;
  }
  if (api_->provider() != Provider::kS3) return -ENOSYS;
  std::string norm = canonicalize_path(path);
  if (norm == "/" && !has_bucket_prefix()) return -EOPNOTSUPP;
  shared_->create_baseline.invalidate(norm);
  DriveItem existing;
  int r = resolve_path(norm, &existing);
  if (r < 0) return r;
  // P33-3 + P75 (G71-P1-03): Never fabricate uid=0 (root) on chgrp-only when
  // has_posix_uid is false; honor configured mount default_uid/default_gid.
  const uid_t fallback_uid =
      shared_->config.has_default_uid
          ? static_cast<uid_t>(shared_->config.default_uid)
          : ::geteuid();
  const gid_t fallback_gid =
      shared_->config.has_default_gid
          ? static_cast<gid_t>(shared_->config.default_gid)
          : ::getegid();
  uid_t eff_uid = (to_set & kSetUid)
                      ? uid
                      : (existing.has_posix_uid ? existing.posix_uid
                                                : fallback_uid);
  gid_t eff_gid = (to_set & kSetGid)
                      ? gid
                      : (existing.has_posix_gid ? existing.posix_gid
                                                : fallback_gid);
  if (shared_->config.async_meta_writeback) {
    shared_->ensure_meta_writeback_started();
    if (shared_->meta_writeback &&
        shared_->meta_writeback->enqueue_owner(norm, eff_uid, eff_gid)) {
      if ((to_set & kSetUid) || existing.has_posix_uid) {
        existing.has_posix_uid = true;
        existing.posix_uid = eff_uid;
      }
      if ((to_set & kSetGid) || existing.has_posix_gid) {
        existing.has_posix_gid = true;
        existing.posix_gid = eff_gid;
      }
      shared_->id_cache->put(norm, existing);
      return 0;
    }
  }
  FullMetaDelta delta;
  delta.has_owner = true;
  delta.uid = eff_uid;
  delta.gid = eff_gid;
  return flush_full_meta_sync(norm, delta);
}

std::string CloudDriveStore::anchor_key_to_norm_path(
    std::string_view anchor_key) const {
  if (anchor_key.empty()) return {};
  if (anchor_key.front() == '/') return canonicalize_path(anchor_key);
  std::string_view stripped = anchor_key;
  if (shared_ && !shared_->config.s3_prefix.empty()) {
    std::string pfx = shared_->config.s3_prefix + "/";
    if (stripped.size() > pfx.size() &&
        stripped.compare(0, pfx.size(), pfx) == 0) {
      stripped.remove_prefix(pfx.size());
    }
  }
  return canonicalize_path(stripped);
}

int CloudDriveStore::resolve_hardlink_meta_target(const std::string &norm,
                                                  DriveItem *orig_item,
                                                  std::string *target_norm_out,
                                                  DriveItem *target_item_out,
                                                  std::string *group_id_out) {
  if (!orig_item || !target_norm_out || !target_item_out) return -EINVAL;
  if (api_->provider() == Provider::kS3 && !orig_item->is_dir &&
      !orig_item->user_xattrs_loaded &&
      shared_->config.s3_hardlink_anchor_alias && orig_item->size == 0) {
    DriveItem fresh;
    if (api_->get_item(orig_item->id, &fresh) == 0) {
      *orig_item = std::move(fresh);
      maybe_restore_hardlink_meta(norm, *orig_item);
      shared_->id_cache->put(norm, *orig_item);
    }
  }
  std::string gid = !orig_item->hardlink_group.empty()
                        ? orig_item->hardlink_group
                        : shared_->hardlinks.group_id_for(norm);
  std::string anchor_norm;
  if (orig_item->hardlink_role == "alias" &&
      !orig_item->hardlink_anchor.empty()) {
    anchor_norm = anchor_key_to_norm_path(orig_item->hardlink_anchor);
  } else {
    (void)shared_->hardlinks.is_alias(norm, &anchor_norm);
  }
  if (!anchor_norm.empty() && anchor_norm != norm) {
    DriveItem anchor_item;
    int ar = resolve_path(anchor_norm, &anchor_item);
    if (ar < 0) return ar;
    if (api_->provider() == Provider::kS3 && !anchor_item.is_dir &&
        !anchor_item.user_xattrs_loaded) {
      DriveItem fresh_anchor;
      if (api_->get_item(anchor_item.id, &fresh_anchor) == 0) {
        anchor_item = std::move(fresh_anchor);
        shared_->id_cache->put(anchor_norm, anchor_item);
      }
    }
    // P33-7 (TosFuse cold-alias-metadata): Verify that the resolved anchor
    // still belongs to the alias's hardlink group and still lists this alias
    // before mutating metadata on the anchor (fail closed on replaced anchor).
    if (api_->provider() == Provider::kS3 && !gid.empty()) {
      if (anchor_item.hardlink_group != gid) {
        shared_->hardlinks.note_relation_conflict();
        shared_->id_cache->erase(norm);
        shared_->id_cache->erase(anchor_norm);
        return -ESTALE;
      }
      if (!anchor_item.hardlink_refs.empty()) {
        bool claimed = false;
        for (const auto &ref : anchor_item.hardlink_refs) {
          if (ref == norm || anchor_key_to_norm_path(ref) == norm) {
            claimed = true;
            break;
          }
        }
        if (!claimed) {
          shared_->hardlinks.note_relation_conflict();
          shared_->id_cache->erase(norm);
          shared_->id_cache->erase(anchor_norm);
          return -ESTALE;
        }
      }
    }
    *target_norm_out = std::move(anchor_norm);
    *target_item_out = std::move(anchor_item);
    if (group_id_out) *group_id_out = std::move(gid);
    return 0;
  }
  *target_norm_out = norm;
  *target_item_out = *orig_item;
  if (group_id_out) *group_id_out = std::move(gid);
  return 0;
}

void CloudDriveStore::propagate_hardlink_meta_cache(
    const std::string &target_norm, const std::string &orig_norm,
    const DriveItem &updated) {
  auto overlay_newer_pending = [&](const std::string &p, DriveItem *dst) {
    if (!shared_->meta_writeback || !dst) return;
    FullMetaDelta newer;
    if (!shared_->meta_writeback->peek_queued_only(p, &newer)) return;
    if (newer.has_times && newer.mtime_ms >= 0) {
      dst->mtime.tv_sec = static_cast<time_t>(newer.mtime_ms / 1000);
      dst->mtime.tv_nsec = static_cast<long>((newer.mtime_ms % 1000) * 1000000);
      if (dst->mtime.tv_nsec < 0) {
        dst->mtime.tv_sec -= 1;
        dst->mtime.tv_nsec += 1000000000L;
      }
    }
    if (newer.has_times && newer.atime_ms > 0) {
      dst->has_posix_atime = true;
      dst->posix_atime.tv_sec = static_cast<time_t>(newer.atime_ms / 1000);
      dst->posix_atime.tv_nsec =
          static_cast<long>((newer.atime_ms % 1000) * 1000000);
      if (dst->posix_atime.tv_nsec < 0) {
        dst->posix_atime.tv_sec -= 1;
        dst->posix_atime.tv_nsec += 1000000000L;
      }
    }
    if (newer.has_mode) {
      dst->has_posix_mode = true;
      dst->posix_mode =
          (dst->posix_mode & S_IFMT) | static_cast<uint32_t>(newer.mode & 07777U);
    }
    if (newer.has_owner) {
      dst->has_posix_uid = true;
      dst->posix_uid = static_cast<uint32_t>(newer.uid);
      dst->has_posix_gid = true;
      dst->posix_gid = static_cast<uint32_t>(newer.gid);
    }
    for (const auto &kv : newer.xattr_sets) {
      dst->user_xattrs[kv.first] = kv.second;
    }
    for (const auto &rk : newer.xattr_removes) {
      dst->user_xattrs.erase(rk);
    }
  };
  shared_->create_baseline.invalidate(target_norm);
  DriveItem target_cached = updated;
  overlay_newer_pending(target_norm, &target_cached);
  if (orig_norm != target_norm) {
    overlay_newer_pending(orig_norm, &target_cached);
  }
  shared_->id_cache->put(target_norm, target_cached);
  std::vector<std::string> peers = shared_->hardlinks.peer_paths(target_norm);
  if (orig_norm != target_norm &&
      std::find(peers.begin(), peers.end(), orig_norm) == peers.end()) {
    peers.push_back(orig_norm);
  }
  for (const auto &p : peers) {
    if (p == target_norm) continue;
    shared_->create_baseline.invalidate(p);
    DriveItem cached_peer;
    if (shared_->id_cache->get(p, &cached_peer) && !cached_peer.is_dir) {
      cached_peer.mtime = target_cached.mtime;
      cached_peer.has_posix_atime = target_cached.has_posix_atime;
      cached_peer.posix_atime = target_cached.posix_atime;
      cached_peer.user_xattrs = target_cached.user_xattrs;
      cached_peer.user_xattrs_loaded = target_cached.user_xattrs_loaded;
      cached_peer.has_posix_mode = target_cached.has_posix_mode;
      cached_peer.posix_mode = target_cached.posix_mode;
      cached_peer.has_posix_uid = target_cached.has_posix_uid;
      cached_peer.posix_uid = target_cached.posix_uid;
      cached_peer.has_posix_gid = target_cached.has_posix_gid;
      cached_peer.posix_gid = target_cached.posix_gid;
      overlay_newer_pending(p, &cached_peer);
      shared_->id_cache->put(p, cached_peer);
    }
  }
}

void CloudDriveStore::maybe_restore_hardlink_meta(const std::string &norm,
                                                  const DriveItem &item) {
  if (item.is_dir || item.hardlink_group.empty() ||
      item.hardlink_refs.size() < 2) {
    return;
  }
  std::string norm_anchor = anchor_key_to_norm_path(item.hardlink_anchor);
  (void)shared_->hardlinks.restore_from_remote_meta(
      norm, item.hardlink_group, item.hardlink_refs, norm_anchor);
}

void CloudDriveStore::sync_hardlink_peers_after_write(
    const std::string &written_norm, const DriveItem &written_item) {
  if (!api_ || written_item.is_dir) return;
  std::string group_id = shared_->hardlinks.group_id_for(written_norm);
  if (group_id.empty()) return;
  // P29 (P0-2): Hold group lock across hardlink peer sync AND clear any stale
  // alias pointer on `anchor_src` so `create_hardlink()` ALWAYS anchors on the
  // freshly written object (never turning the anchor into a 0-byte self-alias).
  auto glk = shared_->hardlinks.group_locks().acquire({group_id});
  auto peers = shared_->hardlinks.peer_paths(written_norm);
  if (peers.size() < 2) return;

  DriveItem anchor_src = written_item;
  anchor_src.hardlink_role = "anchor";
  anchor_src.hardlink_anchor.clear();
  anchor_src.hardlink_group = group_id;
  anchor_src.hardlink_refs = peers;

  // Propagate in deterministic sorted order to prevent deadlocks across
  // concurrent writers targeting different aliases of the same hardlink group.
  for (const auto &peer : peers) {
    std::string_view p_sv, n_sv;
    split_path(peer, &p_sv, &n_sv);
    if (n_sv.empty()) continue;
    DriveItem dp_item;
    if (resolve_path(std::string(p_sv), &dp_item) != 0 || !dp_item.is_dir) {
      continue;
    }
    DriveItem synced_item;
    int sr = api_->create_hardlink(anchor_src, dp_item.effective_id(), n_sv,
                                   group_id, peers, &synced_item);
    note_network_result(sr);
    if (sr != 0) {
      LOG_WARN("hardlink peer sync failed: ` -> ` (group=`, err=`)",
               written_norm, peer, group_id, sr);
      continue;
    }
    if (peer != written_norm) {
      if (shared_->read_cache) {
        DriveItem old_peer;
        if (shared_->id_cache->get(peer, &old_peer) && !old_peer.id.empty()) {
          shared_->read_cache->invalidate_item(old_peer.effective_id());
        }
        shared_->read_cache->invalidate_item(synced_item.effective_id());
        shared_->read_cache->invalidate_item(peer);
      }
      shared_->download_urls->erase(synced_item.id);
      shared_->create_baseline.invalidate(peer);
      shared_->id_cache->put(peer, synced_item);
      shared_->record_pending_invalidation(peer);
      shared_->hardlinks.record_peer_sync();
    } else {
      shared_->id_cache->put(written_norm, synced_item);
    }
  }
}

bool CloudDriveStore::refresh_hardlink_group_metadata(
    const std::string &group_id, const std::vector<std::string> &peers) {
  if (!api_ || peers.empty()) return true;
  // Empty group_id signals stripping hardlink headers on a lone survivor.
  const std::vector<std::string> eff_refs =
      group_id.empty() ? std::vector<std::string>{} : peers;
  const bool use_anchor_alias =
      shared_->config.s3_hardlink_anchor_alias && !group_id.empty();
  std::string anchor_path =
      use_anchor_alias ? shared_->hardlinks.anchor_for_group(group_id)
                       : std::string();
  DriveItem anchor_item;
  bool have_anchor_item =
      use_anchor_alias && !anchor_path.empty() &&
      resolve_path(anchor_path, &anchor_item) == 0 && !anchor_item.is_dir;
  bool all_ok = true;
  for (const auto &peer : peers) {
    std::string_view p_sv, n_sv;
    split_path(peer, &p_sv, &n_sv);
    if (n_sv.empty()) continue;
    DriveItem dp_item;
    if (resolve_path(std::string(p_sv), &dp_item) != 0 || !dp_item.is_dir) {
      all_ok = false;
      continue;
    }
    DriveItem src_for_retag;
    if (use_anchor_alias && have_anchor_item && peer != anchor_path) {
      // Re-tag surviving 0-byte alias using the live anchor as src so
      // `create_hardlink` performs a zero-copy alias PUT pointing to the
      // (possibly newly promoted) anchor key with updated refs & logical size.
      src_for_retag = anchor_item;
    } else {
      if (resolve_path(peer, &src_for_retag) != 0 || src_for_retag.is_dir) {
        all_ok = false;
        continue;
      }
      if (peer == anchor_path || group_id.empty()) {
        // P23 (P0-9): Write explicit non-empty "plain" tombstone on demotion
        // because S3 gateways may drop empty metadata headers.
        src_for_retag.hardlink_role = group_id.empty() ? "plain" : "anchor";
        src_for_retag.hardlink_anchor.clear();
      }
    }
    DriveItem retagged;
    if (api_->create_hardlink(src_for_retag, dp_item.effective_id(), n_sv,
                              group_id, eff_refs, &retagged) == 0) {
      shared_->create_baseline.invalidate(peer);
      shared_->id_cache->put(peer, retagged);
    } else {
      all_ok = false;
    }
  }
  return all_ok;
}

int CloudDriveStore::create_hardlink(std::string_view src_path,
                                     std::string_view dst_path,
                                     uint32_t *nlink_out) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == "/" || dst_norm == "/") return -EPERM;
  if (src_norm == dst_norm) return -EEXIST;
  if (shared_->meta_writeback) {
    (void)shared_->meta_writeback->drain_path(src_norm);
  }
  DriveItem src_item;
  int r = resolve_path(src_norm, &src_item);
  if (r < 0) return r;
  if (src_item.is_dir) return -EPERM;
  // P37-3: Hydrate cold S3 source before registering link so linking from a
  // cold alias resolves its true backing anchor and existing hardlink group!
  if (api_->provider() == Provider::kS3 && !src_item.user_xattrs_loaded) {
    DriveItem fresh_src;
    if (api_->get_item(src_item.id, &fresh_src) == 0 && !fresh_src.is_dir) {
      src_item = std::move(fresh_src);
      shared_->id_cache->put(src_norm, src_item);
      maybe_restore_hardlink_meta(src_norm, src_item);
    }
  }
  DriveItem anchor_src_item = src_item;
  std::string link_src_norm = src_norm;
  if (api_->provider() == Provider::kS3 &&
      shared_->config.s3_hardlink_anchor_alias) {
    std::string target_norm;
    DriveItem target_item;
    int tr = resolve_hardlink_meta_target(src_norm, &src_item, &target_norm,
                                          &target_item, nullptr);
    if (tr < 0) return tr;
    anchor_src_item = std::move(target_item);
    link_src_norm = std::move(target_norm);
  }

  std::string_view dp_sv, dn_sv;
  split_path(dst_norm, &dp_sv, &dn_sv);
  if (!is_valid_posix_name(dn_sv)) return -EINVAL;
  DriveItem dp_item;
  r = resolve_path(std::string(dp_sv), &dp_item);
  if (r < 0) return r;
  if (!dp_item.is_dir) return -ENOTDIR;

  // P57 (N-P0-07) + P64 (G63-P0-15): Avoid nested GroupLockManager lock-order
  // inversion ("path:..." -> "hl-...") by registering under pre_lock_key and
  // releasing pre_lock_key before acquiring a newly minted group_id lock (or
  // reusing pre_hl_guard when already in that group), passing real
  // existing_xattr_wire_bytes, and always closing hl_wal_tx on rollback!
  size_t existing_xattr_wire_bytes = 0;
  for (const auto &[xk, xv] : anchor_src_item.user_xattrs) {
    existing_xattr_wire_bytes += xk.size() + xv.size() + 32;
  }
  std::string group_id;
  std::vector<std::string> refs;
  GroupLockManager::ScopedGroupLocks hl_guard;
  bool have_hl_guard = false;
  {
    std::string existing_gid = shared_->hardlinks.group_id_for(link_src_norm);
    std::string pre_lock_key =
        existing_gid.empty() ? ("path:" + link_src_norm) : existing_gid;
    auto pre_hl_guard = shared_->hardlinks.group_locks().acquire({pre_lock_key});
    r = shared_->hardlinks.register_link(link_src_norm, dst_norm, &group_id,
                                         &refs, nullptr,
                                         existing_xattr_wire_bytes);
    shared_->single_link_evidence.invalidate(src_norm);
    shared_->single_link_evidence.invalidate(link_src_norm);
    shared_->single_link_evidence.invalidate(dst_norm);
    shared_->create_baseline.invalidate(src_norm);
    shared_->create_baseline.invalidate(dst_norm);
    if (r < 0) return r;
    if (group_id == pre_lock_key) {
      hl_guard = std::move(pre_hl_guard);
      have_hl_guard = true;
    }
  }
  if (!have_hl_guard) {
    hl_guard = shared_->hardlinks.group_locks().acquire({group_id});
  }
  const uint64_t hl_upload_gen =
      shared_->hardlinks.upload_meta_mutex().begin_upload(link_src_norm);
  DEFER({
    shared_->hardlinks.upload_meta_mutex().end_upload(link_src_norm);
  });
  (void)hl_upload_gen;

  uint64_t hl_wal_tx = 0;
  bool hl_wal_committed = false;
  if (shared_->op_log) {
    hl_wal_tx = shared_->op_log->begin_op(
        CrashSafeOpLog::OpKind::kHardlinkSync, link_src_norm, dst_norm);
  }
  DEFER({
    if (hl_wal_tx > 0 && !hl_wal_committed && shared_->op_log) {
      (void)shared_->op_log->commit_op(hl_wal_tx);
    }
  });
  DriveItem dst_item;
  r = api_->create_hardlink(anchor_src_item, dp_item.effective_id(), dn_sv,
                            group_id, refs, &dst_item,
                            /*fail_if_exists=*/true);
  note_network_result(r);
  if (r < 0) {
    (void)shared_->hardlinks.unregister_path(dst_norm);
    return r;
  }
  shared_->id_cache->put(dst_norm, dst_item);

  // Re-tag existing peers (including src anchor) with updated hardlink_group &
  // refs so cold restart followed by stat() on ANY alias restores the full
  // hardlink group. P57 (N-P0-07): In anchor-alias mode, if re-tagging the
  // anchor itself fails, rollback the newly created alias so no orphan alias
  // can exist without anchor group metadata!
  const bool use_anchor_alias = shared_->config.s3_hardlink_anchor_alias;
  std::string anchor_path =
      use_anchor_alias ? shared_->hardlinks.anchor_for_group(group_id)
                       : std::string();
  DriveItem anchor_item;
  bool have_anchor_item =
      use_anchor_alias && !anchor_path.empty() &&
      resolve_path(anchor_path, &anchor_item) == 0 && !anchor_item.is_dir;
  int anchor_retag_err = 0;
  for (const auto &peer : refs) {
    if (peer == dst_norm) continue;
    std::string_view pp_sv, pn_sv;
    split_path(peer, &pp_sv, &pn_sv);
    if (pn_sv.empty()) continue;
    DriveItem pp_item;
    if (resolve_path(std::string(pp_sv), &pp_item) != 0 || !pp_item.is_dir) {
      if (use_anchor_alias && peer == anchor_path) anchor_retag_err = -EIO;
      continue;
    }
    DriveItem src_for_retag;
    if (use_anchor_alias && have_anchor_item && peer != anchor_path) {
      src_for_retag = anchor_item;
    } else {
      if (resolve_path(peer, &src_for_retag) != 0 || src_for_retag.is_dir) {
        if (use_anchor_alias && peer == anchor_path) anchor_retag_err = -EIO;
        continue;
      }
      if (peer == anchor_path) {
        src_for_retag.hardlink_role = "anchor";
        src_for_retag.hardlink_anchor.clear();
      }
    }
    DriveItem retagged;
    int rtr = api_->create_hardlink(src_for_retag, pp_item.effective_id(), pn_sv,
                                    group_id, refs, &retagged);
    if (rtr == 0) {
      shared_->create_baseline.invalidate(peer);
      shared_->id_cache->put(peer, retagged);
    } else if (use_anchor_alias && peer == anchor_path) {
      anchor_retag_err = rtr;
    }
  }
  if (anchor_retag_err < 0) {
    LOG_ERROR("create_hardlink: anchor re-tag failed for ` (err=`); rolling "
              "back alias `",
              anchor_path, anchor_retag_err, dst_norm);
    (void)api_->remove(dst_item);
    shared_->id_cache->erase(dst_norm);
    (void)shared_->hardlinks.unregister_path(dst_norm);
    return anchor_retag_err;
  }
  if (hl_wal_tx > 0 && shared_->op_log) {
    if (shared_->op_log->commit_op(hl_wal_tx)) {
      hl_wal_committed = true;
      shared_->oplog_committed_total.fetch_add(1, std::memory_order_relaxed);
    }
  }

  if (nlink_out) *nlink_out = shared_->hardlinks.link_count(dst_norm);
  return 0;
}

int CloudDriveStore::statfs(struct statvfs *stbuf) {
  if (!stbuf) return -EINVAL;
  constexpr uint64_t kQuotaTtlUs = 60ULL * 1000 * 1000;
  uint64_t now = std::chrono::duration_cast<std::chrono::microseconds>(
                     std::chrono::steady_clock::now().time_since_epoch())
                     .count();
  DriveQuota quota;
  bool hit = false;
  bool cached_no_limit = false;
  {
    std::lock_guard<std::mutex> lk(shared_->quota_mu);
    if (shared_->quota_expire_at_us > now) {
      if (shared_->cached_quota.has_limit) {
        quota = shared_->cached_quota;
        hit = true;
      } else if (shared_->quota_cached_no_limit) {
        cached_no_limit = true;
      }
    }
  }
  if (!hit) {
    int r = cached_no_limit ? 0 : api_->get_quota(&quota);
    if (!cached_no_limit) note_network_result(r);
    if (r < 0 || !quota.has_limit || quota.total_bytes == 0) {
      if (r == 0 && !quota.has_limit && !cached_no_limit) {
        std::lock_guard<std::mutex> lk(shared_->quota_mu);
        shared_->cached_quota = DriveQuota{};
        shared_->quota_cached_no_limit = true;
        shared_->quota_expire_at_us = now + kQuotaTtlUs;
      }
      if (shared_->config.disk_space_total_size > 0) {
        quota.total_bytes = shared_->config.disk_space_total_size;
        quota.used_bytes = 0;
        quota.free_bytes = quota.total_bytes;
        quota.has_limit = true;
      } else if (shared_->config.vfs_used_is_size && shared_->id_cache) {
        quota.used_bytes = shared_->id_cache->total_cached_file_bytes();
        quota.total_bytes =
            std::max<uint64_t>(quota.used_bytes + (1ULL << 40), 1ULL << 40);
        quota.free_bytes = quota.total_bytes - quota.used_bytes;
        quota.has_limit = true;
      } else {
        return r < 0 ? r : -ENOTSUP;
      }
    } else {
      std::lock_guard<std::mutex> lk(shared_->quota_mu);
      shared_->cached_quota = quota;
      shared_->quota_cached_no_limit = false;
      shared_->quota_expire_at_us = now + kQuotaTtlUs;
    }
  }
  if (shared_->config.vfs_used_is_size && shared_->id_cache) {
    quota.used_bytes = shared_->id_cache->total_cached_file_bytes();
    quota.free_bytes = quota.total_bytes > quota.used_bytes
                           ? (quota.total_bytes - quota.used_bytes)
                           : 0;
  }

  constexpr uint64_t kBlockSize = 0x2000;
  memset(stbuf, 0, sizeof(struct statvfs));
  stbuf->f_bsize = kBlockSize;
  stbuf->f_frsize = kBlockSize;
  stbuf->f_blocks = quota.total_bytes / kBlockSize;
  stbuf->f_bfree = quota.free_bytes / kBlockSize;
  stbuf->f_bavail = stbuf->f_bfree;
  stbuf->f_files = 100000000ULL;
  stbuf->f_ffree = stbuf->f_files;
  stbuf->f_favail = stbuf->f_ffree;
  stbuf->f_namemax = kOssfsMaxFileNameLength;
  return 0;
}

int CloudDriveStore::sync_remote_changes(
    std::vector<std::string> *invalidated_paths, bool force) {
  if (!api_->supports_change_polling()) {
    return 0;
  }
  if (shared_->config.use_socketio_changes) {
    shared_->start_socketio_if_needed();
  }

  auto steady_now_us = []() -> uint64_t {
    return std::chrono::duration_cast<std::chrono::microseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
  };

  uint64_t now = steady_now_us();
  uint64_t interval_us =
      shared_->config.change_poll_interval_sec * 1000000ULL;
  std::string token;
  {
    std::lock_guard<std::mutex> l(shared_->change_mu);
    if (shared_->change_polling) return 0;
    // M7: Consume force_poll_requested ONLY after acquiring change_mu and
    // confirming no poll is currently running, so real-time Socket.IO pushes
    // arriving mid-poll are preserved for the next cycle instead of dropped.
    if (shared_->force_poll_requested.exchange(false,
                                               std::memory_order_acq_rel)) {
      force = true;
    }
    if (!force && shared_->config.change_poll_interval_sec == 0) {
      return 0;
    }
    if (!force && shared_->last_change_poll_us > 0 &&
        now - shared_->last_change_poll_us < interval_us) {
      return 0;
    }
    shared_->change_polling = true;
    token = shared_->change_token;
  }

  bool done_guard = true;
  DEFER({
    if (done_guard) {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->change_polling = false;
    }
  });

  if (token.empty()) {
    std::string init_tok;
    int r = api_->init_change_token(&init_tok);
    {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->last_change_poll_us = steady_now_us();
      if (r == 0 && !init_tok.empty()) {
        shared_->change_token = std::move(init_tok);
      }
      shared_->change_polling = false;
      done_guard = false;
    }
    if (r == 0) {
      LOG_INFO("cloud drive initialized remote change token for `",
               provider_name(api_->provider()));
    } else {
      LOG_WARN("cloud drive failed to initialize change token: `", r);
    }
    return r;
  }

  ChangeFeedResult feed;
  OssFileSystem::ScopedBackgroundIo bg_scope;
  int r = api_->poll_changes(token, &feed);
  note_network_result(r);
  if (r < 0) {
    {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->last_change_poll_us = steady_now_us();
      shared_->change_polling = false;
      done_guard = false;
    }
    LOG_WARN("cloud drive change poll failed: `", r);
    return r;
  }

  if (feed.reset) {
    shared_->id_cache->clear_keeping_root();
    shared_->download_urls->clear();
    if (shared_->read_cache) shared_->read_cache->clear();
    // Re-overlay active UploadJournal entries so delta reset never wipes out
    // local read-your-own-writes views of dirty/uploading files.
    if (shared_->journal) {
      auto active = shared_->journal->list_all_active();
      for (const auto &je : active) {
        DriveItem synth;
        synth.id = je.target_id;
        synth.name = je.name;
        synth.parent_id = je.parent_id;
        synth.is_dir = false;
        synth.size = je.file_size;
        synth.mtime.tv_sec = je.updated_at;
        synth.version = UploadJournal::synthetic_etag_for_sha(je.content_sha256);
        shared_->id_cache->put(je.path, synth);
      }
    }
    if (invalidated_paths) invalidated_paths->push_back("/");
  } else {
    bool allow_dups = provider_allows_duplicate_names(api_->provider());
    std::function<bool(const std::string &)> is_protected;
    if (shared_->journal) {
      is_protected = [j = shared_->journal.get()](const std::string &p) {
        return j->has_active_for_path(p);
      };
    }
    size_t unchanged_skipped = 0;
    for (const auto &ch : feed.changes) {
      bool changed = shared_->id_cache->apply_remote_change(
          ch, allow_dups, invalidated_paths, is_protected);
      if (!changed) {
        unchanged_skipped++;
        continue;
      }
      if (!ch.item_id.empty() && (ch.deleted || ch.has_item)) {
        std::string fresh_url;
        bool has_fresh_url =
            (!ch.deleted && !ch.item.version.empty() &&
             api_->provider() != Provider::kBaidu &&
             shared_->download_urls->get(ch.item_id, ch.item.version,
                                         &fresh_url));
        if (!has_fresh_url) {
          shared_->download_urls->erase(ch.item_id);
          if (api_->provider() == Provider::kBaidu) {
            shared_->download_urls->erase("raw:" + ch.item_id);
            shared_->download_urls->erase("crack:" + ch.item_id);
          }
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(ch.item_id);
        }
      }
    }
    if (unchanged_skipped > 0) {
      LOG_INFO("cloud drive remote changes suppressed ` unchanged self-echo(s)",
               unchanged_skipped);
    }
  }

  {
    std::lock_guard<std::mutex> l(shared_->change_mu);
    if (!feed.next_token.empty()) {
      shared_->change_token = std::move(feed.next_token);
    }
    shared_->last_change_poll_us = steady_now_us();
    shared_->change_polling = false;
    done_guard = false;
  }

  if (feed.reset || !feed.changes.empty()) {
    LOG_INFO("cloud drive synced remote changes: reset=`, events=`",
             feed.reset ? 1 : 0, feed.changes.size());
  }
  return 0;
}

int CloudDriveStore::flush_background_work(bool for_unmount) {
  if (for_unmount) {
    shared_->shutting_down.store(true, std::memory_order_release);
    if (shared_->shutdown_cancel) {
      shared_->shutdown_cancel->cancel();
    }
    shared_->stop_warmup_worker();
    shared_->stop_socketio();
    if (shared_->config.async_writeback && shared_->journal) {
      bool workers_running = false;
      {
        std::lock_guard<std::mutex> lk(shared_->async_mu);
        workers_running = shared_->async_started;
      }
      if (workers_running) {
        shared_->stop_async_workers(
            shared_->config.async_writeback_flush_on_unmount_sec);
      } else if (shared_->config.async_writeback_flush_on_unmount_sec > 0) {
        shared_->journal->promote_all_delayed_entries();
        recover_pending_uploads(nullptr);
      }
    }
    if (shared_->read_cache) {
      shared_->read_cache->flush_dirty_meta();
    }
    // P21 (P1-3): Drain all coalesced dirty parent-directory metadata updates
    // on unmount so cached parent mtime/entry sets remain consistent.
    {
      auto due_parents =
          shared_->parent_dir_coalescer.drain_due_parents(/*force_all=*/true);
      for (const auto &dp : due_parents) {
        DriveItem pitem;
        if (shared_->id_cache && shared_->id_cache->get(dp, &pitem)) {
          pitem.mtime = timespec{::time(nullptr), 0};
          shared_->id_cache->put(dp, pitem);
        }
      }
    }
    shared_->save_meta_cache_if_dirty(true);
  } else {
    shared_->check_sighup_forget();
    // Do NOT consume force_poll_requested here with invalidated_paths==nullptr;
    // OssFs::run_health_check() calls sync_remote_changes(&changed_paths, false)
    // right before flush_background_work(false) so FUSE/inode invalidation is
    // never lost.
    if (shared_->config.async_writeback && shared_->journal &&
        shared_->journal->has_due_pending()) {
      shared_->start_async_workers_if_needed();
      // P9-2: Opportunistically dispatch idle journal pre-upload wake via
      // IdlePreuploadScheduler when foreground S3 traffic is completely idle.
      if (IdlePreuploadScheduler::global().snapshot().ordinary_pending == 0) {
        std::weak_ptr<CloudDriveShared> weak_sh = shared_;
        IdlePreuploadScheduler::Task t;
        t.part_num = 1;
        t.execute = [weak_sh](std::string *etag_out) {
          auto sh = weak_sh.lock();
          if (sh && !sh->shutting_down.load(std::memory_order_acquire)) {
            sh->notify_async_workers();
          }
          if (etag_out) *etag_out = "journal-wake";
          return 0;
        };
        (void)IdlePreuploadScheduler::global().submit(std::move(t));
      } else {
        shared_->notify_async_workers();
      }
    }
    if (shared_->flat_table && shared_->flat_table->is_open()) {
      size_t reclaimed = shared_->flat_table->reclaim_free_pages();
      if (reclaimed > 0) {
        shared_->flat_table_reclaimed_bytes.fetch_add(
            reclaimed, std::memory_order_relaxed);
      }
    }
    // P21 (P1-3) + P27 (P1-11): Periodically flush due (30s coalesced)
    // parent-dir touches to both RAM id_cache and MetadataWritebackCache.
    {
      auto due_parents =
          shared_->parent_dir_coalescer.drain_due_parents(/*force_all=*/false);
      if (!due_parents.empty()) {
        const int64_t now_ms =
            static_cast<int64_t>(::time(nullptr)) * 1000LL;
        for (const auto &dp : due_parents) {
          DriveItem pitem;
          if (shared_->id_cache && shared_->id_cache->get(dp, &pitem)) {
            pitem.mtime = timespec{now_ms / 1000LL, 0};
            shared_->id_cache->put(dp, pitem);
          }
          if (shared_->meta_writeback && dp != "/") {
            (void)shared_->meta_writeback->enqueue_times(dp, now_ms, -1);
          }
        }
      }
    }
    if (shared_->read_cache) {
      shared_->read_cache->flush_dirty_meta();
      if (shared_->config.read_cache_max_age_sec > 0) {
        shared_->read_cache->evict_expired(
            shared_->config.read_cache_max_age_sec);
      }
    }
    report_journal_backlog_metrics(shared_->journal.get());
    shared_->save_meta_cache_if_dirty(false);
  }
  return 0;
}

namespace {

std::mutex g_fuse_telemetry_mu;
FuseTelemetryProvider g_fuse_telemetry_provider;

class ReadCacheUploadSource : public UploadSource {
 public:
  ReadCacheUploadSource(SparseReadCache *cache, const std::string &key,
                        uint64_t size)
      : cache_(cache), key_(key), size_(size) {}
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (!cache_ || offset >= size_) return 0;
    size_t want = std::min<size_t>(n, static_cast<size_t>(size_ - offset));
    struct iovec iov {};
    iov.iov_base = buf;
    iov.iov_len = want;
    ssize_t got = cache_->read_to_iov(key_, size_, offset, &iov, 1,
                                      /*count_hit=*/false);
    // M6: Periodically yield on Photon vCPU threads while hashing large cached
    // files so foreground metadata/network coroutines are never starved.
    if (got > 0 && photon::CURRENT != nullptr) {
      bytes_since_yield_ += static_cast<uint64_t>(got);
      if (bytes_since_yield_ >= 2ULL * 1024 * 1024) {
        bytes_since_yield_ = 0;
        photon::thread_yield();
      }
    }
    return got;
  }

 private:
  SparseReadCache *cache_;
  std::string key_;
  uint64_t size_;
  uint64_t bytes_since_yield_ = 0;
};

bool is_office_filename_for_verify(std::string_view name) {
  auto dot = name.rfind('.');
  if (dot == std::string_view::npos) return false;
  std::string ext = to_lower_ascii(name.substr(dot));
  return ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".docm" ||
         ext == ".xlsm" || ext == ".pptm" || ext == ".odt" || ext == ".ods" ||
         ext == ".odp";
}

}  // namespace

void set_fuse_telemetry_provider(FuseTelemetryProvider provider) {
  std::lock_guard<std::mutex> lk(g_fuse_telemetry_mu);
  g_fuse_telemetry_provider = std::move(provider);
}

FuseTelemetrySnapshot get_fuse_telemetry_snapshot() {
  FuseTelemetryProvider fn;
  {
    std::lock_guard<std::mutex> lk(g_fuse_telemetry_mu);
    fn = g_fuse_telemetry_provider;
  }
  return fn ? fn() : FuseTelemetrySnapshot{};
}

int CloudDriveStore::verify_full_cache_if_needed(const DriveItem &item,
                                                 const std::string &rc_key) {
  if (!shared_ || !shared_->read_cache || rc_key.empty() || item.size == 0) {
    return 0;
  }
  if (shared_->read_cache->is_entry_verified(rc_key)) {
    return 0;
  }
  if (shared_->config.skip_hash_check || item.skip_checksum ||
      !item.export_mime.empty() ||
      (shared_->crypt && shared_->crypt->valid()) ||
      (api_->provider() == Provider::kOneDrive &&
       shared_->config.ignore_office_hash &&
       is_office_filename_for_verify(item.name))) {
    shared_->read_cache->mark_entry_verified(rc_key);
    shared_->download_verify_skipped.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  const Provider p = api_->provider();
  enum class Algo { kNone, kSha256, kMd5, kQuickXor, kSha1, kCrc32 };
  Algo algo = Algo::kNone;
  std::string expected;
  if (p == Provider::kOneDrive) {
    if (is_quick_xor_hash(item.content_hash)) {
      algo = Algo::kQuickXor;
      expected = item.content_hash;
    } else if (is_hex_sha256(item.sha256_hash)) {
      algo = Algo::kSha256;
      expected = item.sha256_hash;
    } else if (is_hex_sha1(item.sha1_hash)) {
      algo = Algo::kSha1;
      expected = item.sha1_hash;
    } else if (is_hex_crc32(item.crc32_hash)) {
      algo = Algo::kCrc32;
      expected = item.crc32_hash;
    }
  } else if (p == Provider::kGoogleDrive) {
    if (is_hex_sha256(item.sha256_hash)) {
      algo = Algo::kSha256;
      expected = item.sha256_hash;
    } else if (is_hex_md5(item.content_hash)) {
      algo = Algo::kMd5;
      expected = item.content_hash;
    } else if (is_hex_sha1(item.sha1_hash)) {
      algo = Algo::kSha1;
      expected = item.sha1_hash;
    }
  } else if (p == Provider::kBaidu) {
    constexpr uint64_t kBaiduSingleSliceMax = 4ULL * 1024 * 1024;
    if (is_hex_md5(item.local_content_md5)) {
      algo = Algo::kMd5;
      expected = item.local_content_md5;
    } else if (item.size <= kBaiduSingleSliceMax &&
               is_hex_md5(item.content_hash)) {
      algo = Algo::kMd5;
      expected = item.content_hash;
    }
  } else if (p == Provider::kS3) {
    if (is_hex_md5(item.content_hash)) {
      algo = Algo::kMd5;
      expected = item.content_hash;
    }
  }

  if (algo == Algo::kNone) {
    shared_->read_cache->mark_entry_verified(rc_key);
    shared_->download_verify_skipped.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  // M6: Single-flight per rc_key so concurrent readers of a newly cached file
  // do not redundantly hash the entire payload in parallel.
  bool acquired_sf = false;
  while (!acquired_sf) {
    if (shared_->read_cache->is_entry_verified(rc_key)) {
      return 0;
    }
    {
      std::lock_guard<std::mutex> lk(shared_->verify_mu);
      if (shared_->verify_inflight.insert(rc_key).second) {
        acquired_sf = true;
        break;
      }
    }
    if (shutting_down_.load(std::memory_order_acquire) ||
        shared_->shutting_down.load(std::memory_order_acquire)) {
      return 0;
    }
    sleep_us(5000);
  }
  DEFER({
    std::lock_guard<std::mutex> lk(shared_->verify_mu);
    shared_->verify_inflight.erase(rc_key);
  });
  if (shared_->read_cache->is_entry_verified(rc_key)) {
    return 0;
  }

  ReadCacheUploadSource src(shared_->read_cache.get(), rc_key, item.size);
  std::string actual;
  int hr = 0;
  const char *algo_name = "";
  bool matched = false;
  switch (algo) {
    case Algo::kSha256:
      algo_name = "sha256";
      hr = compute_sha256_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kMd5:
      algo_name = "md5";
      hr = compute_md5_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kQuickXor:
      algo_name = "quickxor";
      hr = compute_quick_xor_hash(&src, &actual);
      matched = (hr == 0) && (actual == expected);
      break;
    case Algo::kSha1:
      algo_name = "sha1";
      hr = compute_sha1_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kCrc32:
      algo_name = "crc32";
      hr = compute_crc32_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kNone:
      return 0;
  }
  if (hr < 0) {
    // Entry was concurrently evicted from SparseReadCache while hashing; not a
    // checksum mismatch.
    return 0;
  }
  if (!matched) {
    LOG_WARN(
        "cloud drive download checksum mismatch for ` (id=`, algo=`, expected=`, actual=`); evicting corrupted cache entry",
        item.name, item.effective_id(), algo_name, expected, actual);
    shared_->read_cache->invalidate_key(rc_key);
    shared_->download_verify_fail.fetch_add(1, std::memory_order_relaxed);
    return -EIO;
  }
  shared_->read_cache->mark_entry_verified(rc_key);
  shared_->download_verify_pass.fetch_add(1, std::memory_order_relaxed);
  return 0;
}

int CloudDriveStore::warmup_path(std::string_view path, uint64_t max_bytes,
                                 const CancelTokenPtr &cancel,
                                 uint64_t *files_total_out,
                                 uint64_t *files_done_out,
                                 uint64_t *files_skipped_out,
                                 uint64_t *files_failed_out,
                                 uint64_t *bytes_warmed_out) {
  if (!shared_ || !shared_->read_cache) return -EOPNOTSUPP;
  OssFileSystem::ScopedBackgroundIo bg_scope;

  uint64_t files_total = 0;
  uint64_t files_done = 0;
  uint64_t files_skipped = 0;
  uint64_t files_failed = 0;
  uint64_t bytes_warmed = 0;
  auto sync_progress = [&]() {
    {
      std::lock_guard<std::mutex> wlk(shared_->warmup.mu);
      shared_->warmup.files_total = files_total;
      shared_->warmup.files_done = files_done;
      shared_->warmup.files_skipped = files_skipped;
      shared_->warmup.files_failed = files_failed;
      shared_->warmup.bytes_warmed = bytes_warmed;
    }
    if (files_total_out) *files_total_out = files_total;
    if (files_done_out) *files_done_out = files_done;
    if (files_skipped_out) *files_skipped_out = files_skipped;
    if (files_failed_out) *files_failed_out = files_failed;
    if (bytes_warmed_out) *bytes_warmed_out = bytes_warmed;
  };
  DEFER(sync_progress());

  std::string norm = normalize_path(path);
  DriveItem root_item;
  int r = resolve_path(norm, &root_item, /*force_remote=*/false);
  if (r < 0) return r;

  constexpr size_t kMaxWarmupFiles = 1000;
  std::vector<std::pair<std::string, DriveItem>> files;
  if (!root_item.is_dir) {
    files.emplace_back(norm, root_item);
  } else {
    std::queue<std::string> dirs;
    dirs.push(norm);
    while (!dirs.empty() && files.size() < kMaxWarmupFiles) {
      if ((cancel && cancel->is_cancelled()) ||
          shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return -ECANCELED;
      }
      std::string d = std::move(dirs.front());
      dirs.pop();
      std::vector<ObjDirent> entries;
      int lr = list_dir(d, entries);
      if (lr < 0) {
        files_failed++;
        continue;
      }
      for (const auto &ent : entries) {
        if (files.size() >= kMaxWarmupFiles) break;
        if (cancel && cancel->is_cancelled()) return -ECANCELED;
        std::string cp = join_path(d, ent.name());
        DriveItem ci;
        if (resolve_path(cp, &ci, /*force_remote=*/false) != 0) {
          files_failed++;
          continue;
        }
        if (ci.is_dir) {
          dirs.push(std::move(cp));
        } else {
          files.emplace_back(std::move(cp), std::move(ci));
        }
      }
    }
  }

  files_total = files.size();
  sync_progress();

  constexpr uint64_t kWarmupSliceBytes = 4ULL * 1024 * 1024;
  for (const auto &[fpath, item] : files) {
    if ((cancel && cancel->is_cancelled()) ||
        shutting_down_.load(std::memory_order_acquire) ||
        shared_->shutting_down.load(std::memory_order_acquire)) {
      return -ECANCELED;
    }
    if (item.size == 0 || !item.export_mime.empty()) {
      files_skipped++;
      sync_progress();
      continue;
    }
    if (max_bytes > 0 && bytes_warmed >= max_bytes) {
      files_skipped++;
      sync_progress();
      continue;
    }
    std::string rc_key = SparseReadCache::make_key(
        api_->provider(), item.effective_id(), item.version);
    if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
      files_skipped++;
      sync_progress();
      continue;
    }
    uint64_t limit_len = item.size;
    if (max_bytes > 0 && bytes_warmed + limit_len > max_bytes) {
      limit_len = max_bytes - bytes_warmed;
    }
    bool ok = true;
    uint64_t pos = 0;
    while (pos < limit_len) {
      if ((cancel && cancel->is_cancelled()) ||
          shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return -ECANCELED;
      }
      uint64_t slice = std::min<uint64_t>(kWarmupSliceBytes, limit_len - pos);
      bool need_retry = false;
      bool fallback_direct = false;
      int fr = fill_read_cache_for_range(item, fpath, rc_key, pos, slice,
                                         &need_retry, &fallback_direct);
      if (fr < 0 || fallback_direct) {
        ok = false;
        break;
      }
      pos += slice;
      bytes_warmed += slice;
      sync_progress();
    }
    if (ok) {
      maybe_record_discovered_md5(fpath, item);
      if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
        if (verify_full_cache_if_needed(item, rc_key) < 0) {
          ok = false;
        }
      }
    }
    if (ok) {
      files_done++;
    } else {
      files_failed++;
    }
    sync_progress();
  }
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

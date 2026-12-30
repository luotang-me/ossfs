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

#include "fs.h"

#include <fcntl.h>
#include <gflags/gflags.h>
#include <linux/fs.h>
#include <photon/common/iovector.h>
#include <photon/common/utility.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <queue>
#include <thread>

#include "common/cgroup_mem.h"
#include "common/disk_probe.h"
#include "common/fuse.h"
#include "common/macros.h"
#include "common/posix_acl_inherit.h"
#include "common/posix_lock_manager.h"
#include "common/utils.h"
#include "disk_cache.h"
#include "error_codes.h"
#include "file.h"
#include "file_hdfs.h"
#include "mem_cache.h"
#include "smart_prefetch.h"
#include "metric/metrics.h"
#include "random_write_context.h"

#include "fs_internal.h"

namespace OssFileSystem {

const uint64_t TEMP_NODEID = std::numeric_limits<uint64_t>::max();


// ********************* internal functions *********************
int OssFs::stat_remote(std::string_view path, struct stat *stbuf,
                       CompactEtag *etag) {
  if (is_cloud_drive_mode() && stbuf) {
    stbuf->st_uid = Attribute::DEFAULT_UID;
    stbuf->st_gid = Attribute::DEFAULT_GID;
  }
  std::string raw_etag;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, stat, path, stbuf,
                                         etag != nullptr ? &raw_etag : nullptr);
  if (r == 0 && etag != nullptr) {
    etag->assign(raw_etag);
  }
  return r;
}

int OssFs::stat_remote_for_open(std::string_view path, struct stat *stbuf,
                                CompactEtag *etag, bool *has_posix_mode,
                                bool *has_posix_owner) {
  std::string raw_etag;
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(
      this, stat_for_open, path, stbuf, etag != nullptr ? &raw_etag : nullptr,
      has_posix_mode, has_posix_owner);
  if (r == 0 && etag != nullptr) {
    etag->assign(raw_etag);
  }
  return r;
}

int OssFs::lookup_try_local_attr_cache(
    DirInode *parent_inode, std::string_view name, const std::string &full_path,
    struct stat *stbuf, struct Attribute *old_attr, CompactEtag *old_etag) {
  Inode *child_inode = parent_inode->find_child_node(name);
  if (child_inode != nullptr) {
    std::unique_lock<std::shared_mutex> cl(child_inode->inode_lock);
    if (!(child_inode->is_stale)) {
      // Case 1: cache hit (is dirty or not expired).
      if (child_inode->is_attr_valid(options_.attr_timeout)) {
        // Exclusive with forget (if (lookup_cnt == 0)
        // staged_inodes_cache_->insert()).
        increment_inode_lookupcnt(child_inode, parent_inode->nodeid, name);
        child_inode->fill_statbuf(stbuf);
        if (child_inode->is_dir()) {
          struct timespec ryow_mt {};
          bool ryow_explicit = false;
          if (sub_->parent_meta_coalescer_.peek_ryow_mtime(
                  full_path, &ryow_mt, &ryow_explicit)) {
            stbuf->st_mtim = ryow_mt;
            if (!ryow_explicit &&
                VersionedAttrCacheCoordinator::compare_timespec(
                    ryow_mt, stbuf->st_ctim) > 0) {
              stbuf->st_ctim = ryow_mt;
            }
          }
        }
        return 0;
      }

      if (old_attr) *old_attr = child_inode->attr;
      if (old_etag) *old_etag = get_inode_etag(child_inode);
    }
  }

  if (negative_cache_ && negative_cache_->exists(full_path)) {
    NegativeCache::lookup_cache_hit_cnt_++;
    LOG_EVERY_N(1000, ALOG_INFO, "Lookup: negative cache hit `",
                NegativeCache::lookup_cache_hit_cnt_.load());
    return -ENOENT;
  }

  // P16-B1 (ByteFuse DirectoryNameCache CompleteNameSet): if parent dir has a
  // fresh complete name snapshot (from mkdir or full readdir) and `name` is
  // absent, short-circuit with -ENOENT (0 remote HEAD) and propagate remaining
  // TTL clamp so FUSE negative dentry never outlives the directory snapshot.
  uint64_t rem_ms = 0;
  if (parent_inode->name_cache.query(name, &rem_ms) ==
      DirectoryNameCache::QueryResult::kDefinitelyAbsent) {
    dir_name_cache_negative_hits_.fetch_add(1, std::memory_order_relaxed);
    tls_lookup_neg_ttl_clamp_sec() = static_cast<double>(rem_ms) / 1000.0;
    return -ENOENT;
  }

  return -E_CONTINUE_LOOKUP;
}

int OssFs::lookup_get_remote_attr(DirInode *parent_inode, std::string_view name,
                                  const std::string &full_path,
                                  struct stat *stbuf, CompactEtag *remote_etag,
                                  time_t *attr_time) {
  int r = 0;
  if (lookup_from_staged_cache_if_enabled(parent_inode->nodeid, name, stbuf,
                                          remote_etag, attr_time)) {
    r = -E_LOOKUP_FROM_STAGED_CACHE;
  } else {
    FAULT_INJECTION(FI_Lookup_Oss_Failure, [&]() { r = -EIO; });
    if (r < 0) return r;

    FAULT_INJECTION(FI_Lookup_Delay_Before_Getting_OSS_Response, []() {
      std::this_thread::sleep_for(std::chrono::milliseconds(2 * 1000));
    });

    r = stat_remote(full_path, stbuf, remote_etag);
    *attr_time = time(0);
  }

  FAULT_INJECTION(FI_Lookup_Delay_After_Getting_Remote_attr, []() {
    std::this_thread::sleep_for(std::chrono::milliseconds(2 * 1000));
  });
  return r;
}

int OssFs::lookup_update_local_cache(
    DirInode *parent_inode, std::string_view name, bool acquire_write_path_lock,
    Inode *wlocked_inode, const std::string &full_path,
    const struct Attribute &old_attr, const CompactEtag &old_etag,
    int req_status, struct stat *stbuf, const CompactEtag &remote_etag,
    const AttrFetchToken *fetch_tok, uint64_t pre_name_epoch) {
  Inode *child_inode = parent_inode->find_child_node(name);
  int r = req_status;
  if (r == -E_LOOKUP_FROM_STAGED_CACHE) {
    if (child_inode) {
      std::unique_lock<std::shared_mutex> cl(child_inode->inode_lock);

      if (!(child_inode->is_stale)) {
        increment_inode_lookupcnt(child_inode, parent_inode->nodeid, name);
        child_inode->fill_statbuf(stbuf);
        return 0;
      }
    }
    return -E_CONTINUE_LOOKUP;
  }

  // Update inode accoding to the OSS response.
  if (child_inode) {
    std::unique_lock<std::shared_mutex> cl(child_inode->inode_lock);
    if (!(child_inode->is_stale)) {  // active child
      // !!! Needs to handle file/dir change here. Mark the old inode as stale
      // and create a new one. FUSE kernel can handle this.
      if (r == 0) {
        InodeType new_type = Inode::mode_to_inode_type(stbuf->st_mode);
        if (child_inode->type != new_type) {
          LOG_ERROR("inode type changed for ` from ` to `", full_path,
                    Inode::inode_type_to_string(child_inode->type),
                    Inode::inode_type_to_string(new_type));
          r = -ENOENT;  // just go through the reverse delete process
        }
      }
      if (r < 0) {
        // Case 2: local inode is expired, and the file does not exist on OSS,
        //         try to mark this active child as stale.
        if (r == -ENOENT) {
          if (old_attr == child_inode->attr &&
              old_etag.equals(get_inode_etag(child_inode))) {
            // P64 (G63-P0-15) / G71-P0-09: For a shared hardlink Inode (file
            // or symlink) whose alias got confirmed -ENOENT, detach ONLY the
            // dead alias binding (or promote a surviving alias if primary
            // vanished) instead of marking the shared Inode stale for all
            // surviving hardlinks!
            bool handled_hardlink_detach = false;
            if (child_inode->is_file() || child_inode->is_symlink()) {
              std::lock_guard<std::mutex> ml(inodes_map_lck_);
              if (parent_inode->has_alias_child(name, child_inode)) {
                parent_inode->erase_alias_child(name, child_inode);
                auto &als = child_inode->hardlink_aliases;
                als.erase(std::remove_if(als.begin(), als.end(),
                                         [&](const auto &p) {
                                           return p.first ==
                                                      parent_inode->nodeid &&
                                                  p.second == name;
                                         }),
                          als.end());
                if (child_inode->cached_nlink > 1) child_inode->cached_nlink--;
                handled_hardlink_detach = true;
              } else if (!child_inode->hardlink_aliases.empty()) {
                parent_inode->erase_child_node(name, child_inode->nodeid);
                bool promoted = false;
                while (!child_inode->hardlink_aliases.empty() && !promoted) {
                  auto next_al = child_inode->hardlink_aliases.front();
                  child_inode->hardlink_aliases.erase(
                      child_inode->hardlink_aliases.begin());
                  auto pit = global_inodes_map_.find(next_al.first);
                  if (pit != global_inodes_map_.end() && pit->second &&
                      pit->second->is_dir()) {
                    auto *alt_dir = static_cast<DirInode *>(pit->second);
                    alt_dir->erase_alias_child(next_al.second, child_inode);
                    child_inode->parent_nodeid = next_al.first;
                    child_inode->parent = alt_dir;
                    child_inode->name = next_al.second;
                    child_inode->attr_time = 0;
                    alt_dir->add_child_node_directly(child_inode);
                    promoted = true;
                  }
                }
                if (child_inode->cached_nlink > 1) child_inode->cached_nlink--;
                handled_hardlink_detach = promoted;
              }
            }
            if (!handled_hardlink_detach) {
              if (child_inode->is_dir() && options_.allow_rename_dir &&
                  options_.allow_mark_dir_stale_recursively &&
                  !static_cast<DirInode *>(child_inode)->is_dir_empty()) {
                if (!acquire_write_path_lock) {
                  return -E_WRITE_PATH_NEEDED;
                }
                if (wlocked_inode) {
                  RELEASE_ASSERT(wlocked_inode == child_inode);
                  mark_inode_stale_if_needed(child_inode, true);
                  LOG_DEBUG("mark inode stale recursively for dir `:` `",
                            parent_inode->nodeid, name, full_path);
                }
              } else {
                mark_inode_stale_if_needed(child_inode, false /*no effect*/);
              }
            }
          }

          const bool dir_mutated =
              (pre_name_epoch != 0 &&
               parent_inode->name_mutation_epoch.load(
                   std::memory_order_acquire) != pre_name_epoch);
          if (dir_mutated) {
            tls_lookup_neg_ttl_clamp_sec() = 0.0;
          } else if (negative_cache_) {
            negative_cache_->insert(full_path);
          }
        }

        LOG_ERROR("[lookup] fail to stat from cloud. path ` with error `",
                  full_path, r);
        return r;
      }

      // Case 3: update the active child's attr via VersionedAttrCacheCoordinator
      // anti-ABA guard so concurrent chmod/chown/write is never clobbered.
      increment_inode_lookupcnt(child_inode, parent_inode->nodeid, name);
      if (fetch_tok != nullptr && fetch_tok->pub_version > 0) {
        (void)VersionedAttrCacheCoordinator::global().try_commit(
            *child_inode, *fetch_tok,
            [&]() { apply_remote_stat(child_inode, stbuf, remote_etag); });
      } else if (old_attr == child_inode->attr &&
                 old_etag.equals(get_inode_etag(child_inode))) {
        apply_remote_stat(child_inode, stbuf, remote_etag);
      }

      child_inode->fill_statbuf(stbuf);
      return 0;
    } else {
      // The child is stale and it's found in the cloud. we need to create its
      // inode locally.
    }
  }  // if child inode is not null

  if (r < 0) {
    // Since OSS returned error, we should remove the staged cache in case the
    // next lookup hits the staged cache, causing users' misunderstanding.
    rm_from_staged_cache_if_needed(parent_inode->nodeid, name);

    if (r != -ENOENT) {
      LOG_ERROR("[lookup] fail to stat from cloud. path ` with error `",
                full_path, r);
    } else {
      // P18 (P1-5) + P38-4: Positive-conflict eviction AND ObserveName
      // mutation-epoch fence — if DirectoryNameCache claimed `name` was present
      // OR a concurrent local create/mkdir/rename bumped `name_mutation_epoch`
      // while remote stat was in flight, do NOT poison NegativeCache and clamp
      // kernel negative dentry TTL to 0.
      const bool dir_mutated =
          (pre_name_epoch != 0 &&
           parent_inode->name_mutation_epoch.load(std::memory_order_acquire) !=
               pre_name_epoch);
      if (parent_inode->name_cache.query(name) ==
          DirectoryNameCache::QueryResult::kPresent) {
        parent_inode->name_cache.record_positive_conflict(name);
        tls_lookup_neg_ttl_clamp_sec() = 0.0;
      } else if (dir_mutated) {
        tls_lookup_neg_ttl_clamp_sec() = 0.0;
      } else if (negative_cache_) {
        negative_cache_->insert(full_path);
      }
    }
    return r;
  }

  return -E_CONTINUE_LOOKUP;
}

bool OssFs::reserve_inode_budget(
    NodeAdmissionClass cls, size_t name_len, NodeBudgetReservation *res_out,
    std::unique_lock<std::shared_mutex> *held_parent_lock,
    bool *parent_relocked_out, bool allow_wait) {
  if (parent_relocked_out) *parent_relocked_out = false;
  const uint64_t est = sizeof(FileInode) + name_len + 64;
  // P65 (G63-P0-27): Route per-mount admission through NodeTableBudget::Account
  // for >=90% soft fair-share isolation and lock-free unmount drain gate.
  if (sub_->node_budget_account_.reserve_pending(1, est, cls, res_out)) {
    return true;
  }
  if (!allow_wait) {
    if (fuse_se_ != nullptr || has_virtio_notify_transport()) {
      enqueue_async_prune_kernel_inodes(64);
    }
    (void)sub_->node_admission_queue_.on_capacity_released();
    return sub_->node_budget_account_.reserve_pending(1, est, cls, res_out);
  }
  // P49 (P0-A02) + P65 (G63-P0-27): Only drop & park when caller supplied
  // `held_parent_lock` (never block indefinitely while holding opaque outer
  // path locks). If no lock was supplied, perform a single non-blocking prune
  // + immediate retry instead of spinning 50ms under an outer path lock.
  const bool dropped_lock =
      (held_parent_lock != nullptr && held_parent_lock->owns_lock());
  if (!dropped_lock) {
    if (fuse_se_ != nullptr || has_virtio_notify_transport()) {
      enqueue_async_prune_kernel_inodes(64);
    }
    (void)sub_->node_admission_queue_.on_capacity_released();
    return sub_->node_budget_account_.reserve_pending(1, est, cls, res_out);
  }
  held_parent_lock->unlock();
  if (parent_relocked_out) *parent_relocked_out = true;
  DEFER({
    if (dropped_lock && !held_parent_lock->owns_lock()) {
      held_parent_lock->lock();
    }
  });
  // P21 (P1-3) + P38-6: Event-driven CV wakeup on NodeAdmissionQueue (replaces
  // busy 2ms polling loops) with async kernel inode pruning.
  struct WaitState {
    std::mutex mu;
    std::condition_variable cv;
    bool caller_done = false;
    bool admitted = false;
    NodeBudgetReservation res;
  };
  auto ws = std::make_shared<WaitState>();
  uint64_t ticket = 0;
  (void)sub_->node_admission_queue_.try_admit_or_enqueue(
      1, est, cls,
      [ws](NodeBudgetReservation r) {
        {
          std::lock_guard<std::mutex> lk(ws->mu);
          if (ws->caller_done) {
            NodeTableBudget::global().cancel_pending(&r);
            return;
          }
          ws->res = r;
          ws->admitted = true;
        }
        ws->cv.notify_all();
      },
      &ticket);
  if (fuse_se_ != nullptr || has_virtio_notify_transport()) {
    enqueue_async_prune_kernel_inodes(64);
  }
  (void)sub_->node_admission_queue_.on_capacity_released();
  if (ticket != 0) {
    const auto wait_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
    if (photon::CURRENT != nullptr) {
      while (std::chrono::steady_clock::now() < wait_deadline) {
        {
          std::lock_guard<std::mutex> lk(ws->mu);
          if (ws->admitted) break;
        }
        photon::thread_usleep(1000);
        (void)sub_->node_admission_queue_.on_capacity_released();
      }
    } else {
      std::unique_lock<std::mutex> lk(ws->mu);
      while (!ws->admitted) {
        auto now = std::chrono::steady_clock::now();
        if (now >= wait_deadline) break;
        auto step_end = std::min(wait_deadline, now + std::chrono::milliseconds(10));
        if (ws->cv.wait_until(lk, step_end, [&]() { return ws->admitted; })) {
          break;
        }
        lk.unlock();
        (void)sub_->node_admission_queue_.on_capacity_released();
        lk.lock();
      }
    }
    (void)sub_->node_admission_queue_.cancel_waiter(ticket);
  }
  {
    std::lock_guard<std::mutex> lk(ws->mu);
    ws->caller_done = true;
    if (ws->admitted) {
      if (res_out) {
        *res_out = ws->res;
      } else {
        NodeTableBudget::global().cancel_pending(&ws->res);
      }
      return true;
    }
  }
  return NodeTableBudget::global().reserve_pending(1, est, cls, res_out);
}

// With parent's wlock held outside.
int OssFs::lookup_create_new_inode(
    DirInode *parent_inode, std::string_view name,
    const CompactEtag &remote_etag, const uint64_t allocated_nodeid,
    struct stat *stbuf, time_t *attr_time,
    std::unique_lock<std::shared_mutex> *held_parent_lock) {
  NodeBudgetReservation budget_res;
  bool parent_relocked = false;
  if (!reserve_inode_budget(NodeAdmissionClass::kOrdinary, name.size(),
                            &budget_res, held_parent_lock, &parent_relocked)) {
    LOG_WARN("NodeTableBudget exhausted on lookup ` (ordinary ceiling)", name);
    return -ENOMEM;
  }
  DEFER({
    if (budget_res.active) {
      NodeTableBudget::global().cancel_pending(&budget_res);
    }
  });
  if (parent_relocked) {
    if (parent_inode->is_stale) return -ESTALE;
    if (Inode *race_child = parent_inode->find_child_node(name)) {
      std::unique_lock<std::shared_mutex> cl(race_child->inode_lock);
      if (!race_child->is_stale) {
        increment_inode_lookupcnt(race_child, parent_inode->nodeid, name);
        race_child->fill_statbuf(stbuf);
        return 0;
      }
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      parent_inode->erase_child_node(name, race_child->nodeid);
    }
  }
  bool is_dir = S_ISDIR(stbuf->st_mode);
  if (is_dir && get_backend_type() == IObjStore::StorageBackend::kOSS) {
    // OSS SDK returns epoch 0 for dir mtime. Use current time instead.
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    stbuf->st_mtim = now;
  }

  uint64_t parent = parent_inode->nodeid;
  Inode *child_inode = create_new_inode(
      allocated_nodeid, name, stbuf->st_size, stbuf->st_mtim, stbuf->st_atim,
      Inode::mode_to_inode_type(stbuf->st_mode), false, parent, parent_inode,
      remote_etag, stbuf->st_mode & kPermMask, stbuf->st_uid, stbuf->st_gid);

  // A new inode may be created and forgotten and inserted to the staged cache
  // after lookup_try_local_attr_cache and before lookup_update_local_cache, so
  // we also need to try to remove it from the staged cache.
  increment_inode_lookupcnt(child_inode, parent, name);
  if (is_cloud_drive_mode() || is_hdfs_mode()) {
    apply_remote_stat(child_inode, stbuf, remote_etag);
  } else {
    child_inode->update_attr(stbuf->st_size, stbuf->st_mtim, stbuf->st_atim);
  }
  child_inode->fill_statbuf(stbuf);

  if (attr_time) child_inode->attr_time = *attr_time;

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    // If this is the case that we are overwriting an existing node with same
    // name, it's possbile we will break the path which has been acquired.
    add_new_inode_to_global_map(child_inode, &budget_res);
    parent_inode->add_child_node(child_inode);
  }
  parent_inode->name_cache.record_add(name);
  return 0;
}

int OssFs::lookup_with_inode_ref(DirInode *parent_inode, std::string_view name,
                                 const std::string &full_path,
                                 bool with_write_path_lock,
                                 Inode *wlocked_inode, struct stat *stbuf) {
  struct Attribute old_attr;
  CompactEtag old_etag;
  CompactEtag remote_etag;
  time_t attr_time = 0;

  int r = 0;
  AttrFetchToken fetch_tok;
  uint64_t pre_name_epoch = 0;
  {
    std::shared_lock<std::shared_mutex> pl(parent_inode->inode_lock);
    if (parent_inode->is_stale) return -ESTALE;
    pre_name_epoch =
        parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
    r = lookup_try_local_attr_cache(parent_inode, name, full_path, stbuf,
                                    &old_attr, &old_etag);
    if (r != -E_CONTINUE_LOOKUP) return r;
    Inode *existing_child = parent_inode->find_child_node(name);
    if (existing_child && !existing_child->is_stale) {
      std::shared_lock<std::shared_mutex> cl(existing_child->inode_lock);
      if (!existing_child->is_stale) {
        fetch_tok = VersionedAttrCacheCoordinator::begin_fetch(*existing_child);
      }
    }
  }

  r = lookup_get_remote_attr(parent_inode, name, full_path, stbuf, &remote_etag,
                             &attr_time);
  bool lookup_from_staged_cache = (r == -E_LOOKUP_FROM_STAGED_CACHE);

  std::unique_lock<std::shared_mutex> pl(parent_inode->inode_lock);
  if (parent_inode->is_stale) {
    LOG_ERROR("parent ` becomes stale", parent_inode->nodeid);
    return -ESTALE;
  }

  r = lookup_update_local_cache(
      parent_inode, name, with_write_path_lock, wlocked_inode, full_path,
      old_attr, old_etag, r, stbuf, remote_etag,
      fetch_tok.pub_version > 0 ? &fetch_tok : nullptr, pre_name_epoch);
  if (r != -E_CONTINUE_LOOKUP) return r;

  // Child inode does not exist, or is stale. When reaching here, the
  // child inode must be stale or not exist, and we need to create a new inode.
  uint64_t allocated_nodeid =
      lookup_from_staged_cache ? stbuf->st_ino : allocate_nodeid();
  return lookup_create_new_inode(parent_inode, name, remote_etag,
                                 allocated_nodeid, stbuf, &attr_time, &pl);
}

// With inode's wlock held outside.
void OssFs::increment_inode_lookupcnt(Inode *inode, uint64_t parent_nodeid,
                                      std::string_view name) {
  if (inode->lookup_cnt == 0) {
    rm_from_staged_cache_if_needed(parent_nodeid, name);
  }

  inode->increment_lookupcnt();
  persist_mmap_inode_refs(inode);
}

// Common logic for create, mkdir and symlink.
int OssFs::create_internal(uint64_t parent, std::string_view name, int flags,
                           uint64_t *nodeid, struct stat *stbuf, void **fh,
                           InodeType type, std::string_view link, mode_t mode,
                           uid_t uid, gid_t gid, mode_t umask,
                           bool apply_umask_if_no_acl) {
  GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(parent);
  if (name.size() > kOssfsMaxFileNameLength) return -ENAMETOOLONG;

  RELEASE_ASSERT_WITH_MSG(ref.inode->is_dir(),
                          "create: parent inode: ` is not a directory", parent);
  DirInode *parent_inode = static_cast<DirInode *>(ref.inode);
  int r = 0;

  std::unique_lock<std::shared_mutex> pwl(parent_inode->inode_lock);
  if (parent_inode->is_stale) return -ESTALE;

  // P49 (P0-A08): POSIX open(O_CREAT) without O_EXCL on an already-existing
  // regular file MUST open the existing file rather than failing with -EEXIST.
  auto fallback_open_existing = [&]() -> int {
    if ((flags & O_EXCL) != 0 || type != InodeType::kFile || fh == nullptr) {
      return -EEXIST;
    }
    if (pwl.owns_lock()) pwl.unlock();
    uint64_t existing_nid = 0;
    struct stat existing_st {};
    int lr = lookup(parent, name, &existing_nid, &existing_st);
    if (lr < 0) return lr;
    if (S_ISDIR(existing_st.st_mode)) {
      forget(existing_nid, 1);
      return -EISDIR;
    }
    if (S_ISLNK(existing_st.st_mode)) {
      forget(existing_nid, 1);
      return -ELOOP;
    }
    const int open_flags = flags & ~(O_CREAT | O_EXCL);
    bool dummy_keep_page_cache = false;
    int orr = open(existing_nid, open_flags, fh, &dummy_keep_page_cache);
    if (orr < 0) {
      forget(existing_nid, 1);
      return orr;
    }
    // P64 (G63-P0-20): Refresh *stbuf AFTER open() so O_TRUNC reports size=0
    // instead of the stale pre-open st_size!
    if ((open_flags & O_TRUNC) != 0) {
      struct stat post_st {};
      if (getattr(existing_nid, &post_st) == 0) {
        existing_st = post_st;
      } else {
        existing_st.st_size = 0;
        existing_st.st_blocks = 0;
      }
    }
    if (nodeid) *nodeid = existing_nid;
    if (stbuf) *stbuf = existing_st;
    return 0;
  };

  Inode *child = parent_inode->find_child_node(name);
  if (child != nullptr) {
    std::shared_lock<std::shared_mutex> crl(child->inode_lock);
    if (!(child->is_stale)) {
      crl.unlock();
      if ((flags & O_EXCL) == 0 && type == InodeType::kFile && fh != nullptr) {
        return fallback_open_existing();
      }
      LOG_ERROR("fail to create a new inode. nodeid `, ` already exists",
                child->nodeid, name);
      return -EEXIST;
    }
    // It's OK that the stale child is erased from the
    // parent_inode->children, since it still is in the
    // global map waiting for an upcoming forget req.
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    parent_inode->erase_child_node(name, child->nodeid);
  }

  auto full_path = ref.inode_path;  // parent path
  if (full_path.back() != '/') full_path.append("/");
  full_path.append(name.data(), name.size());
  // P29 (NEW-P0-13): Prevent user-initiated creation inside `.ossfs2-hidden`.
  if (MountHiddenNamespace::overlaps_hidden_dir(full_path)) {
    return -EACCES;
  }

  // Not found in negative cache, look it up on the cloud.
  if (!negative_cache_ || !negative_cache_->exists(full_path)) {
    if (negative_cache_) {
      LOG_WARN("parent: `, full_path `, negative cache miss", parent,
               full_path);
    }

    if (exists_in_staged_cache(parent, name)) return fallback_open_existing();

    // Not exists at local, or is expired.
    struct stat st;
    r = stat_remote(full_path, &st, nullptr);
    if (r == 0) {
      return fallback_open_existing();
    } else if (r != -ENOENT) {
      LOG_ERROR("fail to stat from cloud, path ` with error `", full_path, r);
      return r;
    }
  } else {
    NegativeCache::create_cache_hit_cnt_++;
  }

  total_create_cnt_++;
  LOG_EVERY_N(1000, ALOG_INFO, "total create cnt: `, negative cache hit cnt: `",
              total_create_cnt_.load(),
              NegativeCache::create_cache_hit_cnt_.load());

  // P17 (P0-3) + P49 (P0-A02): Enforce two-phase NodeTableBudget admission
  // without parking while holding `parent_inode->inode_lock` exclusively.
  NodeBudgetReservation budget_res;
  bool parent_relocked = false;
  if (!reserve_inode_budget(NodeAdmissionClass::kOrdinary, name.size(),
                            &budget_res, &pwl, &parent_relocked)) {
    LOG_WARN("NodeTableBudget exhausted on create ` (ordinary ceiling)", name);
    return -ENOMEM;
  }
  DEFER({
    if (budget_res.active) {
      NodeTableBudget::global().cancel_pending(&budget_res);
    }
  });
  if (parent_relocked) {
    if (parent_inode->is_stale) return -ESTALE;
    if (Inode *race_child = parent_inode->find_child_node(name)) {
      std::shared_lock<std::shared_mutex> crl(race_child->inode_lock);
      if (!race_child->is_stale) {
        crl.unlock();
        return fallback_open_existing();
      }
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      parent_inode->erase_child_node(name, race_child->nodeid);
    }
  }

  // P18 (P1-1): POSIX.1e default ACL inheritance from parent directory on
  // CloudDrive S3 mode (system.posix_acl_default -> child access + dir default).
  std::string inherited_default_acl;
  std::string inherited_access_acl;
  if (is_cloud_drive_mode() &&
      (type == InodeType::kFile || type == InodeType::kDir) &&
      !parent_inode->sys_xattrs_known_empty.load(std::memory_order_acquire)) {
    std::string cached_acl;
    auto acl_res = sub_->xattr_cache_.get(parent, parent_inode->current_object_epoch(),
                                    "system.posix_acl_default", &cached_acl);
    bool have_acl = (acl_res == XAttrCache::LookupResult::kHitValue);
    if (acl_res == XAttrCache::LookupResult::kMiss) {
      char acl_buf[2048];
      // G71-P0-15: Always pass trailing slash on directory xattr lookups.
      const std::string parent_xattr_path = add_backslash(ref.inode_path);
      int cr = PERFORM_BACKGROUND_OBJ_REQUEST(
          this, try_get_cached_xattr, parent_xattr_path,
          "system.posix_acl_default", acl_buf, sizeof(acl_buf));
      if (cr > 0) {
        cached_acl.assign(acl_buf, static_cast<size_t>(cr));
        have_acl = true;
      } else {
        // P37-11: Cold-remount fallback — fetch system.posix_acl_default once
        // from S3 when local cache missed so default ACL inheritance survives
        // remounts, and cache negative result so subsequent creates cost 0 RPC.
        ssize_t gr = PERFORM_BACKGROUND_OBJ_REQUEST(
            this, get_xattr, parent_xattr_path, "system.posix_acl_default",
            acl_buf, sizeof(acl_buf));
        const uint64_t xttl_ms =
            std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
        if (gr > 0) {
          cached_acl.assign(acl_buf, static_cast<size_t>(gr));
          have_acl = true;
          sub_->xattr_cache_.put_value(parent, parent_inode->current_object_epoch(),
                                 "system.posix_acl_default", cached_acl,
                                 xttl_ms);
        } else if (gr == -ENODATA || gr == -ENOENT) {
          sub_->xattr_cache_.put_negative(parent,
                                    parent_inode->current_object_epoch(),
                                    "system.posix_acl_default", xttl_ms);
        }
      }
    }
    if (have_acl && !cached_acl.empty()) {
      mode_t eff_mode = mode & kPermMask;
      if (PosixAclHelper::inherit_default_to_access(cached_acl, &eff_mode,
                                                    &inherited_access_acl)) {
        mode = (mode & ~kPermMask) | (eff_mode & kPermMask);
        if (type == InodeType::kDir) {
          inherited_default_acl = cached_acl;
        }
      }
    }
  }
  // P64 (G63-P0-20): POSIX.1e — apply ~umask ONLY when parent has NO default
  // ACL! (When parent has a default ACL, POSIX forbids masking with umask.)
  if (apply_umask_if_no_acl && inherited_access_acl.empty()) {
    mode_t mask_to_apply =
        options_.has_umask ? (options_.umask | umask) : umask;
    mode = (mode & ~kPermMask) | ((mode & ~mask_to_apply) & kPermMask);
  }
  // P60 (N-P1-15): POSIX parent S_ISGID inheritance — children inherit parent's
  // gid, and subdirectories also inherit the S_ISGID bit.
  if (parent_inode && (parent_inode->get_mode() & S_ISGID)) {
    gid = parent_inode->get_gid();
    if (type == InodeType::kDir) {
      mode |= S_ISGID;
    }
  }

  // P26 (P0-15): Sample creation timestamp BEFORE remote PUT (clamping
  // sub-second nsec to 0 on S3/CloudDrive integer-second mtime backends) so
  // crossing a second boundary during PUT can never cause a backward mtime
  // jump when attr_timeout expires.
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  if (is_cloud_drive_mode()) {
    now.tv_nsec = 0;
  }

  size_t file_size = 0;
  bool immediate_file_created = false;
  if (type == InodeType::kDir) {
    iovec iov{nullptr, 0};
    uint64_t expected_crc64 = 0;
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object,
                                       add_backslash(full_path), &iov, 1,
                                       &expected_crc64, mode & kPermMask);
    if (r < 0) {
      LOG_ERROR("fail to mkdir from cloud. path ` with error `", full_path, r);
      return r;
    }
  } else if (type == InodeType::kSymlink) {
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_symlink, full_path, link);
    if (r < 0) {
      LOG_ERROR("fail to create symlink from cloud. path ` link ` with error `",
                full_path, link, r);
      return r;
    }
    file_size = r;
    // P29 (P0-10): Bump symlink_split_epochs_ using the exact canonical
    // `full_path` read by `open()` so concurrent file->symlink replacements
    // always hit the same stripe!
    (void)sub_->symlink_split_epochs_.begin_write(full_path);
    sub_->symlink_split_epochs_.end_write(full_path);
  } else {
    // kFile
    // P52 (P1-01): Immediately persist empty file on mknod (fh == nullptr),
    // CloudDrive O_CREAT|O_RDONLY (never flushed with data), OR O_CREAT|O_EXCL
    // when the backend requires immediate atomic exclusive creation (e.g. S3
    // If-None-Match: * or sync CloudDrive without async_writeback). On non-S3
    // CloudDrives with async_writeback enabled, writable O_CREAT|O_EXCL defers
    // upload to flush(): single-mount uniqueness is already enforced above via
    // parent inode_lock + lookup/stat_remote, avoiding synchronous 0-byte POSTs
    // and preserving 0-RTT journal rekey/discard for short-lived lock/temp
    // files (git *.lock, tmp_pack_*, editor atomic saves).
    const bool need_immediate_put =
        (fh == nullptr) ||
        (is_cloud_drive_mode() &&
         (((flags & O_ACCMODE) == O_RDONLY) ||
          (((flags & O_EXCL) != 0) && supports_atomic_excl_create())));
    if (need_immediate_put) {
      iovec iov{nullptr, 0};
      uint64_t expected_crc64 = 0;
      // P64 (G63-P0-20): Send server-side If-None-Match: * via put_object_excl
      // on O_CREAT|O_EXCL so concurrent creators cannot silently overwrite!
      if ((flags & O_EXCL) != 0) {
        r = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object_excl, full_path,
                                           &iov, 1, &expected_crc64,
                                           mode & kPermMask);
      } else {
        r = PERFORM_BACKGROUND_OBJ_REQUEST(this, put_object, full_path, &iov, 1,
                                           &expected_crc64, mode & kPermMask);
      }
      if (r < 0) {
        LOG_ERROR("create_internal: put_object failed, path `, r: `", full_path,
                  r);
        return r;
      }
      immediate_file_created = true;
    }
    // Deferred creat (fh != nullptr, writable, non-O_EXCL): upload on flush().
  }

  Inode *child_inode;
  child_inode = create_new_inode(allocate_nodeid(), name, file_size, now,
                                 now, type, false, parent, parent_inode,
                                 CompactEtag{}, mode & kPermMask, uid, gid);

  // P26/P28 + P33-3 + P52 (P1-01): Honor caller's umask-masked creation mode
  // AND persist caller uid/gid in CloudDrive mode.
  if (is_cloud_drive_mode() && !options_.escape_permission &&
      (type == InodeType::kFile || type == InodeType::kDir)) {
    const mode_t created_perm = mode & kPermMask;
    child_inode->ensure_posix_ext();
    child_inode->set_mode(Attribute::build_mode(type, created_perm));
    child_inode->set_uid(uid);
    child_inode->set_gid(gid);
    if (type == InodeType::kFile && fh != nullptr && !immediate_file_created) {
      auto *cfi = static_cast<FileInode *>(child_inode);
      if (created_perm != 0644) {
        cfi->has_pending_mode = true;
      }
      if (uid != options_.uid || gid != options_.gid) {
        cfi->has_pending_owner = true;
        cfi->pending_owner_flags = IObjStore::kSetUid | IObjStore::kSetGid;
      }
    } else {
      if ((type == InodeType::kDir && created_perm != 0755) ||
          (type == InodeType::kFile && created_perm != 0644)) {
        int pr = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission, full_path,
                                                created_perm);
        if (pr < 0 && pr != -ENOSYS && pr != -ENOTSUP && pr != -EOPNOTSUPP) {
          LOG_WARN("create_internal set_permission failed for `: `", full_path,
                   pr);
        }
      }
      if (uid != options_.uid || gid != options_.gid) {
        int orr = PERFORM_BACKGROUND_OBJ_REQUEST(
            this, set_owner, full_path, uid, gid,
            IObjStore::kSetUid | IObjStore::kSetGid);
        if (orr < 0 && orr != -ENOSYS && orr != -ENOTSUP &&
            orr != -EOPNOTSUPP) {
          LOG_WARN("create_internal set_owner failed for `: `", full_path, orr);
        }
      }
    }
  }

  // A create request is equivalent to mknod + open, so we need to open the
  // regular file here. For mknod (fh == nullptr), skip file handle creation.
  if (type == InodeType::kFile) {
    FileInode *child_file_inode = static_cast<FileInode *>(child_inode);
    child_file_inode->posix_meta_hydrated = true;
    // P24 (P1-11) + P52 (P1-01): Mark delayed-upload creat() files as
    // pending_create only when remote PUT was deferred.
    if (fh != nullptr && !immediate_file_created) {
      child_file_inode->pending_create = true;
    }
    // Attach shared inode BlockCache on creation so newly created files do not
    // miss the shared cache layer until a later open() (H14).
    if (!child_file_inode->cache) {
      child_file_inode->cache = create_inode_cache(file_size);
    }
    if (fh != nullptr) {
      auto file_handle = create_file_handle(full_path, child_file_inode,
                                            flags | O_CREAT, mode & kPermMask);
      r = file_handle->open();  // this will never return error.
      if (r < 0) {
        LOG_ERROR("fail to open file after create. path ` with error `",
                  full_path, r);
        file_handle->release();
        delete child_inode;
        return r;
      }

      *fh = file_handle;
      child_file_inode->open_ref_cnt++;
      if ((flags & O_ACCMODE) != O_RDONLY) {
        child_file_inode->active_writer_cnt++;
      }
    }
  }

  *nodeid = child_inode->nodeid;
  LOG_DEBUG("create nodeid `", *nodeid);

  memset(stbuf, 0, sizeof(struct stat));
  child_inode->fill_statbuf(stbuf);

  // Staged cache may just be timeout, erase it.
  increment_inode_lookupcnt(child_inode, parent, name);

  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    add_new_inode_to_global_map(child_inode, &budget_res);
    parent_inode->add_child_node_directly(child_inode);
    if (type == InodeType::kDir) {
      if (parent_inode->cached_nlink >= 2) {
        if (parent_inode->cached_nlink < UINT32_MAX) {
          parent_inode->cached_nlink++;
        }
      } else {
        parent_inode->cached_nlink = 3;
      }
    }
  }
  parent_inode->name_cache.record_add(name);
  const bool parent_was_future =
      is_parent_mtime_future(now, parent_inode->attr.mtime);
  // Preserve same-second sub-second monotonicity on parent_inode when
  // create_internal() clamped now.tv_nsec = 0 in CloudDrive mode.
  const struct timespec parent_now =
      (is_cloud_drive_mode() && !parent_was_future &&
       parent_inode->attr.mtime.tv_sec == now.tv_sec &&
       parent_inode->attr.mtime.tv_nsec > now.tv_nsec)
          ? parent_inode->attr.mtime
          : now;
  (void)VersionedAttrCacheCoordinator::global().try_update_parent_time_ordered(
      *parent_inode, parent_now, /*is_local_mutation=*/true);
  if (!ref.inode_path.empty()) {
    (void)sub_->parent_meta_coalescer_.record_dirty_parent(ref.inode_path, 0,
                                                           &parent_now);
  }
  if (parent_was_future && is_cloud_drive_mode() && !ref.inode_path.empty()) {
    int64_t now_ms = static_cast<int64_t>(now.tv_sec) * 1000LL +
                     static_cast<int64_t>(now.tv_nsec) / 1000000LL;
    (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, ref.inode_path,
                                         now_ms, -1);
  }
  if (type == InodeType::kDir) {
    uint64_t new_dir_ttl_ms =
        std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
    static_cast<DirInode *>(child_inode)->name_cache.mark_empty(new_dir_ttl_ms);
    // P52 (W20 / P1-11) / G71-P1-08: Track directory nlink deltas on native
    // OSS & CloudDrive, marking fresh dirs authoritative (0 subdirs).
    if (!ref.inode_path.empty()) {
      sub_->dir_nlink_tracker_.adjust_subdir_delta(ref.inode_path, +1);
    }
    sub_->dir_nlink_tracker_.set_baseline_if_absent(full_path, 0);
    static_cast<DirInode *>(child_inode)
        ->nlink_tracker_authoritative.store(true, std::memory_order_release);
  }

  if (negative_cache_) negative_cache_->erase(full_path);

  if (!inherited_access_acl.empty() && is_cloud_drive_mode()) {
    child_inode->ensure_posix_ext();
    child_inode->set_mode(Attribute::build_mode(type, mode & kPermMask));
    if (stbuf) stbuf->st_mode = child_inode->get_mode();
    // P64 (G63-P0-20) / G71-P0-15: Persist inherited ACL immediately whenever
    // the remote object already exists (directories with trailing `/`, mknod,
    // OR immediate_file_created for O_CREAT|O_RDONLY / O_CREAT|O_EXCL).
    if (type == InodeType::kDir || fh == nullptr || immediate_file_created) {
      const std::string acl_path =
          (type == InodeType::kDir) ? add_backslash(full_path) : full_path;
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(
          this, set_xattr, acl_path, "system.posix_acl_access",
          inherited_access_acl.data(), inherited_access_acl.size(), 0);
      if (!inherited_default_acl.empty()) {
        (void)PERFORM_BACKGROUND_OBJ_REQUEST(
            this, set_xattr, acl_path, "system.posix_acl_default",
            inherited_default_acl.data(), inherited_default_acl.size(), 0);
      }
    } else if (type == InodeType::kFile) {
      static_cast<FileInode *>(child_inode)->pending_access_acl =
          inherited_access_acl;
    }
    const uint64_t xttl_ms =
        std::max<uint64_t>(options_.attr_timeout, 5ULL) * 1000ULL;
    sub_->xattr_cache_.put_value(child_inode->nodeid,
                           child_inode->current_object_epoch(),
                           "system.posix_acl_access", inherited_access_acl,
                           xttl_ms);
    if (!inherited_default_acl.empty()) {
      sub_->xattr_cache_.put_value(child_inode->nodeid,
                             child_inode->current_object_epoch(),
                             "system.posix_acl_default", inherited_default_acl,
                             xttl_ms);
    }
  }

  if (options_.hdfs_set_owner_on_create && is_hdfs_mode()) {
    int r2 =
        PERFORM_BACKGROUND_OBJ_REQUEST(this, set_owner, full_path, uid, gid,
                                       IObjStore::kSetUid | IObjStore::kSetGid);
    if (r2 < 0) {
      LOG_WARN("set_owner on create failed, path: `, uid: `, gid: `, r: `",
               full_path, uid, gid, r2);
    }
  }

  return 0;
}

int OssFs::get_one_list_results(std::string_view full_path,
                                std::vector<ObjDirent> &results,
                                std::string &marker) {
  results.clear();
  // G71-P1-09: Isolate native OSS/HDFS directory listings via
  // DirectoryRenamePool::ScopedReaddirSlot (CloudDrive S3 acquires its own
  // slot inside S3Api::list_children to avoid nested slot self-deadlock).
  clouddrive::DirectoryRenamePool::ScopedReaddirSlot rd_slot(
      is_cloud_drive_mode() ? nullptr
                            : &clouddrive::DirectoryRenamePool::global());
  return PERFORM_BACKGROUND_OBJ_REQUEST(this, list_dir, full_path, results,
                                        &marker);
}

// Mint a new inode if it doesn't exist based on the given results.
// Not increment lookup_cnt.
void OssFs::construct_inodes_if_needed(DirInode *parent_inode,
                                       OssDirHandle *dh) {
  // P45-8: If the directory mutated since this LIST snapshot was captured,
  // mark attributes invalid and do not install stale LIST attributes or
  // resurrect ghost inodes (readdir_fill_plus degrades entries to name-only).
  const uint64_t cur_dir_ep =
      parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
  if (dh->snapshot_mutation_epoch() != 0 &&
      dh->snapshot_mutation_epoch() != cur_dir_ep) {
    dh->set_attributes_valid(false);
  }
  const bool allow_list_attr_update = dh->attributes_valid();
  if (!allow_list_attr_update) {
    return;
  }

  std::vector<ObjDirent> ents;
  dh->get_cur_list_res(ents);
  for (size_t i = dh->get_list_pos(); i < ents.size(); i++) {
    const auto &oss_ent = ents[i];

    uint64_t allocated_nodeid = 0;
    struct stat st;
    memset(&st, 0, sizeof(st));
    InodeType inode_type = Inode::dirent_type_to_inode_type(oss_ent.type());
    st.st_mode = Attribute::get_default_full_mode(inode_type);
    st.st_size = oss_ent.size();
    st.st_mtim = oss_ent.mtime();
    st.st_atim = oss_ent.atime();

    Inode *child_inode = parent_inode->find_child_node(oss_ent.name());
    // Update the attr of the existing non-stale children.
    if (child_inode != nullptr) {
      std::unique_lock<std::shared_mutex> cl(child_inode->inode_lock);
      if (child_inode->type != inode_type) {
        // P52 (P1-11): FNS dir-over-file shadowing invariant — in flat S3/OSS
        // namespaces where both `foo` and `foo/` coexist, NEVER let a file
        // entry replace or mark stale an existing live directory!
        if (!is_hdfs_mode() && child_inode->is_dir() &&
            inode_type == InodeType::kFile && !child_inode->is_stale) {
          if (dh->insert_pending_fill_nodeids(child_inode->nodeid)) {
            increment_inode_lookupcnt(child_inode, parent_inode->nodeid,
                                      oss_ent.name());
          }
          continue;
        }
        LOG_ERROR("inode type changed for `:` from ` to `",
                  parent_inode->nodeid, oss_ent.name(),
                  Inode::inode_type_to_string(child_inode->type),
                  Inode::inode_type_to_string(inode_type));
        mark_inode_stale_if_needed(child_inode, false /*non recursively*/);
      }

      if (!(child_inode->is_stale)) {
        // P24 (P1-2): Never let stale listing entries (e.g., 0-byte hardlink
        // pointer aliases or pre-flush dirty files) clobber authoritative live
        // file attributes during readdirplus.
        bool suppress_list_attr = false;
        if (child_inode->is_file()) {
          const auto *fi = static_cast<const FileInode *>(child_inode);
          const bool write_pt =
              (write_mode() == WriteMode::Random && fi->rw_ctx != nullptr &&
               fi->rw_ctx->write_passthrough_active);
          if (fi->is_dirty || fi->pending_create || write_pt ||
              (st.st_size == 0 && fi->attr.size > 0 &&
               !fi->hardlink_aliases.empty())) {
            suppress_list_attr = true;
          }
        } else if (child_inode->is_symlink() && st.st_size == 0 &&
                   child_inode->attr.size > 0 &&
                   !child_inode->hardlink_aliases.empty()) {
          suppress_list_attr = true;
        }
        if (!suppress_list_attr) {
          // Only HDFS listings populate authoritative POSIX mode/uid/gid on
          // every ObjDirent (including legitimate 0000). OSS and CloudDrive
          // listings default ObjDirent::mode/uid/gid to 0 when the backend
          // does not carry per-entry POSIX metadata, so preserve the inode's
          // current mode/uid/gid instead of clobbering permissions to 0000.
          if (is_hdfs_mode()) {
            st.st_mode = (child_inode->get_mode() & ~kPermMask) |
                         (oss_ent.mode() & kPermMask);
            st.st_uid = oss_ent.uid();
            st.st_gid = oss_ent.gid();
          } else {
            const mode_t ent_perm = oss_ent.mode() & kPermMask;
            if (is_cloud_drive_mode() && ent_perm != 0 &&
                (ent_perm & 0222) == 0) {
              st.st_mode = (child_inode->get_mode() & ~kPermMask) | ent_perm;
            } else {
              st.st_mode = child_inode->get_mode();
            }
            st.st_uid = child_inode->get_uid();
            st.st_gid = child_inode->get_gid();
          }
          // P37-7: Preserve special-file rdev (41ca423 left st.st_rdev=0 which
          // wiped char/block device rdev on READDIRPLUS!).
          st.st_rdev = child_inode->get_rdev();
          // P37-10 + P45-8: NEVER overwrite attributes of ANY open inode from a
          // LIST snapshot (covers both appended AND truncated open files), and
          // gate closed-child updates via VersionedAttrCacheCoordinator using
          // the per-child AttrFetchToken captured BEFORE the remote LIST so
          // stale LIST snapshots cannot roll back closed recently-mutated files.
          if (child_inode->open_ref_cnt == 0) {
            AttrFetchToken child_tok;
            if (dh->has_captured_child_tokens()) {
              if (dh->lookup_child_attr_token(child_inode->nodeid,
                                              &child_tok)) {
                (void)VersionedAttrCacheCoordinator::global().try_commit(
                    *child_inode, child_tok, [&]() {
                      try_update_inode_attr_from_list(child_inode, &st,
                                                      oss_ent.etag());
                    });
              }
            } else {
              try_update_inode_attr_from_list(child_inode, &st, oss_ent.etag());
            }
          }
        }
        // Add an extra lookup_cnt to prevent this child_inode from being
        // forgot. Make sure inodes with extra lookup_cnt are all in the
        // pending_fill_nodeids_. Make sure one child_inode's lookup are not
        // incremented extraly twice.
        if (dh->insert_pending_fill_nodeids(child_inode->nodeid)) {
          // There are both a file and a non-empty dir in the bucket, and the
          // dir's inode is constructed first. When the file's inode is to be
          // constructed, the dir's inode will not be marked stale since it's
          // non-empty. In this case, this child_inode may be inserted twice,
          // and we need to avoid its lookup_cnt from being incremented twice.
          increment_inode_lookupcnt(child_inode, parent_inode->nodeid,
                                    oss_ent.name());
        }

        continue;
      }

      std::lock_guard<std::mutex> l(inodes_map_lck_);
      parent_inode->erase_child_node(child_inode->name, child_inode->nodeid);
    } else {
      struct stat stbuf;
      memset(&stbuf, 0, sizeof(stbuf));
      if (lookup_from_staged_cache_if_enabled(parent_inode->nodeid,
                                              oss_ent.name(), &stbuf)) {
        // Reuse nodeid.
        bool is_type_changed = S_ISDIR(stbuf.st_mode) ^ S_ISDIR(st.st_mode);
        if (!is_type_changed) {
          allocated_nodeid = stbuf.st_ino;
        }
      }
    }

    if (inode_type == InodeType::kDir &&
        get_backend_type() == IObjStore::StorageBackend::kOSS) {
      // OSS SDK returns epoch 0 for dir mtime. Use current time instead.
      struct timespec now;
      clock_gettime(CLOCK_REALTIME, &now);
      st.st_mtim = now;
    }

    if (allocated_nodeid == 0) {
      allocated_nodeid = allocate_nodeid();
    }

    // P26 (P0-9) + P27 (P1-10) + P49 (P0-A02): Enforce NodeTableBudget hard cap
    // non-blockingly under `parent_inode->inode_lock` so readdirplus NEVER
    // deadlocks FORGET eviction and cleanly degrades to name-only entries.
    NodeBudgetReservation rd_budget_res;
    if (!reserve_inode_budget(NodeAdmissionClass::kReaddir,
                              oss_ent.name().size(), &rd_budget_res, nullptr,
                              nullptr, /*allow_wait=*/false)) {
      continue;
    }
    Inode *new_child_node = nullptr;
    try {
      new_child_node = create_new_inode(
          allocated_nodeid, oss_ent.name(), st.st_size, st.st_mtim, st.st_atim,
          inode_type, false, parent_inode->nodeid, parent_inode, oss_ent.etag(),
          oss_ent.mode(), oss_ent.uid(), oss_ent.gid());
    } catch (const std::bad_alloc &) {
      NodeTableBudget::global().cancel_pending(&rd_budget_res);
      continue;
    }
    if (!new_child_node) {
      NodeTableBudget::global().cancel_pending(&rd_budget_res);
      continue;
    }
    new_child_node->fill_statbuf(&st);
    {
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      add_new_inode_to_global_map(new_child_node, &rd_budget_res);
      parent_inode->add_child_node_directly(new_child_node);
    }

    // Add an extra lookup_cnt to prevent this child_inode from being forgot.
    // Inodes with an extra lookup_cnt are all in the pending_fill_nodeids_.
    // One child_inode's lookup_cnt are not incremented twice.
    if (dh->insert_pending_fill_nodeids(new_child_node->nodeid)) {
      increment_inode_lookupcnt(new_child_node, parent_inode->nodeid,
                                oss_ent.name());
    }
  }
  // Re-anchor snapshot_mutation_epoch_ after inserting newly discovered
  // children (add_child_node_directly increments name_mutation_epoch under the
  // held parent_inode->inode_lock) so our own construction doesn't self-stale.
  if (allow_list_attr_update) {
    dh->record_snapshot_mutation_epoch(
        parent_inode->name_mutation_epoch.load(std::memory_order_acquire));
  }
}

// Only increment the lookupcnt if this inode exists and is not stale.
int OssFs::remember_inode_if_needed_with_fill(
    DirInode *parent_inode, const char *name, off_t offset, OssDirHandle *odh,
    int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                  const struct stat *stbuf, off_t off),
    void *filler_ctx) {
  int r = 0;
  std::string_view name_view{name};
  Inode *child_inode = parent_inode->find_child_node(name_view);

  if (child_inode != nullptr) {
    std::unique_lock<std::shared_mutex> cl(child_inode->inode_lock);
    if (!(child_inode->is_stale)) {
      struct stat stbuf;
      memset(&stbuf, 0, sizeof(struct stat));
      child_inode->fill_statbuf(&stbuf);
      if (child_inode->is_file() && write_mode() == WriteMode::Random) {
        const auto *fi = static_cast<const FileInode *>(child_inode);
        if (fi->rw_ctx != nullptr && fi->rw_ctx->write_passthrough_active &&
            fi->rw_ctx->staging_fd >= 0) {
          struct stat bst {};
          if (::fstat(fi->rw_ctx->staging_fd, &bst) == 0) {
            stbuf.st_size = bst.st_size;
            stbuf.st_blocks = bst.st_blocks;
            stbuf.st_mtim = bst.st_mtim;
          }
        }
      }
      r = filler(filler_ctx, child_inode->nodeid, name, &stbuf, offset);
      if (r == 0) {
        if (!odh->erase_pending_fill_nodeids(child_inode->nodeid)) {
          // Normally, the lookup_cnt of the inode's in pending_fill_nodeids_
          // have been incremented before. But if there are both a file and a
          // dir on the cloud with the same name, this entry will be filled
          // twice. And for the second filling time, this inode is already not
          // in the pending_fill_nodeids_, so we should increment its lookup_cnt
          // to keep it consistent with the kernel lookup_cnt.
          increment_inode_lookupcnt(child_inode, parent_inode->nodeid,
                                    name_view);
        }
      }
      return r;
    }  // if child_inode is not stale
  }    // if child inode is not null

  // child inode became stale or was destroyed during readdir
  LOG_INFO("parent `, child name ` is stale, can't be filled, skip it",
           parent_inode->nodeid, name_view);
  return -ESTALE;
}

// with parent's rlock held
int OssFs::get_dirty_children(DirInode *parent_inode,
                              std::string_view full_path,
                              std::map<estring, ObjDirent> &dirty_children_) {
  dirty_children_.clear();
  parent_inode->children.for_each([&](Inode *child) {
    std::shared_lock<std::shared_mutex> cl(child->inode_lock);
    if (child->is_stale || !child->is_file()) {
      return;
    }
    const auto *fi = static_cast<const FileInode *>(child);
    // G71-P0-08: Include pending_create and Random-mode write-passthrough
    // children so un-flushed creates / passthrough writes stay visible in
    // readdir/readdirplus alongside dirty staged files.
    const bool write_pt =
        (write_mode() == WriteMode::Random && fi->rw_ctx != nullptr &&
         fi->rw_ctx->write_passthrough_active);
    if (!fi->is_dirty && !fi->pending_create && !write_pt) {
      return;
    }

    // For readdirplus, these attributes are not used actually. Attributes are
    // obtained from the Inodes when being filled.
    dirty_children_.emplace(
        child->name, ObjDirent(child->name, child->attr.size, child->attr.mtime,
                               DT_REG, get_inode_etag(child)));
  });

  return 0;
}

// with parent's wlock held
int OssFs::refresh_dir_plus(DirInode *parent_inode, OssDirHandle *odh) {
  int r = 0;
  // We save current dirty children to a temporary set, in case a
  // currently dirty child becomes clean and is in the list result (filled
  // twice)
  std::map<estring, ObjDirent> dirty_children;
  if ((r = get_dirty_children(parent_inode, odh->get_full_path(),
                              dirty_children)) != 0) {
    return r;
  }

  // Inodes are constructed right after next() and refresh_dir() (ListObj sent)
  // rather than constructed after being filled. Consider this case:
  // 1. We get 100 entries (already exist locally) by ListObj.
  // 2. Current readdir() only succeeds to fill 25 entries.
  // 3. Unlink one of the rest 75 files.
  // 4. The following readdir() comes, and tries to fill and construct inodes
  // for the
  //    rest 75 files, causing a new inode created for the file unlinked in
  //    step 3.
  const uint64_t snap_ep =
      parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
  odh->capture_child_attr_tokens(parent_inode);
  if ((r = odh->refresh_dir(dirty_children)) != 0) {
    return r;
  }
  odh->record_snapshot_mutation_epoch(snap_ep);
  odh->set_attributes_valid(
      parent_inode->name_mutation_epoch.load(std::memory_order_acquire) ==
      snap_ep);

  FAULT_INJECTION(FI_Readdir_Delay_Before_Construct, []() {
    std::this_thread::sleep_for(std::chrono::milliseconds(3000));
  });

  // refresh_dir will trigger listobj
  construct_inodes_if_needed(parent_inode, odh);

  FAULT_INJECTION(FI_Readdir_Delay_After_Construct_Inodes, []() {
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  });

  return 0;
}

// parent's rlock inside
int OssFs::refresh_dir(DirInode *parent_inode, OssDirHandle *odh) {
  int r = 0;
  // We save current dirty children to a temporary set, in case a
  // currently dirty child becomes clean and is in the list result (filled
  // twice)
  std::map<estring, ObjDirent> dirty_children;
  if ((r = get_dirty_children(parent_inode, odh->get_full_path(),
                              dirty_children)) != 0) {
    return r;
  }

  return odh->refresh_dir(dirty_children);
}

// Refresh the dir handle and move to the target offset step by step.
int OssFs::seek_dir_plus(DirInode *parent_inode, OssDirHandle *odh,
                         off_t target_offset, int (*is_interrupted)(void *ctx),
                         void *interrupted_ctx, bool stateless) {
  if (target_offset == 0) {
    return refresh_dir_plus(parent_inode, odh);
  }

  int r = 0;
  bool is_offset_tuned = false;
  if (!stateless && !odh->out_of_order(target_offset, &is_offset_tuned)) {
    if (is_offset_tuned) {
      // P41-10: Listing-freshness guard — if the directory mutated after this
      // snapshot was taken, refresh instead of constructing ghost inodes from
      // stale buffered entries!
      const uint64_t cur_ep =
          parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
      if (odh->snapshot_mutation_epoch() != 0 &&
          odh->snapshot_mutation_epoch() != cur_ep) {
        r = refresh_dir_plus(parent_inode, odh);
        if (r < 0) return r;
        auto ent = odh->get();
        while (ent && odh->telldir() < target_offset) {
          if (is_interrupted && is_interrupted(interrupted_ctx)) return -EINTR;
          const bool fetching_page = odh->will_next_fetch_remote_page();
          uint64_t next_snap_ep = 0;
          if (fetching_page) {
            next_snap_ep = parent_inode->name_mutation_epoch.load(
                std::memory_order_acquire);
            odh->capture_child_attr_tokens(parent_inode);
          }
          bool need_construct = false;
          r = odh->next(&need_construct);
          if (r < 0) return r;
          if (need_construct) {
            if (fetching_page) {
              odh->record_snapshot_mutation_epoch(next_snap_ep);
              odh->set_attributes_valid(
                  parent_inode->name_mutation_epoch.load(
                      std::memory_order_acquire) == next_snap_ep);
            }
            construct_inodes_if_needed(parent_inode, odh);
          }
          odh->increment_fill_cnt();
          ent = odh->get();
        }
        return 0;
      }
      construct_inodes_if_needed(parent_inode, odh);
    }

    return r;
  }

  if (!stateless) {
    // clang-format off
    LOG_WARN(
        "readdir out of order! dir nodeid: `, dir path: `, current offset: `, offset in handle: `",
        parent_inode->nodeid, odh->get_full_path(), target_offset,
        odh->telldir());
    // clang-format on
  }

  r = refresh_dir_plus(parent_inode, odh);
  if (r < 0) return r;

  auto ent = odh->get();
  while (ent) {
    if (is_interrupted && is_interrupted(interrupted_ctx)) {
      LOG_WARN("readdir interrupted! path: `, current offset: `",
               odh->get_full_path(), odh->telldir() + 2);
      return -EINTR;
    }

    odh->increment_fill_cnt();
    const bool fetching_page = odh->will_next_fetch_remote_page();
    uint64_t next_snap_ep = 0;
    if (fetching_page) {
      next_snap_ep =
          parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
      odh->capture_child_attr_tokens(parent_inode);
    }
    bool need_construct_inodes = false;
    r = odh->next(&need_construct_inodes);
    if (r < 0) {
      return r;
    } else if (r == 0) {  // reaches the end
      return (stateless && odh->telldir() <= target_offset) ? 0 : -EINVAL;
    }

    if (need_construct_inodes) {
      if (fetching_page) {
        odh->record_snapshot_mutation_epoch(next_snap_ep);
        odh->set_attributes_valid(
            parent_inode->name_mutation_epoch.load(std::memory_order_acquire) ==
            next_snap_ep);
      }
      construct_inodes_if_needed(parent_inode, odh);
    }

    if (odh->telldir() == target_offset) {
      return 0;
    }

    ent = odh->get();
  }

  return (stateless && odh->telldir() <= target_offset) ? 0 : -EINVAL;
}

// Refresh the dir handle and move to the target offset step by step.
int OssFs::seek_dir(DirInode *parent_inode, OssDirHandle *odh,
                    off_t target_offset, int (*is_interrupted)(void *ctx),
                    void *interrupted_ctx, bool stateless) {
  if (target_offset == 0) {
    return refresh_dir(parent_inode, odh);
  }

  if (!stateless && !odh->out_of_order(target_offset)) {
    return 0;
  }

  if (!stateless) {
    // clang-format off
    LOG_WARN(
        "readdir out of order! dir nodeid: `, dir path: `, current offset: `, offset in handle: `",
        parent_inode->nodeid, odh->get_full_path(), target_offset,
        odh->telldir());
    // clang-format on
  }

  int r = refresh_dir(parent_inode, odh);
  if (r < 0) return r;

  auto ent = odh->get();
  while (ent) {
    if (is_interrupted && is_interrupted(interrupted_ctx)) {
      LOG_WARN("readdir interrupted! path: `, current offset: `",
               odh->get_full_path(), odh->telldir() + 2);
      return -EINTR;
    }

    odh->increment_fill_cnt();
    r = odh->next();
    if (r < 0) {
      return r;
    } else if (r == 0) {  // reaches the end
      return (stateless && odh->telldir() <= target_offset) ? 0 : -EINVAL;
    }

    if (odh->telldir() == target_offset) {
      return 0;
    }

    ent = odh->get();
  }

  return (stateless && odh->telldir() <= target_offset) ? 0 : -EINVAL;
}

// with parent's wlock held outdise
int OssFs::readdir_fill_plus(DirInode *parent_inode, OssDirHandle *odh,
                             int (*filler)(void *ctx, uint64_t nodeid,
                                           const char *name,
                                           const struct stat *stbuf, off_t off),
                             void *filler_ctx,
                             std::unordered_set<std::string> *filled_names) {
  if (odh->cursor_persist_failed()) return odh->cursor_persist_error();
  int r = 0;
  // P45-8: Check snapshot_mutation_epoch against parent_inode's live
  // name_mutation_epoch on normal forward pagination too, downgrading entries
  // from a stale LIST snapshot to name-only (nodeid = 0, st_ino = TEMP_NODEID).
  const uint64_t cur_dir_ep =
      parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
  if (odh->snapshot_mutation_epoch() != 0 &&
      odh->snapshot_mutation_epoch() != cur_dir_ep) {
    odh->set_attributes_valid(false);
  }
  auto dent = odh->get();
  while (dent) {
    if (!odh->attributes_valid()) {
      r = -ESTALE;
    } else {
      // Offset means the next one to fill, so +1 below is required!
      // +3 here includes . and ..
      r = remember_inode_if_needed_with_fill(parent_inode, dent->name_cstr(),
                                             odh->telldir() + 3, odh, filler,
                                             filler_ctx);
    }
    if (r == 0) {
      // Filling succeeded.
      if (filled_names) filled_names->emplace(dent->name());
      odh->observe_nlink_entry(dent->name(), dent->type());
      odh->increment_fill_cnt();
    } else if (r == -ESTALE) {
      // P37-10 (TosFuse tos-readdir-visibility.md): Under NodeTableBudget
      // exhaustion, stale directory snapshot, or transient stale child,
      // degrade cleanly to a name-only READDIRPLUS entry (`nodeid = 0`,
      // 0 entry/attr TTL) rather than silently dropping the file from `ls`!
      struct stat name_only_st {};
      // P41-10 (ByteFuse kUnknownInode): Never leave dirent d_ino == 0 on
      // name-only READDIRPLUS fallback or libc readdir() silently skips the
      // entry as deleted; keep wire entry_out.nodeid = 0 while stamping
      // TEMP_NODEID onto dirent.ino.
      name_only_st.st_ino = TEMP_NODEID;
      name_only_st.st_mode = Attribute::get_default_full_mode(
          Inode::dirent_type_to_inode_type(dent->type()));
      name_only_st.st_size = dent->size();
      name_only_st.st_mtim = dent->mtime();
      int nr = filler(filler_ctx, /*nodeid=*/0, dent->name_cstr(),
                      &name_only_st, odh->telldir() + 3);
      if (nr == 0) {
        if (filled_names) filled_names->emplace(dent->name());
        odh->observe_nlink_entry(dent->name(), dent->type());
        odh->increment_fill_cnt();
      } else {
        return nr;
      }
    } else {
      return r;
    }

    const bool fetching_page = odh->will_next_fetch_remote_page();
    uint64_t next_snap_ep = 0;
    if (fetching_page) {
      next_snap_ep =
          parent_inode->name_mutation_epoch.load(std::memory_order_acquire);
      odh->capture_child_attr_tokens(parent_inode);
    }
    bool need_construct_inodes = false;
    if ((r = odh->next(&need_construct_inodes)) != 1) {
      break;
    }

    if (need_construct_inodes) {
      if (fetching_page) {
        odh->record_snapshot_mutation_epoch(next_snap_ep);
        odh->set_attributes_valid(
            parent_inode->name_mutation_epoch.load(std::memory_order_acquire) ==
            next_snap_ep);
      }
      construct_inodes_if_needed(parent_inode, odh);

      FAULT_INJECTION(FI_Readdir_Delay_After_Construct_Inodes, []() {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
      });
    }

    dent = odh->get();
  }

  return r;
}

int OssFs::readdir_fill(DirInode *parent_inode, OssDirHandle *odh,
                        int (*filler)(void *ctx, uint64_t nodeid,
                                      const char *name,
                                      const struct stat *stbuf, off_t off),
                        void *filler_ctx) {
  if (odh->cursor_persist_failed()) return odh->cursor_persist_error();
  int r = 0;
  auto dent = odh->get();
  while (dent) {
    // Offset means the next one to fill, so +1 below is required!
    // +3 here includes . and ..
    struct stat st;
    memset(&st, 0, sizeof(st));
    st.st_mode = Attribute::get_default_full_mode(
        Inode::dirent_type_to_inode_type(dent->type()));
    st.st_size = dent->size();
    st.st_mtim = dent->mtime();
    st.st_ino = TEMP_NODEID;
    r = filler(filler_ctx, TEMP_NODEID, dent->name_cstr(), &st,
               odh->telldir() + 3);

    if (r == 0) {
      odh->observe_name_cache_entry(dent->name());
      odh->observe_nlink_entry(dent->name(), dent->type());
      odh->increment_fill_cnt();
    } else {
      return r;
    }

    if ((r = odh->next()) != 1) {
      break;
    }

    dent = odh->get();
  }
  return r;
}

void OssFs::try_update_inode_attr_from_list(Inode *inode, struct stat *stbuf,
                                            const CompactEtag &remote_etag) {
  assert(inode);
  assert(stbuf);

  if (!inode->is_dir() && static_cast<FileInode *>(inode)->is_dirty) {
    return;
  }

  apply_remote_stat(inode, stbuf, remote_etag);
}

// [WARNING] MUST NOT be inside any lock.
int OssFs::try_invalidate_inode(uint64_t nodeid, uint64_t nlookup,
                                bool recursive) {
  if (nodeid == kMountPointNodeId) {
    return 0;
  }

  Inode *inode = nullptr;
  {
    auto ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeNone);
    inode = ref.inode;
  }
  if (!inode) return -ESTALE;

  uint64_t parent_nodeid;
  {
    if (nlookup != 0) {
      std::unique_lock<std::shared_mutex> cl(inode->inode_lock);
      inode->decrement_lookupcnt(nlookup);
  if (inode->lookup_cnt > 0) {
    persist_mmap_inode_refs(inode);
  }
      if (inode->lookup_cnt > 0) {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        inode->ref_ctr--;
        return 0;
      }
      parent_nodeid = inode->parent_nodeid;
    } else {
      std::shared_lock<std::shared_mutex> cl(inode->inode_lock);
      if (inode->lookup_cnt > 0) {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        inode->ref_ctr--;
        return 0;
      }
      parent_nodeid = inode->parent_nodeid;
    }
  }

  // During the lock-released period,
  // 1. both the parent and the inode could become stale;
  // 2. the parent inode could be destroyed;
  // 3. a concurrent cross-directory rename could move `inode` to a different
  //    parent directory (re-verify inode->parent_nodeid after re-locking).
  // P37-8: Defer OverwriteRetentionTable & promoted_hidden_path cleanup until
  // `inode->can_be_invalidated()` is confirmed true under locks below so an
  // in-flight open(O_RDONLY) holding an InodeRef never loses its backing key!
  for (;;) {
    Inode *parent_inode = nullptr;
    {
      auto ref = get_inode_ref(parent_nodeid, InodeRefPathType::kPathTypeNone);
      parent_inode = ref.inode;
    }
    // CASE 1: parent is destroyed, no need to dissolve parent-child
    // relationship. This inode was stale when creating a file with the same
    // name, so it has no relationship with its original parent, and its
    // original parent inode might be destroyed.
    if (!parent_inode) {
      bool need_delete_inode = false;
      std::unique_lock<std::shared_mutex> cl(inode->inode_lock);
      if (!inode->is_stale && inode->parent_nodeid != parent_nodeid) {
        // Moved to a different parent during the lock-release window; retry
        // with the current parent so we unlink from its intrusive child list.
        parent_nodeid = inode->parent_nodeid;
        continue;
      }
      {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        inode->ref_ctr--;  // restore the ref incremented above
        if (inode->can_be_invalidated()) {
          // P26 (P0-1) / G71-P0-09: Unbind all secondary hardlink alias entries
          // (files and symlinks) from their parent DirInode::alias_children
          // BEFORE deleting `inode` so no dangling Inode* remains in any dir!
          if (inode->is_file() || inode->is_symlink()) {
            for (const auto &al : inode->hardlink_aliases) {
              auto pit = global_inodes_map_.find(al.first);
              if (pit != global_inodes_map_.end() && pit->second &&
                  pit->second->is_dir()) {
                auto *ad = static_cast<DirInode *>(pit->second);
                ad->erase_alias_child(al.second, inode);
              }
            }
            inode->hardlink_aliases.clear();
          }
          // wait tree lock here?
          remove_inode_from_global_map(inode->nodeid);
          need_delete_inode = true;
        }
      }

      cl.unlock();
      // [WARNING] DO NOT delete inode inside inode->lock
      if (need_delete_inode) {
        {
          RetainedReadEntry retained_ev;
          if (sub_->overwrite_retention_.take(inode->nodeid, &retained_ev)) {
            sub_->hidden_delete_queue_.enqueue(std::move(retained_ev.hidden_key));
          }
          if (inode->is_file()) {
            std::string hp =
                static_cast<FileInode *>(inode)->take_promoted_hidden_path();
            if (!hp.empty()) sub_->hidden_delete_queue_.enqueue(std::move(hp));
          }
        }
        if (mmap_node_table_) {
          (void)mmap_node_table_->remove_node(inode->nodeid);
        }
        if (inode->is_dir()) {
          evict_stateless_dir_handle(inode->nodeid);
        } else {
          notify_passthrough_invalidate(inode->nodeid);
        }
        delete inode;
      }
      return 0;
    }

    std::unique_lock<std::shared_mutex> pl(parent_inode->inode_lock);
    std::unique_lock<std::shared_mutex> cl(inode->inode_lock);
    if (!inode->is_stale && inode->parent_nodeid != parent_nodeid) {
      // Concurrent cross-dir rename reparented `inode` while locks were
      // dropped; release old parent ref and retry with the new parent.
      uint64_t old_pid = parent_inode->nodeid;
      bool inv_old_parent = false;
      {
        std::lock_guard<std::mutex> l(inodes_map_lck_);
        parent_inode->ref_ctr--;
        inv_old_parent = (parent_inode->ref_ctr == 0);
      }
      parent_nodeid = inode->parent_nodeid;
      cl.unlock();
      pl.unlock();
      if (inv_old_parent && old_pid != nodeid) {
        try_invalidate_inode(old_pid, 0, true);
      }
      continue;
    }
    // CASE 2: parent exists (no matter the parent and the inode are stale or
    // not)
    bool need_delete_inode = false;
    {
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      inode->ref_ctr--;  // restore the ref incremented above
      if (inode->can_be_invalidated()) {
        // P26 (P0-1) / G71-P0-09: Unbind all secondary hardlink aliases
        // (files and symlinks) before delete.
        if (inode->is_file() || inode->is_symlink()) {
          for (const auto &al : inode->hardlink_aliases) {
            auto pit = global_inodes_map_.find(al.first);
            if (pit != global_inodes_map_.end() && pit->second &&
                pit->second->is_dir()) {
              auto *ad = static_cast<DirInode *>(pit->second);
              ad->erase_alias_child(al.second, inode);
            }
          }
          inode->hardlink_aliases.clear();
        }
        remove_inode_from_global_map(inode->nodeid);

        // Once parent_nodeid is specified, parent_inode->is_dir becomes invariant
        RELEASE_ASSERT_WITH_MSG(parent_inode->is_dir(),
                                "try_invalidate_inode: parent ` should be a dir",
                                parent_inode->nodeid);
        // The nodeid below is necessary: in case this inode was stale, and a new
        // file with the same name was created, and the parent_inode mis-erased
        // the new child.
        static_cast<DirInode *>(parent_inode)
            ->erase_child_node(inode->name,
                               inode->nodeid);  // no lock inside
        need_delete_inode = true;
      }
      parent_inode->ref_ctr--;
      if (parent_inode->ref_ctr != 0) recursive = false;
    }

    cl.unlock();
    parent_nodeid = parent_inode->nodeid;
    pl.unlock();
    // [WARNING] DO NOT delete inode inside inode->lock
    if (need_delete_inode) {
      {
        RetainedReadEntry retained_ev;
        if (sub_->overwrite_retention_.take(inode->nodeid, &retained_ev)) {
          sub_->hidden_delete_queue_.enqueue(std::move(retained_ev.hidden_key));
        }
        if (inode->is_file()) {
          std::string hp =
              static_cast<FileInode *>(inode)->take_promoted_hidden_path();
          if (!hp.empty()) sub_->hidden_delete_queue_.enqueue(std::move(hp));
        }
      }
      if (mmap_node_table_) {
        (void)mmap_node_table_->remove_node(inode->nodeid);
      }
      if (inode->is_dir()) {
        evict_stateless_dir_handle(inode->nodeid);
      } else {
        notify_passthrough_invalidate(inode->nodeid);
      }
      delete inode;

      if (recursive) {
        // P41-13: Iterative ancestor invalidation bounded to 64 levels per
        // slice to prevent Photon coroutine stack overflow on deep trees!
        uint64_t next_pid = parent_nodeid;
        for (int depth = 0; depth < 64 && next_pid != 0 &&
                            next_pid != static_cast<uint64_t>(kMountPointNodeId);
             ++depth) {
          Inode *anc = nullptr;
          {
            std::lock_guard<std::mutex> ml(inodes_map_lck_);
            auto ait = global_inodes_map_.find(next_pid);
            if (ait == global_inodes_map_.end() || !ait->second) break;
            anc = ait->second;
            anc->ref_ctr++;
          }
          uint64_t anc_parent_id = 0;
          {
            std::shared_lock<std::shared_mutex> al(anc->inode_lock);
            if (anc->lookup_cnt > 0) {
              std::lock_guard<std::mutex> ml(inodes_map_lck_);
              anc->ref_ctr--;
              break;
            }
            anc_parent_id = anc->parent_nodeid;
          }
          Inode *anc_parent = nullptr;
          {
            auto pref = get_inode_ref(anc_parent_id, InodeRefPathType::kPathTypeNone);
            anc_parent = pref.inode;
          }
          if (!anc_parent) {
            bool del_anc = false;
            {
              std::unique_lock<std::shared_mutex> al(anc->inode_lock);
              std::lock_guard<std::mutex> ml(inodes_map_lck_);
              anc->ref_ctr--;
              if (anc->can_be_invalidated()) {
                remove_inode_from_global_map(anc->nodeid);
                del_anc = true;
              }
            }
            if (del_anc) {
              if (mmap_node_table_) (void)mmap_node_table_->remove_node(anc->nodeid);
              if (anc->is_dir()) evict_stateless_dir_handle(anc->nodeid);
              delete anc;
            }
            break;
          }
          bool del_anc = false;
          bool cont_up = false;
          {
            std::unique_lock<std::shared_mutex> apl(anc_parent->inode_lock);
            std::unique_lock<std::shared_mutex> al(anc->inode_lock);
            if (!anc->is_stale && anc->parent_nodeid != anc_parent_id) {
              std::lock_guard<std::mutex> ml(inodes_map_lck_);
              anc->ref_ctr--;
              anc_parent->ref_ctr--;
              break;
            }
            std::lock_guard<std::mutex> ml(inodes_map_lck_);
            anc->ref_ctr--;
            if (anc->can_be_invalidated()) {
              remove_inode_from_global_map(anc->nodeid);
              if (anc_parent->is_dir()) {
                static_cast<DirInode *>(anc_parent)
                    ->erase_child_node(anc->name, anc->nodeid);
              }
              del_anc = true;
            }
            anc_parent->ref_ctr--;
            cont_up = (del_anc && anc_parent->ref_ctr == 0);
          }
          if (!del_anc) break;
          if (mmap_node_table_) (void)mmap_node_table_->remove_node(anc->nodeid);
          if (anc->is_dir()) evict_stateless_dir_handle(anc->nodeid);
          delete anc;
          if (!cont_up) break;
          next_pid = anc_parent_id;
        }
      }
    }

    return 0;
  }
}

Inode *OssFs::create_new_inode(uint64_t nodeid, std::string_view name,
                               uint64_t size, struct timespec mtime,
                               struct timespec atime, InodeType type,
                               bool is_dirty, uint64_t parent_nodeid,
                               Inode *parent_node,
                               const CompactEtag &remote_etag, mode_t perm,
                               uid_t uid, gid_t gid) {
  Inode *inode = nullptr;
  if (type == InodeType::kDir) {
    auto *dinode = new DirInode(nodeid, name, mtime, parent_nodeid, parent_node);
    dinode->name_cache.attach_budget(&dir_name_budget_);
    inode = dinode;
  } else {
    inode = new FileInode(nodeid, name, size, mtime, type, is_dirty,
                          parent_nodeid, parent_node, remote_etag);
  }
  if (inode == nullptr) {
    LOG_ERROR("fail to create a new inode.");
    return nullptr;
  }

  if (is_hdfs_mode()) {
    inode->ensure_posix_ext();
    mode_t eff_perm = options_.escape_permission
                          ? (type == InodeType::kDir ? 0777 : 0666)
                          : (perm & kPermMask);
    inode->set_mode(Attribute::build_mode(type, eff_perm));
    inode->set_uid(uid);
    inode->set_gid(gid);
    inode->set_atime(atime);
  } else if (options_.escape_permission) {
    inode->ensure_posix_ext();
    inode->set_mode(
        Attribute::build_mode(type, type == InodeType::kDir ? 0777 : 0666));
    inode->set_uid(Attribute::DEFAULT_UID);
    inode->set_gid(Attribute::DEFAULT_GID);
    inode->set_atime(atime.tv_sec != 0 ? atime : mtime);
  } else if (is_cloud_drive_mode() && (perm & kPermMask) != 0 &&
             (perm & 0222) == 0) {
    inode->ensure_posix_ext();
    inode->set_mode(Attribute::build_mode(type, perm & kPermMask));
    inode->set_uid(Attribute::DEFAULT_UID);
    inode->set_gid(Attribute::DEFAULT_GID);
    inode->set_atime(atime.tv_sec != 0 ? atime : mtime);
  }

  persist_mmap_inode(inode);
  return inode;
}

void OssFs::persist_mmap_inode(const Inode *inode, bool unlinked_override) {
  if (!mmap_node_table_ || !inode) return;
  MmapNodeTable::NodeRecord rec;
  rec.nodeid = inode->nodeid;
  rec.parent_nodeid = inode->parent_nodeid;
  rec.generation = inode->binding_epoch.load(std::memory_order_acquire);
  rec.size = inode->attr.size;
  rec.mtime_sec = static_cast<int64_t>(inode->attr.mtime.tv_sec);
  rec.mtime_nsec = static_cast<int32_t>(inode->attr.mtime.tv_nsec);
  rec.mode = static_cast<uint32_t>(inode->get_mode());
  rec.uid = static_cast<uint32_t>(inode->get_uid());
  rec.gid = static_cast<uint32_t>(inode->get_gid());
  rec.lookup_cnt = static_cast<uint32_t>(inode->lookup_cnt);
  rec.open_ref_cnt =
      static_cast<uint32_t>(inode->open_ref_cnt > 0 ? inode->open_ref_cnt : 0);
  rec.is_dir = inode->is_dir();
  rec.is_symlink = inode->is_symlink();
  rec.unlinked = unlinked_override || inode->is_hidden.load(std::memory_order_acquire);
  rec.name = inode->name;
  (void)mmap_node_table_->upsert_node(rec, /*sync_wal=*/false);
  // P47-1: NodeID high-water persistence is handled in batches by
  // PersistentNodeIdManager inside allocate_nodeid(), eliminating per-inode
  // synchronous msync(MS_SYNC) on GlobalMetaStore.
}

void OssFs::persist_mmap_inode_refs(const Inode *inode) {
  if (!mmap_node_table_ || !inode) return;
  (void)mmap_node_table_->update_ref_counts(
      inode->nodeid, static_cast<uint32_t>(inode->lookup_cnt),
      static_cast<uint32_t>(inode->open_ref_cnt > 0 ? inode->open_ref_cnt : 0),
      /*sync_wal=*/false);
}

void OssFs::persist_mmap_remove_inode(uint64_t nodeid) {
  if (!mmap_node_table_ || nodeid == 0) return;
  (void)mmap_node_table_->remove_node(nodeid, /*sync_wal=*/false);
}

int OssFs::forget_and_insert_to_staged_cache(uint64_t nodeid,
                                             uint64_t nlookup) {
  auto ref = get_inode_ref(
      nodeid, InodeRefPathType::kPathTypeNone);  // only inode reference here
  auto inode = ref.inode;
  if (!inode) return -ESTALE;

  std::unique_lock<std::shared_mutex> l(inode->inode_lock);
  // P49 (P0-A07): Never abort daemon via RELEASE_ASSERT on malformed/replayed
  // FORGET with nlookup > lookup_cnt; log warning and clamp safely to 0.
  if (inode->lookup_cnt < nlookup) {
    LOG_WARN("forget_and_insert_to_staged_cache: clamping nlookup ` > "
             "lookup_cnt ` for nodeid `",
             nlookup, inode->lookup_cnt, nodeid);
  }
  inode->decrement_lookupcnt(nlookup);
  if (inode->lookup_cnt > 0) {
    persist_mmap_inode_refs(inode);
  }

  auto restore_refctr = [&]() {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    inode->ref_ctr--;
  };

  if (inode->is_stale || !inode->is_attr_valid(options_.attr_timeout)) {
    restore_refctr();

    if (inode->lookup_cnt > 0) {
      return 0;
    }

    l.unlock();
    return try_invalidate_inode(nodeid, 0, true);
  }

  // We need to make sure that {remove from staged cache, increment lookupcnt}
  // (in lookup and readdirplus) and {if(lookup_cnt==0) insert_lru}
  // (in forget) are mutually exclusive, so hold inode's lock here.
  bool is_referenced = (inode->lookup_cnt > 0);
  const bool pinned_file =
      inode->is_file() &&
      (static_cast<FileInode *>(inode)->pending_create ||
       static_cast<FileInode *>(inode)->is_dirty ||
       inode->open_ref_cnt > 0);
  // P37-7: Never stage inodes carrying custom PosixExtAttr (mode/uid/gid/rdev)
  // or in CloudDrive POSIX mode so staged-cache eviction/re-lookup can never
  // wipe explicit 0000/custom modes or corrupt ownership to root:root (0:0)!
  const bool has_custom_posix =
      (inode->posix_ext != nullptr) || is_cloud_drive_mode();
  if (!is_referenced && !pinned_file && !has_custom_posix) {
    // Only unpinned inodes with lookup_cnt == 0 are inserted.
    staged_inodes_cache_->insert(
        inode->parent_nodeid, inode->name, inode->attr.size, inode->attr.mtime,
        get_inode_etag(inode), inode->nodeid, inode->type, inode->attr_time);
  }

  restore_refctr();
  l.unlock();

  if (is_referenced) return 0;

  return try_invalidate_inode(nodeid, 0, true);
}

// Should be called before anywhere inode->lookup_cnt++.
void OssFs::rm_from_staged_cache_if_needed(uint64_t parent,
                                           std::string_view name) {
  if (!enable_staged_cache()) return;

  uint64_t parent_nodeid = parent;
  staged_inodes_cache_->erase(parent_nodeid, name);
}

bool OssFs::lookup_from_staged_cache_if_enabled(uint64_t parent_nodeid,
                                                std::string_view name,
                                                struct stat *stbuf,
                                                CompactEtag *remote_etag,
                                                time_t *attr_time) {
  if (!enable_staged_cache()) return false;

  std::unique_ptr<StagedInodeCache::CacheEntry> entry;

  if (staged_inodes_cache_->find_and_erase(parent_nodeid, name, &entry)) {
    RELEASE_ASSERT(entry.get());
    if (stbuf) {
      stbuf->st_size = entry->size;
      stbuf->st_mtim = entry->mtime;
      stbuf->st_mode = Attribute::get_default_full_mode(entry->type);
      stbuf->st_uid = Attribute::DEFAULT_UID;
      stbuf->st_gid = Attribute::DEFAULT_GID;
      stbuf->st_ino = entry->nodeid;
    }

    if (attr_time) *attr_time = entry->attr_time;

    // The entry is consumed by find_and_erase, so the etag can be moved out
    // directly: no re-encoding to text and no re-parsing on a staged hit.
    if (remote_etag) *remote_etag = std::move(entry->etag);

    return true;
  }

  return false;
}

bool OssFs::exists_in_staged_cache(uint64_t parent_nodeid,
                                   std::string_view name) {
  if (!enable_staged_cache()) return false;

  return staged_inodes_cache_->exists(parent_nodeid, name);
}

int OssFs::init() {
  srand(time(nullptr));
  configure_write_buffer_hard_limit();

  // P49 (P0-A04 / W02): Fail-closed startup guard when the per-temp-dir
  // UnlinkIntentJournal contains quarantined or foreign-mount submitted intents.
  if (!options_.readonly && sub_->unlink_intent_journal_.is_open()) {
    std::string reject_reason;
    if (sub_->unlink_intent_journal_.should_reject_new_mount(
            sub_->hidden_ns_.mount_id(), &reject_reason)) {
      LOG_ERROR("Rejecting mount startup due to UnlinkIntentJournal guard: `",
                reject_reason);
      return -EBUSY;
    }
  }

  transmission_control_th_ =
      new std::thread(&OssFs::transmission_control, this);
  health_check_th_ = new std::thread(&OssFs::run_health_check, this);
  reverse_invalidate_th_ =
      new std::thread(&OssFs::run_reverse_invalidate, this);

  if (options_.enable_admin_server) {
    std::promise<bool> uds_server_running;
    uds_server_th_ = new std::thread(&OssFs::start_uds_server, this,
                                     std::ref(uds_server_running));
    if (!uds_server_running.get_future().get()) {
      LOG_ERROR("Failed to start uds server");
    }
  }

  if (!options_.ram_role.empty()) {
    creds_provider_ = new_ram_role_creds_provider(
        options_.ram_role, options_.credential_refresh_backoff);
  } else if (!options_.credential_process.empty()) {
    creds_provider_ = new_process_creds_provider(
        options_.credential_process, options_.credential_refresh_interval,
        options_.credential_refresh_backoff);
  } else if (!options_.oidc_irsa_token_file.empty()) {
    // P35-11: Wire native OIDC / Kubernetes IRSA / RRSA credentials provider
    // when projected web-identity token file is active.
    auto oidc_cfg = OidcIrsaCredentialsProvider::from_environment();
    oidc_cfg.token_file = options_.oidc_irsa_token_file;
    creds_provider_ = new_oidc_irsa_creds_provider(
        oidc_cfg, options_.credential_refresh_backoff);
  }

  int r = 0;
  {
    auto t0 = std::chrono::steady_clock::now();
    if (creds_provider_) {
      ScopedBlockAllSignal block_signals;
      creds_refresh_executor_ = new photon::Executor(
          OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION);
      r = creds_refresh_executor_->perform([&]() {
        auto [result, next] =
            do_refresh_creds(true, options_.skip_check_bucket);
        creds_refresh_timer_ =
            new photon::Timer(next, {this, &OssFs::refresh_creds}, true);
        return result;
      });
    } else if (!options_.skip_check_bucket) {
      r = PERFORM_BACKGROUND_OBJ_REQUEST(this, check_bucket);
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
    LOG_INFO("[MountTiming] bucket validation ` in ` us",
             options_.skip_check_bucket ? "skipped" : "completed", elapsed);
  }

  if (r < 0) {
    LOG_ERROR("fail to check bucket with error `", r);
    return r;
  }

  if (is_cloud_drive_mode() && !options_.readonly && options_.has_mp_umask) {
    // P21 (P1-6) + P60 (N-P1-11) + P64 (G63-P0-20): Distinguish an explicitly
    // persisted remote root POSIX mode from fill_stat_from_item()'s default
    // 0755 using stat_remote_for_open(..., &has_existing_mode), and sync the
    // persisted remote root mode back onto mp_inode_ so remount never reverts
    // a prior chmod(/)!
    struct stat root_st {};
    bool has_existing_mode = false;
    int sr = stat_remote_for_open("/", &root_st, nullptr, &has_existing_mode,
                                  nullptr);
    if (sr == 0 && has_existing_mode) {
      if (mp_inode_) {
        mp_inode_->ensure_posix_ext();
        mp_inode_->set_mode(S_IFDIR | (root_st.st_mode & 07777));
      }
    } else {
      mode_t mp_mode = S_IFDIR | (0777 & ~options_.mp_umask);
      (void)PERFORM_BACKGROUND_OBJ_REQUEST(this, set_permission, "/", mp_mode);
      if (mp_inode_) {
        mp_inode_->ensure_posix_ext();
        mp_inode_->set_mode(mp_mode);
      }
    }
  }
  if (is_cloud_drive_mode() && !options_.readonly) {
    int rr = PERFORM_BACKGROUND_OBJ_REQUEST(this, recover_pending_uploads);
    if (rr < 0) {
      LOG_WARN("cloud drive startup upload recovery returned `", rr);
    }
  }
  if (is_cloud_drive_mode()) {
    int sr = PERFORM_BACKGROUND_OBJ_REQUEST(this, sync_remote_changes, nullptr,
                                            true);
    if (sr < 0) {
      LOG_WARN("cloud drive startup change-feed sync returned `", sr);
    }
  }

  if (creds_provider_) {
    register_creds_refresh_handler();
  }

  if (is_hdfs_mode()) {
    init_hdfs_root_inode();
    Attribute::DEFAULT_BLKSIZE = 512;

    if (options_.max_inode_cache_count > 0 && options_.attr_timeout > 0) {
      LOG_WARN("Staged inode cache disabled in HDFS mode (TODO: PosixExtAttr)");
      return -EINVAL;
    }
  }

  return r;
}

void OssFs::init_hdfs_root_inode() {
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  mp_inode_->ensure_posix_ext();
  mp_inode_->set_mode(Attribute::build_mode(InodeType::kDir, 0755));
  mp_inode_->set_uid(kReservedUnresolvedUid);
  mp_inode_->set_gid(kReservedUnresolvedGid);
  mp_inode_->set_atime(now);
}

IFileHandleFuseLL *OssFs::create_file_handle(const std::string &path,
                                             FileInode *inode, int flags,
                                             mode_t mode) {
  // Dispatch to appropriate file handle based on storage backend type.
  switch (get_backend_type()) {
    case IObjStore::StorageBackend::kHDFS:
      return new HdfsFileHandle(this, path, inode, flags, mode);
    case IObjStore::StorageBackend::kOSS:
    default:
      return create_oss_file_handle(this, path, inode, flags);
  }
}

int OssFs::access(uint64_t nodeid, int mask, uid_t caller_uid,
                  gid_t caller_gid) {
  if (options_.escape_permission) {
    return 0;
  }
  // P68 (G63-P1-13): Enforce --readonly W_OK rejection on ALL backends (including
  // native OSS!) and pass caller_pid for supplementary group resolution.
  if (options_.readonly && (mask & W_OK)) {
    return -EROFS;
  }

  struct stat stbuf;
  int r = getattr(nodeid, &stbuf);
  if (r < 0) return r;
  if (mask == F_OK) return 0;

  const pid_t caller_pid = PosixLockManager::tls_caller_pid();
  resolve_unresolved_uid_gid(&stbuf, caller_uid, caller_gid);

  // P68 (G63-P1-13): Evaluate `system.posix_acl_access` when present on
  // CloudDrive / xattr-enabled mounts before falling back to st_mode.
  if (is_cloud_drive_mode() || options_.enable_xattr) {
    char acl_buf[2048];
    int acl_r = getxattr(nodeid, "system.posix_acl_access", acl_buf,
                         sizeof(acl_buf));
    if (acl_r > 0 && static_cast<size_t>(acl_r) <= sizeof(acl_buf)) {
      int ares = PosixAclHelper::check_access(
          std::string_view(acl_buf, static_cast<size_t>(acl_r)), stbuf.st_uid,
          stbuf.st_gid, stbuf.st_mode, mask, caller_uid, caller_gid,
          [caller_uid, caller_gid, caller_pid](gid_t target_gid) -> bool {
            return is_caller_in_group(caller_uid, caller_gid, caller_pid,
                                      target_gid);
          });
      if (ares != -EINVAL) return ares;
    }
  }
  if (is_hdfs_mode()) {
    return check_hdfs_access(&stbuf, mask, caller_uid, caller_gid);
  }
  return check_posix_access(&stbuf, mask, caller_uid, caller_gid, caller_pid);
}

std::shared_ptr<ICache> OssFs::create_inode_cache(uint64_t file_size) {
  std::shared_ptr<ICache> cache = nullptr;
  switch (options_.cache_type) {
    case CacheType::kFhCache:
      cache = std::make_shared<BlockCache>(data_buffers_);
      break;
    case CacheType::kDiskCache:
      if (file_size > options_.disk_data_cache_max_file_size) {
        cache = std::make_shared<BlockCache>(data_buffers_);
      } else {
        cache = std::make_shared<DiskCache>(bg_vcpu_env_.bg_disk_cache_env,
                                            data_buffers_);
      }
      break;
    default:
      std::abort();
  }
  return cache;
}

void OssFs::evict_inode_cache(FileInode *inode, std::string_view path) {
  if (inode->cache) {
    inode->cache->drop(
        CacheKey{path, &inode->etag, inode->attr.mtime, inode->attr.size});
  }
  SharedPrefetchPool::global().invalidate_path(
      SharedPrefetchPool::mount_id_for_ptr(this), std::string(path));
}

// See details in file.cpp schedule_prefetch().
void OssFs::init_prefetch_options() {
  // 1. Calculate the prefetch concurrency.
  if (options_.prefetch_chunks > 0 && enable_prefetching()) {
    // We use three times of prefetch_concurrency as the prefetch buffer size.
    // Adjust the prefetch_concurrency if prefethc_chunk_size * prefetch_chunks
    // is smaller than default.
    uint32_t old = options_.prefetch_concurrency;
    options_.prefetch_concurrency =
        std::min(options_.prefetch_chunks / 3,
                 static_cast<int>(options_.prefetch_concurrency));
    options_.prefetch_concurrency = std::max(options_.prefetch_concurrency, 1U);
    if (options_.prefetch_concurrency != old) {
      LOG_INFO("reset prefetch_concurrency with prefetch_chunks `, from ` to `",
               options_.prefetch_chunks, old, options_.prefetch_concurrency);
      prefetch_sem_ =
          std::make_unique<photon::semaphore>(options_.prefetch_concurrency);
    }
  }

  options_.prefetch_concurrency_per_file = std::min(
      options_.prefetch_concurrency_per_file, options_.prefetch_concurrency);

  // 2. Calculate prefetch window size of single file handle.
  max_prefetch_size_per_handle_ =
      static_cast<size_t>(options_.prefetch_concurrency_per_file) *
      options_.prefetch_chunk_size;
  max_prefetch_window_size_per_handle_ = max_prefetch_size_per_handle_ * 2;
}

int OssFs::truncate_inode_data(Inode *inode, std::string_view full_path,
                               size_t to_size) {
  if (inode->is_dir()) return -EISDIR;
  FileInode *file_inode = static_cast<FileInode *>(inode);

  // Currently, only truncation to 0 is allowed.
  RELEASE_ASSERT_WITH_MSG(to_size == 0, "to_size == `, which should be 0",
                          to_size);

  struct stat stbuf = {};
  std::string new_etag;

  auto background_env = bg_vcpu_env_.bg_obj_store_env->get_obj_store_env_next();
  int r = background_env.executor->perform([&]() {
    auto obj_store = background_env.obj_store;
    iovec iov{nullptr, 0};
    uint64_t expected_crc64 = 0;

    ssize_t ret = 0;
    if (write_mode() == WriteMode::Appendable) {
      ret = obj_store->delete_object(full_path);
      if (ret < 0) {
        LOG_ERROR("Failed to unlink file: `, nodeid: ` r: `", full_path,
                  file_inode->nodeid, ret);
        return ret;
      }

      ret = obj_store->append_object(full_path, &iov, 1, 0, &expected_crc64);
    } else {
      ret = obj_store->put_object(full_path, &iov, 1, &expected_crc64);
    }

    if (ret < 0) {
      LOG_ERROR("Failed to upload file: `, nodeid: ` r: `", full_path,
                file_inode->nodeid, ret);
      return ret;
    }

    int stat_r = obj_store->stat(full_path, &stbuf, &new_etag);
    return static_cast<ssize_t>(stat_r);
  });

  if (r < 0) {
    return r;
  }

  file_inode->invalidate_data_cache = true;
  file_inode->renew_object_epoch();
  SharedPrefetchPool::global().invalidate_path(
      SharedPrefetchPool::mount_id_for_ptr(this), std::string(full_path));
  file_inode->etag.assign(new_etag);
  file_inode->update_attr(0, stbuf.st_mtim, stbuf.st_atim);
  return 0;
}

// Realign the remote_size snapshot after a remote attr.size refresh; a stale
// one makes flush zero-fill [remote_size, attr.size) over remote data.
void OssFs::resync_randwrite_remote_size(Inode *inode) {
  if (write_mode() != WriteMode::Random || inode->is_dir()) return;
  auto *file_inode = static_cast<FileInode *>(inode);
  if (file_inode->is_dirty || !file_inode->rw_ctx) return;

  auto *ctx = file_inode->rw_ctx;
  if (ctx->remote_size != static_cast<uint64_t>(file_inode->attr.size)) {
    LOG_INFO("resync remote_size ` -> `, nodeid `, path `", ctx->remote_size,
             file_inode->attr.size, file_inode->nodeid, ctx->upload_path);
    ctx->remote_size = file_inode->attr.size;
  }
}

// Inode wlock + path rlock held outside.
int OssFs::random_write_truncate(FileInode *inode, std::string_view full_path,
                                 uint64_t new_size) {
  const auto max_size = options_.random_write_max_file_size;
  if (new_size > max_size) {
    LOG_ERROR("truncate exceeds max file size `: file: ` nodeid `, new_size `",
              max_size, full_path, inode->nodeid, new_size);
    return -EFBIG;
  }

  // With no open dirty writer to flush this truncate later, flush it now so
  // the file's dirty/clean status does not change.
  const bool needs_sync_flush = (inode->rw_ctx == nullptr || !inode->is_dirty);

  // Creates a transient writer for the file.
  auto writer = create_oss_writer(this, full_path, inode, /*flags=*/0);

  int r = writer->open();
  if (r < 0) {
    LOG_ERROR("random truncate: open failed, nodeid `, r `", inode->nodeid, r);
    return r;
  }
  DEFER(writer->close());

  r = writer->truncate(new_size);
  if (r < 0) return r;

  if (needs_sync_flush) {
    r = writer->flush();
    if (r < 0) {
      LOG_ERROR("random truncate: flush failed, nodeid `, r `", inode->nodeid,
                r);
    }
  }
  return r;
}

int OssFs::staging_disk_avail(int staging_fd, uint64_t *avail_out) {
  // P49 (P0-A19): Route staging free-space queries through the bounded,
  // non-blocking DiskQuotaProbeService whenever temp_dir is configured so FUSE
  // write threads never block indefinitely on raw fstatvfs() over a stalled FS.
  auto query_avail = [this](int fd, uint64_t *out) -> int {
    if (!options_.temp_dir.empty()) {
      auto pr = DiskQuotaProbeService::global().probe(options_.temp_dir);
      if (!pr.abnormal) {
        *out = pr.avail_bytes;
        return 0;
      }
      LOG_WARN("DiskQuotaProbeService abnormal/timeout for staging dir `",
               options_.temp_dir);
      *out = 0;
      return -EIO;
    }
    struct statvfs vfs;
    if (::fstatvfs(fd, &vfs) < 0) {
      int r = -errno;
      LOG_ERROR("fstatvfs failed for staging file fd `: `", fd, r);
      *out = 0;
      return r;
    }
    *out = static_cast<uint64_t>(vfs.f_bavail) *
           static_cast<uint64_t>(vfs.f_frsize);
    return 0;
  };

  // Compensate a snapshot with staging growth since it was taken.
  auto effective = [&](uint64_t avail, uint64_t usage_snap) -> uint64_t {
    uint64_t usage_now = staging_disk_usage_.load(std::memory_order_relaxed);
    uint64_t growth = usage_now > usage_snap ? usage_now - usage_snap : 0;
    return avail > growth ? avail - growth : 0;
  };

  // Refresh and publish the snapshot. usage_now is sampled BEFORE fstatvfs
  // to keep the estimate conservative: bytes flushed during the fstatvfs
  // call may be absent from its result but are counted in usage_now, so the
  // growth compensation slightly understates avail. Sampling after fstatvfs
  // would overstate avail instead, which could let a budget check pass on
  // an almost-full disk.
  auto refresh_cache = [&]() -> int {
    uint64_t usage_now = staging_disk_usage_.load(std::memory_order_relaxed);
    uint64_t avail = 0;
    int r = query_avail(staging_fd, &avail);
    if (r < 0) return r;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    SCOPED_LOCK(staging_avail_lock_);
    staging_avail_bytes_ = avail;
    staging_avail_usage_snap_ = usage_now;
    staging_avail_ts_ns_ =
        static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
    *avail_out = effective(staging_avail_bytes_, staging_avail_usage_snap_);
    return 0;
  };

  struct timespec now_ts;
  clock_gettime(CLOCK_MONOTONIC, &now_ts);
  uint64_t now_ns =
      static_cast<uint64_t>(now_ts.tv_sec) * 1000000000ULL + now_ts.tv_nsec;
  {
    SCOPED_LOCK(staging_avail_lock_);
    if (staging_avail_ts_ns_ != 0 &&
        now_ns - staging_avail_ts_ns_ < staging_avail_refresh_ns_) {
      *avail_out = effective(staging_avail_bytes_, staging_avail_usage_snap_);
      return 0;
    }
  }

  // Cache stale: elect one refresher to publish the new snapshot. Losers
  // still need an accurate value (the stale snapshot may miss disk space
  // consumed by others, e.g. after a long idle period), so they run their
  // own fstatvfs without touching the cache.
  if (!staging_avail_refreshing_.exchange(true)) {
    int r = refresh_cache();
    staging_avail_refreshing_.store(false);
    return r;
  }
  return query_avail(staging_fd, avail_out);
}

bool OssFs::mark_dir_stale_recursively(DirInode *dir_inode,
                                       uint64_t &walked_cnt,
                                       uint64_t &marked_cnt) {
  walked_cnt++;
  if (dir_inode->is_stale) return true;

  bool all_children_stale = true;
  dir_inode->children.for_each([&](Inode *inode) {
    walked_cnt++;
    if (inode->open_ref_cnt != 0) {
      if (all_children_stale) all_children_stale = false;
      return;
    }
    if (!inode->is_stale) {
      if (inode->is_dir()) {
        if (!mark_dir_stale_recursively(static_cast<DirInode *>(inode),
                                        walked_cnt, marked_cnt)) {
          if (all_children_stale) all_children_stale = false;
        }
      } else {
        inode->is_stale = true;
        marked_cnt++;
      }
    }
  });

  if (dir_inode->open_ref_cnt == 0 && all_children_stale) {
    dir_inode->is_stale = true;
    marked_cnt++;
  }
  return dir_inode->is_stale;
}

// Inode lock is already held and the caller should have write
// path lock held before calling this function.
// Write-path-lock enables us to access the children safely.
// Global map lock makes sure the global directory view unchanged
// during the process of the function.
void OssFs::mark_inode_stale_if_needed(Inode *inode, bool recursively) {
  if (inode->open_ref_cnt != 0 || inode->is_stale) return;
  if (!inode->is_dir()) {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    inode->is_stale = true;
    return;
  }

  // is dir for the following
  DirInode *dir_inode = static_cast<DirInode *>(inode);
  if (!recursively) {
    if (dir_inode->is_dir_empty()) {
      std::lock_guard<std::mutex> l(inodes_map_lck_);
      inode->is_stale = true;
    }
    return;
  }

  // Try to mark dir stale recursively, the caller need to have write path
  // lock held for this operation. Do a simple dfs walk through to mark
  // non-opened file/dir as stale. If one dir has opened children/grandchildren,
  // it will not be marked.
  uint64_t walked_cnt = 0, marked_cnt = 0;
  std::lock_guard<std::mutex> l(inodes_map_lck_);
  auto before = std::chrono::steady_clock::now();
  mark_dir_stale_recursively(dir_inode, walked_cnt, marked_cnt);
  auto after = std::chrono::steady_clock::now();
  auto cost =
      std::chrono::duration_cast<std::chrono::microseconds>(after - before);
  // clang-format off
  LOG_DEBUG(
      "mark_dir_stale_recursively: walked_cnt: `, marked_cnt: `, walk_time: `us",
      walked_cnt, marked_cnt, cost.count());
  // clang-format on
}

int OssFs::rename_file(std::string_view old_path, std::string_view new_path,
                       bool dst_exists) {
  int r = PERFORM_BACKGROUND_OBJ_REQUEST(
      this, rename_object, old_path, new_path, options_.set_mime_for_rename_dst,
      dst_exists);
  if (r != 0) {
    LOG_ERROR("fail to rename file from ` to ` with error: `", old_path,
              new_path, r);
  } else if (bg_vcpu_env_.bg_obj_store_env &&
             !bg_vcpu_env_.bg_obj_store_env->obj_stores.empty()) {
    // P17 (P0-3): Produce Copy+Delete rename ETag into RenameCopyEtagHandoff
    // so do_rename_locked() adopts the destination object's new ETag directly.
    std::string copied_etag;
    if (get_obj_store_direct()->consume_last_rename_etag(new_path,
                                                         &copied_etag) &&
        !copied_etag.empty()) {
      sub_->rename_copy_etag_handoff_.publish(new_path, copied_etag);
    }
  }
  return r;
}

struct RenameContext {
  enum RenameTaskType {
    kRenameTaskInvalid = 0,
    kRenameTaskCopy = 1,
    kRenameTaskDelete = 2
  };
  RenameTaskType task_type = kRenameTaskInvalid;
  OssFs *fs = nullptr;

  size_t obj_index = -1;
  const std::vector<std::string> *list_results = nullptr;
  std::string_view old_parent_path;
  std::string_view new_parent_path;

  std::atomic<uint64_t> *running_tasks_cnt = nullptr;
  std::atomic<int> *job_status = nullptr;
};

int OssFs::rename_dir(std::string_view old_path, std::string_view new_path,
                      bool dst_exists) {
  if (is_hdfs_mode() || is_cloud_drive_mode()) {
    return do_rename_dir(old_path, new_path, dst_exists);
  }
  return rename_dir_copy_delete(old_path, new_path);
}

int OssFs::do_rename_dir(std::string_view old_path, std::string_view new_path,
                         bool dst_exists) {
  estring old_obj_parent, new_obj_parent;
  old_obj_parent.appends(old_path, "/");
  new_obj_parent.appends(new_path, "/");

  int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, rename_dir, old_obj_parent,
                                         new_obj_parent, dst_exists);
  if (r != 0) {
    LOG_ERROR("fail to atomically rename directory ` to ` r = `", old_path,
              new_path, r);
    return r;
  }

  return 0;
}

int OssFs::rename_dir_copy_delete(std::string_view old_path,
                                  std::string_view new_path) {
  // G71-P1-09: Serialize overlapping ancestor/descendant directory renames
  // using DirectoryRenamePool::ScopedPipelineBarrier on both old_path and
  // new_path in canonical component-wise order (collapsing to the shorter
  // ancestor when overlapping to prevent self-deadlock and AB-BA deadlock).
  auto norm_prefix = [](std::string_view p) {
    std::string s(p);
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
  };
  auto comp_less = [](const std::string &a, const std::string &b) {
    size_t ia = 0, ib = 0;
    while (ia < a.size() && ib < b.size()) {
      size_t ea = a.find('/', ia);
      size_t eb = b.find('/', ib);
      if (ea == std::string::npos) ea = a.size();
      if (eb == std::string::npos) eb = b.size();
      int cmp = std::string_view(a.data() + ia, ea - ia)
                    .compare(std::string_view(b.data() + ib, eb - ib));
      if (cmp != 0) return cmp < 0;
      ia = (ea < a.size()) ? ea + 1 : a.size();
      ib = (eb < b.size()) ? eb + 1 : b.size();
    }
    return a.size() < b.size();
  };
  std::string barrier_a = norm_prefix(old_path);
  std::string barrier_b = norm_prefix(new_path);
  if (clouddrive::DirectoryRenamePool::prefixes_overlap(barrier_a, barrier_b)) {
    if (barrier_b.size() < barrier_a.size()) barrier_a = barrier_b;
    barrier_b.clear();
  } else if (comp_less(barrier_b, barrier_a)) {
    std::swap(barrier_a, barrier_b);
  }
  clouddrive::DirectoryRenamePool::ScopedPipelineBarrier dir_barrier_1(
      &clouddrive::DirectoryRenamePool::global(), barrier_a);
  clouddrive::DirectoryRenamePool::ScopedPipelineBarrier dir_barrier_2(
      barrier_b.empty() ? nullptr : &clouddrive::DirectoryRenamePool::global(),
      barrier_b);
  std::vector<std::string> list_results;
  auto checker = [&]() -> bool {
    // TODO: check if the file length is valid after copying.
    return list_results.size() <= options_.rename_dir_limit;
  };

  estring old_obj_parent, new_obj_parent;
  old_obj_parent.appends(old_path, "/");
  new_obj_parent.appends(new_path, "/");
  bool is_dir_obj = false;

  auto before = std::chrono::steady_clock::now();

  // We are listing all the objects with old_path/ specified as the prefix.
  int r =
      PERFORM_BACKGROUND_OBJ_REQUEST(this, list_dir_descendants, old_obj_parent,
                                     list_results, checker, &is_dir_obj);
  if (r != 0) {
    LOG_ERROR("fail to list objects with prefix ` r = `", old_path, r);
    return r;
  }
  if (!checker()) {
    LOG_ERROR("trying to rename ` files one time, stop.", list_results.size());
    return -E2BIG;
  }

  auto after = std::chrono::steady_clock::now();
  auto cost =
      std::chrono::duration_cast<std::chrono::microseconds>(after - before);
  LOG_DEBUG("it cost ` us to list ` objs under `", cost.count(),
            list_results.size(), old_obj_parent);

  if (is_dir_obj) {
    // Copy old_parent_path/ to new_parent_path/.
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, copy_object, old_obj_parent,
                                       new_obj_parent, true);
    if (r != 0) {
      LOG_ERROR("fail to copy ` to ` with r `", old_obj_parent, new_obj_parent,
                r);
      return r;
    }
  }

  std::atomic<int> job_status{0};
  auto task_types = {RenameContext::kRenameTaskCopy,
                     RenameContext::kRenameTaskDelete};

  for (auto task_type : task_types) {
    std::atomic<uint64_t> running_tasks_cnt{0};
    LOG_INFO("starting to submit rename tasks for ` total file cnt `",
             task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete",
             list_results.size());
    before = after;
    for (size_t i = 0; i < list_results.size();) {
      if (job_status.load() != 0) {
        LOG_ERROR(
            "stop index ` ` tasks for rename job under `", i,
            task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete",
            old_obj_parent);
        break;
      }

      if ((i + 1) % 10000 == 0) {
        LOG_DEBUG(
            "submitted ` ` tasks for rename job under `", i + 1,
            task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete",
            old_obj_parent);
      }

      rename_sem_->wait(1);
      running_tasks_cnt.fetch_add(1);

      auto ctx = new RenameContext;
      ctx->task_type = task_type;
      ctx->fs = this;
      ctx->obj_index = i;
      ctx->list_results = &list_results;
      ctx->old_parent_path = old_obj_parent;
      ctx->new_parent_path = new_obj_parent;

      if (task_type == RenameContext::kRenameTaskCopy) {
        i++;
      } else {
        i += 1000;  // we do delete in batch modes
      }

      ctx->running_tasks_cnt = &running_tasks_cnt;
      ctx->job_status = &job_status;

      auto th = photon::thread_create(do_rename_task, ctx);
      photon::thread_migrate(th,
                             bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
    }

    while (running_tasks_cnt.load() > 0) {
      AUTO_USLEEP(10000);
    }

    after = std::chrono::steady_clock::now();
    cost =
        std::chrono::duration_cast<std::chrono::microseconds>(after - before);
    LOG_DEBUG("it cost ` us to do rename ` ` objs under `", cost.count(),
              (task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete"),
              list_results.size(), old_obj_parent);

    r = job_status.load();
    if (r != 0) {
      LOG_ERROR(
          "fail to ` objects under ` with r `",
          (task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete"),
          old_obj_parent, r);
      return r;
    }
  }

  if (is_dir_obj) {
    // Delete old_parent_path/.
    r = PERFORM_BACKGROUND_OBJ_REQUEST(this, delete_object, old_obj_parent);
    if (r != 0) {
      LOG_ERROR("fail to delete ` with r `", old_obj_parent, r);
      return r;
    }
  }

  return 0;
}

void *OssFs::do_rename_task(void *arg) {
  auto ctx = (RenameContext *)arg;
  thread_local auto obj_store =
      ctx->fs->bg_vcpu_env_.bg_obj_store_env->get_obj_store();

  int r = 0;

  if (ctx->task_type == RenameContext::kRenameTaskCopy) {
    estring src_obj_path, dst_obj_path;
    src_obj_path.appends(ctx->old_parent_path,
                         ctx->list_results->at(ctx->obj_index));
    dst_obj_path.appends(ctx->new_parent_path,
                         ctx->list_results->at(ctx->obj_index));
    r = obj_store->copy_object(src_obj_path, dst_obj_path);
  } else {
    auto start_it = ctx->list_results->begin() + ctx->obj_index;
    auto end_it = (ctx->obj_index + 1000) < ctx->list_results->size()
                      ? (ctx->list_results->begin() + ctx->obj_index + 1000)
                      : ctx->list_results->end();
    std::vector<std::string_view> batch_objs(start_it,
                                             end_it);  // [start_it, end_it)
    if (end_it != ctx->list_results->end()) {
      LOG_DEBUG("rename from ` trying to delete objs from ` to `",
                ctx->old_parent_path, *start_it, *end_it);
    } else {
      LOG_DEBUG("rename from ` trying to delete objs from ` to the end",
                ctx->old_parent_path, *start_it);
    }
    r = obj_store->delete_objects_under_dir(ctx->old_parent_path, batch_objs);
  }
  if (r < 0) {
    LOG_ERROR(
        "Failed to do rename ` task from ` to ` name ` r `",
        (ctx->task_type == RenameContext::kRenameTaskCopy ? "copy" : "delete"),
        ctx->old_parent_path, ctx->new_parent_path,
        ctx->list_results->at(ctx->obj_index), r);

    int old_v = 0, new_v = r;
    ctx->job_status->compare_exchange_strong(old_v, new_v);
    RELEASE_ASSERT(ctx->job_status->load() != 0);
  }

  ctx->running_tasks_cnt->fetch_sub(1);
  ctx->fs->rename_sem_->signal(1);

  delete ctx;
  return nullptr;
}

void OssFs::update_max_refill_range_lat(uint64_t latency_us) {
  if (!options_.enable_transmission_control) return;

  tc_lock_.lock();
  max_refill_range_lat_us_ = std::max(max_refill_range_lat_us_, latency_us);
  tc_lock_.unlock();
}

uint64_t OssFs::transmission_control() {
  if (!options_.enable_transmission_control) return 0;
  if (!enable_prefetching()) return 0;

  INIT_PHOTON();

  uint32_t curr_prefetch_concurrency = options_.prefetch_concurrency;
  int already_locked = 0;
  const uint64_t MAX_LAT_THRESHOLD = options_.tc_max_latency_threshold_us;
  const uint32_t MIN_PREFETCH_CONCURRENCY =
      std::min(options_.prefetch_concurrency, static_cast<uint32_t>(4));

  LOG_INFO("Start transmission control");
  while (!is_stopping_) {
    tc_lock_.lock();
    if (max_refill_range_lat_us_ > MAX_LAT_THRESHOLD) {
      curr_prefetch_concurrency =
          std::max(curr_prefetch_concurrency / 2, MIN_PREFETCH_CONCURRENCY);
    } else if (max_refill_range_lat_us_ < MAX_LAT_THRESHOLD / 2) {
      curr_prefetch_concurrency = std::min(curr_prefetch_concurrency + 4,
                                           options_.prefetch_concurrency);
    }

    max_refill_range_lat_us_ = 0;
    tc_lock_.unlock();

    int remain = options_.prefetch_concurrency - curr_prefetch_concurrency;
    int need_lock = remain - already_locked;

    if (need_lock > 0) {
      LOG_INFO("Try to reduce ` max prefetch concurrency, current `", need_lock,
               curr_prefetch_concurrency);
      for (int i = 0; i < need_lock; i++) {
        prefetch_sem_->wait(1);
      }
    } else if (need_lock < 0) {
      LOG_INFO("Try to add ` max prefetch concurrency, current `", -need_lock,
               curr_prefetch_concurrency);
      for (int i = 0; i < -need_lock; i++) {
        prefetch_sem_->signal(1);
      }
    }

    already_locked += need_lock;

    AUTO_USLEEP(100000);
  }

  prefetch_sem_->signal(already_locked);
  LOG_INFO("Stop transmission control");
  return 0;
}

int OssFs::for_each_evictable_inodes(
    uint64_t threshold, std::function<int(const DentryView &)> cb) {
  struct SortableDentry {
    SortableDentry(uint64_t parent, uint64_t nodeid, bool is_dir, bool is_empty,
                   time_t attr_time, const std::string &name)
        : parent(parent),
          nodeid(nodeid),
          is_dir(is_dir),
          is_empty(is_empty),
          attr_time(attr_time),
          name(name) {}
    uint64_t parent;
    uint64_t nodeid;
    bool is_dir;
    bool is_empty;
    time_t attr_time;
    std::string name;
  };

  struct SortableDentryComparator {
    bool operator()(const SortableDentry &lhs, const SortableDentry &rhs) {
      if (lhs.is_dir != rhs.is_dir) {
        // file < dir
        return rhs.is_dir;
      } else if (lhs.is_dir) {
        if (lhs.is_empty != rhs.is_empty) {
          // empty dir < non-empty dir
          return lhs.is_empty;
        } else if (!lhs.is_empty) {
          return lhs.nodeid > rhs.nodeid;
        }
      }
      // P68 (G63-P1-18): Prefer evicting oldest-accessed (LRU) inodes first.
      if (lhs.attr_time != rhs.attr_time) {
        return lhs.attr_time < rhs.attr_time;
      }
      return lhs.nodeid < rhs.nodeid;
    }
  };

  typedef std::priority_queue<SortableDentry, std::vector<SortableDentry>,
                              SortableDentryComparator>
      SortableDentryPriorityQueue;

  std::unique_lock<std::mutex> im_lock(inodes_map_lck_);
  if (enable_staged_cache()) {
    const size_t active_inodes = global_inodes_map_.size();
    im_lock.unlock();
    // StagedInodeCache owns its own internal lock; run eviction completely
    // outside global inodes_map_lck_ so foreground lookups never stall (H6).
    if (active_inodes + staged_inodes_cache_->size() <= threshold) {
      return 0;
    }

    uint64_t staged_inodes_left = 0;
    if (active_inodes < threshold) {
      staged_inodes_left = threshold - active_inodes;
    }

    auto start = std::chrono::steady_clock::now();
    uint64_t evicted_cnt = staged_inodes_cache_->evict_keys(staged_inodes_left);
    auto reclaim_cost_time_us =
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start)
            .count();
    LOG_INFO("evicted ` staged node, costed: ` us", evicted_cnt,
             reclaim_cost_time_us);

    if (staged_inodes_left > 0) {
      malloc_trim(0);
      return 0;
    }
    im_lock.lock();
    // It's OK if staged_inodes_cache_'s size is changed after evict_keys.
    // Handle it the next time.
  }

  uint64_t scan_cost_time_us = 0;
  if (global_inodes_map_.size() <= threshold) {
    return 0;
  }

  uint64_t reclaim_count = global_inodes_map_.size() - threshold;
  auto start = std::chrono::steady_clock::now();
  uint64_t non_empty_dir_cnt = 0;

  std::vector<SortableDentry> underlying_container;
  underlying_container.reserve(reclaim_count + 1);

  SortableDentryPriorityQueue sorted_dentries(SortableDentryComparator(),
                                              std::move(underlying_container));

  for (const auto &it : global_inodes_map_) {
    if (is_stopping_) break;
    auto inode = it.second;
    if (inode->nodeid == kMountPointNodeId) continue;
    // P68 (G63-P1-18): Never select hidden/open/dirty/pending_create/active-write
    // inodes for eviction (protects active files and unflushed buffers!).
    if (inode->is_hidden.load(std::memory_order_acquire)) continue;

    if (inode->is_dir()) {
      DirInode *dir_inode = static_cast<DirInode *>(inode);
      bool is_empty = dir_inode->children.empty();
      sorted_dentries.emplace(dir_inode->parent_nodeid, dir_inode->nodeid, true,
                              is_empty, dir_inode->attr_time, dir_inode->name);
      if (!is_empty) non_empty_dir_cnt++;
    } else {
      if (inode->is_file()) {
        const auto *fi = static_cast<const FileInode *>(inode);
        if (fi->open_ref_cnt > 0 || fi->is_dirty || fi->pending_create ||
            fi->dirty_fh != nullptr || fi->rw_ctx != nullptr ||
            fi->is_unlinked_tmpfile) {
          continue;
        }
      }
      sorted_dentries.emplace(inode->parent_nodeid, inode->nodeid, false, false,
                              inode->attr_time, inode->name);
    }

    if (sorted_dentries.size() > reclaim_count) {
      if (sorted_dentries.top().is_dir && !sorted_dentries.top().is_empty) {
        non_empty_dir_cnt--;
      }

      sorted_dentries.pop();

      // We have already collected enough inodes, so we can stop.
      if (non_empty_dir_cnt == 0) {
        break;
      }
    }
  }
  im_lock.unlock();

  scan_cost_time_us = std::chrono::duration_cast<std::chrono::microseconds>(
                          std::chrono::steady_clock::now() - start)
                          .count();

  start = std::chrono::steady_clock::now();
  while (!sorted_dentries.empty() && !is_stopping_) {
    auto dentry = sorted_dentries.top();
    sorted_dentries.pop();

    int r = cb({dentry.parent, dentry.nodeid, dentry.name});
    if (r == -ENOSYS || r == -EBADF) {
      return r;
    }
  }

  auto end = std::chrono::steady_clock::now();
  LOG_INFO(
      "drop_cached_inodes scan cost ` us, callback cost ` us, reclaim_count: `",
      scan_cost_time_us,
      std::chrono::duration_cast<std::chrono::microseconds>(end - start)
          .count(),
      reclaim_count);

  malloc_trim(0);
  return 0;
}

}  // namespace OssFileSystem

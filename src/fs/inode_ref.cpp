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

#include <gflags/gflags.h>
#include <photon/thread/thread.h>

#include <atomic>
#include <climits>

#include "common/async_path_lock.h"
#include "common/utils.h"
#include "fs.h"
#include "hidden_namespace.h"

DEFINE_bool(enable_locking_debug_logs, false, "enable locking debug logs");

namespace OssFileSystem {

#define PATHLOCK_WRITE -1
#define PATHLOCK_WAIT_OFFSET INT_MIN

struct LockQueueElement {
  struct LockQueueElement *next = nullptr;
  std::condition_variable cv;

  Inode *parent1 = nullptr;
  std::string *path1 = nullptr;
  std::string_view name1;
  Inode **wnode1 = nullptr;

  Inode *parent2 = nullptr;
  std::string *path2 = nullptr;
  std::string_view name2;
  Inode **wnode2 = nullptr;

  std::atomic<bool> done{false};
  int err = 0;
};

static void unlock_path(Inode *parent, Inode *wnode, Inode *end) {
  if (wnode) {
    RELEASE_ASSERT(wnode->pathlock == PATHLOCK_WRITE);
    wnode->pathlock = 0;
    wnode->ref_ctr--;
  }

  for (auto inode = parent;
       inode != nullptr && inode->nodeid != kMountPointNodeId && inode != end;
       inode = inode->parent) {
    RELEASE_ASSERT(inode->pathlock != 0);
    RELEASE_ASSERT(inode->pathlock != PATHLOCK_WRITE);
    RELEASE_ASSERT(inode->pathlock != PATHLOCK_WAIT_OFFSET);
    inode->pathlock--;
    inode->ref_ctr--;
    if (inode->pathlock == PATHLOCK_WAIT_OFFSET) inode->pathlock = 0;
  }
}

static bool has_detached_ancestor(const Inode *node) {
  if (!node) return true;
  for (const Inode *cur = node; cur != nullptr; cur = cur->parent) {
    if (cur->is_stale.load(std::memory_order_acquire)) return true;
    if (cur->nodeid == kMountPointNodeId) return false;
  }
  return true;
}

static int try_get_path(Inode *parent, std::string_view name, std::string *path,
                        Inode **wnode) {
  RELEASE_ASSERT(parent);
  auto inode = parent;
  // P33-16 (ByteFuse 9e293e142): Validate detached state along the entire
  // ancestor chain BEFORE checking/recording path contention (`pathlock +=
  // PATHLOCK_WAIT_OFFSET`) so stale parents fail immediately with -ESTALE!
  if (has_detached_ancestor(inode)) return -ESTALE;

  int err = 0;
  Inode *last = nullptr;
  // Use a stack buffer for typical path depths (<= 32) to avoid heap
  // allocating a std::vector + 1 KiB string on every FUSE call under
  // inodes_map_lck_ (H6).
  static constexpr size_t kStackDepth = 32;
  Inode *stack_nodes[kStackDepth];
  size_t stack_cnt = 0;
  std::vector<Inode *> overflow_nodes;
  auto push_node = [&](Inode *n) {
    if (stack_cnt < kStackDepth) {
      stack_nodes[stack_cnt++] = n;
    } else {
      overflow_nodes.push_back(n);
    }
  };
  if (!name.empty()) {
    RELEASE_ASSERT(inode->is_dir());
    // Find the child inode. It's safe here as the child index is also
    // protected by global inode map lock.
    last = static_cast<DirInode *>(inode)->find_child_node(name);
    if (last && !last->is_stale) {
      if (last->pathlock != 0) {
        if (last->pathlock > 0) last->pathlock += PATHLOCK_WAIT_OFFSET;
        return -EAGAIN;
      }
      last->pathlock = PATHLOCK_WRITE;
      last->ref_ctr++;
    } else {
      last = nullptr;
    }
    // Since we are with global map lock held, the parent-child view is
    // immutable. Just go through the lock acquire flow.
  } else {
    // This is the case we are trying to get write lock for getattr.
    if (wnode) {
      // Grab the write lock for the target node.
      if (inode->pathlock != 0) {
        if (inode->pathlock > 0) inode->pathlock += PATHLOCK_WAIT_OFFSET;
        return -EAGAIN;
      }
      inode->pathlock = PATHLOCK_WRITE;
      inode->ref_ctr++;
      if (path) push_node(inode);
      last = inode;
      parent = inode->parent;
      inode = parent;
    }
  }

  // Other nodes are with rlock.
  for (; inode->nodeid != kMountPointNodeId; inode = inode->parent) {
    err = -ESTALE;
    if (inode->is_stale) goto out_unlock;

    err = -EAGAIN;
    if (inode->pathlock < 0) goto out_unlock;
    inode->pathlock++;
    inode->ref_ctr++;
    if (path) push_node(inode);
  }

  if (path) {
    size_t total_len = 0;
    for (size_t i = 0; i < stack_cnt; ++i) {
      total_len += 1 + stack_nodes[i]->name.size();
    }
    for (Inode *n : overflow_nodes) {
      total_len += 1 + n->name.size();
    }
    if (total_len == 0) {
      path->assign("/");
    } else {
      std::string temp_path;
      temp_path.reserve(total_len);
      for (auto it = overflow_nodes.rbegin(); it != overflow_nodes.rend();
           ++it) {
        temp_path.push_back('/');
        temp_path.append((*it)->name);
      }
      for (size_t i = stack_cnt; i > 0; --i) {
        temp_path.push_back('/');
        temp_path.append(stack_nodes[i - 1]->name);
      }
      path->swap(temp_path);
    }
  }
  if (wnode) *wnode = last;
  return 0;
out_unlock:
  unlock_path(parent, last, inode);
  return err;
}

static bool is_inode_ancestor_of(const Inode *maybe_ancestor,
                                 const Inode *descendant) {
  if (!maybe_ancestor || !descendant) return false;
  for (const Inode *cur = descendant; cur != nullptr; cur = cur->parent) {
    if (cur == maybe_ancestor) return true;
    if (cur->nodeid == kMountPointNodeId) break;
  }
  return false;
}

static int try_get_path2(Inode *parent1, std::string_view name1, Inode *parent2,
                         std::string_view name2, std::string *path1,
                         std::string *path2, Inode **wnode1, Inode **wnode2) {
  // P33-16 (ByteFuse 9e293e142): Reject detached parent1 OR parent2 (or any
  // stale ancestor) BEFORE entering path contention on parent1/name1 so a
  // rename onto an already-detached destination never blocks behind a writer!
  if (has_detached_ancestor(parent1) || has_detached_ancestor(parent2)) {
    return -ESTALE;
  }
  // P41-2 (ByteFuse validateAsyncPathPair / validateAsyncPathAncestry):
  // Validate same-path, same-inode hardlinks, and ancestor-descendant cycles
  // BEFORE taking either write pathlock to prevent permanent self-deadlock on
  // wait_path().
  if (parent1 == parent2 && name1 == name2) {
    return -EALREADY;
  }
  Inode *c1 = (!name1.empty() && parent1->is_dir())
                  ? static_cast<DirInode *>(parent1)->find_child_node(name1)
                  : nullptr;
  Inode *c2 = (!name2.empty() && parent2->is_dir())
                  ? static_cast<DirInode *>(parent2)->find_child_node(name2)
                  : nullptr;
  if (c1 && c1->is_stale) c1 = nullptr;
  if (c2 && c2->is_stale) c2 = nullptr;
  if (c1 != nullptr && c1 == c2) {
    return -EALREADY;
  }
  if (c1 != nullptr && c1->is_dir() && is_inode_ancestor_of(c1, parent2)) {
    return -EINVAL;
  }
  if (c2 != nullptr && c2->is_dir() && is_inode_ancestor_of(c2, parent1)) {
    return (c1 != nullptr && !c1->is_dir()) ? -EISDIR : -ENOTEMPTY;
  }

  int err = try_get_path(parent1, name1, path1, wnode1);
  if (!err) {
    err = try_get_path(parent2, name2, path2, wnode2);
    if (err) {
      Inode *wn1 = wnode1 ? *wnode1 : nullptr;
      Inode *p1_unlock =
          (name1.empty() && wn1 != nullptr && wn1 == parent1) ? parent1->parent
                                                              : parent1;
      unlock_path(p1_unlock, wn1, nullptr);
      if (path1) *path1 = "";
      if (wnode1) *wnode1 = nullptr;
    }
  }
  return err;
}

static void queue_element_wakeup(LockQueueElement *qe) {
  if (qe->done.load(std::memory_order_acquire)) return;

  int err = 0;
  if (!qe->path2) {
    err = try_get_path(qe->parent1, qe->name1, qe->path1, qe->wnode1);
  } else {
    err = try_get_path2(qe->parent1, qe->name1, qe->parent2, qe->name2,
                        qe->path1, qe->path2, qe->wnode1, qe->wnode2);
  }

  if (err == -EAGAIN) return;

  qe->err = err;
  qe->done.store(true, std::memory_order_release);
  qe->cv.notify_one();
}

static void wake_up_queued(LockQueueElement *head) {
  LockQueueElement *qe;

  for (qe = head; qe != nullptr; qe = qe->next) queue_element_wakeup(qe);
}

static void queue_path(LockQueueElement **head_ptr, LockQueueElement *qe) {
  LockQueueElement **qp;

  qe->done.store(false, std::memory_order_relaxed);
  qe->next = nullptr;
  for (qp = head_ptr; *qp != nullptr; qp = &(*qp)->next)
    ;
  *qp = qe;
}

static void dequeue_path(LockQueueElement **head_ptr, LockQueueElement *qe) {
  LockQueueElement **qp;

  for (qp = head_ptr; *qp != qe; qp = &(*qp)->next)
    ;
  *qp = qe->next;
}

static int wait_path(LockQueueElement **head_ptr, LockQueueElement *qe,
                     std::unique_lock<std::mutex> &l) {
  auto cancel_tok = FuseInterruptRegistry::current_token();
  if (cancel_tok && cancel_tok->is_cancelled()) {
    return -EINTR;
  }
  queue_path(head_ptr, qe);
  bool interrupted = false;
  if (photon::CURRENT != nullptr) {
    // P26 (P0-4) + P41-2: Cooperatively yield the Photon coroutine instead of
    // blocking the OS worker thread, and honor FUSE_INTERRUPT cancellation.
    uint64_t sleep_us = 50;
    while (!qe->done.load(std::memory_order_acquire)) {
      if (cancel_tok && cancel_tok->is_cancelled()) {
        interrupted = true;
        break;
      }
      l.unlock();
      photon::thread_usleep(sleep_us);
      if (sleep_us < 1000) sleep_us = std::min<uint64_t>(sleep_us * 2, 1000);
      l.lock();
    }
  } else if (cancel_tok) {
    while (!qe->done.load(std::memory_order_acquire)) {
      if (cancel_tok->is_cancelled()) {
        interrupted = true;
        break;
      }
      qe->cv.wait_for(l, std::chrono::milliseconds(5),
                      [&] { return qe->done.load(std::memory_order_acquire); });
    }
  } else {
    qe->cv.wait(l, [&] { return qe->done.load(std::memory_order_acquire); });
  }
  dequeue_path(head_ptr, qe);
  if (interrupted && !qe->done.load(std::memory_order_acquire)) {
    return -EINTR;
  }
  if (interrupted && qe->err == 0) {
    // Lock was granted concurrently just as interrupt arrived; unwind cleanly.
    // P45-2: For kPathTypeWrite (name.empty() && *wnode == parent), ancestors
    // were read-locked starting at parent->parent (matching return_inode_ref);
    // passing parent as both parent and wnode hits RELEASE_ASSERT(pathlock!=0).
    auto unwind_one = [](Inode *parent, std::string_view name,
                         Inode **wnode_ptr, std::string *path_ptr) {
      Inode *wn = wnode_ptr ? *wnode_ptr : nullptr;
      Inode *unlock_parent =
          (name.empty() && wn != nullptr && wn == parent) ? parent->parent
                                                          : parent;
      unlock_path(unlock_parent, wn, nullptr);
      if (wnode_ptr) *wnode_ptr = nullptr;
      if (path_ptr) path_ptr->clear();
    };
    if (!qe->path2) {
      unwind_one(qe->parent1, qe->name1, qe->wnode1, qe->path1);
    } else {
      unwind_one(qe->parent1, qe->name1, qe->wnode1, qe->path1);
      unwind_one(qe->parent2, qe->name2, qe->wnode2, qe->path2);
    }
    wake_up_queued(*head_ptr);
    return -EINTR;
  }
  return qe->err;
}

// Lock inode and all its ancestors with read lock.
// Increase inode reference for nodeid.
const InodeRef OssFs::get_inode_ref(uint64_t nodeid,
                                    InodeRefPathType path_type) {
  InodeRef ref;
  std::unique_lock<std::mutex> l(inodes_map_lck_);
  auto it = global_inodes_map_.find(nodeid);
  if (it == global_inodes_map_.end()) return ref;
  auto inode = it->second;
  int err = 0;

  // Make sure inode exists after we drop the mutex and wait, so we don't
  // have to find the inode from map again after getting the lock.
  inode->ref_ctr++;
  bool should_try_invalidate = false;
  bool acquire_path = path_type != InodeRefPathType::kPathTypeNone;
  bool need_write_path = path_type == InodeRefPathType::kPathTypeWrite;
  if (acquire_path) {
    err = try_get_path(inode, {}, &ref.inode_path,
                       need_write_path ? &ref.inode : nullptr);
    if (err == -EAGAIN) {
      LockQueueElement qe;
      qe.parent1 = inode;
      qe.path1 = &ref.inode_path;
      qe.wnode1 = need_write_path ? &ref.inode : nullptr;
      err = wait_path(&path_lockq_, &qe, l);
    }
    // P29 (P0-4): Read atomic publication flags instead of unsynchronized
    // `retained_meta` / `promoted_hidden_path` heap fields under map lock.
    const bool retain_stale_ref =
        (err == -ESTALE && inode->is_stale &&
         (inode->has_retained_detached_meta_atomic() ||
          (inode->is_file() &&
           (static_cast<FileInode *>(inode)->has_promoted_hidden_path_atomic() ||
            overwrite_retention().find(nodeid, nullptr)))));
    if (retain_stale_ref) {
      // Preserve the extra ref_ctr++ acquired at line 246 and leave
      // ref.inode_path empty so return_inode_ref() decrements ref_ctr-- without
      // touching pathlocks, letting callers' `if (inode->is_stale)` branches
      // serve detached retained metadata (fstat/fchmod/f*xattr/readlink) and
      // late O_PATH open(O_RDONLY) cleanly instead of returning premature -ESTALE.
      ref.inode_path.clear();
      ref.inode = inode;
      ref.acquire_write_path = false;
      err = 0;
    } else {
      inode->ref_ctr--;  // try_get_path will increase ref_ctr there and release
                         // the ref we add in this function
      if (err) {
        should_try_invalidate = inode->ref_ctr == 0;
      }
    }
  }
  l.unlock();

  if (!err) {
    if (acquire_path && !ref.inode_path.empty()) {
      if (FLAGS_enable_locking_debug_logs)
        LOG_DEBUG("locking ipath ` with `lock", ref.inode_path,
                  need_write_path ? "w" : "r");
      ref.acquire_write_path = need_write_path;
    }
    if (!ref.inode) ref.inode = inode;
  } else {
    LOG_ERROR("get inode ` failed with ` trying to invalidate `", nodeid, err,
              should_try_invalidate ? "true" : "false");
  }
  if (should_try_invalidate) try_invalidate_inode(nodeid, 0, true);
  return ref;
}

std::pair<InodeRef, InodeRef> OssFs::get_inode_ref_pair(uint64_t nodeid1,
                                                        uint64_t nodeid2) {
  std::pair<InodeRef, InodeRef> res;
  std::unique_lock<std::mutex> l(inodes_map_lck_);
  auto it1 = global_inodes_map_.find(nodeid1);
  auto it2 = global_inodes_map_.find(nodeid2);
  if (it1 == global_inodes_map_.end() || it2 == global_inodes_map_.end()) {
    return res;
  }
  Inode *inode1 = it1->second;
  Inode *inode2 = it2->second;
  inode1->ref_ctr++;
  inode2->ref_ctr++;
  bool should_try_invalidate1 = false;
  bool should_try_invalidate2 = false;
  int err = try_get_path2(inode1, {}, inode2, {}, &res.first.inode_path,
                          &res.second.inode_path, nullptr, nullptr);
  if (err == -EAGAIN) {
    LockQueueElement qe;
    qe.parent1 = inode1;
    qe.path1 = &res.first.inode_path;
    qe.wnode1 = nullptr;
    qe.parent2 = inode2;
    qe.path2 = &res.second.inode_path;
    qe.wnode2 = nullptr;
    err = wait_path(&path_lockq_, &qe, l);
  }
  inode1->ref_ctr--;
  inode2->ref_ctr--;
  if (err) {
    should_try_invalidate1 = inode1->ref_ctr == 0;
    should_try_invalidate2 = inode2->ref_ctr == 0;
  }
  l.unlock();

  if (!err) {
    res.first.inode = inode1;
    res.second.inode = inode2;
  } else {
    LOG_ERROR("get inode pair `, ` failed with `", nodeid1, nodeid2, err);
  }
  if (should_try_invalidate1) try_invalidate_inode(nodeid1, 0, true);
  if (should_try_invalidate2 && nodeid2 != nodeid1) {
    try_invalidate_inode(nodeid2, 0, true);
  }
  return res;
}

void OssFs::return_inode_ref(const InodeRef &ref) {
  if (!ref.inode) return;
  bool should_try_invalidate = false;
  uint64_t nodeid = 0;
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    if (!ref.inode_path.empty()) {
      if (FLAGS_enable_locking_debug_logs)
        LOG_DEBUG("unlocking path ` with `lock", ref.inode_path,
                  ref.acquire_write_path ? "w" : "r");
      if (ref.acquire_write_path) {
        RELEASE_ASSERT(ref.inode->nodeid !=
                       kMountPointNodeId);  // root inode should not enter here
        unlock_path(ref.inode->parent, ref.inode, nullptr);
      } else {
        unlock_path(ref.inode, nullptr, nullptr);
      }
    } else {
      ref.inode->ref_ctr--;
    }
    should_try_invalidate = ref.inode->ref_ctr == 0;
    nodeid = ref.inode->nodeid;
    if (!ref.inode_path.empty() && path_lockq_) wake_up_queued(path_lockq_);
  }
  if (should_try_invalidate) try_invalidate_inode(nodeid, 0, true);
}

// Lock file/dir 'name' with wlock if it exists.
// Lock parent and all ancestors with read lock.
// Increase inode reference for parent and inode if it exists.
const ParentRef OssFs::get_inode_ref(uint64_t parent, std::string_view name) {
  ParentRef ref;
  std::unique_lock<std::mutex> l(inodes_map_lck_);
  auto it = global_inodes_map_.find(parent);
  if (it == global_inodes_map_.end()) return ref;
  RELEASE_ASSERT(it->second->is_dir());
  DirInode *parent_inode = static_cast<DirInode *>(it->second);
  int err = 0;

  // Make sure the inode exists after we drop the mutex and wait, so we don't
  // have to find the inode from map again after getting the lock.
  parent_inode->ref_ctr++;
  bool should_try_invalidate = false;
  err = try_get_path(parent_inode, name, &ref.parent_path, &ref.inode);
  if (err == -EAGAIN) {
    LockQueueElement qe;
    qe.parent1 = parent_inode;
    qe.name1 = name;
    qe.path1 = &ref.parent_path;
    qe.wnode1 = &ref.inode;
    err = wait_path(&path_lockq_, &qe, l);
  }
  parent_inode->ref_ctr--;
  if (err) {
    should_try_invalidate = parent_inode->ref_ctr == 0;
  }
  l.unlock();

  if (!err) {
    ref.parent = parent_inode;
    if (FLAGS_enable_locking_debug_logs)
      LOG_DEBUG("locking path ` and name ` with `lock", ref.parent_path, name,
                ref.inode ? "w" : "r");
  } else {
    LOG_ERROR("get inode ` and name ` failed with ` trying to invalidate `",
              parent, name, err, should_try_invalidate ? "true" : "false");
  }

  if (should_try_invalidate) try_invalidate_inode(parent, 0, true);
  return ref;
}

void OssFs::return_inode_ref(const ParentRef &ref) {
  if (!ref.parent) return;
  bool inv_child = false;
  bool inv_parent = false;
  uint64_t child_id = 0;
  uint64_t parent_id = 0;
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    if (FLAGS_enable_locking_debug_logs)
      LOG_DEBUG("unlocking path ` and name with `lock", ref.parent_path,
                ref.inode ? "w" : "r");
    unlock_path(ref.parent, ref.inode, nullptr);
    // P33-4 (TosFuse 6d2c96789): Independently check BOTH child and parent
    // ref_ctr == 0 (never `else if`), otherwise a child with lookup_cnt > 0
    // skips invalidating a parent whose ref_ctr just hit 0!
    if (ref.inode && ref.inode->ref_ctr == 0) {
      inv_child = true;
      child_id = ref.inode->nodeid;
    }
    if (ref.parent->ref_ctr == 0) {
      inv_parent = true;
      parent_id = ref.parent->nodeid;
    }
    if (path_lockq_) wake_up_queued(path_lockq_);
  }
  if (inv_child) try_invalidate_inode(child_id, 0, true);
  if (inv_parent && (!inv_child || parent_id != child_id)) {
    try_invalidate_inode(parent_id, 0, true);
  }
}

const ParentRef2 OssFs::get_inode_ref(uint64_t parent1, std::string_view name1,
                                      uint64_t parent2,
                                      std::string_view name2) {
  ParentRef2 ref;
  std::unique_lock<std::mutex> l(inodes_map_lck_);
  auto it1 = global_inodes_map_.find(parent1);
  auto it2 = global_inodes_map_.find(parent2);
  if (it1 == global_inodes_map_.end() || it2 == global_inodes_map_.end()) {
    return ref;
  }

  RELEASE_ASSERT(it1->second->is_dir());
  RELEASE_ASSERT(it2->second->is_dir());
  DirInode *src_parent_inode = static_cast<DirInode *>(it1->second);
  DirInode *dst_parent_inode = static_cast<DirInode *>(it2->second);
  int err = 0;

  // Make sure the inode exists after we drop the mutex and wait, so we don't
  // have to find the inode from map again after getting the lock.
  src_parent_inode->ref_ctr++;
  dst_parent_inode->ref_ctr++;
  bool should_try_invalidate1 = false;
  bool should_try_invalidate2 = false;
  err = try_get_path2(src_parent_inode, name1, dst_parent_inode, name2,
                      &ref.ref1.parent_path, &ref.ref2.parent_path,
                      &ref.ref1.inode, &ref.ref2.inode);
  if (err == -EAGAIN) {
    LockQueueElement qe;
    qe.parent1 = src_parent_inode;
    qe.name1 = name1;
    qe.path1 = &ref.ref1.parent_path;
    qe.wnode1 = &ref.ref1.inode;
    qe.parent2 = dst_parent_inode;
    qe.name2 = name2;
    qe.path2 = &ref.ref2.parent_path;
    qe.wnode2 = &ref.ref2.inode;
    err = wait_path(&path_lockq_, &qe, l);
  }
  src_parent_inode->ref_ctr--;
  dst_parent_inode->ref_ctr--;
  if (err) {
    should_try_invalidate1 = src_parent_inode->ref_ctr == 0;
    should_try_invalidate2 = dst_parent_inode->ref_ctr == 0;
  }
  l.unlock();

  if (!err) {
    ref.ref1.parent = src_parent_inode;
    ref.ref2.parent = dst_parent_inode;
    if (FLAGS_enable_locking_debug_logs) {
      LOG_DEBUG("locking path1 ` and name1 ` with `lock", ref.ref1.parent_path,
                name1, ref.ref1.inode ? "w" : "r");
      LOG_DEBUG("locking path2 ` and name2 ` with `lock", ref.ref2.parent_path,
                name2, ref.ref2.inode ? "w" : "r");
    }
  } else {
    ref.err = err;
    if (err != -EALREADY && err != -EINVAL && err != -ENOTEMPTY &&
        err != -EISDIR && err != -EINTR) {
      LOG_ERROR("get inode `:`  `:` failed with ` trying to invalidate ` `",
                parent1, name1, parent2, name2, err,
                should_try_invalidate1 ? "true" : "false",
                should_try_invalidate2 ? "true" : "false");
    }
  }
  if (should_try_invalidate1) try_invalidate_inode(parent1, 0, true);
  if (should_try_invalidate2 && parent2 != parent1) {
    try_invalidate_inode(parent2, 0, true);
  }
  return ref;
}

void OssFs::return_inode_ref(const ParentRef2 &ref) {
  if (!ref.ref1.parent && !ref.ref2.parent) return;

  bool inv_c1 = false, inv_p1 = false, inv_c2 = false, inv_p2 = false;
  uint64_t c1 = 0, p1 = 0, c2 = 0, p2 = 0;
  {
    std::lock_guard<std::mutex> l(inodes_map_lck_);
    if (ref.ref1.parent) {
      if (FLAGS_enable_locking_debug_logs)
        LOG_DEBUG("unlocking path ` and name with `lock", ref.ref1.parent_path,
                  ref.ref1.inode ? "w" : "r");
      unlock_path(ref.ref1.parent, ref.ref1.inode, nullptr);
      if (ref.ref1.inode && ref.ref1.inode->ref_ctr == 0) {
        inv_c1 = true;
        c1 = ref.ref1.inode->nodeid;
      }
      if (ref.ref1.parent->ref_ctr == 0) {
        inv_p1 = true;
        p1 = ref.ref1.parent->nodeid;
      }
    }
    if (ref.ref2.parent) {
      if (FLAGS_enable_locking_debug_logs)
        LOG_DEBUG("unlocking path ` and name with `lock", ref.ref2.parent_path,
                  ref.ref2.inode ? "w" : "r");
      unlock_path(ref.ref2.parent, ref.ref2.inode, nullptr);
      if (ref.ref2.inode && ref.ref2.inode->ref_ctr == 0) {
        inv_c2 = true;
        c2 = ref.ref2.inode->nodeid;
      }
      if (ref.ref2.parent->ref_ctr == 0) {
        inv_p2 = true;
        p2 = ref.ref2.parent->nodeid;
      }
    }
    if (path_lockq_) wake_up_queued(path_lockq_);
  }
  if (inv_c1) try_invalidate_inode(c1, 0, true);
  if (inv_p1 && (!inv_c1 || p1 != c1)) try_invalidate_inode(p1, 0, true);
  if (inv_c2 && (!inv_c1 || c2 != c1) && (!inv_p1 || c2 != p1)) {
    try_invalidate_inode(c2, 0, true);
  }
  if (inv_p2 && (!inv_c1 || p2 != c1) && (!inv_p1 || p2 != p1) &&
      (!inv_c2 || p2 != c2)) {
    try_invalidate_inode(p2, 0, true);
  }
}

}  // namespace OssFileSystem

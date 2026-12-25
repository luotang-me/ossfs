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
#include <pwd.h>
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
#include "common/mount_manager.h"
#include "common/op_amplification.h"
#include "common/ops_self_heal.h"
#include "common/posix_lock_manager.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "disk_cache.h"
#include "error_codes.h"
#include "file.h"
#include "file_hdfs.h"
#include "smart_prefetch.h"
#include "mem_cache.h"
#include "metric/metrics.h"
#include "random_write_context.h"

#include "fs_internal.h"

namespace OssFileSystem {

bool OssFs::has_virtio_notify_transport() const {
  std::shared_lock<std::shared_mutex> lk(fuse_transport_mu_);
  return fuse_transport_ != nullptr &&
         fuse_transport_->notification_queue_enabled();
}

int OssFs::reverse_invalidate_kernel_entry(const DentryView &dentry,
                                           bool expire_only) {
  RequestStageTraceGuard inval_st(RequestStage38::kKernelNotifyInval);
  if (fuse_se_ == nullptr) {
    std::shared_lock<std::shared_mutex> lk(fuse_transport_mu_);
    if (fuse_transport_ != nullptr &&
        fuse_transport_->notification_queue_enabled()) {
      return fuse_transport_->notify_inval_entry(dentry.parent, dentry.name)
                 ? 0
                 : -EAGAIN;
    }
    return -ENOTCONN;
  }

  auto start = std::chrono::steady_clock::now();
  int r = 0;
  bool used_expire = false;
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
  if (expire_only && fuse_expire_only_enabled_) {
    r = fuse_lowlevel_notify_expire_entry(
        fuse_se_, dentry.parent, dentry.name.data(), dentry.name.length());
    used_expire = true;
    if (r == -ENOSYS || (r != 0 && errno == ENOSYS)) {
      used_expire = false;
      r = fuse_lowlevel_notify_inval_entry(
          fuse_se_, dentry.parent, dentry.name.data(), dentry.name.length());
    }
  } else
#else
  (void)expire_only;
#endif
  {
    r = fuse_lowlevel_notify_inval_entry(
        fuse_se_, dentry.parent, dentry.name.data(), dentry.name.length());
  }
  int error_number = (r < 0) ? -r : errno;
  auto time_cost_us = std::chrono::duration_cast<std::chrono::microseconds>(
                          std::chrono::steady_clock::now() - start)
                          .count();

  // logging slow requests
  if (time_cost_us > 1000000) {
    LOG_WARN("fuse_lowlevel_notify_` (`, `, `), r `, errno `, cost `",
             used_expire ? "expire_entry" : "inval_entry", dentry.parent,
             dentry.name, dentry.nodeid, r, error_number, time_cost_us);
  }

  if (r != 0) {
    switch (error_number) {
      // already unmount
      case EBADF:
        LOG_WARN("fuse mountpoint is already unmounted!");
        break;
      // not supported
      case ENOSYS:
        LOG_WARN("fuse_lowlevel_notify_inval_entry are not supported!");
        break;
      case ENOENT:
        return 0;
      default:
        LOG_INFO("fuse_lowlevel_notify_` (`, `, `), r `, errno `",
                 used_expire ? "expire_entry" : "inval_entry", dentry.parent,
                 dentry.name, dentry.nodeid, r, error_number);
        break;
    }
    return -error_number;
  }

  return 0;
}

int OssFs::notify_kernel_increment_epoch() {
  if (fuse_se_ == nullptr) return -ENOTCONN;
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
  int r = fuse_lowlevel_notify_increment_epoch(fuse_se_);
  if (r < 0) return r;
  if (r != 0) return -errno;
  return 0;
#else
  return -ENOSYS;
#endif
}

int OssFs::notify_kernel_inval_inode(uint64_t nodeid, off_t off, off_t len) {
  if (nodeid == 0) return -EINVAL;
  if (fuse_se_ == nullptr) {
    std::shared_lock<std::shared_mutex> lk(fuse_transport_mu_);
    if (fuse_transport_ != nullptr &&
        fuse_transport_->notification_queue_enabled()) {
      return fuse_transport_->notify_inval_inode(nodeid, off, len) ? 0
                                                                   : -EAGAIN;
    }
    return -ENOTCONN;
  }
  int r = fuse_lowlevel_notify_inval_inode(fuse_se_, nodeid, off, len);
  if (r == 0) return 0;
  int err = (r < 0) ? -r : errno;
  if (err == ENOENT) return 0;
  return -err;
}

int OssFs::notify_kernel_delete(uint64_t parent, uint64_t child,
                                std::string_view name) {
  if (parent == 0 || name.empty()) return -EINVAL;
  if (fuse_se_ == nullptr) {
    std::shared_lock<std::shared_mutex> lk(fuse_transport_mu_);
    if (fuse_transport_ != nullptr &&
        fuse_transport_->notification_queue_enabled()) {
      return fuse_transport_->notify_delete(parent, child, name) ? 0 : -EAGAIN;
    }
    return -ENOTCONN;
  }
  int r = fuse_lowlevel_notify_delete(fuse_se_, parent, child, name.data(),
                                      name.length());
  if (r == 0) return 0;
  int err = (r < 0) ? -r : errno;
  if (err == ENOENT) return 0;
  if (err == ENOSYS) {
    return reverse_invalidate_kernel_entry(DentryView{parent, child, name},
                                           /*expire_only=*/false);
  }
  return -err;
}

int OssFs::prune_kernel_inodes(size_t max_count) {
  if (max_count == 0) return 0;
  // P24 (P1-4): Support both native FUSE (notify_prune) and VirtioFS/VDUSE
  // notification queue fallback so MemoryPressureMonitor & NodeTableReclaimer
  // actively reclaim idle inodes across all transports.
  if (fuse_se_ == nullptr) {
    if (!has_virtio_notify_transport()) return -ENOTCONN;
    struct Candidate {
      uint64_t nodeid = 0;
      uint64_t parent_nodeid = 0;
      std::string name;
    };
    std::vector<Candidate> candidates;
    candidates.reserve(std::min<size_t>(max_count, 512));
    {
      std::lock_guard<std::mutex> lock(inodes_map_lck_);
      for (const auto &kv : global_inodes_map_) {
        Inode *inode = kv.second;
        if (!inode || inode->nodeid == kMountPointNodeId) continue;
        if (inode->is_file()) {
          const auto *fi = static_cast<const FileInode *>(inode);
          if (fi->is_dirty || fi->open_ref_cnt > 0) continue;
        } else if (inode->is_dir()) {
          const auto *di = static_cast<const DirInode *>(inode);
          if (!di->children.empty() || !di->alias_children_empty()) continue;
        }
        Candidate c;
        c.nodeid = inode->nodeid;
        c.parent_nodeid = inode->parent_nodeid;
        c.name = inode->name;
        candidates.push_back(std::move(c));
        if (candidates.size() >= max_count) break;
      }
    }
    if (candidates.empty()) return 0;
    int submitted = 0;
    std::shared_lock<std::shared_mutex> lk(fuse_transport_mu_);
    if (fuse_transport_ == nullptr ||
        !fuse_transport_->notification_queue_enabled()) {
      return -ENOTCONN;
    }
    for (const auto &c : candidates) {
      bool ok = false;
      if (c.parent_nodeid != 0 && !c.name.empty()) {
        ok = fuse_transport_->notify_inval_entry(c.parent_nodeid, c.name);
      } else {
        ok = fuse_transport_->notify_inval_inode(c.nodeid, 0, 0);
      }
      if (ok) ++submitted;
    }
    return submitted;
  }
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 19)
  std::vector<fuse_ino_t> candidates;
  candidates.reserve(std::min<size_t>(max_count, 512));
  {
    std::lock_guard<std::mutex> lock(inodes_map_lck_);
    for (const auto &kv : global_inodes_map_) {
      Inode *inode = kv.second;
      if (!inode || inode->nodeid == kMountPointNodeId) continue;
      if (inode->is_file()) {
        const auto *fi = static_cast<const FileInode *>(inode);
        if (fi->is_dirty || fi->open_ref_cnt > 0) continue;
      } else if (inode->is_dir()) {
        const auto *di = static_cast<const DirInode *>(inode);
        if (!di->children.empty() || !di->alias_children_empty()) continue;
      }
      candidates.push_back(inode->nodeid);
      if (candidates.size() >= max_count) break;
    }
  }
  if (candidates.empty()) return 0;
  int r = fuse_lowlevel_notify_prune(fuse_se_, candidates.data(),
                                     static_cast<uint32_t>(candidates.size()));
  if (r == 0) {
    LOG_INFO("FUSE notify_prune submitted ` idle inode(s) for kernel eviction",
             candidates.size());
    return static_cast<int>(candidates.size());
  }
  int err = (r < 0) ? -r : errno;
  if (err != ENOSYS && err != EBADF) {
    LOG_DEBUG("fuse_lowlevel_notify_prune(` inodes) returned err=`",
              candidates.size(), err);
  }
  return -err;
#else
  return -ENOSYS;
#endif
}

int OssFs::notify_kernel_store(uint64_t nodeid, off_t offset, const void *data,
                               size_t len) {
  if (fuse_se_ == nullptr) return -ENOTCONN;
  if (nodeid <= kMountPointNodeId || offset < 0 || data == nullptr ||
      len == 0) {
    return -EINVAL;
  }
  constexpr size_t kMaxNotifyStoreBytes = 4U * 1024U * 1024U;
  size_t clamped = std::min(len, kMaxNotifyStoreBytes);
  struct fuse_bufvec bufv = FUSE_BUFVEC_INIT(clamped);
  bufv.buf[0].mem = const_cast<void *>(data);
  int r = fuse_lowlevel_notify_store(fuse_se_, nodeid, offset, &bufv,
                                     FUSE_BUF_NO_SPLICE);
  if (r == 0) return 0;
  int err = (r < 0) ? -r : errno;
  if (err != ENOENT && err != ENOSYS && err != EBADF) {
    LOG_DEBUG("fuse_lowlevel_notify_store(ino=`, off=`, len=`) err=`", nodeid,
              offset, clamped, err);
  }
  return -err;
}

void OssFs::enqueue_notify_store_task(uint64_t nodeid, int cfd, off_t coff,
                                      size_t len,
                                      uint64_t expected_object_epoch) {
  std::lock_guard<std::mutex> lk(notify_store_mu_);
  if (notify_store_stop_ || is_stopping_.load(std::memory_order_acquire) ||
      notify_store_queue_.size() >= kMaxNotifyStoreQueue) {
    ::close(cfd);
    return;
  }
  if (notify_store_th_ == nullptr) {
    notify_store_th_ = new std::thread(&OssFs::run_notify_store_worker, this);
  }
  notify_store_queue_.push_back(
      NotifyStoreTask{nodeid, cfd, coff, len, 0, expected_object_epoch, false,
                      false});
  notify_store_cv_.notify_one();
}

void OssFs::enqueue_async_notify_inval_inode(uint64_t nodeid, off_t off,
                                             off_t len) {
  if (nodeid == 0) return;
  if (fuse_se_ == nullptr && !has_virtio_notify_transport()) return;
  std::lock_guard<std::mutex> lk(notify_store_mu_);
  if (notify_store_stop_ || is_stopping_.load(std::memory_order_acquire)) {
    return;
  }
  // P68 (G63-P1-17) + G71-P1-11: Coalesce pending kernel invalidations into a
  // dedicated non-droppable high-priority map separate from speculative
  // notify_store tasks so remote-overwrite page-cache invalidation is NEVER
  // silently dropped on queue saturation! Preserves signed `len` (`len == -1`
  // attr-only inval vs `len == 0` full data inval).
  auto it = pending_inval_inodes_.find(nodeid);
  if (it != pending_inval_inodes_.end()) {
    auto &st = it->second;
    if (len == 0 && off == 0) {
      st.off = 0;
      st.len = 0;
    } else if (len >= 0 && st.len < 0) {
      st.off = off;
      st.len = len;
    } else if (len >= 0 && st.len >= 0 && (st.off != off || st.len != len)) {
      // Conservative union of distinct data ranges: invalidate entire page cache.
      st.off = 0;
      st.len = 0;
    }
    st.retries = 0;
    return;
  }
  if (notify_store_th_ == nullptr) {
    try {
      notify_store_th_ = new std::thread(&OssFs::run_notify_store_worker, this);
    } catch (const std::exception &e) {
      LOG_ERROR("Failed to start notify_store_worker for inval ino=`: `",
                nodeid, e.what());
      return;
    }
  }
  pending_inval_inodes_.emplace(nodeid, PendingInvalState{off, len, 0});
  pending_inval_order_.push_back(nodeid);
  notify_store_cv_.notify_one();
}

void OssFs::enqueue_async_prune_kernel_inodes(size_t max_count) {
  if (max_count == 0) return;
  if (fuse_se_ == nullptr && !has_virtio_notify_transport()) return;
  if (async_prune_pending_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  std::lock_guard<std::mutex> lk(notify_store_mu_);
  if (notify_store_stop_ || is_stopping_.load(std::memory_order_acquire) ||
      notify_store_queue_.size() >= kMaxNotifyStoreQueue * 64) {
    async_prune_pending_.store(false, std::memory_order_release);
    return;
  }
  if (notify_store_th_ == nullptr) {
    notify_store_th_ = new std::thread(&OssFs::run_notify_store_worker, this);
  }
  notify_store_queue_.push_back(
      NotifyStoreTask{0, -1, 0, max_count, 0, 0, false, true});
  notify_store_cv_.notify_one();
}

void OssFs::run_notify_store_worker() {
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGINT);
  sigaddset(&mask, SIGTERM);
  sigaddset(&mask, SIGHUP);
  sigaddset(&mask, SIGUSR1);
  sigaddset(&mask, SIGUSR2);
  (void)pthread_sigmask(SIG_BLOCK, &mask, nullptr);

  while (true) {
    bool is_coalesced_inval = false;
    uint64_t inval_nodeid = 0;
    PendingInvalState inval_st{};
    NotifyStoreTask task;
    {
      std::unique_lock<std::mutex> lk(notify_store_mu_);
      notify_store_cv_.wait(lk, [&]() {
        return notify_store_stop_ || !pending_inval_order_.empty() ||
               !notify_store_queue_.empty();
      });
      if (notify_store_stop_) break;
      // G71-P1-11: Always prioritize non-droppable kernel invalidations ahead
      // of speculative notify_store cache injections.
      while (!pending_inval_order_.empty()) {
        uint64_t nid = pending_inval_order_.front();
        pending_inval_order_.pop_front();
        auto pit = pending_inval_inodes_.find(nid);
        if (pit != pending_inval_inodes_.end()) {
          is_coalesced_inval = true;
          inval_nodeid = nid;
          inval_st = pit->second;
          pending_inval_inodes_.erase(pit);
          break;
        }
      }
      if (!is_coalesced_inval) {
        if (notify_store_queue_.empty()) continue;
        task = notify_store_queue_.front();
        notify_store_queue_.pop_front();
      }
    }

    if (is_coalesced_inval) {
      if (!is_stopping_.load(std::memory_order_acquire)) {
        int ir = notify_kernel_inval_inode(inval_nodeid, inval_st.off,
                                           inval_st.len);
        if ((ir == -EAGAIN || ir == -EBUSY || ir == -ENOMEM) &&
            inval_st.retries < 8 &&
            !is_stopping_.load(std::memory_order_acquire)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
          std::lock_guard<std::mutex> lk(notify_store_mu_);
          if (!notify_store_stop_) {
            auto it = pending_inval_inodes_.find(inval_nodeid);
            if (it == pending_inval_inodes_.end()) {
              inval_st.retries++;
              pending_inval_inodes_.emplace(inval_nodeid, inval_st);
              pending_inval_order_.push_back(inval_nodeid);
            } else {
              // Merge with any newer concurrent invalidation.
              if (inval_st.len == 0 && inval_st.off == 0) {
                it->second.off = 0;
                it->second.len = 0;
              } else if (inval_st.len >= 0 && it->second.len < 0) {
                it->second.off = inval_st.off;
                it->second.len = inval_st.len;
              }
            }
          }
        }
      }
      continue;
    }

    if (task.is_prune) {
      async_prune_pending_.store(false, std::memory_order_release);
      if (!is_stopping_.load(std::memory_order_acquire)) {
        (void)prune_kernel_inodes(task.len);
        (void)sub_->node_admission_queue_.on_capacity_released();
      }
      continue;
    }

    if (task.is_inval) {
      if (!is_stopping_.load(std::memory_order_acquire)) {
        (void)notify_kernel_inval_inode(task.nodeid, task.coff, task.inval_len);
      }
      continue;
    }

    std::vector<char> buf(task.len);
    ssize_t got = ::pread(task.cfd, buf.data(), task.len, task.coff);
    ::close(task.cfd);
    if (got <= 0 || is_stopping_.load(std::memory_order_acquire)) continue;

    // Re-verify inode state and object_epoch before pushing cached bytes into
    // the kernel page cache so concurrent writes, truncates, or remote
    // invalidations never get overwritten by stale read-cache bytes.
    bool still_valid = false;
    {
      auto ref = get_inode_ref(task.nodeid, InodeRefPathType::kPathTypeNone);
      DEFER(return_inode_ref(ref));
      if (ref.inode && ref.inode->is_file()) {
        auto *finode = static_cast<FileInode *>(ref.inode);
        std::shared_lock<std::shared_mutex> rl(finode->inode_lock);
        still_valid =
            !finode->is_stale && !finode->is_dirty &&
            !(write_mode() == WriteMode::Random && finode->rw_ctx != nullptr) &&
            finode->is_object_epoch_current(task.expected_object_epoch) &&
            !is_stopping_.load(std::memory_order_acquire);
      }
    }
    if (!still_valid) continue;

    int nr = notify_kernel_store(task.nodeid, 0, buf.data(),
                                 static_cast<size_t>(got));
    if (nr == 0) {
      notify_store_injected_ops_.fetch_add(1, std::memory_order_relaxed);
      notify_store_injected_bytes_.fetch_add(static_cast<uint64_t>(got),
                                             std::memory_order_relaxed);
    } else {
      notify_store_failed_ops_.fetch_add(1, std::memory_order_relaxed);
    }
  }
}

void OssFs::stop_notify_store_worker() {
  std::thread *th = nullptr;
  {
    std::lock_guard<std::mutex> lk(notify_store_mu_);
    notify_store_stop_ = true;
    while (!notify_store_queue_.empty()) {
      if (notify_store_queue_.front().cfd >= 0) {
        ::close(notify_store_queue_.front().cfd);
      }
      notify_store_queue_.pop_front();
    }
    pending_inval_inodes_.clear();
    pending_inval_order_.clear();
    th = notify_store_th_;
    notify_store_th_ = nullptr;
  }
  notify_store_cv_.notify_all();
  if (th) {
    th->join();
    delete th;
  }
}

OssFs::NotifyStoreStats OssFs::get_notify_store_stats() const {
  NotifyStoreStats st;
  st.injected_ops =
      notify_store_injected_ops_.load(std::memory_order_relaxed);
  st.injected_bytes =
      notify_store_injected_bytes_.load(std::memory_order_relaxed);
  st.reused_ops = notify_store_reused_ops_.load(std::memory_order_relaxed);
  st.unused_fast_closes =
      notify_store_unused_fast_closes_.load(std::memory_order_relaxed);
  st.skipped_backoff =
      notify_store_skipped_backoff_.load(std::memory_order_relaxed);
  st.failed_ops = notify_store_failed_ops_.load(std::memory_order_relaxed);
  return st;
}

bool OssFs::should_skip_notify_store_for_backoff() {
  uint64_t until =
      notify_store_backoff_until_us_.load(std::memory_order_relaxed);
  if (until == 0) return false;
  uint64_t now_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  if (now_us < until) {
    notify_store_skipped_backoff_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  notify_store_backoff_until_us_.store(0, std::memory_order_relaxed);
  return false;
}

void OssFs::record_notify_store_release(bool had_read,
                                        uint64_t open_duration_us) {
  if (had_read) {
    notify_store_reused_ops_.fetch_add(1, std::memory_order_relaxed);
    notify_store_unused_streak_.store(0, std::memory_order_relaxed);
    return;
  }
  // Open-and-close within 10 ms with zero userspace reads indicates a metadata
  // or scanner sweep where speculative 256 KiB page-cache injection is wasted.
  constexpr uint64_t kFastUnusedCloseUs = 10000ULL;
  constexpr uint32_t kBackoffTriggerStreak = 4;
  constexpr uint64_t kBackoffCooldownUs = 30ULL * 1000 * 1000;
  if (open_duration_us <= kFastUnusedCloseUs) {
    notify_store_unused_fast_closes_.fetch_add(1, std::memory_order_relaxed);
    uint32_t streak =
        notify_store_unused_streak_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (streak >= kBackoffTriggerStreak) {
      uint64_t now_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      notify_store_backoff_until_us_.store(now_us + kBackoffCooldownUs,
                                           std::memory_order_relaxed);
      notify_store_unused_streak_.store(0, std::memory_order_relaxed);
    }
  } else {
    notify_store_unused_streak_.store(0, std::memory_order_relaxed);
  }
}

void OssFs::run_reverse_invalidate() {
  INIT_PHOTON();

  bool reverse_invalidate_forcefully = false;

  auto thread_func = [&]() {
    uint64_t interval = options_.inode_cache_eviction_interval_ms * 1000;

    FAULT_INJECTION(FI_Reverse_Invalidate_Inode_Forcefully,
                    [&]() { reverse_invalidate_forcefully = true; });
    if (!reverse_invalidate_forcefully) {
      if (fuse_se_ == nullptr && !has_virtio_notify_transport()) {
        return interval;
      }
    }

    thread_local bool support_fuse_invalidate = true;
    if (!support_fuse_invalidate) return interval;

    if (MemoryPressureMonitor::instance().cached_level() ==
        MemoryPressureMonitor::Level::kHigh) {
      (void)prune_kernel_inodes(256);
    }

    int r = for_each_evictable_inodes(
        get_inode_eviction_threshold(), [this](const DentryView &dentry) {
          return this->reverse_invalidate_kernel_entry(dentry);
        });

    // ENOSYS: kernel does not support fuse_lowlevel_notify_inval_entry
    // EBADF: already unmounted
    if (r == -ENOSYS || r == -EBADF) {
      support_fuse_invalidate = false;
    }

    return interval;
  };

  if (get_inode_eviction_threshold() > 0 &&
      options_.inode_cache_eviction_interval_ms > 0) {
    photon::Timer timer(options_.inode_cache_eviction_interval_ms * 1000,
                        thread_func, true);
    while (!is_stopping_) AUTO_USLEEP(100000);
  }
}

void OssFs::invalidate_cloud_drive_paths(
    const std::vector<std::string> &paths) {
  if (paths.empty()) return;

  struct InvalTarget {
    uint64_t parent_nodeid = 0;
    uint64_t nodeid = 0;
    std::string name;
    std::string full_path;
    bool parent_refresh_only = false;
  };
  std::vector<InvalTarget> targets;
  std::unordered_set<uint64_t> seen_nodeids;

  bool full_reset = false;
  for (const auto &p : paths) {
    if (p == "/") {
      full_reset = true;
      break;
    }
  }

  {
    // P24 (P1-6): On remote metadata change invalidation, preserve stashed
    // readdir pagination cookies while clearing stale entry attributes.
    std::lock_guard<std::mutex> dlk(stateless_dh_mu_);
    for (auto &ent : stateless_dh_lru_) {
      if (ent.dh && ent.dh->session_cache_mutable()) {
        (void)ent.dh->session_cache_mutable()->invalidate_attributes_only();
      }
    }
  }
  {
    std::lock_guard<std::mutex> lock(inodes_map_lck_);
    if (full_reset) {
      if (mp_inode_ && seen_nodeids.insert(mp_inode_->nodeid).second) {
        targets.push_back({0, mp_inode_->nodeid, "", "/"});
      }
      for (const auto &kv : global_inodes_map_) {
        Inode *inode = kv.second;
        if (!inode || inode->nodeid == kMountPointNodeId) continue;
        if (seen_nodeids.insert(inode->nodeid).second) {
          // P29 (P0-17): Reconstruct canonical full path under `inodes_map_lck_`
          // so `evict_inode_cache()` receives the exact cache key on full_reset
          // instead of bare filename `fi->name`!
          std::vector<std::string_view> comps;
          size_t depth = 0;
          for (Inode *cur = inode;
               cur && cur->nodeid != kMountPointNodeId && depth < 512;
               cur = cur->parent, ++depth) {
            comps.push_back(cur->name);
          }
          std::string reconstructed = "/";
          for (auto cit = comps.rbegin(); cit != comps.rend(); ++cit) {
            if (reconstructed.size() > 1) reconstructed.push_back('/');
            reconstructed.append(cit->data(), cit->size());
          }
          targets.push_back({inode->parent_nodeid, inode->nodeid, inode->name,
                             std::move(reconstructed)});
        }
      }
    } else {
      for (const auto &raw_path : paths) {
        Inode *cur = mp_inode_;
        size_t pos = 0;
        while (pos < raw_path.size() && raw_path[pos] == '/') pos++;
        while (cur && cur->is_dir() && pos < raw_path.size()) {
          size_t slash = raw_path.find('/', pos);
          if (slash == std::string::npos) slash = raw_path.size();
          std::string_view comp(raw_path.data() + pos, slash - pos);
          Inode *child = static_cast<DirInode *>(cur)->find_child_node(comp);
          if (!child) {
            // Even when the leaf isn't cached yet, expire the parent dir's
            // attr/readdir cache (including root '/') so new remote files
            // become visible immediately. Mark `parent_refresh_only = true` so
            // we only invalidate the parent's inode/readdir cache and NEVER
            // unhash the parent's own dentry (which would turn active shells'
            // cwd into `(deleted)` and break `getcwd()` with `-ENOENT`).
            if (seen_nodeids.insert(cur->nodeid).second) {
              targets.push_back(
                  {cur->parent_nodeid, cur->nodeid, cur->name, "", true});
            }
            cur = nullptr;
            break;
          }
          cur = child;
          pos = slash + 1;
        }
        if (cur && seen_nodeids.insert(cur->nodeid).second) {
          targets.push_back(
              {cur->parent_nodeid, cur->nodeid, cur->name, raw_path, false});
        }
        if (cur && cur->parent &&
            seen_nodeids.insert(cur->parent->nodeid).second) {
          targets.push_back({cur->parent->parent_nodeid, cur->parent->nodeid,
                             cur->parent->name, "", true});
        }
      }
    }
  }

  // On full_reset (SIGHUP / cd-forget / remote delta reset), bump the kernel
  // FUSE epoch once in O(1) to expire every cached dentry/attr across the
  // mountpoint without issuing N per-entry notifications.
  bool epoch_bumped = false;
  if (full_reset && fuse_se_ != nullptr) {
    int er = notify_kernel_increment_epoch();
    if (er == 0) {
      epoch_bumped = true;
      LOG_INFO("FUSE notify_increment_epoch succeeded for full cache reset");
    }
  }

  // Clear negative & staged inode caches for invalidated paths so stale
  // -ENOENT or stale pre-update attributes cannot resurrect (H14).
  if (negative_cache_) {
    if (full_reset) {
      negative_cache_->clear();
    } else {
      for (const auto &raw_path : paths) {
        if (raw_path.empty()) continue;
        std::string norm = (raw_path.front() == '/') ? raw_path : ("/" + raw_path);
        negative_cache_->erase(norm);
        if (norm.size() > 1 && norm.back() == '/') norm.pop_back();
        negative_cache_->erase_by_prefix(norm + "/");
      }
    }
  }
  if (staged_inodes_cache_ && full_reset) {
    staged_inodes_cache_->clear();
  }

  for (const auto &t : targets) {
    bool inval_file_pages = false;
    bool is_dir = false;
    if (staged_inodes_cache_ && !full_reset && t.parent_nodeid != 0 &&
        !t.name.empty()) {
      staged_inodes_cache_->erase(t.parent_nodeid, t.name);
    }
    auto ref = get_inode_ref(t.nodeid, InodeRefPathType::kPathTypeNone);
    if (ref.inode) {
      {
        std::unique_lock<std::shared_mutex> wl(ref.inode->inode_lock);
        ref.inode->attr_time = 0;
        // P29 (P0-17): Clear xattr empty fast-path hints AND per-node xattr
        // cache across ALL invalidated targets (including directories/symlinks)!
        ref.inode->clear_xattr_empty_hints();
        sub_->xattr_cache_.invalidate_node(t.nodeid);
        if (ref.inode->is_dir()) {
          is_dir = true;
          auto *di = static_cast<DirInode *>(ref.inode);
          di->name_cache.invalidate();
          di->kernel_readdir_cache_time = {};
          di->stateless_eof_off.store(-1, std::memory_order_release);
          di->stateless_eof_ms.store(0, std::memory_order_release);
        } else if (ref.inode->is_file()) {
          auto *fi = static_cast<FileInode *>(ref.inode);
          if (!fi->is_dirty) {
            evict_inode_cache(
                fi, t.full_path.empty() ? std::string_view(fi->name)
                                        : std::string_view(t.full_path));
            fi->etag = CompactEtag{};
            fi->invalidate_data_cache = true;
            fi->renew_object_epoch();
            inval_file_pages = true;
          }
        }
      }
      return_inode_ref(ref);
    }
    if (inval_file_pages) {
      notify_passthrough_invalidate(t.nodeid);
    }
    if (is_dir) {
      evict_stateless_dir_handle(t.nodeid);
    }
    const bool use_virtio_notify =
        (fuse_se_ == nullptr) && has_virtio_notify_transport();
    if (fuse_se_ != nullptr || use_virtio_notify) {
      if (inval_file_pages || is_dir) {
        if (use_virtio_notify) {
          // Virtio-FS Notification Queue pushes non-blockingly into the guest
          // notify virtqueue ring (no kernel folio self-deadlock).
          (void)notify_kernel_inval_inode(t.nodeid, 0, 0);
        } else {
          // Under native /dev/fuse (including FUSE_CAP_NO_OPENDIR_SUPPORT),
          // dispatch kernel page-cache/attr invalidation asynchronously on the
          // dedicated non-FUSE notification worker to avoid kernel folio
          // self-deadlock while concurrent FUSE_READ holds a folio lock.
          enqueue_async_notify_inval_inode(t.nodeid, 0, 0);
        }
      }
      if (!epoch_bumped && !t.parent_refresh_only &&
          t.nodeid != kMountPointNodeId && t.parent_nodeid != 0 &&
          !t.name.empty()) {
        // Never emit FUSE_NOTIFY_DELETE while `t.nodeid` remains live
        // (non-stale) in OssFs's inode table, or when deletion is merely
        // inferred from an IdPathCache miss (`try_is_cached_present() == 0`).
        // On providers with `provider_allows_dups` (e.g. Google Drive),
        // `IdPathCache::apply_remote_change()` evicts modified/newly-created
        // entries on every change event; sending `fuse_lowlevel_notify_delete`
        // marks the kernel's `struct inode` with `S_DEAD` (`IS_DEADDIR`), and
        // even `fuse_lowlevel_notify_inval_entry` calls `d_drop()` on live
        // directories, turning active shells' `cwd` into `(deleted)` and
        // breaking `getcwd(2)` (e.g. `git clone`) with `-ENOENT`.
        // For directories (`is_dir`), ALWAYS prefer `expire_only = true`
        // (`FUSE_NOTIFY_EXPIRE_ENTRY`) so the next LOOKUP revalidates remotely
        // without unhashing live working directories.
        bool cache_missing = false;
        if (!full_reset && !is_dir && is_cloud_drive_mode() &&
            !t.full_path.empty()) {
          if (get_obj_store_direct()->try_is_cached_present(t.full_path) == 0) {
            cache_missing = true;
          }
        }
        const bool expire_only = is_dir || (!full_reset && !cache_missing);
        reverse_invalidate_kernel_entry(
            DentryView{t.parent_nodeid, t.nodeid, t.name}, expire_only);
      }
    }
  }
}

void OssFs::run_health_check() {
  INIT_PHOTON();

  uint64_t interval = 30000000;
  if (is_cloud_drive_mode()) {
    uint64_t rec = PERFORM_BACKGROUND_OBJ_REQUEST(
        this, recommended_health_check_interval_us);
    if (rec > 0 && rec < interval) interval = rec;
  }
  const uint64_t periodic_sync_us =
      options_.periodic_sync_interval_sec > 0
          ? options_.periodic_sync_interval_sec * 1000000ULL
          : 0ULL;
  if (periodic_sync_us > 0 && periodic_sync_us < interval) {
    interval = periodic_sync_us;
  }
  // P25 (P2-3) + P28 (P2-5): Wire PeriodicTaskScheduler with deterministic
  // FNV-1a phase offsets so periodic maintenance (log rotation, idle prefetch
  // demotion, coalesced lock lease renewal) is centrally scheduled and
  // staggered across co-located mounts.
  const std::string phase_key =
      std::to_string(static_cast<unsigned long long>(::getpid())) + ":" +
      options_.temp_dir;
  const uint64_t report_phase_us =
      stable_report_phase_sec(phase_key, 30ULL) * 1000000ULL;
  uint64_t last_sysinfo_us = 0;
  uint64_t last_periodic_sync_us = 0;

  PeriodicTaskScheduler maintenance_sched;
  const uint64_t start_now_ms = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  maintenance_sched.add_task(
      "prefetch_idle_demote", 30000ULL,
      []() {
        // P38-3: Bound per-tick disk spill bursts to 1 block per tick.
        (void)SharedPrefetchPool::global().demote_idle_ram_blocks(
            SharedPrefetchPool::kDefaultIdleDemoteMs, {}, 0,
            /*max_spill_blocks=*/1);
      },
      stable_report_phase_sec(phase_key + ":prefetch", 30ULL) * 1000ULL,
      start_now_ms);
  if (!options_.readonly && is_cloud_drive_mode()) {
    // P38-5: Periodically flush coalesced dirty parent-directory mtimes without
    // overriding explicit `utimensat()` timestamps.
    maintenance_sched.add_task(
        "parent_meta_coalescer_flush", 2000ULL,
        [this]() { flush_parent_meta_coalescer(/*force_all=*/false); },
        0ULL, start_now_ms);
  }
  // P47-5: Wire real backend lock lease renewal callback (invoking backend
  // set_lock() when supported, or probing clean remote object liveness) and
  // unregister on health-check exit so no dangling `this` outlives OssFs.
  PosixLockManager::global().set_lease_renew_fn(
      [this](const std::vector<uint64_t> &inodes) -> bool {
        if (is_stopping_.load(std::memory_order_acquire)) return false;
        bool all_ok = true;
        size_t renewed_locks = 0;
        size_t failed_locks = 0;
        for (uint64_t ino : inodes) {
          std::string path;
          bool is_dirty_or_hidden = false;
          {
            InodeRef ref = get_inode_ref(ino, InodeRefPathType::kPathTypeRead);
            DEFER(return_inode_ref(ref));
            if (!ref.inode) continue;
            std::shared_lock<std::shared_mutex> rl(ref.inode->inode_lock);
            if (ref.inode->is_stale) continue;
            path = ref.inode_path;
            is_dirty_or_hidden =
                ref.inode->is_hidden.load(std::memory_order_acquire) ||
                (ref.inode->is_file() &&
                 static_cast<FileInode *>(ref.inode)->is_dirty);
          }
          if (path.empty()) continue;
          auto active_locks = PosixLockManager::global().locks_for_inode(ino);
          if (active_locks.empty()) continue;

          bool store_supports_lock = true;
          for (const auto &lrec : active_locks) {
            const int16_t store_ltype =
                (lrec.type == F_WRLCK)
                    ? static_cast<int16_t>(LockType::WrLock)
                    : static_cast<int16_t>(LockType::RdLock);
            const int64_t lock_len =
                (lrec.end == PosixLockManager::kEndOfFile)
                    ? 0
                    : static_cast<int64_t>(lrec.end - lrec.start + 1ULL);
            int lr = PERFORM_BACKGROUND_OBJ_REQUEST(
                this, set_lock, path, static_cast<int64_t>(lrec.start),
                lock_len, store_ltype, static_cast<int64_t>(lrec.pid),
                lrec.owner);
            if (lr == -ENOSYS || lr == -EOPNOTSUPP) {
              store_supports_lock = false;
              break;
            }
            if (lr < 0) {
              all_ok = false;
              ++failed_locks;
              PosixLockManager::global().mark_lease_lost(ino, lrec.owner);
              LOG_WARN(
                  "POSIX lock lease renewal failed for nodeid=` path=` "
                  "owner=` err=`; fencing I/O with -EIO",
                  ino, path, lrec.owner, lr);
            } else {
              PosixLockManager::global().clear_lease_lost(ino, lrec.owner);
              ++renewed_locks;
            }
          }
          if (!store_supports_lock && !is_dirty_or_hidden) {
            ObjHeaderMeta meta;
            int hr = PERFORM_BACKGROUND_OBJ_REQUEST(this, head_object, path,
                                                    meta);
            if (hr == 0) {
              renewed_locks += active_locks.size();
            } else if (hr == -ENOENT) {
              LOG_WARN(
                  "POSIX lock lease probe: backing object missing for "
                  "nodeid=` path=`",
                  ino, path);
            } else if (hr != -ENOSYS && hr != -EOPNOTSUPP) {
              all_ok = false;
              ++failed_locks;
              LOG_WARN(
                  "POSIX lock lease backend probe failed for nodeid=` path=` "
                  "err=`",
                  ino, path, hr);
            }
          }
        }
        if (renewed_locks > 0 || failed_locks > 0) {
          LOG_DEBUG(
              "Coalesced POSIX lock lease renewal: inodes=` renewed=` "
              "failed=`",
              inodes.size(), renewed_locks, failed_locks);
        }
        return all_ok;
      });
  DEFER({ PosixLockManager::global().set_lease_renew_fn(nullptr); });

  maintenance_sched.add_task(
      "posix_lock_lease_renew", PosixLockManager::kDefaultLeaseMs / 2,
      []() {
        size_t renewed = PosixLockManager::global().renew_coalesced_leases(
            PosixLockManager::kDefaultLeaseMs / 2);
        if (renewed > 0) {
          LOG_DEBUG(
              "Coalesced POSIX lock lease tick renewed ` active inode(s)",
              renewed);
        }
      },
      0ULL, start_now_ms);
  if (!options_.log_dir.empty() && options_.log_dir != "/dev/stdout" &&
      options_.log_dir != "syslog") {
    maintenance_sched.add_task(
        "log_cleaner", 600ULL * 1000ULL,
        [log_dir = options_.log_dir]() {
          LogCleaner::Policy pol;
          pol.max_file_count = 128;
          pol.active_log_basename = "ossfs2.log";
          std::string scan_dir = log_dir;
          {
            uid_t uid = ::getuid();
            struct passwd pwd {};
            struct passwd *res = nullptr;
            char pbuf[1024];
            std::string sub;
            if (::getpwuid_r(uid, &pwd, pbuf, sizeof(pbuf), &res) == 0 &&
                res != nullptr && res->pw_name != nullptr) {
              sub = join_paths(log_dir, std::string(res->pw_name));
            } else {
              sub = join_paths(log_dir, std::to_string(uid));
            }
            struct stat st {};
            if (::stat(sub.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
              scan_dir = std::move(sub);
            }
          }
          (void)LogCleaner::clean_directory(scan_dir, pol);
        },
        stable_report_phase_sec(phase_key + ":log", 600ULL) * 1000ULL,
        start_now_ms);
  }
  maintenance_sched.add_task(
      "mmap_node_table_checkpoint", 60ULL * 1000ULL,
      [this]() {
        if (!mmap_node_table_ || !mmap_node_table_->is_open()) return;
        (void)mmap_node_table_->checkpoint();
        for (size_t tier = 0; tier < ThreeTierNamePool::kNumTiers; ++tier) {
          (void)mmap_node_table_->compact_name_pool_tier(tier);
        }
        // P47-2: Incremental budgeted reclamation of freed MmapNodeTable pages.
        (void)mmap_node_table_->reclaim_free_pages(4ULL * 1024 * 1024);
      },
      stable_report_phase_sec(phase_key + ":mmap", 60ULL) * 1000ULL,
      start_now_ms);
  // P49 (P0-A19 / W09): Periodically release idle O_DIRECTORY probe FDs so
  // cache/staging volumes can be unmounted cleanly without -EBUSY.
  maintenance_sched.add_task(
      "disk_probe_release_idle_fds", 60ULL * 1000ULL,
      []() { (void)DiskQuotaProbeService::global().release_idle_fds(60000); },
      stable_report_phase_sec(phase_key + ":diskfd", 60ULL) * 1000ULL,
      start_now_ms);
  // P49 (P0-A28): Offload periodic maintenance callbacks onto a bounded async
  // worker pool so slow RPC/checkpoint/log tasks never starve peer tasks.
  maintenance_sched.enable_async_workers(2);
  DEFER(maintenance_sched.stop_async_workers());

  auto thread_func = [&]() {
    uint64_t now_us = std::chrono::duration_cast<std::chrono::microseconds>(
                          std::chrono::steady_clock::now().time_since_epoch())
                          .count();
    if (last_sysinfo_us == 0) {
      last_sysinfo_us =
          (now_us > report_phase_us) ? (now_us - report_phase_us) : now_us;
    }
    if (now_us >= last_sysinfo_us &&
        now_us - last_sysinfo_us >= 30000000ULL) {
      last_sysinfo_us = now_us;
      uint64_t inode_count = 0;
      {
        std::lock_guard<std::mutex> lock(inodes_map_lck_);
        inode_count = global_inodes_map_.size();
      }

      LOG_INFO("[SystemInfo] inode count: `, memory: ` KiByte.", inode_count,
               get_physical_memory_KiB());
      LOG_INFO("[SystemInfo] active file handles: `",
               active_file_handles_.load());
      if (write_mode() == WriteMode::Random) {
        uint64_t usage = staging_disk_usage_.load(std::memory_order_relaxed);
        // clang-format off
        LOG_INFO(
            "[SystemInfo] staging disk usage: ` bytes (` MiB), free space threshold: ` bytes",
            usage, usage >> 20, options_.temp_dir_free_bytes);
        // clang-format on
      }
      if (enable_staged_cache()) {
        staged_inodes_cache_->print_staged_cache_status();
      }
      const bool can_prune =
          (fuse_se_ != nullptr) || has_virtio_notify_transport();
      if (can_prune &&
          MemoryPressureMonitor::instance().level() ==
              MemoryPressureMonitor::Level::kHigh) {
        (void)prune_kernel_inodes(256);
      }
      // P21 (P1-3) + P24 (P1-4): Wire NodeTableReclaimer hysteresis sweep
      // across both native FUSE and VirtioFS/VDUSE notification transports.
      (void)sub_->node_reclaimer_.maybe_sweep(
          [this, can_prune](uint64_t target_nodes,
                            uint64_t /*target_bytes*/)
              -> std::pair<uint64_t, uint64_t> {
            size_t cap = static_cast<size_t>(
                std::min<uint64_t>(std::max<uint64_t>(target_nodes, 64), 512));
            int pruned = can_prune ? prune_kernel_inodes(cap) : 0;
            uint64_t n = pruned > 0 ? static_cast<uint64_t>(pruned) : 0;
            return {n, n * sizeof(FileInode)};
          });
      if (!options_.temp_dir.empty()) {
        DiskMonitor::Snapshot dm;
        if (DiskMonitor::global().sample_path(options_.temp_dir, &dm) &&
            (dm.space_low || dm.inodes_low)) {
          LOG_WARN(
              "[DiskMonitor] staging dir ` resource low: free_bytes_pct=`% "
              "free_inodes_pct=`% (avail_inodes=`/`)",
              options_.temp_dir,
              static_cast<int>(dm.free_bytes_ratio * 100.0),
              static_cast<int>(dm.free_inodes_ratio * 100.0),
              dm.avail_inodes, dm.total_inodes);
        }
      }
    }
    if (periodic_sync_us > 0 && !options_.readonly &&
        (last_periodic_sync_us == 0 ||
         now_us - last_periodic_sync_us >= periodic_sync_us)) {
      last_periodic_sync_us = now_us;
      run_periodic_sync_dirty_inodes();
    }
    if (is_cloud_drive_mode() && !options_.readonly) {
      PERFORM_BACKGROUND_OBJ_REQUEST(this, recover_pending_uploads);
    }
    // P17 (P0-3): Startup replay of any crash-orphaned UnlinkIntentJournal
    // hidden keys, periodic drain of due HiddenDeleteQueue backoff items, and
    // periodic 60s idle SharedPrefetchPool RAM -> O_TMPFILE demotion.
    if (!options_.readonly) {
      bool expected_replay = false;
      if (unlink_journal_replayed_.compare_exchange_strong(
              expected_replay, true, std::memory_order_acq_rel)) {
        (void)replay_unlink_intent_journal_once();
      }
      (void)drain_hidden_deletes_once();
    }
    // P28 (P2-5) + P49 (P0-A28): Drive PeriodicTaskScheduler asynchronously.
    (void)maintenance_sched.tick_async(now_us / 1000ULL);
    if (is_cloud_drive_mode()) {
      std::vector<std::string> pending_inval;
      if (PERFORM_BACKGROUND_OBJ_REQUEST(this, drain_pending_invalidations,
                                         &pending_inval) &&
          !pending_inval.empty()) {
        invalidate_cloud_drive_paths(pending_inval);
      }
      std::vector<std::string> changed_paths;
      int sr = PERFORM_BACKGROUND_OBJ_REQUEST(this, sync_remote_changes,
                                              &changed_paths, false);
      if (sr == 0 && !changed_paths.empty()) {
        invalidate_cloud_drive_paths(changed_paths);
      }
      PERFORM_BACKGROUND_OBJ_REQUEST(this, flush_background_work, false);
    }

    return interval;
  };

  LOG_INFO("Start health check");

  photon::Timer timer(interval, thread_func, true);
  uint32_t fast_inval_ticks = 0;
  while (!is_stopping_) {
    AUTO_USLEEP(100000);
    // Drain SIGHUP / UDS admin invalidations promptly (~200 ms) even when
    // change_poll_interval_sec == 0 and health_check timer runs every 30 s.
    if (!is_stopping_ && is_cloud_drive_mode() && (++fast_inval_ticks & 1U) == 0) {
      std::vector<std::string> pending_inval;
      if (PERFORM_BACKGROUND_OBJ_REQUEST(this, drain_pending_invalidations,
                                         &pending_inval) &&
          !pending_inval.empty()) {
        invalidate_cloud_drive_paths(pending_inval);
      }
    }
  }
}

size_t OssFs::run_periodic_sync_dirty_inodes() {
  if (is_hdfs_mode() || options_.readonly || is_stopping_) return 0;
  auto dirty_ids = get_dirty_and_write_pt_nodeids();
  if (dirty_ids.empty()) return 0;

  const bool random_mode = (write_mode() == WriteMode::Random);
  size_t flushed = 0;
  for (uint64_t nodeid : dirty_ids) {
    if (is_stopping_) break;
    InodeRef ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    DEFER(return_inode_ref(ref));
    if (!ref.inode || ref.inode->is_stale || !ref.inode->is_file()) continue;

    FileInode *finode = static_cast<FileInode *>(ref.inode);
    // Non-blocking try_to_lock ensures background periodic_sync never stalls
    // active foreground writes; busy inodes are retried on the next interval.
    std::unique_lock<std::shared_mutex> wl(finode->inode_lock,
                                           std::try_to_lock);
    if (!wl.owns_lock()) continue;
    if (finode->is_unlinked_tmpfile) continue;

    if (!random_mode && finode->dirty_fh) {
      int r = finode->dirty_fh->fdatasync_lock_held();
      if (r == 0) {
        flushed++;
      } else {
        LOG_WARN("periodic_sync: fdatasync failed for nodeid `, err `", nodeid,
                 r);
      }
    } else if (random_mode &&
               ((finode->rw_ctx &&
                 (finode->is_dirty ||
                  finode->rw_ctx->write_passthrough_active)) ||
                (is_cloud_drive_mode() && finode->has_pending_meta()))) {
      // Skip streaming-eligible uploads so periodic_sync neither interferes
      // with active chunk streaming nor prematurely disables zero-disk
      // streaming by flushing a partial initial buffer as a full put_object.
      if (finode->rw_ctx && finode->rw_ctx->stream_eligible) continue;
      std::string target_path = ref.inode_path;
      if (finode->rw_ctx) {
        if (!ref.inode_path.empty() &&
            finode->rw_ctx->upload_path != ref.inode_path) {
          finode->rw_ctx->upload_path = ref.inode_path;
        }
        target_path = finode->rw_ctx->upload_path;
        if (finode->rw_ctx->staging_fd >= 0) {
          (void)::fdatasync(finode->rw_ctx->staging_fd);
        }
      }
      if (target_path.empty()) continue;
      const uint64_t epoch_before = finode->current_object_epoch();
      const bool had_pending_meta = finode->has_pending_meta();
      auto writer = create_oss_writer(this, target_path, finode, /*flags=*/0);
      int r = writer->open();
      if (r < 0) {
        LOG_WARN("periodic_sync: writer open failed for nodeid `, err `",
                 nodeid, r);
        continue;
      }
      DEFER(writer->close());
      r = writer->flush();
      if (r == 0) {
        if (finode->current_object_epoch() != epoch_before ||
            (had_pending_meta && !finode->has_pending_meta())) {
          flushed++;
        }
      } else {
        LOG_WARN("periodic_sync: writer flush failed for nodeid `, err `",
                 nodeid, r);
      }
    }
  }
  if (flushed > 0) {
    periodic_sync_flushed_count_.fetch_add(flushed, std::memory_order_relaxed);
    LOG_INFO("periodic_sync flushed ` dirty inode(s)", flushed);
  }
  return flushed;
}

void OssFs::flush_parent_meta_coalescer(bool force_all) {
  if (options_.readonly || !is_cloud_drive_mode()) return;
  auto due_paths = sub_->parent_meta_coalescer_.drain_due_parents(force_all);
  for (const auto &dir_path : due_paths) {
    if (dir_path.empty()) continue;
    struct timespec mt {};
    bool is_explicit = false;
    if (!sub_->parent_meta_coalescer_.peek_ryow_mtime(dir_path, &mt, &is_explicit)) {
      continue;
    }
    if (is_explicit || mt.tv_sec <= 0) continue;
    int64_t mtime_ms = static_cast<int64_t>(mt.tv_sec) * 1000LL +
                       static_cast<int64_t>(mt.tv_nsec) / 1000000LL;
    if (mtime_ms > 0) {
      int sr = PERFORM_BACKGROUND_OBJ_REQUEST(this, set_times, dir_path,
                                              mtime_ms, 0);
      if (sr == 0) {
        sub_->parent_meta_coalescer_.clear_ryow_overlay(dir_path);
      } else if (!force_all && sr != -ENOENT && sr != -ENOTSUP &&
                 sr != -EOPNOTSUPP) {
        // P68 (G63-P1-11): Re-enqueue transient failure so parent directory
        // mtime is retried on the next coalescer tick instead of silently lost.
        (void)sub_->parent_meta_coalescer_.record_dirty_parent(dir_path, 0, &mt);
      }
    }
  }
}

int OssFs::flush_all_dirty_inodes() {
  flush_parent_meta_coalescer(/*force_all=*/true);
  if (is_hdfs_mode() || options_.readonly) return 0;
  auto dirty_ids = get_dirty_and_write_pt_nodeids();
  if (dirty_ids.empty()) return 0;

  const bool random_mode = (write_mode() == WriteMode::Random);
  int first_err = 0;
  for (uint64_t nodeid : dirty_ids) {
    InodeRef ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    DEFER(return_inode_ref(ref));
    if (!ref.inode || ref.inode->is_stale || !ref.inode->is_file()) continue;

    FileInode *finode = static_cast<FileInode *>(ref.inode);
    std::unique_lock<std::shared_mutex> wl(finode->inode_lock);
    if (finode->is_unlinked_tmpfile) continue;
    int r = 0;
    if (!random_mode && finode->dirty_fh) {
      r = finode->dirty_fh->fdatasync_lock_held();
    } else if (random_mode &&
               ((finode->rw_ctx &&
                 (finode->is_dirty ||
                  finode->rw_ctx->write_passthrough_active)) ||
                (is_cloud_drive_mode() && finode->has_pending_meta()))) {
      std::string target_path = ref.inode_path;
      if (finode->rw_ctx) {
        if (!ref.inode_path.empty() &&
            finode->rw_ctx->upload_path != ref.inode_path) {
          finode->rw_ctx->upload_path = ref.inode_path;
        }
        target_path = finode->rw_ctx->upload_path;
      }
      if (!target_path.empty()) {
        auto writer = create_oss_writer(this, target_path, finode, /*flags=*/0);
        r = writer->open();
        if (r == 0) {
          DEFER(writer->close());
          r = writer->flush();
        }
      }
    }
    if (r < 0 && first_err == 0) {
      first_err = r;
    }
  }
  return first_err;
}

int OssFs::sync_dirty_inodes_bounded(uint64_t budget_ms,
                                     uint64_t *flushed_out,
                                     uint64_t *remaining_out) {
  if (flushed_out) *flushed_out = 0;
  if (remaining_out) *remaining_out = 0;
  if (is_hdfs_mode() || options_.readonly) return 0;
  auto dirty_ids = get_dirty_and_write_pt_nodeids();
  if (dirty_ids.empty()) return 0;

  const auto deadline =
      std::chrono::steady_clock::now() +
      std::chrono::milliseconds(std::max<uint64_t>(1, budget_ms));
  const bool random_mode = (write_mode() == WriteMode::Random);
  int first_err = 0;
  uint64_t flushed = 0;
  size_t processed = 0;
  for (; processed < dirty_ids.size(); ++processed) {
    if (processed > 0 && std::chrono::steady_clock::now() >= deadline) {
      break;
    }
    uint64_t nodeid = dirty_ids[processed];
    InodeRef ref = get_inode_ref(nodeid, InodeRefPathType::kPathTypeRead);
    DEFER(return_inode_ref(ref));
    if (!ref.inode || ref.inode->is_stale || !ref.inode->is_file()) continue;

    FileInode *finode = static_cast<FileInode *>(ref.inode);
    std::unique_lock<std::shared_mutex> wl(finode->inode_lock, std::try_to_lock);
    if (!wl.owns_lock()) continue;
    if (finode->is_unlinked_tmpfile) continue;
    int r = 0;
    bool did_flush = false;
    if (!random_mode && finode->dirty_fh) {
      r = finode->dirty_fh->fdatasync_lock_held();
      did_flush = true;
    } else if (random_mode &&
               ((finode->rw_ctx &&
                 (finode->is_dirty ||
                  finode->rw_ctx->write_passthrough_active)) ||
                (is_cloud_drive_mode() && finode->has_pending_meta()))) {
      std::string target_path = ref.inode_path;
      if (finode->rw_ctx) {
        if (!ref.inode_path.empty() &&
            finode->rw_ctx->upload_path != ref.inode_path) {
          finode->rw_ctx->upload_path = ref.inode_path;
        }
        target_path = finode->rw_ctx->upload_path;
      }
      if (!target_path.empty()) {
        auto writer = create_oss_writer(this, target_path, finode, /*flags=*/0);
        r = writer->open();
        if (r == 0) {
          DEFER(writer->close());
          r = writer->flush();
        }
        did_flush = true;
      }
    }
    if (r < 0 && first_err == 0) {
      first_err = r;
    } else if (did_flush && r == 0) {
      flushed++;
    }
  }
  const auto still_dirty = get_dirty_and_write_pt_nodeids();
  if (flushed_out) *flushed_out = flushed;
  if (remaining_out) *remaining_out = still_dirty.size();
  return first_err;
}

void OssFs::export_upgrade_inodes(
    std::vector<UpgradeInodeSnapshot> *out_inodes, uint64_t *out_next_nodeid) {
  if (out_inodes) out_inodes->clear();
  std::lock_guard<std::mutex> lk(inodes_map_lck_);
  if (out_next_nodeid) {
    uint64_t next_nid = id_manager_ ? id_manager_->peek_next_id() : 2;
    if (persistent_nodeid_mgr_) {
      next_nid = std::max(next_nid, persistent_nodeid_mgr_->peek_next_id());
    }
    *out_next_nodeid = next_nid;
  }
  if (!out_inodes || !mp_inode_) return;

  auto fill_snapshot = [](Inode *child, UpgradeInodeSnapshot *snap) {
    snap->nodeid = child->nodeid;
    snap->parent_nodeid = child->parent_nodeid;
    snap->name = child->name;
    snap->type = static_cast<uint8_t>(child->type);
    snap->size = child->attr.size;
    snap->mtime_sec = static_cast<int64_t>(child->attr.mtime.tv_sec);
    snap->mtime_nsec = static_cast<int64_t>(child->attr.mtime.tv_nsec);
    snap->mode = static_cast<uint32_t>(child->get_mode());
    snap->uid = static_cast<uint32_t>(child->get_uid());
    snap->gid = static_cast<uint32_t>(child->get_gid());
    snap->lookup_cnt = child->lookup_cnt;
    snap->is_hidden = child->is_hidden.load(std::memory_order_acquire);
    snap->object_epoch = child->current_object_epoch();
    snap->binding_epoch = child->current_binding_epoch();
    snap->nlink = child->cached_nlink;
    if (child->posix_ext) {
      snap->rdev = static_cast<uint64_t>(child->posix_ext->rdev);
      snap->atime_sec = static_cast<int64_t>(child->posix_ext->atime.tv_sec);
      snap->atime_nsec = static_cast<int64_t>(child->posix_ext->atime.tv_nsec);
      if (child->posix_ext->has_ctime) {
        snap->ctime_sec = static_cast<int64_t>(child->posix_ext->ctime.tv_sec);
        snap->ctime_nsec = static_cast<int64_t>(child->posix_ext->ctime.tv_nsec);
      }
    }
    if (child->is_file()) {
      auto *fi = static_cast<FileInode *>(child);
      snap->etag = fi->etag.to_string();
      snap->is_unlinked_tmpfile = fi->is_unlinked_tmpfile;
      snap->promoted_hidden_path = fi->promoted_hidden_path;
    }
    if (child->has_retained_detached_meta()) {
      snap->has_retained_meta = true;
      snap->retained_symlink_target = child->retained_meta->symlink_target;
      snap->retained_xattrs.reserve(child->retained_meta->xattrs.size());
      for (const auto &kv : child->retained_meta->xattrs) {
        snap->retained_xattrs.emplace_back(kv.first, kv.second);
      }
    }
  };

  std::unordered_set<uint64_t> exported_ids;
  std::vector<DirInode *> queue;
  if (mp_inode_->is_dir()) {
    queue.push_back(static_cast<DirInode *>(mp_inode_));
  }
  for (size_t qi = 0; qi < queue.size(); ++qi) {
    DirInode *dir = queue[qi];
    dir->children.for_each([&](Inode *child) {
      if (!child || child->is_stale || child->is_hidden) return;
      UpgradeInodeSnapshot snap;
      fill_snapshot(child, &snap);
      exported_ids.insert(child->nodeid);
      out_inodes->push_back(std::move(snap));
      if (child->is_dir()) {
        queue.push_back(static_cast<DirInode *>(child));
      }
    });
  }
  // P24 (P1-6): Also export live open hidden/unlinked/retained-meta inodes
  // (e.g. open-unlinked files or O_TMPFILE handles) so live migration preserves
  // fstat/fgetxattr/read without tombstoning them.
  for (const auto &kv : global_inodes_map_) {
    Inode *child = kv.second;
    if (!child || child->nodeid == kMountPointNodeId) continue;
    if (exported_ids.count(child->nodeid) != 0) continue;
    bool keep = false;
    if (child->is_file()) {
      const auto *fi = static_cast<const FileInode *>(child);
      keep = (fi->open_ref_cnt > 0) &&
             (fi->is_hidden.load(std::memory_order_acquire) ||
              fi->is_unlinked_tmpfile || fi->has_retained_detached_meta());
    } else if (child->has_retained_detached_meta()) {
      keep = true;
    }
    if (!keep) continue;
    UpgradeInodeSnapshot snap;
    fill_snapshot(child, &snap);
    exported_ids.insert(child->nodeid);
    out_inodes->push_back(std::move(snap));
  }
}

size_t OssFs::import_upgrade_inodes(
    const std::vector<UpgradeInodeSnapshot> &inodes, uint64_t next_nodeid) {
  std::lock_guard<std::mutex> lk(inodes_map_lck_);
  uint64_t max_next = std::max<uint64_t>(2, next_nodeid);
  size_t restored = 0;
  for (const auto &s : inodes) {
    if (s.nodeid <= kMountPointNodeId) continue;
    if (global_inodes_map_.find(s.nodeid) != global_inodes_map_.end()) {
      max_next = std::max(max_next, s.nodeid + 1);
      continue;
    }
    auto pit = global_inodes_map_.find(s.parent_nodeid);
    DirInode *parent_dir = nullptr;
    if (pit != global_inodes_map_.end() && pit->second && pit->second->is_dir()) {
      parent_dir = static_cast<DirInode *>(pit->second);
    } else if ((s.is_hidden || s.is_unlinked_tmpfile || s.has_retained_meta) &&
               mp_inode_ && mp_inode_->is_dir()) {
      parent_dir = static_cast<DirInode *>(mp_inode_);
    } else {
      LOG_WARN("upgrade restore skipped nodeid ` (missing parent `)", s.nodeid,
               s.parent_nodeid);
      continue;
    }
    struct timespec mt {
      static_cast<time_t>(s.mtime_sec), static_cast<long>(s.mtime_nsec)
    };
    CompactEtag ce;
    if (!s.etag.empty()) ce.assign(s.etag);
    Inode *inode = create_new_inode(
        s.nodeid, s.name, s.size, mt, mt, static_cast<InodeType>(s.type),
        /*is_dirty=*/false, parent_dir->nodeid, parent_dir, ce,
        static_cast<mode_t>(s.mode), static_cast<uid_t>(s.uid),
        static_cast<gid_t>(s.gid));
    if (!inode) continue;
    inode->lookup_cnt = std::max<uint64_t>(1, s.lookup_cnt);
    inode->attr_time = time(nullptr);
    inode->is_hidden.store(s.is_hidden, std::memory_order_release);
    if (s.object_epoch > 0) {
      inode->object_epoch.store(s.object_epoch, std::memory_order_release);
    }
    if (s.binding_epoch > 0) {
      inode->binding_epoch.store(s.binding_epoch, std::memory_order_release);
    }
    if (s.nlink > 0) inode->cached_nlink = s.nlink;
    if (s.rdev != 0 || s.atime_sec != 0 || s.ctime_sec != 0) {
      auto *ext = inode->ensure_posix_ext();
      if (s.rdev != 0) ext->rdev = static_cast<dev_t>(s.rdev);
      if (s.atime_sec != 0 || s.atime_nsec != 0) {
        ext->atime = timespec{static_cast<time_t>(s.atime_sec),
                              static_cast<long>(s.atime_nsec)};
      }
      if (s.ctime_sec != 0 || s.ctime_nsec != 0) {
        ext->ctime = timespec{static_cast<time_t>(s.ctime_sec),
                              static_cast<long>(s.ctime_nsec)};
        ext->has_ctime = true;
      }
    }
    if (inode->is_file()) {
      auto *fi = static_cast<FileInode *>(inode);
      fi->is_unlinked_tmpfile = s.is_unlinked_tmpfile;
      if (!s.promoted_hidden_path.empty()) {
        fi->promoted_hidden_path = s.promoted_hidden_path;
      }
    }
    if (s.has_retained_meta) {
      auto rm = std::make_unique<RetainedDetachedMeta>();
      rm->active = true;
      inode->fill_statbuf(&rm->st);
      rm->st.st_nlink = 0;
      rm->symlink_target = s.retained_symlink_target;
      for (const auto &kv : s.retained_xattrs) {
        rm->xattrs[kv.first] = kv.second;
      }
      inode->set_retained_meta(std::move(rm));
      inode->is_stale = true;
    }
    if (!s.is_hidden && !s.is_unlinked_tmpfile && !s.has_retained_meta) {
      parent_dir->add_child_node(inode);
    }
    // P29 (P0-16): Account upgrade-restored inodes in NodeTableBudget.
    add_new_inode_to_global_map(inode);
    max_next = std::max(max_next, s.nodeid + 1);
    restored++;
  }
  if (id_manager_) {
    id_manager_->advance_to(max_next);
  }
  if (persistent_nodeid_mgr_) {
    (void)persistent_nodeid_mgr_->advance_to(max_next);
  }
  LOG_INFO("Smooth upgrade restored ` inodes (next_nodeid=`)", restored,
           max_next);
  return restored;
}

size_t OssFs::checkpoint_inodes_to_persist_table(MmapPersistSlotTable *table) {
  if (!table || !table->is_open()) return 0;
  std::vector<PersistedNodeRecord> records;
  {
    std::lock_guard<std::mutex> lk(inodes_map_lck_);
    if (!mp_inode_ || !mp_inode_->is_dir()) return 0;
    std::vector<std::pair<DirInode *, std::string>> queue;
    queue.emplace_back(static_cast<DirInode *>(mp_inode_), std::string());
    for (size_t qi = 0; qi < queue.size(); ++qi) {
      DirInode *dir = queue[qi].first;
      const std::string dir_prefix = queue[qi].second;
      dir->children.for_each([&](Inode *child) {
        if (!child || child->is_stale || child->is_hidden) return;
        std::string full_path = dir_prefix + "/" + child->name;
        PersistedNodeRecord rec;
        rec.nodeid = child->nodeid;
        rec.parent_nodeid = child->parent_nodeid;
        rec.size = child->attr.size;
        rec.mtime_sec = static_cast<int64_t>(child->attr.mtime.tv_sec);
        rec.mtime_nsec = static_cast<int64_t>(child->attr.mtime.tv_nsec);
        rec.mode = static_cast<uint32_t>(child->get_mode());
        rec.is_dir = child->is_dir();
        rec.is_hidden = child->is_hidden.load(std::memory_order_relaxed);
        rec.path = full_path;
        if (child->is_file()) {
          rec.etag = static_cast<FileInode *>(child)->etag.to_string();
        }
        records.push_back(std::move(rec));
        if (child->is_dir()) {
          queue.emplace_back(static_cast<DirInode *>(child),
                             std::move(full_path));
        }
      });
    }
  }
  size_t upserted = 0;
  for (const auto &rec : records) {
    if (table->upsert(rec)) ++upserted;
  }
  return upserted;
}

size_t OssFs::recover_inodes_from_persist_table(
    const MmapPersistSlotTable &table) {
  if (!table.is_open()) return 0;
  std::vector<PersistedNodeRecord> recs = table.recovered_records();
  if (recs.empty()) {
    recs = table.scan_live_records();
  }
  if (recs.empty()) return 0;
  auto path_depth = [](const std::string &p) -> size_t {
    return static_cast<size_t>(std::count(p.begin(), p.end(), '/'));
  };
  std::sort(recs.begin(), recs.end(),
            [&](const PersistedNodeRecord &a, const PersistedNodeRecord &b) {
              size_t da = path_depth(a.path);
              size_t db = path_depth(b.path);
              if (da != db) return da < db;
              return a.nodeid < b.nodeid;
            });
  std::vector<UpgradeInodeSnapshot> snaps;
  snaps.reserve(recs.size());
  for (const auto &r : recs) {
    if (r.nodeid <= kMountPointNodeId || r.path.empty()) continue;
    size_t slash = r.path.rfind('/');
    std::string name =
        (slash == std::string::npos) ? r.path : r.path.substr(slash + 1);
    if (name.empty()) continue;
    UpgradeInodeSnapshot s;
    s.nodeid = r.nodeid;
    s.parent_nodeid = r.parent_nodeid;
    s.name = std::move(name);
    s.type = static_cast<uint8_t>(r.is_dir ? InodeType::kDir : InodeType::kFile);
    s.size = r.size;
    s.mtime_sec = r.mtime_sec;
    s.mtime_nsec = r.mtime_nsec;
    s.mode = r.mode;
    s.uid = options_.uid;
    s.gid = options_.gid;
    s.lookup_cnt = 1;
    s.etag = r.etag;
    snaps.push_back(std::move(s));
  }
  return import_upgrade_inodes(snaps,
                               std::max<uint64_t>(2, table.nodeid_watermark()));
}

int OssFs::refresh_clean_inode_from_remote(FileInode *inode,
                                           std::string_view full_path) {
  if (!inode || full_path.empty()) return -EINVAL;
  {
    std::shared_lock<std::shared_mutex> rl(inode->inode_lock);
    if (inode->is_stale) return -ESTALE;
    if (inode->is_dirty) return -EIO;
  }
  if (auto *store = get_obj_store_direct()) {
    store->invalidate_cached_meta(full_path);
  }
  struct stat stbuf {};
  CompactEtag remote_etag;
  int r = stat_remote(full_path, &stbuf, &remote_etag);
  if (r < 0) return r;
  uint64_t nodeid = 0;
  {
    std::unique_lock<std::shared_mutex> wl(inode->inode_lock);
    if (inode->is_stale) return -ESTALE;
    if (inode->is_dirty) return -EIO;
    // P20 (P0-7): Detect remote file -> dir / symlink type change and mark
    // stale instead of corrupting a FileInode in place.
    InodeType new_type = Inode::mode_to_inode_type(stbuf.st_mode);
    if (new_type != inode->type) {
      LOG_WARN("refresh_clean_inode_from_remote: type changed for ` (` -> `)",
               full_path, Inode::inode_type_to_string(inode->type),
               Inode::inode_type_to_string(new_type));
      std::lock_guard<std::mutex> ml(inodes_map_lck_);
      inode->is_stale = true;
      return -ESTALE;
    }
    apply_remote_stat(inode, &stbuf, remote_etag);
    inode->renew_object_epoch();
    inode->invalidate_data_cache = true;
    evict_inode_cache(inode, full_path);
    nodeid = inode->nodeid;
  }
  // P20 (P0-7): Actively purge kernel page cache asynchronously off the FUSE
  // worker thread so readers never splice old cached pages after remote
  // overwrite AND never self-deadlock on the kernel's locked FUSE_READ folio.
  if (nodeid > kMountPointNodeId) {
    enqueue_async_notify_inval_inode(nodeid, 0, 0);
  }
  return 0;
}

void OssFs::update_creds(const ObjCredentials &creds, const CredsMeta &meta) {
  bg_vcpu_env_.bg_obj_store_env->for_each_obj_store([&](IObjStore *store) {
    store->set_credentials(
        {creds.accessKeyId, creds.accessKeySecret, creds.securityToken}, meta);
  });
}

int OssFs::validate_creds(const ObjCredentials &creds, bool allow_auto_create,
                          bool skip_validation) {
  if (skip_validation) {
    return 0;
  }
  auto options = PERFORM_BACKGROUND_OBJ_REQUEST(this, get_options);
  // Control-plane validation runs under creds_refresh_mutex_; never inherit
  // the long business QPS budget. Fall back to request_timeout_us.
  options.qps_limit_total_retry_time_us = 0;
  std::unique_ptr<IObjStore> obj_store =
      std::unique_ptr<IObjStore>(new_oss_store("", "", options));
  obj_store->set_credentials(
      {creds.accessKeyId, creds.accessKeySecret, creds.securityToken},
      CredsMeta{});
  int r = obj_store->check_bucket(allow_auto_create);
  if (r != 0) {
    LOG_ERROR("Fail to check bucket with ak ` error `", creds.accessKeyId, r);
  }
  return r;
}

std::pair<int, uint64_t> OssFs::do_refresh_creds(bool allow_auto_create,
                                                 bool skip_validation) {
  SCOPED_LOCK(creds_refresh_mutex_);
  int r = -EINVAL;
  auto info =
      creds_provider_->refresh_credentials([&](const ObjCredentials &creds) {
        r = validate_creds(creds, allow_auto_create, skip_validation);
        return r == 0;
      });
  if (info.creds != nullptr) {
    update_creds(*info.creds, info.meta);
  }
  return {r, info.next_refresh_interval_us};
}

uint64_t OssFs::refresh_creds() {
  return do_refresh_creds().second;
}

int OssFs::force_refresh_creds(uint64_t observed_gen) {
  if (is_stopping_ || !creds_refresh_executor_) return -1;
  return creds_refresh_executor_->perform([&]() {
    SCOPED_LOCK(creds_refresh_mutex_);
    CredentialsProvider::CredentialsInfo info;
    int r = creds_provider_->force_refresh(
        observed_gen,
        [&](const ObjCredentials &creds) { return validate_creds(creds) == 0; },
        &info);
    // Pushed even when unchanged: the expiry may have moved forward.
    if (info.creds != nullptr) {
      update_creds(*info.creds, info.meta);
    }
    return r;
  });
}

void OssFs::register_creds_refresh_handler() {
  bg_vcpu_env_.bg_obj_store_env->for_each_obj_store([this](IObjStore *store) {
    store->set_creds_refresh_handler([this](uint64_t observed_gen) {
      return force_refresh_creds(observed_gen);
    });
  });
}

int OssFs::warmup_internal(std::string_view warm_path) {
  LOG_INFO("Warming up `", warm_path);
  if (is_cloud_drive_mode()) {
    std::string p = warm_path.empty() ? std::string("/") : std::string(warm_path);
    int r = PERFORM_BACKGROUND_OBJ_REQUEST(this, refresh_dir_recursive, p, 256);
    LOG_INFO("CloudDrive warmup of ` finished: r=`", p, r);
    return r;
  }
  AUTO_USLEEP(3000000);  // 3s for test.
  LOG_INFO("Warmup finished.");
  return 0;
}


}  // namespace OssFileSystem

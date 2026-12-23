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

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/virtiofs_transport.h"
#include "fs/fs.h"

namespace OssFileSystem {

// P11-1 / P12-1 / P15: Multi-worker Photon coroutine bridge dispatching
// Virtio-FS / VDUSE kernel FUSE opcodes directly into live OssFs with high
// concurrency (zero /dev/fuse), plus crash-reconnect open-handle checkpointing,
// remapping, and dead-handle tombstone protection.
class OssFsVirtioBridge {
 public:
  explicit OssFsVirtioBridge(IFileSystemFuseLL *fs);
  ~OssFsVirtioBridge();

  OssFsVirtioBridge(const OssFsVirtioBridge &) = delete;
  OssFsVirtioBridge &operator=(const OssFsVirtioBridge &) = delete;

  void start(uint32_t num_workers = 4);
  void stop();

  // Submits an arbitrary closure to run as a lightweight Photon coroutine on
  // one of the bridge's Photon worker threads (non-blocking).
  void submit_async(std::function<void()> task);

  // Direct handler that executes inline on the calling Photon coroutine (zero
  // extra hop; use together with `submit_async` from VduseVirtioFsServer or
  // VhostUserFsServer).
  virtiofs::FuseOpcodeHandler make_direct_handler();

  // Zero-staging-copy scatter-gather iovec handler for multi-page FUSE_READ
  // and FUSE_WRITE directly over guest DMA buffers.
  virtiofs::FuseIovHandler make_direct_iov_handler();

  // Blocking synchronous handler safe to call from non-Photon OS threads (e.g.
  // unit tests or single-threaded vhost-user-fs).
  virtiofs::FuseOpcodeHandler make_handler();

  // Atomically checkpoints all live open file and directory handles (fh ->
  // nodeid, flags) so a restarted VDUSE daemon can reopen and remap them across
  // daemon crash reconnect without ever dereferencing stale raw pointers.
  bool save_handles_state(const std::string &path) const;

  // Restores persisted open file/dir handles by reopening them against `fs_`.
  // Successfully reopened handles are remapped (old_fh -> new_ptr); handles
  // that fail to reopen (or any unknown pre-crash fh once strict guard is
  // enabled) become dead tombstones returning -ESTALE on I/O and 0 on
  // flush/release. Returns total reopened file + dir handle count.
  size_t restore_handles_state(const std::string &path,
                               size_t *tombstoned_out = nullptr,
                               bool enable_strict_guard = true);

  // P17 (P0-6): Full-state binary/text archive for vhost-user OFDS v2 live
  // migration SAVE/LOAD (open file & dir handles + exported inode metadata +
  // uncommitted unlink intents).
  std::string serialize_full_state_archive() const;
  bool restore_full_state_archive(std::string_view archive,
                                  size_t *restored_handles_out = nullptr,
                                  size_t *tombstoned_out = nullptr,
                                  size_t *restored_inodes_out = nullptr);

  size_t tracked_file_handle_count() const;
  size_t tracked_dir_handle_count() const;
  bool handle_remapping_active() const {
    return remapping_active_.load(std::memory_order_acquire);
  }

 private:
  struct Worker {
    int wake_fd = -1;
    std::mutex mu;
    std::deque<std::function<void()>> queue;
    std::atomic<uint64_t> active_coros{0};
    std::thread th;
  };

  struct TrackedFileHandle {
    uint64_t nodeid = 0;
    int flags = 0;
    void *live_ptr = nullptr;
    bool dead = false;
  };

  struct TrackedDirHandle {
    uint64_t nodeid = 0;
    void *live_ptr = nullptr;
    bool dead = false;
    off_t last_readdir_offset = 0;
  };

  uint64_t track_file_open(uint64_t nodeid, int flags, void *live_ptr);
  bool resolve_file_fh(uint64_t ext_fh, void **out_ptr, bool *is_dead) const;
  bool take_file_release(uint64_t ext_fh, void **out_ptr, bool *is_dead);
  uint64_t track_dir_open(uint64_t nodeid, void *live_ptr);
  bool resolve_dir_fh(uint64_t ext_fh, void **out_ptr, bool *is_dead) const;
  void update_dir_cursor(uint64_t ext_fh, off_t cursor_off);
  off_t get_dir_cursor(uint64_t ext_fh) const;
  bool take_dir_release(uint64_t ext_fh, void **out_ptr, bool *is_dead);

  void worker_loop(Worker *w);
  int execute_on_photon(const virtiofs::FuseInHeader &in_hdr,
                        const void *in_payload, size_t in_len,
                        void *out_payload, size_t out_cap, size_t *out_len);
  int execute_iov_on_photon(const virtiofs::FuseInHeader &in_hdr,
                            const struct iovec *in_payload_iov,
                            int in_payload_cnt, size_t in_payload_len,
                            const struct iovec *out_payload_iov,
                            int out_payload_cnt, size_t out_payload_cap,
                            size_t *out_len);

  IFileSystemFuseLL *fs_ = nullptr;
  std::vector<std::unique_ptr<Worker>> workers_;
  std::atomic<uint64_t> rr_idx_{0};
  std::atomic<bool> running_{false};

  mutable std::shared_mutex handles_mu_;
  std::unordered_map<uint64_t, TrackedFileHandle> live_files_;
  std::unordered_map<uint64_t, TrackedDirHandle> live_dirs_;
  std::atomic<bool> remapping_active_{false};
  std::atomic<uint64_t> next_synth_fh_{(1ULL << 62) | 1ULL};
};

}  // namespace OssFileSystem

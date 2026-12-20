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
#include <thread>
#include <vector>

#include "common/virtiofs_transport.h"
#include "fs/fs.h"

namespace OssFileSystem {

// P11-1 / P12-1: Multi-worker Photon coroutine bridge dispatching Virtio-FS /
// VDUSE kernel FUSE opcodes directly into live OssFs with high concurrency
// (zero /dev/fuse).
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

 private:
  struct Worker {
    int wake_fd = -1;
    std::mutex mu;
    std::deque<std::function<void()>> queue;
    std::atomic<uint64_t> active_coros{0};
    std::thread th;
  };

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
};

}  // namespace OssFileSystem

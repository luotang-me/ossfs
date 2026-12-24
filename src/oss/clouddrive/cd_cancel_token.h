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
#include <memory>
#include <string>

namespace OssFileSystem {
namespace clouddrive {

// Sleeps without blocking other photon threads when called on a photon
// thread; falls back to a plain OS sleep otherwise.
void sleep_us(uint64_t us);
bool is_on_photon_thread();

// Cooperative cancellation token shared between caller (e.g. UploadJournal /
// CloudDriveStore / EnableFilePrefetching) and in-flight HTTP requests / retry
// backoffs.
struct CancelToken {
  std::atomic<bool> cancelled{false};
  void cancel() {
    cancelled.store(true, std::memory_order_release);
  }
  bool is_cancelled() const {
    return cancelled.load(std::memory_order_acquire);
  }
};
using CancelTokenPtr = std::shared_ptr<CancelToken>;

// Sleeps for up to us microseconds in short slices while polling cancel.
// Returns true if the full duration elapsed, or false if cancelled early.
bool sleep_us_cancelable(uint64_t us, const CancelTokenPtr &cancel);

// Coroutine- and thread-aware RAII scope binding a default CancelTokenPtr to
// CloudApiBase::execute() for background prefetch/warmup RPCs (M7).
class ScopedCancelToken {
 public:
  explicit ScopedCancelToken(CancelTokenPtr token);
  ~ScopedCancelToken();
  ScopedCancelToken(const ScopedCancelToken &) = delete;
  ScopedCancelToken &operator=(const ScopedCancelToken &) = delete;

 private:
  const void *coro_ = nullptr;
  CancelTokenPtr prev_;
  bool active_ = false;
};
CancelTokenPtr current_scoped_cancel_token();

// Best-effort fsync on a directory (or parent directory of a file path) so
// atomic renames survive power loss.
void fsync_dir(const std::string &dir);
void fsync_parent_dir(const std::string &path);

}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include "spdk_io_engine.h"

#include <dlfcn.h>
#include <errno.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <thread>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

inline size_t align_up_sz(size_t v, size_t align) {
  if (align <= 1) return v;
  return (v + align - 1) & ~(align - 1);
}

// Runtime dlopen bridge to SPDK C shared libraries (libspdk_env_dpdk.so +
// libspdk_bdev.so + libspdk_nvme.so). Keeps ossfs2 build 100% free of hard
// compile-time SPDK/DPDK dependencies while enabling direct userspace NVMe &
// bdev execution on hosts where SPDK runtime libraries are deployed.
struct DlSpdkRuntime {
  void *env_lib = nullptr;
  void *bdev_lib = nullptr;
  void *nvme_lib = nullptr;
  void *thread_lib = nullptr;

  using DmaZmallocFn = void *(*)(size_t, size_t, uint64_t *);
  using DmaFreeFn = void (*)(void *);
  using BdevOpenExtFn = int (*)(const char *, bool, void (*)(int, void *, void *),
                                void *, void **);
  using BdevCloseFn = void (*)(void *);
  using BdevDescGetBdevFn = void *(*)(void *);
  using BdevGetBlockSizeFn = uint32_t (*)(void *);
  using BdevGetNumBlocksFn = uint64_t (*)(void *);
  using BdevGetIoChannelFn = void *(*)(void *);
  using PutIoChannelFn = void (*)(void *);
  using BdevReadFn = int (*)(void *, void *, void *, uint64_t, uint64_t,
                             void (*)(void *, bool, void *), void *);
  using BdevWriteFn = int (*)(void *, void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevFlushFn = int (*)(void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevUnmapFn = int (*)(void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevFreeIoFn = void (*)(void *);
  using GetThreadFn = void *(*)();
  using ThreadPollFn = int (*)(void *, uint32_t, uint64_t);

  DmaZmallocFn dma_zmalloc = nullptr;
  DmaFreeFn dma_free = nullptr;
  BdevOpenExtFn bdev_open_ext = nullptr;
  BdevCloseFn bdev_close = nullptr;
  BdevDescGetBdevFn bdev_desc_get_bdev = nullptr;
  BdevGetBlockSizeFn bdev_get_block_size = nullptr;
  BdevGetNumBlocksFn bdev_get_num_blocks = nullptr;
  BdevGetIoChannelFn bdev_get_io_channel = nullptr;
  PutIoChannelFn put_io_channel = nullptr;
  BdevReadFn bdev_read = nullptr;
  BdevWriteFn bdev_write = nullptr;
  BdevFlushFn bdev_flush = nullptr;
  BdevUnmapFn bdev_unmap = nullptr;
  BdevFreeIoFn bdev_free_io = nullptr;
  GetThreadFn get_thread = nullptr;
  ThreadPollFn thread_poll = nullptr;
};

DlSpdkRuntime &dl_spdk_rt() {
  static DlSpdkRuntime rt;
  return rt;
}

struct DlBdevHandle {
  void *desc = nullptr;
  void *bdev = nullptr;
  void *channel = nullptr;
  void *thread = nullptr;
  uint32_t block_size = 4096;
  uint64_t capacity_bytes = 0;
};

struct DlBdevIoWrap {
  SpdkOps::CompletionFn cb = nullptr;
  void *ctx = nullptr;
};

void dl_bdev_event_noop(int /*type*/, void * /*bdev*/, void * /*ctx*/) {}

void dl_bdev_io_complete(void *bdev_io, bool success, void *cb_arg) {
  auto *w = static_cast<DlBdevIoWrap *>(cb_arg);
  if (dl_spdk_rt().bdev_free_io && bdev_io) {
    dl_spdk_rt().bdev_free_io(bdev_io);
  }
  if (w) {
    auto cb = w->cb;
    void *ctx = w->ctx;
    delete w;
    if (cb) cb(ctx, success ? 0 : -EIO);
  }
}

int dl_spdk_open_target(const char *target_spec, uint32_t /*io_depth*/,
                        void **target_handle_out, uint64_t *capacity_bytes_out,
                        uint32_t *block_size_out) {
  auto &rt = dl_spdk_rt();
  if (!target_spec || !target_handle_out || !rt.bdev_open_ext) return -ENOSYS;
  std::string spec(target_spec);
  if (spec.rfind("spdk:bdev:", 0) == 0) {
    spec = spec.substr(10);
  } else if (spec.rfind("spdk:", 0) == 0) {
    spec = spec.substr(5);
  }
  auto *h = new DlBdevHandle();
  int rc = rt.bdev_open_ext(spec.c_str(), /*write=*/true, dl_bdev_event_noop,
                            nullptr, &h->desc);
  if (rc != 0 || !h->desc) {
    delete h;
    return rc < 0 ? rc : -ENOENT;
  }
  h->bdev = rt.bdev_desc_get_bdev(h->desc);
  h->block_size = rt.bdev_get_block_size(h->bdev);
  if (h->block_size == 0) h->block_size = 4096;
  h->capacity_bytes = rt.bdev_get_num_blocks(h->bdev) * h->block_size;
  h->channel = rt.bdev_get_io_channel(h->desc);
  h->thread = rt.get_thread ? rt.get_thread() : nullptr;
  if (!h->channel) {
    rt.bdev_close(h->desc);
    delete h;
    return -EIO;
  }
  *target_handle_out = h;
  if (capacity_bytes_out) *capacity_bytes_out = h->capacity_bytes;
  if (block_size_out) *block_size_out = h->block_size;
  return 0;
}

void dl_spdk_close_target(void *target_handle) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  if (!h) return;
  auto &rt = dl_spdk_rt();
  if (h->channel && rt.put_io_channel) rt.put_io_channel(h->channel);
  if (h->desc && rt.bdev_close) rt.bdev_close(h->desc);
  delete h;
}

int dl_spdk_submit_read(void *target_handle, void *dma_buf,
                        uint64_t offset_bytes, size_t len_bytes,
                        SpdkOps::CompletionFn cb, void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || !rt.bdev_read) return -EINVAL;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_read(h->desc, h->channel, dma_buf, offset_bytes, len_bytes,
                        dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_write(void *target_handle, const void *dma_buf,
                         uint64_t offset_bytes, size_t len_bytes,
                         SpdkOps::CompletionFn cb, void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || !rt.bdev_write) return -EINVAL;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_write(h->desc, h->channel, const_cast<void *>(dma_buf),
                         offset_bytes, len_bytes, dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_flush(void *target_handle, SpdkOps::CompletionFn cb,
                         void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || !rt.bdev_flush) {
    if (cb) cb(cb_ctx, 0);
    return 0;
  }
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_flush(h->desc, h->channel, 0, h->capacity_bytes,
                         dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_unmap(void *target_handle, uint64_t offset_bytes,
                         uint64_t len_bytes, SpdkOps::CompletionFn cb,
                         void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || !rt.bdev_unmap) {
    if (cb) cb(cb_ctx, 0);
    return 0;
  }
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_unmap(h->desc, h->channel, offset_bytes, len_bytes,
                         dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_poll_completions(void *target_handle, uint32_t max_completions) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || !h->thread || !rt.thread_poll) return 0;
  return rt.thread_poll(h->thread, max_completions, 0);
}

struct BatchItemCtx {
  StorageIoRequest *req = nullptr;
  std::atomic<uint32_t> *remaining = nullptr;
  std::atomic<uint64_t> *read_bytes = nullptr;
  std::atomic<uint64_t> *write_bytes = nullptr;
  std::atomic<uint64_t> *errors = nullptr;
  uint64_t start_us = 0;
};

void spdk_batch_cb(void *ctx, int status) {
  auto *ic = static_cast<BatchItemCtx *>(ctx);
  if (!ic || !ic->req) return;
  StorageIoRequest *r = ic->req;
  r->latency_us = steady_now_us() - ic->start_us;
  if (status == 0) {
    if (r->op == StorageIoRequest::Op::kRead) {
      r->result = static_cast<ssize_t>(r->length);
      ic->read_bytes->fetch_add(static_cast<uint64_t>(r->length),
                                std::memory_order_relaxed);
    } else if (r->op == StorageIoRequest::Op::kWrite) {
      r->result = static_cast<ssize_t>(r->length);
      ic->write_bytes->fetch_add(static_cast<uint64_t>(r->length),
                                 std::memory_order_relaxed);
    } else {
      r->result = 0;
    }
  } else {
    r->result = (status < 0) ? status : -EIO;
    ic->errors->fetch_add(1, std::memory_order_relaxed);
  }
  if (r->on_done) r->on_done(r->result);
  ic->remaining->fetch_sub(1, std::memory_order_release);
}

}  // namespace

// ==================== SpdkLoader ====================

SpdkLoader &SpdkLoader::global() {
  static SpdkLoader inst;
  return inst;
}

SpdkLoader::SpdkLoader() {
  auto &rt = dl_spdk_rt();
  rt.env_lib = ::dlopen("libspdk_env_dpdk.so", RTLD_NOW | RTLD_GLOBAL);
  rt.bdev_lib = ::dlopen("libspdk_bdev.so", RTLD_NOW | RTLD_GLOBAL);
  rt.thread_lib = ::dlopen("libspdk_thread.so", RTLD_NOW | RTLD_GLOBAL);
  if (!rt.env_lib || !rt.bdev_lib) {
    load_error_ =
        "SPDK shared libraries (libspdk_env_dpdk.so / libspdk_bdev.so) not "
        "installed on host";
    available_ = false;
    return;
  }

  rt.dma_zmalloc = reinterpret_cast<DlSpdkRuntime::DmaZmallocFn>(
      ::dlsym(rt.env_lib, "spdk_dma_zmalloc"));
  rt.dma_free = reinterpret_cast<DlSpdkRuntime::DmaFreeFn>(
      ::dlsym(rt.env_lib, "spdk_dma_free"));
  rt.bdev_open_ext = reinterpret_cast<DlSpdkRuntime::BdevOpenExtFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_open_ext"));
  rt.bdev_close = reinterpret_cast<DlSpdkRuntime::BdevCloseFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_close"));
  rt.bdev_desc_get_bdev = reinterpret_cast<DlSpdkRuntime::BdevDescGetBdevFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_desc_get_bdev"));
  rt.bdev_get_block_size = reinterpret_cast<DlSpdkRuntime::BdevGetBlockSizeFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_get_block_size"));
  rt.bdev_get_num_blocks = reinterpret_cast<DlSpdkRuntime::BdevGetNumBlocksFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_get_num_blocks"));
  rt.bdev_get_io_channel = reinterpret_cast<DlSpdkRuntime::BdevGetIoChannelFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_get_io_channel"));
  rt.bdev_read = reinterpret_cast<DlSpdkRuntime::BdevReadFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_read"));
  rt.bdev_write = reinterpret_cast<DlSpdkRuntime::BdevWriteFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_write"));
  rt.bdev_flush = reinterpret_cast<DlSpdkRuntime::BdevFlushFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_flush"));
  rt.bdev_unmap = reinterpret_cast<DlSpdkRuntime::BdevUnmapFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_unmap"));
  rt.bdev_free_io = reinterpret_cast<DlSpdkRuntime::BdevFreeIoFn>(
      ::dlsym(rt.bdev_lib, "spdk_bdev_free_io"));
  if (rt.thread_lib) {
    rt.put_io_channel = reinterpret_cast<DlSpdkRuntime::PutIoChannelFn>(
        ::dlsym(rt.thread_lib, "spdk_put_io_channel"));
    rt.get_thread = reinterpret_cast<DlSpdkRuntime::GetThreadFn>(
        ::dlsym(rt.thread_lib, "spdk_get_thread"));
    rt.thread_poll = reinterpret_cast<DlSpdkRuntime::ThreadPollFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_poll"));
  }

  if (!rt.dma_zmalloc || !rt.dma_free || !rt.bdev_open_ext || !rt.bdev_close ||
      !rt.bdev_read || !rt.bdev_write) {
    load_error_ = "SPDK shared libraries loaded but required symbols missing";
    available_ = false;
    return;
  }

  ops_.dma_zmalloc = rt.dma_zmalloc;
  ops_.dma_free = rt.dma_free;
  ops_.open_target = dl_spdk_open_target;
  ops_.close_target = dl_spdk_close_target;
  ops_.submit_read = dl_spdk_submit_read;
  ops_.submit_write = dl_spdk_submit_write;
  ops_.submit_flush = dl_spdk_submit_flush;
  ops_.submit_unmap = dl_spdk_submit_unmap;
  ops_.poll_completions = dl_spdk_poll_completions;
  available_ = true;
}

// ==================== SpdkAlignedBufferPool ====================

SpdkAlignedBufferPool::SpdkAlignedBufferPool(const SpdkOps *ops,
                                             size_t alignment,
                                             size_t max_cached_bytes)
    : ops_(ops),
      alignment_(alignment >= 512 ? alignment : 4096),
      max_cached_bytes_(max_cached_bytes) {}

SpdkAlignedBufferPool::~SpdkAlignedBufferPool() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &kv : bins_) {
    for (void *p : kv.second) {
      if (ops_ && ops_->dma_free) {
        ops_->dma_free(p);
      } else {
        std::free(p);
      }
    }
  }
  bins_.clear();
  cached_bytes_.store(0, std::memory_order_relaxed);
}

void *SpdkAlignedBufferPool::allocate(size_t bytes,
                                      int16_t *fixed_buf_idx_out) {
  if (fixed_buf_idx_out) *fixed_buf_idx_out = -1;
  if (bytes == 0) return nullptr;
  const size_t rounded = align_up_sz(bytes, alignment_);
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = bins_.find(rounded);
    if (it != bins_.end() && !it->second.empty()) {
      void *p = it->second.back();
      it->second.pop_back();
      cached_bytes_.fetch_sub(rounded, std::memory_order_relaxed);
      return p;
    }
  }
  if (ops_ && ops_->dma_zmalloc) {
    return ops_->dma_zmalloc(rounded, alignment_, nullptr);
  }
  void *p = nullptr;
  if (::posix_memalign(&p, alignment_, rounded) != 0) return nullptr;
  return p;
}

void SpdkAlignedBufferPool::deallocate(void *ptr, size_t bytes,
                                       int16_t /*fixed_buf_idx*/) {
  if (!ptr) return;
  const size_t rounded = align_up_sz(bytes, alignment_);
  if (rounded > 0 && max_cached_bytes_ > 0 &&
      rounded <= max_cached_bytes_ / 2) {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t cur = cached_bytes_.load(std::memory_order_relaxed);
    if (cur + rounded <= max_cached_bytes_) {
      bins_[rounded].push_back(ptr);
      cached_bytes_.store(cur + rounded, std::memory_order_relaxed);
      return;
    }
  }
  if (ops_ && ops_->dma_free) {
    ops_->dma_free(ptr);
  } else {
    std::free(ptr);
  }
}

// ==================== SpdkIoEngine ====================

SpdkIoEngine::SpdkIoEngine(StorageIoEngineOptions opts,
                           const SpdkOps *custom_ops)
    : opts_(std::move(opts)) {
  if (custom_ops) {
    ops_ = *custom_ops;
  } else if (SpdkLoader::global().available()) {
    ops_ = SpdkLoader::global().ops();
  }
  block_size_ = opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u;
  pool_ = std::make_unique<SpdkAlignedBufferPool>(&ops_, block_size_);
}

SpdkIoEngine::~SpdkIoEngine() { close(); }

IoEngineCapabilities SpdkIoEngine::capabilities() const {
  IoEngineCapabilities caps;
  caps.logical_block_size = block_size_;
  caps.dma_alignment = block_size_;
  caps.max_io_depth = std::clamp<uint32_t>(opts_.io_depth, 1u, 1024u);
  caps.max_sgl_entries = 16;
  caps.requires_aligned_io = true;
  caps.supports_native_async = true;
  caps.supports_fd_handoff = false;
  caps.supports_discard = (ops_.submit_unmap != nullptr);
  caps.supports_registered_bufs = (ops_.dma_zmalloc != nullptr);
  caps.is_block_device = true;
  return caps;
}

int SpdkIoEngine::init() {
  if (open_.load(std::memory_order_acquire)) return 0;
  if (!ops_.valid()) return -ENOSYS;
  if (opts_.device_path.empty()) return -EINVAL;

  uint64_t cap = 0;
  uint32_t bs = 4096;
  int rc = ops_.open_target(opts_.device_path.c_str(), opts_.io_depth,
                            &target_handle_, &cap, &bs);
  if (rc != 0 || !target_handle_) return rc < 0 ? rc : -EIO;

  block_size_ = (bs >= 512) ? bs : 4096u;
  pool_ = std::make_unique<SpdkAlignedBufferPool>(&ops_, block_size_);
  capacity_bytes_.store(
      opts_.capacity_bytes > 0 && opts_.capacity_bytes < cap
          ? opts_.capacity_bytes
          : cap,
      std::memory_order_relaxed);
  open_.store(true, std::memory_order_release);
  return 0;
}

void SpdkIoEngine::close() {
  if (!open_.exchange(false, std::memory_order_acq_rel)) return;
  std::lock_guard<std::mutex> lk(submit_mu_);
  if (target_handle_ && ops_.close_target) {
    ops_.close_target(target_handle_);
    target_handle_ = nullptr;
  }
}

int SpdkIoEngine::open_handle(const std::string & /*rel_path*/, bool /*create*/,
                              uint64_t /*prealloc_bytes*/,
                              int64_t *handle_out) {
  if (!handle_out) return -EINVAL;
  if (!open_.load(std::memory_order_acquire)) return -EBADF;
  *handle_out = 0;
  return 0;
}

void SpdkIoEngine::close_handle(int64_t /*handle_id*/) {}

int SpdkIoEngine::remove_handle(const std::string & /*rel_path*/) {
  return -EOPNOTSUPP;
}

int SpdkIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (!open_.load(std::memory_order_acquire)) return -EBADF;
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;

  std::lock_guard<std::mutex> lk(submit_mu_);
  if (!target_handle_) return -EBADF;

  const uint64_t t0 = steady_now_us();
  std::atomic<uint32_t> remaining{0};
  std::vector<BatchItemCtx> ctxs(count);

  for (size_t i = 0; i < count; ++i) {
    StorageIoRequest *r = &reqs[i];
    ctxs[i] = BatchItemCtx{r, &remaining, &read_bytes_, &write_bytes_,
                           &errors_, t0};
    remaining.fetch_add(1, std::memory_order_relaxed);

    int rc = 0;
    if (r->op == StorageIoRequest::Op::kRead) {
      read_ops_.fetch_add(1, std::memory_order_relaxed);
      if ((r->offset % block_size_) != 0 || (r->length % block_size_) != 0 ||
          (reinterpret_cast<uintptr_t>(r->buf) % block_size_) != 0) {
        rc = -EINVAL;
      } else {
        rc = ops_.submit_read(target_handle_, r->buf, r->offset, r->length,
                              spdk_batch_cb, &ctxs[i]);
      }
    } else if (r->op == StorageIoRequest::Op::kWrite) {
      write_ops_.fetch_add(1, std::memory_order_relaxed);
      if ((r->offset % block_size_) != 0 || (r->length % block_size_) != 0 ||
          (reinterpret_cast<uintptr_t>(r->buf) % block_size_) != 0) {
        rc = -EINVAL;
      } else {
        rc = ops_.submit_write(target_handle_, r->buf, r->offset, r->length,
                               spdk_batch_cb, &ctxs[i]);
      }
    } else if (r->op == StorageIoRequest::Op::kFdatasync) {
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
      if (ops_.submit_flush) {
        rc = ops_.submit_flush(target_handle_, spdk_batch_cb, &ctxs[i]);
      } else {
        spdk_batch_cb(&ctxs[i], 0);
        rc = 0;
      }
    } else if (r->op == StorageIoRequest::Op::kDiscard) {
      discard_ops_.fetch_add(1, std::memory_order_relaxed);
      if (ops_.submit_unmap) {
        rc = ops_.submit_unmap(target_handle_, r->offset, r->length,
                               spdk_batch_cb, &ctxs[i]);
      } else {
        spdk_batch_cb(&ctxs[i], 0);
        rc = 0;
      }
    }
    if (rc != 0) {
      spdk_batch_cb(&ctxs[i], rc);
    }
  }

  batch_submits_.fetch_add(1, std::memory_order_relaxed);

  uint32_t idle_spins = 0;
  while (remaining.load(std::memory_order_acquire) > 0) {
    int done = ops_.poll_completions(target_handle_,
                                     static_cast<uint32_t>(count));
    if (done == 0) {
      if (++idle_spins > 64) {
        std::this_thread::yield();
      }
    } else {
      idle_spins = 0;
    }
  }
  return static_cast<int>(count);
}

std::string SpdkIoEngine::stats_json() const {
  std::ostringstream os;
  os << "{\"engine\":\"spdk\""
     << ",\"block_size\":" << block_size_
     << ",\"capacity_bytes\":" << capacity_bytes()
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"batch_submits\":" << batch_submits_.load(std::memory_order_relaxed)
     << ",\"sync_ops\":" << sync_ops_.load(std::memory_order_relaxed)
     << ",\"discard_ops\":" << discard_ops_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << ",\"errors\":" << errors_.load(std::memory_order_relaxed) << "}";
  return os.str();
}

void SpdkIoEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  std::ostringstream os;
  os << prefix << "_io_engine_read_ops_total{engine=\"spdk\"} "
     << read_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_ops_total{engine=\"spdk\"} "
     << write_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_batch_submits_total{engine=\"spdk\"} "
     << batch_submits_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_read_bytes_total{engine=\"spdk\"} "
     << read_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_bytes_total{engine=\"spdk\"} "
     << write_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_errors_total{engine=\"spdk\"} "
     << errors_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

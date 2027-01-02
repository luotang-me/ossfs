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
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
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

inline bool is_high_priority(IoPriority p) {
  return p == IoPriority::kForegroundRead || p == IoPriority::kForegroundWrite;
}

bool parse_u64_strict(std::string_view s, uint64_t *out) {
  if (s.empty() || !out) return false;
  uint64_t val = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    val = val * 10 + static_cast<uint64_t>(c - '0');
  }
  *out = val;
  return true;
}

// Runtime dlopen bridge to SPDK C shared libraries (libspdk_env_dpdk.so +
// libspdk_bdev.so + libspdk_nvme.so + libspdk_thread.so + optional bdev
// backend modules). Keeps ossfs2 build 100% free of hard compile-time
// SPDK/DPDK dependencies while enabling direct userspace NVMe & bdev
// execution on hosts where SPDK runtime libraries are deployed.
struct DlSpdkRuntime {
  void *env_lib = nullptr;
  void *bdev_lib = nullptr;
  void *nvme_lib = nullptr;
  void *thread_lib = nullptr;
  void *bdev_nvme_lib = nullptr;
  void *bdev_uring_lib = nullptr;
  void *bdev_aio_lib = nullptr;
  void *bdev_malloc_lib = nullptr;
  void *init_lib = nullptr;

  // DPDK / SPDK environment & external DMA registration:
  using EnvOptsInitFn = void (*)(void *opts);
  using EnvInitFn = int (*)(const void *opts);
  using EnvFiniFn = void (*)();
  using MemRegisterFn = int (*)(void *vaddr, size_t len);
  using MemUnregisterFn = int (*)(void *vaddr, size_t len);
  using DmaZmallocFn = void *(*)(size_t, size_t, uint64_t *);
  using DmaFreeFn = void (*)(void *);

  // SPDK thread library & interrupt mode:
  using ThreadLibInitFn = int (*)(void *, size_t);
  using ThreadLibFiniFn = void (*)();
  using ThreadCreateFn = void *(*)(const char *, const void *);
  using ThreadCreateInterruptFn = void *(*)(const char *, const void *);
  using InterruptModeEnableFn = int (*)();
  using SetThreadFn = void (*)(void *);
  using GetThreadFn = void *(*)();
  using ThreadPollFn = int (*)(void *, uint32_t, uint64_t);
  using ThreadSendMsgFn = int (*)(void *, void (*)(void *), void *);
  using ThreadExitFn = void (*)(void *);
  using ThreadDestroyFn = void (*)(void *);
  using ThreadIsExitedFn = bool (*)(void *);
  using PutIoChannelFn = void (*)(void *);

  // SPDK bdev core & SGL APIs:
  using BdevInitFn = void (*)(void (*)(void *, int), void *);
  using BdevFinishFn = void (*)(void (*)(void *), void *);
  using BdevOpenExtFn = int (*)(const char *, bool, void (*)(int, void *, void *),
                                void *, void **);
  using BdevCloseFn = void (*)(void *);
  using BdevDescGetBdevFn = void *(*)(void *);
  using BdevGetByNameFn = void *(*)(const char *);
  using BdevGetBlockSizeFn = uint32_t (*)(void *);
  using BdevGetNumBlocksFn = uint64_t (*)(void *);
  using BdevGetIoChannelFn = void *(*)(void *);
  using BdevReadFn = int (*)(void *, void *, void *, uint64_t, uint64_t,
                             void (*)(void *, bool, void *), void *);
  using BdevWriteFn = int (*)(void *, void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevReadvFn = int (*)(void *, void *, struct iovec *, int, uint64_t,
                              uint64_t, void (*)(void *, bool, void *), void *);
  using BdevWritevFn = int (*)(void *, void *, struct iovec *, int, uint64_t,
                               uint64_t, void (*)(void *, bool, void *), void *);
  using BdevFlushFn = int (*)(void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevUnmapFn = int (*)(void *, void *, uint64_t, uint64_t,
                              void (*)(void *, bool, void *), void *);
  using BdevFreeIoFn = void (*)(void *);
  using BdevSglSupportedFn = bool (*)(void *);

  // Dynamic bdev module constructors (optional runtime symbols):
  using CreateUringBdevFn = void *(*)(const char *name, const char *filename,
                                      uint32_t block_size);
  using DeleteUringBdevFn = void (*)(void *bdev, void (*cb)(void *, int),
                                     void *cb_arg);
  using CreateAioBdevFn = int (*)(const char *name, const char *filename,
                                  uint32_t block_size);
  using CreateMallocDiskFn = int (*)(void **bdev_out, const void *opts);
  using DeleteMallocDiskFn = void (*)(const char *name, void (*cb)(void *, int),
                                      void *cb_arg);
  using BdevNvmeEnableWrrFn = void (*)();
  using SubsystemInitFromJsonFn = void (*)(const char *json_config_file,
                                           const char *rpc_addr,
                                           void (*cb)(int rc, void *cb_arg),
                                           void *cb_arg,
                                           bool stop_on_error);

  // Direct libspdk_nvme.so symbols for spdk:trtype:PCIe / spdk:nvme:<bdf> targets:
  using NvmeTridParseFn = int (*)(void *trid, const char *str);
  using NvmeProbeFn = int (*)(const void *trid, void *cb_ctx,
                              bool (*probe_cb)(void *, const void *, void *),
                              void (*attach_cb)(void *, const void *, void *,
                                                const void *),
                              void (*remove_cb)(void *, void *));
  using NvmeDetachFn = int (*)(void *ctrlr);
  using NvmeGetNsFn = void *(*)(void *ctrlr, uint32_t nsid);
  using NvmeNsSectorSizeFn = uint32_t (*)(void *ns);
  using NvmeNsSizeFn = uint64_t (*)(void *ns);
  using NvmeAllocQpairFn = void *(*)(void *ctrlr, const void *opts,
                                     size_t opts_size);
  using NvmeFreeQpairFn = int (*)(void *qpair);
  using NvmeNsReadFn = int (*)(void *ns, void *qpair, void *payload,
                               uint64_t lba, uint32_t lba_count,
                               void (*cb)(void *, const void *), void *cb_arg,
                               uint32_t io_flags);
  using NvmeNsWriteFn = int (*)(void *ns, void *qpair, void *payload,
                                uint64_t lba, uint32_t lba_count,
                                void (*cb)(void *, const void *), void *cb_arg,
                                uint32_t io_flags);
  using NvmeNsFlushFn = int (*)(void *ns, void *qpair,
                                void (*cb)(void *, const void *), void *cb_arg);
  using NvmeProcessCompletionsFn = int32_t (*)(void *qpair,
                                               uint32_t max_completions);

  EnvOptsInitFn env_opts_init = nullptr;
  EnvInitFn env_init = nullptr;
  EnvFiniFn env_fini = nullptr;
  MemRegisterFn mem_register = nullptr;
  MemUnregisterFn mem_unregister = nullptr;
  DmaZmallocFn dma_zmalloc = nullptr;
  DmaFreeFn dma_free = nullptr;

  ThreadLibInitFn thread_lib_init = nullptr;
  ThreadLibFiniFn thread_lib_fini = nullptr;
  ThreadCreateFn thread_create = nullptr;
  ThreadCreateInterruptFn thread_create_interrupt = nullptr;
  InterruptModeEnableFn interrupt_mode_enable = nullptr;
  SetThreadFn set_thread = nullptr;
  GetThreadFn get_thread = nullptr;
  ThreadPollFn thread_poll = nullptr;
  ThreadSendMsgFn thread_send_msg = nullptr;
  ThreadExitFn thread_exit = nullptr;
  ThreadDestroyFn thread_destroy = nullptr;
  ThreadIsExitedFn thread_is_exited = nullptr;
  PutIoChannelFn put_io_channel = nullptr;

  BdevInitFn bdev_init = nullptr;
  BdevFinishFn bdev_finish = nullptr;
  BdevOpenExtFn bdev_open_ext = nullptr;
  BdevCloseFn bdev_close = nullptr;
  BdevDescGetBdevFn bdev_desc_get_bdev = nullptr;
  BdevGetByNameFn bdev_get_by_name = nullptr;
  BdevGetBlockSizeFn bdev_get_block_size = nullptr;
  BdevGetNumBlocksFn bdev_get_num_blocks = nullptr;
  BdevGetIoChannelFn bdev_get_io_channel = nullptr;
  BdevReadFn bdev_read = nullptr;
  BdevWriteFn bdev_write = nullptr;
  BdevReadvFn bdev_readv = nullptr;
  BdevWritevFn bdev_writev = nullptr;
  BdevFlushFn bdev_flush = nullptr;
  BdevUnmapFn bdev_unmap = nullptr;
  BdevFreeIoFn bdev_free_io = nullptr;
  BdevSglSupportedFn bdev_sgl_supported = nullptr;

  CreateUringBdevFn create_uring_bdev = nullptr;
  DeleteUringBdevFn delete_uring_bdev = nullptr;
  CreateAioBdevFn create_aio_bdev = nullptr;
  CreateMallocDiskFn create_malloc_disk = nullptr;
  DeleteMallocDiskFn delete_malloc_disk = nullptr;
  BdevNvmeEnableWrrFn bdev_nvme_enable_wrr = nullptr;
  SubsystemInitFromJsonFn subsystem_init_from_json = nullptr;

  NvmeTridParseFn nvme_trid_parse = nullptr;
  NvmeProbeFn nvme_probe = nullptr;
  NvmeDetachFn nvme_detach = nullptr;
  NvmeGetNsFn nvme_get_ns = nullptr;
  NvmeNsSectorSizeFn nvme_ns_sector_size = nullptr;
  NvmeNsSizeFn nvme_ns_size = nullptr;
  NvmeAllocQpairFn nvme_alloc_qpair = nullptr;
  NvmeFreeQpairFn nvme_free_qpair = nullptr;
  NvmeNsReadFn nvme_ns_read = nullptr;
  NvmeNsWriteFn nvme_ns_write = nullptr;
  NvmeNsFlushFn nvme_ns_flush = nullptr;
  NvmeProcessCompletionsFn nvme_process_completions = nullptr;
};

DlSpdkRuntime &dl_spdk_rt() {
  static DlSpdkRuntime rt;
  return rt;
}

struct DlBdevHandle {
  bool is_nvme_direct = false;
  void *desc = nullptr;
  void *bdev = nullptr;
  void *channel = nullptr;
  void *thread = nullptr;
  // Direct libspdk_nvme state (when is_nvme_direct == true):
  void *nvme_ctrlr = nullptr;
  void *nvme_ns = nullptr;
  void *nvme_qpair = nullptr;
  uint32_t block_size = 4096;
  uint64_t capacity_bytes = 0;
  std::atomic<bool> removed{false};
  SpdkOps::EventFn event_cb = nullptr;
  void *event_ctx = nullptr;
};

struct DlReactorCtx {
  void *spdk_thread = nullptr;
  void *channel = nullptr;
  void *nvme_qpair = nullptr;
  bool interrupt_mode = false;
};

struct DlBdevIoWrap {
  SpdkOps::CompletionFn cb = nullptr;
  void *ctx = nullptr;
};

// SPDK bdev event constants (spdk/bdev.h: SPDK_BDEV_EVENT_REMOVE = 0, RESIZE = 1)
void dl_bdev_event_cb(int type, void * /*bdev*/, void *ctx) {
  auto *h = static_cast<DlBdevHandle *>(ctx);
  if (!h) return;
  int mapped = (type == 0) ? static_cast<int>(SpdkEventType::kRemove)
                           : static_cast<int>(SpdkEventType::kResize);
  if (mapped == static_cast<int>(SpdkEventType::kRemove)) {
    h->removed.store(true, std::memory_order_release);
  }
  if (h->event_cb) h->event_cb(mapped, h->event_ctx);
}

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

void dl_nvme_io_complete(void *cb_arg, const void *cpl) {
  auto *w = static_cast<DlBdevIoWrap *>(cb_arg);
  bool ok = true;
  if (cpl) {
    // NVMe CQE DW3 bits 17..31 encode status field (0 == success).
    uint32_t dw3 = 0;
    std::memcpy(&dw3, static_cast<const char *>(cpl) + 12, sizeof(dw3));
    ok = ((dw3 >> 17) & 0x7FFFu) == 0;
  }
  if (w) {
    auto cb = w->cb;
    void *ctx = w->ctx;
    delete w;
    if (cb) cb(ctx, ok ? 0 : -EIO);
  }
}

bool dl_nvme_probe_cb(void * /*cb_ctx*/, const void * /*trid*/,
                      void * /*opts*/) {
  return true;
}

void dl_nvme_attach_cb(void *cb_ctx, const void * /*trid*/, void *ctrlr,
                       const void * /*opts*/) {
  auto *h = static_cast<DlBdevHandle *>(cb_ctx);
  if (h && !h->nvme_ctrlr) h->nvme_ctrlr = ctrlr;
}

void dl_nvme_remove_cb(void *cb_ctx, void * /*ctrlr*/) {
  auto *h = static_cast<DlBdevHandle *>(cb_ctx);
  if (!h) return;
  h->removed.store(true, std::memory_order_release);
  if (h->event_cb) {
    h->event_cb(static_cast<int>(SpdkEventType::kRemove), h->event_ctx);
  }
}

int dl_spdk_open_target(const char *target_spec, uint32_t /*io_depth*/,
                        void **target_handle_out, uint64_t *capacity_bytes_out,
                        uint32_t *block_size_out) {
  auto &rt = dl_spdk_rt();
  if (!target_spec || !target_handle_out) return -ENOSYS;

  SpdkTargetSpec parsed;
  if (!parse_spdk_target_spec(target_spec, &parsed)) return -EINVAL;

  if (parsed.mode == SpdkTargetMode::kNvmePcie) {
    if (!rt.nvme_trid_parse || !rt.nvme_probe || !rt.nvme_get_ns ||
        !rt.nvme_alloc_qpair || !rt.nvme_ns_read || !rt.nvme_ns_write ||
        !rt.nvme_process_completions) {
      return -ENOSYS;
    }
    alignas(16) uint8_t trid_buf[1024] = {};
    if (rt.nvme_trid_parse(trid_buf, parsed.transport_id.c_str()) != 0) {
      return -EINVAL;
    }
    auto *h = new DlBdevHandle();
    h->is_nvme_direct = true;
    int prc = rt.nvme_probe(trid_buf, h, dl_nvme_probe_cb, dl_nvme_attach_cb,
                            dl_nvme_remove_cb);
    if (prc != 0 || !h->nvme_ctrlr) {
      delete h;
      return -ENOENT;
    }
    h->nvme_ns = rt.nvme_get_ns(h->nvme_ctrlr, 1);
    if (!h->nvme_ns) {
      if (rt.nvme_detach) rt.nvme_detach(h->nvme_ctrlr);
      delete h;
      return -ENOENT;
    }
    h->nvme_qpair = rt.nvme_alloc_qpair(h->nvme_ctrlr, nullptr, 0);
    if (!h->nvme_qpair) {
      if (rt.nvme_detach) rt.nvme_detach(h->nvme_ctrlr);
      delete h;
      return -EIO;
    }
    h->block_size = rt.nvme_ns_sector_size ? rt.nvme_ns_sector_size(h->nvme_ns)
                                           : 4096u;
    if (h->block_size == 0) h->block_size = 4096u;
    h->capacity_bytes = rt.nvme_ns_size ? rt.nvme_ns_size(h->nvme_ns) : 0;
    *target_handle_out = h;
    if (capacity_bytes_out) *capacity_bytes_out = h->capacity_bytes;
    if (block_size_out) *block_size_out = h->block_size;
    return 0;
  }

  if (!rt.bdev_open_ext) return -ENOSYS;
  auto *h = new DlBdevHandle();
  int rc = rt.bdev_open_ext(parsed.target_name.c_str(), /*write=*/true,
                            dl_bdev_event_cb, h, &h->desc);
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
  if (h->is_nvme_direct) {
    if (h->nvme_qpair && rt.nvme_free_qpair) rt.nvme_free_qpair(h->nvme_qpair);
    if (h->nvme_ctrlr && rt.nvme_detach) rt.nvme_detach(h->nvme_ctrlr);
    delete h;
    return;
  }
  if (h->channel && rt.put_io_channel) rt.put_io_channel(h->channel);
  if (h->desc && rt.bdev_close) rt.bdev_close(h->desc);
  delete h;
}

int dl_spdk_set_event_cb(void *target_handle, SpdkOps::EventFn cb,
                         void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  if (!h) return -EINVAL;
  h->event_cb = cb;
  h->event_ctx = cb_ctx;
  return 0;
}

void *dl_spdk_create_reactor_ctx(void *target_handle, uint32_t reactor_id,
                                 bool interrupt_mode, uint8_t /*qprio*/) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h) return nullptr;
  auto *rctx = new DlReactorCtx();
  rctx->interrupt_mode = interrupt_mode;
  if (h->is_nvme_direct) {
    if (rt.nvme_alloc_qpair && h->nvme_ctrlr) {
      rctx->nvme_qpair = rt.nvme_alloc_qpair(h->nvme_ctrlr, nullptr, 0);
    }
    if (!rctx->nvme_qpair) rctx->nvme_qpair = h->nvme_qpair;
    return rctx;
  }
  std::string tname = "ossfs_spdk_r" + std::to_string(reactor_id);
  if (interrupt_mode && rt.thread_create_interrupt) {
    rctx->spdk_thread = rt.thread_create_interrupt(tname.c_str(), nullptr);
  } else if (rt.thread_create) {
    rctx->spdk_thread = rt.thread_create(tname.c_str(), nullptr);
  }
  if (rctx->spdk_thread && rt.set_thread) {
    rt.set_thread(rctx->spdk_thread);
    if (rt.bdev_get_io_channel && h->desc) {
      rctx->channel = rt.bdev_get_io_channel(h->desc);
    }
  }
  if (!rctx->channel) rctx->channel = h->channel;
  return rctx;
}

void dl_spdk_destroy_reactor_ctx(void *target_handle, void *reactor_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto *rctx = static_cast<DlReactorCtx *>(reactor_ctx);
  if (!rctx) return;
  auto &rt = dl_spdk_rt();
  if (h && h->is_nvme_direct) {
    if (rctx->nvme_qpair && rctx->nvme_qpair != h->nvme_qpair &&
        rt.nvme_free_qpair) {
      rt.nvme_free_qpair(rctx->nvme_qpair);
    }
    delete rctx;
    return;
  }
  if (rctx->spdk_thread && rt.set_thread) {
    rt.set_thread(rctx->spdk_thread);
  }
  if (rctx->channel && (!h || rctx->channel != h->channel) &&
      rt.put_io_channel) {
    rt.put_io_channel(rctx->channel);
  }
  if (rctx->spdk_thread) {
    if (rt.thread_exit) rt.thread_exit(rctx->spdk_thread);
    if (rt.thread_poll) {
      for (int i = 0; i < 64; ++i) {
        if (rt.thread_is_exited && rt.thread_is_exited(rctx->spdk_thread)) {
          break;
        }
        rt.thread_poll(rctx->spdk_thread, 0, 0);
      }
    }
    if (rt.thread_destroy) rt.thread_destroy(rctx->spdk_thread);
  }
  delete rctx;
}

int dl_spdk_poll_reactor(void *target_handle, void *reactor_ctx,
                         uint32_t max_completions, uint32_t interrupt_wait_us) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto *rctx = static_cast<DlReactorCtx *>(reactor_ctx);
  auto &rt = dl_spdk_rt();
  if (!h) return 0;
  if (h->is_nvme_direct) {
    void *qp = (rctx && rctx->nvme_qpair) ? rctx->nvme_qpair : h->nvme_qpair;
    if (!qp || !rt.nvme_process_completions) return 0;
    int32_t n = rt.nvme_process_completions(qp, max_completions);
    return n > 0 ? n : 0;
  }
  void *thr = (rctx && rctx->spdk_thread) ? rctx->spdk_thread : h->thread;
  if (!thr || !rt.thread_poll) return 0;
  if (rt.set_thread) rt.set_thread(thr);
  uint64_t wait_arg =
      (rctx && rctx->interrupt_mode) ? static_cast<uint64_t>(interrupt_wait_us) : 0;
  return rt.thread_poll(thr, max_completions, wait_arg);
}

int dl_spdk_submit_read_impl(DlBdevHandle *h, DlReactorCtx *rctx, void *dma_buf,
                             uint64_t offset_bytes, size_t len_bytes,
                             SpdkOps::CompletionFn cb, void *cb_ctx) {
  auto &rt = dl_spdk_rt();
  if (!h) return -EINVAL;
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  if (h->is_nvme_direct) {
    void *qp = (rctx && rctx->nvme_qpair) ? rctx->nvme_qpair : h->nvme_qpair;
    if (!rt.nvme_ns_read || !qp || h->block_size == 0) return -EINVAL;
    auto *w = new DlBdevIoWrap{cb, cb_ctx};
    int rc = rt.nvme_ns_read(h->nvme_ns, qp, dma_buf,
                             offset_bytes / h->block_size,
                             static_cast<uint32_t>(len_bytes / h->block_size),
                             dl_nvme_io_complete, w, 0);
    if (rc != 0) delete w;
    return rc;
  }
  void *ch = (rctx && rctx->channel) ? rctx->channel : h->channel;
  if (!rt.bdev_read || !ch) return -EINVAL;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_read(h->desc, ch, dma_buf, offset_bytes, len_bytes,
                        dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_write_impl(DlBdevHandle *h, DlReactorCtx *rctx,
                              const void *dma_buf, uint64_t offset_bytes,
                              size_t len_bytes, SpdkOps::CompletionFn cb,
                              void *cb_ctx) {
  auto &rt = dl_spdk_rt();
  if (!h) return -EINVAL;
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  if (h->is_nvme_direct) {
    void *qp = (rctx && rctx->nvme_qpair) ? rctx->nvme_qpair : h->nvme_qpair;
    if (!rt.nvme_ns_write || !qp || h->block_size == 0) return -EINVAL;
    auto *w = new DlBdevIoWrap{cb, cb_ctx};
    int rc = rt.nvme_ns_write(h->nvme_ns, qp, const_cast<void *>(dma_buf),
                              offset_bytes / h->block_size,
                              static_cast<uint32_t>(len_bytes / h->block_size),
                              dl_nvme_io_complete, w, 0);
    if (rc != 0) delete w;
    return rc;
  }
  void *ch = (rctx && rctx->channel) ? rctx->channel : h->channel;
  if (!rt.bdev_write || !ch) return -EINVAL;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_write(h->desc, ch, const_cast<void *>(dma_buf), offset_bytes,
                         len_bytes, dl_bdev_io_complete, w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_read(void *target_handle, void *dma_buf,
                        uint64_t offset_bytes, size_t len_bytes,
                        SpdkOps::CompletionFn cb, void *cb_ctx) {
  return dl_spdk_submit_read_impl(static_cast<DlBdevHandle *>(target_handle),
                                  nullptr, dma_buf, offset_bytes, len_bytes, cb,
                                  cb_ctx);
}

int dl_spdk_submit_write(void *target_handle, const void *dma_buf,
                         uint64_t offset_bytes, size_t len_bytes,
                         SpdkOps::CompletionFn cb, void *cb_ctx) {
  return dl_spdk_submit_write_impl(static_cast<DlBdevHandle *>(target_handle),
                                   nullptr, dma_buf, offset_bytes, len_bytes,
                                   cb, cb_ctx);
}

int dl_spdk_submit_read_on_reactor(void *target_handle, void *reactor_ctx,
                                   void *dma_buf, uint64_t offset_bytes,
                                   size_t len_bytes, SpdkOps::CompletionFn cb,
                                   void *cb_ctx) {
  return dl_spdk_submit_read_impl(static_cast<DlBdevHandle *>(target_handle),
                                  static_cast<DlReactorCtx *>(reactor_ctx),
                                  dma_buf, offset_bytes, len_bytes, cb, cb_ctx);
}

int dl_spdk_submit_write_on_reactor(void *target_handle, void *reactor_ctx,
                                    const void *dma_buf, uint64_t offset_bytes,
                                    size_t len_bytes, SpdkOps::CompletionFn cb,
                                    void *cb_ctx) {
  return dl_spdk_submit_write_impl(static_cast<DlBdevHandle *>(target_handle),
                                   static_cast<DlReactorCtx *>(reactor_ctx),
                                   dma_buf, offset_bytes, len_bytes, cb,
                                   cb_ctx);
}

int dl_spdk_submit_readv(void *target_handle, const struct iovec *iov,
                         int iovcnt, uint64_t offset_bytes, size_t len_bytes,
                         SpdkOps::CompletionFn cb, void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || h->is_nvme_direct || !rt.bdev_readv || !iov || iovcnt <= 0) {
    return -EOPNOTSUPP;
  }
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_readv(h->desc, h->channel, const_cast<struct iovec *>(iov),
                         iovcnt, offset_bytes, len_bytes, dl_bdev_io_complete,
                         w);
  if (rc != 0) delete w;
  return rc;
}

int dl_spdk_submit_writev(void *target_handle, const struct iovec *iov,
                          int iovcnt, uint64_t offset_bytes, size_t len_bytes,
                          SpdkOps::CompletionFn cb, void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || h->is_nvme_direct || !rt.bdev_writev || !iov || iovcnt <= 0) {
    return -EOPNOTSUPP;
  }
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  auto *w = new DlBdevIoWrap{cb, cb_ctx};
  int rc = rt.bdev_writev(h->desc, h->channel, const_cast<struct iovec *>(iov),
                          iovcnt, offset_bytes, len_bytes, dl_bdev_io_complete,
                          w);
  if (rc != 0) delete w;
  return rc;
}

bool dl_spdk_supports_sgl(void *target_handle) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h || h->is_nvme_direct || !rt.bdev_readv || !rt.bdev_writev) {
    return false;
  }
  if (rt.bdev_sgl_supported && h->bdev) {
    return rt.bdev_sgl_supported(h->bdev);
  }
  return true;
}

int dl_spdk_submit_flush(void *target_handle, SpdkOps::CompletionFn cb,
                         void *cb_ctx) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  auto &rt = dl_spdk_rt();
  if (!h) return -EINVAL;
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  if (h->is_nvme_direct) {
    if (!rt.nvme_ns_flush) {
      if (cb) cb(cb_ctx, 0);
      return 0;
    }
    auto *w = new DlBdevIoWrap{cb, cb_ctx};
    int rc = rt.nvme_ns_flush(h->nvme_ns, h->nvme_qpair, dl_nvme_io_complete, w);
    if (rc != 0) delete w;
    return rc;
  }
  if (!rt.bdev_flush) {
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
  if (!h) return -EINVAL;
  if (h->removed.load(std::memory_order_acquire)) return -ENODEV;
  if (h->is_nvme_direct || !rt.bdev_unmap) {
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
  return dl_spdk_poll_reactor(target_handle, nullptr, max_completions, 0);
}

int dl_spdk_health_check(void *target_handle) {
  auto *h = static_cast<DlBdevHandle *>(target_handle);
  if (!h) return -EBADF;
  return h->removed.load(std::memory_order_acquire) ? -ENODEV : 0;
}

}  // namespace

// ==================== Target Spec Parser ====================

bool parse_spdk_target_spec(std::string_view spec, SpdkTargetSpec *out) {
  if (!out || spec.empty()) return false;
  *out = SpdkTargetSpec{};
  std::string s(spec);
  if (s.rfind("spdk:", 0) == 0) s = s.substr(5);
  if (s.empty()) return false;

  if (s.rfind("json:", 0) == 0) {
    std::string rest = s.substr(5);
    size_t colon = rest.rfind(':');
    if (colon == std::string::npos || colon == 0 ||
        colon + 1 >= rest.size()) {
      return false;
    }
    out->mode = SpdkTargetMode::kBdevJson;
    out->json_config_path = rest.substr(0, colon);
    out->target_name = rest.substr(colon + 1);
    return true;
  }
  if (s.rfind("uring:", 0) == 0 || s.rfind("aio:", 0) == 0) {
    const bool is_uring = (s.rfind("uring:", 0) == 0);
    std::string rest = s.substr(is_uring ? 6 : 4);
    if (rest.empty()) return false;
    uint32_t bs = 4096;
    size_t last_colon = rest.rfind(':');
    if (last_colon != std::string::npos && last_colon + 1 < rest.size()) {
      uint64_t parsed_bs = 0;
      if (parse_u64_strict(rest.substr(last_colon + 1), &parsed_bs) &&
          parsed_bs >= 512 && (parsed_bs & (parsed_bs - 1)) == 0 &&
          parsed_bs <= 65536) {
        bs = static_cast<uint32_t>(parsed_bs);
        rest = rest.substr(0, last_colon);
      }
    }
    if (rest.empty()) return false;
    out->mode =
        is_uring ? SpdkTargetMode::kBdevUring : SpdkTargetMode::kBdevAio;
    out->backing_path = rest;
    out->block_size_hint = bs;
    // Derive a deterministic bdev name from path (replacing '/' with '_').
    std::string bname = is_uring ? "Uring_" : "Aio_";
    for (char c : rest) {
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9')) {
        bname.push_back(c);
      } else {
        bname.push_back('_');
      }
    }
    out->target_name = std::move(bname);
    return true;
  }
  if (s.rfind("malloc:", 0) == 0) {
    // Format: spdk:malloc:<name>:<size_mb>[:<block_size>]
    std::string rest = s.substr(7);
    size_t c1 = rest.find(':');
    if (c1 == std::string::npos || c1 == 0 || c1 + 1 >= rest.size()) {
      return false;
    }
    std::string name = rest.substr(0, c1);
    std::string tail = rest.substr(c1 + 1);
    size_t c2 = tail.find(':');
    uint64_t size_mb = 0;
    uint64_t bs = 4096;
    if (c2 == std::string::npos) {
      if (!parse_u64_strict(tail, &size_mb) || size_mb == 0) return false;
    } else {
      if (!parse_u64_strict(tail.substr(0, c2), &size_mb) || size_mb == 0) {
        return false;
      }
      if (!parse_u64_strict(tail.substr(c2 + 1), &bs) || bs < 512 ||
          (bs & (bs - 1)) != 0 || bs > 65536) {
        return false;
      }
    }
    out->mode = SpdkTargetMode::kBdevMalloc;
    out->target_name = std::move(name);
    out->malloc_size_mb = size_mb;
    out->block_size_hint = static_cast<uint32_t>(bs);
    return true;
  }
  if (s.rfind("trtype:", 0) == 0) {
    out->mode = SpdkTargetMode::kNvmePcie;
    out->transport_id = s;
    size_t tr = s.find("traddr:");
    out->target_name = (tr != std::string::npos) ? s.substr(tr + 7) : s;
    return !out->target_name.empty();
  }
  if (s.rfind("nvme:", 0) == 0) {
    std::string bdf = s.substr(5);
    if (bdf.empty()) return false;
    out->mode = SpdkTargetMode::kNvmePcie;
    out->target_name = bdf;
    out->transport_id = "trtype:PCIe traddr:" + bdf;
    return true;
  }
  if (s.rfind("bdev:", 0) == 0) {
    std::string name = s.substr(5);
    if (name.empty()) return false;
    out->mode = SpdkTargetMode::kBdev;
    out->target_name = std::move(name);
    return true;
  }
  out->mode = SpdkTargetMode::kBdev;
  out->target_name = std::move(s);
  return true;
}

// ==================== SpdkLoader ====================

SpdkLoader &SpdkLoader::global() {
  static SpdkLoader inst;
  return inst;
}

SpdkLoader::SpdkLoader() {
  auto &rt = dl_spdk_rt();
  rt.env_lib = ::dlopen("libspdk_env_dpdk.so", RTLD_NOW | RTLD_GLOBAL);
  rt.bdev_lib = ::dlopen("libspdk_bdev.so", RTLD_NOW | RTLD_GLOBAL);
  rt.nvme_lib = ::dlopen("libspdk_nvme.so", RTLD_NOW | RTLD_GLOBAL);
  rt.thread_lib = ::dlopen("libspdk_thread.so", RTLD_NOW | RTLD_GLOBAL);
  // Optional dynamic bdev plugin libraries (non-fatal if absent):
  rt.bdev_nvme_lib = ::dlopen("libspdk_bdev_nvme.so", RTLD_NOW | RTLD_GLOBAL);
  rt.bdev_uring_lib = ::dlopen("libspdk_bdev_uring.so", RTLD_NOW | RTLD_GLOBAL);
  rt.bdev_aio_lib = ::dlopen("libspdk_bdev_aio.so", RTLD_NOW | RTLD_GLOBAL);
  rt.bdev_malloc_lib =
      ::dlopen("libspdk_bdev_malloc.so", RTLD_NOW | RTLD_GLOBAL);
  rt.init_lib = ::dlopen("libspdk_init.so", RTLD_NOW | RTLD_GLOBAL);

  if (!rt.env_lib || (!rt.bdev_lib && !rt.nvme_lib)) {
    load_error_ =
        "SPDK shared libraries (libspdk_env_dpdk.so + libspdk_bdev.so / "
        "libspdk_nvme.so) not installed on host";
    available_ = false;
    return;
  }

  rt.env_opts_init = reinterpret_cast<DlSpdkRuntime::EnvOptsInitFn>(
      ::dlsym(rt.env_lib, "spdk_env_opts_init"));
  rt.env_init = reinterpret_cast<DlSpdkRuntime::EnvInitFn>(
      ::dlsym(rt.env_lib, "spdk_env_init"));
  rt.env_fini = reinterpret_cast<DlSpdkRuntime::EnvFiniFn>(
      ::dlsym(rt.env_lib, "spdk_env_fini"));
  rt.mem_register = reinterpret_cast<DlSpdkRuntime::MemRegisterFn>(
      ::dlsym(rt.env_lib, "spdk_mem_register"));
  rt.mem_unregister = reinterpret_cast<DlSpdkRuntime::MemUnregisterFn>(
      ::dlsym(rt.env_lib, "spdk_mem_unregister"));
  rt.dma_zmalloc = reinterpret_cast<DlSpdkRuntime::DmaZmallocFn>(
      ::dlsym(rt.env_lib, "spdk_dma_zmalloc"));
  rt.dma_free = reinterpret_cast<DlSpdkRuntime::DmaFreeFn>(
      ::dlsym(rt.env_lib, "spdk_dma_free"));

  if (rt.bdev_lib) {
    rt.bdev_init = reinterpret_cast<DlSpdkRuntime::BdevInitFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_initialize"));
    rt.bdev_finish = reinterpret_cast<DlSpdkRuntime::BdevFinishFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_finish"));
    rt.bdev_open_ext = reinterpret_cast<DlSpdkRuntime::BdevOpenExtFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_open_ext"));
    rt.bdev_close = reinterpret_cast<DlSpdkRuntime::BdevCloseFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_close"));
    rt.bdev_desc_get_bdev = reinterpret_cast<DlSpdkRuntime::BdevDescGetBdevFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_desc_get_bdev"));
    rt.bdev_get_by_name = reinterpret_cast<DlSpdkRuntime::BdevGetByNameFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_get_by_name"));
    rt.bdev_get_block_size =
        reinterpret_cast<DlSpdkRuntime::BdevGetBlockSizeFn>(
            ::dlsym(rt.bdev_lib, "spdk_bdev_get_block_size"));
    rt.bdev_get_num_blocks =
        reinterpret_cast<DlSpdkRuntime::BdevGetNumBlocksFn>(
            ::dlsym(rt.bdev_lib, "spdk_bdev_get_num_blocks"));
    rt.bdev_get_io_channel =
        reinterpret_cast<DlSpdkRuntime::BdevGetIoChannelFn>(
            ::dlsym(rt.bdev_lib, "spdk_bdev_get_io_channel"));
    rt.bdev_read = reinterpret_cast<DlSpdkRuntime::BdevReadFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_read"));
    rt.bdev_write = reinterpret_cast<DlSpdkRuntime::BdevWriteFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_write"));
    rt.bdev_readv = reinterpret_cast<DlSpdkRuntime::BdevReadvFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_readv"));
    rt.bdev_writev = reinterpret_cast<DlSpdkRuntime::BdevWritevFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_writev"));
    rt.bdev_flush = reinterpret_cast<DlSpdkRuntime::BdevFlushFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_flush"));
    rt.bdev_unmap = reinterpret_cast<DlSpdkRuntime::BdevUnmapFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_unmap"));
    rt.bdev_free_io = reinterpret_cast<DlSpdkRuntime::BdevFreeIoFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_free_io"));
    rt.bdev_sgl_supported = reinterpret_cast<DlSpdkRuntime::BdevSglSupportedFn>(
        ::dlsym(rt.bdev_lib, "spdk_bdev_sgl_supported"));
  }
  if (rt.bdev_uring_lib) {
    rt.create_uring_bdev = reinterpret_cast<DlSpdkRuntime::CreateUringBdevFn>(
        ::dlsym(rt.bdev_uring_lib, "create_uring_bdev"));
    rt.delete_uring_bdev = reinterpret_cast<DlSpdkRuntime::DeleteUringBdevFn>(
        ::dlsym(rt.bdev_uring_lib, "delete_uring_bdev"));
  }
  if (rt.bdev_aio_lib) {
    rt.create_aio_bdev = reinterpret_cast<DlSpdkRuntime::CreateAioBdevFn>(
        ::dlsym(rt.bdev_aio_lib, "create_aio_bdev"));
  }
  if (rt.bdev_malloc_lib) {
    rt.create_malloc_disk = reinterpret_cast<DlSpdkRuntime::CreateMallocDiskFn>(
        ::dlsym(rt.bdev_malloc_lib, "create_malloc_disk"));
    rt.delete_malloc_disk = reinterpret_cast<DlSpdkRuntime::DeleteMallocDiskFn>(
        ::dlsym(rt.bdev_malloc_lib, "delete_malloc_disk"));
  }
  if (rt.bdev_nvme_lib) {
    rt.bdev_nvme_enable_wrr =
        reinterpret_cast<DlSpdkRuntime::BdevNvmeEnableWrrFn>(
            ::dlsym(rt.bdev_nvme_lib, "spdk_bdev_nvme_enable_wrr"));
  }
  if (rt.init_lib) {
    rt.subsystem_init_from_json =
        reinterpret_cast<DlSpdkRuntime::SubsystemInitFromJsonFn>(
            ::dlsym(rt.init_lib, "spdk_subsystem_init_from_json_config"));
  }
  if (rt.nvme_lib) {
    rt.nvme_trid_parse = reinterpret_cast<DlSpdkRuntime::NvmeTridParseFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_transport_id_parse"));
    rt.nvme_probe = reinterpret_cast<DlSpdkRuntime::NvmeProbeFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_probe"));
    rt.nvme_detach = reinterpret_cast<DlSpdkRuntime::NvmeDetachFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_detach"));
    rt.nvme_get_ns = reinterpret_cast<DlSpdkRuntime::NvmeGetNsFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ctrlr_get_ns"));
    rt.nvme_ns_sector_size =
        reinterpret_cast<DlSpdkRuntime::NvmeNsSectorSizeFn>(
            ::dlsym(rt.nvme_lib, "spdk_nvme_ns_get_sector_size"));
    rt.nvme_ns_size = reinterpret_cast<DlSpdkRuntime::NvmeNsSizeFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ns_get_size"));
    rt.nvme_alloc_qpair = reinterpret_cast<DlSpdkRuntime::NvmeAllocQpairFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ctrlr_alloc_io_qpair"));
    rt.nvme_free_qpair = reinterpret_cast<DlSpdkRuntime::NvmeFreeQpairFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ctrlr_free_io_qpair"));
    rt.nvme_ns_read = reinterpret_cast<DlSpdkRuntime::NvmeNsReadFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ns_cmd_read"));
    rt.nvme_ns_write = reinterpret_cast<DlSpdkRuntime::NvmeNsWriteFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ns_cmd_write"));
    rt.nvme_ns_flush = reinterpret_cast<DlSpdkRuntime::NvmeNsFlushFn>(
        ::dlsym(rt.nvme_lib, "spdk_nvme_ns_cmd_flush"));
    rt.nvme_process_completions =
        reinterpret_cast<DlSpdkRuntime::NvmeProcessCompletionsFn>(
            ::dlsym(rt.nvme_lib, "spdk_nvme_qpair_process_completions"));
  }
  if (rt.thread_lib) {
    rt.thread_lib_init = reinterpret_cast<DlSpdkRuntime::ThreadLibInitFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_lib_init"));
    rt.thread_lib_fini = reinterpret_cast<DlSpdkRuntime::ThreadLibFiniFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_lib_fini"));
    rt.thread_create = reinterpret_cast<DlSpdkRuntime::ThreadCreateFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_create"));
    rt.thread_create_interrupt =
        reinterpret_cast<DlSpdkRuntime::ThreadCreateInterruptFn>(
            ::dlsym(rt.thread_lib, "spdk_thread_create_interrupt"));
    rt.interrupt_mode_enable =
        reinterpret_cast<DlSpdkRuntime::InterruptModeEnableFn>(
            ::dlsym(rt.thread_lib, "spdk_interrupt_mode_enable"));
    rt.set_thread = reinterpret_cast<DlSpdkRuntime::SetThreadFn>(
        ::dlsym(rt.thread_lib, "spdk_set_thread"));
    rt.get_thread = reinterpret_cast<DlSpdkRuntime::GetThreadFn>(
        ::dlsym(rt.thread_lib, "spdk_get_thread"));
    rt.thread_poll = reinterpret_cast<DlSpdkRuntime::ThreadPollFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_poll"));
    rt.thread_send_msg = reinterpret_cast<DlSpdkRuntime::ThreadSendMsgFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_send_msg"));
    rt.thread_exit = reinterpret_cast<DlSpdkRuntime::ThreadExitFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_exit"));
    rt.thread_destroy = reinterpret_cast<DlSpdkRuntime::ThreadDestroyFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_destroy"));
    rt.thread_is_exited = reinterpret_cast<DlSpdkRuntime::ThreadIsExitedFn>(
        ::dlsym(rt.thread_lib, "spdk_thread_is_exited"));
    rt.put_io_channel = reinterpret_cast<DlSpdkRuntime::PutIoChannelFn>(
        ::dlsym(rt.thread_lib, "spdk_put_io_channel"));
  }

  bdev_available_ = (rt.dma_zmalloc && rt.dma_free && rt.bdev_open_ext &&
                     rt.bdev_close && rt.bdev_read && rt.bdev_write);
  nvme_available_ = (rt.dma_zmalloc && rt.dma_free && rt.nvme_trid_parse &&
                     rt.nvme_probe && rt.nvme_get_ns && rt.nvme_alloc_qpair &&
                     rt.nvme_ns_read && rt.nvme_ns_write &&
                     rt.nvme_process_completions);
  env_init_available_ =
      (rt.env_opts_init && rt.env_init && rt.thread_lib_init &&
       rt.thread_create && rt.bdev_init);
  interrupt_mode_available_ =
      (rt.interrupt_mode_enable != nullptr &&
       rt.thread_create_interrupt != nullptr);
  bdev_nvme_available_ = (rt.bdev_nvme_lib != nullptr);
  bdev_uring_available_ = (rt.create_uring_bdev != nullptr);
  bdev_aio_available_ = (rt.create_aio_bdev != nullptr);
  bdev_malloc_available_ = (rt.create_malloc_disk != nullptr);
  json_config_available_ = (rt.subsystem_init_from_json != nullptr);

  if (!bdev_available_ && !nvme_available_) {
    load_error_ = "SPDK shared libraries loaded but required symbols missing";
    available_ = false;
    return;
  }

  ops_.dma_zmalloc = rt.dma_zmalloc;
  ops_.dma_free = rt.dma_free;
  ops_.mem_register = rt.mem_register;
  ops_.mem_unregister = rt.mem_unregister;
  ops_.open_target = dl_spdk_open_target;
  ops_.close_target = dl_spdk_close_target;
  ops_.set_event_cb = dl_spdk_set_event_cb;
  ops_.create_reactor_context = dl_spdk_create_reactor_ctx;
  ops_.destroy_reactor_context = dl_spdk_destroy_reactor_ctx;
  ops_.poll_reactor = dl_spdk_poll_reactor;
  ops_.submit_read = dl_spdk_submit_read;
  ops_.submit_write = dl_spdk_submit_write;
  ops_.submit_read_on_reactor = dl_spdk_submit_read_on_reactor;
  ops_.submit_write_on_reactor = dl_spdk_submit_write_on_reactor;
  ops_.submit_flush = dl_spdk_submit_flush;
  ops_.submit_unmap = dl_spdk_submit_unmap;
  ops_.poll_completions = dl_spdk_poll_completions;
  ops_.submit_readv = rt.bdev_readv ? dl_spdk_submit_readv : nullptr;
  ops_.submit_writev = rt.bdev_writev ? dl_spdk_submit_writev : nullptr;
  ops_.supports_sgl = dl_spdk_supports_sgl;
  ops_.health_check = dl_spdk_health_check;
  available_ = true;
}

// ==================== SpdkRuntimeEnv ====================

SpdkRuntimeEnv &SpdkRuntimeEnv::global() {
  static SpdkRuntimeEnv env;
  return env;
}

SpdkRuntimeEnv::~SpdkRuntimeEnv() {
  std::lock_guard<std::mutex> lk(lifecycle_mu_);
  if (control_thread_.joinable()) {
    stop_requested_.store(true, std::memory_order_release);
    control_thread_.join();
  }
}

void SpdkRuntimeEnv::control_thread_main(Options opts) {
  auto &rt = dl_spdk_rt();
  int rc = 0;

  if (opts.enable_interrupt_mode && rt.interrupt_mode_enable) {
    (void)rt.interrupt_mode_enable();
  }
  if (rt.env_opts_init && rt.env_init) {
    alignas(16) uint8_t env_opts_buf[512] = {};
    rt.env_opts_init(env_opts_buf);
    rc = rt.env_init(env_opts_buf);
    if (rc < 0) {
      std::lock_guard<std::mutex> lk(init_mu_);
      init_rc_ = -EIO;
      init_finished_ = true;
      init_cv_.notify_all();
      return;
    }
  }
  if (rt.thread_lib_init) {
    (void)rt.thread_lib_init(nullptr, 0);
  }
  if (rt.thread_create) {
    control_spdk_thread_ = rt.thread_create("ossfs2_spdk_ctrl", nullptr);
    if (control_spdk_thread_ && rt.set_thread) {
      rt.set_thread(control_spdk_thread_);
    }
  }
  if (opts.enable_wrr && rt.bdev_nvme_enable_wrr) {
    rt.bdev_nvme_enable_wrr();
  }
  if (rt.bdev_init && control_spdk_thread_) {
    struct BdevInitWait {
      std::atomic<bool> done{false};
      int rc = 0;
    } wait;
    rt.bdev_init(
        [](void *arg, int brc) {
          auto *w = static_cast<BdevInitWait *>(arg);
          w->rc = brc;
          w->done.store(true, std::memory_order_release);
        },
        &wait);
    while (!wait.done.load(std::memory_order_acquire)) {
      if (rt.thread_poll) rt.thread_poll(control_spdk_thread_, 0, 0);
      std::this_thread::sleep_for(std::chrono::microseconds(50));
    }
    if (wait.rc != 0) rc = -EIO;
  }

  // Retroactively register any pre-registered external DMA regions (e.g. L1 SHM).
  if (rc == 0 && rt.mem_register) {
    std::unique_lock<std::shared_mutex> dlk(dma_mu_);
    for (auto &reg : dma_regions_) {
      if (!reg.spdk_registered && reg.end > reg.start) {
        if (rt.mem_register(reinterpret_cast<void *>(reg.start),
                            static_cast<size_t>(reg.end - reg.start)) == 0) {
          reg.spdk_registered = true;
        }
      }
    }
  }

  {
    std::lock_guard<std::mutex> lk(init_mu_);
    init_rc_ = rc;
    if (rc == 0) runtime_active_.store(true, std::memory_order_release);
    init_finished_ = true;
    init_cv_.notify_all();
  }

  while (!stop_requested_.load(std::memory_order_acquire)) {
    if (control_spdk_thread_ && rt.thread_poll) {
      rt.thread_poll(control_spdk_thread_, 0, 0);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }

  runtime_active_.store(false, std::memory_order_release);
  if (rt.bdev_finish && control_spdk_thread_) {
    std::atomic<bool> fdone{false};
    rt.bdev_finish(
        [](void *arg) {
          static_cast<std::atomic<bool> *>(arg)->store(
              true, std::memory_order_release);
        },
        &fdone);
    for (int i = 0; i < 2000 && !fdone.load(std::memory_order_acquire); ++i) {
      if (rt.thread_poll) rt.thread_poll(control_spdk_thread_, 0, 0);
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  if (control_spdk_thread_) {
    if (rt.thread_exit) rt.thread_exit(control_spdk_thread_);
    if (rt.thread_poll) {
      for (int i = 0; i < 64; ++i) {
        if (rt.thread_is_exited && rt.thread_is_exited(control_spdk_thread_)) {
          break;
        }
        rt.thread_poll(control_spdk_thread_, 0, 0);
      }
    }
    if (rt.thread_destroy) rt.thread_destroy(control_spdk_thread_);
    control_spdk_thread_ = nullptr;
  }
  if (rt.thread_lib_fini) rt.thread_lib_fini();
  if (rt.env_fini) rt.env_fini();
}

int SpdkRuntimeEnv::acquire(const Options &opts) {
  std::lock_guard<std::mutex> lk(lifecycle_mu_);
  if (ref_count_.load(std::memory_order_relaxed) > 0) {
    ref_count_.fetch_add(1, std::memory_order_relaxed);
    return runtime_active_.load(std::memory_order_acquire) ? 0 : -EIO;
  }
  if (!SpdkLoader::global().available()) return -ENOSYS;
  if (!SpdkLoader::global().env_init_available()) {
    // External host already initialized SPDK (or direct NVMe probe mode).
    ref_count_.store(1, std::memory_order_relaxed);
    runtime_active_.store(true, std::memory_order_release);
    return 0;
  }

  stop_requested_.store(false, std::memory_order_release);
  {
    std::lock_guard<std::mutex> ilk(init_mu_);
    init_finished_ = false;
    init_rc_ = 0;
  }
  control_thread_ =
      std::thread(&SpdkRuntimeEnv::control_thread_main, this, opts);

  std::unique_lock<std::mutex> ilk(init_mu_);
  init_cv_.wait(ilk, [this]() { return init_finished_; });
  if (init_rc_ != 0) {
    stop_requested_.store(true, std::memory_order_release);
    ilk.unlock();
    if (control_thread_.joinable()) control_thread_.join();
    return init_rc_;
  }
  ref_count_.store(1, std::memory_order_relaxed);
  return 0;
}

void SpdkRuntimeEnv::release() {
  std::lock_guard<std::mutex> lk(lifecycle_mu_);
  uint32_t prev = ref_count_.load(std::memory_order_relaxed);
  if (prev == 0) return;
  if (prev > 1) {
    ref_count_.store(prev - 1, std::memory_order_relaxed);
    return;
  }
  ref_count_.store(0, std::memory_order_relaxed);
  loaded_json_configs_.clear();
  if (control_thread_.joinable()) {
    stop_requested_.store(true, std::memory_order_release);
    control_thread_.join();
  } else {
    runtime_active_.store(false, std::memory_order_release);
  }
}

int SpdkRuntimeEnv::ensure_target_bdev(const SpdkTargetSpec &spec,
                                       std::string *bdev_name_out) {
  if (bdev_name_out) *bdev_name_out = spec.target_name;
  if (spec.mode == SpdkTargetMode::kBdev ||
      spec.mode == SpdkTargetMode::kNvmePcie) {
    return 0;
  }

  auto &rt = dl_spdk_rt();
  if (!control_spdk_thread_ || !rt.thread_send_msg) return -ENOSYS;

  if (spec.mode == SpdkTargetMode::kBdevJson) {
    if (spec.json_config_path.empty() ||
        ::access(spec.json_config_path.c_str(), R_OK) != 0) {
      return -ENOENT;
    }
    if (!rt.subsystem_init_from_json) return -ENOSYS;
    {
      std::lock_guard<std::mutex> lk(lifecycle_mu_);
      if (std::find(loaded_json_configs_.begin(), loaded_json_configs_.end(),
                    spec.json_config_path) != loaded_json_configs_.end()) {
        return 0;
      }
    }
    struct JsonLoadCtx {
      std::string path;
      std::mutex mu;
      std::condition_variable cv;
      bool done = false;
      int rc = 0;
    } jctx{spec.json_config_path, {}, {}, false, 0};

    int send_rc = rt.thread_send_msg(
        control_spdk_thread_,
        [](void *arg) {
          auto *c = static_cast<JsonLoadCtx *>(arg);
          auto &r = dl_spdk_rt();
          r.subsystem_init_from_json(
              c->path.c_str(), nullptr,
              [](int brc, void *a) {
                auto *jc = static_cast<JsonLoadCtx *>(a);
                {
                  std::lock_guard<std::mutex> lk(jc->mu);
                  jc->rc = (brc == 0) ? 0 : -EIO;
                  jc->done = true;
                }
                jc->cv.notify_one();
              },
              c, /*stop_on_error=*/false);
        },
        &jctx);
    if (send_rc != 0) return -EIO;
    std::unique_lock<std::mutex> lk(jctx.mu);
    jctx.cv.wait_for(lk, std::chrono::seconds(10), [&]() { return jctx.done; });
    if (!jctx.done) return -ETIMEDOUT;
    if (jctx.rc == 0) {
      std::lock_guard<std::mutex> llk(lifecycle_mu_);
      loaded_json_configs_.push_back(spec.json_config_path);
    }
    return jctx.rc;
  }

  struct CreateCtx {
    const SpdkTargetSpec *spec = nullptr;
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    int rc = 0;
  } ctx;
  ctx.spec = &spec;

  int send_rc = rt.thread_send_msg(
      control_spdk_thread_,
      [](void *arg) {
        auto *c = static_cast<CreateCtx *>(arg);
        auto &r = dl_spdk_rt();
        int res = -ENOSYS;
        if (r.bdev_get_by_name &&
            r.bdev_get_by_name(c->spec->target_name.c_str()) != nullptr) {
          res = 0;
        } else if (c->spec->mode == SpdkTargetMode::kBdevUring &&
                   r.create_uring_bdev) {
          void *dev = r.create_uring_bdev(
              c->spec->target_name.c_str(), c->spec->backing_path.c_str(),
              c->spec->block_size_hint > 0 ? c->spec->block_size_hint : 4096u);
          res = dev ? 0 : -EIO;
        } else if (c->spec->mode == SpdkTargetMode::kBdevAio &&
                   r.create_aio_bdev) {
          res = r.create_aio_bdev(
              c->spec->target_name.c_str(), c->spec->backing_path.c_str(),
              c->spec->block_size_hint > 0 ? c->spec->block_size_hint : 4096u);
        }
        {
          std::lock_guard<std::mutex> lk(c->mu);
          c->rc = res;
          c->done = true;
        }
        c->cv.notify_one();
      },
      &ctx);
  if (send_rc != 0) return -EIO;

  std::unique_lock<std::mutex> lk(ctx.mu);
  ctx.cv.wait(lk, [&]() { return ctx.done; });
  return ctx.rc;
}

void SpdkRuntimeEnv::remove_dynamic_bdev(const SpdkTargetSpec &spec,
                                         const std::string &bdev_name) {
  if (bdev_name.empty()) return;
  auto &rt = dl_spdk_rt();
  if (!control_spdk_thread_ || !rt.thread_send_msg) return;
  if (spec.mode != SpdkTargetMode::kBdevUring &&
      spec.mode != SpdkTargetMode::kBdevMalloc) {
    return;
  }

  struct RemoveCtx {
    SpdkTargetMode mode;
    std::string name;
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
  } ctx{spec.mode, bdev_name, {}, {}, false};

  int send_rc = rt.thread_send_msg(
      control_spdk_thread_,
      [](void *arg) {
        auto *c = static_cast<RemoveCtx *>(arg);
        auto &r = dl_spdk_rt();
        if (c->mode == SpdkTargetMode::kBdevUring && r.bdev_get_by_name &&
            r.delete_uring_bdev) {
          void *bdev = r.bdev_get_by_name(c->name.c_str());
          if (bdev) {
            r.delete_uring_bdev(
                bdev,
                [](void *a, int /*rc*/) {
                  auto *rcx = static_cast<RemoveCtx *>(a);
                  {
                    std::lock_guard<std::mutex> lk(rcx->mu);
                    rcx->done = true;
                  }
                  rcx->cv.notify_one();
                },
                c);
            return;
          }
        } else if (c->mode == SpdkTargetMode::kBdevMalloc &&
                   r.delete_malloc_disk) {
          r.delete_malloc_disk(
              c->name.c_str(),
              [](void *a, int /*rc*/) {
                auto *rcx = static_cast<RemoveCtx *>(a);
                {
                  std::lock_guard<std::mutex> lk(rcx->mu);
                  rcx->done = true;
                }
                rcx->cv.notify_one();
              },
              c);
          return;
        }
        {
          std::lock_guard<std::mutex> lk(c->mu);
          c->done = true;
        }
        c->cv.notify_one();
      },
      &ctx);
  if (send_rc == 0) {
    std::unique_lock<std::mutex> lk(ctx.mu);
    ctx.cv.wait_for(lk, std::chrono::seconds(2), [&]() { return ctx.done; });
  }
}

int SpdkRuntimeEnv::register_dma_region(void *addr, size_t len,
                                        const SpdkOps *ops_override) {
  if (!addr || len == 0) return -EINVAL;
  const uintptr_t s = reinterpret_cast<uintptr_t>(addr);
  const uintptr_t e = s + len;
  if (e < s) return -EINVAL;

  std::unique_lock<std::shared_mutex> lk(dma_mu_);
  for (const auto &r : dma_regions_) {
    if (r.start == s && r.end == e) return 0;
  }

  bool spdk_reg = false;
  if (ops_override && ops_override->mem_register) {
    int rc = ops_override->mem_register(addr, len);
    if (rc != 0) return rc < 0 ? rc : -EIO;
    spdk_reg = true;
  } else if (runtime_active_.load(std::memory_order_acquire) &&
             dl_spdk_rt().mem_register) {
    int rc = dl_spdk_rt().mem_register(addr, len);
    if (rc != 0) return rc < 0 ? rc : -EIO;
    spdk_reg = true;
  }

  dma_regions_.push_back(DmaRegion{s, e, spdk_reg});
  registered_dma_bytes_.fetch_add(len, std::memory_order_relaxed);
  return 0;
}

void SpdkRuntimeEnv::unregister_dma_region(void *addr, size_t len,
                                           const SpdkOps *ops_override) {
  if (!addr || len == 0) return;
  const uintptr_t s = reinterpret_cast<uintptr_t>(addr);
  const uintptr_t e = s + len;

  std::unique_lock<std::shared_mutex> lk(dma_mu_);
  for (auto it = dma_regions_.begin(); it != dma_regions_.end(); ++it) {
    if (it->start == s && it->end == e) {
      if (it->spdk_registered) {
        if (ops_override && ops_override->mem_unregister) {
          (void)ops_override->mem_unregister(addr, len);
        } else if (runtime_active_.load(std::memory_order_acquire) &&
                   dl_spdk_rt().mem_unregister) {
          (void)dl_spdk_rt().mem_unregister(addr, len);
        }
      }
      dma_regions_.erase(it);
      registered_dma_bytes_.fetch_sub(len, std::memory_order_relaxed);
      return;
    }
  }
}

bool SpdkRuntimeEnv::is_dma_registered(const void *addr, size_t len) const {
  if (!addr || len == 0) return false;
  const uintptr_t s = reinterpret_cast<uintptr_t>(addr);
  const uintptr_t e = s + len;
  if (e < s) return false;

  std::shared_lock<std::shared_mutex> lk(dma_mu_);
  for (const auto &r : dma_regions_) {
    if (s >= r.start && e <= r.end) return true;
  }
  return false;
}

size_t SpdkRuntimeEnv::registered_dma_bytes() const {
  return registered_dma_bytes_.load(std::memory_order_relaxed);
}

size_t SpdkRuntimeEnv::registered_dma_region_count() const {
  std::shared_lock<std::shared_mutex> lk(dma_mu_);
  return dma_regions_.size();
}

// ==================== SpdkAlignedBufferPool ====================

SpdkAlignedBufferPool::SpdkAlignedBufferPool(const SpdkOps *ops,
                                             size_t alignment,
                                             size_t max_cached_bytes)
    : ops_(ops),
      alignment_(alignment >= 512 ? alignment : 4096),
      max_cached_bytes_(max_cached_bytes) {}

SpdkAlignedBufferPool::~SpdkAlignedBufferPool() {
  {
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
  std::unique_lock<std::shared_mutex> alk(alloc_mu_);
  live_allocs_.clear();
}

void *SpdkAlignedBufferPool::allocate(size_t bytes,
                                      int16_t *fixed_buf_idx_out) {
  if (fixed_buf_idx_out) *fixed_buf_idx_out = -1;
  if (bytes == 0) return nullptr;
  const size_t rounded = align_up_sz(bytes, alignment_);
  void *p = nullptr;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = bins_.find(rounded);
    if (it != bins_.end() && !it->second.empty()) {
      p = it->second.back();
      it->second.pop_back();
      cached_bytes_.fetch_sub(rounded, std::memory_order_relaxed);
    }
  }
  if (!p) {
    if (ops_ && ops_->dma_zmalloc) {
      p = ops_->dma_zmalloc(rounded, alignment_, nullptr);
    } else if (::posix_memalign(&p, alignment_, rounded) != 0) {
      return nullptr;
    }
  }
  if (p) {
    std::unique_lock<std::shared_mutex> alk(alloc_mu_);
    live_allocs_[reinterpret_cast<uintptr_t>(p)] = rounded;
  }
  return p;
}

void SpdkAlignedBufferPool::deallocate(void *ptr, size_t bytes,
                                       int16_t /*fixed_buf_idx*/) {
  if (!ptr) return;
  const size_t rounded = align_up_sz(bytes, alignment_);
  {
    std::unique_lock<std::shared_mutex> alk(alloc_mu_);
    live_allocs_.erase(reinterpret_cast<uintptr_t>(ptr));
  }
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

bool SpdkAlignedBufferPool::owns_buffer(const void *ptr, size_t bytes) const {
  if (!ptr || bytes == 0) return false;
  const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
  const uintptr_t end = addr + bytes;
  if (end < addr) return false;

  std::shared_lock<std::shared_mutex> alk(alloc_mu_);
  auto exact = live_allocs_.find(addr);
  if (exact != live_allocs_.end() && bytes <= exact->second) return true;
  for (const auto &kv : live_allocs_) {
    if (addr >= kv.first && end <= kv.first + kv.second) return true;
  }
  return false;
}

// ==================== SpdkIoEngine Reactor Internals ====================

struct SpdkIoEngine::BatchWaiter {
  explicit BatchWaiter(uint32_t n) : remaining(n) {}

  void finish_one() {
    if (remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      std::lock_guard<std::mutex> lk(mu);
      done = true;
      cv.notify_one();
    }
  }

  void wait() {
    if (remaining.load(std::memory_order_acquire) == 0) return;
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [this]() { return done; });
  }

  std::atomic<uint32_t> remaining;
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
};

struct SpdkIoEngine::PendingRequest {
  StorageIoRequest *req = nullptr;
  std::shared_ptr<BatchWaiter> waiter;
  uint64_t enqueue_us = 0;
};

struct SpdkIoEngine::InflightOp {
  SpdkIoEngine *engine = nullptr;
  StorageIoRequest *req = nullptr;
  std::shared_ptr<BatchWaiter> waiter;
  AlignedBufferGuard bounce_buf;
  bool is_read = false;
  bool is_sgl_bounce = false;
  bool is_contig_bounce = false;
  size_t effective_len = 0;
  uint64_t submit_us = 0;
  std::atomic<bool> settled{false};
  std::atomic<bool> spdk_done{false};

  void settle(int status, bool is_timeout) {
    if (settled.exchange(true, std::memory_order_acq_rel)) return;
    StorageIoRequest *r = req;
    req = nullptr;
    if (r) {
      r->latency_us = steady_now_us() - submit_us;
      if (status == 0) {
        if (is_read && is_sgl_bounce && r->iov && bounce_buf.valid()) {
          size_t remain = effective_len;
          size_t off = 0;
          for (int v = 0; v < r->iovcnt && remain > 0; ++v) {
            size_t take = std::min<size_t>(remain, r->iov[v].iov_len);
            if (take > 0 && r->iov[v].iov_base) {
              std::memcpy(r->iov[v].iov_base,
                          static_cast<const char *>(bounce_buf.data()) + off,
                          take);
            }
            off += take;
            remain -= take;
          }
        } else if (is_read && is_contig_bounce && r->buf &&
                   bounce_buf.valid()) {
          std::memcpy(r->buf, bounce_buf.data(), effective_len);
        }

        if (r->op == StorageIoRequest::Op::kRead) {
          r->result = static_cast<ssize_t>(effective_len);
          engine->read_bytes_.fetch_add(static_cast<uint64_t>(effective_len),
                                        std::memory_order_relaxed);
        } else if (r->op == StorageIoRequest::Op::kWrite) {
          r->result = static_cast<ssize_t>(effective_len);
          engine->write_bytes_.fetch_add(static_cast<uint64_t>(effective_len),
                                         std::memory_order_relaxed);
        } else {
          r->result = 0;
        }
      } else {
        r->result = (status < 0) ? status : -EIO;
        engine->errors_.fetch_add(1, std::memory_order_relaxed);
        if (is_timeout) {
          engine->io_timeouts_.fetch_add(1, std::memory_order_relaxed);
        }
      }
      if (r->on_done) r->on_done(r->result);
    }
    if (waiter) waiter->finish_one();
  }
};

struct SpdkIoEngine::ReactorWorker {
  uint32_t id = 0;
  bool is_primary = false;
  std::thread thread;
  void *reactor_ctx = nullptr;

  // Startup / shutdown handshake for primary target open/close on Reactor 0:
  std::mutex init_mu;
  std::condition_variable init_cv;
  bool ready = false;
  int init_rc = 0;

  // Two-lane priority submission queue (high = foreground, low = background):
  std::mutex q_mu;
  std::condition_variable q_cv;
  std::deque<PendingRequest> high_q;
  std::deque<PendingRequest> low_q;
  std::atomic<bool> stop{false};
  std::atomic<bool> sleeping{false};

  // Reactor-thread-exclusive queues (no mutex needed):
  std::deque<PendingRequest> local_high;
  std::deque<PendingRequest> local_low;
  std::vector<std::shared_ptr<InflightOp>> active_ops;
  std::vector<std::shared_ptr<InflightOp>> orphaned_ops;
};

// ==================== SpdkIoEngine ====================

SpdkIoEngine::SpdkIoEngine(StorageIoEngineOptions opts,
                           const SpdkOps *custom_ops)
    : opts_(std::move(opts)) {
  if (custom_ops) {
    ops_ = *custom_ops;
    uses_custom_ops_ = true;
  } else if (SpdkLoader::global().available()) {
    ops_ = SpdkLoader::global().ops();
    uses_custom_ops_ = false;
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

void SpdkIoEngine::on_target_event(int event_type, void *ctx) {
  auto *self = static_cast<SpdkIoEngine *>(ctx);
  if (!self) return;
  if (event_type == static_cast<int>(SpdkEventType::kRemove) ||
      event_type == static_cast<int>(SpdkEventType::kMediaError)) {
    self->device_removed_.store(true, std::memory_order_release);
    for (auto &w : self->reactors_) {
      if (w) {
        std::lock_guard<std::mutex> lk(w->q_mu);
        w->q_cv.notify_one();
      }
    }
  }
}

void SpdkIoEngine::on_spdk_op_complete(void *ctx, int status) {
  auto *op = static_cast<InflightOp *>(ctx);
  if (!op) return;
  op->settle(status, /*is_timeout=*/false);
  op->spdk_done.store(true, std::memory_order_release);
}

bool SpdkIoEngine::is_buffer_dma_safe(const void *buf, size_t len,
                                      int16_t fixed_buf_idx) const {
  if (!buf || len == 0) return false;
  if (fixed_buf_idx >= 0) return true;
  if (pool_ && pool_->owns_buffer(buf, len)) return true;
  if (SpdkRuntimeEnv::global().is_dma_registered(buf, len)) return true;
  return false;
}

bool SpdkIoEngine::are_iovs_native_sgl_safe(const struct iovec *iov,
                                            int iovcnt) const {
  if (!iov || iovcnt <= 0 || !target_supports_sgl_) return false;
  if (!ops_.submit_readv || !ops_.submit_writev) return false;
  for (int i = 0; i < iovcnt; ++i) {
    if (!iov[i].iov_base || iov[i].iov_len == 0) return false;
    if ((iov[i].iov_len % block_size_) != 0) return false;
    if ((reinterpret_cast<uintptr_t>(iov[i].iov_base) % block_size_) != 0) {
      return false;
    }
    if (!is_buffer_dma_safe(iov[i].iov_base, iov[i].iov_len, -1)) {
      return false;
    }
  }
  return true;
}

int SpdkIoEngine::init() {
  if (open_.load(std::memory_order_acquire)) return 0;
  if (!ops_.valid()) return -ENOSYS;
  if (opts_.device_path.empty()) return -EINVAL;
  if (!parse_spdk_target_spec(opts_.device_path, &target_spec_)) return -EINVAL;

  device_removed_.store(false, std::memory_order_release);

  // Acquire process-global SPDK runtime environment when running against real
  // dlopen'd SPDK shared libraries (skipped for injected mock SpdkOps).
  if (!uses_custom_ops_) {
    SpdkRuntimeEnv::Options eopts;
    eopts.mem_mb = opts_.spdk_mem_mb > 0 ? opts_.spdk_mem_mb : 512u;
    eopts.enable_interrupt_mode =
        (opts_.spdk_poll_mode == SpdkPollMode::kInterrupt);
    eopts.enable_wrr = opts_.spdk_enable_wrr;
    int erc = SpdkRuntimeEnv::global().acquire(eopts);
    if (erc != 0) return erc;
    runtime_env_acquired_ = true;

    if (target_spec_.mode == SpdkTargetMode::kBdevJson ||
        target_spec_.mode == SpdkTargetMode::kBdevUring ||
        target_spec_.mode == SpdkTargetMode::kBdevAio ||
        target_spec_.mode == SpdkTargetMode::kBdevMalloc) {
      int brc = SpdkRuntimeEnv::global().ensure_target_bdev(target_spec_,
                                                            &active_bdev_name_);
      if (brc != 0) {
        SpdkRuntimeEnv::global().release();
        runtime_env_acquired_ = false;
        return brc;
      }
      owns_dynamic_bdev_ = (target_spec_.mode != SpdkTargetMode::kBdevJson);
    }
  }

  const uint32_t nreactors =
      std::clamp<uint32_t>(opts_.spdk_reactor_threads, 1u, 8u);
  reactors_.clear();
  reactors_.reserve(nreactors);

  // Start primary Reactor 0 first — it opens target_handle_ ON its own thread
  // so SPDK thread affinity is strictly preserved from open through close.
  auto primary = std::make_unique<ReactorWorker>();
  primary->id = 0;
  primary->is_primary = true;
  ReactorWorker *p0 = primary.get();
  primary->thread = std::thread(&SpdkIoEngine::reactor_loop, this, p0);
  {
    std::unique_lock<std::mutex> lk(p0->init_mu);
    p0->init_cv.wait(lk, [p0]() { return p0->ready; });
  }
  if (p0->init_rc != 0) {
    int rc = p0->init_rc;
    p0->stop.store(true, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lk(p0->q_mu);
      p0->q_cv.notify_one();
    }
    if (p0->thread.joinable()) p0->thread.join();
    if (owns_dynamic_bdev_) {
      SpdkRuntimeEnv::global().remove_dynamic_bdev(target_spec_,
                                                   active_bdev_name_);
      owns_dynamic_bdev_ = false;
    }
    if (runtime_env_acquired_) {
      SpdkRuntimeEnv::global().release();
      runtime_env_acquired_ = false;
    }
    return rc;
  }
  reactors_.push_back(std::move(primary));

  // Start secondary Reactors 1..N-1 (each creates its own reactor_ctx ON thread).
  for (uint32_t i = 1; i < nreactors; ++i) {
    auto w = std::make_unique<ReactorWorker>();
    w->id = i;
    w->is_primary = false;
    ReactorWorker *wp = w.get();
    w->thread = std::thread(&SpdkIoEngine::reactor_loop, this, wp);
    {
      std::unique_lock<std::mutex> lk(wp->init_mu);
      wp->init_cv.wait(lk, [wp]() { return wp->ready; });
    }
    reactors_.push_back(std::move(w));
  }

  open_.store(true, std::memory_order_release);
  return 0;
}

void SpdkIoEngine::close() {
  const bool was_open = open_.exchange(false, std::memory_order_acq_rel);
  if (!was_open && reactors_.empty()) return;

  // Shut down secondary reactors (1..N-1) before primary reactor 0 closes target_handle_.
  for (size_t i = reactors_.size(); i > 1; --i) {
    auto &w = reactors_[i - 1];
    if (!w) continue;
    w->stop.store(true, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lk(w->q_mu);
      w->q_cv.notify_one();
    }
    if (w->thread.joinable()) w->thread.join();
  }
  if (!reactors_.empty() && reactors_[0]) {
    auto &p0 = reactors_[0];
    p0->stop.store(true, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lk(p0->q_mu);
      p0->q_cv.notify_one();
    }
    if (p0->thread.joinable()) p0->thread.join();
  }
  reactors_.clear();
  inflight_ops_.store(0, std::memory_order_relaxed);

  if (owns_dynamic_bdev_) {
    SpdkRuntimeEnv::global().remove_dynamic_bdev(target_spec_,
                                                 active_bdev_name_);
    owns_dynamic_bdev_ = false;
  }
  if (runtime_env_acquired_) {
    SpdkRuntimeEnv::global().release();
    runtime_env_acquired_ = false;
  }
}

int SpdkIoEngine::open_handle(const std::string & /*rel_path*/, bool /*create*/,
                              uint64_t /*prealloc_bytes*/,
                              int64_t *handle_out) {
  if (!handle_out) return -EINVAL;
  if (!is_open()) return device_removed_.load() ? -ENODEV : -EBADF;
  *handle_out = 0;
  return 0;
}

void SpdkIoEngine::close_handle(int64_t /*handle_id*/) {}

int SpdkIoEngine::remove_handle(const std::string & /*rel_path*/) {
  return -EOPNOTSUPP;
}

int SpdkIoEngine::health_check() const {
  if (device_removed_.load(std::memory_order_acquire)) return -ENODEV;
  if (!open_.load(std::memory_order_acquire) || !target_handle_) return -EBADF;
  if (dma_quarantine_.is_degraded()) return -EIO;
  if (ops_.health_check) return ops_.health_check(target_handle_);
  return 0;
}

int SpdkIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (device_removed_.load(std::memory_order_acquire)) {
    for (size_t i = 0; i < count && reqs; ++i) {
      reqs[i].result = -ENODEV;
      if (reqs[i].on_done) reqs[i].on_done(-ENODEV);
    }
    return -ENODEV;
  }
  if (!open_.load(std::memory_order_acquire) || reactors_.empty()) {
    return -EBADF;
  }
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;

  batch_submits_.fetch_add(1, std::memory_order_relaxed);
  auto waiter = std::make_shared<BatchWaiter>(static_cast<uint32_t>(count));
  const uint64_t now_us = steady_now_us();

  // Select target Reactor worker. When WRR priority isolation is enabled with
  // >= 2 reactors, dedicate reactor[N-1] to low-priority background work and
  // spread foreground traffic across reactors[0..N-2].
  bool batch_hi = false;
  for (size_t i = 0; i < count; ++i) {
    if (is_high_priority(reqs[i].priority)) {
      batch_hi = true;
      break;
    }
  }
  size_t ridx = 0;
  if (reactors_.size() > 1) {
    if (opts_.spdk_enable_wrr) {
      if (batch_hi) {
        ridx = rr_cursor_.fetch_add(1, std::memory_order_relaxed) %
               (reactors_.size() - 1);
      } else {
        ridx = reactors_.size() - 1;
      }
    } else {
      ridx = rr_cursor_.fetch_add(1, std::memory_order_relaxed) %
             reactors_.size();
    }
  }

  ReactorWorker *worker = reactors_[ridx].get();
  {
    std::lock_guard<std::mutex> lk(worker->q_mu);
    for (size_t i = 0; i < count; ++i) {
      PendingRequest pr{&reqs[i], waiter, now_us};
      if (is_high_priority(reqs[i].priority)) {
        worker->high_q.push_back(std::move(pr));
      } else {
        worker->low_q.push_back(std::move(pr));
      }
    }
    if (worker->sleeping.load(std::memory_order_acquire)) {
      worker->q_cv.notify_one();
    }
  }

  waiter->wait();
  return static_cast<int>(count);
}

void SpdkIoEngine::submit_one_on_reactor(ReactorWorker *worker,
                                         PendingRequest &&pr) {
  StorageIoRequest *r = pr.req;
  auto op = std::make_shared<InflightOp>();
  op->engine = this;
  op->req = r;
  op->waiter = std::move(pr.waiter);
  op->submit_us = steady_now_us();

  if (device_removed_.load(std::memory_order_acquire)) {
    op->settle(-ENODEV, false);
    return;
  }

  auto finish_sync = [&](int rc) {
    op->settle(rc, false);
    op->spdk_done.store(true, std::memory_order_release);
  };

  if (r->op == StorageIoRequest::Op::kFdatasync) {
    sync_ops_.fetch_add(1, std::memory_order_relaxed);
    if (!ops_.submit_flush) {
      finish_sync(0);
      return;
    }
    inflight_ops_.fetch_add(1, std::memory_order_relaxed);
    worker->active_ops.push_back(op);
    int rc = ops_.submit_flush(target_handle_, on_spdk_op_complete, op.get());
    if (rc != 0) {
      worker->active_ops.pop_back();
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      finish_sync(rc);
    }
    return;
  }

  if (r->op == StorageIoRequest::Op::kDiscard) {
    discard_ops_.fetch_add(1, std::memory_order_relaxed);
    if (!ops_.submit_unmap) {
      finish_sync(0);
      return;
    }
    inflight_ops_.fetch_add(1, std::memory_order_relaxed);
    worker->active_ops.push_back(op);
    int rc = ops_.submit_unmap(target_handle_, r->offset, r->length,
                               on_spdk_op_complete, op.get());
    if (rc != 0) {
      worker->active_ops.pop_back();
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      finish_sync(rc);
    }
    return;
  }

  const bool is_read = (r->op == StorageIoRequest::Op::kRead);
  op->is_read = is_read;
  if (is_read) {
    read_ops_.fetch_add(1, std::memory_order_relaxed);
  } else {
    write_ops_.fetch_add(1, std::memory_order_relaxed);
  }

  const bool is_sgl = (r->buf == nullptr && r->iov != nullptr && r->iovcnt > 0);
  if (is_sgl) {
    size_t total = 0;
    for (int v = 0; v < r->iovcnt; ++v) total += r->iov[v].iov_len;
    r->length = total;
    op->effective_len = total;
    sgl_ops_.fetch_add(1, std::memory_order_relaxed);

    if (total == 0 || (r->offset % block_size_) != 0 ||
        (total % block_size_) != 0) {
      finish_sync(-EINVAL);
      return;
    }

    // Fast path: native zero-copy SGL when target supports SGL and all iovecs
    // are block-aligned and DMA-registered.
    if (are_iovs_native_sgl_safe(r->iov, r->iovcnt)) {
      native_sgl_ops_.fetch_add(1, std::memory_order_relaxed);
      dma_zero_copy_ops_.fetch_add(1, std::memory_order_relaxed);
      inflight_ops_.fetch_add(1, std::memory_order_relaxed);
      worker->active_ops.push_back(op);
      int rc = is_read
                   ? ops_.submit_readv(target_handle_, r->iov, r->iovcnt,
                                       r->offset, total, on_spdk_op_complete,
                                       op.get())
                   : ops_.submit_writev(target_handle_, r->iov, r->iovcnt,
                                        r->offset, total, on_spdk_op_complete,
                                        op.get());
      if (rc != 0) {
        worker->active_ops.pop_back();
        inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
        finish_sync(rc);
      }
      return;
    }

    // Fallback: pooled DMA bounce coalescing for unregistered / non-native SGL.
    op->bounce_buf = AlignedBufferGuard(pool_.get(), total);
    if (!op->bounce_buf.valid()) {
      finish_sync(-ENOMEM);
      return;
    }
    op->is_sgl_bounce = true;
    dma_bounce_ops_.fetch_add(1, std::memory_order_relaxed);
    if (!is_read) {
      size_t off = 0;
      for (int v = 0; v < r->iovcnt; ++v) {
        if (r->iov[v].iov_len > 0 && r->iov[v].iov_base) {
          std::memcpy(static_cast<char *>(op->bounce_buf.data()) + off,
                      r->iov[v].iov_base, r->iov[v].iov_len);
        }
        off += r->iov[v].iov_len;
      }
    }
    void *dma_ptr = op->bounce_buf.data();
    inflight_ops_.fetch_add(1, std::memory_order_relaxed);
    worker->active_ops.push_back(op);
    int rc = 0;
    if (worker->reactor_ctx && ops_.submit_read_on_reactor &&
        ops_.submit_write_on_reactor) {
      rc = is_read
               ? ops_.submit_read_on_reactor(target_handle_, worker->reactor_ctx,
                                             dma_ptr, r->offset, total,
                                             on_spdk_op_complete, op.get())
               : ops_.submit_write_on_reactor(target_handle_,
                                              worker->reactor_ctx, dma_ptr,
                                              r->offset, total,
                                              on_spdk_op_complete, op.get());
    } else {
      rc = is_read ? ops_.submit_read(target_handle_, dma_ptr, r->offset, total,
                                      on_spdk_op_complete, op.get())
                   : ops_.submit_write(target_handle_, dma_ptr, r->offset,
                                       total, on_spdk_op_complete, op.get());
    }
    if (rc != 0) {
      worker->active_ops.pop_back();
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      finish_sync(rc);
    }
    return;
  }

  // Contiguous single-buffer read/write:
  op->effective_len = r->length;
  if (!r->buf || r->length == 0 || (r->offset % block_size_) != 0 ||
      (r->length % block_size_) != 0 ||
      (reinterpret_cast<uintptr_t>(r->buf) % block_size_) != 0) {
    finish_sync(-EINVAL);
    return;
  }

  void *dma_ptr = r->buf;
  if (is_buffer_dma_safe(r->buf, r->length, r->fixed_buf_index)) {
    dma_zero_copy_ops_.fetch_add(1, std::memory_order_relaxed);
  } else {
    // Transparent DMA bounce for unregistered heap/stack buffers so real VFIO
    // DMA translation never fails while callers don't need SPDK-specific allocs.
    op->bounce_buf = AlignedBufferGuard(pool_.get(), r->length);
    if (!op->bounce_buf.valid()) {
      finish_sync(-ENOMEM);
      return;
    }
    op->is_contig_bounce = true;
    dma_bounce_ops_.fetch_add(1, std::memory_order_relaxed);
    if (!is_read) {
      std::memcpy(op->bounce_buf.data(), r->buf, r->length);
    }
    dma_ptr = op->bounce_buf.data();
  }

  inflight_ops_.fetch_add(1, std::memory_order_relaxed);
  worker->active_ops.push_back(op);
  int rc = 0;
  if (worker->reactor_ctx && ops_.submit_read_on_reactor &&
      ops_.submit_write_on_reactor) {
    rc = is_read
             ? ops_.submit_read_on_reactor(target_handle_, worker->reactor_ctx,
                                           dma_ptr, r->offset, r->length,
                                           on_spdk_op_complete, op.get())
             : ops_.submit_write_on_reactor(target_handle_, worker->reactor_ctx,
                                            dma_ptr, r->offset, r->length,
                                            on_spdk_op_complete, op.get());
  } else {
    rc = is_read ? ops_.submit_read(target_handle_, dma_ptr, r->offset,
                                    r->length, on_spdk_op_complete, op.get())
                 : ops_.submit_write(target_handle_, dma_ptr, r->offset,
                                     r->length, on_spdk_op_complete, op.get());
  }
  if (rc != 0) {
    worker->active_ops.pop_back();
    inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
    finish_sync(rc);
  }
}

void SpdkIoEngine::reap_and_check_timeouts(ReactorWorker *worker) {
  const uint64_t now_us = steady_now_us();
  const uint64_t timeout_us = opts_.spdk_io_timeout_ms * 1000ULL;
  const bool removed = device_removed_.load(std::memory_order_acquire);

  size_t write_idx = 0;
  for (size_t i = 0; i < worker->active_ops.size(); ++i) {
    auto &op = worker->active_ops[i];
    if (op->spdk_done.load(std::memory_order_acquire)) {
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      continue;
    }
    if (removed) {
      op->settle(-ENODEV, false);
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      const InflightOp *raw = op.get();
      const size_t bytes = op->effective_len;
      dma_quarantine_.quarantine(
          std::move(op), bytes,
          [raw]() { return raw->spdk_done.load(std::memory_order_acquire); });
      continue;
    }
    if (timeout_us > 0 && now_us >= op->submit_us &&
        (now_us - op->submit_us) >= timeout_us) {
      op->settle(-ETIMEDOUT, /*is_timeout=*/true);
      inflight_ops_.fetch_sub(1, std::memory_order_relaxed);
      const InflightOp *raw = op.get();
      const size_t bytes = op->effective_len;
      dma_quarantine_.quarantine(
          std::move(op), bytes,
          [raw]() { return raw->spdk_done.load(std::memory_order_acquire); });
      continue;
    }
    if (write_idx != i) worker->active_ops[write_idx] = std::move(op);
    ++write_idx;
  }
  worker->active_ops.resize(write_idx);

  // Reap quarantined DMA ops whose late hardware callbacks arrived.
  (void)dma_quarantine_.reap(/*allow_grace_reclaim=*/false);
}

void SpdkIoEngine::reactor_loop(ReactorWorker *worker) {
  // 1. Primary reactor opens target_handle_ ON its own thread.
  if (worker->is_primary) {
    uint64_t cap = 0;
    uint32_t bs = 4096;
    const std::string open_spec =
        owns_dynamic_bdev_ ? ("spdk:bdev:" + active_bdev_name_)
                           : opts_.device_path;
    int rc = ops_.open_target(open_spec.c_str(), opts_.io_depth,
                              &target_handle_, &cap, &bs);
    if (rc == 0 && target_handle_) {
      block_size_ = (bs >= 512) ? bs : 4096u;
      pool_ = std::make_unique<SpdkAlignedBufferPool>(&ops_, block_size_);
      capacity_bytes_.store(
          opts_.capacity_bytes > 0 && opts_.capacity_bytes < cap
              ? opts_.capacity_bytes
              : cap,
          std::memory_order_relaxed);
      target_supports_sgl_ =
          ops_.supports_sgl ? ops_.supports_sgl(target_handle_)
                            : (ops_.submit_readv && ops_.submit_writev);
      if (ops_.set_event_cb) {
        (void)ops_.set_event_cb(target_handle_, on_target_event, this);
      }
      if (ops_.create_reactor_context) {
        worker->reactor_ctx = ops_.create_reactor_context(
            target_handle_, worker->id,
            opts_.spdk_poll_mode == SpdkPollMode::kInterrupt, 0);
      }
      worker->init_rc = 0;
    } else {
      worker->init_rc = rc < 0 ? rc : -EIO;
    }
    {
      std::lock_guard<std::mutex> lk(worker->init_mu);
      worker->ready = true;
    }
    worker->init_cv.notify_one();
    if (worker->init_rc != 0) return;
  } else {
    if (ops_.create_reactor_context && target_handle_) {
      uint8_t qprio =
          (opts_.spdk_enable_wrr && worker->id + 1 == opts_.spdk_reactor_threads)
              ? 3
              : 1;
      worker->reactor_ctx = ops_.create_reactor_context(
          target_handle_, worker->id,
          opts_.spdk_poll_mode == SpdkPollMode::kInterrupt, qprio);
    }
    {
      std::lock_guard<std::mutex> lk(worker->init_mu);
      worker->ready = true;
    }
    worker->init_cv.notify_one();
  }

  const size_t max_inflight =
      std::clamp<size_t>(opts_.io_depth > 0 ? opts_.io_depth : 64u, 1u, 1024u);
  uint32_t idle_spins = 0;

  // 2. Main Reactor Event Loop (runs strictly on this dedicated OS thread):
  while (true) {
    // Move newly arrived requests into reactor-local priority queues.
    {
      std::lock_guard<std::mutex> lk(worker->q_mu);
      while (!worker->high_q.empty()) {
        worker->local_high.push_back(std::move(worker->high_q.front()));
        worker->high_q.pop_front();
      }
      while (!worker->low_q.empty()) {
        worker->local_low.push_back(std::move(worker->low_q.front()));
        worker->low_q.pop_front();
      }
    }

    bool did_work = false;

    // Drain foreground high-priority requests BEFORE low-priority background
    // requests, honoring per-reactor io_depth pacing.
    while (worker->active_ops.size() < max_inflight &&
           (!worker->local_high.empty() || !worker->local_low.empty())) {
      PendingRequest pr;
      if (!worker->local_high.empty()) {
        if (!worker->local_low.empty()) {
          priority_preempt_ops_.fetch_add(1, std::memory_order_relaxed);
        }
        pr = std::move(worker->local_high.front());
        worker->local_high.pop_front();
      } else {
        pr = std::move(worker->local_low.front());
        worker->local_low.pop_front();
      }
      submit_one_on_reactor(worker, std::move(pr));
      did_work = true;
    }

    // Poll completions on this Reactor's thread/channel.
    if (!worker->active_ops.empty() || !worker->orphaned_ops.empty()) {
      int done = 0;
      if (worker->reactor_ctx && ops_.poll_reactor) {
        done = ops_.poll_reactor(
            target_handle_, worker->reactor_ctx,
            static_cast<uint32_t>(std::max<size_t>(worker->active_ops.size(),
                                                   16u)),
            opts_.spdk_interrupt_wait_us);
      } else {
        done = ops_.poll_completions(
            target_handle_,
            static_cast<uint32_t>(std::max<size_t>(worker->active_ops.size(),
                                                   16u)));
      }
      reactor_polls_.fetch_add(1, std::memory_order_relaxed);
      if (done > 0) did_work = true;
      reap_and_check_timeouts(worker);
    }

    const bool has_pending = !worker->local_high.empty() ||
                             !worker->local_low.empty() ||
                             !worker->active_ops.empty();
    if (worker->stop.load(std::memory_order_acquire) && !has_pending) {
      // Double-check incoming queue under lock before exiting.
      std::lock_guard<std::mutex> lk(worker->q_mu);
      if (worker->high_q.empty() && worker->low_q.empty()) {
        break;
      }
      continue;
    }

    if (did_work) {
      idle_spins = 0;
      continue;
    }

    // Idle strategy controlled by SpdkPollMode:
    if (opts_.spdk_poll_mode == SpdkPollMode::kPolling) {
      if (++idle_spins > 256) {
        std::this_thread::yield();
        idle_spins = 0;
      }
    } else if (has_pending) {
      // In-flight requests exist: short spin in hybrid mode, brief sleep in interrupt mode.
      if (opts_.spdk_poll_mode == SpdkPollMode::kInterrupt) {
        std::this_thread::sleep_for(std::chrono::microseconds(
            std::min<uint32_t>(opts_.spdk_interrupt_wait_us, 500u)));
      } else if (++idle_spins > 64) {
        std::this_thread::yield();
      }
    } else {
      // Completely idle: hybrid spins briefly (64 iters) before sleeping;
      // interrupt sleeps immediately for ~0% idle CPU.
      const uint32_t spin_limit =
          (opts_.spdk_poll_mode == SpdkPollMode::kHybrid) ? 64u : 0u;
      if (idle_spins < spin_limit) {
        ++idle_spins;
        std::this_thread::yield();
      } else {
        std::unique_lock<std::mutex> lk(worker->q_mu);
        if (worker->high_q.empty() && worker->low_q.empty() &&
            !worker->stop.load(std::memory_order_acquire)) {
          worker->sleeping.store(true, std::memory_order_release);
          reactor_sleeps_.fetch_add(1, std::memory_order_relaxed);
          worker->q_cv.wait_for(lk, std::chrono::milliseconds(5));
          worker->sleeping.store(false, std::memory_order_release);
        }
        idle_spins = 0;
      }
    }
  }

  // 3. Clean teardown ON this Reactor's thread:
  if (worker->reactor_ctx && ops_.destroy_reactor_context) {
    ops_.destroy_reactor_context(target_handle_, worker->reactor_ctx);
    worker->reactor_ctx = nullptr;
  }
  if (worker->is_primary && target_handle_ && ops_.close_target) {
    ops_.close_target(target_handle_);
    target_handle_ = nullptr;
  }
  // Safe to destroy any remaining quarantined ops after close_target guarantees
  // no further hardware callbacks can arrive.
  if (worker->is_primary) {
    (void)dma_quarantine_.force_drain_after_hw_teardown();
  }
  worker->orphaned_ops.clear();
  worker->active_ops.clear();
}

std::string SpdkIoEngine::stats_json() const {
  const auto qstats = dma_quarantine_.stats();
  std::ostringstream os;
  os << "{\"engine\":\"spdk\""
     << ",\"target_mode\":\"" << spdk_target_mode_name(target_spec_.mode)
     << "\",\"target\":\"" << target_spec_.target_name << "\""
     << ",\"poll_mode\":\"" << spdk_poll_mode_name(opts_.spdk_poll_mode) << "\""
     << ",\"reactors\":" << reactors_.size()
     << ",\"block_size\":" << block_size_
     << ",\"capacity_bytes\":" << capacity_bytes()
     << ",\"inflight_ops\":" << inflight_ops_.load(std::memory_order_relaxed)
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"sgl_ops\":" << sgl_ops_.load(std::memory_order_relaxed)
     << ",\"native_sgl_ops\":" << native_sgl_ops_.load(std::memory_order_relaxed)
     << ",\"dma_zero_copy_ops\":"
     << dma_zero_copy_ops_.load(std::memory_order_relaxed)
     << ",\"dma_bounce_ops\":" << dma_bounce_ops_.load(std::memory_order_relaxed)
     << ",\"priority_preempt_ops\":"
     << priority_preempt_ops_.load(std::memory_order_relaxed)
     << ",\"reactor_polls\":" << reactor_polls_.load(std::memory_order_relaxed)
     << ",\"reactor_sleeps\":" << reactor_sleeps_.load(std::memory_order_relaxed)
     << ",\"io_timeouts\":" << io_timeouts_.load(std::memory_order_relaxed)
     << ",\"dma_quarantined_active\":" << qstats.active_entries
     << ",\"dma_quarantined_bytes\":" << qstats.active_bytes
     << ",\"dma_quarantined_total\":" << qstats.total_quarantined
     << ",\"dma_quarantine_reclaimed\":" << qstats.total_reclaimed
     << ",\"dma_quarantine_degraded\":"
     << (qstats.degraded ? "true" : "false")
     << ",\"device_removed\":"
     << (device_removed_.load(std::memory_order_acquire) ? "true" : "false")
     << ",\"registered_dma_bytes\":"
     << SpdkRuntimeEnv::global().registered_dma_bytes()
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
     << prefix << "_io_engine_sgl_ops_total{engine=\"spdk\"} "
     << sgl_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_native_sgl_ops_total{engine=\"spdk\"} "
     << native_sgl_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_dma_zero_copy_ops_total{engine=\"spdk\"} "
     << dma_zero_copy_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_dma_bounce_ops_total{engine=\"spdk\"} "
     << dma_bounce_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_priority_preempt_ops_total{engine=\"spdk\"} "
     << priority_preempt_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_reactor_polls_total{engine=\"spdk\"} "
     << reactor_polls_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_reactor_sleeps_total{engine=\"spdk\"} "
     << reactor_sleeps_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_io_timeouts_total{engine=\"spdk\"} "
     << io_timeouts_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_dma_quarantined_active{engine=\"spdk\"} "
     << dma_quarantine_.stats().active_entries << "\n"
     << prefix << "_io_engine_dma_quarantined_bytes{engine=\"spdk\"} "
     << dma_quarantine_.stats().active_bytes << "\n"
     << prefix << "_io_engine_inflight_ops{engine=\"spdk\"} "
     << inflight_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_device_removed{engine=\"spdk\"} "
     << (device_removed_.load(std::memory_order_acquire) ? 1 : 0) << "\n"
     << prefix << "_io_engine_registered_dma_bytes{engine=\"spdk\"} "
     << SpdkRuntimeEnv::global().registered_dma_bytes() << "\n"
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

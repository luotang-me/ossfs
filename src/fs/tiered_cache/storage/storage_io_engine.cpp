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

#include "storage_io_engine.h"

#include <cstdlib>
#include <cstring>

#include "common/logger.h"
#include "io_engine_decorators.h"
#include "io_uring_io_engine.h"
#include "libaio_io_engine.h"
#include "posix_io_engine.h"
#include "spdk_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

namespace {

inline size_t align_up_sz(size_t v, size_t align) {
  if (align <= 1) return v;
  return (v + align - 1) & ~(align - 1);
}

inline uint64_t align_up_u64(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  return (v + align - 1) & ~(align - 1);
}

inline bool is_aligned_ptr(const void *p, size_t align) {
  if (align <= 1) return true;
  return (reinterpret_cast<uintptr_t>(p) & (align - 1)) == 0;
}

}  // namespace

// ==================== PosixAlignedBufferPool ====================

PosixAlignedBufferPool::PosixAlignedBufferPool(size_t alignment,
                                               size_t max_cached_bytes)
    : alignment_(alignment >= 512 ? alignment : 4096),
      max_cached_bytes_(max_cached_bytes) {
  if ((alignment_ & (alignment_ - 1)) != 0) alignment_ = 4096;
}

PosixAlignedBufferPool::~PosixAlignedBufferPool() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &kv : bins_) {
    for (void *p : kv.second) {
      std::free(p);
    }
  }
  bins_.clear();
  cached_bytes_.store(0, std::memory_order_relaxed);
}

void *PosixAlignedBufferPool::allocate(size_t bytes,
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
  void *p = nullptr;
  if (::posix_memalign(&p, alignment_, rounded) != 0) return nullptr;
  return p;
}

void PosixAlignedBufferPool::deallocate(void *ptr, size_t bytes,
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
  std::free(ptr);
}

// ==================== IStorageIoEngine Convenience Helpers ====================

ssize_t IStorageIoEngine::pread(int64_t handle, uint64_t offset, void *dst,
                                size_t len, IoPriority prio) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;

  const auto caps = capabilities();
  const uint64_t blk_align =
      caps.logical_block_size > 0 ? caps.logical_block_size : 4096ULL;
  const size_t dma_align = caps.dma_alignment > 0 ? caps.dma_alignment : 4096u;

  const bool aligned =
      !caps.requires_aligned_io ||
      ((offset % blk_align == 0) && (len % blk_align == 0) &&
       is_aligned_ptr(dst, dma_align));
  if (aligned) {
    StorageIoRequest req;
    req.op = StorageIoRequest::Op::kRead;
    req.handle_id = handle;
    req.offset = offset;
    req.buf = dst;
    req.length = len;
    req.priority = prio;
    int rc = submit_batch(&req, 1);
    if (rc < 0) return rc;
    return req.result;
  }

  // Unaligned read under O_DIRECT / libaio / SPDK:
  // Fast bilateral 2-edge bounce scatter-gather: when `dst` has an aligned
  // interior span of >= 1 block (e.g. aligned buffer with unaligned length, or
  // co-aligned head/tail around a multi-block interior), read the interior
  // ZERO-COPY directly into `dst` and allocate only tiny 1-block edge bounces
  // in a single batched `submit_batch()` call!
  const uint64_t cap = capacity_bytes();
  size_t eff_len = len;
  if (cap > 0 && handle == 0) {
    if (offset >= cap) return 0;
    if (offset + eff_len > cap) {
      eff_len = static_cast<size_t>(cap - offset);
    }
  }
  if (eff_len == 0) return 0;

  const size_t head_rem = static_cast<size_t>(offset % blk_align);
  const size_t head_slice =
      head_rem == 0 ? 0
                    : std::min<size_t>(eff_len,
                                       static_cast<size_t>(blk_align) - head_rem);
  const size_t after_head = eff_len - head_slice;
  const size_t mid_len =
      (after_head / static_cast<size_t>(blk_align)) *
      static_cast<size_t>(blk_align);
  const size_t tail_slice = after_head - mid_len;
  char *dst_bytes = static_cast<char *>(dst);
  char *mid_dst = dst_bytes + head_slice;

  if (mid_len >= static_cast<size_t>(blk_align) &&
      is_aligned_ptr(mid_dst, dma_align) &&
      (head_slice > 0 || tail_slice > 0)) {
    const uint64_t mid_off = offset + head_slice;
    const uint64_t head_aoff = offset - head_rem;
    const uint64_t tail_aoff = mid_off + mid_len;
    const bool tail_in_cap = (cap == 0 || handle != 0 ||
                              tail_aoff + blk_align <= cap);

    if (tail_slice == 0 || tail_in_cap) {
      AlignedBufferGuard head_buf(buffer_pool(),
                                  head_slice > 0 ? static_cast<size_t>(blk_align) : 0);
      AlignedBufferGuard tail_buf(buffer_pool(),
                                  tail_slice > 0 ? static_cast<size_t>(blk_align) : 0);
      if ((head_slice == 0 || head_buf.valid()) &&
          (tail_slice == 0 || tail_buf.valid())) {
        StorageIoRequest reqs[3];
        size_t nreqs = 0;
        int head_idx = -1, mid_idx = -1, tail_idx = -1;
        if (head_slice > 0) {
          head_idx = static_cast<int>(nreqs);
          reqs[nreqs].op = StorageIoRequest::Op::kRead;
          reqs[nreqs].handle_id = handle;
          reqs[nreqs].offset = head_aoff;
          reqs[nreqs].buf = head_buf.data();
          reqs[nreqs].length = static_cast<size_t>(blk_align);
          reqs[nreqs].fixed_buf_index = head_buf.fixed_buf_index();
          reqs[nreqs].priority = prio;
          ++nreqs;
        }
        mid_idx = static_cast<int>(nreqs);
        reqs[nreqs].op = StorageIoRequest::Op::kRead;
        reqs[nreqs].handle_id = handle;
        reqs[nreqs].offset = mid_off;
        reqs[nreqs].buf = mid_dst;
        reqs[nreqs].length = mid_len;
        reqs[nreqs].priority = prio;
        ++nreqs;
        if (tail_slice > 0) {
          tail_idx = static_cast<int>(nreqs);
          reqs[nreqs].op = StorageIoRequest::Op::kRead;
          reqs[nreqs].handle_id = handle;
          reqs[nreqs].offset = tail_aoff;
          reqs[nreqs].buf = tail_buf.data();
          reqs[nreqs].length = static_cast<size_t>(blk_align);
          reqs[nreqs].fixed_buf_index = tail_buf.fixed_buf_index();
          reqs[nreqs].priority = prio;
          ++nreqs;
        }
        int rc = submit_batch(reqs, nreqs);
        if (rc < 0) return rc;
        size_t total_got = 0;
        if (head_idx >= 0) {
          if (reqs[head_idx].result < 0) return reqs[head_idx].result;
          size_t hg = static_cast<size_t>(reqs[head_idx].result);
          if (hg <= head_rem) return 0;
          size_t avail = std::min<size_t>(head_slice, hg - head_rem);
          std::memcpy(dst_bytes, static_cast<const char *>(head_buf.data()) + head_rem,
                      avail);
          total_got += avail;
          if (avail < head_slice) return static_cast<ssize_t>(total_got);
        }
        if (reqs[mid_idx].result < 0) return reqs[mid_idx].result;
        size_t mg = std::min<size_t>(mid_len, static_cast<size_t>(reqs[mid_idx].result));
        total_got += mg;
        if (mg < mid_len) return static_cast<ssize_t>(total_got);
        if (tail_idx >= 0) {
          if (reqs[tail_idx].result < 0) return reqs[tail_idx].result;
          size_t tg = std::min<size_t>(tail_slice,
                                       static_cast<size_t>(reqs[tail_idx].result));
          std::memcpy(dst_bytes + head_slice + mid_len, tail_buf.data(), tg);
          total_got += tg;
        }
        return static_cast<ssize_t>(total_got);
      }
    }
  }

  // Fallback single bounce buffer (e.g. small sub-block read or misaligned dst).
  const uint64_t aoff = (offset / blk_align) * blk_align;
  uint64_t aend = align_up_u64(offset + eff_len, blk_align);
  if (cap > 0 && handle == 0 && aend > cap) {
    aend = cap;
    if (aend <= aoff) return 0;
  }
  const size_t alen = static_cast<size_t>(aend - aoff);
  AlignedBufferGuard bounce(buffer_pool(), alen);
  if (!bounce.valid()) return -ENOMEM;

  StorageIoRequest req;
  req.op = StorageIoRequest::Op::kRead;
  req.handle_id = handle;
  req.offset = aoff;
  req.buf = bounce.data();
  req.length = alen;
  req.fixed_buf_index = bounce.fixed_buf_index();
  req.priority = prio;
  int rc = submit_batch(&req, 1);
  if (rc < 0) return rc;
  if (req.result < 0) return req.result;

  const size_t got = static_cast<size_t>(req.result);
  const size_t skip = static_cast<size_t>(offset - aoff);
  if (got <= skip) return 0;
  const size_t avail = std::min<size_t>(eff_len, got - skip);
  std::memcpy(dst, static_cast<const char *>(bounce.data()) + skip, avail);
  return static_cast<ssize_t>(avail);
}

ssize_t IStorageIoEngine::pwrite(int64_t handle, uint64_t offset,
                                 const void *src, size_t len, IoPriority prio) {
  if (!src) return -EINVAL;
  if (len == 0) return 0;

  const auto caps = capabilities();
  const uint64_t blk_align =
      caps.logical_block_size > 0 ? caps.logical_block_size : 4096ULL;
  const size_t dma_align = caps.dma_alignment > 0 ? caps.dma_alignment : 4096u;

  const bool aligned =
      !caps.requires_aligned_io ||
      ((offset % blk_align == 0) && (len % blk_align == 0) &&
       is_aligned_ptr(src, dma_align));
  if (aligned) {
    StorageIoRequest req;
    req.op = StorageIoRequest::Op::kWrite;
    req.handle_id = handle;
    req.offset = offset;
    req.buf = const_cast<void *>(src);
    req.length = len;
    req.priority = prio;
    int rc = submit_batch(&req, 1);
    if (rc < 0) return rc;
    return req.result;
  }

  // Unaligned write under O_DIRECT / libaio / SPDK: use aligned bounce buffer.
  // If head or tail falls mid-block, perform read-modify-write on the aligned
  // span so neighboring bytes on the block device are preserved intact.
  const uint64_t aoff = (offset / blk_align) * blk_align;
  const uint64_t aend = align_up_u64(offset + len, blk_align);
  const size_t alen = static_cast<size_t>(aend - aoff);
  AlignedBufferGuard bounce(buffer_pool(), alen);
  if (!bounce.valid()) return -ENOMEM;

  const size_t skip = static_cast<size_t>(offset - aoff);
  const bool need_rmw = (skip != 0) || (skip + len != alen);
  if (need_rmw) {
    std::memset(bounce.data(), 0, alen);
    StorageIoRequest rreq;
    rreq.op = StorageIoRequest::Op::kRead;
    rreq.handle_id = handle;
    rreq.offset = aoff;
    rreq.buf = bounce.data();
    rreq.length = alen;
    rreq.fixed_buf_index = bounce.fixed_buf_index();
    rreq.priority = prio;
    (void)submit_batch(&rreq, 1);
  }

  std::memcpy(static_cast<char *>(bounce.data()) + skip, src, len);

  StorageIoRequest wreq;
  wreq.op = StorageIoRequest::Op::kWrite;
  wreq.handle_id = handle;
  wreq.offset = aoff;
  wreq.buf = bounce.data();
  wreq.length = alen;
  wreq.fixed_buf_index = bounce.fixed_buf_index();
  wreq.priority = prio;
  int rc = submit_batch(&wreq, 1);
  if (rc < 0) return rc;
  if (wreq.result < 0) return wreq.result;
  return static_cast<ssize_t>(len);
}

int IStorageIoEngine::fdatasync(int64_t handle, IoPriority prio) {
  StorageIoRequest req;
  req.op = StorageIoRequest::Op::kFdatasync;
  req.handle_id = handle;
  req.priority = prio;
  int rc = submit_batch(&req, 1);
  if (rc < 0) return rc;
  return static_cast<int>(req.result);
}

int IStorageIoEngine::discard(int64_t handle, uint64_t offset, uint64_t len,
                              IoPriority prio) {
  if (len == 0) return 0;
  StorageIoRequest req;
  req.op = StorageIoRequest::Op::kDiscard;
  req.handle_id = handle;
  req.offset = offset;
  req.length = static_cast<size_t>(len);
  req.priority = prio;
  int rc = submit_batch(&req, 1);
  if (rc < 0) return rc;
  return static_cast<int>(req.result);
}

// ==================== Engine Factory + Decorator Stack ====================

std::shared_ptr<IStorageIoEngine> create_storage_io_engine(
    const StorageIoEngineOptions &opts, std::string *error_out) {
  StorageIoEngineOptions eff = opts;

  auto try_make = [&](StorageIoEngineKind k,
                      std::string *err) -> std::shared_ptr<IStorageIoEngine> {
    StorageIoEngineOptions sub = eff;
    sub.kind = k;
    std::shared_ptr<IStorageIoEngine> eng;
    switch (k) {
      case StorageIoEngineKind::kPosixBuffered:
        sub.direct_io = false;
        eng = std::make_shared<PosixFileIoEngine>(sub);
        break;
      case StorageIoEngineKind::kPosixDirect:
        sub.direct_io = true;
        eng = std::make_shared<PosixFileIoEngine>(sub);
        break;
      case StorageIoEngineKind::kLibAio:
        eng = std::make_shared<LibAioIoEngine>(sub);
        break;
      case StorageIoEngineKind::kIoUring:
        eng = std::make_shared<IoUringIoEngine>(sub);
        break;
      case StorageIoEngineKind::kSpdk:
        eng = std::make_shared<SpdkIoEngine>(sub);
        break;
      case StorageIoEngineKind::kMemory:
        eng = std::make_shared<MemoryBlockIoEngine>(
            sub.capacity_bytes > 0 ? sub.capacity_bytes
                                   : (64ULL * 1024 * 1024),
            sub.logical_block_size > 0 ? sub.logical_block_size : 4096u,
            /*require_aligned=*/true);
        break;
      default:
        if (err) *err = "unknown storage io engine kind";
        return nullptr;
    }
    int rc = eng->init();
    if (rc != 0) {
      if (err) {
        *err = std::string(storage_io_engine_kind_name(k)) +
               " init failed: " + std::strerror(-rc);
      }
      return nullptr;
    }
    return eng;
  };

  std::shared_ptr<IStorageIoEngine> base;
  std::string last_err;

  if (eff.kind == StorageIoEngineKind::kAuto) {
    if (eff.device_path.rfind("spdk:", 0) == 0) {
      base = try_make(StorageIoEngineKind::kSpdk, &last_err);
    } else if (!eff.device_path.empty()) {
      if (IoUringIoEngine::probe_supported()) {
        base = try_make(StorageIoEngineKind::kIoUring, &last_err);
      }
      if (!base) {
        base = try_make(StorageIoEngineKind::kLibAio, &last_err);
      }
      if (!base) {
        base = try_make(StorageIoEngineKind::kPosixDirect, &last_err);
      }
      if (!base) {
        base = try_make(StorageIoEngineKind::kPosixBuffered, &last_err);
      }
    } else {
      base = try_make(StorageIoEngineKind::kPosixBuffered, &last_err);
    }
  } else if (eff.kind == StorageIoEngineKind::kIoUring) {
    base = try_make(StorageIoEngineKind::kIoUring, &last_err);
    if (!base && eff.allow_direct_io_fallback) {
      LOG_WARN("IoUringIoEngine unavailable (`), falling back to libaio/posix",
               last_err);
      base = try_make(StorageIoEngineKind::kLibAio, &last_err);
      if (!base) base = try_make(StorageIoEngineKind::kPosixDirect, &last_err);
    }
  } else {
    base = try_make(eff.kind, &last_err);
  }

  if (!base) {
    if (error_out) *error_out = last_err;
    return nullptr;
  }

  // Wrap cross-cutting decorators in canonical order:
  //   Outer: Metric -> QoS -> SlidingBypass -> Inner Concrete Engine.
  std::shared_ptr<IStorageIoEngine> wrapped = std::move(base);
  if (eff.bypass_slow_ms > 0) {
    wrapped = std::make_shared<SlidingBypassIoDecorator>(std::move(wrapped),
                                                         eff.bypass_slow_ms);
  }
  if (eff.qos_fg_read_mbps > 0 || eff.qos_bg_write_mbps > 0) {
    QosIoEngineDecorator::Options qopts;
    qopts.fg_read_mbps = eff.qos_fg_read_mbps;
    qopts.bg_write_mbps = eff.qos_bg_write_mbps;
    wrapped = std::make_shared<QosIoEngineDecorator>(std::move(wrapped), qopts);
  }
  if (eff.enable_metrics_decorator) {
    wrapped = std::make_shared<MetricIoEngineDecorator>(std::move(wrapped));
  }
  return wrapped;
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

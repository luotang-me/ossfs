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

#include "common/vduse_global_iotlb.h"

#include <errno.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>

#include "common/logger.h"

namespace OssFileSystem {
namespace virtiofs {

namespace {

// Process-immortal Epoch-Based Reclamation (EBR) reader-slot pool.
// Each participating thread claims one cache-line-padded slot via thread_local
// RAII so steady-state IOTLB lookups take ZERO locks and cause ZERO cross-core
// shared cache-line bouncing.
class IotlbEbrPool {
 public:
  static constexpr size_t kMaxReaderSlots = 256;

  struct alignas(64) ReaderSlot {
    std::atomic<uint8_t> claimed{0};
    std::atomic<uint64_t> state{0};  // (epoch << 1) | active_bit
  };

  static IotlbEbrPool &instance() {
    // Intentionally leaked immortal singleton so thread_local destructors
    // running during process teardown never dereference a destroyed pool.
    static IotlbEbrPool *pool = new IotlbEbrPool();
    return *pool;
  }

  int claim_slot() {
    for (size_t i = 0; i < kMaxReaderSlots; ++i) {
      uint8_t expected = 0;
      if (slots_[i].claimed.compare_exchange_strong(
              expected, 1, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        return static_cast<int>(i);
      }
    }
    return -1;
  }

  void release_slot(int idx) {
    if (idx < 0 || static_cast<size_t>(idx) >= kMaxReaderSlots) return;
    slots_[idx].state.store(0, std::memory_order_release);
    slots_[idx].claimed.store(0, std::memory_order_release);
  }

  uint64_t current_epoch() const {
    return global_epoch_.load(std::memory_order_relaxed);
  }

  uint64_t advance_epoch() {
    return global_epoch_.fetch_add(1, std::memory_order_seq_cst);
  }

  uint64_t min_active_epoch() const {
    uint64_t min_e = std::numeric_limits<uint64_t>::max();
    for (size_t i = 0; i < kMaxReaderSlots; ++i) {
      uint64_t st = slots_[i].state.load(std::memory_order_acquire);
      if ((st & 1ULL) != 0) {
        uint64_t e = st >> 1;
        if (e < min_e) min_e = e;
      }
    }
    return min_e;
  }

  ReaderSlot *slot_at(int idx) {
    return (idx >= 0 && static_cast<size_t>(idx) < kMaxReaderSlots)
               ? &slots_[idx]
               : nullptr;
  }

 private:
  IotlbEbrPool() = default;
  alignas(64) std::atomic<uint64_t> global_epoch_{2};
  std::array<ReaderSlot, kMaxReaderSlots> slots_;
};

struct ThreadEbrSlot {
  int idx = -1;
  uint32_t nest = 0;
  ThreadEbrSlot() { idx = IotlbEbrPool::instance().claim_slot(); }
  ~ThreadEbrSlot() {
    if (idx >= 0) IotlbEbrPool::instance().release_slot(idx);
  }
};

class EbrReadGuard {
 public:
  EbrReadGuard() {
    thread_local ThreadEbrSlot tls;
    tls_ = &tls;
    if (tls_->idx >= 0) {
      slot_ = IotlbEbrPool::instance().slot_at(tls_->idx);
      if (tls_->nest++ == 0) {
        uint64_t e = IotlbEbrPool::instance().current_epoch();
        slot_->state.store((e << 1) | 1ULL, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
      }
      lockless_ = true;
    }
  }

  ~EbrReadGuard() {
    if (lockless_ && tls_ && slot_) {
      if (--tls_->nest == 0) {
        slot_->state.store(0, std::memory_order_release);
      }
    }
  }

  bool is_lockless() const { return lockless_; }

 private:
  ThreadEbrSlot *tls_ = nullptr;
  IotlbEbrPool::ReaderSlot *slot_ = nullptr;
  bool lockless_ = false;
};

}  // namespace

GlobalIotlb::DeviceTable::~DeviceTable() {
  RegionSnapshot *cur = active_snap.exchange(nullptr, std::memory_order_acq_rel);
  delete cur;
  for (auto &item : retired) {
    delete item.snap;
  }
  retired.clear();
}

GlobalIotlb::GlobalIotlb() {
  for (auto &slot : fast_tables_) {
    slot.store(nullptr, std::memory_order_relaxed);
  }
}

GlobalIotlb::~GlobalIotlb() {
  for (auto &slot : fast_tables_) {
    slot.store(nullptr, std::memory_order_relaxed);
  }
  std::unique_lock<std::shared_mutex> ulk(map_mu_);
  tables_.clear();
}

std::shared_ptr<GlobalIotlb::DeviceTable> GlobalIotlb::get_or_create_table_slow(
    uint64_t dev_id) {
  {
    std::shared_lock<std::shared_mutex> slk(map_mu_);
    auto it = tables_.find(dev_id);
    if (it != tables_.end()) return it->second;
  }
  std::unique_lock<std::shared_mutex> ulk(map_mu_);
  auto &slot = tables_[dev_id];
  if (!slot) {
    slot = std::make_shared<DeviceTable>();
    if (dev_id < kFastDevSlots) {
      fast_tables_[dev_id].store(slot.get(), std::memory_order_release);
    }
  }
  return slot;
}

GlobalIotlb::DeviceTable *GlobalIotlb::get_or_create_table_fast(
    uint64_t dev_id, std::shared_ptr<DeviceTable> *pin_out) {
  if (dev_id < kFastDevSlots) {
    DeviceTable *raw = fast_tables_[dev_id].load(std::memory_order_acquire);
    if (raw != nullptr) return raw;
  }
  auto sp = get_or_create_table_slow(dev_id);
  DeviceTable *raw = sp.get();
  if (pin_out) *pin_out = std::move(sp);
  return raw;
}

GlobalIotlb::DeviceTable *GlobalIotlb::find_table_fast(
    uint64_t dev_id, std::shared_ptr<DeviceTable> *pin_out) const {
  if (dev_id < kFastDevSlots) {
    DeviceTable *raw = fast_tables_[dev_id].load(std::memory_order_acquire);
    if (raw != nullptr) return raw;
    return nullptr;
  }
  std::shared_lock<std::shared_mutex> slk(map_mu_);
  auto it = tables_.find(dev_id);
  if (it == tables_.end()) return nullptr;
  if (pin_out) *pin_out = it->second;
  return it->second.get();
}

void GlobalIotlb::publish_snapshot_locked(DeviceTable *tbl,
                                          RegionSnapshot *next_snap) {
  RegionSnapshot *old_snap =
      tbl->active_snap.exchange(next_snap, std::memory_order_acq_rel);
  snapshot_swaps_.fetch_add(1, std::memory_order_relaxed);
  if (old_snap != nullptr) {
    uint64_t retired_at = IotlbEbrPool::instance().advance_epoch();
    tbl->retired.push_back(RetiredSnapshot{old_snap, retired_at});
  }
  reclaim_retired_locked(tbl);
}

void GlobalIotlb::reclaim_retired_locked(DeviceTable *tbl) {
  if (tbl->retired.empty()) return;
  uint64_t min_e = IotlbEbrPool::instance().min_active_epoch();
  size_t keep = 0;
  for (size_t i = 0; i < tbl->retired.size(); ++i) {
    if (tbl->retired[i].retired_epoch < min_e) {
      delete tbl->retired[i].snap;
    } else {
      tbl->retired[keep++] = tbl->retired[i];
    }
  }
  tbl->retired.resize(keep);
}

IotlbRegionPtr GlobalIotlb::lookup_sorted(
    const std::vector<IotlbRegionPtr> &regs, uint64_t addr, uint8_t req_perm) {
  if (regs.empty()) return nullptr;
  auto it = std::upper_bound(
      regs.begin(), regs.end(), addr,
      [](uint64_t a, const IotlbRegionPtr &r) { return a < r->start; });
  if (it == regs.begin()) return nullptr;
  --it;
  const auto &r = *it;
  if (addr >= r->start && addr <= r->last && (r->perm & req_perm) == req_perm) {
    return r;
  }
  return nullptr;
}

void GlobalIotlb::insert_sorted(std::vector<IotlbRegionPtr> &regs,
                                IotlbRegionPtr nm) {
  if (!nm) return;
  auto it = std::lower_bound(
      regs.begin(), regs.end(), nm->start,
      [](const IotlbRegionPtr &r, uint64_t s) { return r->last < s; });
  while (it != regs.end() && (*it)->start <= nm->last) {
    it = regs.erase(it);
  }
  regs.insert(it, std::move(nm));
}

IotlbRegionPtr GlobalIotlb::fetch_via_kernel_fd(int dev_fd, uint64_t start,
                                                uint64_t last) {
  if (dev_fd < 0) return nullptr;
  VduseIotlbEntryUapi ent{};
  ent.start = start;
  ent.last = last;
  int mfd = ::ioctl(dev_fd, kIoctlVduseIotlbGetFd, &ent);
  if (mfd < 0) {
    LOG_WARN("VDUSE_IOTLB_GET_FD failed for [`, `]: errno=`", start, last,
             errno);
    return nullptr;
  }
  if (ent.last < ent.start) {
    ::close(mfd);
    LOG_WARN("VDUSE_IOTLB_GET_FD returned invalid range [`, `]", ent.start,
             ent.last);
    return nullptr;
  }
  const uint64_t span_m1 = ent.last - ent.start;
  if (span_m1 == std::numeric_limits<uint64_t>::max() ||
      span_m1 + 1 > (1ULL << 34)) {
    ::close(mfd);
    LOG_WARN("VDUSE_IOTLB_GET_FD returned oversized range [`, `]", ent.start,
             ent.last);
    return nullptr;
  }
  size_t mlen = static_cast<size_t>(span_m1 + 1);
  int prot = 0;
  if (ent.perm & kVdusePermRo) prot |= PROT_READ;
  if (ent.perm & kVdusePermWo) prot |= PROT_WRITE;
  if (prot == 0) prot = PROT_READ;
  // P23 (P0-4): Page-align ent.offset down to host page_size (critical on
  // 64 KiB ARM64 pages where sub-page VDUSE bounce offsets otherwise EINVAL).
  long ps = ::sysconf(_SC_PAGESIZE);
  const uint64_t page_sz = (ps >= 4096) ? static_cast<uint64_t>(ps) : 4096ULL;
  const uint64_t map_off = ent.offset & ~(page_sz - 1ULL);
  const size_t page_delta = static_cast<size_t>(ent.offset - map_off);
  const size_t map_len = mlen + page_delta;
  void *va = ::mmap(nullptr, map_len, prot, MAP_SHARED, mfd,
                    static_cast<off_t>(map_off));
  ::close(mfd);
  if (va == MAP_FAILED) {
    LOG_WARN("VDUSE IOTLB mmap failed len=` off=` (aligned off=` map_len=`): errno=`",
             mlen, ent.offset, map_off, map_len, errno);
    return nullptr;
  }
  auto *base_ptr = static_cast<uint8_t *>(va);
  return std::make_shared<IotlbRegion>(ent.start, ent.last,
                                       base_ptr + page_delta, mlen,
                                       ent.perm, /*is_umem=*/false,
                                       /*owns_mmap=*/true, base_ptr, map_len);
}

size_t GlobalIotlb::try_register_umem(uint64_t dev_id, int dev_fd,
                                      size_t max_umem_bytes) {
  if (dev_fd < 0 || max_umem_bytes == 0) return 0;
  long ps = ::sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  const size_t page_sz = static_cast<size_t>(ps);

  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = get_or_create_table_fast(dev_id, &pin);
  size_t registered = 0;
  size_t total_reg_bytes = 0;
  uint64_t cursor = 0;

  for (int probe = 0; probe < 16 && total_reg_bytes < max_umem_bytes; ++probe) {
    VduseIovaInfoUapi info{};
    info.start = cursor;
    info.last = UINT64_MAX;
    if (::ioctl(dev_fd, kIoctlVduseIotlbGetInfo, &info) < 0) {
      break;
    }
    if (info.last < info.start) break;
    if ((info.capability & kVduseIovaCapUmem) != 0) {
      uint64_t span = info.last - info.start + 1;
      size_t want = static_cast<size_t>(
          std::min<uint64_t>(span, max_umem_bytes - total_reg_bytes));
      want = (want / page_sz) * page_sz;
      if (want >= page_sz) {
        void *va = ::mmap(nullptr, want, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (va != MAP_FAILED) {
#ifdef MADV_HUGEPAGE
          if (want >= 2ULL * 1024 * 1024) {
            (void)::madvise(va, want, MADV_HUGEPAGE);
          }
#endif
          VduseIovaUmemUapi umem{};
          umem.uaddr = reinterpret_cast<uint64_t>(va);
          umem.iova = info.start;
          umem.size = want;
          if (::ioctl(dev_fd, kIoctlVduseIotlbRegUmem, &umem) == 0) {
            auto reg = std::make_shared<IotlbRegion>(
                info.start, info.start + want - 1, static_cast<uint8_t *>(va),
                want, kVdusePermRw, /*is_umem=*/true, /*owns_mmap=*/true);
            {
              std::lock_guard<std::mutex> lk(tbl->write_mu);
              auto *next = new RegionSnapshot();
              if (const auto *cur =
                      tbl->active_snap.load(std::memory_order_relaxed)) {
                next->regions = cur->regions;
              }
              insert_sorted(next->regions, std::move(reg));
              publish_snapshot_locked(tbl, next);
            }
            registered++;
            total_reg_bytes += want;
            umem_registrations_.fetch_add(1, std::memory_order_relaxed);
            umem_bytes_.fetch_add(want, std::memory_order_relaxed);
            LOG_INFO(
                "VDUSE GlobalIotlb registered UMEM: iova=[`, `] size=` bytes",
                info.start, info.start + want - 1, want);
          } else {
            ::munmap(va, want);
          }
        }
      }
    }
    if (info.last == UINT64_MAX) break;
    cursor = info.last + 1;
  }
  return registered;
}

void GlobalIotlb::deregister_umem(uint64_t dev_id, int dev_fd) {
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = find_table_fast(dev_id, &pin);
  if (!tbl) return;
  std::vector<IotlbRegionPtr> umems;
  {
    std::lock_guard<std::mutex> lk(tbl->write_mu);
    const auto *cur = tbl->active_snap.load(std::memory_order_relaxed);
    if (cur && !cur->regions.empty()) {
      auto *next = new RegionSnapshot();
      next->regions.reserve(cur->regions.size());
      for (const auto &r : cur->regions) {
        if (r->is_umem) {
          umems.push_back(r);
        } else {
          next->regions.push_back(r);
        }
      }
      if (!umems.empty()) {
        publish_snapshot_locked(tbl, next);
      } else {
        delete next;
      }
    }
  }
  for (const auto &r : umems) {
    if (dev_fd >= 0) {
      VduseIovaUmemUapi umem{};
      // Linux kernel vduse_dev_dereg_umem() mandates umem.uaddr == 0 (otherwise -EINVAL).
      umem.uaddr = 0;
      umem.iova = r->start;
      umem.size = r->len;
      if (::ioctl(dev_fd, kIoctlVduseIotlbDeregUmem, &umem) < 0) {
        LOG_WARN("VDUSE_IOTLB_DEREG_UMEM failed iova=` size=`: errno=`",
                 umem.iova, umem.size, errno);
      }
    }
    umem_bytes_.fetch_sub(r->len, std::memory_order_relaxed);
  }
}

void GlobalIotlb::insert_region(uint64_t dev_id, IotlbRegionPtr region) {
  if (!region) return;
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = get_or_create_table_fast(dev_id, &pin);
  std::lock_guard<std::mutex> lk(tbl->write_mu);
  auto *next = new RegionSnapshot();
  if (const auto *cur = tbl->active_snap.load(std::memory_order_relaxed)) {
    next->regions = cur->regions;
  }
  insert_sorted(next->regions, std::move(region));
  publish_snapshot_locked(tbl, next);
}

bool GlobalIotlb::resolve_slices(uint64_t dev_id, int dev_fd, uint64_t iova,
                                 size_t len, uint8_t req_perm,
                                 std::vector<struct iovec> *out_iovs,
                                 std::vector<IotlbRegionPtr> *out_pins,
                                 const MissFetcher &custom_fetcher) {
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = get_or_create_table_fast(dev_id, &pin);
  uint64_t cur = iova;
  size_t rem = len;
  while (rem > 0) {
    IotlbRegionPtr reg;
    bool hit_lockless = false;
    {
      EbrReadGuard ebr;
      if (ebr.is_lockless()) {
        const RegionSnapshot *snap =
            tbl->active_snap.load(std::memory_order_acquire);
        if (snap) {
          reg = lookup_sorted(snap->regions, cur, req_perm);
          if (reg) hit_lockless = true;
        }
      } else {
        std::lock_guard<std::mutex> lk(tbl->write_mu);
        const RegionSnapshot *snap =
            tbl->active_snap.load(std::memory_order_relaxed);
        if (snap) {
          reg = lookup_sorted(snap->regions, cur, req_perm);
        }
      }
    }
    if (reg) {
      hits_.fetch_add(1, std::memory_order_relaxed);
      if (hit_lockless) {
        lockless_hits_.fetch_add(1, std::memory_order_relaxed);
      }
    } else {
      std::lock_guard<std::mutex> lk(tbl->write_mu);
      const RegionSnapshot *snap =
          tbl->active_snap.load(std::memory_order_relaxed);
      if (snap) {
        reg = lookup_sorted(snap->regions, cur, req_perm);
      }
      if (reg) {
        hits_.fetch_add(1, std::memory_order_relaxed);
      } else {
        reg = custom_fetcher
                  ? custom_fetcher(cur, cur + rem - 1, req_perm)
                  : fetch_via_kernel_fd(dev_fd, cur, cur + rem - 1);
        if (!reg) return false;
        misses_.fetch_add(1, std::memory_order_relaxed);
        auto *next = new RegionSnapshot();
        if (snap) next->regions = snap->regions;
        insert_sorted(next->regions, reg);
        publish_snapshot_locked(tbl, next);
      }
    }
    uint64_t avail = reg->last - cur + 1;
    size_t take = static_cast<size_t>(std::min<uint64_t>(avail, rem));
    out_iovs->push_back(iovec{reg->host_va + (cur - reg->start), take});
    if (out_pins) {
      if (out_pins->empty() || out_pins->back().get() != reg.get()) {
        out_pins->push_back(std::move(reg));
      }
    }
    cur += take;
    rem -= take;
  }
  return true;
}

uint8_t *GlobalIotlb::resolve_contiguous(uint64_t dev_id, int dev_fd,
                                         uint64_t iova, size_t len,
                                         uint8_t req_perm,
                                         IotlbRegionPtr *out_pin,
                                         const MissFetcher &custom_fetcher) {
  std::vector<struct iovec> slices;
  std::vector<IotlbRegionPtr> pins;
  if (!resolve_slices(dev_id, dev_fd, iova, len, req_perm, &slices,
                      out_pin ? &pins : nullptr, custom_fetcher) ||
      slices.size() != 1) {
    return nullptr;
  }
  if (out_pin && !pins.empty()) {
    *out_pin = std::move(pins[0]);
  }
  return static_cast<uint8_t *>(slices[0].iov_base);
}

size_t GlobalIotlb::evict_range(uint64_t dev_id, uint64_t start,
                                uint64_t last) {
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = find_table_fast(dev_id, &pin);
  if (!tbl) return 0;
  std::vector<IotlbRegionPtr> dropped;
  {
    std::lock_guard<std::mutex> lk(tbl->write_mu);
    const auto *cur = tbl->active_snap.load(std::memory_order_relaxed);
    if (cur && !cur->regions.empty()) {
      auto *next = new RegionSnapshot();
      next->regions.reserve(cur->regions.size());
      for (const auto &r : cur->regions) {
        if (!r->is_umem && r->last >= start && r->start <= last) {
          dropped.push_back(r);
        } else {
          next->regions.push_back(r);
        }
      }
      if (!dropped.empty()) {
        publish_snapshot_locked(tbl, next);
      } else {
        delete next;
        reclaim_retired_locked(tbl);
      }
    }
  }
  if (!dropped.empty()) {
    evictions_.fetch_add(dropped.size(), std::memory_order_relaxed);
  }
  // `dropped` releases its table references outside tbl->write_mu; any
  // in-flight coroutine holding an IotlbRegionPtr keeps its mmap alive.
  return dropped.size();
}

void GlobalIotlb::clear_device(uint64_t dev_id) {
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = find_table_fast(dev_id, &pin);
  if (!tbl) return;
  std::vector<IotlbRegionPtr> dropped;
  {
    std::lock_guard<std::mutex> lk(tbl->write_mu);
    const auto *cur = tbl->active_snap.load(std::memory_order_relaxed);
    if (cur) {
      dropped = cur->regions;
    }
    publish_snapshot_locked(tbl, nullptr);
  }
  for (const auto &r : dropped) {
    if (r && r->is_umem) {
      umem_bytes_.fetch_sub(r->len, std::memory_order_relaxed);
    }
  }
  // Note: for dev_id < kFastDevSlots we keep the lightweight empty DeviceTable
  // entry alive so lockless fast_tables_[dev_id] loads never dangle; for
  // overflow dev_ids (>= kFastDevSlots) erase from tables_.
  if (dev_id >= kFastDevSlots) {
    std::unique_lock<std::shared_mutex> ulk(map_mu_);
    tables_.erase(dev_id);
  }
}

GlobalIotlb::Stats GlobalIotlb::stats() const {
  Stats s;
  s.hits = hits_.load(std::memory_order_relaxed);
  s.lockless_hits = lockless_hits_.load(std::memory_order_relaxed);
  s.misses = misses_.load(std::memory_order_relaxed);
  s.evictions = evictions_.load(std::memory_order_relaxed);
  s.snapshot_swaps = snapshot_swaps_.load(std::memory_order_relaxed);
  s.umem_registrations = umem_registrations_.load(std::memory_order_relaxed);
  s.umem_bytes = umem_bytes_.load(std::memory_order_relaxed);
  std::vector<std::shared_ptr<DeviceTable>> snap;
  {
    std::shared_lock<std::shared_mutex> slk(map_mu_);
    snap.reserve(tables_.size());
    for (const auto &[id, t] : tables_) snap.push_back(t);
  }
  for (const auto &t : snap) {
    std::lock_guard<std::mutex> lk(t->write_mu);
    const auto *cur = t->active_snap.load(std::memory_order_relaxed);
    if (cur) s.active_regions += cur->regions.size();
  }
  return s;
}

size_t GlobalIotlb::device_region_count(uint64_t dev_id) const {
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = find_table_fast(dev_id, &pin);
  if (!tbl) return 0;
  EbrReadGuard ebr;
  if (ebr.is_lockless()) {
    const auto *cur = tbl->active_snap.load(std::memory_order_acquire);
    return cur ? cur->regions.size() : 0;
  }
  std::lock_guard<std::mutex> lk(tbl->write_mu);
  const auto *cur = tbl->active_snap.load(std::memory_order_relaxed);
  return cur ? cur->regions.size() : 0;
}

std::vector<GlobalIotlb::ExportedMmapRegion> GlobalIotlb::export_mmap(
    uint64_t dev_id) const {
  std::vector<ExportedMmapRegion> out;
  std::shared_ptr<DeviceTable> pin;
  DeviceTable *tbl = find_table_fast(dev_id, &pin);
  if (!tbl) return out;
  const uint64_t ver = snapshot_swaps_.load(std::memory_order_acquire);
  auto collect = [&](const RegionSnapshot *snap) {
    if (!snap) return;
    out.reserve(snap->regions.size());
    for (const auto &r : snap->regions) {
      if (!r || !r->host_va) continue;
      ExportedMmapRegion desc;
      desc.iova_start = r->start;
      desc.iova_last = r->last;
      desc.host_addr = r->host_va;
      // Export the exact accessible IOVA span starting at host_va (not mmap_len,
      // which includes the leading sub-page alignment delta and would overrun).
      desc.len = (r->last >= r->start)
                     ? static_cast<size_t>(r->last - r->start + 1)
                     : r->len;
      desc.perm = r->perm;
      desc.is_umem = r->is_umem;
      desc.version = ver;
      out.push_back(desc);
    }
  };
  EbrReadGuard ebr;
  if (ebr.is_lockless()) {
    collect(tbl->active_snap.load(std::memory_order_acquire));
    return out;
  }
  std::lock_guard<std::mutex> lk(tbl->write_mu);
  collect(tbl->active_snap.load(std::memory_order_relaxed));
  return out;
}

}  // namespace virtiofs
}  // namespace OssFileSystem

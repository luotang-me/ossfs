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

#include "common/logger.h"

namespace OssFileSystem {
namespace virtiofs {

std::shared_ptr<GlobalIotlb::DeviceTable> GlobalIotlb::get_or_create_table(
    uint64_t dev_id) {
  {
    std::shared_lock<std::shared_mutex> slk(map_mu_);
    auto it = tables_.find(dev_id);
    if (it != tables_.end()) return it->second;
  }
  std::unique_lock<std::shared_mutex> ulk(map_mu_);
  auto &slot = tables_[dev_id];
  if (!slot) slot = std::make_shared<DeviceTable>();
  return slot;
}

std::shared_ptr<GlobalIotlb::DeviceTable> GlobalIotlb::find_table(
    uint64_t dev_id) const {
  std::shared_lock<std::shared_mutex> slk(map_mu_);
  auto it = tables_.find(dev_id);
  return (it != tables_.end()) ? it->second : nullptr;
}

IotlbRegionPtr GlobalIotlb::lookup_locked(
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

void GlobalIotlb::insert_locked(std::vector<IotlbRegionPtr> &regs,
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
  size_t mlen = static_cast<size_t>(ent.last - ent.start + 1);
  int prot = 0;
  if (ent.perm & kVdusePermRo) prot |= PROT_READ;
  if (ent.perm & kVdusePermWo) prot |= PROT_WRITE;
  if (prot == 0) prot = PROT_READ;
  void *va = ::mmap(nullptr, mlen, prot, MAP_SHARED, mfd,
                    static_cast<off_t>(ent.offset));
  ::close(mfd);
  if (va == MAP_FAILED) {
    LOG_WARN("VDUSE IOTLB mmap failed len=` off=`: errno=`", mlen, ent.offset,
             errno);
    return nullptr;
  }
  return std::make_shared<IotlbRegion>(ent.start, ent.last,
                                       static_cast<uint8_t *>(va), mlen,
                                       ent.perm, /*is_umem=*/false,
                                       /*owns_mmap=*/true);
}

size_t GlobalIotlb::try_register_umem(uint64_t dev_id, int dev_fd,
                                      size_t max_umem_bytes) {
  if (dev_fd < 0 || max_umem_bytes == 0) return 0;
  long ps = ::sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  const size_t page_sz = static_cast<size_t>(ps);

  auto tbl = get_or_create_table(dev_id);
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
              std::unique_lock<std::shared_mutex> ulk(tbl->mu);
              insert_locked(tbl->regions, std::move(reg));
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
  auto tbl = find_table(dev_id);
  if (!tbl) return;
  std::vector<IotlbRegionPtr> umems;
  {
    std::unique_lock<std::shared_mutex> ulk(tbl->mu);
    auto it = tbl->regions.begin();
    while (it != tbl->regions.end()) {
      if ((*it)->is_umem) {
        umems.push_back(*it);
        it = tbl->regions.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (const auto &r : umems) {
    if (dev_fd >= 0) {
      VduseIovaUmemUapi umem{};
      umem.uaddr = reinterpret_cast<uint64_t>(r->host_va);
      umem.iova = r->start;
      umem.size = r->len;
      (void)::ioctl(dev_fd, kIoctlVduseIotlbDeregUmem, &umem);
    }
    umem_bytes_.fetch_sub(r->len, std::memory_order_relaxed);
  }
}

void GlobalIotlb::insert_region(uint64_t dev_id, IotlbRegionPtr region) {
  if (!region) return;
  auto tbl = get_or_create_table(dev_id);
  std::unique_lock<std::shared_mutex> ulk(tbl->mu);
  insert_locked(tbl->regions, std::move(region));
}

bool GlobalIotlb::resolve_slices(uint64_t dev_id, int dev_fd, uint64_t iova,
                                 size_t len, uint8_t req_perm,
                                 std::vector<struct iovec> *out_iovs,
                                 std::vector<IotlbRegionPtr> *out_pins,
                                 const MissFetcher &custom_fetcher) {
  auto tbl = get_or_create_table(dev_id);
  uint64_t cur = iova;
  size_t rem = len;
  while (rem > 0) {
    IotlbRegionPtr reg;
    {
      std::shared_lock<std::shared_mutex> slk(tbl->mu);
      reg = lookup_locked(tbl->regions, cur, req_perm);
    }
    if (reg) {
      hits_.fetch_add(1, std::memory_order_relaxed);
    } else {
      std::unique_lock<std::shared_mutex> ulk(tbl->mu);
      reg = lookup_locked(tbl->regions, cur, req_perm);
      if (reg) {
        hits_.fetch_add(1, std::memory_order_relaxed);
      } else {
        reg = custom_fetcher
                  ? custom_fetcher(cur, cur + rem - 1, req_perm)
                  : fetch_via_kernel_fd(dev_fd, cur, cur + rem - 1);
        if (!reg) return false;
        misses_.fetch_add(1, std::memory_order_relaxed);
        insert_locked(tbl->regions, reg);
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
  auto tbl = find_table(dev_id);
  if (!tbl) return 0;
  std::vector<IotlbRegionPtr> dropped;
  {
    std::unique_lock<std::shared_mutex> ulk(tbl->mu);
    auto it = std::lower_bound(
        tbl->regions.begin(), tbl->regions.end(), start,
        [](const IotlbRegionPtr &r, uint64_t s) { return r->last < s; });
    while (it != tbl->regions.end() && (*it)->start <= last) {
      if ((*it)->is_umem) {
        ++it;
        continue;
      }
      dropped.push_back(std::move(*it));
      it = tbl->regions.erase(it);
    }
  }
  if (!dropped.empty()) {
    evictions_.fetch_add(dropped.size(), std::memory_order_relaxed);
  }
  // `dropped` releases its table references outside tbl->mu; any in-flight
  // coroutine still holding an IotlbRegionPtr keeps its mmap safely alive.
  return dropped.size();
}

void GlobalIotlb::clear_device(uint64_t dev_id) {
  std::shared_ptr<DeviceTable> tbl;
  {
    std::unique_lock<std::shared_mutex> ulk(map_mu_);
    auto it = tables_.find(dev_id);
    if (it == tables_.end()) return;
    tbl = std::move(it->second);
    tables_.erase(it);
  }
  std::vector<IotlbRegionPtr> dropped;
  {
    std::unique_lock<std::shared_mutex> ulk(tbl->mu);
    dropped.swap(tbl->regions);
  }
  for (const auto &r : dropped) {
    if (r && r->is_umem) {
      umem_bytes_.fetch_sub(r->len, std::memory_order_relaxed);
    }
  }
}

GlobalIotlb::Stats GlobalIotlb::stats() const {
  Stats s;
  s.hits = hits_.load(std::memory_order_relaxed);
  s.misses = misses_.load(std::memory_order_relaxed);
  s.evictions = evictions_.load(std::memory_order_relaxed);
  s.umem_registrations = umem_registrations_.load(std::memory_order_relaxed);
  s.umem_bytes = umem_bytes_.load(std::memory_order_relaxed);
  std::vector<std::shared_ptr<DeviceTable>> snap;
  {
    std::shared_lock<std::shared_mutex> slk(map_mu_);
    snap.reserve(tables_.size());
    for (const auto &[id, t] : tables_) snap.push_back(t);
  }
  for (const auto &t : snap) {
    std::shared_lock<std::shared_mutex> slk(t->mu);
    s.active_regions += t->regions.size();
  }
  return s;
}

size_t GlobalIotlb::device_region_count(uint64_t dev_id) const {
  auto tbl = find_table(dev_id);
  if (!tbl) return 0;
  std::shared_lock<std::shared_mutex> slk(tbl->mu);
  return tbl->regions.size();
}

}  // namespace virtiofs
}  // namespace OssFileSystem

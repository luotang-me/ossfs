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

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/uio.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

#include "common/virtiofs_transport.h"

namespace OssFileSystem {
namespace virtiofs {

// Linux <linux/vduse.h> UMEM & IOVA capability UAPI (exact byte layout).
constexpr uint8_t kVdusePermRo = 0x1;
constexpr uint8_t kVdusePermWo = 0x2;
constexpr uint8_t kVdusePermRw = 0x3;
constexpr uint64_t kVduseIovaCapUmem = (1ULL << 0);

struct VduseIotlbEntryUapi {
  uint64_t offset = 0;
  uint64_t start = 0;
  uint64_t last = 0;
  uint8_t perm = 0;
};

struct VduseIovaUmemUapi {
  uint64_t uaddr = 0;
  uint64_t iova = 0;
  uint64_t size = 0;
  uint64_t reserved[3] = {};
};
static_assert(sizeof(VduseIovaUmemUapi) == 48,
              "VduseIovaUmemUapi must match Linux UAPI (48 bytes)");

struct VduseIovaInfoUapi {
  uint64_t start = 0;
  uint64_t last = 0;
  uint64_t capability = 0;
  uint64_t reserved[3] = {};
};
static_assert(sizeof(VduseIovaInfoUapi) == 48,
              "VduseIovaInfoUapi must match Linux UAPI (48 bytes)");

constexpr unsigned long kIoctlVduseIotlbGetFd =
    _IOWR(kVduseBase, 0x10, VduseIotlbEntryUapi);
constexpr unsigned long kIoctlVduseIotlbRegUmem =
    _IOW(kVduseBase, 0x18, VduseIovaUmemUapi);
constexpr unsigned long kIoctlVduseIotlbDeregUmem =
    _IOW(kVduseBase, 0x19, VduseIovaUmemUapi);
constexpr unsigned long kIoctlVduseIotlbGetInfo =
    _IOWR(kVduseBase, 0x1a, VduseIovaInfoUapi);

// Reference-counted IOVA->HVA mapping. Holding a shared_ptr pins the mmap for
// the lifetime of any in-flight async coroutine so VDUSE_UPDATE_IOTLB evictions
// never require a global stop-the-world drain_in_flight() pause.
struct IotlbRegion {
  uint64_t start = 0;
  uint64_t last = 0;
  uint8_t *host_va = nullptr;
  size_t len = 0;
  uint8_t *mmap_base = nullptr;
  size_t mmap_len = 0;
  uint8_t perm = 0;
  bool is_umem = false;
  bool owns_mmap = true;

  IotlbRegion() = default;
  IotlbRegion(uint64_t s, uint64_t l, uint8_t *va, size_t n, uint8_t p,
              bool umem = false, bool owns = true, uint8_t *mbase = nullptr,
              size_t mlen = 0)
      : start(s),
        last(l),
        host_va(va),
        len(n),
        mmap_base(mbase ? mbase : va),
        mmap_len(mlen > 0 ? mlen : n),
        perm(p),
        is_umem(umem),
        owns_mmap(owns) {}

  ~IotlbRegion() {
    if (owns_mmap && mmap_base && mmap_len > 0) {
      ::munmap(mmap_base, mmap_len);
    }
  }

  IotlbRegion(const IotlbRegion &) = delete;
  IotlbRegion &operator=(const IotlbRegion &) = delete;
};

using IotlbRegionPtr = std::shared_ptr<const IotlbRegion>;

// Process-wide lockless-read O(log N) sorted-interval IOTLB with Epoch-Based
// Reclamation (EBR) immutable snapshot publishing and Linux VDUSE UMEM static
// bounce-buffer registration (VDUSE_IOTLB_GET_INFO + VDUSE_IOTLB_REG_UMEM /
// DEREG_UMEM).
//
// Steady-state IOVA translation performs ZERO mutex/shared_mutex acquisitions:
// 1. Fast direct-indexed atomic device slot lookup (dev_id < kFastDevSlots).
// 2. Per-thread cache-line-padded EBR reader guard + atomic acquire load of
//    the immutable sorted RegionSnapshot vector.
// Writers (miss insert / evict / clear) copy-on-write a new RegionSnapshot
// under per-device write_mu, atomically swap active_snap, and reclaim retired
// snapshots once active reader epochs advance.
class GlobalIotlb {
 public:
  using MissFetcher = std::function<IotlbRegionPtr(uint64_t start, uint64_t last,
                                                   uint8_t req_perm)>;

  static constexpr size_t kFastDevSlots = 1024;

  struct Stats {
    uint64_t hits = 0;
    uint64_t lockless_hits = 0;
    uint64_t misses = 0;
    uint64_t evictions = 0;
    uint64_t snapshot_swaps = 0;
    uint64_t umem_registrations = 0;
    uint64_t umem_bytes = 0;
    size_t active_regions = 0;
  };

  GlobalIotlb();
  ~GlobalIotlb();

  GlobalIotlb(const GlobalIotlb &) = delete;
  GlobalIotlb &operator=(const GlobalIotlb &) = delete;

  static GlobalIotlb &instance() {
    static GlobalIotlb g;
    return g;
  }

  uint64_t allocate_device_id() {
    return next_dev_id_.fetch_add(1, std::memory_order_relaxed);
  }

  // Probes VDUSE_IOTLB_GET_INFO for UMEM-capable bounce IOVA ranges and pins
  // page-aligned anonymous memory (with MADV_HUGEPAGE hint) via
  // VDUSE_IOTLB_REG_UMEM. Returns number of UMEM regions registered (0 when
  // kernel lacks UMEM support; callers cleanly fall back to GET_FD).
  size_t try_register_umem(uint64_t dev_id, int dev_fd,
                           size_t max_umem_bytes = 64ULL * 1024 * 1024);

  // Deregisters all UMEM regions for `dev_id` from `dev_fd` and removes them
  // from the IOTLB (underlying memory unmaps once all in-flight pins release).
  void deregister_umem(uint64_t dev_id, int dev_fd);

  // Directly inserts a pre-built IotlbRegion (e.g. UMEM or test region).
  void insert_region(uint64_t dev_id, IotlbRegionPtr region);

  // Resolves [iova, iova+len) into host iovecs and appends ref-counted pins to
  // `out_pins` (when non-null) so callers can safely hand iovecs to async
  // coroutines without blocking concurrent IOTLB evictions.
  bool resolve_slices(uint64_t dev_id, int dev_fd, uint64_t iova, size_t len,
                      uint8_t req_perm, std::vector<struct iovec> *out_iovs,
                      std::vector<IotlbRegionPtr> *out_pins = nullptr,
                      const MissFetcher &custom_fetcher = nullptr);

  uint8_t *resolve_contiguous(uint64_t dev_id, int dev_fd, uint64_t iova,
                              size_t len, uint8_t req_perm,
                              IotlbRegionPtr *out_pin = nullptr,
                              const MissFetcher &custom_fetcher = nullptr);

  // Non-blocking zero-drain eviction of non-UMEM intervals overlapping
  // [start, last]. Any in-flight coroutine holding an IotlbRegionPtr continues
  // safely until its shared_ptr drops.
  size_t evict_range(uint64_t dev_id, uint64_t start, uint64_t last);

  // Drops all mappings (including UMEM) for `dev_id`.
  void clear_device(uint64_t dev_id);

  // P54 (P2-27, ByteFuse ExportMmap / GetRegionInfoWithFd): RDMA zero-copy
  // export descriptors for pinning VDUSE UMEM/bounce regions directly as MR.
  struct ExportedMmapRegion {
    uint64_t iova_start = 0;
    uint64_t iova_last = 0;
    void *host_addr = nullptr;
    size_t len = 0;
    uint8_t perm = 0;
    bool is_umem = false;
    uint64_t version = 0;
  };
  // P54 (P2-27) + P61 (N-P0-19): Real RDMA zero-copy export descriptors for
  // pinning active VDUSE UMEM/bounce regions directly as MR.
  std::vector<ExportedMmapRegion> export_mmap(uint64_t dev_id) const;
  uint64_t snapshot_version() const {
    return stats().snapshot_swaps;
  }

  Stats stats() const;
  size_t device_region_count(uint64_t dev_id) const;

 private:
  struct RegionSnapshot {
    std::vector<IotlbRegionPtr> regions;  // Sorted ascending by `start`.
  };

  struct RetiredSnapshot {
    RegionSnapshot *snap = nullptr;
    uint64_t retired_epoch = 0;
  };

  struct DeviceTable {
    mutable std::mutex write_mu;
    std::atomic<RegionSnapshot *> active_snap{nullptr};
    std::vector<RetiredSnapshot> retired;

    DeviceTable() = default;
    ~DeviceTable();
  };

  std::shared_ptr<DeviceTable> get_or_create_table_slow(uint64_t dev_id);
  DeviceTable *get_or_create_table_fast(uint64_t dev_id,
                                        std::shared_ptr<DeviceTable> *pin_out);
  DeviceTable *find_table_fast(uint64_t dev_id,
                               std::shared_ptr<DeviceTable> *pin_out) const;

  void publish_snapshot_locked(DeviceTable *tbl, RegionSnapshot *next_snap);
  static void reclaim_retired_locked(DeviceTable *tbl);

  static IotlbRegionPtr lookup_sorted(const std::vector<IotlbRegionPtr> &regs,
                                      uint64_t addr, uint8_t req_perm);
  static void insert_sorted(std::vector<IotlbRegionPtr> &regs,
                            IotlbRegionPtr nm);
  static IotlbRegionPtr fetch_via_kernel_fd(int dev_fd, uint64_t start,
                                            uint64_t last);

  std::atomic<uint64_t> next_dev_id_{1};
  std::array<std::atomic<DeviceTable *>, kFastDevSlots> fast_tables_;
  mutable std::shared_mutex map_mu_;
  std::unordered_map<uint64_t, std::shared_ptr<DeviceTable>> tables_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> lockless_hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> evictions_{0};
  std::atomic<uint64_t> snapshot_swaps_{0};
  std::atomic<uint64_t> umem_registrations_{0};
  std::atomic<uint64_t> umem_bytes_{0};
};

}  // namespace virtiofs
}  // namespace OssFileSystem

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

#include <pthread.h>
#include <sys/types.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cache_tier.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace shm_engine {

// ============================================================================
// Native SHM Cache Engine Architecture
//
// Multi-segment shared-memory & DRAM slab cache architecture:
//   - CacheInstance (embedded singleton/instance) -> CacheSubset (shards)
//   - Global + Local 2-level MemoryAllocator (PosixShmManager / DramManager):
//       MemorySegment (tmpfs file) -> MemorySlab -> MemoryClass (16 power-of-2
//       classes: 128B .. 4 MiB, HighUtilPageAllocateStrategy) -> MemoryPage
//   - Key / Value separation in SHM:
//       Meta slabs store CacheItem (128B fixed header + variable key/TLV),
//       Data slabs store ValuePayloadHdr (with Key back-pointer for cross-check
//       + NextPosition for Chained >4 MiB large values!) + payload.
//   - 64-bit address-independent compressed handles (`MemTransEntry`:
//       segment_id | slab_id | page_id | is_meta) resolved via PageTable.
//   - Decoupled SHM views per CacheSubset:
//       * AccessView  (ChainedHashTable in tmpfs)
//       * EvictView   (intrusive LRU / FIFO / 2Q lists in tmpfs)
//       * Namespace   (per-scope/tenant quota & optional TimeEvictView)
//   - Reentrant LIFO SHM UndoJournal (WAL) protecting metadata transitions with
//     strict crash-safe ordering:
//       Put:   write pages -> slab bitmap -> AccessView -> EvictView
//       Evict: EvictView -> AccessView -> free pages
//   - Instant ms-scale hot-restart recovery:
//       UpgradeManager-style flock wait-for-handoff -> mmap attach -> parallel
//       WAL replay -> lazy slab bitmap reload -> async background PageScanner
//       (Key<->Value cross-check, orphan/corrupt GC, async TTLReaper rebuild).
//   - Volatile per-subset TTLReaper (absolute + sliding idle TTL, time-sliced
//     DeleteExpired(max_keys, max_exec_us), SetTTL/GetTTL, expired-first evict).
//   - Dynamic Expand & Shrink (reclaiming empty slabs -> empty segments back
//     to OS) + DemandFirst MemoryClassRebalancer + async chunked mlock().
// ============================================================================

enum class BackendKind : uint8_t {
  kPosixShm = 0,  // /dev/shm/<dir>/<instance>/ files via open+fallocate+mmap
  kDramAnon = 1,  // anonymous MAP_PRIVATE memory (process-local DRAM)
};

enum class EvictPolicy : uint8_t {
  kLRU = 0,
  kFIFO = 1,
  k2Q = 2,  // Scan-resistant 2Q/SLRU (warmFIFO -> hotLRU on revisit)
};

enum class PageType : uint8_t {
  kFree = 0,
  kPreallocated = 1,
  kKeyMeta = 2,
  kValueData = 3,
  kChainedData = 4,
};

// 64-bit address-independent SHM pointer (MemTransEntry):
//   bits [0..19)  : page_id    (19 bits -> up to 524,288 pages/slab)
//   bits [19..29) : slab_id    (10 bits -> up to 1,024 slabs/segment)
//   bits [29..45) : segment_id (16 bits -> up to 65,536 segments)
//   bit  [45]     : is_meta    (1 = Meta segment pool, 0 = Data segment pool)
//   bit  [63]     : valid      (1 = valid handle, 0 = null/invalid)
struct MemTransEntry {
  uint64_t raw = 0;

  static constexpr uint64_t kPageMask = (1ULL << 19) - 1ULL;
  static constexpr uint64_t kSlabMask = (1ULL << 10) - 1ULL;
  static constexpr uint64_t kSegMask = (1ULL << 16) - 1ULL;
  static constexpr uint64_t kMetaBit = 1ULL << 45;
  static constexpr uint64_t kValidBit = 1ULL << 63;

  static constexpr MemTransEntry Invalid() { return MemTransEntry{0}; }
  static constexpr MemTransEntry Make(bool is_meta, uint32_t seg_id,
                                      uint32_t slab_id, uint32_t page_id) {
    return MemTransEntry{
        kValidBit | (is_meta ? kMetaBit : 0ULL) |
        ((static_cast<uint64_t>(seg_id) & kSegMask) << 29) |
        ((static_cast<uint64_t>(slab_id) & kSlabMask) << 19) |
        (static_cast<uint64_t>(page_id) & kPageMask)};
  }

  constexpr bool valid() const { return (raw & kValidBit) != 0; }
  constexpr bool is_meta() const { return (raw & kMetaBit) != 0; }
  constexpr uint32_t segment_id() const {
    return static_cast<uint32_t>((raw >> 29) & kSegMask);
  }
  constexpr uint32_t slab_id() const {
    return static_cast<uint32_t>((raw >> 19) & kSlabMask);
  }
  constexpr uint32_t page_id() const {
    return static_cast<uint32_t>(raw & kPageMask);
  }
  constexpr bool operator==(const MemTransEntry &o) const {
    return raw == o.raw;
  }
  constexpr bool operator!=(const MemTransEntry &o) const {
    return raw != o.raw;
  }
};
static_assert(sizeof(MemTransEntry) == 8, "MemTransEntry must be 8 bytes");

// 16 power-of-2 MemoryClasses: 2^7 (128B) .. 2^22 (4 MiB).
static constexpr uint32_t kMinClassPower = 7;   // 128 B
static constexpr uint32_t kMaxClassPower = 22;  // 4 MiB
static constexpr uint32_t kNumMemoryClasses =
    (kMaxClassPower - kMinClassPower) + 1;      // 16 classes
static constexpr uint32_t kMinClassSize = 1u << kMinClassPower;
static constexpr uint32_t kMaxClassSize = 1u << kMaxClassPower;

inline uint32_t class_size_for_id(uint32_t class_id) {
  if (class_id >= kNumMemoryClasses) return kMaxClassSize;
  return 1u << (kMinClassPower + class_id);
}

inline uint32_t class_id_for_size(size_t bytes) {
  if (bytes <= kMinClassSize) return 0;
  if (bytes >= kMaxClassSize) return kNumMemoryClasses - 1;
  uint32_t id = 0;
  size_t cap = kMinClassSize;
  while (cap < bytes && id + 1 < kNumMemoryClasses) {
    cap <<= 1;
    ++id;
  }
  return id;
}

// SHM per-page header prefix (16 bytes) preceding every Meta/Data page.
// Stores self-identifying coordinates + page type + header checksum + seqlock
// generation for crash-safe scanning and lock-free optimistic read checks.
struct MemoryPageHdr {
  uint32_t magic_type_status;  // [31:16]=0xE1C0, [15:8]=PageType, [7:0]=class_id
  uint32_t checksum;           // ~magic_type_status ^ seg_slab_page
  uint32_t seg_slab;           // [31:16]=seg_id, [15:0]=slab_id
  uint32_t page_id;            // page index within slab
};
static_assert(sizeof(MemoryPageHdr) == 16, "MemoryPageHdr must be 16 bytes");

// SHM Value payload header (16 bytes) inside every Value/Chained data page.
// Implements doc §6.1.6 & §6.1.7:
//   - `key_position`: back-pointer to owning CacheItem (Key<->Value cross-check!)
//   - `next_position`: linked list for Chained >4 MiB large values (doc §6.1.8!)
struct ValuePayloadHdr {
  MemTransEntry key_position;   // Owning CacheItem in Meta pool
  MemTransEntry next_position;  // Next chunk for >4 MiB Chained values (or Invalid)
};
static_assert(sizeof(ValuePayloadHdr) == 16,
              "ValuePayloadHdr must be 16 bytes");

// SHM Key metadata header (`CacheItem`, 128 bytes packed + variable key_data[]),
// packed item metadata header:
//   - Meta CRC32C covers immutable fields [create_time .. scope_hash] + key_data[]
//   - Mutable hooks (`access_hook`, `evict_prev/next`, `ns_prev/next`) &
//     `access_time` sit outside Meta CRC so LRU/list moves never recompute CRC!
struct CacheItem {
  // [0..56) Mutable concurrency, view links, and sliding access timestamp:
  uint64_t seq;                // Seqlock (odd=mutating/evicting, even=published)
  uint32_t pin_count;          // In-flight zero-copy reader refcount
  uint32_t access_time;        // Last access epoch sec (2Q + sliding idle TTL)
  MemTransEntry access_hook;   // AccessView intrusive singly-linked bucket chain
  MemTransEntry evict_prev;    // EvictView / TimeEvictView intrusive prev
  MemTransEntry evict_next;    // EvictView / TimeEvictView intrusive next
  MemTransEntry ns_prev;       // NamespaceView intrusive prev
  MemTransEntry ns_next;       // NamespaceView intrusive next

  // [56..120) Immutable-while-published identity, payload link, TTL & CRC:
  MemTransEntry value_position;  // Head Value page in Data pool
  uint32_t create_time;          // Creation epoch sec
  uint32_t expire_time;          // Absolute expiry epoch sec (0 = none)
  uint32_t idle_ttl_sec;         // Sliding idle TTL sec (0 = inherit default)
  uint32_t value_crc;            // Full payload Castagnoli CRC32C
  uint16_t key_size;             // Variable key byte length in key_data[]
  uint16_t version_size;         // Variable version/ETag byte length after key
  uint16_t scope_size;           // Variable scope/namespace length after version
  uint16_t subset_id;            // Owning CacheSubset id
  uint64_t value_size;           // Total logical value size (supports >4 MiB Chained!)
  uint64_t scope_hash;           // 64-bit Namespace/Scope hash
  uint64_t file_size;            // Optional file_size metadata for filesystem blocks
  uint64_t block_index;          // Optional block_index metadata for filesystem blocks

  // [120..128) Metadata CRC32C + mutable scanner/2Q metadata:
  uint32_t meta_crc;             // CRC32C over [value_position .. block_index] + trailing bytes
  uint16_t flags;                // Mutable flags (scanner verified, chained)
  uint8_t list_kind;             // 0=none, 1=warmFIFO/LRU, 2=hotLRU, 3=nsTimeEvict
  uint8_t hit_count;             // 2Q revisit counter

  char key_data[0];              // [key_bytes][version_bytes][scope_bytes]
};
static_assert(sizeof(CacheItem) == 128, "CacheItem header must be 128 bytes");

// Per-scope/namespace quota & TTL policy.
struct NamespacePolicy {
  uint32_t ttl_sec = 0;         // Absolute TTL (0 => inherit default)
  uint32_t idle_ttl_sec = 0;    // Sliding idle TTL (0 => inherit default)
  uint64_t quota_bytes = 0;     // Per-namespace byte limit (0 => inherit default)
  bool use_time_evict = false;  // Separate TimeEvictView FIFO for fixed-TTL ns
};

// Post-restart async PageScanner progress.
struct ScanProgress {
  uint64_t total_meta_pages = 0;
  uint64_t scanned_meta_pages = 0;
  uint64_t total_data_pages = 0;
  uint64_t scanned_data_pages = 0;
  uint64_t corrupt_reclaimed = 0;
  uint64_t orphan_reclaimed = 0;
  uint64_t expired_reclaimed = 0;
  uint64_t stale_prealloc_reclaimed = 0;
  bool completed = true;
};

struct PutOptions {
  uint32_t ttl_sec = 0;       // 0 = inherit scope/instance default
  uint32_t idle_ttl_sec = 0;  // 0 = inherit scope/instance default
  uint64_t file_size = 0;
  uint64_t block_index = 0;
};

struct EvictedItem {
  std::string scope;
  std::string key;
  std::string version;
  uint64_t file_size = 0;
  uint64_t block_index = 0;
  std::string payload;
};
using EvictCallback = std::function<void(const EvictedItem &)>;

struct InstanceOptions {
  BackendKind backend = BackendKind::kPosixShm;
  std::string work_dir = "/dev/shm/ossfs2_shm";
  std::string instance_name = "default";
  uint64_t data_bytes = 256ULL * 1024 * 1024;       // Total data pool capacity
  uint64_t meta_bytes = 0;                          // 0 = auto (max(16 MiB, data/16))
  uint64_t data_segment_bytes = 64ULL * 1024 * 1024;
  uint64_t data_slab_bytes = 4ULL * 1024 * 1024;    // Clamped to <= data_segment_bytes
  uint64_t meta_segment_bytes = 16ULL * 1024 * 1024;
  uint64_t meta_slab_bytes = 1ULL * 1024 * 1024;    // Clamped to <= meta_segment_bytes
  uint32_t subset_count = 8;                        // CacheSubset shard count
  uint32_t buckets_per_subset = 0;                  // 0 = auto
  EvictPolicy evict_policy = EvictPolicy::k2Q;      // kLRU / kFIFO / k2Q
  bool thick_provision = false;                     // Pre-create all segments at init
  bool reattach_if_exists = true;                   // Warm restart persistence
  bool read_only_attach = false;                    // Cross-process lock-free PROT_READ ShortCircuit
  uint64_t reattach_wait_timeout_ms = 0;            // UpgradeManager flock wait timeout
  bool enable_crc32c = true;                        // E2E Meta + Value CRC32C
  bool enable_hugepages = false;                    // MAP_HUGETLB with fallback
  bool enable_mlock = false;                        // Opt-in mlock
  bool async_mlock = true;                          // Chunked background mlock
  uint64_t mlock_chunk_bytes = 64ULL * 1024 * 1024;
  bool async_page_scanner = true;                   // Fast attach + async PageScanner
  size_t page_scanner_batch_pages = 1000;
  uint32_t page_scanner_interval_ms = 10;
  bool enable_rebalance = true;                     // Online DemandFirst slab rebalance
  uint32_t rebalance_interval_ms = 3000;
  uint32_t default_ttl_sec = 0;                     // Absolute TTL (0 = off)
  uint32_t default_idle_ttl_sec = 0;                // Sliding idle TTL (0 = off)
  uint32_t ttl_reap_interval_ms = 500;              // Background TTLReaper interval
  size_t ttl_reap_max_keys = 256;                   // Max keys reaped per slice
  uint64_t ttl_reap_max_exec_us = 2000;             // Max CPU us per slice
  uint64_t default_namespace_quota_bytes = 0;       // Per-scope byte limit (0 = off)
  uint64_t min_free_shm_bytes = 32ULL * 1024 * 1024;
  bool enable_cgroup_auto_shrink = false;           // Auto-shrink SHM under cgroup pressure
  uint32_t cgroup_high_watermark_pct = 85;          // Trigger shrink when usage >= pct% of limit
  uint64_t cgroup_min_data_bytes = 0;               // Floor bytes (0 = 1 data segment)
  uint32_t cgroup_check_interval_ms = 2000;         // Background cgroup poll interval
  uint32_t prealloc_timeout_sec = 60;
  uint32_t hot_promote_window_sec = 30;
  double hot_ratio = 0.25;
  bool unlink_on_destroy = false;
};

// Reentrant LIFO SHM Undo Journal (WAL)
// and doc §6.1.3 / §11.1.
class UndoJournal {
 public:
  struct Header {
    uint64_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t length;   // Committed active byte length (0 = clean)
    uint32_t tx_seq;
    uint32_t crc32c;
    uint32_t reserved[9];
  };
  static_assert(sizeof(Header) == 64, "UndoJournal::Header must be 64 bytes");

  struct RecordHeader {
    uint32_t region_id;
    uint32_t data_len;
    uint64_t byte_offset;
    uint32_t crc32c;
    uint32_t reserved;
  };
  static_assert(sizeof(RecordHeader) == 24,
                "UndoJournal::RecordHeader must be 24 bytes");

  UndoJournal() = default;
  void bind(void *buf, size_t size, bool init_fresh);

  bool valid() const { return hdr_ != nullptr; }
  bool has_uncommitted() const;
  uint32_t active_length() const;

  void begin_tx();
  bool log_before_write(uint32_t region_id, uint64_t byte_offset,
                        const void *old_data, uint32_t len);
  void commit_tx();

  // Replays all uncommitted undo records LIFO (idempotent / reentrant).
  // `resolver(region_id, byte_offset, len)` returns writable target pointer.
  using RegionResolver =
      std::function<void *(uint32_t region_id, uint64_t byte_offset, uint32_t len)>;
  size_t replay(const RegionResolver &resolver);

 private:
  static uint32_t compute_header_crc(const Header &h);

  Header *hdr_ = nullptr;
  uint8_t *body_ = nullptr;
  uint32_t body_cap_ = 0;
};

// Forward declarations.
class CacheInstance;

// Zero-copy read pin guard.
// Supports both contiguous single-page values (zero-copy direct pointer!) and
// >4 MiB Chained values (assembled buffer fallback when chained).
class PinGuard {
 public:
  PinGuard() = default;
  ~PinGuard();
  PinGuard(const PinGuard &) = delete;
  PinGuard &operator=(const PinGuard &) = delete;
  PinGuard(PinGuard &&o) noexcept;
  PinGuard &operator=(PinGuard &&o) noexcept;

  bool valid() const { return data_ != nullptr && size_ > 0; }
  const void *data() const { return data_; }
  size_t size() const { return size_; }
  uint32_t crc32c() const { return crc32c_; }
  void release();

 private:
  friend class CacheInstance;
  CacheInstance *owner_ = nullptr;
  uint32_t subset_id_ = 0;
  MemTransEntry item_entry_ = MemTransEntry::Invalid();
  const void *data_ = nullptr;
  size_t size_ = 0;
  uint32_t crc32c_ = 0;
  std::string owned_chained_buf_;
};

// 2-phase PreAllocate -> direct SHM write -> Commit guard
// (PreAllocate / PreAllocateDeleter / CommitAllocate).
class PreAllocHandle {
 public:
  PreAllocHandle() = default;
  ~PreAllocHandle();
  PreAllocHandle(const PreAllocHandle &) = delete;
  PreAllocHandle &operator=(const PreAllocHandle &) = delete;
  PreAllocHandle(PreAllocHandle &&o) noexcept;
  PreAllocHandle &operator=(PreAllocHandle &&o) noexcept;

  bool valid() const { return owner_ != nullptr && data_ != nullptr; }
  void *data() const { return data_; }
  size_t capacity() const { return capacity_; }

  int commit(std::string_view scope, std::string_view key,
             std::string_view version, size_t valid_bytes,
             const PutOptions &opts = {});
  void abort();

 private:
  friend class CacheInstance;
  CacheInstance *owner_ = nullptr;
  uint32_t subset_id_ = 0;
  uint32_t class_id_ = 0;
  MemTransEntry value_entry_ = MemTransEntry::Invalid();
  void *data_ = nullptr;
  size_t capacity_ = 0;
};

// Top-level SHM CacheInstance managing Global MemoryAllocator, per-shard
// CacheSubsets (AccessView, EvictView, NamespaceView, UndoJournal, TTLReaper),
// dynamic Expand/Shrink, DemandFirst Rebalancer, PageScanner, and Ops JSON.
class CacheInstance {
 public:
  struct Stats {
    bool initialized = false;
    bool reattached = false;
    uint64_t upgrade_generation = 0;
    uint64_t data_capacity_bytes = 0;
    uint64_t data_used_bytes = 0;
    uint64_t meta_capacity_bytes = 0;
    uint64_t meta_used_bytes = 0;
    uint64_t item_count = 0;
    uint32_t data_segments = 0;
    uint32_t meta_segments = 0;
    uint32_t total_slabs = 0;
    uint32_t free_slabs = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t puts = 0;
    uint64_t evictions = 0;
    uint64_t ttl_evictions = 0;
    uint64_t quota_evictions = 0;
    uint64_t rebalances = 0;
    uint64_t cgroup_auto_shrinks = 0;
    uint64_t wal_replayed_records = 0;
    uint64_t crc_errors = 0;
    uint64_t errors = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    uint64_t mlocked_bytes = 0;
  };

  explicit CacheInstance(InstanceOptions opts);
  ~CacheInstance();

  CacheInstance(const CacheInstance &) = delete;
  CacheInstance &operator=(const CacheInstance &) = delete;

  int init();
  void finalize(bool keep_shm_files = true);

  bool initialized() const {
    return initialized_.load(std::memory_order_acquire);
  }
  bool is_read_only() const { return read_only_; }
  bool reattached() const { return reattached_; }
  uint64_t upgrade_generation() const { return upgrade_generation_; }
  uint64_t wal_replayed_records() const { return wal_replayed_records_; }
  uint64_t recovered_items() const { return recovered_items_; }
  const std::string &instance_dir() const { return instance_dir_; }
  const InstanceOptions &options() const { return opts_; }

  // Core SHM KV / File-Block Operations:
  // Supports arbitrary variable-length values from 1B .. 4 MiB (single page)
  // AND >4 MiB (Chained multi-page values)!
  int put(std::string_view scope, std::string_view key,
          std::string_view version, const void *data, size_t len,
          const PutOptions &opts = {});

  // Reads [offset, offset + len) of the value stored under (scope, key, version).
  // Returns bytes read (>= 0) or -ENOENT on miss/expiry/CRC error.
  ssize_t get(std::string_view scope, std::string_view key,
              std::string_view version, uint64_t offset, void *dst, size_t len);

  bool contains(std::string_view scope, std::string_view key,
                std::string_view version) const;

  int remove(std::string_view scope, std::string_view key,
             std::string_view version = {});

  // Invalidates all entries whose (scope, key_prefix) matches (used by
  // filesystem file invalidation across all block indices).
  size_t remove_prefix(std::string_view scope, std::string_view key_prefix,
                       std::string_view version = {});

  void clear();

  // 2-Phase Zero-Copy Write (`PreAllocate` + `CommitAllocate`) and Zero-Copy
  // Read Pin (`GetHold`):
  int preallocate(std::string_view scope, std::string_view key,
                  size_t max_value_bytes, PreAllocHandle *out);
  int pin(std::string_view scope, std::string_view key,
          std::string_view version, PinGuard *out);

  // Resolves the backing Data Segment mmap region [base, base + size) containing
  // `ptr` (e.g. from a pinned single-page block) so RDMA servers can lazily
  // register the SHM Data Segment as an `ibv_reg_mr()` for true zero-copy
  // one-sided `IBV_WR_RDMA_READ`.
  bool find_data_segment_region(const void *ptr, void **base_out,
                                size_t *size_out) const;

  // Per-Key & Per-Namespace TTL API (doc §6.3 `SetTTL`/`GetTTL`):
  int set_ttl(std::string_view scope, std::string_view key,
              std::string_view version, uint32_t ttl_sec);
  int get_ttl(std::string_view scope, std::string_view key,
              std::string_view version, int64_t *remaining_sec_out) const;
  void set_namespace_policy(std::string_view scope,
                            const NamespacePolicy &policy);
  uint64_t namespace_used_bytes(std::string_view scope) const;

  // Time-budgeted TTL Reaper (`TTLReaper::DeleteExpired(max_keys, max_exec_us)`):
  size_t reap_expired(size_t max_keys = 0, uint64_t max_exec_us = 0,
                      uint32_t now_sec = 0);

  // Background / on-demand PageScanner (Key<->Value cross-check, orphan/corrupt
  // reclamation, async TTLReaper reconstruction):
  size_t run_page_scan_step(size_t max_pages = 0, uint32_t now_sec = 0);
  ScanProgress scan_progress() const;

  // Dynamic Capacity Expand & Shrink (doc §6.1.9) and DemandFirst Slab
  // Class Rebalancer (`MemoryClassRebalancer`):
  int expand_capacity(uint64_t new_data_bytes);
  int shrink_capacity(uint64_t target_data_bytes,
                      uint64_t *reclaimed_bytes_out = nullptr);
  size_t run_class_rebalance();

  // /dev/shm, /proc/meminfo & cgroup pressure trim/auto-shrink + leaked prealloc sweep:
  size_t check_memory_pressure(uint64_t override_min_free_bytes = 0);
  size_t check_cgroup_memory_pressure(uint64_t override_used_bytes = 0,
                                      uint64_t override_limit_bytes = 0);
  size_t sweep_stale_preallocations(uint32_t now_sec = 0);

  using ReadonlyTouchCallback =
      std::function<void(std::string_view scope, std::string_view key)>;

  void set_evict_callback(EvictCallback cb) {
    std::lock_guard<std::mutex> lk(cb_mu_);
    evict_cb_ = std::move(cb);
  }

  // Registers a throttled async touch hook invoked on read-only short-circuit
  // hits (`get_lockfree_seqlock`) so the owner daemon can call `touch_key()`
  // to keep hot read-only blocks alive in LRU/2Q EvictView.
  void set_readonly_touch_callback(ReadonlyTouchCallback cb,
                                   uint32_t throttle_ms = 1000) {
    std::lock_guard<std::mutex> lk(cb_mu_);
    ro_touch_cb_ = std::move(cb);
    ro_touch_throttle_ms_.store(throttle_ms, std::memory_order_release);
    ro_touch_active_.store(static_cast<bool>(ro_touch_cb_),
                           std::memory_order_release);
  }

  // Writer-side zero-copy LRU/2Q promotion + access_time refresh without
  // reading or copying value payload. Returns true if key existed and touched.
  bool touch_key(std::string_view scope, std::string_view key,
                 std::string_view version = {});

  uint64_t readonly_touch_emitted() const {
    return ro_touch_emitted_.load(std::memory_order_relaxed);
  }

  // Test helpers (clock override, silent payload corruption, WAL crash sim):
  void set_clock_for_test(std::function<uint32_t()> fn) {
    std::lock_guard<std::mutex> lk(clock_mu_);
    test_clock_fn_ = std::move(fn);
  }
  bool corrupt_value_byte_for_test(std::string_view scope, std::string_view key,
                                   std::string_view version, size_t byte_off);
  // Simulates a crash right after mutating a subset's AccessView bucket head
  // while leaving the pre-image in UndoJournal uncommitted, verifying WAL
  // replay restores exact pre-crash bucket state on restart!
  bool simulate_uncommitted_wal_crash_for_test(std::string_view scope,
                                               std::string_view key);

  // SHM Ops Introspection JSON (`/cache/status`, `/cache/allocator`,
  // `/cache/subsets`) + offline read-only SHM directory inspector:
  Stats stats() const;
  std::string status_json() const;
  std::string allocator_json() const;
  std::string subsets_json() const;
  static int inspect_offline_json(const std::string &instance_dir,
                                  std::string *json_out,
                                  std::string *error_out = nullptr);

 private:
  friend class PinGuard;
  friend class PreAllocHandle;

  struct Superblock;
  struct SegmentHdr;
  struct SlabHdr;
  struct SubsetControlHdr;
  struct MappedFile;
  struct SegmentObj;
  struct SlabObj;
  struct MemoryClassPool;
  struct Subset;

  static constexpr uint64_t kSuperMagic = 0x314D48533253534FULL;  // "OSS2SHM1"
  static constexpr uint32_t kFormatVersion = 1;
  static constexpr uint32_t kSegDataMagic = 0x41544144u;          // "DATA"
  static constexpr uint32_t kSegMetaMagic = 0x4154454Du;          // "META"
  static constexpr uint32_t kSlabMagic = 0x534C4142u;             // "SLAB"
  static constexpr uint32_t kSubsetMagic = 0x53554253u;           // "SUBS"
  static constexpr uint16_t kPageMagicHi = 0xE1C0u;

  static constexpr uint32_t kItemFlagVerified = 1u << 0;
  static constexpr uint32_t kItemFlagChained = 1u << 1;
  static constexpr uint32_t kItemFlagPendingDelete = 1u << 2;

  static constexpr uint8_t kListNone = 0;
  static constexpr uint8_t kListWarm = 1;
  static constexpr uint8_t kListHot = 2;
  static constexpr uint8_t kListNsTime = 3;

  // WAL region IDs for subset UndoJournal:
  static constexpr uint32_t kWalRegionSubsetCtl = 1;
  static constexpr uint32_t kWalRegionAccessBuckets = 2;
  static constexpr uint32_t kWalRegionMetaSegBase = 0x10000u;  // + seg_id
  static constexpr uint32_t kWalRegionDataSegBase = 0x20000u;  // + seg_id

  uint32_t current_sec() const;
  static uint64_t hash_scope(std::string_view scope);
  static uint64_t hash_key(std::string_view scope, std::string_view key);
  uint32_t subset_for_key(std::string_view scope, std::string_view key) const;
  uint32_t bucket_for_key(uint64_t key_hash) const;
  NamespacePolicy effective_ns_policy(uint64_t scope_hash,
                                      const PutOptions *opts) const;
  bool is_item_expired(const CacheItem *item, uint32_t now_sec) const;

  int map_file(const std::string &path, size_t size, bool create_new,
               MappedFile *out, bool read_only = false);
  int init_readonly();
  SegmentObj *get_readonly_segment(bool is_meta, uint32_t seg_id) const;
  const uint8_t *resolve_readonly_page(MemTransEntry e,
                                       uint32_t *class_size_out) const;
  ssize_t get_lockfree_seqlock(std::string_view scope, std::string_view key,
                               std::string_view version, uint64_t offset,
                               void *dst, size_t len);
  bool contains_lockfree_seqlock(std::string_view scope, std::string_view key,
                                 std::string_view version) const;
  bool read_value_chain_readonly(const CacheItem &it, uint64_t offset,
                                 void *dst, size_t len, bool verify_crc) const;
  static uint32_t compute_item_crc_parts(const CacheItem &hdr,
                                         const void *tail, size_t tail_len);
  void unmap_file(MappedFile *mf, bool unlink_file);
  int create_or_attach_segments(bool is_meta, uint32_t count, bool reattach);
  int allocate_new_segment_locked(bool is_meta, uint32_t *seg_id_out);
  void try_reclaim_empty_segments_locked(bool is_meta, uint64_t target_cap,
                                         uint64_t *reclaimed_bytes);

  // PageTable O(1) resolution:
  MemoryPageHdr *resolve_page(MemTransEntry e) const;
  CacheItem *resolve_item(MemTransEntry e) const;
  ValuePayloadHdr *resolve_value_hdr(MemTransEntry e) const;
  char *resolve_value_data(MemTransEntry e) const;
  SlabObj *resolve_slab(MemTransEntry e) const;

  // Global MemoryAllocator slab alloc/free (under alloc_mu_):
  SlabObj *alloc_slab_from_global(bool is_meta, uint32_t subset_id,
                                  uint32_t class_id);
  void free_slab_to_global(SlabObj *slab);

  // Subset slab/page allocation & eviction (under subset->mu):
  MemTransEntry alloc_page_in_subset_locked(Subset *ss, bool is_meta,
                                            uint32_t class_id,
                                            uint64_t prefer_scope_hash,
                                            EvictedItem *evicted_out);
  void free_page_in_subset_locked(Subset *ss, MemTransEntry entry);
  void free_value_chain_locked(Subset *ss, MemTransEntry head_entry);
  void lazy_scan_slab_bitmap(SlabObj *slab);

  // Subset AccessView / EvictView / TTLReaper helpers (under subset->mu):
  void access_view_insert_locked(Subset *ss, uint32_t bucket,
                                 MemTransEntry entry);
  void access_view_remove_locked(Subset *ss, uint32_t bucket,
                                 MemTransEntry entry);
  MemTransEntry access_view_find_locked(Subset *ss, uint32_t bucket,
                                        std::string_view scope,
                                        std::string_view key,
                                        std::string_view version) const;
  void evict_view_push_tail_locked(Subset *ss, MemTransEntry entry,
                                   uint8_t list_kind);
  void evict_view_remove_locked(Subset *ss, MemTransEntry entry);
  void ttl_index_add_locked(Subset *ss, MemTransEntry entry,
                            uint32_t expire_ts);
  void ttl_index_remove_locked(Subset *ss, MemTransEntry entry);

  bool evict_one_in_subset_locked(Subset *ss, bool is_meta_pressure,
                                  uint32_t target_class_id,
                                  uint64_t prefer_scope_hash,
                                  EvictedItem *evicted_out);
  void remove_item_locked(Subset *ss, MemTransEntry item_entry,
                          EvictedItem *evicted_out, bool is_ttl_expire);
  void enforce_namespace_quota(uint64_t scope_hash, uint64_t incoming_bytes,
                               uint64_t quota_bytes);
  void add_ns_usage(uint64_t scope_hash, int64_t delta_bytes);

  int commit_preallocated(uint32_t subset_id, uint32_t class_id,
                          MemTransEntry value_entry, std::string_view scope,
                          std::string_view key, std::string_view version,
                          size_t valid_bytes, const PutOptions &opts);
  void abort_preallocated(uint32_t subset_id, MemTransEntry value_entry);
  void release_pin(uint32_t subset_id, MemTransEntry item_entry);

  int replay_all_wals_and_reconstruct();
  void start_bg_worker_if_needed();
  void stop_bg_worker();
  void bg_worker_loop();
  void run_async_mlock();

  static uint32_t compute_super_crc(const Superblock &sb);
  static uint32_t compute_item_crc(const CacheItem *item);
  static uint32_t compute_page_hdr_checksum(const MemoryPageHdr &h);
  static bool verify_page_hdr(const MemoryPageHdr &h, uint32_t seg_id,
                              uint32_t slab_id, uint32_t page_id);
  static std::string_view item_key(const CacheItem *it);
  static std::string_view item_version(const CacheItem *it);
  static std::string_view item_scope(const CacheItem *it);
  static bool read_value_chain(const CacheInstance *self, const CacheItem *it,
                               uint64_t offset, void *dst, size_t len,
                               bool verify_crc);

  InstanceOptions opts_;
  std::string instance_dir_;
  int owner_lock_fd_ = -1;
  bool read_only_ = false;
  bool reattached_ = false;
  uint64_t upgrade_generation_ = 1;
  uint64_t wal_replayed_records_ = 0;
  uint64_t recovered_items_ = 0;

  uint64_t data_seg_bytes_ = 0;
  uint64_t data_slab_bytes_ = 0;
  uint32_t data_slabs_per_seg_ = 0;
  uint64_t meta_seg_bytes_ = 0;
  uint64_t meta_slab_bytes_ = 0;
  uint32_t meta_slabs_per_seg_ = 0;
  uint32_t subset_count_ = 0;
  uint32_t buckets_per_subset_ = 0;
  std::atomic<uint64_t> data_cap_bytes_{0};
  std::atomic<uint64_t> meta_cap_bytes_{0};

  std::unique_ptr<MappedFile> config_file_;
  Superblock *superblock_ = nullptr;

  // Global MemoryAllocator state (segment pools + slab assignment):
  mutable std::mutex alloc_mu_;
  mutable std::vector<std::unique_ptr<SegmentObj>> data_segments_;
  mutable std::vector<std::unique_ptr<SegmentObj>> meta_segments_;
  static constexpr size_t kFastSegTableSize = 1024;
  mutable std::array<std::atomic<SegmentObj *>, kFastSegTableSize>
      ro_data_segs_{};
  mutable std::array<std::atomic<SegmentObj *>, kFastSegTableSize>
      ro_meta_segs_{};
  // Fast PageTable for lock-free O(1) MemTransEntry -> SlabObj* lookup
  // (appended monotonically under alloc_mu_, stable pointers via unique_ptr):
  mutable std::vector<std::vector<SlabObj *>> data_page_table_;
  mutable std::vector<std::vector<SlabObj *>> meta_page_table_;

  // Per-shard CacheSubsets:
  std::vector<std::unique_ptr<Subset>> subsets_;
  std::atomic<uint32_t> reap_subset_cursor_{0};

  // Per-Namespace policies & usage accounting:
  mutable std::mutex ns_mu_;
  std::unordered_map<uint64_t, NamespacePolicy> ns_policies_;
  std::unordered_map<uint64_t, uint64_t> ns_usage_;
  std::atomic<bool> has_any_ns_ttl_{false};

  // Background PageScanner, TTLReaper, Rebalancer & AsyncMemoryRegister:
  mutable std::mutex scan_mu_;
  uint64_t scan_meta_seg_ = 0;
  uint64_t scan_meta_slab_ = 0;
  uint64_t scan_meta_page_ = 0;
  uint64_t scan_scanned_meta_ = 0;
  uint64_t scan_total_meta_ = 0;
  uint64_t scan_scanned_data_ = 0;
  uint64_t scan_total_data_ = 0;
  uint64_t scan_corrupt_ = 0;
  uint64_t scan_orphan_ = 0;
  uint64_t scan_expired_ = 0;
  uint64_t scan_stale_prealloc_ = 0;
  bool scan_completed_ = true;
  // Referenced Value pages collected while scanning Meta pages (doc §6.1.7):
  std::unordered_set<uint64_t> scanner_referenced_values_;

  std::mutex bg_mu_;
  std::condition_variable bg_cv_;
  bool bg_stopping_ = false;
  bool bg_started_ = false;
  std::thread bg_thread_;

  mutable std::mutex cb_mu_;
  EvictCallback evict_cb_;
  ReadonlyTouchCallback ro_touch_cb_;
  std::atomic<bool> ro_touch_active_{false};
  std::atomic<uint32_t> ro_touch_throttle_ms_{1000};
  std::array<std::atomic<uint64_t>, 256> ro_touch_last_ms_{};
  std::atomic<uint64_t> ro_touch_emitted_{0};

  mutable std::mutex clock_mu_;
  std::function<uint32_t()> test_clock_fn_;

  std::atomic<bool> initialized_{false};
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> puts_{0};
  std::atomic<uint64_t> evictions_{0};
  std::atomic<uint64_t> ttl_evictions_{0};
  std::atomic<uint64_t> quota_evictions_{0};
  std::atomic<uint64_t> rebalances_{0};
  std::atomic<uint64_t> cgroup_auto_shrinks_{0};
  std::atomic<uint64_t> crc_errors_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> bytes_written_{0};
  std::atomic<uint64_t> mlocked_bytes_{0};
};

}  // namespace shm_engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

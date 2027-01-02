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

#include "shm_cache_engine.h"

#include "storage/spdk_io_engine.h"

#include <city.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <system_error>

#include "common/cgroup_mem.h"
#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace shm_engine {

namespace {

constexpr uint64_t kWalMagic = 0x4C414E4A2D4D4853ULL;  // "SHM-JNAL"
constexpr uint32_t kWalVersion = 1;
constexpr size_t kSuperblockFileSize = 4096;
constexpr size_t kSubsetWalBytes = 64 * 1024;
constexpr size_t kLazyScanStep = 4096;

uint32_t sys_epoch_sec() {
  struct timespec ts {};
  clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<uint32_t>(ts.tv_sec);
}

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

int64_t boot_epoch_sec() {
  struct timespec rt {};
  struct timespec mono {};
  clock_gettime(CLOCK_REALTIME, &rt);
  clock_gettime(CLOCK_MONOTONIC, &mono);
  return static_cast<int64_t>(rt.tv_sec) - static_cast<int64_t>(mono.tv_sec);
}

uint64_t align_up(uint64_t v, uint64_t a) {
  return (v + a - 1) & ~(a - 1);
}

uint64_t round_up_pow2(uint64_t v) {
  if (v <= 1) return 1;
  --v;
  v |= v >> 1;
  v |= v >> 2;
  v |= v >> 4;
  v |= v >> 8;
  v |= v >> 16;
  v |= v >> 32;
  return v + 1;
}

uint64_t read_mem_available_bytes() {
  std::ifstream in("/proc/meminfo");
  if (!in.is_open()) return std::numeric_limits<uint64_t>::max();
  std::string key;
  uint64_t kb = 0;
  std::string unit;
  while (in >> key >> kb >> unit) {
    if (key == "MemAvailable:") return kb * 1024ULL;
  }
  return std::numeric_limits<uint64_t>::max();
}

inline uint64_t shm_load_u64(const uint64_t *p) {
  return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
inline void shm_store_u64(uint64_t *p, uint64_t v) {
  __atomic_store_n(p, v, __ATOMIC_RELEASE);
}
inline uint32_t shm_load_u32(const uint32_t *p) {
  return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
inline void shm_store_u32(uint32_t *p, uint32_t v) {
  __atomic_store_n(p, v, __ATOMIC_RELEASE);
}
inline uint32_t shm_fetch_add_u32(uint32_t *p, uint32_t d) {
  return __atomic_fetch_add(p, d, __ATOMIC_ACQ_REL);
}
inline uint32_t shm_fetch_sub_u32(uint32_t *p, uint32_t d) {
  return __atomic_fetch_sub(p, d, __ATOMIC_ACQ_REL);
}

inline uint32_t pack_page_magic(PageType pt, uint32_t class_id) {
  return (static_cast<uint32_t>(0xE1C0u) << 16) |
         ((static_cast<uint32_t>(pt) & 0xFFu) << 8) | (class_id & 0xFFu);
}

inline PageType unpack_page_type(uint32_t magic_type_status) {
  return static_cast<PageType>((magic_type_status >> 8) & 0xFFu);
}

inline uint32_t pack_seg_slab(uint32_t seg_id, uint32_t slab_id) {
  return ((seg_id & 0xFFFFu) << 16) | (slab_id & 0xFFFFu);
}

}  // namespace

// ==================== UndoJournal (Reentrant LIFO SHM WAL) ==================

uint32_t UndoJournal::compute_header_crc(const Header &h) {
  // Hash only immutable header metadata (`magic`, `version`, `capacity`);
  // dynamic atomic fields (`length`, `tx_seq`) mutate on every tx and every
  // WAL record carries its own payload CRC32C.
  return tiered_crc32c(&h, offsetof(Header, length));
}

void UndoJournal::bind(void *buf, size_t size, bool init_fresh) {
  if (!buf || size < sizeof(Header) + 256) {
    hdr_ = nullptr;
    body_ = nullptr;
    body_cap_ = 0;
    return;
  }
  hdr_ = static_cast<Header *>(buf);
  body_ = static_cast<uint8_t *>(buf) + sizeof(Header);
  body_cap_ = static_cast<uint32_t>(size - sizeof(Header));
  if (init_fresh || hdr_->magic != kWalMagic || hdr_->version != kWalVersion ||
      hdr_->crc32c != compute_header_crc(*hdr_)) {
    std::memset(hdr_, 0, sizeof(Header));
    hdr_->magic = kWalMagic;
    hdr_->version = kWalVersion;
    hdr_->capacity = body_cap_;
    hdr_->length = 0;
    hdr_->tx_seq = 0;
    hdr_->crc32c = compute_header_crc(*hdr_);
  }
}

bool UndoJournal::has_uncommitted() const {
  return hdr_ != nullptr && shm_load_u32(&hdr_->length) > 0;
}

uint32_t UndoJournal::active_length() const {
  return hdr_ != nullptr ? shm_load_u32(&hdr_->length) : 0;
}

void UndoJournal::begin_tx() {
  if (!hdr_) return;
  shm_store_u32(&hdr_->length, 0);
  hdr_->tx_seq += 1;
}

bool UndoJournal::log_before_write(uint32_t region_id, uint64_t byte_offset,
                                   const void *old_data, uint32_t len) {
  if (!hdr_ || !old_data || len == 0) return false;
  const uint32_t start = shm_load_u32(&hdr_->length);
  const uint32_t rec_total =
      static_cast<uint32_t>(sizeof(RecordHeader)) + len + sizeof(uint32_t);
  if (start + rec_total > body_cap_) return false;

  RecordHeader rh{};
  rh.region_id = region_id;
  rh.data_len = len;
  rh.byte_offset = byte_offset;
  rh.crc32c = tiered_crc32c(old_data, len);
  rh.reserved = 0;

  uint8_t *p = body_ + start;
  std::memcpy(p, &rh, sizeof(rh));
  std::memcpy(p + sizeof(rh), old_data, len);
  std::memcpy(p + sizeof(rh) + len, &start, sizeof(start));

  // Release-store new committed undo length so crash after this point replays
  // this before-image cleanly (doc §6.1.3 & §11.1).
  shm_store_u32(&hdr_->length, start + rec_total);
  return true;
}

void UndoJournal::commit_tx() {
  if (!hdr_) return;
  shm_store_u32(&hdr_->length, 0);
}

size_t UndoJournal::replay(const RegionResolver &resolver) {
  if (!hdr_ || !resolver) return 0;
  uint32_t end = shm_load_u32(&hdr_->length);
  if (end == 0 || end > body_cap_) {
    shm_store_u32(&hdr_->length, 0);
    return 0;
  }

  size_t replayed = 0;
  uint32_t cursor = end;
  while (cursor >= sizeof(RecordHeader) + sizeof(uint32_t)) {
    uint32_t rec_start = 0;
    std::memcpy(&rec_start, body_ + cursor - sizeof(uint32_t),
                sizeof(uint32_t));
    if (rec_start >= cursor ||
        cursor - rec_start < sizeof(RecordHeader) + sizeof(uint32_t)) {
      break;
    }
    RecordHeader rh{};
    std::memcpy(&rh, body_ + rec_start, sizeof(rh));
    const uint32_t expected_total =
        static_cast<uint32_t>(sizeof(RecordHeader)) + rh.data_len +
        sizeof(uint32_t);
    if (rec_start + expected_total != cursor) {
      break;
    }
    const uint8_t *old_bytes = body_ + rec_start + sizeof(RecordHeader);
    if (tiered_crc32c(old_bytes, rh.data_len) == rh.crc32c) {
      void *dst = resolver(rh.region_id, rh.byte_offset, rh.data_len);
      if (dst != nullptr) {
        std::memcpy(dst, old_bytes, rh.data_len);
        ++replayed;
      }
    }
    cursor = rec_start;
    // Update committed WAL length progressively so replay itself is crash-safe
    // and reentrant (doc §11.1 "WAL Replay")!
    shm_store_u32(&hdr_->length, cursor);
  }
  shm_store_u32(&hdr_->length, 0);
  return replayed;
}

// ==================== Internal SHM Struct Definitions =======================

// 4 KiB CacheConfig superblock (doc §6.1.6 `cache_instance_config`).
struct alignas(64) CacheInstance::Superblock {
  uint64_t magic = 0;
  uint32_t version = 0;
  uint32_t flags = 0;
  uint32_t data_segment_count = 0;
  uint32_t meta_segment_count = 0;
  uint32_t subset_count = 0;
  uint32_t buckets_per_subset = 0;
  uint64_t data_cap_bytes = 0;
  uint64_t meta_cap_bytes = 0;
  uint64_t data_segment_bytes = 0;
  uint64_t data_slab_bytes = 0;
  uint64_t meta_segment_bytes = 0;
  uint64_t meta_slab_bytes = 0;
  uint32_t evict_policy = 0;
  uint32_t clean_shutdown = 0;
  uint64_t created_at_sec = 0;
  int64_t boot_epoch = 0;
  uint64_t upgrade_generation = 0;
  uint32_t crc32c = 0;
  uint32_t reserved = 0;
};

// 256-byte MemorySegmentHdr.
struct alignas(64) CacheInstance::SegmentHdr {
  uint32_t magic;
  uint32_t version;
  uint32_t segment_id;
  uint32_t is_meta;
  uint64_t segment_file_size;
  uint64_t slab_stride;
  uint32_t slab_count;
  uint32_t crc32c;
  uint64_t slab_bitmap[16];  // Up to 1,024 slabs per segment!
  uint8_t pad[88];
};

// 64-byte MemorySlabHdr preceding inline page bitmap + pages (doc §6.1.6).
struct alignas(64) CacheInstance::SlabHdr {
  uint32_t magic;
  uint32_t slab_id;
  uint32_t segment_id;
  uint32_t assigned;     // 0 = UnAssign, 1 = Assigned
  uint32_t subset_id;
  uint32_t class_id;
  uint32_t class_size;
  uint32_t page_stride;
  uint32_t page_count;
  uint32_t bitmap_words;
  uint32_t data_offset;  // Offset from SlabHdr start to page 0
  uint32_t is_meta;
  uint64_t load_time;
  uint32_t crc32c;
  uint32_t reserved;
};

// Per-subset SHM control header packing CacheSubsetConfig + EvictView headers
// (LRU/FIFO/2Q) cleanly in one contiguous tmpfs file (doc §6.1.6).
struct alignas(64) CacheInstance::SubsetControlHdr {
  uint32_t magic;
  uint32_t version;
  uint32_t subset_id;
  uint32_t evict_policy;
  uint32_t bucket_num;
  uint32_t hot_limit_items;
  uint64_t item_count;
  uint64_t data_used_bytes;
  uint64_t meta_used_bytes;
  // SpaceEvictView anchors (warmFIFO / LRU / FIFO):
  MemTransEntry warm_head;
  MemTransEntry warm_tail;
  uint64_t warm_count;
  // 2Q hotLRU anchors:
  MemTransEntry hot_head;
  MemTransEntry hot_tail;
  uint64_t hot_count;
  // Optional TimeEvictView anchor for fixed-TTL namespaces:
  MemTransEntry time_head;
  MemTransEntry time_tail;
  uint64_t time_count;
  uint32_t crc32c;
  uint32_t reserved;
};

struct CacheInstance::MappedFile {
  int fd = -1;
  void *addr = nullptr;
  size_t size = 0;
  std::string path;
};

struct CacheInstance::SlabObj {
  uint32_t segment_id = 0;
  uint32_t slab_id = 0;
  bool is_meta = false;
  uint8_t *base = nullptr;
  SlabHdr *hdr = nullptr;
  uint64_t *bitmap = nullptr;
  uint8_t *pages_base = nullptr;

  // Volatile free-page state + Lazy bitmap reload state:
  uint32_t free_pages = 0;
  uint32_t allocated_pages = 0;
  uint32_t bitmap_scan_idx = 0;
  bool needs_lazy_scan = false;
  std::vector<uint32_t> free_stack;
  std::unordered_set<uint32_t> freed_before_scan;
};

struct CacheInstance::SegmentObj {
  uint32_t segment_id = 0;
  bool is_meta = false;
  bool released = false;
  MappedFile file;
  SegmentHdr *hdr = nullptr;
  uint32_t assigned_slabs = 0;
  std::vector<std::unique_ptr<SlabObj>> slabs;
};

// Per-Subset, per-size-class MemoryClass with HighUtilPageAllocateStrategy:
// allocates from the highest-utilization non-full slab so low-utilization slabs
// drain naturally and return to Global MemoryAllocator for rebalance/shrink!
struct CacheInstance::MemoryClassPool {
  uint32_t class_id = 0;
  uint32_t class_size = 0;
  std::vector<SlabObj *> slabs;
  uint64_t put_request_bytes = 0;  // DemandFirst Rebalancer signal
};

struct CacheInstance::Subset {
  uint32_t subset_id = 0;
  mutable std::mutex mu;
  MappedFile shm_file;
  SubsetControlHdr *ctl = nullptr;
  MemTransEntry *buckets = nullptr;
  UndoJournal wal;

  std::array<MemoryClassPool, kNumMemoryClasses> data_classes;
  std::array<MemoryClassPool, kNumMemoryClasses> meta_classes;

  // Volatile TTLReaper index (doc §6.1.5: NOT stored in SHM; rebuilt async
  // by PageScanner after restart!).
  std::multimap<uint32_t, uint64_t> ttl_expire_to_item;
  std::unordered_map<uint64_t, std::multimap<uint32_t, uint64_t>::iterator>
      ttl_item_to_it;

  // Volatile per-subset telemetry:
  std::atomic<uint64_t> put_cnt{0};
  std::atomic<uint64_t> get_cnt{0};
  std::atomic<uint64_t> evict_cnt{0};
  std::atomic<uint64_t> ttl_cnt{0};
};

// ==================== PinGuard & PreAllocHandle =============================

PinGuard::~PinGuard() { release(); }

PinGuard::PinGuard(PinGuard &&o) noexcept
    : owner_(o.owner_),
      subset_id_(o.subset_id_),
      item_entry_(o.item_entry_),
      data_(o.data_),
      size_(o.size_),
      crc32c_(o.crc32c_),
      owned_chained_buf_(std::move(o.owned_chained_buf_)) {
  if (!owned_chained_buf_.empty()) data_ = owned_chained_buf_.data();
  o.owner_ = nullptr;
  o.item_entry_ = MemTransEntry::Invalid();
  o.data_ = nullptr;
  o.size_ = 0;
  o.crc32c_ = 0;
}

PinGuard &PinGuard::operator=(PinGuard &&o) noexcept {
  if (this != &o) {
    release();
    owner_ = o.owner_;
    subset_id_ = o.subset_id_;
    item_entry_ = o.item_entry_;
    data_ = o.data_;
    size_ = o.size_;
    crc32c_ = o.crc32c_;
    owned_chained_buf_ = std::move(o.owned_chained_buf_);
    if (!owned_chained_buf_.empty()) data_ = owned_chained_buf_.data();
    o.owner_ = nullptr;
    o.item_entry_ = MemTransEntry::Invalid();
    o.data_ = nullptr;
    o.size_ = 0;
    o.crc32c_ = 0;
  }
  return *this;
}

void PinGuard::release() {
  if (owner_ != nullptr && item_entry_.valid()) {
    owner_->release_pin(subset_id_, item_entry_);
  }
  owner_ = nullptr;
  item_entry_ = MemTransEntry::Invalid();
  data_ = nullptr;
  size_ = 0;
  crc32c_ = 0;
  owned_chained_buf_.clear();
}

PreAllocHandle::~PreAllocHandle() { abort(); }

PreAllocHandle::PreAllocHandle(PreAllocHandle &&o) noexcept
    : owner_(o.owner_),
      subset_id_(o.subset_id_),
      class_id_(o.class_id_),
      value_entry_(o.value_entry_),
      data_(o.data_),
      capacity_(o.capacity_) {
  o.owner_ = nullptr;
  o.value_entry_ = MemTransEntry::Invalid();
  o.data_ = nullptr;
  o.capacity_ = 0;
}

PreAllocHandle &PreAllocHandle::operator=(PreAllocHandle &&o) noexcept {
  if (this != &o) {
    abort();
    owner_ = o.owner_;
    subset_id_ = o.subset_id_;
    class_id_ = o.class_id_;
    value_entry_ = o.value_entry_;
    data_ = o.data_;
    capacity_ = o.capacity_;
    o.owner_ = nullptr;
    o.value_entry_ = MemTransEntry::Invalid();
    o.data_ = nullptr;
    o.capacity_ = 0;
  }
  return *this;
}

int PreAllocHandle::commit(std::string_view scope, std::string_view key,
                           std::string_view version, size_t valid_bytes,
                           const PutOptions &opts) {
  if (!valid()) return -EINVAL;
  CacheInstance *owner = owner_;
  uint32_t ss = subset_id_;
  uint32_t cid = class_id_;
  MemTransEntry ve = value_entry_;
  owner_ = nullptr;
  value_entry_ = MemTransEntry::Invalid();
  data_ = nullptr;
  capacity_ = 0;
  return owner->commit_preallocated(ss, cid, ve, scope, key, version,
                                    valid_bytes, opts);
}

void PreAllocHandle::abort() {
  if (owner_ != nullptr && value_entry_.valid()) {
    owner_->abort_preallocated(subset_id_, value_entry_);
  }
  owner_ = nullptr;
  value_entry_ = MemTransEntry::Invalid();
  data_ = nullptr;
  capacity_ = 0;
}

// ==================== Static Integrity & Accessor Helpers ===================

uint32_t CacheInstance::compute_super_crc(const Superblock &sb) {
  return tiered_crc32c(&sb, offsetof(Superblock, crc32c));
}

uint32_t CacheInstance::compute_item_crc_parts(const CacheItem &hdr,
                                               const void *tail,
                                               size_t tail_len) {
  const size_t start = offsetof(CacheItem, value_position);
  const size_t end = offsetof(CacheItem, meta_crc);
  uint32_t crc = tiered_crc32c(
      reinterpret_cast<const uint8_t *>(&hdr) + start, end - start, 0);
  if (tail_len > 0 && tail != nullptr) {
    crc = tiered_crc32c(tail, tail_len, crc);
  }
  return crc;
}

uint32_t CacheInstance::compute_item_crc(const CacheItem *item) {
  const size_t tail_len =
      static_cast<size_t>(item->key_size) + item->version_size +
      item->scope_size;
  return compute_item_crc_parts(*item, item->key_data, tail_len);
}

uint32_t CacheInstance::compute_page_hdr_checksum(const MemoryPageHdr &h) {
  return (~h.magic_type_status) ^ h.seg_slab ^ (h.page_id * 0x9E3779B1u);
}

bool CacheInstance::verify_page_hdr(const MemoryPageHdr &h, uint32_t seg_id,
                                    uint32_t slab_id, uint32_t page_id) {
  if (((h.magic_type_status >> 16) & 0xFFFFu) != kPageMagicHi) return false;
  if (h.seg_slab != pack_seg_slab(seg_id, slab_id)) return false;
  if (h.page_id != page_id) return false;
  return h.checksum == compute_page_hdr_checksum(h);
}

std::string_view CacheInstance::item_key(const CacheItem *it) {
  return {it->key_data, it->key_size};
}

std::string_view CacheInstance::item_version(const CacheItem *it) {
  return {it->key_data + it->key_size, it->version_size};
}

std::string_view CacheInstance::item_scope(const CacheItem *it) {
  return {it->key_data + it->key_size + it->version_size, it->scope_size};
}

uint64_t CacheInstance::hash_scope(std::string_view scope) {
  if (scope.empty()) return 0;
  uint64_t h = CityHash64(scope.data(), scope.size());
  return h == 0 ? 1ULL : h;
}

uint64_t CacheInstance::hash_key(std::string_view scope, std::string_view key) {
  std::string buf;
  buf.reserve(scope.size() + key.size() + 1);
  buf.append(scope);
  buf.push_back('\0');
  buf.append(key);
  return CityHash64(buf.data(), buf.size());
}

uint32_t CacheInstance::subset_for_key(std::string_view scope,
                                       std::string_view key) const {
  uint64_t h = hash_key(scope, key);
  h ^= (h >> 33);
  h *= 0xFF51AFD7ED558CCDULL;
  h ^= (h >> 33);
  return static_cast<uint32_t>(h % subset_count_);
}

uint32_t CacheInstance::bucket_for_key(uint64_t key_hash) const {
  uint64_t h = (key_hash >> 17) ^ (key_hash * 0xBF58476D1CE4E5B9ULL);
  h ^= (h >> 31);
  return static_cast<uint32_t>(h % buckets_per_subset_);
}

uint32_t CacheInstance::current_sec() const {
  std::function<uint32_t()> fn;
  {
    std::lock_guard<std::mutex> lk(clock_mu_);
    fn = test_clock_fn_;
  }
  return fn ? fn() : sys_epoch_sec();
}

NamespacePolicy CacheInstance::effective_ns_policy(
    uint64_t scope_hash, const PutOptions *opts) const {
  NamespacePolicy p;
  p.ttl_sec = opts_.default_ttl_sec;
  p.idle_ttl_sec = opts_.default_idle_ttl_sec;
  p.quota_bytes = opts_.default_namespace_quota_bytes;
  if (scope_hash != 0) {
    std::lock_guard<std::mutex> lk(ns_mu_);
    auto it = ns_policies_.find(scope_hash);
    if (it != ns_policies_.end()) {
      if (it->second.ttl_sec > 0) p.ttl_sec = it->second.ttl_sec;
      if (it->second.idle_ttl_sec > 0) p.idle_ttl_sec = it->second.idle_ttl_sec;
      if (it->second.quota_bytes > 0) p.quota_bytes = it->second.quota_bytes;
      p.use_time_evict = it->second.use_time_evict;
    }
  }
  if (opts != nullptr) {
    if (opts->ttl_sec > 0) p.ttl_sec = opts->ttl_sec;
    if (opts->idle_ttl_sec > 0) p.idle_ttl_sec = opts->idle_ttl_sec;
  }
  return p;
}

bool CacheInstance::is_item_expired(const CacheItem *item,
                                    uint32_t now_sec) const {
  if (!item) return false;
  if (item->expire_time > 0 && now_sec >= item->expire_time) return true;
  const uint32_t idle =
      item->idle_ttl_sec > 0 ? item->idle_ttl_sec : opts_.default_idle_ttl_sec;
  if (idle > 0 && now_sec >= item->access_time &&
      (now_sec - item->access_time) >= idle) {
    return true;
  }
  return false;
}

void CacheInstance::add_ns_usage(uint64_t scope_hash, int64_t delta_bytes) {
  if (scope_hash == 0 || delta_bytes == 0) return;
  std::lock_guard<std::mutex> lk(ns_mu_);
  uint64_t &cur = ns_usage_[scope_hash];
  if (delta_bytes > 0) {
    cur += static_cast<uint64_t>(delta_bytes);
  } else {
    uint64_t sub = static_cast<uint64_t>(-delta_bytes);
    cur = (cur > sub) ? (cur - sub) : 0;
  }
}

void CacheInstance::set_namespace_policy(std::string_view scope,
                                         const NamespacePolicy &policy) {
  const uint64_t sh = hash_scope(scope);
  {
    std::lock_guard<std::mutex> lk(ns_mu_);
    ns_policies_[sh] = policy;
  }
  if (policy.ttl_sec > 0 || policy.idle_ttl_sec > 0) {
    has_any_ns_ttl_.store(true, std::memory_order_release);
    if (initialized()) start_bg_worker_if_needed();
  }
}

uint64_t CacheInstance::namespace_used_bytes(std::string_view scope) const {
  const uint64_t sh = hash_scope(scope);
  std::lock_guard<std::mutex> lk(ns_mu_);
  auto it = ns_usage_.find(sh);
  return it != ns_usage_.end() ? it->second : 0;
}

// ==================== PageTable O(1) Translation ============================

CacheInstance::SlabObj *CacheInstance::resolve_slab(MemTransEntry e) const {
  if (!e.valid()) return nullptr;
  const auto &pt = e.is_meta() ? meta_page_table_ : data_page_table_;
  const uint32_t seg = e.segment_id();
  const uint32_t slab = e.slab_id();
  if (seg >= pt.size() || slab >= pt[seg].size()) return nullptr;
  return pt[seg][slab];
}

MemoryPageHdr *CacheInstance::resolve_page(MemTransEntry e) const {
  SlabObj *s = resolve_slab(e);
  if (!s || !s->hdr || e.page_id() >= s->hdr->page_count) return nullptr;
  return reinterpret_cast<MemoryPageHdr *>(
      s->pages_base + static_cast<size_t>(e.page_id()) * s->hdr->page_stride);
}

CacheItem *CacheInstance::resolve_item(MemTransEntry e) const {
  if (!e.valid() || !e.is_meta()) return nullptr;
  MemoryPageHdr *ph = resolve_page(e);
  if (!ph) return nullptr;
  return reinterpret_cast<CacheItem *>(reinterpret_cast<uint8_t *>(ph) +
                                       sizeof(MemoryPageHdr));
}

ValuePayloadHdr *CacheInstance::resolve_value_hdr(MemTransEntry e) const {
  if (!e.valid() || e.is_meta()) return nullptr;
  MemoryPageHdr *ph = resolve_page(e);
  if (!ph) return nullptr;
  return reinterpret_cast<ValuePayloadHdr *>(reinterpret_cast<uint8_t *>(ph) +
                                             sizeof(MemoryPageHdr));
}

char *CacheInstance::resolve_value_data(MemTransEntry e) const {
  ValuePayloadHdr *vh = resolve_value_hdr(e);
  if (!vh) return nullptr;
  return reinterpret_cast<char *>(vh) + sizeof(ValuePayloadHdr);
}

// ==================== Lifecycle & File Mapping ==============================

CacheInstance::CacheInstance(InstanceOptions opts) : opts_(std::move(opts)) {
  for (auto &p : ro_data_segs_) p.store(nullptr, std::memory_order_relaxed);
  for (auto &p : ro_meta_segs_) p.store(nullptr, std::memory_order_relaxed);
}

CacheInstance::~CacheInstance() {
  finalize(/*keep_shm_files=*/read_only_ || !opts_.unlink_on_destroy);
}

int CacheInstance::map_file(const std::string &path, size_t size,
                            bool create_new, MappedFile *out, bool read_only) {
  if (read_only) {
    if (opts_.backend != BackendKind::kPosixShm) return -EINVAL;
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
      int err = -errno;
      ::close(fd);
      return err;
    }
    const size_t actual_sz = static_cast<size_t>(st.st_size);
    const size_t map_sz = (size > 0) ? size : actual_sz;
    if (map_sz == 0 || actual_sz < map_sz) {
      ::close(fd);
      return -EINVAL;
    }
    void *addr = ::mmap(nullptr, map_sz, PROT_READ, MAP_SHARED, fd, 0);
    if (addr == MAP_FAILED) {
      int err = -errno;
      ::close(fd);
      return err;
    }
    out->fd = fd;
    out->addr = addr;
    out->size = map_sz;
    out->path = path;
    (void)storage::SpdkRuntimeEnv::global().register_dma_region(addr, map_sz);
    return 0;
  }

  if (opts_.backend == BackendKind::kDramAnon) {
    void *addr = MAP_FAILED;
    if (opts_.enable_hugepages) {
      addr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    }
    if (addr == MAP_FAILED) {
      addr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (addr == MAP_FAILED) return -errno;
    out->fd = -1;
    out->addr = addr;
    out->size = size;
    out->path.clear();
    (void)storage::SpdkRuntimeEnv::global().register_dma_region(addr, size);
    return 0;
  }

  int flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC;
  if (create_new) flags |= O_CREAT;
  int fd = ::open(path.c_str(), flags, 0600);
  if (fd < 0) return -errno;

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int err = -errno;
    ::close(fd);
    return err;
  }
  if (static_cast<size_t>(st.st_size) < size) {
    int fa = ::fallocate(fd, 0, 0, static_cast<off_t>(size));
    if (fa != 0) {
      int ferr = errno;
      if (ferr == ENOSPC) {
        ::close(fd);
        return -ENOSPC;
      }
      if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
        int terr = -errno;
        ::close(fd);
        return terr;
      }
    }
  } else if (static_cast<size_t>(st.st_size) > size && create_new) {
    if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
      int terr = -errno;
      ::close(fd);
      return terr;
    }
  }

  void *addr = MAP_FAILED;
  if (opts_.enable_hugepages) {
    addr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_HUGETLB, fd, 0);
  }
  if (addr == MAP_FAILED) {
    addr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  }
  if (addr == MAP_FAILED) {
    int err = -errno;
    ::close(fd);
    return err;
  }
  (void)::madvise(addr, size, MADV_WILLNEED);
  if (opts_.enable_mlock && !opts_.async_mlock) {
    if (::mlock(addr, size) == 0) {
      mlocked_bytes_.fetch_add(size, std::memory_order_relaxed);
    }
  }

  out->fd = fd;
  out->addr = addr;
  out->size = size;
  out->path = path;
  (void)storage::SpdkRuntimeEnv::global().register_dma_region(addr, size);
  return 0;
}

void CacheInstance::unmap_file(MappedFile *mf, bool unlink_file) {
  if (!mf) return;
  if (mf->addr != nullptr && mf->addr != MAP_FAILED && mf->size > 0) {
    storage::SpdkRuntimeEnv::global().unregister_dma_region(mf->addr, mf->size);
    if (opts_.enable_mlock) {
      (void)::munlock(mf->addr, mf->size);
    }
    ::munmap(mf->addr, mf->size);
  }
  if (mf->fd >= 0) ::close(mf->fd);
  if (unlink_file && !mf->path.empty()) ::unlink(mf->path.c_str());
  mf->fd = -1;
  mf->addr = nullptr;
  mf->size = 0;
  mf->path.clear();
}

int CacheInstance::init() {
  static_assert(sizeof(Superblock) <= kSuperblockFileSize,
                "Superblock must fit in 4 KiB");
  static_assert(sizeof(SegmentHdr) == 256, "SegmentHdr must be 256 bytes");
  static_assert(sizeof(SlabHdr) == 64, "SlabHdr must be 64 bytes");
  if (initialized_.load(std::memory_order_acquire)) return 0;
  if (opts_.read_only_attach) {
    return init_readonly();
  }

  subset_count_ = std::clamp<uint32_t>(opts_.subset_count, 1, 64);
  // Normalize geometry while allowing small test sizes AND multi-100GB prod.
  uint64_t data_cap = std::max<uint64_t>(opts_.data_bytes, 64ULL * 1024);
  uint64_t meta_cap =
      opts_.meta_bytes > 0
          ? opts_.meta_bytes
          : std::max<uint64_t>(256ULL * 1024, data_cap / 8);

  // Peek existing superblock early when reattach_if_exists == true so online
  // capacity expansion inherits the persisted segment/slab/bucket geometry
  // cleanly across hot-restart reload.
  bool have_prev_sb = false;
  Superblock peek_sb{};
  if (opts_.backend == BackendKind::kPosixShm && opts_.reattach_if_exists) {
    std::string base =
        opts_.work_dir.empty() ? "/dev/shm/ossfs2_shm" : opts_.work_dir;
    std::string inst =
        opts_.instance_name.empty() ? "default" : opts_.instance_name;
    const std::string cfg_path =
        base + "/" + inst + "/config/cache_instance_config.shm";
    int cfd = ::open(cfg_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd >= 0) {
      struct stat st {};
      if (::fstat(cfd, &st) == 0 &&
          static_cast<size_t>(st.st_size) >= sizeof(Superblock)) {
        ssize_t n = ::pread(cfd, &peek_sb, sizeof(peek_sb), 0);
        if (n == static_cast<ssize_t>(sizeof(peek_sb)) &&
            peek_sb.magic == kSuperMagic &&
            peek_sb.version == kFormatVersion &&
            peek_sb.crc32c == compute_super_crc(peek_sb) &&
            peek_sb.subset_count == subset_count_ &&
            data_cap >= peek_sb.data_cap_bytes) {
          have_prev_sb = true;
        }
      }
      ::close(cfd);
    }
  }

  // Ensure enough slabs exist so every CacheSubset can acquire at least 1 slab
  // even in compact test configurations (while preserving 4–64 MiB slabs in prod).
  if (have_prev_sb) {
    data_slab_bytes_ = peek_sb.data_slab_bytes;
    data_seg_bytes_ = peek_sb.data_segment_bytes;
    data_slabs_per_seg_ = static_cast<uint32_t>(std::clamp<uint64_t>(
        (data_seg_bytes_ - sizeof(SegmentHdr)) / data_slab_bytes_, 1, 1024));
    opts_.data_slab_bytes =
        data_slab_bytes_ > 8192ULL ? (data_slab_bytes_ - 8192ULL) : data_slab_bytes_;
    meta_slab_bytes_ = peek_sb.meta_slab_bytes;
    meta_seg_bytes_ = peek_sb.meta_segment_bytes;
    meta_slabs_per_seg_ = static_cast<uint32_t>(std::clamp<uint64_t>(
        (meta_seg_bytes_ - sizeof(SegmentHdr)) / meta_slab_bytes_, 1, 1024));
    opts_.meta_slab_bytes = meta_slab_bytes_;
  } else {
    uint64_t logical_data_slab = std::clamp<uint64_t>(
        opts_.data_slab_bytes, 16ULL * 1024, 64ULL * 1024 * 1024);
    const uint64_t max_slab_for_subsets = std::max<uint64_t>(
        64ULL * 1024, data_cap / std::max<uint32_t>(1, subset_count_));
    if (logical_data_slab > max_slab_for_subsets) {
      logical_data_slab = max_slab_for_subsets;
    }
    logical_data_slab = align_up(logical_data_slab, 4096ULL);
    opts_.data_slab_bytes = logical_data_slab;

    data_slab_bytes_ = logical_data_slab;
    // Add small slab metadata + per-page header headroom so a slab sized to e.g.
    // 256 KiB cleanly accommodates 4 full 64 KiB pages (or 1 full 4 MiB page).
    uint64_t data_slab_phys = align_up(data_slab_bytes_ + 8192ULL, 4096ULL);

    data_seg_bytes_ =
        std::max<uint64_t>(opts_.data_segment_bytes, data_slab_bytes_);
    data_slabs_per_seg_ = static_cast<uint32_t>(
        std::clamp<uint64_t>(data_seg_bytes_ / data_slab_bytes_, 1, 1024));
    data_slab_bytes_ = data_slab_phys;
    data_seg_bytes_ = align_up(
        sizeof(SegmentHdr) +
            static_cast<uint64_t>(data_slabs_per_seg_) * data_slab_bytes_,
        4096ULL);

    uint64_t logical_meta_slab = align_up(
        std::clamp<uint64_t>(opts_.meta_slab_bytes, 16ULL * 1024,
                             32ULL * 1024 * 1024),
        4096ULL);
    const uint64_t max_meta_slab = std::max<uint64_t>(
        32ULL * 1024, meta_cap / std::max<uint32_t>(1, subset_count_));
    if (logical_meta_slab > max_meta_slab) {
      logical_meta_slab = align_up(max_meta_slab, 4096ULL);
    }
    opts_.meta_slab_bytes = logical_meta_slab;
    meta_slab_bytes_ = logical_meta_slab;
    meta_seg_bytes_ =
        std::max<uint64_t>(opts_.meta_segment_bytes, meta_slab_bytes_);
    meta_slabs_per_seg_ = static_cast<uint32_t>(
        std::clamp<uint64_t>(meta_seg_bytes_ / meta_slab_bytes_, 1, 1024));
    meta_seg_bytes_ = align_up(
        sizeof(SegmentHdr) +
            static_cast<uint64_t>(meta_slabs_per_seg_) * meta_slab_bytes_,
        4096ULL);
  }

  uint64_t est_items = std::max<uint64_t>(data_cap / 4096ULL, 128ULL);
  buckets_per_subset_ = opts_.buckets_per_subset > 0
                            ? opts_.buckets_per_subset
                            : static_cast<uint32_t>(std::min<uint64_t>(
                                  round_up_pow2(std::max<uint64_t>(
                                      (est_items / subset_count_) * 2, 64)),
                                  1ULL << 20));
  data_cap_bytes_.store(data_cap, std::memory_order_release);
  meta_cap_bytes_.store(meta_cap, std::memory_order_release);

  bool can_reattach = false;
  Superblock prev_sb{};

  if (opts_.backend == BackendKind::kPosixShm) {
    std::string base =
        opts_.work_dir.empty() ? "/dev/shm/ossfs2_shm" : opts_.work_dir;
    std::string inst =
        opts_.instance_name.empty() ? "default" : opts_.instance_name;
    instance_dir_ = base + "/" + inst;

    std::error_code ec;
    std::filesystem::create_directories(instance_dir_ + "/config", ec);
    std::filesystem::create_directories(instance_dir_ + "/data", ec);
    std::filesystem::create_directories(instance_dir_ + "/upgrade", ec);
    if (ec) {
      LOG_ERROR("ShmCacheEngine failed to create dir `: `", instance_dir_,
                ec.message());
      return -EIO;
    }
    ::chmod(instance_dir_.c_str(), 0700);

    // UpgradeManager-style flock handoff with configurable wait timeout!
    std::string lock_path = instance_dir_ + "/upgrade/shm_owner.lock";
    owner_lock_fd_ = ::open(lock_path.c_str(),
                            O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (owner_lock_fd_ < 0) return -errno;
    const uint64_t deadline_us =
        opts_.reattach_wait_timeout_ms > 0
            ? steady_now_us() + opts_.reattach_wait_timeout_ms * 1000ULL
            : 0;
    while (::flock(owner_lock_fd_, LOCK_EX | LOCK_NB) != 0) {
      int err = errno;
      if ((err == EWOULDBLOCK || err == EAGAIN) && deadline_us > 0 &&
          steady_now_us() < deadline_us) {
        ::usleep(10 * 1000);
        continue;
      }
      finalize(/*keep_shm_files=*/true);
      return (err == EWOULDBLOCK || err == EAGAIN) ? -EBUSY : -err;
    }

    // Check existing superblock for warm reattach (allows capacity expansion!).
    const std::string cfg_path =
        instance_dir_ + "/config/cache_instance_config.shm";
    if (opts_.reattach_if_exists) {
      int cfd = ::open(cfg_path.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
      if (cfd >= 0) {
        struct stat st {};
        if (::fstat(cfd, &st) == 0 &&
            static_cast<size_t>(st.st_size) >= sizeof(Superblock)) {
          ssize_t n = ::pread(cfd, &prev_sb, sizeof(prev_sb), 0);
          if (n == static_cast<ssize_t>(sizeof(prev_sb)) &&
              prev_sb.magic == kSuperMagic &&
              prev_sb.version == kFormatVersion &&
              prev_sb.crc32c == compute_super_crc(prev_sb)) {
            const bool buckets_ok =
                (opts_.buckets_per_subset == 0 ||
                 prev_sb.buckets_per_subset == buckets_per_subset_);
            const bool geom_ok =
                (prev_sb.subset_count == subset_count_ && buckets_ok &&
                 prev_sb.data_segment_bytes == data_seg_bytes_ &&
                 prev_sb.data_slab_bytes == data_slab_bytes_ &&
                 prev_sb.meta_segment_bytes == meta_seg_bytes_ &&
                 prev_sb.meta_slab_bytes == meta_slab_bytes_ &&
                 data_cap >= prev_sb.data_cap_bytes);
            if (geom_ok) {
              can_reattach = true;
              buckets_per_subset_ = prev_sb.buckets_per_subset;
            }
          }
        }
        ::close(cfd);
      }
    }

    if (!can_reattach && opts_.min_free_shm_bytes > 0) {
      struct statvfs svfs {};
      if (::statvfs(instance_dir_.c_str(), &svfs) == 0) {
        uint64_t avail = static_cast<uint64_t>(svfs.f_bavail) *
                         static_cast<uint64_t>(svfs.f_frsize);
        if (avail < opts_.min_free_shm_bytes) {
          finalize(/*keep_shm_files=*/false);
          return -ENOSPC;
        }
      }
    }

    config_file_ = std::make_unique<MappedFile>();
    int rc = map_file(cfg_path, kSuperblockFileSize, !can_reattach,
                      config_file_.get());
    if (rc != 0) {
      finalize(/*keep_shm_files=*/false);
      return rc;
    }
    superblock_ = static_cast<Superblock *>(config_file_->addr);
  } else {
    config_file_ = std::make_unique<MappedFile>();
    int rc = map_file("", kSuperblockFileSize, true, config_file_.get());
    if (rc != 0) return rc;
    superblock_ = static_cast<Superblock *>(config_file_->addr);
  }

  // Initialize or reattach CacheSubset SHM files (SubsetControlHdr +
  // AccessView buckets + UndoJournal WAL).
  const size_t ctl_size = align_up(sizeof(SubsetControlHdr), 64);
  const size_t bkt_size =
      align_up(sizeof(MemTransEntry) * buckets_per_subset_, 64);
  const size_t subset_file_size =
      align_up(ctl_size + bkt_size + kSubsetWalBytes, 4096);

  subsets_.clear();
  subsets_.reserve(subset_count_);
  for (uint32_t i = 0; i < subset_count_; ++i) {
    auto ss = std::make_unique<Subset>();
    ss->subset_id = i;
    for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
      ss->data_classes[c].class_id = c;
      ss->data_classes[c].class_size = class_size_for_id(c);
      ss->meta_classes[c].class_id = c;
      ss->meta_classes[c].class_size = class_size_for_id(c);
    }

    std::string spath;
    if (opts_.backend == BackendKind::kPosixShm) {
      std::error_code ec;
      std::string sdir = instance_dir_ + "/subset_" + std::to_string(i);
      std::filesystem::create_directories(sdir, ec);
      spath = sdir + "/subset_meta.shm";
    }
    int rc = map_file(spath, subset_file_size, !can_reattach, &ss->shm_file);
    if (rc != 0) {
      finalize(/*keep_shm_files=*/can_reattach);
      return rc;
    }

    auto *base = static_cast<uint8_t *>(ss->shm_file.addr);
    ss->ctl = reinterpret_cast<SubsetControlHdr *>(base);
    ss->buckets = reinterpret_cast<MemTransEntry *>(base + ctl_size);
    ss->wal.bind(base + ctl_size + bkt_size, kSubsetWalBytes, !can_reattach);

    if (!can_reattach) {
      std::memset(static_cast<void *>(ss->ctl), 0, sizeof(SubsetControlHdr));
      ss->ctl->magic = kSubsetMagic;
      ss->ctl->version = kFormatVersion;
      ss->ctl->subset_id = i;
      ss->ctl->evict_policy = static_cast<uint32_t>(opts_.evict_policy);
      ss->ctl->bucket_num = buckets_per_subset_;
      ss->ctl->hot_limit_items = std::max<uint32_t>(
          1u, static_cast<uint32_t>(
                  (est_items / subset_count_) *
                  std::clamp(opts_.hot_ratio, 0.05, 0.80)));
      ss->ctl->warm_head = MemTransEntry::Invalid();
      ss->ctl->warm_tail = MemTransEntry::Invalid();
      ss->ctl->hot_head = MemTransEntry::Invalid();
      ss->ctl->hot_tail = MemTransEntry::Invalid();
      ss->ctl->time_head = MemTransEntry::Invalid();
      ss->ctl->time_tail = MemTransEntry::Invalid();
      for (uint32_t b = 0; b < buckets_per_subset_; ++b) {
        ss->buckets[b] = MemTransEntry::Invalid();
      }
    }
    subsets_.push_back(std::move(ss));
  }

  // Attach or initialize Data & Meta MemorySegments.
  if (can_reattach) {
    reattached_ = true;
    int rc = create_or_attach_segments(/*is_meta=*/false,
                                       prev_sb.data_segment_count, true);
    if (rc == 0) {
      rc = create_or_attach_segments(/*is_meta=*/true,
                                     prev_sb.meta_segment_count, true);
    }
    if (rc != 0) {
      finalize(/*keep_shm_files=*/true);
      return rc;
    }

    rc = replay_all_wals_and_reconstruct();
    if (rc != 0) {
      finalize(/*keep_shm_files=*/true);
      return rc;
    }

    superblock_->data_cap_bytes = data_cap;
    superblock_->meta_cap_bytes = meta_cap;
    superblock_->data_segment_count =
        static_cast<uint32_t>(data_segments_.size());
    superblock_->meta_segment_count =
        static_cast<uint32_t>(meta_segments_.size());
    superblock_->clean_shutdown = 0;
    superblock_->boot_epoch = boot_epoch_sec();
    superblock_->upgrade_generation += 1;
    upgrade_generation_ = superblock_->upgrade_generation;
    superblock_->crc32c = compute_super_crc(*superblock_);
    LOG_INFO("ShmCacheEngine reattached at ` (gen=` items=` wal_replayed=` data_segs=` meta_segs=`)",
             instance_dir_, upgrade_generation_, recovered_items_,
             wal_replayed_records_, data_segments_.size(),
             meta_segments_.size());
  } else {
    reattached_ = false;
    upgrade_generation_ = 1;
    uint32_t init_data_segs = 1;
    if (opts_.thick_provision) {
      uint64_t logical_seg =
          static_cast<uint64_t>(data_slabs_per_seg_) *
          std::max<uint64_t>(opts_.data_slab_bytes, 16ULL * 1024);
      init_data_segs = static_cast<uint32_t>(
          std::max<uint64_t>(1, (data_cap + logical_seg - 1) / logical_seg));
    }
    int rc = create_or_attach_segments(/*is_meta=*/false, init_data_segs, false);
    if (rc == 0) {
      rc = create_or_attach_segments(/*is_meta=*/true, 1, false);
    }
    if (rc != 0) {
      finalize(/*keep_shm_files=*/false);
      return rc;
    }

    std::memset(static_cast<void *>(superblock_), 0, sizeof(Superblock));
    superblock_->magic = kSuperMagic;
    superblock_->version = kFormatVersion;
    superblock_->flags = opts_.enable_crc32c ? 1u : 0u;
    superblock_->data_segment_count =
        static_cast<uint32_t>(data_segments_.size());
    superblock_->meta_segment_count =
        static_cast<uint32_t>(meta_segments_.size());
    superblock_->subset_count = subset_count_;
    superblock_->buckets_per_subset = buckets_per_subset_;
    superblock_->data_cap_bytes = data_cap;
    superblock_->meta_cap_bytes = meta_cap;
    superblock_->data_segment_bytes = data_seg_bytes_;
    superblock_->data_slab_bytes = data_slab_bytes_;
    superblock_->meta_segment_bytes = meta_seg_bytes_;
    superblock_->meta_slab_bytes = meta_slab_bytes_;
    superblock_->evict_policy = static_cast<uint32_t>(opts_.evict_policy);
    superblock_->clean_shutdown = 0;
    superblock_->created_at_sec = current_sec();
    superblock_->boot_epoch = boot_epoch_sec();
    superblock_->upgrade_generation = upgrade_generation_;
    superblock_->crc32c = compute_super_crc(*superblock_);
    {
      std::lock_guard<std::mutex> lk(scan_mu_);
      scan_completed_ = true;
    }
  }

  initialized_.store(true, std::memory_order_release);
  start_bg_worker_if_needed();
  return 0;
}

int CacheInstance::create_or_attach_segments(bool is_meta, uint32_t count,
                                             bool reattach) {
  std::lock_guard<std::mutex> lk(alloc_mu_);
  auto &segs = is_meta ? meta_segments_ : data_segments_;
  auto &pt = is_meta ? meta_page_table_ : data_page_table_;
  const uint64_t seg_bytes = is_meta ? meta_seg_bytes_ : data_seg_bytes_;
  const uint64_t slab_bytes = is_meta ? meta_slab_bytes_ : data_slab_bytes_;
  const uint32_t slabs_per =
      is_meta ? meta_slabs_per_seg_ : data_slabs_per_seg_;

  for (uint32_t seg_id = 0; seg_id < count; ++seg_id) {
    auto seg = std::make_unique<SegmentObj>();
    seg->segment_id = seg_id;
    seg->is_meta = is_meta;
    std::string spath;
    if (opts_.backend == BackendKind::kPosixShm) {
      spath = instance_dir_ + "/data/" +
              (is_meta ? "seg_meta_" : "seg_data_") + std::to_string(seg_id) +
              ".shm";
      if (reattach) {
        std::error_code ec;
        if (!std::filesystem::exists(spath, ec)) {
          // Previously shrunk/unlinked segment slot: keep placeholder released.
          seg->released = true;
          segs.push_back(std::move(seg));
          pt.emplace_back(slabs_per, nullptr);
          continue;
        }
      }
    }
    int rc = map_file(spath, seg_bytes, !reattach, &seg->file);
    if (rc != 0) return rc;

    auto *base = static_cast<uint8_t *>(seg->file.addr);
    seg->hdr = reinterpret_cast<SegmentHdr *>(base);
    if (!reattach) {
      std::memset(seg->hdr, 0, sizeof(SegmentHdr));
      seg->hdr->magic = is_meta ? kSegMetaMagic : kSegDataMagic;
      seg->hdr->version = kFormatVersion;
      seg->hdr->segment_id = seg_id;
      seg->hdr->is_meta = is_meta ? 1u : 0u;
      seg->hdr->segment_file_size = seg_bytes;
      seg->hdr->slab_stride = slab_bytes;
      seg->hdr->slab_count = slabs_per;
      seg->hdr->crc32c =
          tiered_crc32c(seg->hdr, offsetof(SegmentHdr, crc32c));
    }

    seg->slabs.reserve(slabs_per);
    std::vector<SlabObj *> pt_row(slabs_per, nullptr);
    for (uint32_t sid = 0; sid < slabs_per; ++sid) {
      auto slab = std::make_unique<SlabObj>();
      slab->segment_id = seg_id;
      slab->slab_id = sid;
      slab->is_meta = is_meta;
      slab->base = base + sizeof(SegmentHdr) + static_cast<size_t>(sid) * slab_bytes;
      slab->hdr = reinterpret_cast<SlabHdr *>(slab->base);

      if (reattach && ((seg->hdr->slab_bitmap[sid / 64] >> (sid % 64)) & 1ULL) != 0 &&
          slab->hdr->magic == kSlabMagic && slab->hdr->assigned == 1) {
        slab->bitmap = reinterpret_cast<uint64_t *>(slab->base + sizeof(SlabHdr));
        slab->pages_base = slab->base + slab->hdr->data_offset;
        // Lazy bitmap reload: do NOT scan every page bit at startup!
        slab->bitmap_scan_idx = 0;
        slab->needs_lazy_scan = true;
        slab->free_pages = 0;
        slab->allocated_pages = 0;
        seg->assigned_slabs += 1;
        uint32_t sub = slab->hdr->subset_id % subset_count_;
        uint32_t cid =
            std::min<uint32_t>(slab->hdr->class_id, kNumMemoryClasses - 1);
        auto &cls = is_meta ? subsets_[sub]->meta_classes[cid]
                            : subsets_[sub]->data_classes[cid];
        cls.slabs.push_back(slab.get());
      } else if (!reattach) {
        std::memset(slab->hdr, 0, sizeof(SlabHdr));
      }
      pt_row[sid] = slab.get();
      seg->slabs.push_back(std::move(slab));
    }
    pt.push_back(std::move(pt_row));
    segs.push_back(std::move(seg));
  }
  return 0;
}

int CacheInstance::allocate_new_segment_locked(bool is_meta,
                                               uint32_t *seg_id_out) {
  auto &segs = is_meta ? meta_segments_ : data_segments_;
  auto &pt = is_meta ? meta_page_table_ : data_page_table_;
  const uint64_t seg_bytes = is_meta ? meta_seg_bytes_ : data_seg_bytes_;
  const uint64_t slab_bytes = is_meta ? meta_slab_bytes_ : data_slab_bytes_;
  const uint32_t slabs_per =
      is_meta ? meta_slabs_per_seg_ : data_slabs_per_seg_;

  // Check logical capacity ceiling before requesting another segment from OS.
  uint64_t active_segs = 0;
  for (const auto &s : segs) {
    if (s && !s->released) ++active_segs;
  }
  const uint64_t cap = is_meta ? meta_cap_bytes_.load(std::memory_order_acquire)
                               : data_cap_bytes_.load(std::memory_order_acquire);
  const uint64_t logical_slab =
      is_meta ? std::max<uint64_t>(opts_.meta_slab_bytes, 16ULL * 1024)
              : std::max<uint64_t>(opts_.data_slab_bytes, 16ULL * 1024);
  const uint64_t max_segs = std::max<uint64_t>(
      1, (cap + slabs_per * logical_slab - 1) / (slabs_per * logical_slab));
  if (active_segs >= max_segs) return -ENOSPC;

  // Reuse a previously shrunk/released segment ID if available.
  uint32_t seg_id = static_cast<uint32_t>(segs.size());
  for (uint32_t i = 0; i < segs.size(); ++i) {
    if (segs[i] && segs[i]->released) {
      seg_id = i;
      break;
    }
  }
  if (seg_id >= 65535) return -ENOSPC;

  auto seg = std::make_unique<SegmentObj>();
  seg->segment_id = seg_id;
  seg->is_meta = is_meta;
  std::string spath;
  if (opts_.backend == BackendKind::kPosixShm) {
    spath = instance_dir_ + "/data/" + (is_meta ? "seg_meta_" : "seg_data_") +
            std::to_string(seg_id) + ".shm";
  }
  int rc = map_file(spath, seg_bytes, true, &seg->file);
  if (rc != 0) return rc;

  auto *base = static_cast<uint8_t *>(seg->file.addr);
  seg->hdr = reinterpret_cast<SegmentHdr *>(base);
  std::memset(seg->hdr, 0, sizeof(SegmentHdr));
  seg->hdr->magic = is_meta ? kSegMetaMagic : kSegDataMagic;
  seg->hdr->version = kFormatVersion;
  seg->hdr->segment_id = seg_id;
  seg->hdr->is_meta = is_meta ? 1u : 0u;
  seg->hdr->segment_file_size = seg_bytes;
  seg->hdr->slab_stride = slab_bytes;
  seg->hdr->slab_count = slabs_per;
  seg->hdr->crc32c = tiered_crc32c(seg->hdr, offsetof(SegmentHdr, crc32c));

  seg->slabs.reserve(slabs_per);
  std::vector<SlabObj *> pt_row(slabs_per, nullptr);
  for (uint32_t sid = 0; sid < slabs_per; ++sid) {
    auto slab = std::make_unique<SlabObj>();
    slab->segment_id = seg_id;
    slab->slab_id = sid;
    slab->is_meta = is_meta;
    slab->base =
        base + sizeof(SegmentHdr) + static_cast<size_t>(sid) * slab_bytes;
    slab->hdr = reinterpret_cast<SlabHdr *>(slab->base);
    std::memset(slab->hdr, 0, sizeof(SlabHdr));
    pt_row[sid] = slab.get();
    seg->slabs.push_back(std::move(slab));
  }

  if (seg_id < segs.size()) {
    segs[seg_id] = std::move(seg);
    pt[seg_id] = std::move(pt_row);
  } else {
    segs.push_back(std::move(seg));
    pt.push_back(std::move(pt_row));
  }

  if (superblock_) {
    if (is_meta) {
      __atomic_store_n(&superblock_->meta_segment_count,
                       static_cast<uint32_t>(segs.size()), __ATOMIC_RELEASE);
    } else {
      __atomic_store_n(&superblock_->data_segment_count,
                       static_cast<uint32_t>(segs.size()), __ATOMIC_RELEASE);
    }
    superblock_->crc32c = compute_super_crc(*superblock_);
  }

  if (seg_id_out) *seg_id_out = seg_id;
  return 0;
}

// Global MemoryAllocator: allocates a MemorySlab from the highest-utilization
// MemorySegment (doc §6.1.1) so low-utilization segments drain cleanly!
CacheInstance::SlabObj *CacheInstance::alloc_slab_from_global(
    bool is_meta, uint32_t subset_id, uint32_t class_id) {
  std::lock_guard<std::mutex> lk(alloc_mu_);
  auto &segs = is_meta ? meta_segments_ : data_segments_;
  const uint64_t slab_bytes = is_meta ? meta_slab_bytes_ : data_slab_bytes_;
  const uint32_t slabs_per =
      is_meta ? meta_slabs_per_seg_ : data_slabs_per_seg_;

  auto pick_best_segment = [&]() -> SegmentObj * {
    SegmentObj *best = nullptr;
    for (auto &s : segs) {
      if (!s || s->released || s->assigned_slabs >= slabs_per) continue;
      if (!best || s->assigned_slabs > best->assigned_slabs) {
        best = s.get();
      }
    }
    return best;
  };

  SegmentObj *seg = pick_best_segment();
  if (!seg) {
    uint32_t new_id = 0;
    if (allocate_new_segment_locked(is_meta, &new_id) != 0) return nullptr;
    seg = segs[new_id].get();
  }

  uint32_t chosen_sid = UINT32_MAX;
  for (uint32_t sid = 0; sid < slabs_per; ++sid) {
    if (((seg->hdr->slab_bitmap[sid / 64] >> (sid % 64)) & 1ULL) == 0) {
      chosen_sid = sid;
      break;
    }
  }
  if (chosen_sid == UINT32_MAX) return nullptr;

  SlabObj *slab = seg->slabs[chosen_sid].get();
  const uint32_t csize = class_size_for_id(class_id);
  const uint32_t page_hdr_overhead =
      static_cast<uint32_t>(sizeof(MemoryPageHdr)) +
      (is_meta ? 0u : static_cast<uint32_t>(sizeof(ValuePayloadHdr)));
  const uint32_t page_stride =
      static_cast<uint32_t>(align_up(csize + page_hdr_overhead, 16ULL));
  // Compute max pages fitting after SlabHdr + aligned bitmap.
  uint32_t est_pages =
      static_cast<uint32_t>((slab_bytes - sizeof(SlabHdr)) / page_stride);
  if (est_pages == 0) return nullptr;
  est_pages = std::min<uint32_t>(est_pages, 1u << 19);
  uint32_t bm_words = (est_pages + 63u) / 64u;
  uint32_t data_off = static_cast<uint32_t>(
      align_up(sizeof(SlabHdr) + bm_words * sizeof(uint64_t), 64ULL));
  uint32_t page_cnt =
      (slab_bytes > data_off)
          ? static_cast<uint32_t>((slab_bytes - data_off) / page_stride)
          : 0u;
  if (page_cnt == 0) return nullptr;
  bm_words = (page_cnt + 63u) / 64u;

  // Doc §6.1.11.3 Put order: initialize SlabHdr BEFORE setting segment bitmap!
  // Publish magic with release semantics last so lock-free PROT_READ readers
  // observe fully populated slab geometry whenever magic == kSlabMagic.
  std::memset(slab->hdr, 0, sizeof(SlabHdr));
  slab->hdr->slab_id = chosen_sid;
  slab->hdr->segment_id = seg->segment_id;
  slab->hdr->assigned = 1;
  slab->hdr->subset_id = subset_id;
  slab->hdr->class_id = class_id;
  slab->hdr->class_size = csize;
  slab->hdr->page_stride = page_stride;
  slab->hdr->page_count = page_cnt;
  slab->hdr->bitmap_words = bm_words;
  slab->hdr->data_offset = data_off;
  slab->hdr->is_meta = is_meta ? 1u : 0u;
  slab->hdr->load_time = current_sec();
  SlabHdr crc_tmp = *slab->hdr;
  crc_tmp.magic = kSlabMagic;
  slab->hdr->crc32c =
      tiered_crc32c(&crc_tmp, offsetof(SlabHdr, crc32c));
  __atomic_store_n(&slab->hdr->magic, kSlabMagic, __ATOMIC_RELEASE);

  slab->bitmap = reinterpret_cast<uint64_t *>(slab->base + sizeof(SlabHdr));
  std::memset(slab->bitmap, 0, bm_words * sizeof(uint64_t));
  slab->pages_base = slab->base + data_off;
  slab->needs_lazy_scan = false;
  slab->bitmap_scan_idx = page_cnt;
  slab->free_pages = page_cnt;
  slab->allocated_pages = 0;
  slab->free_stack.clear();
  slab->freed_before_scan.clear();
  slab->free_stack.reserve(std::min<uint32_t>(page_cnt, 1024));
  // Push pages in reverse order so page 0 allocates first cleanly.
  for (uint32_t p = page_cnt; p > 0; --p) {
    slab->free_stack.push_back(p - 1);
  }

  seg->hdr->slab_bitmap[chosen_sid / 64] |= (1ULL << (chosen_sid % 64));
  seg->assigned_slabs += 1;
  return slab;
}

void CacheInstance::free_slab_to_global(SlabObj *slab) {
  if (!slab) return;
  std::lock_guard<std::mutex> lk(alloc_mu_);
  auto &segs = slab->is_meta ? meta_segments_ : data_segments_;
  if (slab->segment_id >= segs.size()) return;
  SegmentObj *seg = segs[slab->segment_id].get();
  if (!seg || seg->released) return;

  seg->hdr->slab_bitmap[slab->slab_id / 64] &= ~(1ULL << (slab->slab_id % 64));
  if (seg->assigned_slabs > 0) seg->assigned_slabs -= 1;
  __atomic_store_n(&slab->hdr->assigned, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&slab->hdr->magic, 0u, __ATOMIC_RELEASE);
  slab->free_stack.clear();
  slab->freed_before_scan.clear();
  slab->free_pages = 0;
  slab->allocated_pages = 0;
  slab->needs_lazy_scan = false;
}

void CacheInstance::try_reclaim_empty_segments_locked(
    bool is_meta, uint64_t target_cap, uint64_t *reclaimed_bytes) {
  auto &segs = is_meta ? meta_segments_ : data_segments_;
  auto &pt = is_meta ? meta_page_table_ : data_page_table_;
  const uint32_t slabs_per =
      is_meta ? meta_slabs_per_seg_ : data_slabs_per_seg_;
  const uint64_t logical_seg =
      static_cast<uint64_t>(slabs_per) *
      (is_meta ? std::max<uint64_t>(opts_.meta_slab_bytes, 16ULL * 1024)
               : std::max<uint64_t>(opts_.data_slab_bytes, 16ULL * 1024));
  const uint64_t min_segs =
      std::max<uint64_t>(1, (target_cap + logical_seg - 1) / logical_seg);

  uint64_t active = 0;
  for (const auto &s : segs) {
    if (s && !s->released) ++active;
  }

  // Release empty segments (assigned_slabs == 0) from tail to return RAM to OS!
  for (size_t i = segs.size(); i > 0 && active > min_segs; --i) {
    SegmentObj *seg = segs[i - 1].get();
    if (!seg || seg->released || seg->assigned_slabs > 0) continue;
    const uint64_t freed_sz = seg->file.size;
    for (auto &ptr : pt[i - 1]) ptr = nullptr;
    seg->slabs.clear();
    unmap_file(&seg->file, /*unlink_file=*/opts_.backend == BackendKind::kPosixShm);
    seg->hdr = nullptr;
    seg->released = true;
    --active;
    if (reclaimed_bytes) *reclaimed_bytes += freed_sz;
  }
}

void CacheInstance::lazy_scan_slab_bitmap(SlabObj *slab) {
  if (!slab || !slab->needs_lazy_scan || !slab->hdr || !slab->bitmap) return;
  const uint32_t limit =
      std::min<uint32_t>(slab->hdr->page_count,
                         slab->bitmap_scan_idx + static_cast<uint32_t>(kLazyScanStep));
  for (uint32_t p = slab->bitmap_scan_idx; p < limit; ++p) {
    const bool used = ((slab->bitmap[p / 64] >> (p % 64)) & 1ULL) != 0;
    if (!used) {
      if (slab->freed_before_scan.erase(p) == 0) {
        slab->free_stack.push_back(p);
        slab->free_pages += 1;
      }
    } else {
      slab->allocated_pages += 1;
    }
  }
  slab->bitmap_scan_idx = limit;
  if (slab->bitmap_scan_idx >= slab->hdr->page_count) {
    slab->needs_lazy_scan = false;
    slab->freed_before_scan.clear();
  }
}

// ==================== WAL Replay & Post-Restart Reconstruction ==============

int CacheInstance::replay_all_wals_and_reconstruct() {
  wal_replayed_records_ = 0;
  recovered_items_ = 0;
  const uint32_t now = current_sec();

  const size_t ctl_size = align_up(sizeof(SubsetControlHdr), 64);
  const size_t bkt_size =
      align_up(sizeof(MemTransEntry) * buckets_per_subset_, 64);

  // 1. Replay every CacheSubset's UndoJournal LIFO (idempotent & crash-safe).
  for (auto &ss : subsets_) {
    if (!ss->wal.has_uncommitted()) continue;
    uint8_t *ss_base = static_cast<uint8_t *>(ss->shm_file.addr);
    auto resolver = [&](uint32_t region_id, uint64_t off,
                        uint32_t len) -> void * {
      if (region_id == kWalRegionSubsetCtl) {
        return (off + len <= ctl_size) ? (ss_base + off) : nullptr;
      }
      if (region_id == kWalRegionAccessBuckets) {
        return (off + len <= bkt_size) ? (ss_base + ctl_size + off) : nullptr;
      }
      if (region_id >= kWalRegionDataSegBase) {
        uint32_t sid = region_id - kWalRegionDataSegBase;
        if (sid < data_segments_.size() && data_segments_[sid] &&
            !data_segments_[sid]->released &&
            off + len <= data_segments_[sid]->file.size) {
          return static_cast<uint8_t *>(data_segments_[sid]->file.addr) + off;
        }
      } else if (region_id >= kWalRegionMetaSegBase) {
        uint32_t sid = region_id - kWalRegionMetaSegBase;
        if (sid < meta_segments_.size() && meta_segments_[sid] &&
            !meta_segments_[sid]->released &&
            off + len <= meta_segments_[sid]->file.size) {
          return static_cast<uint8_t *>(meta_segments_[sid]->file.addr) + off;
        }
      }
      return nullptr;
    };
    wal_replayed_records_ += ss->wal.replay(resolver);
  }

  // 2. Fast metadata-only count + clear stale pins from previous dead process.
  // Full Key<->Value cross-check, payload CRC, orphan GC, and volatile
  // TTLReaper index reconstruction run asynchronously in PageScanner (or
  // synchronously if async_page_scanner == false)!
  uint64_t total_meta_pages = 0;
  uint64_t total_data_pages = 0;
  for (const auto &seg : meta_segments_) {
    if (!seg || seg->released) continue;
    for (const auto &sl : seg->slabs) {
      if (sl && sl->hdr && sl->hdr->assigned == 1) {
        total_meta_pages += sl->hdr->page_count;
      }
    }
  }
  for (const auto &seg : data_segments_) {
    if (!seg || seg->released) continue;
    for (const auto &sl : seg->slabs) {
      if (sl && sl->hdr && sl->hdr->assigned == 1) {
        total_data_pages += sl->hdr->page_count;
      }
    }
  }

  for (auto &ss : subsets_) {
    ss->ttl_expire_to_item.clear();
    ss->ttl_item_to_it.clear();
    recovered_items_ += ss->ctl->item_count;
    // Reset stale pins on live bucket chains cheaply only when small, or
    // lazily cleared during PageScanner / first access!
    for (uint32_t b = 0; b < buckets_per_subset_; ++b) {
      MemTransEntry cur = ss->buckets[b];
      uint32_t guard = 0;
      while (cur.valid() && guard < 1024) {
        CacheItem *it = resolve_item(cur);
        if (!it) break;
        shm_store_u32(&it->pin_count, 0);
        // Clear verified bit so background PageScanner validates recovered
        // payload CRC32C asynchronously (reads also verify on-demand).
        it->flags &= ~kItemFlagVerified;
        if (!opts_.async_page_scanner) {
          if (it->expire_time > 0 && !is_item_expired(it, now)) {
            ttl_index_add_locked(ss.get(), cur, it->expire_time);
          }
          if (it->scope_hash != 0) {
            add_ns_usage(it->scope_hash, static_cast<int64_t>(it->value_size));
          }
        }
        cur = it->access_hook;
        ++guard;
      }
    }
  }

  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    scan_meta_seg_ = 0;
    scan_meta_slab_ = 0;
    scan_meta_page_ = 0;
    scan_scanned_meta_ = 0;
    scan_total_meta_ = total_meta_pages;
    scan_scanned_data_ = 0;
    scan_total_data_ = total_data_pages;
    scan_corrupt_ = 0;
    scan_orphan_ = 0;
    scan_expired_ = 0;
    scan_stale_prealloc_ = 0;
    scanner_referenced_values_.clear();
    scan_completed_ = (!opts_.async_page_scanner || total_meta_pages == 0);
  }

  if (!opts_.async_page_scanner && total_meta_pages > 0) {
    // Run eager full scan before serving if caller requested synchronous mode.
    {
      std::lock_guard<std::mutex> lk(scan_mu_);
      scan_completed_ = false;
    }
    while (!scan_progress().completed) {
      (void)run_page_scan_step(65536, now);
    }
  }

  return 0;
}

// ==================== Subset Views + WAL Protected Mutations ================

void CacheInstance::ttl_index_add_locked(Subset *ss, MemTransEntry entry,
                                         uint32_t expire_ts) {
  if (!ss || !entry.valid() || expire_ts == 0) return;
  auto ex = ss->ttl_item_to_it.find(entry.raw);
  if (ex != ss->ttl_item_to_it.end()) {
    ss->ttl_expire_to_item.erase(ex->second);
    ss->ttl_item_to_it.erase(ex);
  }
  auto it = ss->ttl_expire_to_item.emplace(expire_ts, entry.raw);
  ss->ttl_item_to_it.emplace(entry.raw, it);
}

void CacheInstance::ttl_index_remove_locked(Subset *ss, MemTransEntry entry) {
  if (!ss || !entry.valid()) return;
  auto ex = ss->ttl_item_to_it.find(entry.raw);
  if (ex != ss->ttl_item_to_it.end()) {
    ss->ttl_expire_to_item.erase(ex->second);
    ss->ttl_item_to_it.erase(ex);
  }
}

void CacheInstance::access_view_insert_locked(Subset *ss, uint32_t bucket,
                                              MemTransEntry entry) {
  CacheItem *it = resolve_item(entry);
  if (!it) return;
  MemTransEntry old_head = ss->buckets[bucket];
  // Log before-image of bucket head into UndoJournal (doc §6.1.3).
  ss->wal.log_before_write(kWalRegionAccessBuckets,
                           static_cast<uint64_t>(bucket) * sizeof(MemTransEntry),
                           &old_head, sizeof(old_head));
  __atomic_store_n(&it->access_hook.raw, old_head.raw, __ATOMIC_RELEASE);
  __atomic_store_n(&ss->buckets[bucket].raw, entry.raw, __ATOMIC_RELEASE);
}

void CacheInstance::access_view_remove_locked(Subset *ss, uint32_t bucket,
                                              MemTransEntry entry) {
  MemTransEntry cur = ss->buckets[bucket];
  MemTransEntry prev = MemTransEntry::Invalid();
  uint32_t guard = 0;
  while (cur.valid() && guard < 1024) {
    CacheItem *it = resolve_item(cur);
    if (!it) return;
    if (cur == entry) {
      MemTransEntry next = it->access_hook;
      if (!prev.valid()) {
        ss->wal.log_before_write(
            kWalRegionAccessBuckets,
            static_cast<uint64_t>(bucket) * sizeof(MemTransEntry), &cur,
            sizeof(cur));
        __atomic_store_n(&ss->buckets[bucket].raw, next.raw, __ATOMIC_RELEASE);
      } else {
        CacheItem *pit = resolve_item(prev);
        if (pit) {
          uint64_t seg_off = static_cast<uint64_t>(
              reinterpret_cast<uint8_t *>(&pit->access_hook) -
              static_cast<uint8_t *>(meta_segments_[prev.segment_id()]->file.addr));
          ss->wal.log_before_write(kWalRegionMetaSegBase + prev.segment_id(),
                                   seg_off, &pit->access_hook,
                                   sizeof(pit->access_hook));
          __atomic_store_n(&pit->access_hook.raw, next.raw, __ATOMIC_RELEASE);
        }
      }
      __atomic_store_n(&it->access_hook.raw, MemTransEntry::Invalid().raw,
                       __ATOMIC_RELEASE);
      return;
    }
    prev = cur;
    cur = it->access_hook;
    ++guard;
  }
}

MemTransEntry CacheInstance::access_view_find_locked(
    Subset *ss, uint32_t bucket, std::string_view scope, std::string_view key,
    std::string_view version) const {
  MemTransEntry cur = ss->buckets[bucket];
  uint32_t guard = 0;
  while (cur.valid() && guard < 1024) {
    CacheItem *it = resolve_item(cur);
    if (!it) break;
    if (item_key(it) == key && item_scope(it) == scope &&
        (version.empty() || item_version(it) == version)) {
      return cur;
    }
    cur = it->access_hook;
    ++guard;
  }
  return MemTransEntry::Invalid();
}

void CacheInstance::evict_view_push_tail_locked(Subset *ss, MemTransEntry entry,
                                                uint8_t list_kind) {
  CacheItem *it = resolve_item(entry);
  if (!it) return;

  MemTransEntry *head = &ss->ctl->warm_head;
  MemTransEntry *tail = &ss->ctl->warm_tail;
  uint64_t *cnt = &ss->ctl->warm_count;
  if (list_kind == kListHot) {
    head = &ss->ctl->hot_head;
    tail = &ss->ctl->hot_tail;
    cnt = &ss->ctl->hot_count;
  } else if (list_kind == kListNsTime) {
    head = &ss->ctl->time_head;
    tail = &ss->ctl->time_tail;
    cnt = &ss->ctl->time_count;
  }

  // Log ctl anchor before-image into UndoJournal.
  ss->wal.log_before_write(kWalRegionSubsetCtl, 0, ss->ctl,
                           sizeof(SubsetControlHdr));

  it->evict_prev = *tail;
  it->evict_next = MemTransEntry::Invalid();
  it->list_kind = list_kind;
  if (tail->valid()) {
    CacheItem *tit = resolve_item(*tail);
    if (tit) {
      uint64_t seg_off = static_cast<uint64_t>(
          reinterpret_cast<uint8_t *>(&tit->evict_next) -
          static_cast<uint8_t *>(meta_segments_[tail->segment_id()]->file.addr));
      ss->wal.log_before_write(kWalRegionMetaSegBase + tail->segment_id(),
                               seg_off, &tit->evict_next,
                               sizeof(tit->evict_next));
      tit->evict_next = entry;
    }
  } else {
    *head = entry;
  }
  *tail = entry;
  *cnt += 1;
}

void CacheInstance::evict_view_remove_locked(Subset *ss, MemTransEntry entry) {
  CacheItem *it = resolve_item(entry);
  if (!it || it->list_kind == kListNone) return;

  MemTransEntry *head = &ss->ctl->warm_head;
  MemTransEntry *tail = &ss->ctl->warm_tail;
  uint64_t *cnt = &ss->ctl->warm_count;
  if (it->list_kind == kListHot) {
    head = &ss->ctl->hot_head;
    tail = &ss->ctl->hot_tail;
    cnt = &ss->ctl->hot_count;
  } else if (it->list_kind == kListNsTime) {
    head = &ss->ctl->time_head;
    tail = &ss->ctl->time_tail;
    cnt = &ss->ctl->time_count;
  }

  ss->wal.log_before_write(kWalRegionSubsetCtl, 0, ss->ctl,
                           sizeof(SubsetControlHdr));

  if (it->evict_prev.valid()) {
    CacheItem *pit = resolve_item(it->evict_prev);
    if (pit) {
      uint64_t seg_off = static_cast<uint64_t>(
          reinterpret_cast<uint8_t *>(&pit->evict_next) -
          static_cast<uint8_t *>(
              meta_segments_[it->evict_prev.segment_id()]->file.addr));
      ss->wal.log_before_write(kWalRegionMetaSegBase + it->evict_prev.segment_id(),
                               seg_off, &pit->evict_next,
                               sizeof(pit->evict_next));
      pit->evict_next = it->evict_next;
    }
  } else if (*head == entry) {
    *head = it->evict_next;
  }

  if (it->evict_next.valid()) {
    CacheItem *nit = resolve_item(it->evict_next);
    if (nit) {
      uint64_t seg_off = static_cast<uint64_t>(
          reinterpret_cast<uint8_t *>(&nit->evict_prev) -
          static_cast<uint8_t *>(
              meta_segments_[it->evict_next.segment_id()]->file.addr));
      ss->wal.log_before_write(kWalRegionMetaSegBase + it->evict_next.segment_id(),
                               seg_off, &nit->evict_prev,
                               sizeof(nit->evict_prev));
      nit->evict_prev = it->evict_prev;
    }
  } else if (*tail == entry) {
    *tail = it->evict_prev;
  }

  it->evict_prev = MemTransEntry::Invalid();
  it->evict_next = MemTransEntry::Invalid();
  it->list_kind = kListNone;
  if (*cnt > 0) *cnt -= 1;
}

// ==================== Subset Page Alloc / Free / Evict ======================

void CacheInstance::free_page_in_subset_locked(Subset *ss,
                                               MemTransEntry entry) {
  SlabObj *slab = resolve_slab(entry);
  if (!slab || !slab->hdr || entry.page_id() >= slab->hdr->page_count) return;

  const uint32_t pid = entry.page_id();
  if (((slab->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) return;

  // Mark MemoryPageHdr free before clearing slab bitmap.
  MemoryPageHdr *ph = resolve_page(entry);
  if (ph) {
    ph->magic_type_status = pack_page_magic(PageType::kFree, slab->hdr->class_id);
    ph->checksum = compute_page_hdr_checksum(*ph);
  }
  slab->bitmap[pid / 64] &= ~(1ULL << (pid % 64));

  if (slab->needs_lazy_scan && pid >= slab->bitmap_scan_idx) {
    slab->freed_before_scan.insert(pid);
    slab->free_stack.push_back(pid);
    slab->free_pages += 1;
  } else {
    slab->free_stack.push_back(pid);
    slab->free_pages += 1;
    if (slab->allocated_pages > 0) slab->allocated_pages -= 1;
  }

  // If slab became completely empty (and this class has >1 slab OR during
  // shrink), return slab to Global MemoryAllocator (doc §6.1.1)!
  if (!slab->needs_lazy_scan && slab->allocated_pages == 0) {
    auto &cls = slab->is_meta ? ss->meta_classes[slab->hdr->class_id]
                              : ss->data_classes[slab->hdr->class_id];
    if (cls.slabs.size() > 1) {
      auto it = std::find(cls.slabs.begin(), cls.slabs.end(), slab);
      if (it != cls.slabs.end()) {
        cls.slabs.erase(it);
        free_slab_to_global(slab);
      }
    }
  }
}

void CacheInstance::free_value_chain_locked(Subset *ss,
                                            MemTransEntry head_entry) {
  MemTransEntry cur = head_entry;
  uint32_t guard = 0;
  while (cur.valid() && guard < 4096) {
    ValuePayloadHdr *vh = resolve_value_hdr(cur);
    MemTransEntry next = vh ? vh->next_position : MemTransEntry::Invalid();
    free_page_in_subset_locked(ss, cur);
    cur = next;
    ++guard;
  }
}

void CacheInstance::remove_item_locked(Subset *ss, MemTransEntry item_entry,
                                       EvictedItem *evicted_out,
                                       bool is_ttl_expire) {
  CacheItem *it = resolve_item(item_entry);
  if (!it) return;

  // Begin seqlock odd transition so any concurrent reader retries cleanly.
  uint64_t s = shm_load_u64(&it->seq);
  shm_store_u64(&it->seq, (s | 1ULL));

  const std::string_view ksv = item_key(it);
  const std::string_view scsv = item_scope(it);
  const uint32_t bucket = bucket_for_key(hash_key(scsv, ksv));

  // Optional CopyOnEvict capture BEFORE freeing Value pages!
  if (!is_ttl_expire && evicted_out != nullptr && it->value_size > 0) {
    evicted_out->scope.assign(scsv.data(), scsv.size());
    evicted_out->key.assign(ksv.data(), ksv.size());
    std::string_view vsv = item_version(it);
    evicted_out->version.assign(vsv.data(), vsv.size());
    evicted_out->file_size = it->file_size;
    evicted_out->block_index = it->block_index;
    evicted_out->payload.resize(static_cast<size_t>(it->value_size));
    if (!read_value_chain(this, it, 0, evicted_out->payload.data(),
                          evicted_out->payload.size(), /*verify_crc=*/false)) {
      evicted_out->payload.clear();
    }
  }

  // Crash-safe deletion order:
  //   1. Remove from EvictView FIRST
  //   2. Remove from AccessView LAST
  //   3. Free Value pages & Meta page
  ss->wal.begin_tx();
  evict_view_remove_locked(ss, item_entry);
  access_view_remove_locked(ss, bucket, item_entry);
  if (ss->ctl->item_count > 0) ss->ctl->item_count -= 1;
  if (ss->ctl->data_used_bytes >= it->value_size) {
    ss->ctl->data_used_bytes -= it->value_size;
  } else {
    ss->ctl->data_used_bytes = 0;
  }
  const uint64_t meta_sz = sizeof(CacheItem) + it->key_size + it->version_size +
                           it->scope_size;
  if (ss->ctl->meta_used_bytes >= meta_sz) {
    ss->ctl->meta_used_bytes -= meta_sz;
  } else {
    ss->ctl->meta_used_bytes = 0;
  }
  ss->wal.commit_tx();

  ttl_index_remove_locked(ss, item_entry);
  if (it->scope_hash != 0 && it->value_size > 0) {
    add_ns_usage(it->scope_hash, -static_cast<int64_t>(it->value_size));
  }

  // Deferred reclaim on pinned entries:
  // If zero-copy readers currently pin this item (pin_count > 0), it is
  // ALREADY unlinked from AccessView/EvictView/TTLReaper above so zero new
  // readers can ever observe stale bytes; mark kItemFlagPendingDelete and
  // reclaim Meta + Value pages the instant the last pin drops in release_pin()
  // or get()!
  if (shm_load_u32(&it->pin_count) > 0) {
    __atomic_fetch_or(&it->flags,
                      static_cast<uint16_t>(kItemFlagPendingDelete),
                      __ATOMIC_RELEASE);
    shm_store_u64(&it->seq, (s | 1ULL) + 1ULL);
  } else {
    MemTransEntry val_head = it->value_position;
    it->value_position = MemTransEntry::Invalid();
    // Leave seq odd while page is free so concurrent PROT_READ ShortCircuit
    // readers immediately detect invalidation/reuse without ABA!
    shm_store_u64(&it->seq, (s | 1ULL));

    free_value_chain_locked(ss, val_head);
    free_page_in_subset_locked(ss, item_entry);
  }

  evictions_.fetch_add(1, std::memory_order_relaxed);
  ss->evict_cnt.fetch_add(1, std::memory_order_relaxed);
  if (is_ttl_expire) {
    ttl_evictions_.fetch_add(1, std::memory_order_relaxed);
    ss->ttl_cnt.fetch_add(1, std::memory_order_relaxed);
  }
}

bool CacheInstance::evict_one_in_subset_locked(Subset *ss,
                                               bool is_meta_pressure,
                                               uint32_t target_class_id,
                                               uint64_t prefer_scope_hash,
                                               EvictedItem *evicted_out) {
  const uint32_t now = current_sec();
  auto matches_class = [&](CacheItem *it) -> bool {
    if (is_meta_pressure) {
      SlabObj *ms = resolve_slab(
          MemTransEntry::Make(true, 0, 0, 0));  // unused placeholder
      (void)ms;
      const size_t mlen =
          sizeof(CacheItem) + it->key_size + it->version_size + it->scope_size;
      return class_id_for_size(mlen) == target_class_id;
    }
    if (!it->value_position.valid()) return false;
    SlabObj *vs = resolve_slab(it->value_position);
    return vs && vs->hdr && vs->hdr->class_id == target_class_id;
  };

  // 1. Expired entries from TTLReaper FIRST (preferring matching class).
  for (int pass = 0; pass < 2; ++pass) {
    for (auto it = ss->ttl_expire_to_item.begin();
         it != ss->ttl_expire_to_item.end() && it->first <= now; ++it) {
      MemTransEntry ent{it->second};
      CacheItem *ci = resolve_item(ent);
      if (!ci || shm_load_u32(&ci->pin_count) != 0) continue;
      if (pass == 0 && !matches_class(ci)) continue;
      remove_item_locked(ss, ent, nullptr, /*is_ttl_expire=*/true);
      return true;
    }
  }

  // 2. Scan TimeEvictView -> warmFIFO/LRU -> hotLRU:
  //    Pass 0: matching class (+ matching scope if requested)
  //    Pass 1: matching class (any scope)
  //    Pass 2: any class (frees slabs across classes to allow rebalance!)
  auto scan_list = [&](MemTransEntry head, bool require_class,
                       uint64_t require_scope) -> bool {
    MemTransEntry cur = head;
    uint32_t scanned = 0;
    while (cur.valid() && scanned < 256) {
      CacheItem *ci = resolve_item(cur);
      if (!ci) break;
      MemTransEntry next = ci->evict_next;
      if (shm_load_u32(&ci->pin_count) == 0) {
        bool exp = is_item_expired(ci, now);
        if (exp || ((!require_class || matches_class(ci)) &&
                    (require_scope == 0 || ci->scope_hash == require_scope))) {
          remove_item_locked(ss, cur, exp ? nullptr : evicted_out, exp);
          return true;
        }
      }
      cur = next;
      ++scanned;
    }
    return false;
  };

  if (prefer_scope_hash != 0) {
    if (scan_list(ss->ctl->time_head, true, prefer_scope_hash)) return true;
    if (scan_list(ss->ctl->warm_head, true, prefer_scope_hash)) return true;
    if (scan_list(ss->ctl->hot_head, true, prefer_scope_hash)) return true;
  }
  if (scan_list(ss->ctl->time_head, true, 0)) return true;
  if (scan_list(ss->ctl->warm_head, true, 0)) return true;
  if (scan_list(ss->ctl->hot_head, true, 0)) return true;

  // Cross-class eviction fallback: evicting an item from another class can
  // empty a slab so Global MemoryAllocator reassigns it to `target_class_id`!
  if (scan_list(ss->ctl->time_head, false, 0)) return true;
  if (scan_list(ss->ctl->warm_head, false, 0)) return true;
  return scan_list(ss->ctl->hot_head, false, 0);
}

// HighUtilPageAllocateStrategy (high-utilization slab allocation):
// Picks the non-full slab with the FEWEST free pages (highest utilization) so
// sparsely-used slabs drain and return to Global MemoryAllocator!
MemTransEntry CacheInstance::alloc_page_in_subset_locked(
    Subset *ss, bool is_meta, uint32_t class_id, uint64_t prefer_scope_hash,
    EvictedItem *evicted_out) {
  auto &cls = is_meta ? ss->meta_classes[class_id] : ss->data_classes[class_id];

  auto try_pick_from_existing = [&]() -> MemTransEntry {
    SlabObj *best = nullptr;
    for (SlabObj *sl : cls.slabs) {
      if (sl->free_stack.empty() && sl->needs_lazy_scan) {
        lazy_scan_slab_bitmap(sl);
      }
      if (sl->free_stack.empty()) continue;
      if (!best || sl->free_pages < best->free_pages) {
        best = sl;
      }
    }
    if (!best) return MemTransEntry::Invalid();

    uint32_t pid = best->free_stack.back();
    best->free_stack.pop_back();
    if (best->free_pages > 0) best->free_pages -= 1;
    best->allocated_pages += 1;
    best->bitmap[pid / 64] |= (1ULL << (pid % 64));
    MemTransEntry ent =
        MemTransEntry::Make(is_meta, best->segment_id, best->slab_id, pid);
    MemoryPageHdr *ph = resolve_page(ent);
    if (ph) {
      ph->magic_type_status =
          pack_page_magic(PageType::kPreallocated, class_id);
      ph->seg_slab = pack_seg_slab(best->segment_id, best->slab_id);
      ph->page_id = pid;
      ph->checksum = compute_page_hdr_checksum(*ph);
    }
    return ent;
  };

  // Try obtaining a new slab from Global MemoryAllocator; if the global pool
  // is at its segment ceiling, reclaim any completely empty slab from another
  // MemoryClass in this subset so cross-class shifts (e.g. 256B -> 4MiB) never
  // hit false -ENOSPC!
  auto try_alloc_slab_with_reclaim = [&]() -> SlabObj * {
    if (SlabObj *s =
            alloc_slab_from_global(is_meta, ss->subset_id, class_id)) {
      return s;
    }
    auto &classes = is_meta ? ss->meta_classes : ss->data_classes;
    for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
      if (c == class_id) continue;
      auto &slabs = classes[c].slabs;
      for (auto it = slabs.begin(); it != slabs.end(); ++it) {
        SlabObj *sl = *it;
        if (sl->needs_lazy_scan) {
          while (sl->needs_lazy_scan) lazy_scan_slab_bitmap(sl);
        }
        if (sl->allocated_pages == 0) {
          slabs.erase(it);
          free_slab_to_global(sl);
          return alloc_slab_from_global(is_meta, ss->subset_id, class_id);
        }
      }
    }
    return nullptr;
  };

  // Fast path: allocate from existing highest-utilization slab.
  MemTransEntry ent = try_pick_from_existing();
  if (ent.valid()) return ent;

  // Try obtaining a new slab from Global MemoryAllocator.
  if (SlabObj *new_slab = try_alloc_slab_with_reclaim()) {
    cls.slabs.push_back(new_slab);
    return try_pick_from_existing();
  }

  // Pool is full -> atomic eviction inside cache (avoiding caller-side
  // k_rc_evict_all_hold assertion!). Retry up to 32 evictions to free a page
  // or drain a cross-class slab back to Global MemoryAllocator.
  for (int attempt = 0; attempt < 32; ++attempt) {
    if (!evict_one_in_subset_locked(ss, is_meta, class_id, prefer_scope_hash,
                                    attempt == 0 ? evicted_out : nullptr)) {
      break;
    }
    ent = try_pick_from_existing();
    if (ent.valid()) return ent;
    if (SlabObj *new_slab = try_alloc_slab_with_reclaim()) {
      cls.slabs.push_back(new_slab);
      return try_pick_from_existing();
    }
  }
  return MemTransEntry::Invalid();
}

void CacheInstance::enforce_namespace_quota(uint64_t scope_hash,
                                            uint64_t incoming_bytes,
                                            uint64_t quota_bytes) {
  if (scope_hash == 0 || quota_bytes == 0) return;
  auto cur_used = [&]() -> uint64_t {
    std::lock_guard<std::mutex> lk(ns_mu_);
    auto it = ns_usage_.find(scope_hash);
    return it != ns_usage_.end() ? it->second : 0;
  };
  if (cur_used() + incoming_bytes <= quota_bytes) return;

  for (int pass = 0; pass < 3 && cur_used() + incoming_bytes > quota_bytes;
       ++pass) {
    for (auto &ss : subsets_) {
      if (cur_used() + incoming_bytes <= quota_bytes) break;
      std::lock_guard<std::mutex> lk(ss->mu);
      MemTransEntry head = (pass == 0)   ? ss->ctl->time_head
                           : (pass == 1) ? ss->ctl->warm_head
                                         : ss->ctl->hot_head;
      MemTransEntry cur = head;
      uint32_t guard = 0;
      while (cur.valid() && guard < 256 &&
             cur_used() + incoming_bytes > quota_bytes) {
        CacheItem *ci = resolve_item(cur);
        if (!ci) break;
        MemTransEntry next = ci->evict_next;
        if (ci->scope_hash == scope_hash && shm_load_u32(&ci->pin_count) == 0) {
          remove_item_locked(ss.get(), cur, nullptr, false);
          quota_evictions_.fetch_add(1, std::memory_order_relaxed);
        }
        cur = next;
        ++guard;
      }
    }
  }
}

// ==================== Read Value Chain (Single or >4 MiB Chained) ===========

bool CacheInstance::read_value_chain(const CacheInstance *self,
                                     const CacheItem *it, uint64_t offset,
                                     void *dst, size_t len, bool verify_crc) {
  if (!self || !it) return false;
  if (it->value_size == 0) return len == 0;
  if (offset > it->value_size) return false;

  uint32_t running_crc = 0;
  uint64_t cur_off = 0;
  size_t copied = 0;
  MemTransEntry cur = it->value_position;
  uint32_t hops = 0;
  const uint64_t total = it->value_size;

  while (cur.valid() && cur_off < total && hops < 4096) {
    SlabObj *sl = self->resolve_slab(cur);
    ValuePayloadHdr *vh = self->resolve_value_hdr(cur);
    if (!sl || !sl->hdr || !vh) return false;
    const uint64_t chunk_cap = sl->hdr->class_size;
    const uint64_t chunk_len = std::min<uint64_t>(chunk_cap, total - cur_off);
    const char *chunk_ptr =
        reinterpret_cast<const char *>(vh) + sizeof(ValuePayloadHdr);

    if (verify_crc) {
      running_crc = tiered_crc32c(chunk_ptr, static_cast<size_t>(chunk_len),
                                  running_crc);
    }
    if (dst && len > 0 && copied < len && cur_off + chunk_len > offset) {
      uint64_t local_start = (offset > cur_off) ? (offset - cur_off) : 0;
      uint64_t avail = chunk_len - local_start;
      size_t take = std::min<size_t>(len - copied, static_cast<size_t>(avail));
      std::memcpy(static_cast<char *>(dst) + copied, chunk_ptr + local_start,
                  take);
      copied += take;
    }

    cur_off += chunk_len;
    cur = vh->next_position;
    ++hops;
  }

  if (cur_off != total) return false;
  if (verify_crc && running_crc != it->value_crc) return false;
  return true;
}

// ==================== Public KV / File-Block Operations =====================

int CacheInstance::put(std::string_view scope, std::string_view key,
                       std::string_view version, const void *data, size_t len,
                       const PutOptions &opts) {
  if (!initialized() || key.empty() || (!data && len > 0)) return -EINVAL;
  if (read_only_) return -EROFS;
  if (key.size() > 65535u || version.size() > 65535u || scope.size() > 65535u) {
    return -E2BIG;
  }
  const size_t meta_need =
      sizeof(CacheItem) + key.size() + version.size() + scope.size();
  if (meta_need > kMaxClassSize) return -E2BIG;

  const uint64_t sc_hash = hash_scope(scope);
  const NamespacePolicy pol = effective_ns_policy(sc_hash, &opts);
  if (pol.quota_bytes > 0 && len > 0) {
    enforce_namespace_quota(sc_hash, len, pol.quota_bytes);
  }

  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t meta_cid = class_id_for_size(meta_need);
  const uint32_t now = current_sec();
  const uint32_t expire_ts = pol.ttl_sec > 0 ? (now + pol.ttl_sec) : 0u;
  const uint32_t payload_crc =
      (opts_.enable_crc32c && len > 0) ? tiered_crc32c(data, len) : 0u;

  EvictedItem evicted;
  bool want_evict_cb = false;
  {
    std::lock_guard<std::mutex> lk(cb_mu_);
    want_evict_cb = static_cast<bool>(evict_cb_);
  }

  {
    std::lock_guard<std::mutex> lk(ss->mu);

    // Replace existing identical (scope, key, version) first (doc §6.1.11.3).
    // Even if pinned, unlink immediately (deferred reclaim on unpin) so fresh
    // writes are never shadowed by stale bytes!
    MemTransEntry existing =
        access_view_find_locked(ss, bucket, scope, key, version);
    if (existing.valid()) {
      remove_item_locked(ss, existing, nullptr, false);
    }

    // Allocate Meta page first so Value pages can store Key back-pointer!
    MemTransEntry meta_ent = alloc_page_in_subset_locked(
        ss, /*is_meta=*/true, meta_cid, pol.quota_bytes > 0 ? sc_hash : 0,
        want_evict_cb ? &evicted : nullptr);
    if (!meta_ent.valid()) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return -ENOSPC;
    }

    // Allocate Data page(s): single page if <= 4 MiB, or Chained list if > 4 MiB!
    MemTransEntry val_head = MemTransEntry::Invalid();
    MemTransEntry val_prev = MemTransEntry::Invalid();
    size_t written = 0;
    bool is_chained = (len > kMaxClassSize);
    while (written < len || (len == 0 && !val_head.valid())) {
      const size_t chunk = std::min<size_t>(kMaxClassSize, len - written);
      const uint32_t data_cid = class_id_for_size(chunk > 0 ? chunk : 1);
      ss->data_classes[data_cid].put_request_bytes += chunk;

      MemTransEntry dent = alloc_page_in_subset_locked(
          ss, /*is_meta=*/false, data_cid, pol.quota_bytes > 0 ? sc_hash : 0,
          (want_evict_cb && evicted.payload.empty()) ? &evicted : nullptr);
      if (!dent.valid()) {
        free_value_chain_locked(ss, val_head);
        free_page_in_subset_locked(ss, meta_ent);
        errors_.fetch_add(1, std::memory_order_relaxed);
        return -ENOSPC;
      }

      MemoryPageHdr *dph = resolve_page(dent);
      ValuePayloadHdr *vh = resolve_value_hdr(dent);
      vh->key_position = meta_ent;  // Doc §6.1.7 Key<->Value cross-check!
      vh->next_position = MemTransEntry::Invalid();
      if (chunk > 0) {
        std::memcpy(reinterpret_cast<char *>(vh) + sizeof(ValuePayloadHdr),
                    static_cast<const char *>(data) + written, chunk);
      }
      dph->magic_type_status = pack_page_magic(
          is_chained ? PageType::kChainedData : PageType::kValueData, data_cid);
      dph->checksum = compute_page_hdr_checksum(*dph);

      if (!val_head.valid()) {
        val_head = dent;
      } else {
        resolve_value_hdr(val_prev)->next_position = dent;
      }
      val_prev = dent;
      written += chunk;
      if (len == 0) break;
    }

    // Populate CacheItem in Meta page with strictly monotonic odd->even seqlock
    // so concurrent cross-process PROT_READ ShortCircuit readers never see ABA!
    CacheItem *ci = resolve_item(meta_ent);
    const uint64_t prev_seq = shm_load_u64(&ci->seq);
    uint64_t odd_seq = (prev_seq | 1ULL) + 2ULL;
    uint64_t even_seq = odd_seq + 1ULL;
    if (even_seq == 0) {
      odd_seq = 1ULL;
      even_seq = 2ULL;
    }
    shm_store_u64(&ci->seq, odd_seq);
    std::memset(reinterpret_cast<uint8_t *>(ci) + sizeof(uint64_t), 0,
                sizeof(CacheItem) - sizeof(uint64_t));
    ci->pin_count = 0;
    ci->access_time = now;
    ci->access_hook = MemTransEntry::Invalid();
    ci->evict_prev = MemTransEntry::Invalid();
    ci->evict_next = MemTransEntry::Invalid();
    ci->ns_prev = MemTransEntry::Invalid();
    ci->ns_next = MemTransEntry::Invalid();
    ci->value_position = val_head;
    ci->create_time = now;
    ci->expire_time = expire_ts;
    ci->idle_ttl_sec = pol.idle_ttl_sec;
    ci->value_crc = payload_crc;
    ci->key_size = static_cast<uint16_t>(key.size());
    ci->version_size = static_cast<uint16_t>(version.size());
    ci->scope_size = static_cast<uint16_t>(scope.size());
    ci->subset_id = static_cast<uint16_t>(ss_id);
    ci->value_size = len;
    ci->scope_hash = sc_hash;
    ci->file_size = opts.file_size;
    ci->block_index = opts.block_index;
    ci->flags = static_cast<uint16_t>(kItemFlagVerified |
                                      (is_chained ? kItemFlagChained : 0u));
    ci->list_kind = kListNone;
    ci->hit_count = 0;
    std::memcpy(ci->key_data, key.data(), key.size());
    if (!version.empty()) {
      std::memcpy(ci->key_data + key.size(), version.data(), version.size());
    }
    if (!scope.empty()) {
      std::memcpy(ci->key_data + key.size() + version.size(), scope.data(),
                  scope.size());
    }
    ci->meta_crc = compute_item_crc(ci);
    // Release-publish even seqlock BEFORE exposing meta_ent in AccessView!
    shm_store_u64(&ci->seq, even_seq);

    MemoryPageHdr *mph = resolve_page(meta_ent);
    mph->magic_type_status = pack_page_magic(PageType::kKeyMeta, meta_cid);
    mph->checksum = compute_page_hdr_checksum(*mph);

    // Crash-safe insertion order:
    //   AccessView FIRST -> EvictView (or Namespace TimeEvictView) SECOND!
    const uint8_t target_list =
        (pol.use_time_evict && expire_ts > 0) ? kListNsTime : kListWarm;
    ss->wal.begin_tx();
    access_view_insert_locked(ss, bucket, meta_ent);
    evict_view_push_tail_locked(ss, meta_ent, target_list);
    ss->ctl->item_count += 1;
    ss->ctl->data_used_bytes += len;
    ss->ctl->meta_used_bytes += meta_need;
    ss->wal.commit_tx();

    if (expire_ts > 0) {
      ttl_index_add_locked(ss, meta_ent, expire_ts);
    }
    if (sc_hash != 0 && len > 0) {
      add_ns_usage(sc_hash, static_cast<int64_t>(len));
    }
  }

  if (want_evict_cb && !evicted.payload.empty()) {
    EvictCallback cb;
    {
      std::lock_guard<std::mutex> lk(cb_mu_);
      cb = evict_cb_;
    }
    if (cb) cb(evicted);
  }

  puts_.fetch_add(1, std::memory_order_relaxed);
  ss->put_cnt.fetch_add(1, std::memory_order_relaxed);
  bytes_written_.fetch_add(len, std::memory_order_relaxed);
  return 0;
}

ssize_t CacheInstance::get(std::string_view scope, std::string_view key,
                           std::string_view version, uint64_t offset, void *dst,
                           size_t len) {
  if (!initialized() || key.empty() || (!dst && len > 0)) return -EINVAL;
  if (len == 0) return 0;
  if (read_only_) {
    return get_lockfree_seqlock(scope, key, version, offset, dst, len);
  }

  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();

  MemTransEntry item_ent = MemTransEntry::Invalid();
  CacheItem *ci = nullptr;
  uint64_t seq1 = 0;
  size_t to_copy = 0;

  {
    std::lock_guard<std::mutex> lk(ss->mu);
    item_ent = access_view_find_locked(ss, bucket, scope, key, version);
    if (!item_ent.valid()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    ci = resolve_item(item_ent);
    if (!ci) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    seq1 = shm_load_u64(&ci->seq);
    if ((seq1 & 1ULL) != 0 || ci->meta_crc != compute_item_crc(ci)) {
      crc_errors_.fetch_add(1, std::memory_order_relaxed);
      if (shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, item_ent, nullptr, false);
      }
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }

    // Read-path lazy TTL expiration:
    if (is_item_expired(ci, now)) {
      if (shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, item_ent, nullptr, /*is_ttl_expire=*/true);
      }
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }

    if (offset >= ci->value_size) return 0;
    to_copy = std::min<size_t>(len, static_cast<size_t>(ci->value_size - offset));

    // Pin item before releasing subset lock so memcpy + CRC run lock-free!
    shm_fetch_add_u32(&ci->pin_count, 1);

    // Update EvictView according to configured policy (FIFO / LRU / 2Q):
    if (ci->list_kind != kListNsTime) {
      if (opts_.evict_policy == EvictPolicy::kLRU) {
        if (ss->ctl->warm_tail != item_ent) {
          ss->wal.begin_tx();
          evict_view_remove_locked(ss, item_ent);
          evict_view_push_tail_locked(ss, item_ent, kListWarm);
          ss->wal.commit_tx();
        }
      } else if (opts_.evict_policy == EvictPolicy::k2Q) {
        if (ci->list_kind == kListWarm) {
          if (ci->hit_count < 255) ci->hit_count += 1;
          if (ci->hit_count >= 1 &&
              (opts_.hot_promote_window_sec == 0 ||
               (now >= ci->access_time &&
                now - ci->access_time <= opts_.hot_promote_window_sec))) {
            ss->wal.begin_tx();
            evict_view_remove_locked(ss, item_ent);
            evict_view_push_tail_locked(ss, item_ent, kListHot);
            if (ss->ctl->hot_count > ss->ctl->hot_limit_items &&
                ss->ctl->hot_head.valid() && ss->ctl->hot_head != item_ent) {
              MemTransEntry dem = ss->ctl->hot_head;
              evict_view_remove_locked(ss, dem);
              evict_view_push_tail_locked(ss, dem, kListWarm);
            }
            ss->wal.commit_tx();
          }
        } else if (ci->list_kind == kListHot && ss->ctl->hot_tail != item_ent) {
          ss->wal.begin_tx();
          evict_view_remove_locked(ss, item_ent);
          evict_view_push_tail_locked(ss, item_ent, kListHot);
          ss->wal.commit_tx();
        }
      }
      // kFIFO intentionally does not reorder on Get (doc §6.1.2).
    }
    ci->access_time = now;
  }

  // Lock-free payload read + full CRC32C check + seqlock verification:
  const bool ok =
      read_value_chain(this, ci, offset, dst, to_copy, opts_.enable_crc32c);
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  const uint64_t seq2 = shm_load_u64(&ci->seq);
  release_pin(ss_id, item_ent);

  if (!ok || seq1 != seq2) {
    if (!ok) {
      crc_errors_.fetch_add(1, std::memory_order_relaxed);
      std::lock_guard<std::mutex> lk(ss->mu);
      if (shm_load_u64(&ci->seq) == seq1 &&
          shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, item_ent, nullptr, false);
      }
    }
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  hits_.fetch_add(1, std::memory_order_relaxed);
  ss->get_cnt.fetch_add(1, std::memory_order_relaxed);
  bytes_read_.fetch_add(to_copy, std::memory_order_relaxed);
  return static_cast<ssize_t>(to_copy);
}

bool CacheInstance::contains(std::string_view scope, std::string_view key,
                             std::string_view version) const {
  if (!initialized() || key.empty()) return false;
  if (read_only_) {
    return contains_lockfree_seqlock(scope, key, version);
  }
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();
  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry ent = access_view_find_locked(ss, bucket, scope, key, version);
  if (!ent.valid()) return false;
  CacheItem *ci = resolve_item(ent);
  return ci && !is_item_expired(ci, now);
}

int CacheInstance::remove(std::string_view scope, std::string_view key,
                          std::string_view version) {
  if (!initialized() || key.empty()) return -EINVAL;
  if (read_only_) return -EROFS;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry ent = access_view_find_locked(ss, bucket, scope, key, version);
  if (!ent.valid()) return -ENOENT;
  CacheItem *ci = resolve_item(ent);
  if (!ci) return -ENOENT;
  remove_item_locked(ss, ent, nullptr, false);
  return 0;
}

size_t CacheInstance::remove_prefix(std::string_view scope,
                                    std::string_view key_prefix,
                                    std::string_view version) {
  if (!initialized() || read_only_) return 0;
  size_t removed = 0;
  for (auto &ss : subsets_) {
    std::lock_guard<std::mutex> lk(ss->mu);
    for (uint32_t b = 0; b < buckets_per_subset_; ++b) {
      MemTransEntry cur = ss->buckets[b];
      uint32_t guard = 0;
      while (cur.valid() && guard < 1024) {
        CacheItem *ci = resolve_item(cur);
        if (!ci) break;
        MemTransEntry next = ci->access_hook;
        std::string_view ksv = item_key(ci);
        if (item_scope(ci) == scope && ksv.size() >= key_prefix.size() &&
            ksv.compare(0, key_prefix.size(), key_prefix) == 0 &&
            (version.empty() || item_version(ci) == version)) {
          remove_item_locked(ss.get(), cur, nullptr, false);
          ++removed;
        }
        cur = next;
        ++guard;
      }
    }
  }
  return removed;
}

void CacheInstance::clear() {
  if (!initialized() || read_only_) return;
  for (auto &ss : subsets_) {
    std::lock_guard<std::mutex> lk(ss->mu);
    for (uint32_t b = 0; b < buckets_per_subset_; ++b) {
      MemTransEntry cur = ss->buckets[b];
      uint32_t guard = 0;
      while (cur.valid() && guard < 1024) {
        CacheItem *ci = resolve_item(cur);
        if (!ci) break;
        MemTransEntry next = ci->access_hook;
        remove_item_locked(ss.get(), cur, nullptr, false);
        cur = next;
        ++guard;
      }
    }
  }
}

// ==================== 2-Phase PreAllocate & Zero-Copy Pin ===================

int CacheInstance::preallocate(std::string_view scope, std::string_view key,
                               size_t max_value_bytes, PreAllocHandle *out) {
  if (!initialized() || key.empty() || !out || max_value_bytes == 0 ||
      max_value_bytes > kMaxClassSize) {
    return -EINVAL;
  }
  if (read_only_) return -EROFS;
  const uint32_t ss_id = subset_for_key(scope, key);
  const uint32_t cid = class_id_for_size(max_value_bytes);
  const uint64_t sc_hash = hash_scope(scope);
  const NamespacePolicy pol = effective_ns_policy(sc_hash, nullptr);
  if (pol.quota_bytes > 0) {
    enforce_namespace_quota(sc_hash, max_value_bytes, pol.quota_bytes);
  }

  Subset *ss = subsets_[ss_id].get();
  EvictedItem evicted;
  bool want_cb = false;
  {
    std::lock_guard<std::mutex> lk(cb_mu_);
    want_cb = static_cast<bool>(evict_cb_);
  }

  MemTransEntry vent = MemTransEntry::Invalid();
  {
    std::lock_guard<std::mutex> lk(ss->mu);
    ss->data_classes[cid].put_request_bytes += max_value_bytes;
    vent = alloc_page_in_subset_locked(ss, /*is_meta=*/false, cid,
                                       pol.quota_bytes > 0 ? sc_hash : 0,
                                       want_cb ? &evicted : nullptr);
    if (!vent.valid()) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return -ENOSPC;
    }
    ValuePayloadHdr *vh = resolve_value_hdr(vent);
    // Record prealloc timestamp in key_position.raw temporarily for stale GC.
    vh->key_position = MemTransEntry{static_cast<uint64_t>(current_sec())};
    vh->next_position = MemTransEntry::Invalid();
  }

  if (want_cb && !evicted.payload.empty()) {
    EvictCallback cb;
    {
      std::lock_guard<std::mutex> lk(cb_mu_);
      cb = evict_cb_;
    }
    if (cb) cb(evicted);
  }

  out->owner_ = this;
  out->subset_id_ = ss_id;
  out->class_id_ = cid;
  out->value_entry_ = vent;
  out->data_ = resolve_value_data(vent);
  out->capacity_ = class_size_for_id(cid);
  return 0;
}

int CacheInstance::commit_preallocated(
    uint32_t subset_id, uint32_t class_id, MemTransEntry value_entry,
    std::string_view scope, std::string_view key, std::string_view version,
    size_t valid_bytes, const PutOptions &opts) {
  if (!initialized() || key.empty() || valid_bytes == 0 ||
      valid_bytes > class_size_for_id(class_id) ||
      key.size() > 65535u || version.size() > 65535u || scope.size() > 65535u) {
    abort_preallocated(subset_id, value_entry);
    return -EINVAL;
  }
  const size_t meta_need =
      sizeof(CacheItem) + key.size() + version.size() + scope.size();
  if (meta_need > kMaxClassSize) {
    abort_preallocated(subset_id, value_entry);
    return -E2BIG;
  }

  const uint64_t sc_hash = hash_scope(scope);
  const NamespacePolicy pol = effective_ns_policy(sc_hash, &opts);
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t meta_cid = class_id_for_size(meta_need);
  const uint32_t now = current_sec();
  const uint32_t expire_ts = pol.ttl_sec > 0 ? (now + pol.ttl_sec) : 0u;
  const char *vdata = resolve_value_data(value_entry);
  const uint32_t payload_crc =
      opts_.enable_crc32c ? tiered_crc32c(vdata, valid_bytes) : 0u;

  Subset *ss = subsets_[subset_id].get();
  {
    std::lock_guard<std::mutex> lk(ss->mu);

    MemTransEntry existing =
        access_view_find_locked(ss, bucket, scope, key, version);
    if (existing.valid()) {
      remove_item_locked(ss, existing, nullptr, false);
    }

    MemTransEntry meta_ent = alloc_page_in_subset_locked(
        ss, /*is_meta=*/true, meta_cid, pol.quota_bytes > 0 ? sc_hash : 0,
        nullptr);
    if (!meta_ent.valid()) {
      free_page_in_subset_locked(ss, value_entry);
      errors_.fetch_add(1, std::memory_order_relaxed);
      return -ENOSPC;
    }

    ValuePayloadHdr *vh = resolve_value_hdr(value_entry);
    vh->key_position = meta_ent;
    vh->next_position = MemTransEntry::Invalid();
    MemoryPageHdr *dph = resolve_page(value_entry);
    dph->magic_type_status = pack_page_magic(PageType::kValueData, class_id);
    dph->checksum = compute_page_hdr_checksum(*dph);

    CacheItem *ci = resolve_item(meta_ent);
    const uint64_t prev_seq = shm_load_u64(&ci->seq);
    uint64_t odd_seq = (prev_seq | 1ULL) + 2ULL;
    uint64_t even_seq = odd_seq + 1ULL;
    if (even_seq == 0) {
      odd_seq = 1ULL;
      even_seq = 2ULL;
    }
    shm_store_u64(&ci->seq, odd_seq);
    std::memset(reinterpret_cast<uint8_t *>(ci) + sizeof(uint64_t), 0,
                sizeof(CacheItem) - sizeof(uint64_t));
    ci->access_time = now;
    ci->access_hook = MemTransEntry::Invalid();
    ci->evict_prev = MemTransEntry::Invalid();
    ci->evict_next = MemTransEntry::Invalid();
    ci->ns_prev = MemTransEntry::Invalid();
    ci->ns_next = MemTransEntry::Invalid();
    ci->value_position = value_entry;
    ci->create_time = now;
    ci->expire_time = expire_ts;
    ci->idle_ttl_sec = pol.idle_ttl_sec;
    ci->value_crc = payload_crc;
    ci->key_size = static_cast<uint16_t>(key.size());
    ci->version_size = static_cast<uint16_t>(version.size());
    ci->scope_size = static_cast<uint16_t>(scope.size());
    ci->subset_id = static_cast<uint16_t>(subset_id);
    ci->value_size = valid_bytes;
    ci->scope_hash = sc_hash;
    ci->file_size = opts.file_size;
    ci->block_index = opts.block_index;
    ci->flags = static_cast<uint16_t>(kItemFlagVerified);
    std::memcpy(ci->key_data, key.data(), key.size());
    if (!version.empty()) {
      std::memcpy(ci->key_data + key.size(), version.data(), version.size());
    }
    if (!scope.empty()) {
      std::memcpy(ci->key_data + key.size() + version.size(), scope.data(),
                  scope.size());
    }
    ci->meta_crc = compute_item_crc(ci);
    shm_store_u64(&ci->seq, even_seq);

    MemoryPageHdr *mph = resolve_page(meta_ent);
    mph->magic_type_status = pack_page_magic(PageType::kKeyMeta, meta_cid);
    mph->checksum = compute_page_hdr_checksum(*mph);

    const uint8_t target_list =
        (pol.use_time_evict && expire_ts > 0) ? kListNsTime : kListWarm;
    ss->wal.begin_tx();
    access_view_insert_locked(ss, bucket, meta_ent);
    evict_view_push_tail_locked(ss, meta_ent, target_list);
    ss->ctl->item_count += 1;
    ss->ctl->data_used_bytes += valid_bytes;
    ss->ctl->meta_used_bytes += meta_need;
    ss->wal.commit_tx();

    if (expire_ts > 0) ttl_index_add_locked(ss, meta_ent, expire_ts);
    if (sc_hash != 0) add_ns_usage(sc_hash, static_cast<int64_t>(valid_bytes));
  }

  puts_.fetch_add(1, std::memory_order_relaxed);
  ss->put_cnt.fetch_add(1, std::memory_order_relaxed);
  bytes_written_.fetch_add(valid_bytes, std::memory_order_relaxed);
  return 0;
}

void CacheInstance::abort_preallocated(uint32_t subset_id,
                                       MemTransEntry value_entry) {
  if (!initialized() || subset_id >= subsets_.size() || !value_entry.valid()) {
    return;
  }
  Subset *ss = subsets_[subset_id].get();
  std::lock_guard<std::mutex> lk(ss->mu);
  free_page_in_subset_locked(ss, value_entry);
}

int CacheInstance::pin(std::string_view scope, std::string_view key,
                       std::string_view version, PinGuard *out) {
  if (!initialized() || key.empty() || !out) return -EINVAL;
  if (read_only_) return -EROFS;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();

  MemTransEntry item_ent = MemTransEntry::Invalid();
  CacheItem *ci = nullptr;
  bool is_chained = false;
  uint64_t vsize = 0;
  uint32_t vcrc = 0;
  const void *direct_ptr = nullptr;

  {
    std::lock_guard<std::mutex> lk(ss->mu);
    item_ent = access_view_find_locked(ss, bucket, scope, key, version);
    if (!item_ent.valid()) return -ENOENT;
    ci = resolve_item(item_ent);
    if (!ci || (shm_load_u64(&ci->seq) & 1ULL) != 0 ||
        ci->meta_crc != compute_item_crc(ci)) {
      return -ENOENT;
    }
    if (is_item_expired(ci, now)) {
      if (shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, item_ent, nullptr, true);
      }
      return -ENOENT;
    }
    ci->access_time = now;
    shm_fetch_add_u32(&ci->pin_count, 1);
    is_chained = ((ci->flags & kItemFlagChained) != 0);
    vsize = ci->value_size;
    vcrc = ci->value_crc;
    if (!is_chained) {
      direct_ptr = resolve_value_data(ci->value_position);
    }
  }

  if (is_chained) {
    std::string buf(static_cast<size_t>(vsize), '\0');
    bool ok = read_value_chain(this, ci, 0, buf.data(), buf.size(),
                               opts_.enable_crc32c);
    release_pin(ss_id, item_ent);
    if (!ok) {
      crc_errors_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    out->owner_ = nullptr;
    out->item_entry_ = MemTransEntry::Invalid();
    out->owned_chained_buf_ = std::move(buf);
    out->data_ = out->owned_chained_buf_.data();
    out->size_ = vsize;
    out->crc32c_ = vcrc;
    return 0;
  }

  if (opts_.enable_crc32c && vsize > 0 &&
      tiered_crc32c(direct_ptr, static_cast<size_t>(vsize)) != vcrc) {
    release_pin(ss_id, item_ent);
    crc_errors_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  out->owner_ = this;
  out->subset_id_ = ss_id;
  out->item_entry_ = item_ent;
  out->data_ = direct_ptr;
  out->size_ = vsize;
  out->crc32c_ = vcrc;
  return 0;
}

bool CacheInstance::find_data_segment_region(const void *ptr, void **base_out,
                                             size_t *size_out) const {
  if (!ptr || !base_out || !size_out) return false;
  const uintptr_t p = reinterpret_cast<uintptr_t>(ptr);
  std::lock_guard<std::mutex> lk(alloc_mu_);
  for (const auto &seg : data_segments_) {
    if (!seg || seg->released || !seg->file.addr || seg->file.size == 0) {
      continue;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(seg->file.addr);
    if (p >= base && p < base + seg->file.size) {
      *base_out = seg->file.addr;
      *size_out = seg->file.size;
      return true;
    }
  }
  return false;
}

void CacheInstance::release_pin(uint32_t subset_id,
                                MemTransEntry item_entry) {
  if (!initialized() || !item_entry.valid()) return;
  CacheItem *ci = resolve_item(item_entry);
  if (!ci) return;
  const uint32_t prev = shm_fetch_sub_u32(&ci->pin_count, 1);
  if (prev == 1 &&
      (__atomic_load_n(&ci->flags, __ATOMIC_ACQUIRE) &
       kItemFlagPendingDelete) != 0 &&
      subset_id < subsets_.size()) {
    Subset *ss = subsets_[subset_id].get();
    std::lock_guard<std::mutex> lk(ss->mu);
    if (shm_load_u32(&ci->pin_count) == 0 &&
        (__atomic_load_n(&ci->flags, __ATOMIC_ACQUIRE) &
         kItemFlagPendingDelete) != 0) {
      __atomic_fetch_and(&ci->flags,
                         static_cast<uint16_t>(~kItemFlagPendingDelete),
                         __ATOMIC_ACQ_REL);
      MemTransEntry val_head = ci->value_position;
      ci->value_position = MemTransEntry::Invalid();
      free_value_chain_locked(ss, val_head);
      free_page_in_subset_locked(ss, item_entry);
    }
  }
}

// ==================== Per-Key TTL API (doc §6.3 SetTTL/GetTTL) ==============

int CacheInstance::set_ttl(std::string_view scope, std::string_view key,
                           std::string_view version, uint32_t ttl_sec) {
  if (!initialized() || key.empty()) return -EINVAL;
  if (read_only_) return -EROFS;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();

  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry ent = access_view_find_locked(ss, bucket, scope, key, version);
  if (!ent.valid()) return -ENOENT;
  CacheItem *ci = resolve_item(ent);
  if (!ci) return -ENOENT;

  uint64_t s = shm_load_u64(&ci->seq);
  shm_store_u64(&ci->seq, (s | 1ULL));
  ci->expire_time = ttl_sec > 0 ? (now + ttl_sec) : 0u;
  ci->meta_crc = compute_item_crc(ci);
  shm_store_u64(&ci->seq, (s | 1ULL) + 1ULL);

  if (ci->expire_time > 0) {
    ttl_index_add_locked(ss, ent, ci->expire_time);
    has_any_ns_ttl_.store(true, std::memory_order_release);
  } else {
    ttl_index_remove_locked(ss, ent);
  }
  return 0;
}

int CacheInstance::get_ttl(std::string_view scope, std::string_view key,
                           std::string_view version,
                           int64_t *remaining_sec_out) const {
  if (!initialized() || key.empty() || !remaining_sec_out) return -EINVAL;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();

  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry ent = access_view_find_locked(ss, bucket, scope, key, version);
  if (!ent.valid()) return -ENOENT;
  CacheItem *ci = resolve_item(ent);
  if (!ci) return -ENOENT;
  if (ci->expire_time == 0) {
    *remaining_sec_out = -1;  // No absolute TTL
    return 0;
  }
  if (now >= ci->expire_time) return -ENOENT;
  *remaining_sec_out = static_cast<int64_t>(ci->expire_time - now);
  return 0;
}

// ==================== Time-Budgeted TTLReaper ===============================

size_t CacheInstance::reap_expired(size_t max_keys, uint64_t max_exec_us,
                                   uint32_t now_sec) {
  if (!initialized() || read_only_) return 0;
  const uint32_t now = now_sec > 0 ? now_sec : current_sec();
  const size_t key_budget =
      max_keys > 0 ? max_keys : std::max<size_t>(opts_.ttl_reap_max_keys, 64);
  const uint64_t time_budget =
      max_exec_us > 0 ? max_exec_us : opts_.ttl_reap_max_exec_us;
  const uint64_t start_us = steady_now_us();

  size_t reaped = 0;
  const uint32_t start_ss =
      reap_subset_cursor_.fetch_add(1, std::memory_order_relaxed) % subset_count_;

  for (uint32_t i = 0; i < subset_count_ && reaped < key_budget; ++i) {
    if (time_budget > 0 && steady_now_us() - start_us >= time_budget) break;
    Subset *ss = subsets_[(start_ss + i) % subset_count_].get();
    std::lock_guard<std::mutex> lk(ss->mu);

    // 1. O(1) amortized reap from volatile TTLReaper multimap head:
    while (!ss->ttl_expire_to_item.empty() && reaped < key_budget) {
      if (time_budget > 0 && steady_now_us() - start_us >= time_budget) break;
      auto it = ss->ttl_expire_to_item.begin();
      if (it->first > now) break;
      MemTransEntry ent{it->second};
      CacheItem *ci = resolve_item(ent);
      if (!ci) {
        ttl_index_remove_locked(ss, ent);
        continue;
      }
      if (shm_load_u32(&ci->pin_count) != 0) break;
      remove_item_locked(ss, ent, nullptr, /*is_ttl_expire=*/true);
      ++reaped;
    }

    // 2. TimeEvictView & sliding idle-TTL sweep at list heads:
    if (reaped < key_budget &&
        (opts_.default_idle_ttl_sec > 0 ||
         has_any_ns_ttl_.load(std::memory_order_acquire))) {
      MemTransEntry heads[3] = {ss->ctl->time_head, ss->ctl->warm_head,
                                ss->ctl->hot_head};
      for (int h = 0; h < 3 && reaped < key_budget; ++h) {
        MemTransEntry cur = heads[h];
        uint32_t checked = 0;
        while (cur.valid() && checked < 64 && reaped < key_budget) {
          if (time_budget > 0 && steady_now_us() - start_us >= time_budget) {
            break;
          }
          CacheItem *ci = resolve_item(cur);
          if (!ci) break;
          MemTransEntry next = ci->evict_next;
          if (shm_load_u32(&ci->pin_count) == 0 && is_item_expired(ci, now)) {
            remove_item_locked(ss, cur, nullptr, /*is_ttl_expire=*/true);
            ++reaped;
          }
          cur = next;
          ++checked;
        }
      }
    }
  }
  return reaped;
}

// ==================== Async PageScanner (doc §6.1.7 & §11.1) ================

size_t CacheInstance::run_page_scan_step(size_t max_pages, uint32_t now_sec) {
  if (!initialized() || read_only_) return 0;
  const uint32_t now = now_sec > 0 ? now_sec : current_sec();
  const size_t budget =
      max_pages > 0 ? max_pages
                    : std::max<size_t>(opts_.page_scanner_batch_pages, 64);

  size_t scanned_this_step = 0;
  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    if (scan_completed_) return 0;
  }

  // Phase 1: Scan Meta slabs -> verify CacheItem meta_crc, EvictView link
  // integrity (doc §11.1), Key<->Value cross-pointer & payload CRC, rebuild
  // volatile TTLReaper + ns_usage_, and record all referenced Value pages!
  uint64_t m_seg = 0, m_slab = 0, m_page = 0;
  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    m_seg = scan_meta_seg_;
    m_slab = scan_meta_slab_;
    m_page = scan_meta_page_;
  }

  while (scanned_this_step < budget && m_seg < meta_segments_.size()) {
    SegmentObj *seg = meta_segments_[m_seg].get();
    if (!seg || seg->released) {
      ++m_seg;
      m_slab = 0;
      m_page = 0;
      continue;
    }
    if (m_slab >= seg->slabs.size()) {
      ++m_seg;
      m_slab = 0;
      m_page = 0;
      continue;
    }
    SlabObj *sl = seg->slabs[m_slab].get();
    if (!sl || !sl->hdr || sl->hdr->assigned != 1 ||
        m_page >= sl->hdr->page_count) {
      ++m_slab;
      m_page = 0;
      continue;
    }

    const uint32_t pid = static_cast<uint32_t>(m_page);
    ++m_page;
    ++scanned_this_step;
    {
      std::lock_guard<std::mutex> lk(scan_mu_);
      scan_scanned_meta_ += 1;
    }

    if (((sl->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) continue;
    MemTransEntry ment = MemTransEntry::Make(
        true, static_cast<uint32_t>(m_seg), static_cast<uint32_t>(m_slab), pid);
    MemoryPageHdr *mph = resolve_page(ment);
    if (!mph) continue;

    const uint32_t ss_id = sl->hdr->subset_id % subset_count_;
    Subset *ss = subsets_[ss_id].get();
    std::lock_guard<std::mutex> lk(ss->mu);

    // Re-check bitmap under subset lock.
    if (((sl->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) continue;
    const PageType pt = unpack_page_type(mph->magic_type_status);
    if (pt != PageType::kKeyMeta ||
        !verify_page_hdr(*mph, static_cast<uint32_t>(m_seg),
                         static_cast<uint32_t>(m_slab), pid)) {
      free_page_in_subset_locked(ss, ment);
      std::lock_guard<std::mutex> slk(scan_mu_);
      scan_corrupt_ += 1;
      continue;
    }

    CacheItem *ci = resolve_item(ment);
    if (!ci || ci->meta_crc != compute_item_crc(ci)) {
      if (ci && shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, ment, nullptr, false);
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> slk(scan_mu_);
        scan_corrupt_ += 1;
      }
      continue;
    }

    if (is_item_expired(ci, now)) {
      if (shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, ment, nullptr, /*is_ttl_expire=*/true);
        std::lock_guard<std::mutex> slk(scan_mu_);
        scan_expired_ += 1;
      }
      continue;
    }

    // Verify Key <-> Value back-pointer cross-check & payload CRC32C!
    bool chain_ok = true;
    std::vector<uint64_t> refs;
    {
      MemTransEntry vc = ci->value_position;
      uint32_t hops = 0;
      while (vc.valid() && hops < 4096) {
        ValuePayloadHdr *vh = resolve_value_hdr(vc);
        if (!vh || vh->key_position != ment) {
          chain_ok = false;
          break;
        }
        refs.push_back(vc.raw);
        vc = vh->next_position;
        ++hops;
      }
      if (chain_ok && opts_.enable_crc32c &&
          (ci->flags & kItemFlagVerified) == 0) {
        chain_ok = read_value_chain(this, ci, 0, nullptr, 0, true);
      }
    }

    if (!chain_ok) {
      if (shm_load_u32(&ci->pin_count) == 0) {
        remove_item_locked(ss, ment, nullptr, false);
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> slk(scan_mu_);
        scan_corrupt_ += 1;
      }
      continue;
    }

    // Check doc §11.1 invariant: if item is in AccessView but missing from
    // EvictView due to mid-Put/Evict crash, re-link or reclaim cleanly!
    if (ci->list_kind == kListNone) {
      evict_view_push_tail_locked(ss, ment, kListWarm);
    }

    ci->flags |= kItemFlagVerified;
    if (ci->expire_time > 0) {
      ttl_index_add_locked(ss, ment, ci->expire_time);
    }
    if (ci->scope_hash != 0 && ci->value_size > 0) {
      add_ns_usage(ci->scope_hash, static_cast<int64_t>(ci->value_size));
    }
    {
      std::lock_guard<std::mutex> slk(scan_mu_);
      for (uint64_t r : refs) scanner_referenced_values_.insert(r);
    }
  }

  // When Meta scan finishes, sweep Data slabs to reclaim orphan Value pages
  // (doc §6.1.7) and leaked kPreallocated pages!
  bool done_now = false;
  if (m_seg >= meta_segments_.size()) {
    for (uint32_t dseg = 0; dseg < data_segments_.size(); ++dseg) {
      SegmentObj *seg = data_segments_[dseg].get();
      if (!seg || seg->released) continue;
      for (uint32_t dsl = 0; dsl < seg->slabs.size(); ++dsl) {
        SlabObj *sl = seg->slabs[dsl].get();
        if (!sl || !sl->hdr || sl->hdr->assigned != 1) continue;
        const uint32_t ss_id = sl->hdr->subset_id % subset_count_;
        Subset *ss = subsets_[ss_id].get();
        std::lock_guard<std::mutex> lk(ss->mu);
        for (uint32_t pid = 0; pid < sl->hdr->page_count; ++pid) {
          if (((sl->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) continue;
          MemTransEntry dent = MemTransEntry::Make(false, dseg, dsl, pid);
          MemoryPageHdr *dph = resolve_page(dent);
          if (!dph) continue;
          const PageType pt = unpack_page_type(dph->magic_type_status);
          if (pt == PageType::kPreallocated) {
            ValuePayloadHdr *vh = resolve_value_hdr(dent);
            uint32_t ts = vh ? static_cast<uint32_t>(vh->key_position.raw) : 0;
            if (ts == 0 || (now >= ts && now - ts >= opts_.prealloc_timeout_sec)) {
              free_page_in_subset_locked(ss, dent);
              std::lock_guard<std::mutex> slk(scan_mu_);
              scan_stale_prealloc_ += 1;
            }
          } else if (pt == PageType::kValueData ||
                     pt == PageType::kChainedData) {
            ValuePayloadHdr *vh = resolve_value_hdr(dent);
            // Orphan if key_position is invalid OR doesn't point back to us!
            bool referenced = false;
            if (vh && vh->key_position.valid()) {
              CacheItem *owner = resolve_item(vh->key_position);
              if (owner && owner->value_position.valid()) {
                referenced = true;
              }
            }
            if (!referenced) {
              free_page_in_subset_locked(ss, dent);
              std::lock_guard<std::mutex> slk(scan_mu_);
              scan_orphan_ += 1;
            }
          }
        }
        std::lock_guard<std::mutex> slk(scan_mu_);
        scan_scanned_data_ += sl->hdr->page_count;
      }
    }
    done_now = true;
  }

  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    scan_meta_seg_ = m_seg;
    scan_meta_slab_ = m_slab;
    scan_meta_page_ = m_page;
    if (done_now) {
      scan_completed_ = true;
      scanner_referenced_values_.clear();
    }
  }
  return scanned_this_step;
}

ScanProgress CacheInstance::scan_progress() const {
  std::lock_guard<std::mutex> lk(scan_mu_);
  ScanProgress p;
  p.total_meta_pages = scan_total_meta_;
  p.scanned_meta_pages = std::min(scan_scanned_meta_, scan_total_meta_);
  p.total_data_pages = scan_total_data_;
  p.scanned_data_pages = std::min(scan_scanned_data_, scan_total_data_);
  p.corrupt_reclaimed = scan_corrupt_;
  p.orphan_reclaimed = scan_orphan_;
  p.expired_reclaimed = scan_expired_;
  p.stale_prealloc_reclaimed = scan_stale_prealloc_;
  p.completed = scan_completed_;
  return p;
}

// ==================== Expand / Shrink / DemandFirst Rebalancer ==============

int CacheInstance::expand_capacity(uint64_t new_data_bytes) {
  if (!initialized()) return -EINVAL;
  if (read_only_) return -EROFS;
  const uint64_t cur = data_cap_bytes_.load(std::memory_order_acquire);
  if (new_data_bytes <= cur) return 0;
  data_cap_bytes_.store(new_data_bytes, std::memory_order_release);
  meta_cap_bytes_.store(
      std::max<uint64_t>(meta_cap_bytes_.load(std::memory_order_acquire),
                         new_data_bytes / 8),
      std::memory_order_release);
  if (superblock_) {
    superblock_->data_cap_bytes = new_data_bytes;
    superblock_->meta_cap_bytes = meta_cap_bytes_.load(std::memory_order_acquire);
    superblock_->crc32c = compute_super_crc(*superblock_);
  }
  return 0;
}

int CacheInstance::shrink_capacity(uint64_t target_data_bytes,
                                   uint64_t *reclaimed_bytes_out) {
  if (!initialized()) return -EINVAL;
  if (read_only_) return -EROFS;
  const uint64_t floor_cap = std::max<uint64_t>(target_data_bytes, 64ULL * 1024);
  data_cap_bytes_.store(floor_cap, std::memory_order_release);

  // Evict coldest items across subsets until total used bytes <= floor_cap,
  // returning empty slabs back to Global MemoryAllocator.
  auto total_used = [&]() -> uint64_t {
    uint64_t u = 0;
    for (const auto &ss : subsets_) u += ss->ctl->data_used_bytes;
    return u;
  };

  for (int round = 0; round < 4096 && total_used() > floor_cap; ++round) {
    bool evicted_any = false;
    for (auto &ss : subsets_) {
      if (total_used() <= floor_cap) break;
      std::lock_guard<std::mutex> lk(ss->mu);
      if (evict_one_in_subset_locked(ss.get(), false, 0, 0, nullptr)) {
        evicted_any = true;
      }
    }
    if (!evicted_any) break;
  }

  // Drain any empty slabs (including single remaining empty slabs) so segments
  // at the tail become 100% empty and can be unmapped/unlinked back to OS!
  for (auto &ss : subsets_) {
    std::lock_guard<std::mutex> lk(ss->mu);
    for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
      auto &slabs = ss->data_classes[c].slabs;
      for (auto it = slabs.begin(); it != slabs.end();) {
        SlabObj *sl = *it;
        if (sl->needs_lazy_scan) {
          while (sl->needs_lazy_scan) lazy_scan_slab_bitmap(sl);
        }
        if (sl->allocated_pages == 0) {
          free_slab_to_global(sl);
          it = slabs.erase(it);
        } else {
          ++it;
        }
      }
    }
  }

  uint64_t reclaimed = 0;
  {
    std::lock_guard<std::mutex> lk(alloc_mu_);
    try_reclaim_empty_segments_locked(/*is_meta=*/false, floor_cap, &reclaimed);
  }
  if (superblock_) {
    superblock_->data_cap_bytes = floor_cap;
    superblock_->crc32c = compute_super_crc(*superblock_);
  }
  if (reclaimed_bytes_out) *reclaimed_bytes_out = reclaimed;
  return 0;
}

// DemandFirst MemoryClassRebalancer:
// Finds an over-provisioned victim class with >1 slab and a high-demand
// receiver class, drains the victim class's lowest-utilization slab back to
// Global MemoryAllocator, and reassigns a fresh slab to the receiver class!
size_t CacheInstance::run_class_rebalance() {
  if (!initialized() || read_only_ || !opts_.enable_rebalance) return 0;
  size_t migrated = 0;

  for (auto &ss : subsets_) {
    std::lock_guard<std::mutex> lk(ss->mu);
    uint32_t victim_cid = UINT32_MAX;
    double max_ratio = 0.0;
    uint32_t recv_cid = UINT32_MAX;
    uint64_t max_demand = 0;

    for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
      auto &cls = ss->data_classes[c];
      if (cls.slabs.size() > 1) {
        double total_b = static_cast<double>(cls.slabs.size()) *
                         static_cast<double>(data_slab_bytes_);
        double ratio =
            (total_b + 1.0) / (static_cast<double>(cls.put_request_bytes) + 1.0);
        if (ratio > max_ratio) {
          max_ratio = ratio;
          victim_cid = c;
        }
      }
      if (cls.put_request_bytes > max_demand) {
        max_demand = cls.put_request_bytes;
        recv_cid = c;
      }
    }

    if (victim_cid == UINT32_MAX || recv_cid == UINT32_MAX ||
        victim_cid == recv_cid || max_demand == 0) {
      continue;
    }

    // Pick lowest-utilization slab in victim class.
    auto &vslabs = ss->data_classes[victim_cid].slabs;
    auto best_it = vslabs.end();
    for (auto it = vslabs.begin(); it != vslabs.end(); ++it) {
      if ((*it)->needs_lazy_scan) {
        while ((*it)->needs_lazy_scan) lazy_scan_slab_bitmap(*it);
      }
      if (best_it == vslabs.end() ||
          (*it)->allocated_pages < (*best_it)->allocated_pages) {
        best_it = it;
      }
    }
    if (best_it == vslabs.end()) continue;
    SlabObj *victim_slab = *best_it;

    // Drain any live items residing in victim_slab via Value->Key back-pointer!
    bool all_drained = true;
    for (uint32_t pid = 0; pid < victim_slab->hdr->page_count; ++pid) {
      if (((victim_slab->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) continue;
      MemTransEntry dent = MemTransEntry::Make(
          false, victim_slab->segment_id, victim_slab->slab_id, pid);
      ValuePayloadHdr *vh = resolve_value_hdr(dent);
      if (!vh || !vh->key_position.valid()) {
        free_page_in_subset_locked(ss.get(), dent);
        continue;
      }
      CacheItem *owner = resolve_item(vh->key_position);
      if (!owner) {
        free_page_in_subset_locked(ss.get(), dent);
        continue;
      }
      if (shm_load_u32(&owner->pin_count) != 0) {
        all_drained = false;
        break;
      }
      remove_item_locked(ss.get(), vh->key_position, nullptr, false);
    }

    if (all_drained && victim_slab->allocated_pages == 0) {
      auto fit = std::find(vslabs.begin(), vslabs.end(), victim_slab);
      if (fit != vslabs.end()) {
        vslabs.erase(fit);
        free_slab_to_global(victim_slab);
      }
      if (SlabObj *reassigned =
              alloc_slab_from_global(false, ss->subset_id, recv_cid)) {
        ss->data_classes[recv_cid].slabs.push_back(reassigned);
        ++migrated;
        rebalances_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    // Reset demand window counters.
    for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
      ss->data_classes[c].put_request_bytes = 0;
    }
  }
  return migrated;
}

size_t CacheInstance::check_memory_pressure(uint64_t override_min_free_bytes) {
  if (!initialized() || read_only_) return 0;
  const uint64_t min_free = override_min_free_bytes > 0
                                ? override_min_free_bytes
                                : opts_.min_free_shm_bytes;
  if (min_free == 0) return 0;

  bool under_pressure = false;
  if (opts_.backend == BackendKind::kPosixShm && !instance_dir_.empty()) {
    struct statvfs svfs {};
    if (::statvfs(instance_dir_.c_str(), &svfs) == 0) {
      uint64_t avail = static_cast<uint64_t>(svfs.f_bavail) *
                       static_cast<uint64_t>(svfs.f_frsize);
      if (avail < min_free) under_pressure = true;
    }
  }
  if (!under_pressure && read_mem_available_bytes() < min_free) {
    under_pressure = true;
  }
  if (!under_pressure) return 0;

  size_t reclaimed = 0;
  for (auto &ss : subsets_) {
    std::lock_guard<std::mutex> lk(ss->mu);
    uint64_t target = std::max<uint64_t>(1, ss->ctl->warm_count / 4);
    for (uint64_t k = 0; k < target; ++k) {
      if (!evict_one_in_subset_locked(ss.get(), false, 0, 0, nullptr)) break;
      ++reclaimed;
    }
  }
  return reclaimed;
}

size_t CacheInstance::check_cgroup_memory_pressure(
    uint64_t override_used_bytes, uint64_t override_limit_bytes) {
  if (!initialized() || read_only_) return 0;
  uint64_t used = override_used_bytes;
  uint64_t limit = override_limit_bytes;
  if (limit == 0) {
    CgroupMemoryInfo info = detect_cgroup_memory();
    if (info.is_unlimited || info.limit_bytes == 0) return 0;
    limit = info.limit_bytes;
    used = info.current_bytes;
  }
  const uint32_t pct =
      std::clamp<uint32_t>(opts_.cgroup_high_watermark_pct, 50u, 99u);
  if (limit == 0 || used * 100ULL < limit * static_cast<uint64_t>(pct)) {
    return 0;
  }

  const uint64_t cur_cap = data_cap_bytes_.load(std::memory_order_acquire);
  const uint64_t min_cap = opts_.cgroup_min_data_bytes > 0
                               ? std::max<uint64_t>(opts_.cgroup_min_data_bytes,
                                                    data_seg_bytes_)
                               : data_seg_bytes_;
  if (cur_cap <= min_cap) return 0;

  // Step down by 1 data segment (or more if overshoot is large) toward min_cap,
  // returning released SHM segments to the OS kernel immediately.
  const uint64_t overshoot =
      (used * 100ULL > limit * static_cast<uint64_t>(pct))
          ? (used - (limit * static_cast<uint64_t>(pct)) / 100ULL)
          : data_seg_bytes_;
  const uint64_t step =
      std::max<uint64_t>(data_seg_bytes_, align_up(overshoot, data_seg_bytes_));
  const uint64_t target =
      (cur_cap > step && (cur_cap - step) > min_cap) ? (cur_cap - step)
                                                     : min_cap;
  uint64_t reclaimed = 0;
  if (shrink_capacity(target, &reclaimed) == 0 &&
      (reclaimed > 0 ||
       data_cap_bytes_.load(std::memory_order_acquire) < cur_cap)) {
    cgroup_auto_shrinks_.fetch_add(1, std::memory_order_relaxed);
    LOG_INFO(
        "ShmCacheEngine cgroup auto-shrink: used=` limit=` pct=`% -> shrunk "
        "capacity from ` to ` (reclaimed=` bytes)",
        used, limit, pct, cur_cap, target, reclaimed);
  }
  return static_cast<size_t>(reclaimed);
}

size_t CacheInstance::sweep_stale_preallocations(uint32_t now_sec) {
  if (!initialized() || read_only_) return 0;
  const uint32_t now = now_sec > 0 ? now_sec : current_sec();
  size_t reclaimed = 0;
  for (uint32_t seg_id = 0; seg_id < data_segments_.size(); ++seg_id) {
    SegmentObj *seg = data_segments_[seg_id].get();
    if (!seg || seg->released) continue;
    for (uint32_t sid = 0; sid < seg->slabs.size(); ++sid) {
      SlabObj *sl = seg->slabs[sid].get();
      if (!sl || !sl->hdr || sl->hdr->assigned != 1) continue;
      Subset *ss = subsets_[sl->hdr->subset_id % subset_count_].get();
      std::lock_guard<std::mutex> lk(ss->mu);
      for (uint32_t pid = 0; pid < sl->hdr->page_count; ++pid) {
        if (((sl->bitmap[pid / 64] >> (pid % 64)) & 1ULL) == 0) continue;
        MemTransEntry dent = MemTransEntry::Make(false, seg_id, sid, pid);
        MemoryPageHdr *dph = resolve_page(dent);
        if (!dph ||
            unpack_page_type(dph->magic_type_status) != PageType::kPreallocated) {
          continue;
        }
        ValuePayloadHdr *vh = resolve_value_hdr(dent);
        uint32_t ts = vh ? static_cast<uint32_t>(vh->key_position.raw) : 0;
        if (ts == 0 || (now >= ts && (now - ts) >= opts_.prealloc_timeout_sec)) {
          free_page_in_subset_locked(ss, dent);
          ++reclaimed;
        }
      }
    }
  }
  return reclaimed;
}

// ==================== Background Worker & Finalize ==========================

void CacheInstance::start_bg_worker_if_needed() {
  bool need_scan = false;
  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    need_scan = !scan_completed_;
  }
  const bool need_mlock = (opts_.enable_mlock && opts_.async_mlock);
  const bool need_ttl =
      (opts_.ttl_reap_interval_ms > 0 &&
       (opts_.default_ttl_sec > 0 || opts_.default_idle_ttl_sec > 0 ||
        has_any_ns_ttl_.load(std::memory_order_acquire)));
  const bool need_cgroup =
      (opts_.enable_cgroup_auto_shrink && opts_.cgroup_check_interval_ms > 0);
  if (!need_scan && !need_mlock && !need_ttl && !need_cgroup) return;

  std::lock_guard<std::mutex> lk(bg_mu_);
  if (bg_started_) {
    bg_cv_.notify_one();
    return;
  }
  bg_stopping_ = false;
  bg_started_ = true;
  bg_thread_ = std::thread(&CacheInstance::bg_worker_loop, this);
}

void CacheInstance::stop_bg_worker() {
  {
    std::lock_guard<std::mutex> lk(bg_mu_);
    if (!bg_started_) return;
    bg_stopping_ = true;
  }
  bg_cv_.notify_all();
  if (bg_thread_.joinable()) bg_thread_.join();
  std::lock_guard<std::mutex> lk(bg_mu_);
  bg_started_ = false;
  bg_stopping_ = false;
}

void CacheInstance::run_async_mlock() {
  if (!opts_.enable_mlock || !opts_.async_mlock) return;
  const size_t chunk = std::max<size_t>(opts_.mlock_chunk_bytes, 4096u);
  auto lock_region = [&](void *addr, size_t size) {
    if (!addr || addr == MAP_FAILED || size == 0) return;
    size_t off = 0;
    while (off < size) {
      {
        std::lock_guard<std::mutex> lk(bg_mu_);
        if (bg_stopping_) return;
      }
      size_t step = std::min(chunk, size - off);
      if (::mlock(static_cast<char *>(addr) + off, step) == 0) {
        mlocked_bytes_.fetch_add(step, std::memory_order_relaxed);
      }
      off += step;
      if (off < size) {
        std::unique_lock<std::mutex> lk(bg_mu_);
        bg_cv_.wait_for(lk, std::chrono::milliseconds(5),
                        [this]() { return bg_stopping_; });
      }
    }
  };
  for (const auto &s : meta_segments_) {
    if (s && !s->released) lock_region(s->file.addr, s->file.size);
  }
  for (const auto &s : data_segments_) {
    if (s && !s->released) lock_region(s->file.addr, s->file.size);
  }
}

void CacheInstance::bg_worker_loop() {
  run_async_mlock();

  uint64_t last_ttl_us = steady_now_us();
  uint64_t last_cg_us = last_ttl_us;
  while (true) {
    {
      std::lock_guard<std::mutex> lk(bg_mu_);
      if (bg_stopping_) break;
    }

    bool scan_pending = false;
    {
      std::lock_guard<std::mutex> lk(scan_mu_);
      scan_pending = !scan_completed_;
    }
    if (scan_pending) {
      (void)run_page_scan_step(opts_.page_scanner_batch_pages);
    }

    const uint64_t now_us = steady_now_us();
    const bool ttl_active =
        (opts_.ttl_reap_interval_ms > 0 &&
         (opts_.default_ttl_sec > 0 || opts_.default_idle_ttl_sec > 0 ||
          has_any_ns_ttl_.load(std::memory_order_acquire)));
    if (ttl_active &&
        now_us - last_ttl_us >=
            static_cast<uint64_t>(opts_.ttl_reap_interval_ms) * 1000ULL) {
      (void)reap_expired(opts_.ttl_reap_max_keys, opts_.ttl_reap_max_exec_us);
      last_ttl_us = steady_now_us();
    }

    const bool cg_active =
        (opts_.enable_cgroup_auto_shrink && opts_.cgroup_check_interval_ms > 0);
    if (cg_active &&
        now_us - last_cg_us >=
            static_cast<uint64_t>(opts_.cgroup_check_interval_ms) * 1000ULL) {
      (void)check_cgroup_memory_pressure();
      last_cg_us = steady_now_us();
    }

    {
      std::lock_guard<std::mutex> lk(scan_mu_);
      scan_pending = !scan_completed_;
    }
    if (!scan_pending && !ttl_active && !cg_active) break;

    uint32_t sleep_ms = scan_pending
                            ? std::max<uint32_t>(1u, opts_.page_scanner_interval_ms)
                            : (ttl_active
                                   ? std::max<uint32_t>(10u, opts_.ttl_reap_interval_ms)
                                   : std::max<uint32_t>(50u, opts_.cgroup_check_interval_ms));
    std::unique_lock<std::mutex> lk(bg_mu_);
    bg_cv_.wait_for(lk, std::chrono::milliseconds(sleep_ms),
                    [this]() { return bg_stopping_; });
  }
}

void CacheInstance::finalize(bool keep_shm_files) {
  stop_bg_worker();
  initialized_.store(false, std::memory_order_release);

  if (!read_only_ && superblock_ != nullptr &&
      opts_.backend == BackendKind::kPosixShm) {
    superblock_->clean_shutdown = 1;
    superblock_->crc32c = compute_super_crc(*superblock_);
  }

  const bool unlink_files =
      (!read_only_ && opts_.backend == BackendKind::kPosixShm &&
       !keep_shm_files);
  for (auto &p : ro_data_segs_) p.store(nullptr, std::memory_order_relaxed);
  for (auto &p : ro_meta_segs_) p.store(nullptr, std::memory_order_relaxed);
  for (auto &seg : data_segments_) {
    if (seg && !seg->released) unmap_file(&seg->file, unlink_files);
  }
  data_segments_.clear();
  data_page_table_.clear();
  for (auto &seg : meta_segments_) {
    if (seg && !seg->released) unmap_file(&seg->file, unlink_files);
  }
  meta_segments_.clear();
  meta_page_table_.clear();
  for (auto &ss : subsets_) {
    if (ss) unmap_file(&ss->shm_file, unlink_files);
  }
  subsets_.clear();
  if (config_file_) {
    unmap_file(config_file_.get(), unlink_files);
    config_file_.reset();
  }
  superblock_ = nullptr;

  if (owner_lock_fd_ >= 0) {
    (void)::flock(owner_lock_fd_, LOCK_UN);
    ::close(owner_lock_fd_);
    owner_lock_fd_ = -1;
  }
  if (unlink_files && !instance_dir_.empty()) {
    std::error_code ec;
    std::filesystem::remove_all(instance_dir_, ec);
  }
}

// ==================== Fault Injection & Ops Introspection ===================

bool CacheInstance::corrupt_value_byte_for_test(std::string_view scope,
                                                std::string_view key,
                                                std::string_view version,
                                                size_t byte_off) {
  if (!initialized()) return false;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry ent = access_view_find_locked(ss, bucket, scope, key, version);
  if (!ent.valid()) return false;
  CacheItem *ci = resolve_item(ent);
  if (!ci || byte_off >= ci->value_size) return false;
  char *vd = resolve_value_data(ci->value_position);
  if (!vd) return false;
  vd[byte_off] ^= 0x5Au;
  return true;
}

bool CacheInstance::simulate_uncommitted_wal_crash_for_test(
    std::string_view scope, std::string_view key) {
  if (!initialized()) return false;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry old_head = ss->buckets[bucket];
  if (!old_head.valid()) return false;
  // Write undo record for bucket head, then corrupt bucket head to Invalid
  // WITHOUT calling commit_tx() (simulating SIGKILL mid-AccessView update!).
  ss->wal.begin_tx();
  ss->wal.log_before_write(kWalRegionAccessBuckets,
                           static_cast<uint64_t>(bucket) * sizeof(MemTransEntry),
                           &old_head, sizeof(old_head));
  ss->buckets[bucket] = MemTransEntry::Invalid();
  return true;
}

CacheInstance::Stats CacheInstance::stats() const {
  Stats st;
  st.initialized = initialized();
  st.reattached = reattached_;
  st.upgrade_generation = upgrade_generation_;
  st.data_capacity_bytes = data_cap_bytes_.load(std::memory_order_relaxed);
  st.meta_capacity_bytes = meta_cap_bytes_.load(std::memory_order_relaxed);
  if (st.initialized) {
    for (const auto &ss : subsets_) {
      st.item_count += ss->ctl->item_count;
      st.data_used_bytes += ss->ctl->data_used_bytes;
      st.meta_used_bytes += ss->ctl->meta_used_bytes;
    }
    std::lock_guard<std::mutex> lk(alloc_mu_);
    for (const auto &s : data_segments_) {
      if (s && !s->released) {
        st.data_segments += 1;
        st.total_slabs += data_slabs_per_seg_;
        st.free_slabs += (data_slabs_per_seg_ - s->assigned_slabs);
      }
    }
    for (const auto &s : meta_segments_) {
      if (s && !s->released) st.meta_segments += 1;
    }
  }
  st.hits = hits_.load(std::memory_order_relaxed);
  st.misses = misses_.load(std::memory_order_relaxed);
  st.puts = puts_.load(std::memory_order_relaxed);
  st.evictions = evictions_.load(std::memory_order_relaxed);
  st.ttl_evictions = ttl_evictions_.load(std::memory_order_relaxed);
  st.quota_evictions = quota_evictions_.load(std::memory_order_relaxed);
  st.rebalances = rebalances_.load(std::memory_order_relaxed);
  st.cgroup_auto_shrinks = cgroup_auto_shrinks_.load(std::memory_order_relaxed);
  st.wal_replayed_records = wal_replayed_records_;
  st.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  st.errors = errors_.load(std::memory_order_relaxed);
  st.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  st.bytes_written = bytes_written_.load(std::memory_order_relaxed);
  st.mlocked_bytes = mlocked_bytes_.load(std::memory_order_relaxed);
  return st;
}

std::string CacheInstance::status_json() const {
  auto st = stats();
  auto sp = scan_progress();
  std::ostringstream os;
  os << "{\"initialized\":" << (st.initialized ? "true" : "false")
     << ",\"read_only\":" << (read_only_ ? "true" : "false")
     << ",\"reattached\":" << (st.reattached ? "true" : "false")
     << ",\"upgrade_generation\":" << st.upgrade_generation
     << ",\"capacity_allocate\":" << st.data_capacity_bytes
     << ",\"capacity_used\":" << st.data_used_bytes
     << ",\"meta_capacity\":" << st.meta_capacity_bytes
     << ",\"meta_used\":" << st.meta_used_bytes
     << ",\"item_count\":" << st.item_count
     << ",\"hits\":" << st.hits
     << ",\"misses\":" << st.misses
     << ",\"puts\":" << st.puts
     << ",\"evictions\":" << st.evictions
     << ",\"ttl_evictions\":" << st.ttl_evictions
     << ",\"quota_evictions\":" << st.quota_evictions
     << ",\"rebalances\":" << st.rebalances
     << ",\"cgroup_auto_shrinks\":" << st.cgroup_auto_shrinks
     << ",\"wal_replayed_records\":" << st.wal_replayed_records
     << ",\"crc_errors\":" << st.crc_errors
     << ",\"scanner_completed\":" << (sp.completed ? "true" : "false")
     << ",\"scanner_scanned_meta\":" << sp.scanned_meta_pages
     << ",\"scanner_corrupt_reclaimed\":" << sp.corrupt_reclaimed
     << ",\"scanner_orphan_reclaimed\":" << sp.orphan_reclaimed
     << ",\"subsets\":" << subset_count_ << "}";
  return os.str();
}

std::string CacheInstance::allocator_json() const {
  auto st = stats();
  std::array<uint32_t, kNumMemoryClasses> cls_slabs{};
  std::array<uint64_t, kNumMemoryClasses> cls_pages_total{};
  std::array<uint64_t, kNumMemoryClasses> cls_pages_free{};
  if (initialized()) {
    for (const auto &ss : subsets_) {
      std::lock_guard<std::mutex> lk(ss->mu);
      for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
        for (SlabObj *sl : ss->data_classes[c].slabs) {
          cls_slabs[c] += 1;
          if (sl && sl->hdr) cls_pages_total[c] += sl->hdr->page_count;
          if (sl) cls_pages_free[c] += sl->free_pages;
        }
      }
    }
  }
  std::ostringstream os;
  os << "{\"min_class_size\":" << kMinClassSize
     << ",\"max_class_size\":" << kMaxClassSize
     << ",\"data_segment_total_num\":" << st.data_segments
     << ",\"meta_segment_total_num\":" << st.meta_segments
     << ",\"slab_total_num\":" << st.total_slabs
     << ",\"slab_free_num\":" << st.free_slabs
     << ",\"memory_classes\":[";
  bool first = true;
  for (uint32_t c = 0; c < kNumMemoryClasses; ++c) {
    if (cls_slabs[c] == 0) continue;
    if (!first) os << ",";
    first = false;
    os << "{\"class_id\":" << c
       << ",\"class_size\":" << class_size_for_id(c)
       << ",\"slab_num\":" << cls_slabs[c]
       << ",\"page_total_num\":" << cls_pages_total[c]
       << ",\"page_free_num\":" << cls_pages_free[c] << "}";
  }
  os << "]}";
  return os.str();
}

std::string CacheInstance::subsets_json() const {
  std::ostringstream os;
  os << "[";
  if (initialized()) {
    for (size_t i = 0; i < subsets_.size(); ++i) {
      const auto &ss = subsets_[i];
      if (i > 0) os << ",";
      os << "{\"subset_id\":" << ss->subset_id
         << ",\"key_num\":" << ss->ctl->item_count
         << ",\"value_capacity\":" << ss->ctl->data_used_bytes
         << ",\"warm_count\":" << ss->ctl->warm_count
         << ",\"hot_count\":" << ss->ctl->hot_count
         << ",\"time_count\":" << ss->ctl->time_count
         << ",\"put_cnt\":" << ss->put_cnt.load(std::memory_order_relaxed)
         << ",\"get_cnt\":" << ss->get_cnt.load(std::memory_order_relaxed)
         << ",\"evict_cnt\":" << ss->evict_cnt.load(std::memory_order_relaxed)
         << ",\"ttl_cnt\":" << ss->ttl_cnt.load(std::memory_order_relaxed)
         << "}";
    }
  }
  os << "]";
  return os.str();
}

// ==================== Cross-Process Read-Only Lock-Free ShortCircuit ========

int CacheInstance::init_readonly() {
  if (opts_.backend != BackendKind::kPosixShm) return -EINVAL;

  std::string base =
      opts_.work_dir.empty() ? "/dev/shm/ossfs2_shm" : opts_.work_dir;
  std::string inst =
      opts_.instance_name.empty() ? "default" : opts_.instance_name;
  instance_dir_ = base + "/" + inst;

  const std::string cfg_path =
      instance_dir_ + "/config/cache_instance_config.shm";
  config_file_ = std::make_unique<MappedFile>();
  int rc = map_file(cfg_path, kSuperblockFileSize, /*create_new=*/false,
                    config_file_.get(), /*read_only=*/true);
  if (rc != 0) {
    config_file_.reset();
    return rc;
  }
  superblock_ = static_cast<Superblock *>(config_file_->addr);
  Superblock sb_snap{};
  std::memcpy(&sb_snap, superblock_, sizeof(Superblock));
  if (sb_snap.magic != kSuperMagic || sb_snap.version != kFormatVersion ||
      sb_snap.crc32c != compute_super_crc(sb_snap) ||
      sb_snap.subset_count == 0 || sb_snap.subset_count > 64 ||
      sb_snap.buckets_per_subset == 0 ||
      sb_snap.data_slab_bytes < sizeof(SlabHdr) ||
      sb_snap.meta_slab_bytes < sizeof(SlabHdr) ||
      sb_snap.data_segment_bytes <
          sizeof(SegmentHdr) + sb_snap.data_slab_bytes ||
      sb_snap.meta_segment_bytes <
          sizeof(SegmentHdr) + sb_snap.meta_slab_bytes) {
    read_only_ = true;
    finalize(/*keep_shm_files=*/true);
    return -EINVAL;
  }

  read_only_ = true;
  reattached_ = true;
  subset_count_ = sb_snap.subset_count;
  buckets_per_subset_ = sb_snap.buckets_per_subset;
  data_seg_bytes_ = sb_snap.data_segment_bytes;
  data_slab_bytes_ = sb_snap.data_slab_bytes;
  data_slabs_per_seg_ = static_cast<uint32_t>(std::clamp<uint64_t>(
      (data_seg_bytes_ - sizeof(SegmentHdr)) / data_slab_bytes_, 1, 1024));
  meta_seg_bytes_ = sb_snap.meta_segment_bytes;
  meta_slab_bytes_ = sb_snap.meta_slab_bytes;
  meta_slabs_per_seg_ = static_cast<uint32_t>(std::clamp<uint64_t>(
      (meta_seg_bytes_ - sizeof(SegmentHdr)) / meta_slab_bytes_, 1, 1024));
  data_cap_bytes_.store(sb_snap.data_cap_bytes, std::memory_order_release);
  meta_cap_bytes_.store(sb_snap.meta_cap_bytes, std::memory_order_release);
  upgrade_generation_ = sb_snap.upgrade_generation;

  const size_t ctl_size = align_up(sizeof(SubsetControlHdr), 64);
  const size_t bkt_size =
      align_up(sizeof(MemTransEntry) * buckets_per_subset_, 64);
  const size_t subset_file_size =
      align_up(ctl_size + bkt_size + kSubsetWalBytes, 4096);

  subsets_.clear();
  subsets_.reserve(subset_count_);
  for (uint32_t i = 0; i < subset_count_; ++i) {
    auto ss = std::make_unique<Subset>();
    ss->subset_id = i;
    std::string spath =
        instance_dir_ + "/subset_" + std::to_string(i) + "/subset_meta.shm";
    rc = map_file(spath, subset_file_size, /*create_new=*/false, &ss->shm_file,
                  /*read_only=*/true);
    if (rc != 0) {
      finalize(/*keep_shm_files=*/true);
      return rc;
    }
    auto *base_ptr = static_cast<uint8_t *>(ss->shm_file.addr);
    ss->ctl = reinterpret_cast<SubsetControlHdr *>(base_ptr);
    ss->buckets = reinterpret_cast<MemTransEntry *>(base_ptr + ctl_size);
    subsets_.push_back(std::move(ss));
  }

  // Pre-map all currently active data & meta segments read-only; future
  // writer-expanded segments are mapped lazily on demand in
  // get_readonly_segment().
  for (uint32_t sid = 0; sid < sb_snap.data_segment_count; ++sid) {
    (void)get_readonly_segment(/*is_meta=*/false, sid);
  }
  for (uint32_t sid = 0; sid < sb_snap.meta_segment_count; ++sid) {
    (void)get_readonly_segment(/*is_meta=*/true, sid);
  }

  {
    std::lock_guard<std::mutex> lk(scan_mu_);
    scan_completed_ = true;
  }
  initialized_.store(true, std::memory_order_release);
  LOG_INFO("ShmCacheEngine read-only ShortCircuit attached at ` (gen=` subsets=`)",
           instance_dir_, upgrade_generation_, subset_count_);
  return 0;
}

CacheInstance::SegmentObj *CacheInstance::get_readonly_segment(
    bool is_meta, uint32_t seg_id) const {
  auto &fast_tbl = is_meta ? ro_meta_segs_ : ro_data_segs_;
  if (seg_id < kFastSegTableSize) {
    SegmentObj *cached = fast_tbl[seg_id].load(std::memory_order_acquire);
    if (cached != nullptr) return cached;
  }

  // Bound seg_id against writer-published segment count to prevent torn
  // MemTransEntry handles from probing out-of-range files or growing vectors.
  if (!superblock_) return nullptr;
  const uint32_t published_cnt = __atomic_load_n(
      is_meta ? &superblock_->meta_segment_count
              : &superblock_->data_segment_count,
      __ATOMIC_ACQUIRE);
  if (seg_id >= published_cnt || seg_id >= 4096) return nullptr;

  std::lock_guard<std::mutex> lk(alloc_mu_);
  auto &segs = is_meta ? meta_segments_ : data_segments_;
  if (seg_id < segs.size() && segs[seg_id] && !segs[seg_id]->released) {
    return segs[seg_id].get();
  }
  const uint64_t seg_bytes = is_meta ? meta_seg_bytes_ : data_seg_bytes_;
  std::string spath = instance_dir_ + "/data/" +
                      (is_meta ? "seg_meta_" : "seg_data_") +
                      std::to_string(seg_id) + ".shm";
  auto seg = std::make_unique<SegmentObj>();
  seg->segment_id = seg_id;
  seg->is_meta = is_meta;
  int rc = const_cast<CacheInstance *>(this)->map_file(
      spath, seg_bytes, /*create_new=*/false, &seg->file, /*read_only=*/true);
  if (rc != 0) return nullptr;

  auto *hdr = reinterpret_cast<SegmentHdr *>(seg->file.addr);
  const uint32_t expected_magic = is_meta ? kSegMetaMagic : kSegDataMagic;
  if (__atomic_load_n(&hdr->magic, __ATOMIC_ACQUIRE) != expected_magic ||
      hdr->segment_file_size != seg_bytes) {
    const_cast<CacheInstance *>(this)->unmap_file(&seg->file, false);
    return nullptr;
  }
  seg->hdr = hdr;
  if (seg_id >= segs.size()) {
    segs.resize(static_cast<size_t>(seg_id) + 1);
  }
  SegmentObj *raw = seg.get();
  segs[seg_id] = std::move(seg);
  if (seg_id < kFastSegTableSize) {
    fast_tbl[seg_id].store(raw, std::memory_order_release);
  }
  return raw;
}

const uint8_t *CacheInstance::resolve_readonly_page(
    MemTransEntry e, uint32_t *class_size_out) const {
  if (!e.valid()) return nullptr;
  const bool is_meta = e.is_meta();
  const uint32_t slabs_per =
      is_meta ? meta_slabs_per_seg_ : data_slabs_per_seg_;
  const uint64_t slab_bytes = is_meta ? meta_slab_bytes_ : data_slab_bytes_;
  if (e.slab_id() >= slabs_per) return nullptr;

  SegmentObj *seg = get_readonly_segment(is_meta, e.segment_id());
  if (!seg || !seg->file.addr) return nullptr;

  const uint8_t *slab_base = static_cast<const uint8_t *>(seg->file.addr) +
                             sizeof(SegmentHdr) +
                             static_cast<size_t>(e.slab_id()) * slab_bytes;
  const auto *shdr = reinterpret_cast<const SlabHdr *>(slab_base);
  if (__atomic_load_n(&shdr->magic, __ATOMIC_ACQUIRE) != kSlabMagic ||
      __atomic_load_n(&shdr->assigned, __ATOMIC_ACQUIRE) != 1u) {
    return nullptr;
  }
  const uint32_t data_off = shdr->data_offset;
  const uint32_t stride = shdr->page_stride;
  const uint32_t pcnt = shdr->page_count;
  const uint32_t csize = shdr->class_size;
  if (data_off < sizeof(SlabHdr) || data_off >= slab_bytes ||
      stride < sizeof(MemoryPageHdr) || e.page_id() >= pcnt ||
      csize < kMinClassSize || csize > kMaxClassSize) {
    return nullptr;
  }
  const uint64_t page_off =
      static_cast<uint64_t>(data_off) +
      static_cast<uint64_t>(e.page_id()) * static_cast<uint64_t>(stride);
  if (page_off + stride > slab_bytes) return nullptr;

  if (class_size_out) *class_size_out = csize;
  return slab_base + page_off;
}

bool CacheInstance::read_value_chain_readonly(const CacheItem &it,
                                              uint64_t offset, void *dst,
                                              size_t len,
                                              bool verify_crc) const {
  if (it.value_size == 0) return len == 0;
  if (offset > it.value_size) return false;

  uint32_t running_crc = 0;
  uint64_t cur_off = 0;
  size_t copied = 0;
  MemTransEntry cur = it.value_position;
  uint32_t hops = 0;
  const uint64_t total = it.value_size;

  while (cur.valid() && !cur.is_meta() && cur_off < total && hops < 4096) {
    uint32_t chunk_cap = 0;
    const uint8_t *page = resolve_readonly_page(cur, &chunk_cap);
    if (!page) return false;
    const auto *vh =
        reinterpret_cast<const ValuePayloadHdr *>(page + sizeof(MemoryPageHdr));
    const char *chunk_ptr =
        reinterpret_cast<const char *>(vh) + sizeof(ValuePayloadHdr);
    const uint64_t chunk_len = std::min<uint64_t>(chunk_cap, total - cur_off);

    if (verify_crc) {
      running_crc = tiered_crc32c(chunk_ptr, static_cast<size_t>(chunk_len),
                                  running_crc);
    }
    if (dst && len > 0 && copied < len && cur_off + chunk_len > offset) {
      const uint64_t local_start = (offset > cur_off) ? (offset - cur_off) : 0;
      const uint64_t avail = chunk_len - local_start;
      const size_t take =
          std::min<size_t>(len - copied, static_cast<size_t>(avail));
      std::memcpy(static_cast<char *>(dst) + copied, chunk_ptr + local_start,
                  take);
      copied += take;
    }

    cur_off += chunk_len;
    cur = MemTransEntry{
        __atomic_load_n(&vh->next_position.raw, __ATOMIC_ACQUIRE)};
    ++hops;
  }

  if (cur_off != total) return false;
  if (verify_crc && running_crc != it.value_crc) return false;
  return true;
}

ssize_t CacheInstance::get_lockfree_seqlock(std::string_view scope,
                                            std::string_view key,
                                            std::string_view version,
                                            uint64_t offset, void *dst,
                                            size_t len) {
  const uint32_t ss_id = subset_for_key(scope, key);
  const Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();
  std::string tail_buf;

  for (int attempt = 0; attempt < 6; ++attempt) {
    bool retry = false;
    MemTransEntry cur{
        __atomic_load_n(&ss->buckets[bucket].raw, __ATOMIC_ACQUIRE)};
    uint32_t guard = 0;

    while (cur.valid() && cur.is_meta() && guard < 256) {
      uint32_t meta_csize = 0;
      const uint8_t *page = resolve_readonly_page(cur, &meta_csize);
      if (!page || meta_csize < sizeof(CacheItem)) {
        retry = true;
        break;
      }
      const auto *ci =
          reinterpret_cast<const CacheItem *>(page + sizeof(MemoryPageHdr));
      const uint64_t seq1 = __atomic_load_n(&ci->seq, __ATOMIC_ACQUIRE);
      if ((seq1 & 1ULL) != 0) {
        retry = true;
        break;
      }

      CacheItem hdr_copy{};
      std::memcpy(&hdr_copy, ci, sizeof(CacheItem));
      const size_t tail_len = static_cast<size_t>(hdr_copy.key_size) +
                              hdr_copy.version_size + hdr_copy.scope_size;
      if (sizeof(CacheItem) + tail_len > meta_csize) {
        retry = true;
        break;
      }
      tail_buf.resize(tail_len);
      if (tail_len > 0) {
        std::memcpy(tail_buf.data(), ci->key_data, tail_len);
      }

      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      const uint64_t seq_mid = __atomic_load_n(&ci->seq, __ATOMIC_ACQUIRE);
      if (seq_mid != seq1 ||
          hdr_copy.meta_crc !=
              compute_item_crc_parts(hdr_copy, tail_buf.data(), tail_len)) {
        retry = true;
        break;
      }

      std::string_view ksv(tail_buf.data(), hdr_copy.key_size);
      std::string_view vsv(tail_buf.data() + hdr_copy.key_size,
                           hdr_copy.version_size);
      std::string_view scsv(
          tail_buf.data() + hdr_copy.key_size + hdr_copy.version_size,
          hdr_copy.scope_size);

      if (ksv == key && scsv == scope &&
          (version.empty() || vsv == version)) {
        if (is_item_expired(&hdr_copy, now)) {
          misses_.fetch_add(1, std::memory_order_relaxed);
          return -ENOENT;
        }
        if (offset >= hdr_copy.value_size) return 0;
        const size_t to_copy = std::min<size_t>(
            len, static_cast<size_t>(hdr_copy.value_size - offset));
        const bool ok = read_value_chain_readonly(hdr_copy, offset, dst,
                                                  to_copy, opts_.enable_crc32c);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const uint64_t seq2 = __atomic_load_n(&ci->seq, __ATOMIC_ACQUIRE);
        if (ok && seq2 == seq1) {
          hits_.fetch_add(1, std::memory_order_relaxed);
          bytes_read_.fetch_add(to_copy, std::memory_order_relaxed);
          if (ro_touch_active_.load(std::memory_order_acquire)) {
            const uint64_t now_ms = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch())
                    .count());
            const uint32_t thr_ms =
                ro_touch_throttle_ms_.load(std::memory_order_acquire);
            const size_t slot = static_cast<size_t>(hash_key(scope, key) & 255u);
            uint64_t prev_ms =
                ro_touch_last_ms_[slot].load(std::memory_order_relaxed);
            if (prev_ms == 0 || now_ms >= prev_ms + thr_ms) {
              if (ro_touch_last_ms_[slot].compare_exchange_strong(
                      prev_ms, now_ms, std::memory_order_relaxed)) {
                ReadonlyTouchCallback cb;
                {
                  std::lock_guard<std::mutex> lk(cb_mu_);
                  cb = ro_touch_cb_;
                }
                if (cb) {
                  cb(scope, key);
                  ro_touch_emitted_.fetch_add(1, std::memory_order_relaxed);
                }
              }
            }
          }
          return static_cast<ssize_t>(to_copy);
        }
        retry = true;
        break;
      }

      cur = hdr_copy.access_hook;
      ++guard;
    }

    if (!retry) break;
  }

  misses_.fetch_add(1, std::memory_order_relaxed);
  return -ENOENT;
}

bool CacheInstance::contains_lockfree_seqlock(std::string_view scope,
                                              std::string_view key,
                                              std::string_view version) const {
  const uint32_t ss_id = subset_for_key(scope, key);
  const Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();
  std::string tail_buf;

  for (int attempt = 0; attempt < 4; ++attempt) {
    bool retry = false;
    MemTransEntry cur{
        __atomic_load_n(&ss->buckets[bucket].raw, __ATOMIC_ACQUIRE)};
    uint32_t guard = 0;
    while (cur.valid() && cur.is_meta() && guard < 256) {
      uint32_t meta_csize = 0;
      const uint8_t *page = resolve_readonly_page(cur, &meta_csize);
      if (!page || meta_csize < sizeof(CacheItem)) {
        retry = true;
        break;
      }
      const auto *ci =
          reinterpret_cast<const CacheItem *>(page + sizeof(MemoryPageHdr));
      const uint64_t seq1 = __atomic_load_n(&ci->seq, __ATOMIC_ACQUIRE);
      if ((seq1 & 1ULL) != 0) {
        retry = true;
        break;
      }
      CacheItem hdr_copy{};
      std::memcpy(&hdr_copy, ci, sizeof(CacheItem));
      const size_t tail_len = static_cast<size_t>(hdr_copy.key_size) +
                              hdr_copy.version_size + hdr_copy.scope_size;
      if (sizeof(CacheItem) + tail_len > meta_csize) {
        retry = true;
        break;
      }
      tail_buf.resize(tail_len);
      if (tail_len > 0) {
        std::memcpy(tail_buf.data(), ci->key_data, tail_len);
      }
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (__atomic_load_n(&ci->seq, __ATOMIC_ACQUIRE) != seq1 ||
          hdr_copy.meta_crc !=
              compute_item_crc_parts(hdr_copy, tail_buf.data(), tail_len)) {
        retry = true;
        break;
      }
      std::string_view ksv(tail_buf.data(), hdr_copy.key_size);
      std::string_view vsv(tail_buf.data() + hdr_copy.key_size,
                           hdr_copy.version_size);
      std::string_view scsv(
          tail_buf.data() + hdr_copy.key_size + hdr_copy.version_size,
          hdr_copy.scope_size);
      if (ksv == key && scsv == scope &&
          (version.empty() || vsv == version)) {
        return !is_item_expired(&hdr_copy, now);
      }
      cur = hdr_copy.access_hook;
      ++guard;
    }
    if (!retry) break;
  }
  return false;
}

bool CacheInstance::touch_key(std::string_view scope, std::string_view key,
                              std::string_view version) {
  if (!initialized() || read_only_ || key.empty()) return false;
  const uint32_t ss_id = subset_for_key(scope, key);
  Subset *ss = subsets_[ss_id].get();
  const uint32_t bucket = bucket_for_key(hash_key(scope, key));
  const uint32_t now = current_sec();

  std::lock_guard<std::mutex> lk(ss->mu);
  MemTransEntry item_ent =
      access_view_find_locked(ss, bucket, scope, key, version);
  if (!item_ent.valid()) return false;
  CacheItem *ci = resolve_item(item_ent);
  if (!ci || is_item_expired(ci, now)) return false;

  ci->access_time = now;
  if (ci->list_kind != kListNsTime) {
    if (opts_.evict_policy == EvictPolicy::kLRU) {
      if (ss->ctl->warm_tail != item_ent) {
        ss->wal.begin_tx();
        evict_view_remove_locked(ss, item_ent);
        evict_view_push_tail_locked(ss, item_ent, kListWarm);
        ss->wal.commit_tx();
      }
    } else if (opts_.evict_policy == EvictPolicy::k2Q) {
      if (ci->list_kind == kListWarm) {
        if (ci->hit_count < 255) ci->hit_count += 1;
        ss->wal.begin_tx();
        evict_view_remove_locked(ss, item_ent);
        evict_view_push_tail_locked(ss, item_ent, kListHot);
        ss->wal.commit_tx();
      } else if (ci->list_kind == kListHot && ss->ctl->hot_tail != item_ent) {
        ss->wal.begin_tx();
        evict_view_remove_locked(ss, item_ent);
        evict_view_push_tail_locked(ss, item_ent, kListHot);
        ss->wal.commit_tx();
      }
    }
  }
  ci->meta_crc = compute_item_crc(ci);
  return true;
}

// ==================== Offline Read-Only SHM Inspector ===================

int CacheInstance::inspect_offline_json(const std::string &instance_dir,
                                        std::string *json_out,
                                        std::string *error_out) {
  if (!json_out || instance_dir.empty()) return -EINVAL;

  const std::string cfg_path =
      instance_dir + "/config/cache_instance_config.shm";
  int cfd = ::open(cfg_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (cfd < 0) {
    if (error_out) {
      *error_out = "failed to open superblock " + cfg_path + ": " +
                   std::strerror(errno);
    }
    return -errno;
  }
  Superblock sb{};
  ssize_t nr = ::pread(cfd, &sb, sizeof(sb), 0);
  ::close(cfd);
  if (nr != static_cast<ssize_t>(sizeof(sb))) {
    if (error_out) *error_out = "truncated SHM superblock";
    return -EINVAL;
  }

  const bool magic_ok = (sb.magic == kSuperMagic);
  const bool ver_ok = (sb.version == kFormatVersion);
  const bool crc_ok = (sb.crc32c == compute_super_crc(sb));
  bool overall_ok = magic_ok && ver_ok && crc_ok;

  const size_t ctl_size = align_up(sizeof(SubsetControlHdr), 64);
  const size_t bkt_size =
      align_up(sizeof(MemTransEntry) * sb.buckets_per_subset, 64);

  uint64_t total_items = 0;
  uint64_t total_data_used = 0;
  uint64_t total_meta_used = 0;
  uint32_t uncommitted_wals = 0;

  std::ostringstream ss_json;
  ss_json << "[";
  for (uint32_t i = 0; i < sb.subset_count && i < 64; ++i) {
    if (i > 0) ss_json << ",";
    std::string spath =
        instance_dir + "/subset_" + std::to_string(i) + "/subset_meta.shm";
    int sfd = ::open(spath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
      overall_ok = false;
      ss_json << "{\"subset_id\":" << i << ",\"present\":false}";
      continue;
    }
    SubsetControlHdr ctl{};
    UndoJournal::Header wal_hdr{};
    ssize_t r1 = ::pread(sfd, &ctl, sizeof(ctl), 0);
    ssize_t r2 = ::pread(sfd, &wal_hdr, sizeof(wal_hdr),
                         static_cast<off_t>(ctl_size + bkt_size));
    ::close(sfd);

    const bool ctl_ok =
        (r1 == static_cast<ssize_t>(sizeof(ctl)) && ctl.magic == kSubsetMagic);
    const bool wal_magic_ok =
        (r2 == static_cast<ssize_t>(sizeof(wal_hdr)) &&
         wal_hdr.magic == kWalMagic && wal_hdr.version == kWalVersion);
    if (!ctl_ok) overall_ok = false;
    if (wal_magic_ok && wal_hdr.length > 0) ++uncommitted_wals;
    total_items += ctl.item_count;
    total_data_used += ctl.data_used_bytes;
    total_meta_used += ctl.meta_used_bytes;

    ss_json << "{\"subset_id\":" << i
            << ",\"present\":true"
            << ",\"ctl_ok\":" << (ctl_ok ? "true" : "false")
            << ",\"items\":" << ctl.item_count
            << ",\"data_used_bytes\":" << ctl.data_used_bytes
            << ",\"meta_used_bytes\":" << ctl.meta_used_bytes
            << ",\"warm_count\":" << ctl.warm_count
            << ",\"hot_count\":" << ctl.hot_count
            << ",\"time_count\":" << ctl.time_count
            << ",\"wal_ok\":" << (wal_magic_ok ? "true" : "false")
            << ",\"wal_active_bytes\":" << (wal_magic_ok ? wal_hdr.length : 0u)
            << ",\"wal_tx_seq\":" << (wal_magic_ok ? wal_hdr.tx_seq : 0u) << "}";
  }
  ss_json << "]";

  auto scan_pool = [&](bool is_meta, uint32_t seg_cnt,
                       uint64_t slab_bytes) -> std::string {
    std::ostringstream ps;
    ps << "[";
    uint32_t emitted = 0;
    for (uint32_t sid = 0; sid < seg_cnt && sid < 1024; ++sid) {
      std::string p = instance_dir + "/data/" +
                      (is_meta ? "seg_meta_" : "seg_data_") +
                      std::to_string(sid) + ".shm";
      int fd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) continue;
      SegmentHdr sh{};
      ssize_t rn = ::pread(fd, &sh, sizeof(sh), 0);
      if (rn != static_cast<ssize_t>(sizeof(sh))) {
        ::close(fd);
        continue;
      }
      const bool sh_ok =
          (sh.magic == (is_meta ? kSegMetaMagic : kSegDataMagic) &&
           sh.crc32c == tiered_crc32c(&sh, offsetof(SegmentHdr, crc32c)));
      if (!sh_ok) overall_ok = false;

      uint32_t assigned_slabs = 0;
      uint64_t total_pages = 0;
      uint64_t used_pages = 0;
      for (uint32_t sl = 0; sl < sh.slab_count && sl < 1024; ++sl) {
        if (((sh.slab_bitmap[sl / 64] >> (sl % 64)) & 1ULL) == 0) continue;
        ++assigned_slabs;
        SlabHdr slh{};
        off_t sl_off = static_cast<off_t>(
            sizeof(SegmentHdr) + static_cast<uint64_t>(sl) * slab_bytes);
        if (::pread(fd, &slh, sizeof(slh), sl_off) ==
                static_cast<ssize_t>(sizeof(slh)) &&
            slh.magic == kSlabMagic && slh.assigned == 1) {
          total_pages += slh.page_count;
          std::vector<uint64_t> bm(slh.bitmap_words, 0);
          if (!bm.empty() &&
              ::pread(fd, bm.data(), bm.size() * sizeof(uint64_t),
                      sl_off + static_cast<off_t>(sizeof(SlabHdr))) ==
                  static_cast<ssize_t>(bm.size() * sizeof(uint64_t))) {
            for (uint64_t w : bm) {
              used_pages += static_cast<uint64_t>(__builtin_popcountll(w));
            }
          }
        }
      }
      ::close(fd);

      if (emitted++ > 0) ps << ",";
      ps << "{\"segment_id\":" << sid
         << ",\"ok\":" << (sh_ok ? "true" : "false")
         << ",\"file_size\":" << sh.segment_file_size
         << ",\"slab_count\":" << sh.slab_count
         << ",\"assigned_slabs\":" << assigned_slabs
         << ",\"total_pages\":" << total_pages
         << ",\"used_pages\":" << used_pages << "}";
    }
    ps << "]";
    return ps.str();
  };

  std::string data_segs_json =
      scan_pool(/*is_meta=*/false, sb.data_segment_count, sb.data_slab_bytes);
  std::string meta_segs_json =
      scan_pool(/*is_meta=*/true, sb.meta_segment_count, sb.meta_slab_bytes);

  std::ostringstream out;
  out << "{\"ok\":" << (overall_ok ? "true" : "false")
      << ",\"format\":\"ossfs2_shm_v" << sb.version << "\""
      << ",\"instance_dir\":\"" << instance_dir << "\""
      << ",\"superblock\":{\"magic_ok\":" << (magic_ok ? "true" : "false")
      << ",\"version\":" << sb.version
      << ",\"crc_ok\":" << (crc_ok ? "true" : "false")
      << ",\"clean_shutdown\":" << (sb.clean_shutdown ? "true" : "false")
      << ",\"upgrade_generation\":" << sb.upgrade_generation
      << ",\"subset_count\":" << sb.subset_count
      << ",\"buckets_per_subset\":" << sb.buckets_per_subset
      << ",\"data_cap_bytes\":" << sb.data_cap_bytes
      << ",\"meta_cap_bytes\":" << sb.meta_cap_bytes
      << ",\"data_segment_bytes\":" << sb.data_segment_bytes
      << ",\"data_slab_bytes\":" << sb.data_slab_bytes
      << ",\"data_segment_count\":" << sb.data_segment_count
      << ",\"meta_segment_count\":" << sb.meta_segment_count << "}"
      << ",\"summary\":{\"total_items\":" << total_items
      << ",\"data_used_bytes\":" << total_data_used
      << ",\"meta_used_bytes\":" << total_meta_used
      << ",\"uncommitted_wals\":" << uncommitted_wals << "}"
      << ",\"subsets\":" << ss_json.str()
      << ",\"data_segments\":" << data_segs_json
      << ",\"meta_segments\":" << meta_segs_json << "}";
  *json_out = out.str();
  return overall_ok ? 0 : -EIO;
}

}  // namespace shm_engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

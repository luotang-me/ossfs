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

#include <sys/types.h>
#include <sys/uio.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cd_oauth.h"
#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

// Derives a mount-isolated persistent read-cache directory when
// cfg.read_cache_dir is omitted. Returns empty string if neither is set.
std::string derive_read_cache_dir(const CloudDriveConfig &cfg,
                                  const std::string &base_temp_dir);

// Derives a non-secret 16-hex account isolation scope hash from cfg so
// multiple accounts sharing a read_cache_dir (or switching accounts on the
// same directory) never collide on path-based IDs or leak cached blocks.
std::string derive_read_cache_account_scope(const CloudDriveConfig &cfg);

// Process-wide persistent local sparse-block read cache (comparable to
// `rclone --vfs-cache-mode=full` for reads).
//
// Each cached (provider, effective_id, version) tuple is stored as two mode-0600
// files in a mode-0700 directory:
//   <dir>/<key>.sparse : POSIX sparse file sized to file_size; only populated
//                        block_size ranges allocate real disk blocks.
//   <dir>/<key>.meta   : Atomic binary bitmap + metadata protected by CRC32.
//
// Thread safety: mu_ is never held across network I/O or large data copies.
// Open file descriptors survive concurrent LRU eviction, and per-key pinning
// + invalidation generations prevent stale writes from resurrecting evicted
// or overwritten items.
class SparseReadCache {
 public:
  enum class CompressMode : uint8_t {
    kOff = 0,
    kAuto = 1,  // Probe first 4 KiB; skip high-entropy/media/encrypted blobs
    kLz4 = 2,   // Always try LZ4 block compression (store compressed if >=10% saved)
  };

  static CompressMode parse_compress_mode(std::string_view s) {
    if (s == "auto") return CompressMode::kAuto;
    if (s == "lz4") return CompressMode::kLz4;
    return CompressMode::kOff;
  }

  SparseReadCache(std::string dir, uint64_t max_bytes,
                  uint64_t block_size = 1024ULL * 1024,
                  uint64_t min_free_bytes = 64ULL * 1024 * 1024,
                  bool fsync_writes = false,
                  CompressMode compress_mode = CompressMode::kOff,
                  std::string account_scope = {});
  ~SparseReadCache();

  int init();

  const std::string &dir() const {
    return dir_;
  }
  const std::string &account_scope() const {
    return account_scope_;
  }
  uint64_t max_bytes() const {
    return max_bytes_;
  }
  uint64_t block_size() const {
    return block_size_;
  }

  static std::string make_key(Provider provider,
                              const std::string &effective_id,
                              const std::string &version);

  bool has_range(const std::string &key, uint64_t file_size, uint64_t offset,
                 uint64_t len);

  // Serves [offset, offset + sum(iov)) from local sparse cache if all covering
  // blocks are populated. Returns bytes read on hit, or -ENOENT on miss.
  ssize_t read_to_iov(const std::string &key, uint64_t file_size,
                      uint64_t offset, const struct iovec *iov, int iovcnt,
                      bool count_hit = true);

  // Serves [obj_offset, obj_offset + count) into dst_fd at fd_offset if all
  // covering blocks are populated. Returns bytes read on hit, or -ENOENT on
  // miss.
  ssize_t read_to_fd(const std::string &key, uint64_t file_size, int dst_fd,
                     off_t fd_offset, uint64_t obj_offset, size_t count,
                     bool count_hit = true);

  // Zero-copy FUSE splice helper: if [offset, offset + clamped_len) is fully
  // populated on disk, duplicates the backing .sparse fd (with O_CLOEXEC),
  // sets *fd_out and *fd_off_out, and returns clamped_len. Caller owns
  // *fd_out and must ::close() it. Returns -ENOENT on miss.
  ssize_t open_cached_range_fd(const std::string &key, uint64_t file_size,
                               uint64_t offset, size_t count, int *fd_out,
                               off_t *fd_off_out, bool count_hit = true);

  // Linux 6.9+ FUSE_PASSTHROUGH helper: if the ENTIRE file [0, file_size) is
  // populated on disk (file_size > 0), duplicates the read-only backing
  // .sparse fd (with O_CLOEXEC) into *fd_out and returns 0. Caller owns
  // *fd_out and must ::close() it. Returns -ENOENT if not 100% cached.
  int open_fully_cached_fd(const std::string &key, uint64_t file_size,
                           int *fd_out, bool count_hit = true);

  // Older-kernel userspace bypass helper (libossfs2_bypass.so): if the ENTIRE
  // file [0, file_size) is populated on disk (file_size > 0) and the backing
  // .sparse file matches file_size, publishes an immutable per-instance hard
  // link (<key>.<instance_id>.full) and writes its canonical absolute path into
  // *path_out. Subsequent evictions unlink the hard link and new partial fills
  // use a fresh instance_id, eliminating TOCTOU against holey sparse files.
  bool get_fully_cached_file_path(const std::string &key, uint64_t file_size,
                                  std::string *path_out,
                                  bool count_hit = false);

  // Persists one or more block-aligned blocks into <key>.sparse and updates the
  // atomic .meta bitmap. Enforces max_bytes_ via LRU eviction.
  int write_aligned_blocks(const std::string &key, const std::string &item_id,
                           uint64_t file_size, uint64_t aligned_offset,
                           const void *data, size_t len);

  // Removes all cached versions associated with item_id.
  void invalidate_item(const std::string &item_id);

  // Removes a single cached key (e.g., on post-download checksum mismatch).
  void invalidate_key(const std::string &key);

  // Download-before-publish integrity state (Ch 20.4.4 ModelScope Hub pattern):
  // tracks whether a 100%-populated cache entry has passed end-to-end remote
  // checksum verification before being published to FUSE_PASSTHROUGH / bypass.
  bool is_fully_cached(const std::string &key, uint64_t file_size);
  bool is_entry_verified(const std::string &key);
  void mark_entry_verified(const std::string &key);

  // Evicts unpinned entries idle for at least max_age_sec seconds.
  // When now_sec == 0, uses std::time(nullptr). Returns evicted count.
  size_t evict_expired(uint64_t max_age_sec, uint64_t now_sec = 0);

  // P9-4: SharedStagingQuota CLEAN eviction hook. Evicts unpinned LRU entries
  // until at least `target_bytes` are freed (or no victims remain), returning
  // actual bytes reclaimed.
  uint64_t evict_bytes_for_quota(uint64_t target_bytes);

  // FS_IOC_FIEMAP-aware extent inspection (with SEEK_DATA/SEEK_HOLE fallback on
  // tmpfs) and sub-file cold-range FALLOC_FL_PUNCH_HOLE eviction so giant
  // sparse cached files can reclaim cold middle blocks while keeping hot
  // header/footer blocks cached.
  struct ExtentSpan {
    uint64_t logical = 0;
    uint64_t length = 0;
    uint32_t flags = 0;
  };
  int query_allocated_extents(const std::string &key,
                              std::vector<ExtentSpan> *extents_out);
  int punch_cold_block_range(const std::string &key, uint64_t start_blk,
                             uint64_t block_count,
                             uint64_t *freed_bytes_out = nullptr);

  // Computes contiguous block-aligned missing [offset, len] intervals needed
  // to cover [offset, offset + len) of file_size. Empty when fully cached.
  std::vector<std::pair<uint64_t, uint64_t>> find_missing_ranges(
      const std::string &key, uint64_t file_size, uint64_t offset,
      uint64_t len);

  // Direct-to-FD streaming handle: allows HTTP downloads to write directly into
  // <key>.sparse via FdResponseSink without allocating multi-MB heap buffers.
  struct DirectWriteHandle {
    int fd = -1;
    std::string key;
    std::string item_id;
    uint64_t file_size = 0;
    uint64_t aligned_offset = 0;
    uint64_t expected_len = 0;
    uint64_t start_gen = 0;
    uint64_t start_clear_gen = 0;
  };
  int begin_direct_write(const std::string &key, const std::string &item_id,
                         uint64_t file_size, uint64_t aligned_offset,
                         uint64_t len, DirectWriteHandle *out);
  int commit_direct_write(DirectWriteHandle *h, uint64_t bytes_written);
  void abort_direct_write(DirectWriteHandle *h);

  // Flushes any debounced dirty .meta bitmap files to disk atomically.
  void flush_dirty_meta();

  // Single-flight guard for foreground fills and async read-ahead on
  // (key, block_idx). Returns false if already present or currently in flight.
  bool try_begin_prefetch(const std::string &key, uint64_t file_size,
                          uint64_t block_idx);
  bool is_block_inflight(const std::string &key, uint64_t block_idx);
  // Waits cooperatively (Photon-safe) up to max_wait_ms for any in-flight
  // block fetch covering [start_blk, end_blk] to finish.
  void wait_for_blocks(const std::string &key, uint64_t start_blk,
                       uint64_t end_blk, uint64_t max_wait_ms);
  void end_prefetch(const std::string &key, uint64_t block_idx);

  // Drops all cached entries on disk and in memory.
  void clear();

  // P1-1 Footer Pinning: marks an entry as holding a pinned footer block so
  // LRU eviction prefers evicting non-footer entries first.
  bool pin_footer(const std::string &key);
  bool is_footer_pinned(const std::string &key);

  // P1-2 (ByteFuse Prefetch O_TMPFILE Spillover): Anonymous unlinked ring-slot
  // file on dir_ for transient speculative read-ahead blocks. Leaves zero
  // directory entries / .meta files and is automatically reclaimed by the
  // kernel on close or SIGKILL.
  bool enable_otmpfile_spill(uint64_t max_spill_bytes = 0);
  bool otmpfile_spill_active() const {
    return spill_fd_ >= 0;
  }
  bool write_prefetch_spill_block(const std::string &raw_key,
                                  uint64_t file_size, uint64_t block_idx,
                                  const void *data, size_t len,
                                  const std::string &item_id = "");
  void invalidate_spill_block(const std::string &raw_key, uint64_t block_idx);
  // P16-B2: Convenience adapter binding SharedPrefetchPool 60s idle RAM
  // demotion directly into this SparseReadCache's anonymous O_TMPFILE ring.
  bool spill_idle_prefetch_block(const std::string &path, uint64_t offset,
                                 const std::string &data) {
    if (!otmpfile_spill_active() || data.empty() || block_size_ == 0) {
      return false;
    }
    return write_prefetch_spill_block(path, offset + data.size(),
                                      offset / block_size_, data.data(),
                                      data.size());
  }
  bool read_idle_prefetch_block(const std::string &path, uint64_t offset,
                                std::string *data_out);
  void invalidate_idle_prefetch_block(const std::string &path,
                                      uint64_t offset) {
    if (block_size_ == 0) return;
    invalidate_spill_block(path, offset / block_size_);
  }
  uint64_t otmpfile_spill_writes() const {
    return otmpfile_spill_writes_.load(std::memory_order_relaxed);
  }
  uint64_t otmpfile_spill_hits() const {
    return otmpfile_spill_hits_.load(std::memory_order_relaxed);
  }
  size_t otmpfile_spill_cached_blocks();

  CompressMode compress_mode() const {
    return compress_mode_;
  }
  uint64_t compressed_raw_bytes() const {
    return compressed_raw_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t compressed_disk_bytes() const {
    return compressed_disk_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t compression_skipped_blocks() const {
    return compression_skipped_blocks_.load(std::memory_order_relaxed);
  }

  uint64_t total_present_bytes();
  size_t entry_count();
  uint64_t hits() const {
    return hits_.load(std::memory_order_relaxed);
  }
  uint64_t misses() const {
    return misses_.load(std::memory_order_relaxed);
  }
  uint64_t lockfree_fd_opens() const {
    return lockfree_fd_opens_.load(std::memory_order_relaxed);
  }

 private:
  struct FdHandle {
    int fd = -1;
    explicit FdHandle(int f) : fd(f) {}
    ~FdHandle();
    FdHandle(const FdHandle &) = delete;
    FdHandle &operator=(const FdHandle &) = delete;
  };
  struct PooledFd {
    std::shared_ptr<FdHandle> handle;
    std::list<std::string>::iterator lru_it;
  };

  struct EntryMeta {
    std::string key;
    std::string item_id;
    uint64_t file_size = 0;
    uint64_t block_size = 0;
    uint64_t last_access_sec = 0;
    uint64_t present_bytes = 0;
    uint64_t meta_gen = 0;
    uint64_t instance_id = 0;
    uint64_t last_meta_flush_us = 0;
    std::string full_link_path;
    std::vector<uint8_t> bitmap;
    // Maps compressed block_idx -> on-disk compressed file size (header + payload).
    // Empty when entry is uncompressed (eligible for FUSE_PASSTHROUGH / bypass).
    std::unordered_map<uint64_t, uint32_t> comp_blocks;
    // P64 (G63-P1-09): Per-block CRC32 checksums for cached blocks.
    std::unordered_map<uint64_t, uint32_t> block_crcs;
    bool footer_pinned = false;
    bool verified = false;
    bool in_lru = false;
    std::list<std::string>::iterator lru_it;
  };

  std::string scope_key(const std::string &key) const;

  std::string sparse_path(const std::string &key) const {
    return dir_ + "/" + key + ".sparse";
  }
  std::string meta_path(const std::string &key) const {
    return dir_ + "/" + key + ".meta";
  }
  std::string lz4_block_path(const std::string &key, uint64_t blk) const {
    return dir_ + "/" + key + ".b" + std::to_string(blk) + ".lz4";
  }

  int write_lz4_block_file(const std::string &key, uint64_t blk,
                           const void *raw_data, size_t raw_len,
                           uint64_t tmp_seq, uint32_t *disk_bytes_out);
  int read_lz4_block_file(const std::string &key, uint64_t blk,
                          size_t expected_raw_len, std::vector<uint8_t> *out);
  bool try_compress_block_on_disk(const std::string &key, uint64_t blk,
                                  const uint8_t *raw_data, size_t raw_len,
                                  uint64_t tmp_seq, uint32_t *disk_bytes_out);

  static bool range_covered(const EntryMeta &e, uint64_t offset, uint64_t len);
  static uint64_t compute_present_bytes(const EntryMeta &e);
  static std::string serialize_meta(const EntryMeta &e);
  static bool parse_meta(const std::string &key, std::string_view raw,
                         EntryMeta *out);

  struct BorrowedFdResult {
    std::shared_ptr<FdHandle> handle;
    std::unordered_set<uint64_t> comp_blocks;
    uint64_t instance_id = 0;
    std::string full_link_path;
    bool compressed_rejected = false;
  };

  // P6-1: Acquires a pooled read FD for `key` covering [offset, offset+len).
  // Executes ::open() and evicted FD ::close() strictly outside mu_ so slow
  // filesystem metadata opens never stall concurrent cache hits/evictions.
  BorrowedFdResult borrow_read_fd(const std::string &key, uint64_t file_size,
                                  uint64_t offset, uint64_t len,
                                  bool reject_if_compressed = false,
                                  bool collect_comp_blocks = false);
  int persist_meta_file(const EntryMeta &e, uint64_t tmp_seq);
  void tombstone_entry_files_locked(
      const std::string &key, const std::string &full_link_path,
      std::vector<std::string> *tombstones,
      const std::unordered_map<uint64_t, uint32_t> *comp_blocks = nullptr);
  static void unlink_tombstones(const std::vector<std::string> &tombstones);
  void remove_entry_files(const std::string &key);
  void collect_lru_victims_locked(const std::string &exclude_key,
                                  std::vector<std::string> *tombstones);
  bool evict_one_lru_victim(const std::string &exclude_key,
                            uint64_t *evicted_bytes = nullptr);
  bool query_avail_space(uint64_t *avail_out) const;
  bool has_sufficient_free_space(uint64_t needed_bytes) const;
  bool ensure_space_for_write(const std::string &exclude_key,
                              uint64_t needed_bytes);

  uint64_t get_invalidate_gen_locked(const std::string &item_id) const {
    if (item_id.empty()) return 0;
    auto it = invalidate_gen_.find(item_id);
    return it == invalidate_gen_.end() ? 0 : it->second;
  }
  uint64_t get_key_invalidate_gen_locked(const std::string &key) const {
    if (key.empty()) return 0;
    auto it = key_invalidate_gen_.find(key);
    return it == key_invalidate_gen_.end() ? 0 : it->second;
  }
  void unpin_locked(const std::string &key, const std::string &item_id);
  void touch_entry_lru_locked(EntryMeta &e);
  void erase_entry_lru_locked(EntryMeta &e);
  void erase_pooled_fd_locked(const std::string &key);

  const std::string dir_;
  std::string canonical_dir_;
  const uint64_t max_bytes_;
  const uint64_t block_size_;
  const uint64_t min_free_bytes_;
  const bool fsync_writes_;
  const CompressMode compress_mode_;
  std::string account_scope_;
  std::string scope_prefix_;
  std::atomic<uint64_t> compressed_raw_bytes_{0};
  std::atomic<uint64_t> compressed_disk_bytes_{0};
  std::atomic<uint64_t> compression_skipped_blocks_{0};
  int lock_fd_ = -1;

  std::mutex mu_;
  std::condition_variable prefetch_cv_;
  std::mutex meta_persist_mu_;
  uint64_t seq_ = 0;
  uint64_t clear_gen_ = 0;
  uint64_t total_present_bytes_ = 0;
  std::list<std::string> entry_lru_;
  std::unordered_map<std::string, EntryMeta> entries_;
  std::unordered_map<std::string, uint64_t> persisted_gen_;
  std::unordered_map<std::string, uint64_t> data_synced_gen_;
  std::unordered_set<std::string> dirty_meta_keys_;
  // Non-Photon OS background flusher for non-fsync .meta updates so Photon
  // HTTP vCPU threads never block on fdatasync/fsync/fsync_dir (H5).
  void schedule_async_meta_flush_locked();
  void run_async_meta_flusher();
  void stop_async_meta_flusher();
  std::mutex meta_flush_mu_;
  std::condition_variable meta_flush_cv_;
  bool meta_flush_pending_ = false;
  bool meta_flush_stop_ = false;
  std::thread *meta_flush_th_ = nullptr;
  std::list<std::string> fd_lru_;
  std::unordered_map<std::string, PooledFd> open_read_fds_;
  std::unordered_map<std::string, std::unordered_set<std::string>> item_to_keys_;
  std::unordered_map<std::string, uint32_t> pinned_;
  std::unordered_map<std::string, uint32_t> pinned_items_;
  std::unordered_map<std::string, uint64_t> invalidate_gen_;
  std::unordered_map<std::string, uint64_t> key_invalidate_gen_;
  std::unordered_set<std::string> prefetching_;
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> lockfree_fd_opens_{0};

  // P1-2: Anonymous O_TMPFILE prefetch spillover ring.
  struct SpillSlot {
    std::string tag;
    std::string key;
    std::string item_id;
    uint64_t file_size = 0;
    uint32_t valid_len = 0;
    uint32_t crc32 = 0;
    uint64_t gen = 0;
  };
  struct SpillLoc {
    uint32_t slot = 0;
    uint64_t gen = 0;
    uint64_t file_size = 0;
    uint32_t valid_len = 0;
    uint32_t crc32 = 0;
  };
  ssize_t read_from_spill_to_iov(const std::string &scoped_key,
                                 uint64_t file_size, uint64_t offset,
                                 const struct iovec *iov, int iovcnt);
  void invalidate_spill_key(const std::string &scoped_key);
  void invalidate_spill_item(const std::string &item_id);
  void clear_spill();

  int spill_fd_ = -1;
  uint32_t spill_slots_ = 0;
  std::mutex spill_mu_;
  uint64_t spill_cursor_ = 0;
  uint64_t spill_inval_gen_ = 0;
  std::vector<SpillSlot> spill_ring_;
  std::unordered_map<std::string, SpillLoc> spill_map_;
  std::atomic<uint64_t> otmpfile_spill_writes_{0};
  std::atomic<uint64_t> otmpfile_spill_hits_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

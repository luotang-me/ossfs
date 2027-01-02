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

#include "chunk_block_cache_engine.h"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <set>
#include <sstream>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

namespace {

inline uint64_t align_up_u64(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  return (v + align - 1) & ~(align - 1);
}

}  // namespace

uint32_t ChunkBlockCacheEngine::compute_super_crc(const OnDiskSuperBlock &sb) {
  OnDiskSuperBlock copy = sb;
  copy.crc32c = 0;
  return tiered_crc32c(&copy, sizeof(copy));
}

uint32_t ChunkBlockCacheEngine::compute_slot_crc(const SlotMeta &sm) {
  SlotMeta copy = sm;
  copy.meta_crc32c = 0;
  return tiered_crc32c(&copy, sizeof(copy));
}

uint64_t ChunkBlockCacheEngine::mix_admission_hash(const BlockKey &bk) {
  uint64_t h = bk.path_hi ^ (bk.path_lo * 0x9E3779B97F4A7C15ULL) ^
               (bk.block_index * 0xBF58476D1CE4E5B9ULL);
  h ^= h >> 33;
  h *= 0xFF51AFD7ED558CCDULL;
  h ^= h >> 33;
  return h;
}

uint64_t ChunkBlockCacheEngine::hash_scope_name(std::string_view scope) {
  if (scope.empty()) return 0;
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : scope) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  return h == 0 ? 1ULL : h;
}

uint64_t ChunkBlockCacheEngine::slot_meta_scope_hash(const SlotMeta &sm) {
  uint64_t sh = 0;
  std::memcpy(&sh, sm.pad, sizeof(sh));
  return sh;
}

void ChunkBlockCacheEngine::set_slot_meta_scope_hash(SlotMeta *sm,
                                                     uint64_t sh) {
  if (!sm) return;
  std::memcpy(sm->pad, &sh, sizeof(sh));
}

void ChunkBlockCacheEngine::set_scope_quota(std::string_view scope,
                                            uint64_t max_bytes) {
  const uint64_t sh = hash_scope_name(scope);
  if (sh == 0) return;
  std::unique_lock<std::shared_mutex> lk(mu_);
  if (max_bytes == 0) {
    scope_quotas_.erase(sh);
  } else {
    scope_quotas_[sh] = max_bytes;
  }
}

uint64_t ChunkBlockCacheEngine::scope_used_bytes(std::string_view scope) const {
  const uint64_t sh = hash_scope_name(scope);
  if (sh == 0) return 0;
  std::shared_lock<std::shared_mutex> lk(mu_);
  auto it = scope_used_bytes_.find(sh);
  return it != scope_used_bytes_.end() ? it->second : 0ULL;
}

ChunkBlockCacheEngine::ChunkBlockCacheEngine(
    std::shared_ptr<storage::IStorageIoEngine> io, Options opts)
    : io_(std::move(io)),
      opts_(opts),
      admission_(create_admission_policy(opts.admission_policy,
                                         opts.admission_warmup_ratio,
                                         opts.seq_cutoff_bytes)) {
  block_size_ = std::clamp<uint64_t>(opts_.block_size, 4096ULL,
                                     16ULL * 1024 * 1024);
  slot_data_bytes_ = align_up_u64(block_size_, 4096ULL);
  if (opts_.high_priority_reserve_pct > 50) opts_.high_priority_reserve_pct = 50;
  if (opts_.watermark_l1_pct < 10) opts_.watermark_l1_pct = 10;
  if (opts_.watermark_l1_pct > 95) opts_.watermark_l1_pct = 95;
  if (opts_.watermark_l2_pct <= opts_.watermark_l1_pct) {
    opts_.watermark_l2_pct = std::min<uint32_t>(98, opts_.watermark_l1_pct + 10);
  }
}

ChunkBlockCacheEngine::~ChunkBlockCacheEngine() { shutdown(); }

int ChunkBlockCacheEngine::init() {
  if (initialized_.load(std::memory_order_acquire)) return 0;
  if (!io_) return -EINVAL;
  if (!io_->is_open()) {
    int rc = io_->init();
    if (rc != 0) return rc;
  }

  int rc = load_or_format();
  if (rc != 0) return rc;

  initialized_.store(true, std::memory_order_release);

  if ((opts_.enable_bg_reclaim && opts_.bg_reclaim_interval_ms > 0) ||
      (opts_.async_meta_flush && !opts_.fsync_meta)) {
    std::lock_guard<std::mutex> lk(bg_mu_);
    bg_stopping_ = false;
    bg_running_.store(true, std::memory_order_release);
    bg_thread_ = std::thread(&ChunkBlockCacheEngine::bg_reclaim_loop, this);
  }
  return 0;
}

void ChunkBlockCacheEngine::shutdown() {
  {
    std::lock_guard<std::mutex> lk(bg_mu_);
    bg_stopping_ = true;
  }
  bg_cv_.notify_all();
  if (bg_thread_.joinable()) bg_thread_.join();
  bg_running_.store(false, std::memory_order_release);

  if (!initialized_.exchange(false, std::memory_order_acq_rel)) return;
  if (io_ && io_->is_open() && slot_count_ > 0) {
    (void)flush_meta();
    const uint64_t next_gen =
        sb_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    (void)write_superblock(next_gen, /*both_copies=*/true);
    (void)io_->fdatasync(0, storage::IoPriority::kForegroundWrite);
  }
}

int ChunkBlockCacheEngine::write_superblock(uint64_t generation,
                                            bool both_copies) {
  const uint64_t epoch = boot_epoch_sec_.load(std::memory_order_relaxed);
  OnDiskSuperBlock sb{};
  sb.magic = kSuperMagic;
  sb.version = kFormatVersion;
  sb.reserved0 = static_cast<uint32_t>(epoch >> 32);
  sb.generation = generation;
  sb.uuid_hi = uuid_hi_;
  sb.uuid_lo = uuid_lo_;
  sb.slot_count = slot_count_;
  sb.block_size = block_size_;
  sb.slot_data_bytes = slot_data_bytes_;
  sb.meta_offset = meta_offset_;
  sb.meta_bytes = meta_bytes_;
  sb.data_offset = data_offset_;
  sb.reserved1 = static_cast<uint32_t>(epoch & 0xFFFFFFFFULL);
  sb.crc32c = compute_super_crc(sb);

  storage::AlignedBufferGuard page(io_->buffer_pool(), kSuperBlockBytes);
  if (!page.valid()) return -ENOMEM;
  std::memset(page.data(), 0, kSuperBlockBytes);
  std::memcpy(page.data(), &sb, sizeof(sb));

  auto write_copy = [&](uint64_t off) -> int {
    storage::StorageIoRequest req;
    req.op = storage::StorageIoRequest::Op::kWrite;
    req.handle_id = 0;
    req.offset = off;
    req.buf = page.data();
    req.length = kSuperBlockBytes;
    req.fixed_buf_index = page.fixed_buf_index();
    req.priority = storage::IoPriority::kForegroundWrite;
    int rc = io_->submit_batch(&req, 1);
    if (rc < 0) return rc;
    return (req.result == static_cast<ssize_t>(kSuperBlockBytes))
               ? 0
               : (req.result < 0 ? static_cast<int>(req.result) : -EIO);
  };

  if (both_copies) {
    int r0 = write_copy(0);
    int r1 = write_copy(kSuperBlockBytes);
    return r0 != 0 ? r0 : r1;
  }
  const uint64_t off = (generation % 2ULL == 0) ? 0ULL : kSuperBlockBytes;
  return write_copy(off);
}

int ChunkBlockCacheEngine::load_or_format() {
  uint64_t dev_cap = io_->capacity_bytes();
  if (dev_cap == 0) dev_cap = opts_.max_bytes;
  if (opts_.max_bytes > 0 && opts_.max_bytes < dev_cap) {
    dev_cap = opts_.max_bytes;
  }
  if (dev_cap < kMetaRegionOffset + 4096ULL + slot_data_bytes_) {
    return -ENOSPC;
  }

  // Probe both SuperBlock A (off=0) and SuperBlock B (off=4096) for crash-safe
  // ping-pong recovery.
  auto read_sb = [&](uint64_t off, OnDiskSuperBlock *out) -> bool {
    storage::AlignedBufferGuard page(io_->buffer_pool(), kSuperBlockBytes);
    if (!page.valid()) return false;
    ssize_t n = io_->pread(0, off, page.data(), kSuperBlockBytes,
                           storage::IoPriority::kForegroundRead);
    if (n != static_cast<ssize_t>(kSuperBlockBytes)) return false;
    OnDiskSuperBlock cand{};
    std::memcpy(&cand, page.data(), sizeof(cand));
    if (cand.magic != kSuperMagic || cand.version != kFormatVersion) {
      return false;
    }
    if (compute_super_crc(cand) != cand.crc32c) return false;
    if (cand.block_size != block_size_ ||
        cand.slot_data_bytes != slot_data_bytes_ || cand.slot_count == 0) {
      return false;
    }
    if (cand.data_offset + cand.slot_count * cand.slot_data_bytes > dev_cap) {
      return false;
    }
    *out = cand;
    return true;
  };

  OnDiskSuperBlock sba{}, sbb{};
  const bool ok_a = read_sb(0, &sba);
  const bool ok_b = read_sb(kSuperBlockBytes, &sbb);

  if (ok_a || ok_b) {
    const OnDiskSuperBlock &chosen =
        (ok_a && (!ok_b || sba.generation >= sbb.generation)) ? sba : sbb;
    uuid_hi_ = chosen.uuid_hi;
    uuid_lo_ = chosen.uuid_lo;
    slot_count_ = chosen.slot_count;
    meta_offset_ = chosen.meta_offset;
    meta_bytes_ = chosen.meta_bytes;
    data_offset_ = chosen.data_offset;
    sb_generation_.store(chosen.generation, std::memory_order_relaxed);
    const uint64_t now_epoch = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    boot_epoch_sec_.store(now_epoch, std::memory_order_relaxed);

    slots_ = std::make_unique<SlotRuntime[]>(static_cast<size_t>(slot_count_));
    free_slots_.clear();
    lru_.clear();
    key_index_.clear();
    file_slots_.clear();
    scope_used_bytes_.clear();
    occupied_slots_ = 0;
    high_priority_slots_ = 0;
    used_bytes_ = 0;

    // Load Meta Region in 1 MiB aligned chunks and rebuild in-memory index.
    const size_t chunk_bytes = 1024ULL * 1024;
    storage::AlignedBufferGuard mbuf(
        io_->buffer_pool(),
        std::min<uint64_t>(meta_bytes_, static_cast<uint64_t>(chunk_bytes)));
    if (!mbuf.valid()) return -ENOMEM;

    std::vector<std::pair<uint64_t, uint32_t>> recovered_order;
    recovered_order.reserve(static_cast<size_t>(slot_count_));
    uint64_t max_seq = 0;

    uint64_t done = 0;
    while (done < meta_bytes_) {
      const size_t take = static_cast<size_t>(
          std::min<uint64_t>(meta_bytes_ - done, mbuf.size()));
      ssize_t rn = io_->pread(0, meta_offset_ + done, mbuf.data(), take,
                              storage::IoPriority::kForegroundRead);
      if (rn != static_cast<ssize_t>(take)) return -EIO;

      const size_t slots_in_chunk = take / sizeof(SlotMeta);
      const uint32_t base_sid =
          static_cast<uint32_t>(done / sizeof(SlotMeta));
      for (size_t i = 0; i < slots_in_chunk; ++i) {
        const uint32_t sid = base_sid + static_cast<uint32_t>(i);
        if (sid >= slot_count_) break;
        SlotMeta sm{};
        std::memcpy(&sm,
                    static_cast<const char *>(mbuf.data()) +
                        i * sizeof(SlotMeta),
                    sizeof(sm));
        if (sm.magic == kSlotMagic && sm.state == 1 &&
            compute_slot_crc(sm) == sm.meta_crc32c &&
            sm.valid_len > 0 && sm.valid_len <= block_size_) {
          BlockKey bk{sm.path_hash_hi, sm.path_hash_lo, sm.block_index};
          auto it = key_index_.find(bk);
          if (it != key_index_.end()) {
            // Keep newer write_seq if duplicate key survived a crash.
            uint32_t old_sid = it->second;
            if (sm.write_seq > slots_[old_sid].meta.write_seq) {
              slots_[old_sid].meta.state = 0;
              free_slots_.push_back(old_sid);
              PathKey opk{slots_[old_sid].meta.path_hash_hi,
                          slots_[old_sid].meta.path_hash_lo};
              file_slots_[opk].erase(old_sid);
              --occupied_slots_;
              used_bytes_ -= slots_[old_sid].meta.valid_len;
              it->second = sid;
            } else {
              free_slots_.push_back(sid);
              continue;
            }
          } else {
            key_index_[bk] = sid;
          }
          slots_[sid].meta = sm;
          slots_[sid].priority = sm.reserved0[0];
          slots_[sid].scope_hash = slot_meta_scope_hash(sm);
          // Every recovered slot starts unverified in the new boot epoch so
          // CrcVerifyMode::kOncePerBoot validates it lazily on first read!
          slots_[sid].verified_in_boot.store(0, std::memory_order_relaxed);
          PathKey pk{sm.path_hash_hi, sm.path_hash_lo};
          file_slots_[pk].insert(sid);
          ++occupied_slots_;
          if (slots_[sid].priority > 0) ++high_priority_slots_;
          if (slots_[sid].scope_hash != 0) {
            scope_used_bytes_[slots_[sid].scope_hash] += sm.valid_len;
          }
          used_bytes_ += sm.valid_len;
          if (sm.write_seq > max_seq) max_seq = sm.write_seq;
          const uint64_t seq_val = sm.write_seq;
          recovered_order.emplace_back(seq_val, sid);
        } else {
          slots_[sid].meta.state = 0;
          free_slots_.push_back(sid);
        }
      }
      done += take;
    }

    // Reconstruct LRU list from oldest (back) to newest (front).
    std::sort(recovered_order.begin(), recovered_order.end());
    for (const auto &pr : recovered_order) {
      const uint32_t sid = pr.second;
      if (slots_[sid].meta.state != 1) continue;
      lru_.push_front(sid);
      slots_[sid].in_lru = true;
      slots_[sid].lru_it = lru_.begin();
    }
    write_seq_.store(max_seq + 1, std::memory_order_relaxed);
    watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);

    // Repair missing/corrupt superblock mirror on reattach.
    if (!ok_a || !ok_b || sba.generation != sbb.generation) {
      const uint64_t next_gen = chosen.generation + 1;
      sb_generation_.store(next_gen, std::memory_order_relaxed);
      (void)write_superblock(next_gen, /*both_copies=*/true);
      (void)io_->fdatasync(0, storage::IoPriority::kForegroundWrite);
    }

    LOG_INFO(
        "ChunkBlockCacheEngine recovered ` items / ` slots (gen=`, engine=`)",
        occupied_slots_, slot_count_, sb_generation_.load(), io_->name());
    return 0;
  }

  // Fresh format: compute exact slot_count fitting dev_cap including Meta Region.
  const uint64_t avail_after_sb = dev_cap - kMetaRegionOffset;
  uint64_t est_slots = avail_after_sb / (slot_data_bytes_ + sizeof(SlotMeta));
  while (est_slots > 0) {
    uint64_t mbytes =
        align_up_u64(est_slots * sizeof(SlotMeta), 4096ULL);
    uint64_t doff = kMetaRegionOffset + mbytes;
    if (doff + est_slots * slot_data_bytes_ <= dev_cap) break;
    --est_slots;
  }
  if (est_slots == 0) return -ENOSPC;

  std::random_device rd;
  uuid_hi_ = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
  uuid_lo_ = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
  slot_count_ = est_slots;
  meta_offset_ = kMetaRegionOffset;
  meta_bytes_ = align_up_u64(slot_count_ * sizeof(SlotMeta), 4096ULL);
  data_offset_ = meta_offset_ + meta_bytes_;

  // Zero-initialize Meta Region cleanly in aligned chunks.
  const size_t zchunk =
      static_cast<size_t>(std::min<uint64_t>(meta_bytes_, 1024ULL * 1024));
  storage::AlignedBufferGuard zbuf(io_->buffer_pool(), zchunk);
  if (!zbuf.valid()) return -ENOMEM;
  std::memset(zbuf.data(), 0, zchunk);
  uint64_t off = 0;
  while (off < meta_bytes_) {
    size_t take = static_cast<size_t>(
        std::min<uint64_t>(meta_bytes_ - off, static_cast<uint64_t>(zchunk)));
    ssize_t wn = io_->pwrite(0, meta_offset_ + off, zbuf.data(), take,
                             storage::IoPriority::kForegroundWrite);
    if (wn != static_cast<ssize_t>(take)) return -EIO;
    off += take;
  }

  const uint64_t fmt_epoch = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  boot_epoch_sec_.store(fmt_epoch, std::memory_order_relaxed);
  sb_generation_.store(1, std::memory_order_relaxed);
  int sb_rc = write_superblock(1, /*both_copies=*/true);
  if (sb_rc != 0) return sb_rc;
  (void)io_->fdatasync(0, storage::IoPriority::kForegroundWrite);

  slots_ = std::make_unique<SlotRuntime[]>(static_cast<size_t>(slot_count_));
  free_slots_.clear();
  free_slots_.reserve(static_cast<size_t>(slot_count_));
  for (uint64_t i = slot_count_; i > 0; --i) {
    free_slots_.push_back(static_cast<uint32_t>(i - 1));
  }
  lru_.clear();
  key_index_.clear();
  file_slots_.clear();
  scope_used_bytes_.clear();
  occupied_slots_ = 0;
  high_priority_slots_ = 0;
  used_bytes_ = 0;
  write_seq_.store(1, std::memory_order_relaxed);
  watermark_.store(DiskWatermarkLevel::kL0Normal, std::memory_order_relaxed);

  LOG_INFO("ChunkBlockCacheEngine formatted ` slots (` bytes/slot, engine=`)",
           slot_count_, slot_data_bytes_, io_->name());
  return 0;
}

int ChunkBlockCacheEngine::flush_meta_pages(
    const std::vector<uint32_t> &page_indices) {
  if (page_indices.empty()) return 0;

  std::set<uint32_t> uniq(page_indices.begin(), page_indices.end());
  const size_t n = uniq.size();
  std::vector<storage::AlignedBufferGuard> bufs;
  bufs.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    bufs.emplace_back(io_->buffer_pool(), 4096ULL);
    if (!bufs.back().valid()) return -ENOMEM;
    std::memset(bufs.back().data(), 0, 4096ULL);
  }
  std::vector<storage::StorageIoRequest> reqs(n);

  {
    std::shared_lock<std::shared_mutex> lk(mu_);
    size_t idx = 0;
    for (uint32_t pg : uniq) {
      const uint32_t first_sid = pg * kSlotsPerMetaPage;
      for (uint32_t j = 0; j < kSlotsPerMetaPage; ++j) {
        const uint32_t sid = first_sid + j;
        if (sid >= slot_count_) break;
        std::memcpy(static_cast<char *>(bufs[idx].data()) +
                        j * sizeof(SlotMeta),
                    &slots_[sid].meta, sizeof(SlotMeta));
      }
      reqs[idx].op = storage::StorageIoRequest::Op::kWrite;
      reqs[idx].handle_id = 0;
      reqs[idx].offset = meta_offset_ + static_cast<uint64_t>(pg) * 4096ULL;
      reqs[idx].buf = bufs[idx].data();
      reqs[idx].length = 4096ULL;
      reqs[idx].fixed_buf_index = bufs[idx].fixed_buf_index();
      reqs[idx].priority = storage::IoPriority::kForegroundWrite;
      ++idx;
    }
  }

  int rc = io_->submit_batch(reqs.data(), reqs.size());
  if (rc < 0) return rc;
  for (const auto &r : reqs) {
    if (r.result != 4096) {
      return r.result < 0 ? static_cast<int>(r.result) : -EIO;
    }
  }
  meta_flushes_.fetch_add(1, std::memory_order_relaxed);
  if (opts_.fsync_meta) {
    (void)io_->fdatasync(0, storage::IoPriority::kForegroundWrite);
  }
  return 0;
}

int ChunkBlockCacheEngine::enqueue_or_flush_meta_pages(
    const std::vector<uint32_t> &page_indices, bool force_sync) {
  if (page_indices.empty()) return 0;
  if (!force_sync && opts_.async_meta_flush && !opts_.fsync_meta &&
      bg_running_.load(std::memory_order_acquire)) {
    std::lock_guard<std::mutex> lk(meta_dirty_mu_);
    for (uint32_t pg : page_indices) pending_meta_pages_.insert(pg);
    return 0;
  }
  return flush_meta_pages(page_indices);
}

int ChunkBlockCacheEngine::flush_meta() {
  std::vector<uint32_t> pages;
  {
    std::lock_guard<std::mutex> lk(meta_dirty_mu_);
    if (pending_meta_pages_.empty()) return 0;
    pages.assign(pending_meta_pages_.begin(), pending_meta_pages_.end());
    pending_meta_pages_.clear();
  }
  return flush_meta_pages(pages);
}

void ChunkBlockCacheEngine::detach_slot_locked(
    uint32_t sid, std::vector<uint32_t> *dirty_meta_pages) {
  auto &sr = slots_[sid];
  if (sr.meta.state == 1) {
    BlockKey bk{sr.meta.path_hash_hi, sr.meta.path_hash_lo,
                sr.meta.block_index};
    auto it = key_index_.find(bk);
    if (it != key_index_.end() && it->second == sid) {
      key_index_.erase(it);
    }
    PathKey pk{sr.meta.path_hash_hi, sr.meta.path_hash_lo};
    auto fit = file_slots_.find(pk);
    if (fit != file_slots_.end()) {
      fit->second.erase(sid);
      if (fit->second.empty()) file_slots_.erase(fit);
    }
    if (occupied_slots_ > 0) --occupied_slots_;
    if (sr.priority > 0 && high_priority_slots_ > 0) --high_priority_slots_;
    if (sr.scope_hash != 0) {
      auto sit = scope_used_bytes_.find(sr.scope_hash);
      if (sit != scope_used_bytes_.end()) {
        if (sit->second > sr.meta.valid_len) {
          sit->second -= sr.meta.valid_len;
        } else {
          scope_used_bytes_.erase(sit);
        }
      }
    }
    if (used_bytes_ >= sr.meta.valid_len) {
      used_bytes_ -= sr.meta.valid_len;
    } else {
      used_bytes_ = 0;
    }
  }
  if (sr.in_lru) {
    lru_.erase(sr.lru_it);
    sr.in_lru = false;
  }
  sr.priority = 0;
  sr.scope_hash = 0;
  sr.verified_in_boot.store(0, std::memory_order_relaxed);
  sr.meta = SlotMeta{};
  sr.meta.state = 0;
  if (dirty_meta_pages) {
    dirty_meta_pages->push_back(sid / kSlotsPerMetaPage);
  }
}

DiskWatermarkLevel ChunkBlockCacheEngine::compute_watermark_locked() const {
  if (slot_count_ == 0) return DiskWatermarkLevel::kL0Normal;
  const uint64_t pct = (occupied_slots_ * 100ULL) / slot_count_;
  if (pct >= opts_.watermark_l2_pct) return DiskWatermarkLevel::kL2Emergency;
  if (pct >= opts_.watermark_l1_pct) return DiskWatermarkLevel::kL1Reclaim;
  return DiskWatermarkLevel::kL0Normal;
}

void ChunkBlockCacheEngine::enforce_scope_quota_locked(
    uint64_t scope_hash, uint64_t incoming_bytes,
    std::vector<uint32_t> *dirty_meta_pages,
    std::vector<uint64_t> *discard_offsets) {
  if (scope_hash == 0 || incoming_bytes == 0) return;
  uint64_t quota = opts_.default_scope_quota_bytes;
  auto qit = scope_quotas_.find(scope_hash);
  if (qit != scope_quotas_.end()) quota = qit->second;
  if (quota == 0) return;

  while (true) {
    auto uit = scope_used_bytes_.find(scope_hash);
    const uint64_t cur_used = (uit != scope_used_bytes_.end()) ? uit->second : 0;
    if (cur_used + incoming_bytes <= quota) break;

    bool evicted_one = false;
    for (auto rit = lru_.rbegin(); rit != lru_.rend(); ++rit) {
      const uint32_t cand = *rit;
      if (slots_[cand].scope_hash == scope_hash &&
          slots_[cand].pins.load(std::memory_order_acquire) == 0 &&
          !slots_[cand].writing) {
        detach_slot_locked(cand, dirty_meta_pages);
        free_slots_.push_back(cand);
        evictions_.fetch_add(1, std::memory_order_relaxed);
        scope_quota_evictions_.fetch_add(1, std::memory_order_relaxed);
        if (opts_.enable_discard && discard_offsets) {
          discard_offsets->push_back(slot_data_offset(cand));
        }
        evicted_one = true;
        break;
      }
    }
    if (!evicted_one) break;
  }
}

int ChunkBlockCacheEngine::allocate_slot_locked(
    uint32_t *slot_out, std::vector<uint32_t> *dirty_meta_pages,
    std::vector<uint64_t> *discard_offsets, uint8_t incoming_priority,
    uint64_t incoming_scope_hash, uint64_t incoming_bytes) {
  enforce_scope_quota_locked(incoming_scope_hash, incoming_bytes,
                             dirty_meta_pages, discard_offsets);

  // Under L2 emergency watermark, synchronously evict before taking free slots
  // so utilization stays bounded below ceiling.
  const bool need_evict =
      free_slots_.empty() ||
      (slot_count_ > 0 &&
       ((occupied_slots_ * 100ULL) / slot_count_) >= opts_.watermark_l2_pct);

  if (!need_evict && !free_slots_.empty()) {
    *slot_out = free_slots_.back();
    free_slots_.pop_back();
    return 0;
  }

  const uint64_t hp_reserve_slots =
      (opts_.high_priority_reserve_pct > 0 && slot_count_ > 0)
          ? std::max<uint64_t>(
                1ULL, (slot_count_ * opts_.high_priority_reserve_pct) / 100ULL)
          : 0ULL;
  auto can_evict_candidate = [&](uint32_t cand, bool strict_reserve) -> bool {
    if (slots_[cand].pins.load(std::memory_order_acquire) != 0 ||
        slots_[cand].writing) {
      return false;
    }
    if (strict_reserve && incoming_priority == 0 && hp_reserve_slots > 0 &&
        slots_[cand].priority > 0 && high_priority_slots_ <= hp_reserve_slots) {
      return false;
    }
    return true;
  };

  // Second-chance Clock-LRU scan from tail: preserve recently accessed hot
  // slots and honor high-priority slot reservation against normal scans.
  size_t second_chances = 0;
  static constexpr size_t kMaxSecondChances = 8;
  while (!lru_.empty()) {
    uint32_t victim = lru_.back();
    auto &vsr = slots_[victim];
    if (can_evict_candidate(victim, /*strict_reserve=*/true)) {
      const uint64_t touched =
          vsr.last_access_tick.load(std::memory_order_relaxed);
      if (touched > vsr.promoted_tick && second_chances < kMaxSecondChances) {
        vsr.promoted_tick = touched;
        lru_.splice(lru_.begin(), lru_, vsr.lru_it);
        ++second_chances;
        continue;
      }
      detach_slot_locked(victim, dirty_meta_pages);
      evictions_.fetch_add(1, std::memory_order_relaxed);
      if (opts_.enable_discard && discard_offsets) {
        discard_offsets->push_back(slot_data_offset(victim));
      }
      *slot_out = victim;
      return 0;
    }
    // Tail is pinned/writing or high-priority reserved: walk backward for
    // eligible normal-priority victim first, then relax reserve only if needed.
    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
      const bool strict = (pass == 0);
      for (auto rit = lru_.rbegin(); rit != lru_.rend(); ++rit) {
        const uint32_t cand = *rit;
        if (can_evict_candidate(cand, strict)) {
          detach_slot_locked(cand, dirty_meta_pages);
          evictions_.fetch_add(1, std::memory_order_relaxed);
          if (opts_.enable_discard && discard_offsets) {
            discard_offsets->push_back(slot_data_offset(cand));
          }
          *slot_out = cand;
          found = true;
          break;
        }
      }
    }
    if (found) return 0;
    break;
  }

  if (!free_slots_.empty()) {
    *slot_out = free_slots_.back();
    free_slots_.pop_back();
    return 0;
  }
  return -EBUSY;
}

std::shared_ptr<const std::string> ChunkBlockCacheEngine::lookup_read_cache(
    uint32_t sid, uint64_t write_seq, bool consume_on_hit) {
  if (opts_.read_cache_blocks == 0) return nullptr;
  std::lock_guard<std::mutex> lk(read_cache_mu_);
  auto it = read_cache_.find(sid);
  if (it == read_cache_.end()) return nullptr;
  if (it->second.write_seq != write_seq) {
    read_cache_lru_.erase(it->second.lru_it);
    read_cache_.erase(it);
    return nullptr;
  }
  auto payload = it->second.data;
  if (consume_on_hit) {
    read_cache_lru_.erase(it->second.lru_it);
    read_cache_.erase(it);
  } else {
    read_cache_lru_.splice(read_cache_lru_.begin(), read_cache_lru_,
                           it->second.lru_it);
  }
  return payload;
}

bool ChunkBlockCacheEngine::has_read_cache(uint32_t sid,
                                           uint64_t write_seq) const {
  if (opts_.read_cache_blocks == 0) return false;
  std::lock_guard<std::mutex> lk(read_cache_mu_);
  auto it = read_cache_.find(sid);
  return it != read_cache_.end() && it->second.write_seq == write_seq;
}

void ChunkBlockCacheEngine::insert_read_cache(
    uint32_t sid, uint64_t write_seq, uint32_t valid_len,
    std::shared_ptr<const std::string> data) {
  if (opts_.read_cache_blocks == 0 || !data) return;
  std::lock_guard<std::mutex> lk(read_cache_mu_);
  auto it = read_cache_.find(sid);
  if (it != read_cache_.end()) {
    it->second.write_seq = write_seq;
    it->second.valid_len = valid_len;
    it->second.data = std::move(data);
    read_cache_lru_.splice(read_cache_lru_.begin(), read_cache_lru_,
                           it->second.lru_it);
    return;
  }
  while (read_cache_.size() >= opts_.read_cache_blocks &&
         !read_cache_lru_.empty()) {
    uint32_t victim = read_cache_lru_.back();
    read_cache_lru_.pop_back();
    read_cache_.erase(victim);
  }
  read_cache_lru_.push_front(sid);
  ReadCacheEntry ent;
  ent.sid = sid;
  ent.write_seq = write_seq;
  ent.valid_len = valid_len;
  ent.data = std::move(data);
  ent.lru_it = read_cache_lru_.begin();
  read_cache_.emplace(sid, std::move(ent));
}

void ChunkBlockCacheEngine::erase_read_cache_slots(
    const std::vector<uint32_t> &sids) {
  if (sids.empty()) return;
  std::lock_guard<std::mutex> lk(read_cache_mu_);
  for (uint32_t sid : sids) {
    auto it = read_cache_.find(sid);
    if (it != read_cache_.end()) {
      read_cache_lru_.erase(it->second.lru_it);
      read_cache_.erase(it);
    }
  }
}

void ChunkBlockCacheEngine::clear_read_cache() {
  std::lock_guard<std::mutex> lk(read_cache_mu_);
  read_cache_lru_.clear();
  read_cache_.clear();
  last_read_path_ = PathKey{};
  last_read_blk_ = UINT64_MAX;
  seq_streak_ = 0;
}

ssize_t ChunkBlockCacheEngine::read_block(const TierCacheKey &key,
                                          uint64_t off_in_blk, void *dst,
                                          size_t len, TierReadContext *ctx) {
  if (!is_healthy() || !dst) return -ENOENT;
  if (len == 0) return 0;

  const auto ph = key.path_hash128();
  const auto vh = key.version_hash128();
  const BlockKey bk{ph.first, ph.second, key.block_index};
  const PathKey pk{ph.first, ph.second};
  if (admission_) admission_->record_access(mix_admission_hash(bk));

  struct FetchSlot {
    uint32_t sid = 0;
    SlotMeta snap{};
    bool is_primary = false;
  };
  std::vector<FetchSlot> fetch_slots;

  // Update lightweight sequential stream detector before pinning so we can
  // pin consecutive lookahead slots in the exact same shared_lock pass.
  bool want_seq_ra = false;
  if (opts_.read_cache_blocks >= 2 && opts_.seq_readahead_blocks >= 2) {
    std::lock_guard<std::mutex> rlk(read_cache_mu_);
    if (pk == last_read_path_ && key.block_index == last_read_blk_ + 1) {
      seq_streak_ = std::min<uint32_t>(seq_streak_ + 1, 64);
    } else if (pk == last_read_path_ && key.block_index == last_read_blk_) {
      // Sub-block read inside same block: preserve existing streak.
    } else {
      last_read_path_ = pk;
      seq_streak_ = (key.block_index == 0) ? 1u : 0u;
    }
    last_read_blk_ = key.block_index;
    want_seq_ra = (seq_streak_ >= 1);
  }

  uint32_t sid = 0;
  SlotMeta snap{};
  {
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = key_index_.find(bk);
    if (it == key_index_.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    sid = it->second;
    auto &sr = slots_[sid];
    if (sr.writing || sr.meta.state != 1 ||
        (!key.version.empty() &&
         (sr.meta.ver_hash_hi != vh.first ||
          sr.meta.ver_hash_lo != vh.second))) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    if (off_in_blk >= sr.meta.valid_len) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }
    snap = sr.meta;
    sr.last_access_tick.store(
        access_clock_.fetch_add(1, std::memory_order_relaxed),
        std::memory_order_relaxed);

    // Fast path: check streaming read-ahead / sub-block buffer BEFORE pinning
    // or issuing any O_DIRECT I/O. Consuming the tail of a block pops it from
    // read_cache_ so memory stays minimal and re-reads detect disk bit-rot.
    const size_t want_avail_fast =
        std::min<size_t>(len, static_cast<size_t>(snap.valid_len - off_in_blk));
    const bool reaches_block_end =
        (off_in_blk + want_avail_fast >= snap.valid_len);
    auto cached = lookup_read_cache(sid, snap.write_seq, reaches_block_end);
    if (cached && cached->size() >= off_in_blk + want_avail_fast) {
      lk.unlock();
      std::memcpy(dst, cached->data() + off_in_blk, want_avail_fast);
      hits_.fetch_add(1, std::memory_order_relaxed);
      read_cache_hits_.fetch_add(1, std::memory_order_relaxed);
      bytes_read_.fetch_add(want_avail_fast, std::memory_order_relaxed);
      if (ctx) {
        ctx->hit_tier = CacheTierKind::kLocalSsdFile;
        if (!key.version.empty()) ctx->resolved_version = key.version;
      }
      return static_cast<ssize_t>(want_avail_fast);
    }

    sr.pins.fetch_add(1, std::memory_order_acq_rel);
    fetch_slots.push_back(FetchSlot{sid, snap, /*is_primary=*/true});

    // Sequential read-ahead: pin up to (seq_readahead_blocks - 1) consecutive
    // resident neighbor blocks and read them together in ONE io_->submit_batch!
    if (want_seq_ra) {
      const uint32_t max_ra =
          std::min<uint32_t>(opts_.seq_readahead_blocks, opts_.read_cache_blocks);
      for (uint32_t step = 1; step < max_ra; ++step) {
        BlockKey nbk{ph.first, ph.second, key.block_index + step};
        auto nit = key_index_.find(nbk);
        if (nit == key_index_.end()) break;
        const uint32_t nsid = nit->second;
        auto &nsr = slots_[nsid];
        if (nsr.writing || nsr.meta.state != 1 || nsr.meta.valid_len == 0) {
          break;
        }
        if (!key.version.empty() &&
            (nsr.meta.ver_hash_hi != vh.first ||
             nsr.meta.ver_hash_lo != vh.second)) {
          break;
        }
        if (has_read_cache(nsid, nsr.meta.write_seq)) continue;
        nsr.pins.fetch_add(1, std::memory_order_acq_rel);
        nsr.last_access_tick.store(
            access_clock_.fetch_add(1, std::memory_order_relaxed),
            std::memory_order_relaxed);
        fetch_slots.push_back(FetchSlot{nsid, nsr.meta, /*is_primary=*/false});
      }
    }
  }

  auto unpin_one = [&](uint32_t target_sid, uint64_t expected_wseq,
                       bool corrupt) {
    slots_[target_sid].pins.fetch_sub(1, std::memory_order_acq_rel);
    if (!corrupt) return;  // Lock-free hot-path unpin!
    std::vector<uint32_t> dirty_pgs;
    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      if (slots_[target_sid].pins.load(std::memory_order_acquire) == 0 &&
          !slots_[target_sid].writing && slots_[target_sid].meta.state == 1 &&
          slots_[target_sid].meta.write_seq == expected_wseq) {
        detach_slot_locked(target_sid, &dirty_pgs);
        free_slots_.push_back(target_sid);
        watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);
      }
    }
    if (!dirty_pgs.empty()) (void)enqueue_or_flush_meta_pages(dirty_pgs);
  };

  const size_t want_avail =
      std::min<size_t>(len, static_cast<size_t>(snap.valid_len - off_in_blk));
  const bool primary_reaches_end =
      (off_in_blk + want_avail >= snap.valid_len);

  const CrcVerifyMode crc_mode = effective_crc_mode();
  const bool primary_needs_crc =
      (crc_mode == CrcVerifyMode::kAlways) ||
      (crc_mode == CrcVerifyMode::kOncePerBoot &&
       slots_[sid].verified_in_boot.load(std::memory_order_acquire) == 0);
  if (crc_mode == CrcVerifyMode::kOncePerBoot && !primary_needs_crc) {
    crc_lazy_skips_.fetch_add(1, std::memory_order_relaxed);
  }

  // Use full-slot batched DMA reads whenever CRC verification is needed OR
  // we have streaming read-ahead / partial sub-block reuse active.
  const bool use_full_slot_batch =
      primary_needs_crc || fetch_slots.size() > 1 ||
      (opts_.read_cache_blocks > 0 && !primary_reaches_end);

  if (use_full_slot_batch) {
    std::vector<storage::AlignedBufferGuard> bufs;
    bufs.reserve(fetch_slots.size());
    std::vector<storage::StorageIoRequest> reqs;
    std::vector<size_t> req_slot_idx;
    reqs.reserve(fetch_slots.size());
    req_slot_idx.reserve(fetch_slots.size());

    for (size_t i = 0; i < fetch_slots.size(); ++i) {
      const size_t alen = static_cast<size_t>(
          align_up_u64(fetch_slots[i].snap.valid_len, 4096ULL));
      storage::AlignedBufferGuard b(io_->buffer_pool(), alen);
      if (!b.valid()) {
        if (fetch_slots[i].is_primary) {
          for (size_t j = 0; j < fetch_slots.size(); ++j) {
            unpin_one(fetch_slots[j].sid, fetch_slots[j].snap.write_seq, false);
          }
          errors_.fetch_add(1, std::memory_order_relaxed);
          return -ENOMEM;
        }
        // Drop optional prefetch slot if DMA pool is tight.
        unpin_one(fetch_slots[i].sid, fetch_slots[i].snap.write_seq, false);
        continue;
      }
      storage::StorageIoRequest req;
      req.op = storage::StorageIoRequest::Op::kRead;
      req.handle_id = 0;
      req.offset = slot_data_offset(fetch_slots[i].sid);
      req.buf = b.data();
      req.length = alen;
      req.fixed_buf_index = b.fixed_buf_index();
      req.priority = fetch_slots[i].is_primary
                         ? storage::IoPriority::kForegroundRead
                         : storage::IoPriority::kPrefetch;
      bufs.push_back(std::move(b));
      reqs.push_back(req);
      req_slot_idx.push_back(i);
    }

    int rc = io_->submit_batch(reqs.data(), reqs.size());
    if (reqs.size() > 1) {
      batch_reads_.fetch_add(1, std::memory_order_relaxed);
    }

    ssize_t primary_ret = -EIO;
    for (size_t r = 0; r < reqs.size(); ++r) {
      const auto &fs = fetch_slots[req_slot_idx[r]];
      const bool io_ok =
          (rc >= 0 &&
           reqs[r].result >= static_cast<ssize_t>(fs.snap.valid_len));
      if (!io_ok) {
        unpin_one(fs.sid, fs.snap.write_seq, false);
        if (fs.is_primary) {
          errors_.fetch_add(1, std::memory_order_relaxed);
          primary_ret = -EIO;
        }
        continue;
      }
      const bool slot_needs_crc =
          (crc_mode == CrcVerifyMode::kAlways) ||
          (crc_mode == CrcVerifyMode::kOncePerBoot &&
           slots_[fs.sid].verified_in_boot.load(std::memory_order_acquire) ==
               0);
      if (slot_needs_crc) {
        const uint32_t actual_crc = tiered_crc32c(
            bufs[r].data(), static_cast<size_t>(fs.snap.valid_len));
        if (actual_crc != fs.snap.data_crc32c) {
          const uint32_t exp_crc = fs.snap.data_crc32c;
          crc_errors_.fetch_add(1, std::memory_order_relaxed);
          LOG_WARN(
              "ChunkBlockCacheEngine CRC32C mismatch on slot ` (exp=` got=`), "
              "auto-evicting for transparent refill",
              fs.sid, exp_crc, actual_crc);
          unpin_one(fs.sid, fs.snap.write_seq, /*corrupt=*/true);
          if (fs.is_primary) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            primary_ret = -ENOENT;
          }
          continue;
        }
        if (crc_mode == CrcVerifyMode::kOncePerBoot) {
          slots_[fs.sid].verified_in_boot.store(1, std::memory_order_release);
        }
      }

      if (fs.is_primary) {
        std::memcpy(dst, static_cast<const char *>(bufs[r].data()) + off_in_blk,
                    want_avail);
        if (!primary_reaches_end && opts_.read_cache_blocks > 0) {
          auto payload = std::make_shared<std::string>(
              static_cast<const char *>(bufs[r].data()),
              static_cast<size_t>(fs.snap.valid_len));
          insert_read_cache(fs.sid, fs.snap.write_seq, fs.snap.valid_len,
                            std::move(payload));
        }
        unpin_one(fs.sid, fs.snap.write_seq, false);
        primary_ret = static_cast<ssize_t>(want_avail);
      } else {
        auto payload = std::make_shared<std::string>(
            static_cast<const char *>(bufs[r].data()),
            static_cast<size_t>(fs.snap.valid_len));
        insert_read_cache(fs.sid, fs.snap.write_seq, fs.snap.valid_len,
                          std::move(payload));
        readahead_blocks_.fetch_add(1, std::memory_order_relaxed);
        unpin_one(fs.sid, fs.snap.write_seq, false);
      }
    }

    if (primary_ret < 0) return primary_ret;
  } else {
    const uint64_t slot_off = slot_data_offset(sid);
    ssize_t n = io_->pread(0, slot_off + off_in_blk, dst, want_avail,
                           storage::IoPriority::kForegroundRead);
    unpin_one(sid, snap.write_seq, false);
    if (n < static_cast<ssize_t>(want_avail)) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return -EIO;
    }
  }

  hits_.fetch_add(1, std::memory_order_relaxed);
  bytes_read_.fetch_add(want_avail, std::memory_order_relaxed);
  if (ctx) {
    ctx->hit_tier = CacheTierKind::kLocalSsdFile;
    if (!key.version.empty()) ctx->resolved_version = key.version;
  }
  return static_cast<ssize_t>(want_avail);
}

size_t ChunkBlockCacheEngine::read_blocks_batch(
    std::vector<BlockReadItem> &items) {
  if (!is_healthy() || items.empty()) return 0;
  if (items.size() == 1) {
    items[0].result = read_block(items[0].key, items[0].off_in_blk,
                                 items[0].dst, items[0].len, items[0].ctx);
    return items[0].result >= 0 ? 1u : 0u;
  }

  struct ActiveRead {
    size_t item_idx = 0;
    uint32_t sid = 0;
    SlotMeta snap{};
    size_t want_avail = 0;
    uint64_t read_off = 0;
    size_t copy_skip = 0;
    size_t aligned_len = 0;
    storage::AlignedBufferGuard buf;
  };

  std::vector<ActiveRead> active;
  active.reserve(items.size());

  // 1. Single shared-lock pass to lookup & pin all hitting slots.
  {
    std::shared_lock<std::shared_mutex> lk(mu_);
    for (size_t i = 0; i < items.size(); ++i) {
      auto &it = items[i];
      it.result = -ENOENT;
      if (!it.dst || it.len == 0) {
        it.result = (it.len == 0) ? 0 : -EINVAL;
        continue;
      }
      const auto ph = it.key.path_hash128();
      const auto vh = it.key.version_hash128();
      const BlockKey bk{ph.first, ph.second, it.key.block_index};
      if (admission_) admission_->record_access(mix_admission_hash(bk));

      auto kit = key_index_.find(bk);
      if (kit == key_index_.end()) {
        misses_.fetch_add(1, std::memory_order_relaxed);
        continue;
      }
      const uint32_t sid = kit->second;
      auto &sr = slots_[sid];
      if (sr.writing || sr.meta.state != 1 ||
          (!it.key.version.empty() &&
           (sr.meta.ver_hash_hi != vh.first ||
            sr.meta.ver_hash_lo != vh.second)) ||
          it.off_in_blk >= sr.meta.valid_len) {
        misses_.fetch_add(1, std::memory_order_relaxed);
        continue;
      }
      sr.pins.fetch_add(1, std::memory_order_acq_rel);
      sr.last_access_tick.store(
          access_clock_.fetch_add(1, std::memory_order_relaxed),
          std::memory_order_relaxed);

      ActiveRead ar;
      ar.item_idx = i;
      ar.sid = sid;
      ar.snap = sr.meta;
      ar.want_avail = std::min<size_t>(
          it.len, static_cast<size_t>(ar.snap.valid_len - it.off_in_blk));
      const uint64_t slot_off = slot_data_offset(sid);
      if (opts_.verify_crc32c) {
        ar.read_off = slot_off;
        ar.copy_skip = static_cast<size_t>(it.off_in_blk);
        ar.aligned_len =
            static_cast<size_t>(align_up_u64(ar.snap.valid_len, 4096ULL));
      } else {
        const uint64_t abs_off = slot_off + it.off_in_blk;
        const uint64_t aoff = (abs_off / 4096ULL) * 4096ULL;
        const uint64_t aend = align_up_u64(abs_off + ar.want_avail, 4096ULL);
        ar.read_off = aoff;
        ar.copy_skip = static_cast<size_t>(abs_off - aoff);
        ar.aligned_len = static_cast<size_t>(aend - aoff);
      }
      active.push_back(std::move(ar));
    }
  }

  if (active.empty()) return 0;

  // 2. Allocate DMA buffers & submit ONE batched I/O request via io_uring/libaio.
  std::vector<storage::StorageIoRequest> reqs;
  std::vector<size_t> req_to_active;
  reqs.reserve(active.size());
  req_to_active.reserve(active.size());

  for (size_t k = 0; k < active.size(); ++k) {
    auto &ar = active[k];
    ar.buf = storage::AlignedBufferGuard(io_->buffer_pool(), ar.aligned_len);
    if (!ar.buf.valid()) {
      slots_[ar.sid].pins.fetch_sub(1, std::memory_order_acq_rel);
      items[ar.item_idx].result = -ENOMEM;
      errors_.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    storage::StorageIoRequest req;
    req.op = storage::StorageIoRequest::Op::kRead;
    req.handle_id = 0;
    req.offset = ar.read_off;
    req.buf = ar.buf.data();
    req.length = ar.aligned_len;
    req.fixed_buf_index = ar.buf.fixed_buf_index();
    req.priority = storage::IoPriority::kForegroundRead;
    reqs.push_back(req);
    req_to_active.push_back(k);
  }

  int brc = reqs.empty() ? 0 : io_->submit_batch(reqs.data(), reqs.size());

  // 3. Verify CRC32C, copy out slices, unpin lock-free, and collect bad slots.
  size_t hit_cnt = 0;
  std::vector<std::pair<uint32_t, uint64_t>> corrupt_slots;

  for (size_t r = 0; r < reqs.size(); ++r) {
    auto &ar = active[req_to_active[r]];
    auto &it = items[ar.item_idx];
    const bool io_ok =
        (brc >= 0 &&
         reqs[r].result >=
             static_cast<ssize_t>(
                 opts_.verify_crc32c ? ar.snap.valid_len
                                     : (ar.copy_skip + ar.want_avail)));
    if (!io_ok) {
      slots_[ar.sid].pins.fetch_sub(1, std::memory_order_acq_rel);
      it.result = -EIO;
      errors_.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    if (opts_.verify_crc32c) {
      const uint32_t actual =
          tiered_crc32c(ar.buf.data(), static_cast<size_t>(ar.snap.valid_len));
      if (actual != ar.snap.data_crc32c) {
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        misses_.fetch_add(1, std::memory_order_relaxed);
        slots_[ar.sid].pins.fetch_sub(1, std::memory_order_acq_rel);
        const uint64_t wseq = ar.snap.write_seq;
        corrupt_slots.emplace_back(ar.sid, wseq);
        it.result = -ENOENT;
        continue;
      }
    }
    std::memcpy(it.dst, static_cast<const char *>(ar.buf.data()) + ar.copy_skip,
                ar.want_avail);
    slots_[ar.sid].pins.fetch_sub(1, std::memory_order_acq_rel);
    it.result = static_cast<ssize_t>(ar.want_avail);
    if (it.ctx) {
      it.ctx->hit_tier = CacheTierKind::kLocalSsdFile;
      if (!it.key.version.empty()) it.ctx->resolved_version = it.key.version;
    }
    hits_.fetch_add(1, std::memory_order_relaxed);
    bytes_read_.fetch_add(ar.want_avail, std::memory_order_relaxed);
    ++hit_cnt;
  }

  if (!corrupt_slots.empty()) {
    std::vector<uint32_t> dirty_pgs;
    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      for (const auto &cs : corrupt_slots) {
        const uint32_t csid = cs.first;
        if (slots_[csid].pins.load(std::memory_order_acquire) == 0 &&
            !slots_[csid].writing && slots_[csid].meta.state == 1 &&
            slots_[csid].meta.write_seq == cs.second) {
          detach_slot_locked(csid, &dirty_pgs);
          free_slots_.push_back(csid);
        }
      }
      watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);
    }
    if (!dirty_pgs.empty()) (void)enqueue_or_flush_meta_pages(dirty_pgs);
  }

  if (hit_cnt > 0) batch_reads_.fetch_add(1, std::memory_order_relaxed);
  return hit_cnt;
}

int ChunkBlockCacheEngine::put_block(const TierCacheKey &key, const void *data,
                                     size_t len, const TierReadContext *ctx) {
  BlockWriteItem item{key, data, len, ctx};
  return put_blocks_batch({item});
}

int ChunkBlockCacheEngine::put_blocks_batch(
    const std::vector<BlockWriteItem> &items) {
  if (!is_healthy() || items.empty()) return 0;

  struct PreparedWrite {
    size_t item_idx = 0;
    uint32_t sid = 0;
    BlockKey bk{};
    PathKey pk{};
    std::pair<uint64_t, uint64_t> vh{};
    uint64_t clear_ep = 0;
    uint64_t path_ep = 0;
    uint32_t data_crc = 0;
    size_t valid_len = 0;
    size_t aligned_len = 0;
    storage::AlignedBufferGuard buf;
  };

  std::vector<PreparedWrite> prepared;
  prepared.reserve(items.size());
  std::vector<uint32_t> evict_meta_pages;
  std::vector<uint64_t> discard_offsets;

  {
    std::unique_lock<std::shared_mutex> lk(mu_);
    const double fill_ratio =
        slot_count_ > 0
            ? static_cast<double>(occupied_slots_) /
                  static_cast<double>(slot_count_)
            : 0.0;
    const uint64_t cur_clear_ep = clear_epoch_.load(std::memory_order_acquire);

    for (size_t i = 0; i < items.size(); ++i) {
      const auto &it = items[i];
      if (!it.data || it.len == 0 || it.len > block_size_) continue;
      if (it.ctx && it.ctx->sse_c_no_disk_persist) continue;

      const auto ph = it.key.path_hash128();
      const auto vh = it.key.version_hash128();
      const BlockKey bk{ph.first, ph.second, it.key.block_index};
      const PathKey pk{ph.first, ph.second};

      const uint8_t prio = it.ctx ? it.ctx->cache_priority : 0;
      const uint64_t sc_hash = hash_scope_name(it.key.scope);

      // Check existing slot first.
      auto eit = key_index_.find(bk);
      uint32_t target_sid = 0;
      if (eit != key_index_.end()) {
        uint32_t existing_sid = eit->second;
        auto &esr = slots_[existing_sid];
        if (esr.meta.state == 1 && !esr.writing &&
            esr.meta.ver_hash_hi == vh.first &&
            esr.meta.ver_hash_lo == vh.second &&
            esr.meta.valid_len == it.len) {
          continue;  // Identical version already cached.
        }
        if (esr.pins.load(std::memory_order_acquire) == 0 && !esr.writing) {
          detach_slot_locked(existing_sid, &evict_meta_pages);
          target_sid = existing_sid;
        } else {
          if (allocate_slot_locked(&target_sid, &evict_meta_pages,
                                   &discard_offsets, prio, sc_hash,
                                   it.len) != 0) {
            continue;
          }
        }
      } else {
        if (admission_ &&
            !admission_->should_admit_block(ph.first ^ ph.second,
                                            it.key.block_index, block_size_,
                                            mix_admission_hash(bk),
                                            fill_ratio)) {
          continue;
        }
        if (allocate_slot_locked(&target_sid, &evict_meta_pages,
                                 &discard_offsets, prio, sc_hash,
                                 it.len) != 0) {
          continue;
        }
      }

      const size_t aligned_len =
          static_cast<size_t>(align_up_u64(it.len, 4096ULL));
      storage::AlignedBufferGuard buf(io_->buffer_pool(), aligned_len);
      if (!buf.valid()) {
        free_slots_.push_back(target_sid);
        continue;
      }

      slots_[target_sid].writing = true;
      uint64_t pep = 0;
      auto pit = path_epochs_.find(pk);
      if (pit != path_epochs_.end()) pep = pit->second;

      PreparedWrite pw;
      pw.item_idx = i;
      pw.sid = target_sid;
      pw.bk = bk;
      pw.pk = pk;
      pw.vh = vh;
      pw.clear_ep = cur_clear_ep;
      pw.path_ep = pep;
      pw.valid_len = it.len;
      pw.aligned_len = aligned_len;
      pw.buf = std::move(buf);
      prepared.push_back(std::move(pw));
    }
  }

  if (prepared.empty()) return 0;

  // Copy payloads into DMA-aligned buffers & compute CRC32C outside mu_.
  std::vector<storage::StorageIoRequest> data_reqs(prepared.size());
  for (size_t i = 0; i < prepared.size(); ++i) {
    auto &pw = prepared[i];
    const auto &it = items[pw.item_idx];
    std::memcpy(pw.buf.data(), it.data, pw.valid_len);
    if (pw.aligned_len > pw.valid_len) {
      std::memset(static_cast<char *>(pw.buf.data()) + pw.valid_len, 0,
                  pw.aligned_len - pw.valid_len);
    }
    pw.data_crc = tiered_crc32c(pw.buf.data(), pw.valid_len);

    data_reqs[i].op = storage::StorageIoRequest::Op::kWrite;
    data_reqs[i].handle_id = 0;
    data_reqs[i].offset = slot_data_offset(pw.sid);
    data_reqs[i].buf = pw.buf.data();
    data_reqs[i].length = pw.aligned_len;
    data_reqs[i].fixed_buf_index = pw.buf.fixed_buf_index();
    data_reqs[i].priority =
        (items.size() > 1) ? storage::IoPriority::kAsyncWriteback
                           : storage::IoPriority::kForegroundWrite;
  }

  int wrc = io_->submit_batch(data_reqs.data(), data_reqs.size());

  // Publish committed slots & collect dirty 4 KiB Meta Region pages.
  std::vector<uint32_t> dirty_meta_pages = std::move(evict_meta_pages);
  size_t committed = 0;
  int last_err = 0;
  {
    std::unique_lock<std::shared_mutex> lk(mu_);
    const uint64_t now_clear_ep = clear_epoch_.load(std::memory_order_acquire);

    for (size_t i = 0; i < prepared.size(); ++i) {
      auto &pw = prepared[i];
      auto &sr = slots_[pw.sid];
      sr.writing = false;

      const bool io_ok =
          (wrc >= 0 &&
           data_reqs[i].result == static_cast<ssize_t>(pw.aligned_len));
      uint64_t now_path_ep = 0;
      auto pit = path_epochs_.find(pw.pk);
      if (pit != path_epochs_.end()) now_path_ep = pit->second;
      const bool stale =
          (now_clear_ep != pw.clear_ep || now_path_ep != pw.path_ep);

      if (!io_ok || stale) {
        if (!io_ok) {
          errors_.fetch_add(1, std::memory_order_relaxed);
          last_err =
              data_reqs[i].result < 0 ? static_cast<int>(data_reqs[i].result)
                                      : -EIO;
        }
        sr.meta = SlotMeta{};
        sr.meta.state = 0;
        free_slots_.push_back(pw.sid);
        continue;
      }

      // If another concurrent writer published the same BlockKey first, retire
      // the older unpinned slot cleanly.
      auto dup = key_index_.find(pw.bk);
      if (dup != key_index_.end() && dup->second != pw.sid) {
        uint32_t old_sid = dup->second;
        if (slots_[old_sid].pins.load(std::memory_order_acquire) == 0 &&
            !slots_[old_sid].writing) {
          detach_slot_locked(old_sid, &dirty_meta_pages);
          free_slots_.push_back(old_sid);
        } else {
          key_index_.erase(dup);
        }
      }

      const auto &src_item = items[pw.item_idx];
      const uint8_t item_prio = src_item.ctx ? src_item.ctx->cache_priority : 0;
      const uint64_t item_sh = hash_scope_name(src_item.key.scope);

      SlotMeta sm{};
      sm.magic = kSlotMagic;
      sm.state = 1;
      sm.reserved0[0] = item_prio;
      sm.path_hash_hi = pw.bk.path_hi;
      sm.path_hash_lo = pw.bk.path_lo;
      sm.ver_hash_hi = pw.vh.first;
      sm.ver_hash_lo = pw.vh.second;
      sm.block_index = pw.bk.block_index;
      sm.file_size = src_item.key.file_size;
      sm.write_seq = write_seq_.fetch_add(1, std::memory_order_relaxed);
      sm.valid_len = static_cast<uint32_t>(pw.valid_len);
      sm.data_crc32c = pw.data_crc;
      set_slot_meta_scope_hash(&sm, item_sh);
      sm.meta_crc32c = compute_slot_crc(sm);

      sr.meta = sm;
      sr.priority = item_prio;
      sr.scope_hash = item_sh;
      sr.verified_in_boot.store(1, std::memory_order_release);
      const uint64_t tick =
          access_clock_.fetch_add(1, std::memory_order_relaxed);
      sr.last_access_tick.store(tick, std::memory_order_relaxed);
      sr.promoted_tick = tick;
      lru_.push_front(pw.sid);
      sr.in_lru = true;
      sr.lru_it = lru_.begin();
      key_index_[pw.bk] = pw.sid;
      file_slots_[pw.pk].insert(pw.sid);
      ++occupied_slots_;
      if (item_prio > 0) ++high_priority_slots_;
      if (item_sh != 0) scope_used_bytes_[item_sh] += pw.valid_len;
      used_bytes_ += pw.valid_len;
      dirty_meta_pages.push_back(pw.sid / kSlotsPerMetaPage);
      ++committed;
      bytes_written_.fetch_add(pw.valid_len, std::memory_order_relaxed);
    }

    const auto wm = compute_watermark_locked();
    watermark_.store(wm, std::memory_order_relaxed);
    if (opts_.enable_bg_reclaim && wm >= DiskWatermarkLevel::kL1Reclaim) {
      {
        std::lock_guard<std::mutex> blk(bg_mu_);
        bg_reclaim_requested_ = true;
      }
      bg_cv_.notify_one();
    }
  }

  if (!dirty_meta_pages.empty()) {
    int mrc = enqueue_or_flush_meta_pages(dirty_meta_pages);
    if (mrc != 0 && last_err == 0) last_err = mrc;
  }

  if (opts_.enable_discard && !discard_offsets.empty()) {
    std::vector<storage::StorageIoRequest> dreqs(discard_offsets.size());
    for (size_t i = 0; i < discard_offsets.size(); ++i) {
      dreqs[i].op = storage::StorageIoRequest::Op::kDiscard;
      dreqs[i].handle_id = 0;
      dreqs[i].offset = discard_offsets[i];
      dreqs[i].length = static_cast<size_t>(slot_data_bytes_);
      dreqs[i].priority = storage::IoPriority::kBackgroundGc;
    }
    (void)io_->submit_batch(dreqs.data(), dreqs.size());
    discards_.fetch_add(discard_offsets.size(), std::memory_order_relaxed);
  }

  if (committed > 0) {
    puts_.fetch_add(committed, std::memory_order_relaxed);
    if (items.size() > 1) batch_puts_.fetch_add(1, std::memory_order_relaxed);
  }
  return last_err;
}

bool ChunkBlockCacheEngine::contains_block(const TierCacheKey &key) const {
  if (!is_healthy()) return false;
  const auto ph = key.path_hash128();
  const auto vh = key.version_hash128();
  const BlockKey bk{ph.first, ph.second, key.block_index};
  std::shared_lock<std::shared_mutex> lk(mu_);
  auto it = key_index_.find(bk);
  if (it == key_index_.end()) return false;
  const auto &sr = slots_[it->second];
  if (sr.writing || sr.meta.state != 1) return false;
  if (!key.version.empty() &&
      (sr.meta.ver_hash_hi != vh.first || sr.meta.ver_hash_lo != vh.second)) {
    return false;
  }
  return true;
}

bool ChunkBlockCacheEngine::lookup_slot_id(const TierCacheKey &key,
                                           uint32_t *slot_out) const {
  if (!is_healthy() || !slot_out) return false;
  const auto ph = key.path_hash128();
  const BlockKey bk{ph.first, ph.second, key.block_index};
  std::shared_lock<std::shared_mutex> lk(mu_);
  auto it = key_index_.find(bk);
  if (it == key_index_.end()) return false;
  *slot_out = it->second;
  return true;
}

bool ChunkBlockCacheEngine::lookup_cached_block_crc(const TierCacheKey &key,
                                                    uint32_t *crc_out,
                                                    uint32_t *len_out) {
  if (!is_healthy()) return false;
  const auto ph = key.path_hash128();
  const auto vh = key.version_hash128();
  const BlockKey bk{ph.first, ph.second, key.block_index};
  std::shared_lock<std::shared_mutex> lk(mu_);
  auto it = key_index_.find(bk);
  if (it == key_index_.end()) return false;
  const auto &sr = slots_[it->second];
  if (sr.writing || sr.meta.state != 1) return false;
  if (!key.version.empty() &&
      (sr.meta.ver_hash_hi != vh.first || sr.meta.ver_hash_lo != vh.second)) {
    return false;
  }
  if (crc_out) *crc_out = sr.meta.data_crc32c;
  if (len_out) *len_out = sr.meta.valid_len;
  return true;
}

void ChunkBlockCacheEngine::invalidate_file(std::string_view scope,
                                            std::string_view path,
                                            std::string_view version) {
  if (!is_healthy()) return;
  const auto ph = TierCacheKey::hash_scope_path(scope, path);
  const auto vh = TierCacheKey::hash_version(version);
  const PathKey pk{ph.first, ph.second};

  std::vector<uint32_t> dirty_meta_pages;
  std::vector<uint64_t> discard_offsets;
  std::vector<uint32_t> evicted_sids;
  {
    std::unique_lock<std::shared_mutex> lk(mu_);
    path_epochs_[pk]++;
    auto fit = file_slots_.find(pk);
    if (fit != file_slots_.end()) {
      std::vector<uint32_t> sids(fit->second.begin(), fit->second.end());
      for (uint32_t sid : sids) {
        auto &sr = slots_[sid];
        if (!version.empty() &&
            (sr.meta.ver_hash_hi != vh.first ||
             sr.meta.ver_hash_lo != vh.second)) {
          continue;
        }
        evicted_sids.push_back(sid);
        if (sr.pins.load(std::memory_order_acquire) == 0 && !sr.writing) {
          detach_slot_locked(sid, &dirty_meta_pages);
          free_slots_.push_back(sid);
          if (opts_.enable_discard) {
            discard_offsets.push_back(slot_data_offset(sid));
          }
        } else {
          // Unindex immediately so no new readers see it.
          BlockKey bk{sr.meta.path_hash_hi, sr.meta.path_hash_lo,
                      sr.meta.block_index};
          key_index_.erase(bk);
        }
      }
    }
    watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);
  }
  erase_read_cache_slots(evicted_sids);

  if (!dirty_meta_pages.empty()) {
    (void)enqueue_or_flush_meta_pages(dirty_meta_pages);
  }
  if (opts_.enable_discard && !discard_offsets.empty()) {
    std::vector<storage::StorageIoRequest> dreqs(discard_offsets.size());
    for (size_t i = 0; i < discard_offsets.size(); ++i) {
      dreqs[i].op = storage::StorageIoRequest::Op::kDiscard;
      dreqs[i].handle_id = 0;
      dreqs[i].offset = discard_offsets[i];
      dreqs[i].length = static_cast<size_t>(slot_data_bytes_);
      dreqs[i].priority = storage::IoPriority::kBackgroundGc;
    }
    (void)io_->submit_batch(dreqs.data(), dreqs.size());
    discards_.fetch_add(discard_offsets.size(), std::memory_order_relaxed);
  }
}

void ChunkBlockCacheEngine::clear() {
  if (!is_healthy()) return;
  std::vector<uint32_t> dirty_meta_pages;
  {
    std::unique_lock<std::shared_mutex> lk(mu_);
    clear_epoch_.fetch_add(1, std::memory_order_acq_rel);
    key_index_.clear();
    file_slots_.clear();
    lru_.clear();
    free_slots_.clear();
    for (uint32_t sid = 0; sid < slot_count_; ++sid) {
      if (slots_[sid].meta.state == 1) {
        dirty_meta_pages.push_back(sid / kSlotsPerMetaPage);
      }
      slots_[sid].in_lru = false;
      slots_[sid].priority = 0;
      slots_[sid].scope_hash = 0;
      slots_[sid].verified_in_boot.store(0, std::memory_order_relaxed);
      slots_[sid].meta = SlotMeta{};
      slots_[sid].meta.state = 0;
      if (slots_[sid].pins.load(std::memory_order_acquire) == 0 &&
          !slots_[sid].writing) {
        free_slots_.push_back(sid);
      }
    }
    occupied_slots_ = 0;
    high_priority_slots_ = 0;
    scope_used_bytes_.clear();
    used_bytes_ = 0;
    watermark_.store(DiskWatermarkLevel::kL0Normal, std::memory_order_relaxed);
  }
  if (admission_) admission_->reset();
  clear_read_cache();
  if (!dirty_meta_pages.empty()) {
    (void)enqueue_or_flush_meta_pages(dirty_meta_pages, /*force_sync=*/true);
  }
}

DiskWatermarkLevel ChunkBlockCacheEngine::watermark_level() const {
  return watermark_.load(std::memory_order_relaxed);
}

size_t ChunkBlockCacheEngine::reclaim_bytes(uint64_t target_bytes) {
  if (!is_healthy() || target_bytes == 0) return 0;
  size_t reclaimed = 0;
  std::vector<uint32_t> dirty_meta_pages;
  std::vector<uint64_t> discard_offsets;
  std::vector<uint32_t> evicted_sids;

  // Bounded lock slices (max 64 slots per unique_lock hold) prevent foreground
  // read starvation during multi-GiB 500G churn eviction bursts.
  static constexpr size_t kMaxEvictPerSlice = 64;
  while (reclaimed < target_bytes) {
    size_t slice_evicted = 0;
    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      std::vector<uint32_t> victims;
      victims.reserve(kMaxEvictPerSlice);
      for (auto rit = lru_.rbegin();
           rit != lru_.rend() && victims.size() < kMaxEvictPerSlice; ++rit) {
        const uint32_t cand = *rit;
        if (slots_[cand].pins.load(std::memory_order_acquire) == 0 &&
            !slots_[cand].writing) {
          victims.push_back(cand);
          if (reclaimed + static_cast<size_t>(slots_[cand].meta.valid_len) >=
              target_bytes) {
            break;
          }
        }
      }
      for (uint32_t victim : victims) {
        if (reclaimed >= target_bytes) break;
        reclaimed += slots_[victim].meta.valid_len;
        detach_slot_locked(victim, &dirty_meta_pages);
        free_slots_.push_back(victim);
        evicted_sids.push_back(victim);
        evictions_.fetch_add(1, std::memory_order_relaxed);
        if (opts_.enable_discard) {
          discard_offsets.push_back(slot_data_offset(victim));
        }
        ++slice_evicted;
      }
      watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);
    }
    if (slice_evicted == 0) break;
    if (reclaimed < target_bytes) std::this_thread::yield();
  }
  erase_read_cache_slots(evicted_sids);

  if (!dirty_meta_pages.empty()) {
    (void)enqueue_or_flush_meta_pages(dirty_meta_pages);
  }
  if (opts_.enable_discard && !discard_offsets.empty()) {
    std::vector<storage::StorageIoRequest> dreqs(discard_offsets.size());
    for (size_t i = 0; i < discard_offsets.size(); ++i) {
      dreqs[i].op = storage::StorageIoRequest::Op::kDiscard;
      dreqs[i].handle_id = 0;
      dreqs[i].offset = discard_offsets[i];
      dreqs[i].length = static_cast<size_t>(slot_data_bytes_);
      dreqs[i].priority = storage::IoPriority::kBackgroundGc;
    }
    (void)io_->submit_batch(dreqs.data(), dreqs.size());
    discards_.fetch_add(discard_offsets.size(), std::memory_order_relaxed);
  }
  return reclaimed;
}

size_t ChunkBlockCacheEngine::run_scrub(size_t max_slots) {
  if (!is_healthy() || slot_count_ == 0 || max_slots == 0) return 0;
  const size_t limit = std::min<size_t>(max_slots,
                                        static_cast<size_t>(slot_count_));
  size_t corrupt_found = 0;
  std::vector<uint32_t> dirty_meta_pages;

  for (size_t step = 0; step < limit; ++step) {
    uint32_t sid = 0;
    SlotMeta snap{};
    bool active = false;
    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      sid = scrub_cursor_ % static_cast<uint32_t>(slot_count_);
      scrub_cursor_ = (sid + 1u) % static_cast<uint32_t>(slot_count_);
      auto &sr = slots_[sid];
      if (sr.meta.state == 1 && !sr.writing) {
        sr.pins.fetch_add(1, std::memory_order_acq_rel);
        snap = sr.meta;
        active = true;
      }
    }
    if (!active) continue;

    scrub_checked_.fetch_add(1, std::memory_order_relaxed);
    const size_t alen =
        static_cast<size_t>(align_up_u64(snap.valid_len, 4096ULL));
    storage::AlignedBufferGuard buf(io_->buffer_pool(), alen);
    bool is_bad = false;
    if (buf.valid()) {
      storage::StorageIoRequest req;
      req.op = storage::StorageIoRequest::Op::kRead;
      req.handle_id = 0;
      req.offset = slot_data_offset(sid);
      req.buf = buf.data();
      req.length = alen;
      req.fixed_buf_index = buf.fixed_buf_index();
      req.priority = storage::IoPriority::kBackgroundGc;
      int rc = io_->submit_batch(&req, 1);
      if (rc < 0 || req.result < static_cast<ssize_t>(snap.valid_len)) {
        is_bad = true;
      } else {
        uint32_t actual =
            tiered_crc32c(buf.data(), static_cast<size_t>(snap.valid_len));
        if (actual != snap.data_crc32c) is_bad = true;
      }
    }

    slots_[sid].pins.fetch_sub(1, std::memory_order_acq_rel);
    if (is_bad) {
      std::unique_lock<std::shared_mutex> lk(mu_);
      if (slots_[sid].pins.load(std::memory_order_acquire) == 0 &&
          !slots_[sid].writing && slots_[sid].meta.state == 1 &&
          slots_[sid].meta.write_seq == snap.write_seq) {
        detach_slot_locked(sid, &dirty_meta_pages);
        free_slots_.push_back(sid);
        watermark_.store(compute_watermark_locked(), std::memory_order_relaxed);
        ++corrupt_found;
        scrub_corrupt_.fetch_add(1, std::memory_order_relaxed);
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }

  if (!dirty_meta_pages.empty()) {
    (void)enqueue_or_flush_meta_pages(dirty_meta_pages, /*force_sync=*/true);
  }
  return corrupt_found;
}

void ChunkBlockCacheEngine::bg_reclaim_loop() {
  const uint32_t tick_ms =
      (opts_.async_meta_flush && !opts_.fsync_meta)
          ? std::min<uint32_t>(
                opts_.meta_flush_interval_ms > 0 ? opts_.meta_flush_interval_ms
                                                 : 50u,
                opts_.bg_reclaim_interval_ms > 0 ? opts_.bg_reclaim_interval_ms
                                                 : 500u)
          : (opts_.bg_reclaim_interval_ms > 0 ? opts_.bg_reclaim_interval_ms
                                              : 500u);
  while (true) {
    {
      std::unique_lock<std::mutex> lk(bg_mu_);
      bg_cv_.wait_for(lk, std::chrono::milliseconds(tick_ms), [&]() {
        return bg_stopping_ || bg_reclaim_requested_;
      });
      if (bg_stopping_) break;
      bg_reclaim_requested_ = false;
    }

    // 1. Flush any coalesced debounced metadata pages cleanly.
    (void)flush_meta();

    // 2. Gentle L1 watermark reclaim & discard when enabled.
    if (opts_.enable_bg_reclaim) {
      uint64_t excess_bytes = 0;
      {
        std::shared_lock<std::shared_mutex> lk(mu_);
        if (slot_count_ > 0) {
          const uint32_t target_pct =
              opts_.watermark_l1_pct > opts_.watermark_hysteresis_pct
                  ? (opts_.watermark_l1_pct - opts_.watermark_hysteresis_pct)
                  : opts_.watermark_l1_pct;
          const uint64_t target_slots =
              (slot_count_ * static_cast<uint64_t>(target_pct)) / 100ULL;
          if (occupied_slots_ > target_slots) {
            excess_bytes = (occupied_slots_ - target_slots) * block_size_;
          }
        }
      }
      if (excess_bytes > 0) {
        (void)reclaim_bytes(excess_bytes);
      }
    }
  }
}

CacheEngineStats ChunkBlockCacheEngine::engine_stats() const {
  CacheEngineStats st;
  {
    std::shared_lock<std::shared_mutex> lk(mu_);
    st.capacity_bytes = slot_count_ * block_size_;
    st.used_bytes = used_bytes_;
    st.item_count = occupied_slots_;
    st.watermark = compute_watermark_locked();
  }
  st.hits = hits_.load(std::memory_order_relaxed);
  st.misses = misses_.load(std::memory_order_relaxed);
  st.puts = puts_.load(std::memory_order_relaxed);
  st.batch_reads = batch_reads_.load(std::memory_order_relaxed);
  st.batch_puts = batch_puts_.load(std::memory_order_relaxed);
  st.evictions = evictions_.load(std::memory_order_relaxed);
  st.discards = discards_.load(std::memory_order_relaxed);
  st.errors = errors_.load(std::memory_order_relaxed);
  st.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  st.admission_rejected = admission_ ? admission_->rejected() : 0;
  st.scrub_checked = scrub_checked_.load(std::memory_order_relaxed);
  st.scrub_corrupt = scrub_corrupt_.load(std::memory_order_relaxed);
  st.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  st.bytes_written = bytes_written_.load(std::memory_order_relaxed);
  return st;
}

std::string ChunkBlockCacheEngine::stats_json() const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << "{\"engine\":\"chunk_block\""
     << ",\"io_engine\":\"" << (io_ ? io_->name() : "none") << "\""
     << ",\"admission\":\""
     << admission_policy_kind_name(opts_.admission_policy) << "\""
     << ",\"watermark\":\"" << disk_watermark_level_name(st.watermark) << "\""
     << ",\"slot_count\":" << slot_count_
     << ",\"block_size\":" << block_size_
     << ",\"capacity_bytes\":" << st.capacity_bytes
     << ",\"used_bytes\":" << st.used_bytes
     << ",\"items\":" << st.item_count
     << ",\"hits\":" << st.hits
     << ",\"misses\":" << st.misses
     << ",\"read_cache_hits\":" << read_cache_hits()
     << ",\"readahead_blocks\":" << readahead_blocks()
     << ",\"puts\":" << st.puts
     << ",\"batch_reads\":" << st.batch_reads
     << ",\"batch_puts\":" << st.batch_puts
     << ",\"meta_flushes\":" << meta_flushes_.load(std::memory_order_relaxed)
     << ",\"evictions\":" << st.evictions
     << ",\"discards\":" << st.discards
     << ",\"crc_errors\":" << st.crc_errors
     << ",\"admission_rejected\":" << st.admission_rejected
     << ",\"scrub_checked\":" << st.scrub_checked
     << ",\"scrub_corrupt\":" << st.scrub_corrupt
     << ",\"superblock_generation\":" << superblock_generation()
     << ",\"io_stats\":" << (io_ ? io_->stats_json() : "{}") << "}";
  return os.str();
}

void ChunkBlockCacheEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << prefix << "_ssd_engine_capacity_bytes{engine=\"chunk_block\"} "
     << st.capacity_bytes << "\n"
     << prefix << "_ssd_engine_used_bytes{engine=\"chunk_block\"} "
     << st.used_bytes << "\n"
     << prefix << "_ssd_engine_items{engine=\"chunk_block\"} " << st.item_count
     << "\n"
     << prefix << "_ssd_engine_batch_reads_total{engine=\"chunk_block\"} "
     << st.batch_reads << "\n"
     << prefix << "_ssd_engine_read_cache_hits_total{engine=\"chunk_block\"} "
     << read_cache_hits() << "\n"
     << prefix << "_ssd_engine_readahead_blocks_total{engine=\"chunk_block\"} "
     << readahead_blocks() << "\n"
     << prefix << "_ssd_engine_batch_puts_total{engine=\"chunk_block\"} "
     << st.batch_puts << "\n"
     << prefix << "_ssd_engine_meta_flushes_total{engine=\"chunk_block\"} "
     << meta_flushes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_ssd_engine_evictions_total{engine=\"chunk_block\"} "
     << st.evictions << "\n"
     << prefix << "_ssd_engine_discards_total{engine=\"chunk_block\"} "
     << st.discards << "\n"
     << prefix << "_ssd_engine_admission_rejected_total{engine=\"chunk_block\"} "
     << st.admission_rejected << "\n"
     << prefix << "_ssd_engine_scrub_corrupt_total{engine=\"chunk_block\"} "
     << st.scrub_corrupt << "\n"
     << prefix << "_ssd_engine_watermark_level{engine=\"chunk_block\"} "
     << static_cast<int>(st.watermark) << "\n";
  out.append(os.str());
  if (io_) io_->append_prometheus_metrics(out, prefix);
}

int ChunkBlockCacheEngine::inspect_offline_json(const std::string &path,
                                                bool verify_data,
                                                std::string *json_out,
                                                std::string *err_out) {
  if (path.empty() || !json_out) {
    if (err_out) *err_out = "invalid arguments";
    return -EINVAL;
  }
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("open failed: ") + std::strerror(errno);
    return err;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int err = -errno;
    ::close(fd);
    if (err_out) *err_out = std::string("fstat failed: ") + std::strerror(errno);
    return err;
  }
  const bool is_blk = S_ISBLK(st.st_mode);
  uint64_t dev_size = 0;
  if (is_blk) {
    if (::ioctl(fd, BLKGETSIZE64, &dev_size) != 0) {
      int err = -errno;
      ::close(fd);
      if (err_out) *err_out = "BLKGETSIZE64 failed";
      return err;
    }
  } else {
    dev_size = static_cast<uint64_t>(st.st_size);
  }

  auto pread_full = [&](uint64_t off, void *dst, size_t len) -> bool {
    size_t done = 0;
    while (done < len) {
      ssize_t n = ::pread(fd, static_cast<char *>(dst) + done, len - done,
                          static_cast<off_t>(off + done));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      done += static_cast<size_t>(n);
    }
    return true;
  };

  auto check_sb = [&](uint64_t off, OnDiskSuperBlock *sb_out,
                      std::string *reason) -> bool {
    uint8_t page[kSuperBlockBytes];
    if (!pread_full(off, page, sizeof(page))) {
      *reason = "short_read";
      return false;
    }
    OnDiskSuperBlock sb{};
    std::memcpy(&sb, page, sizeof(sb));
    if (sb.magic != kSuperMagic) {
      *reason = "bad_magic";
      return false;
    }
    if (sb.version != kFormatVersion) {
      *reason = "unsupported_version";
      return false;
    }
    if (compute_super_crc(sb) != sb.crc32c) {
      *reason = "crc_mismatch";
      return false;
    }
    if (sb.slot_count == 0 || sb.block_size == 0 || sb.slot_data_bytes == 0 ||
        sb.data_offset + sb.slot_count * sb.slot_data_bytes > dev_size) {
      *reason = "invalid_geometry";
      return false;
    }
    *sb_out = sb;
    *reason = "ok";
    return true;
  };

  OnDiskSuperBlock sba{}, sbb{};
  std::string reason_a, reason_b;
  const bool ok_a = check_sb(0, &sba, &reason_a);
  const bool ok_b = check_sb(kSuperBlockBytes, &sbb, &reason_b);

  if (!ok_a && !ok_b) {
    ::close(fd);
    std::ostringstream os;
    os << "{\"ok\":false,\"path\":\"" << path << "\",\"is_block_device\":"
       << (is_blk ? "true" : "false") << ",\"device_bytes\":" << dev_size
       << ",\"superblock_a\":{\"valid\":false,\"reason\":\"" << reason_a
       << "\"},\"superblock_b\":{\"valid\":false,\"reason\":\"" << reason_b
       << "\"}}";
    *json_out = os.str();
    if (err_out) *err_out = "both SuperBlock A and B are invalid";
    return -EINVAL;
  }

  const bool pick_a = ok_a && (!ok_b || sba.generation >= sbb.generation);
  const OnDiskSuperBlock &chosen = pick_a ? sba : sbb;
  const uint64_t slot_cnt = chosen.slot_count;
  const uint64_t blk_sz = chosen.block_size;
  const uint64_t slot_bytes = chosen.slot_data_bytes;
  const uint64_t m_off = chosen.meta_offset;
  const uint64_t m_bytes = chosen.meta_bytes;
  const uint64_t d_off = chosen.data_offset;
  const uint64_t gen_a = ok_a ? static_cast<uint64_t>(sba.generation) : 0ULL;
  const uint64_t gen_b = ok_b ? static_cast<uint64_t>(sbb.generation) : 0ULL;
  const uint64_t active_gen = chosen.generation;

  uint64_t occupied = 0;
  uint64_t free_cnt = 0;
  uint64_t meta_crc_errs = 0;
  uint64_t used_bytes = 0;
  uint64_t min_seq = UINT64_MAX;
  uint64_t max_seq = 0;
  uint64_t data_checked = 0;
  uint64_t data_corrupt = 0;
  std::vector<uint32_t> corrupt_slot_ids;

  std::vector<uint8_t> mbuf(
      static_cast<size_t>(std::min<uint64_t>(m_bytes, 1024ULL * 1024)));
  std::vector<uint8_t> dbuf;
  if (verify_data) dbuf.resize(static_cast<size_t>(blk_sz));

  uint64_t done = 0;
  while (done < m_bytes) {
    const size_t take =
        static_cast<size_t>(std::min<uint64_t>(m_bytes - done, mbuf.size()));
    if (!pread_full(m_off + done, mbuf.data(), take)) {
      ::close(fd);
      if (err_out) *err_out = "failed reading Meta Region";
      return -EIO;
    }
    const size_t nslots = take / sizeof(SlotMeta);
    const uint32_t base_sid = static_cast<uint32_t>(done / sizeof(SlotMeta));
    for (size_t i = 0; i < nslots; ++i) {
      const uint32_t sid = base_sid + static_cast<uint32_t>(i);
      if (sid >= slot_cnt) break;
      SlotMeta sm{};
      std::memcpy(&sm, mbuf.data() + i * sizeof(SlotMeta), sizeof(sm));
      if (sm.state == 0) {
        ++free_cnt;
        continue;
      }
      if (sm.magic != kSlotMagic || compute_slot_crc(sm) != sm.meta_crc32c ||
          sm.valid_len == 0 || sm.valid_len > blk_sz) {
        ++meta_crc_errs;
        continue;
      }
      ++occupied;
      const uint32_t vlen = sm.valid_len;
      const uint64_t wseq = sm.write_seq;
      const uint32_t exp_crc = sm.data_crc32c;
      used_bytes += vlen;
      if (wseq < min_seq) min_seq = wseq;
      if (wseq > max_seq) max_seq = wseq;
      if (verify_data) {
        ++data_checked;
        if (!pread_full(d_off + static_cast<uint64_t>(sid) * slot_bytes,
                        dbuf.data(), vlen) ||
            tiered_crc32c(dbuf.data(), vlen) != exp_crc) {
          ++data_corrupt;
          if (corrupt_slot_ids.size() < 64) corrupt_slot_ids.push_back(sid);
        }
      }
    }
    done += take;
  }
  ::close(fd);

  char uuid_hex[33];
  std::snprintf(uuid_hex, sizeof(uuid_hex), "%016llx%016llx",
                static_cast<unsigned long long>(chosen.uuid_hi),
                static_cast<unsigned long long>(chosen.uuid_lo));
  const double occ_pct =
      slot_cnt > 0 ? (100.0 * static_cast<double>(occupied) /
                      static_cast<double>(slot_cnt))
                   : 0.0;
  const bool healthy =
      (ok_a || ok_b) && meta_crc_errs == 0 && data_corrupt == 0;

  std::ostringstream os;
  os << "{\"ok\":" << (healthy ? "true" : "false")
     << ",\"format\":\"chunk_block_v1\""
     << ",\"path\":\"" << path << "\""
     << ",\"is_block_device\":" << (is_blk ? "true" : "false")
     << ",\"device_bytes\":" << dev_size
     << ",\"uuid\":\"" << uuid_hex << "\""
     << ",\"active_superblock\":\"" << (pick_a ? "A" : "B") << "\""
     << ",\"active_generation\":" << active_gen
     << ",\"superblock_a\":{\"valid\":" << (ok_a ? "true" : "false")
     << ",\"generation\":" << gen_a << ",\"reason\":\"" << reason_a << "\"}"
     << ",\"superblock_b\":{\"valid\":" << (ok_b ? "true" : "false")
     << ",\"generation\":" << gen_b << ",\"reason\":\"" << reason_b << "\"}"
     << ",\"superblock_mirrored\":"
     << ((ok_a && ok_b && gen_a == gen_b) ? "true" : "false")
     << ",\"slot_count\":" << slot_cnt
     << ",\"block_size\":" << blk_sz
     << ",\"slot_data_bytes\":" << slot_bytes
     << ",\"meta_offset\":" << m_off
     << ",\"meta_bytes\":" << m_bytes
     << ",\"data_offset\":" << d_off
     << ",\"occupied_slots\":" << occupied
     << ",\"free_slots\":" << free_cnt
     << ",\"occupancy_pct\":" << occ_pct
     << ",\"used_bytes\":" << used_bytes
     << ",\"meta_crc_errors\":" << meta_crc_errs
     << ",\"min_write_seq\":" << (occupied > 0 ? min_seq : 0ULL)
     << ",\"max_write_seq\":" << max_seq
     << ",\"data_verified\":" << (verify_data ? "true" : "false")
     << ",\"data_checked\":" << data_checked
     << ",\"data_corrupt\":" << data_corrupt
     << ",\"corrupt_slots\":[";
  for (size_t i = 0; i < corrupt_slot_ids.size(); ++i) {
    if (i > 0) os << ",";
    os << corrupt_slot_ids[i];
  }
  os << "]}";
  *json_out = os.str();
  return healthy ? 0 : -EIO;
}

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

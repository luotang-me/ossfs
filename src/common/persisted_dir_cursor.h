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

#include <errno.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "common/oplog_persist_engine.h"

namespace OssFileSystem {

// P43-3 (ByteFuse dir cursor persistence): Crash-consistent A/B double-buffered
// mmap flatmap storing active open DIR* handles so smooth upgrades and crash
// restarts resume large directory listings without `-ESTALE` or full re-scans.
//
// Each 640-byte slot holds two 320-byte A/B copies (explicit LE encoding):
//   [0..4)    magic ("OSDC")
//   [4..8)    flags (bit0 = occupied, bit1 = is_eof)
//   [8..16)   seq
//   [16..24)  fh
//   [24..32)  dir_nodeid
//   [32..40)  offset
//   [40..44)  marker_len (<= 255)
//   [44..48)  crc32c (over all 320 bytes with [44..48)=0)
//   [48..64)  reserved (16 bytes)
//   [64..320) last_marker_name[256]
struct PersistedDirCursorRecord {
  uint64_t fh = 0;
  uint64_t dir_nodeid = 0;
  uint64_t offset = 0;
  std::string last_marker_name;
  bool is_eof = false;
};

class PersistedDirCursorStore {
 public:
  static constexpr uint32_t kCopyMagic = 0x4F534443u;  // "OSDC"
  static constexpr uint64_t kFileMagic = 0x4F53444952435552ULL;  // "OSDIRCUR"
  static constexpr uint32_t kHeaderVersion = 1;
  static constexpr size_t kHeaderBytes = 4096;
  static constexpr size_t kCopyBytes = 320;
  static constexpr size_t kSlotBytes = kCopyBytes * 2;
  static constexpr size_t kMaxMarkerBytes = 255;

  using CursorRecord = PersistedDirCursorRecord;

  PersistedDirCursorStore() = default;
  ~PersistedDirCursorStore() { close(); }

  PersistedDirCursorStore(const PersistedDirCursorStore &) = delete;
  PersistedDirCursorStore &operator=(const PersistedDirCursorStore &) = delete;

  // P47-3: Process-wide mmap budget guard (0 = unlimited). When exceeded,
  // open_or_recover() / grow_locked() degrade gracefully to in-memory cursor
  // tracking instead of failing opendir().
  static void set_global_mmap_budget_bytes(size_t max_bytes) {
    global_mmap_budget_bytes_ref().store(max_bytes, std::memory_order_release);
  }
  static size_t global_mmap_budget_bytes() {
    return global_mmap_budget_bytes_ref().load(std::memory_order_acquire);
  }
  static size_t global_mmap_used_bytes() {
    return global_mmap_used_bytes_ref().load(std::memory_order_acquire);
  }

  void set_max_mmap_bytes(size_t max_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    max_mmap_bytes_ = max_bytes;
  }
  size_t max_mmap_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return max_mmap_bytes_;
  }
  size_t charged_mmap_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return charged_mmap_bytes_;
  }
  bool is_memory_degraded() const {
    std::lock_guard<std::mutex> lk(mu_);
    return memory_only_degraded_;
  }
  bool is_persisted(uint64_t fh) const {
    std::lock_guard<std::mutex> lk(mu_);
    return fh_to_slot_.find(fh) != fh_to_slot_.end();
  }
  uint64_t max_fh_id() const {
    std::lock_guard<std::mutex> lk(mu_);
    return max_fh_id_;
  }
  void set_io_error_for_test(int err) {
    std::lock_guard<std::mutex> lk(mu_);
    injected_io_err_ = err;
  }

  int open_or_recover(const std::string &path, size_t initial_capacity = 256,
                      bool create_file = true, size_t max_mmap_bytes = 0) {
    if (path.empty() || initial_capacity == 0 ||
        initial_capacity >
            (std::numeric_limits<size_t>::max() - kHeaderBytes) / kSlotBytes) {
      return -EINVAL;
    }
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
    dual_corruptions_.store(0, std::memory_order_relaxed);
    if (max_mmap_bytes > 0) {
      max_mmap_bytes_ = max_mmap_bytes;
    }

    const size_t min_bytes = kHeaderBytes + initial_capacity * kSlotBytes;
    size_t est_bytes = oplog_le::page_align_up(min_bytes);
    struct stat pre_st {};
    if (::lstat(path.c_str(), &pre_st) == 0 && S_ISREG(pre_st.st_mode) &&
        pre_st.st_size > 0) {
      est_bytes =
          oplog_le::page_align_up(static_cast<size_t>(pre_st.st_size));
    }
    if (!try_reserve_mmap_bytes_locked(est_bytes)) {
      // P47-3: Exceeding per-mount or process-wide mmap budget degrades
      // gracefully to in-memory cursor tracking instead of failing opendir().
      memory_only_degraded_ = true;
      return 0;
    }

    int rc = file_.open_file(path, create_file, min_bytes,
                             /*acquire_flock=*/false,
                             std::max<size_t>(min_bytes * 8, 32ULL * 1024 * 1024));
    if (rc != 0) {
      close_locked();
      return rc;
    }

    // Reconcile reserved budget with actual mapped_bytes().
    const size_t actual_mapped = file_.mapped_bytes();
    if (actual_mapped > charged_mmap_bytes_) {
      const size_t extra = actual_mapped - charged_mmap_bytes_;
      if (!try_reserve_mmap_bytes_locked(extra)) {
        close_locked();
        memory_only_degraded_ = true;
        return 0;
      }
    } else if (actual_mapped < charged_mmap_bytes_) {
      release_mmap_bytes_locked(charged_mmap_bytes_ - actual_mapped);
    }

    // P45-11a: Only format a brand-new empty file (`cur_sz == 0 && create_file`).
    // Never silently zero/format an existing non-empty file whose header failed
    // validation — fail closed with `-EILSEQ` instead!
    if (create_file && file_.initial_file_size() == 0) {
      std::memset(file_.data(), 0, min_bytes);
      capacity_ = initial_capacity;
      write_header_locked(capacity_);
      int sr = file_.sync_range(0, kHeaderBytes);
      if (sr != 0) {
        close_locked();
        return sr;
      }
      slots_.assign(capacity_, SlotMeta{});
      for (size_t i = 0; i < capacity_; ++i) free_slots_.push_back(i);
      return 0;
    }

    if (file_.initial_file_size() < kHeaderBytes) {
      close_locked();
      return -EILSEQ;
    }

    size_t hdr_cap = 0;
    if (!read_header_locked(&hdr_cap) || hdr_cap == 0) {
      close_locked();
      return -EILSEQ;
    }
    if (hdr_cap > (std::numeric_limits<size_t>::max() - kHeaderBytes) /
                      kSlotBytes) {
      close_locked();
      return -EILSEQ;
    }
    const size_t required_bytes = kHeaderBytes + hdr_cap * kSlotBytes;
    if (required_bytes > file_.initial_file_size() ||
        required_bytes > file_.mapped_bytes()) {
      close_locked();
      return -EILSEQ;
    }
    capacity_ = hdr_cap;
    int scan_rc = scan_slots_locked();
    if (scan_rc != 0) {
      close_locked();
      return scan_rc;
    }
    return 0;
  }

  int upsert(const CursorRecord &rec) {
    if (rec.fh == 0 || rec.dir_nodeid == 0) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    if (injected_io_err_ < 0) return injected_io_err_;
    if (!file_.is_open() && !memory_only_degraded_) return -EBADF;

    CursorRecord clamped = rec;
    if (clamped.last_marker_name.size() > kMaxMarkerBytes) {
      clamped.last_marker_name.resize(kMaxMarkerBytes);
    }

    if (!file_.is_open()) {
      mem_cursors_[rec.fh] = std::move(clamped);
      if (rec.fh > max_fh_id_) max_fh_id_ = rec.fh;
      return 0;
    }

    auto mem_it = mem_cursors_.find(rec.fh);
    if (mem_it != mem_cursors_.end()) {
      mem_it->second = std::move(clamped);
      if (rec.fh > max_fh_id_) max_fh_id_ = rec.fh;
      return 0;
    }

    size_t idx = 0;
    auto it = fh_to_slot_.find(rec.fh);
    if (it != fh_to_slot_.end()) {
      idx = it->second;
    } else {
      if (free_slots_.empty()) {
        bool budget_exceeded = false;
        int gr = grow_locked(capacity_ * 2, &budget_exceeded);
        if (gr != 0) {
          if (budget_exceeded) {
            memory_only_degraded_ = true;
            mem_cursors_[rec.fh] = std::move(clamped);
            if (rec.fh > max_fh_id_) max_fh_id_ = rec.fh;
            return 0;
          }
          return gr;
        }
      }
      idx = free_slots_.front();
      free_slots_.pop_front();
    }
    int wr = write_slot_ab_locked(idx, clamped, /*occupied=*/true);
    if (wr != 0) {
      if (it == fh_to_slot_.end()) free_slots_.push_front(idx);
      return wr;
    }
    slots_[idx].occupied = true;
    slots_[idx].record = std::move(clamped);
    fh_to_slot_[rec.fh] = idx;
    if (rec.fh > max_fh_id_) max_fh_id_ = rec.fh;
    return 0;
  }

  bool get(uint64_t fh, CursorRecord *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = fh_to_slot_.find(fh);
    if (it != fh_to_slot_.end()) {
      if (out) *out = slots_[it->second].record;
      return true;
    }
    auto mit = mem_cursors_.find(fh);
    if (mit != mem_cursors_.end()) {
      if (out) *out = mit->second;
      return true;
    }
    return false;
  }

  int erase(uint64_t fh) {
    std::lock_guard<std::mutex> lk(mu_);
    auto mit = mem_cursors_.find(fh);
    if (mit != mem_cursors_.end()) {
      mem_cursors_.erase(mit);
      return 0;
    }
    if (!file_.is_open()) {
      return memory_only_degraded_ ? -ENOENT : -EBADF;
    }
    auto it = fh_to_slot_.find(fh);
    if (it == fh_to_slot_.end()) return -ENOENT;
    const size_t idx = it->second;
    CursorRecord empty{};
    int wr = write_slot_ab_locked(idx, empty, /*occupied=*/false);
    if (wr != 0) return wr;
    slots_[idx].occupied = false;
    slots_[idx].record = CursorRecord{};
    fh_to_slot_.erase(it);
    free_slots_.push_back(idx);
    return 0;
  }

  std::vector<CursorRecord> snapshot_all() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<CursorRecord> out;
    out.reserve(fh_to_slot_.size() + mem_cursors_.size());
    for (const auto &kv : fh_to_slot_) {
      out.push_back(slots_[kv.second].record);
    }
    for (const auto &kv : mem_cursors_) {
      out.push_back(kv.second);
    }
    return out;
  }

  size_t active_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return fh_to_slot_.size() + mem_cursors_.size();
  }

  uint64_t dual_corruptions() const {
    return dual_corruptions_.load(std::memory_order_acquire);
  }

  void close() {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
  }

 private:
  struct SlotMeta {
    CursorRecord record{};
    uint64_t seq = 0;
    unsigned active_copy = 1;
    bool occupied = false;
  };

  static std::atomic<size_t> &global_mmap_budget_bytes_ref() {
    static std::atomic<size_t> budget{0};
    return budget;
  }
  static std::atomic<size_t> &global_mmap_used_bytes_ref() {
    static std::atomic<size_t> used{0};
    return used;
  }

  bool try_reserve_mmap_bytes_locked(size_t delta) {
    if (delta == 0) return true;
    if (max_mmap_bytes_ > 0 &&
        (delta > max_mmap_bytes_ ||
         charged_mmap_bytes_ > max_mmap_bytes_ - delta)) {
      return false;
    }
    const size_t gbudget =
        global_mmap_budget_bytes_ref().load(std::memory_order_acquire);
    if (gbudget > 0) {
      size_t cur = global_mmap_used_bytes_ref().load(std::memory_order_acquire);
      while (true) {
        if (delta > gbudget || cur > gbudget - delta) {
          return false;
        }
        if (global_mmap_used_bytes_ref().compare_exchange_weak(
                cur, cur + delta, std::memory_order_acq_rel,
                std::memory_order_acquire)) {
          break;
        }
      }
    } else {
      global_mmap_used_bytes_ref().fetch_add(delta, std::memory_order_acq_rel);
    }
    charged_mmap_bytes_ += delta;
    return true;
  }

  void release_mmap_bytes_locked(size_t bytes) {
    if (bytes == 0) return;
    const size_t rel = std::min(bytes, charged_mmap_bytes_);
    charged_mmap_bytes_ -= rel;
    size_t cur = global_mmap_used_bytes_ref().load(std::memory_order_acquire);
    while (cur > 0) {
      const size_t next = (cur >= rel) ? (cur - rel) : 0;
      if (global_mmap_used_bytes_ref().compare_exchange_weak(
              cur, next, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        break;
      }
    }
  }

  void close_locked() {
    file_.close();
    release_mmap_bytes_locked(charged_mmap_bytes_);
    slots_.clear();
    fh_to_slot_.clear();
    mem_cursors_.clear();
    free_slots_.clear();
    capacity_ = 0;
    max_fh_id_ = 0;
    memory_only_degraded_ = false;
  }

  void write_header_locked(size_t cap) {
    uint8_t *h = file_.data();
    std::memset(h, 0, 32);
    oplog_le::put_u64(h + 0, kFileMagic);
    oplog_le::put_u64(h + 8, static_cast<uint64_t>(cap));
    oplog_le::put_u32(h + 16, kHeaderVersion);
    const uint32_t crc = oplog_le::crc32c_sw(h, 20);
    oplog_le::put_u32(h + 20, crc);
  }

  bool read_header_locked(size_t *cap_out) const {
    const uint8_t *h = file_.data();
    if (oplog_le::get_u64(h + 0) != kFileMagic) return false;
    const uint64_t raw_cap = oplog_le::get_u64(h + 8);
    if (raw_cap == 0) return false;
    const uint32_t hdr_ver = oplog_le::get_u32(h + 16);
    const uint32_t stored_crc = oplog_le::get_u32(h + 20);
    if (hdr_ver == kHeaderVersion) {
      if (oplog_le::crc32c_sw(h, 20) != stored_crc) return false;
    } else if (!(hdr_ver == 0 && stored_crc == 0)) {
      return false;
    }
    if (cap_out) *cap_out = static_cast<size_t>(raw_cap);
    return true;
  }

  int scan_slots_locked() {
    slots_.assign(capacity_, SlotMeta{});
    fh_to_slot_.clear();
    free_slots_.clear();

    bool saw_corruption = false;
    for (size_t idx = 0; idx < capacity_; ++idx) {
      CursorRecord rec;
      uint64_t seq = 0;
      unsigned active = 1;
      bool occupied = false;
      int rr = read_slot_ab_locked(idx, &rec, &seq, &active, &occupied);
      if (rr == -EILSEQ) {
        saw_corruption = true;
        continue;
      }
      slots_[idx].seq = seq;
      slots_[idx].active_copy = active;
      if (rr == 0 && occupied) {
        if (!fh_to_slot_.emplace(rec.fh, idx).second) {
          saw_corruption = true;
          continue;
        }
        if (rec.fh > max_fh_id_) max_fh_id_ = rec.fh;
        slots_[idx].occupied = true;
        slots_[idx].record = std::move(rec);
      } else {
        free_slots_.push_back(idx);
      }
    }
    return saw_corruption ? -EILSEQ : 0;
  }

  int grow_locked(size_t new_cap, bool *budget_exceeded_out = nullptr) {
    if (budget_exceeded_out) *budget_exceeded_out = false;
    if (new_cap >
        (std::numeric_limits<size_t>::max() - kHeaderBytes) / kSlotBytes) {
      return -EOVERFLOW;
    }
    const size_t new_bytes = kHeaderBytes + new_cap * kSlotBytes;
    const size_t aligned_new_bytes = oplog_le::page_align_up(new_bytes);
    size_t delta = 0;
    if (aligned_new_bytes > charged_mmap_bytes_) {
      delta = aligned_new_bytes - charged_mmap_bytes_;
      if (!try_reserve_mmap_bytes_locked(delta)) {
        if (budget_exceeded_out) *budget_exceeded_out = true;
        return -ENOSPC;
      }
    }
    int gr = file_.grow(new_bytes);
    if (gr != 0) {
      release_mmap_bytes_locked(delta);
      return gr;
    }
    const size_t old_bytes = kHeaderBytes + capacity_ * kSlotBytes;
    std::memset(file_.data() + old_bytes, 0, new_bytes - old_bytes);
    const size_t old_cap = capacity_;
    capacity_ = new_cap;
    write_header_locked(capacity_);
    int sr = file_.sync_range(0, kHeaderBytes);
    if (sr != 0) return sr;
    slots_.resize(capacity_);
    for (size_t i = old_cap; i < capacity_; ++i) free_slots_.push_back(i);
    return 0;
  }

  static void encode_copy(const CursorRecord &rec, uint64_t seq, bool occupied,
                          uint8_t out[kCopyBytes]) {
    std::memset(out, 0, kCopyBytes);
    oplog_le::put_u32(out + 0, kCopyMagic);
    uint32_t flags = (occupied ? 1u : 0u) | (rec.is_eof ? 2u : 0u);
    oplog_le::put_u32(out + 4, flags);
    oplog_le::put_u64(out + 8, seq);
    oplog_le::put_u64(out + 16, rec.fh);
    oplog_le::put_u64(out + 24, rec.dir_nodeid);
    oplog_le::put_u64(out + 32, rec.offset);
    uint32_t mlen = static_cast<uint32_t>(
        std::min<size_t>(rec.last_marker_name.size(), kMaxMarkerBytes));
    oplog_le::put_u32(out + 40, mlen);
    oplog_le::put_u32(out + 44, 0u);
    if (mlen > 0) {
      std::memcpy(out + 64, rec.last_marker_name.data(), mlen);
    }
    uint32_t crc = oplog_le::crc32c_sw(out, kCopyBytes);
    oplog_le::put_u32(out + 44, crc);
  }

  static bool decode_copy(const uint8_t in[kCopyBytes], CursorRecord *rec_out,
                          uint64_t *seq_out, bool *occupied_out) {
    if (oplog_le::get_u32(in + 0) != kCopyMagic) return false;
    uint32_t mlen = oplog_le::get_u32(in + 40);
    if (mlen > kMaxMarkerBytes) return false;
    uint32_t stored = oplog_le::get_u32(in + 44);
    uint8_t tmp[kCopyBytes];
    std::memcpy(tmp, in, kCopyBytes);
    oplog_le::put_u32(tmp + 44, 0u);
    if (oplog_le::crc32c_sw(tmp, kCopyBytes) != stored) return false;
    uint64_t seq = oplog_le::get_u64(in + 8);
    if (seq == 0) return false;
    uint32_t flags = oplog_le::get_u32(in + 4);
    if (seq_out) *seq_out = seq;
    if (occupied_out) *occupied_out = (flags & 1u) != 0;
    if (rec_out) {
      rec_out->fh = oplog_le::get_u64(in + 16);
      rec_out->dir_nodeid = oplog_le::get_u64(in + 24);
      rec_out->offset = oplog_le::get_u64(in + 32);
      rec_out->is_eof = (flags & 2u) != 0;
      rec_out->last_marker_name.assign(reinterpret_cast<const char *>(in + 64),
                                       mlen);
    }
    return true;
  }

  int read_slot_ab_locked(size_t idx, CursorRecord *rec_out, uint64_t *seq_out,
                          unsigned *active_out, bool *occupied_out) const {
    const size_t base = kHeaderBytes + idx * kSlotBytes;
    const uint8_t *ca = file_.data() + base;
    const uint8_t *cb = ca + kCopyBytes;
    CursorRecord ra{}, rb{};
    uint64_t sa = 0, sb = 0;
    bool oa = false, ob = false;
    const bool va = decode_copy(ca, &ra, &sa, &oa);
    const bool vb = decode_copy(cb, &rb, &sb, &ob);
    if (!va && !vb) {
      // P45-11a: Only treat as untouched empty slot when BOTH copies are
      // completely all-zero; any non-zero byte indicates dual-copy corruption!
      if (!oplog_le::is_all_zero(ca, kCopyBytes) ||
          !oplog_le::is_all_zero(cb, kCopyBytes)) {
        dual_corruptions_.fetch_add(1, std::memory_order_relaxed);
        return -EILSEQ;
      }
      if (seq_out) *seq_out = 0;
      if (active_out) *active_out = 1;
      if (occupied_out) *occupied_out = false;
      return -ENOENT;
    }
    if (va && vb && sa == sb) {
      dual_corruptions_.fetch_add(1, std::memory_order_relaxed);
      return -EILSEQ;
    }
    if (va && (!vb || sa > sb)) {
      if (rec_out) *rec_out = std::move(ra);
      if (seq_out) *seq_out = sa;
      if (active_out) *active_out = 0;
      if (occupied_out) *occupied_out = oa;
    } else {
      if (rec_out) *rec_out = std::move(rb);
      if (seq_out) *seq_out = sb;
      if (active_out) *active_out = 1;
      if (occupied_out) *occupied_out = ob;
    }
    return 0;
  }

  int write_slot_ab_locked(size_t idx, const CursorRecord &rec, bool occupied) {
    auto &sm = slots_[idx];
    if (sm.seq == UINT64_MAX) return -EOVERFLOW;
    const uint64_t next_seq = sm.seq + 1;
    const unsigned target = sm.active_copy ^ 1u;
    uint8_t buf[kCopyBytes];
    encode_copy(rec, next_seq, occupied, buf);
    const size_t off = kHeaderBytes + idx * kSlotBytes + target * kCopyBytes;
    uint8_t *dst = file_.data() + off;
    // P57 (N-P0-11): Tear-safe A/B publish sequence:
    //   1) Invalidate target copy seq = 0 with seq_cst before mutating bytes
    //   2) Write non-seq payload bytes ([0..7] and [16..kCopyBytes-1])
    //   3) Release-publish new seq at offset +8 so crash mid-write never
    //      leaves a valid-looking seq with torn payload/CRC.
    uint64_t *seq_ptr = reinterpret_cast<uint64_t *>(dst + 8);
    __atomic_store_n(seq_ptr, 0ULL, __ATOMIC_SEQ_CST);
    std::memcpy(dst, buf, 8);
    std::memcpy(dst + 16, buf + 16, kCopyBytes - 16);
    uint64_t encoded_seq = 0;
    std::memcpy(&encoded_seq, buf + 8, sizeof(encoded_seq));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(seq_ptr, encoded_seq, __ATOMIC_RELEASE);
    int sr = file_.sync_range(off, kCopyBytes);
    if (sr != 0) return sr;
    sm.seq = next_seq;
    sm.active_copy = target;
    return 0;
  }

  mutable std::mutex mu_;
  OnlineGrowPersistFile file_;
  size_t capacity_ = 0;
  size_t max_mmap_bytes_ = 0;
  size_t charged_mmap_bytes_ = 0;
  uint64_t max_fh_id_ = 0;
  bool memory_only_degraded_ = false;
  int injected_io_err_ = 0;
  std::vector<SlotMeta> slots_;
  std::unordered_map<uint64_t, size_t> fh_to_slot_;
  std::unordered_map<uint64_t, CursorRecord> mem_cursors_;
  std::deque<size_t> free_slots_;
  mutable std::atomic<uint64_t> dual_corruptions_{0};
};

}  // namespace OssFileSystem

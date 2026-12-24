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

#include <cstdint>
#include <cstring>
#include <deque>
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
class PersistedDirCursorStore {
 public:
  static constexpr uint32_t kCopyMagic = 0x4F534443u;  // "OSDC"
  static constexpr uint64_t kFileMagic = 0x4F53444952435552ULL;  // "OSDIRCUR"
  static constexpr size_t kHeaderBytes = 4096;
  static constexpr size_t kCopyBytes = 320;
  static constexpr size_t kSlotBytes = kCopyBytes * 2;
  static constexpr size_t kMaxMarkerBytes = 255;

  struct CursorRecord {
    uint64_t fh = 0;
    uint64_t dir_nodeid = 0;
    uint64_t offset = 0;
    std::string last_marker_name;
    bool is_eof = false;
  };

  PersistedDirCursorStore() = default;
  ~PersistedDirCursorStore() { close(); }

  PersistedDirCursorStore(const PersistedDirCursorStore &) = delete;
  PersistedDirCursorStore &operator=(const PersistedDirCursorStore &) = delete;

  int open_or_recover(const std::string &path, size_t initial_capacity = 256) {
    if (path.empty() || initial_capacity == 0) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();

    const size_t min_bytes = kHeaderBytes + initial_capacity * kSlotBytes;
    int rc = file_.open_file(path, /*create=*/true, min_bytes,
                             /*acquire_flock=*/false,
                             std::max<size_t>(min_bytes * 8, 32ULL * 1024 * 1024));
    if (rc != 0) return rc;

    if (oplog_le::get_u64(file_.data()) != kFileMagic) {
      std::memset(file_.data(), 0, min_bytes);
      capacity_ = initial_capacity;
      oplog_le::put_u64(file_.data() + 0, kFileMagic);
      oplog_le::put_u64(file_.data() + 8, capacity_);
      (void)file_.sync_range(0, kHeaderBytes);
      slots_.assign(capacity_, SlotMeta{});
      for (size_t i = 0; i < capacity_; ++i) free_slots_.push_back(i);
      return 0;
    }

    capacity_ = static_cast<size_t>(oplog_le::get_u64(file_.data() + 8));
    if (capacity_ == 0 || kHeaderBytes + capacity_ * kSlotBytes > file_.mapped_bytes()) {
      close_locked();
      return -EIO;
    }
    slots_.assign(capacity_, SlotMeta{});
    fh_to_slot_.clear();
    free_slots_.clear();

    for (size_t idx = 0; idx < capacity_; ++idx) {
      CursorRecord rec;
      uint64_t seq = 0;
      unsigned active = 1;
      bool occupied = false;
      int rr = read_slot_ab_locked(idx, &rec, &seq, &active, &occupied);
      if (rr == -EILSEQ) {
        close_locked();
        return -EILSEQ;
      }
      slots_[idx].seq = seq;
      slots_[idx].active_copy = active;
      if (rr == 0 && occupied) {
        slots_[idx].occupied = true;
        slots_[idx].record = rec;
        fh_to_slot_[rec.fh] = idx;
      } else {
        free_slots_.push_back(idx);
      }
    }
    return 0;
  }

  int upsert(const CursorRecord &rec) {
    if (rec.fh == 0 || rec.dir_nodeid == 0) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    size_t idx = 0;
    auto it = fh_to_slot_.find(rec.fh);
    if (it != fh_to_slot_.end()) {
      idx = it->second;
    } else {
      if (free_slots_.empty()) {
        int gr = grow_locked(capacity_ * 2);
        if (gr != 0) return gr;
      }
      idx = free_slots_.front();
      free_slots_.pop_front();
    }
    int wr = write_slot_ab_locked(idx, rec, /*occupied=*/true);
    if (wr != 0) {
      if (it == fh_to_slot_.end()) free_slots_.push_front(idx);
      return wr;
    }
    slots_[idx].occupied = true;
    slots_[idx].record = rec;
    if (slots_[idx].record.last_marker_name.size() > kMaxMarkerBytes) {
      slots_[idx].record.last_marker_name.resize(kMaxMarkerBytes);
    }
    fh_to_slot_[rec.fh] = idx;
    return 0;
  }

  bool get(uint64_t fh, CursorRecord *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = fh_to_slot_.find(fh);
    if (it == fh_to_slot_.end()) return false;
    if (out) *out = slots_[it->second].record;
    return true;
  }

  int erase(uint64_t fh) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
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
    out.reserve(fh_to_slot_.size());
    for (const auto &kv : fh_to_slot_) {
      out.push_back(slots_[kv.second].record);
    }
    return out;
  }

  size_t active_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return fh_to_slot_.size();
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

  void close_locked() {
    file_.close();
    slots_.clear();
    fh_to_slot_.clear();
    free_slots_.clear();
    capacity_ = 0;
  }

  int grow_locked(size_t new_cap) {
    const size_t new_bytes = kHeaderBytes + new_cap * kSlotBytes;
    int gr = file_.grow(new_bytes);
    if (gr != 0) return gr;
    const size_t old_bytes = kHeaderBytes + capacity_ * kSlotBytes;
    std::memset(file_.data() + old_bytes, 0, new_bytes - old_bytes);
    const size_t old_cap = capacity_;
    capacity_ = new_cap;
    oplog_le::put_u64(file_.data() + 8, capacity_);
    (void)file_.sync_range(0, kHeaderBytes);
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
      if (seq_out) *seq_out = 0;
      if (active_out) *active_out = 1;
      if (occupied_out) *occupied_out = false;
      return -ENOENT;
    }
    if (va && vb && sa == sb) return -EILSEQ;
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
    std::memcpy(file_.data() + off, buf, kCopyBytes);
    int sr = file_.sync_range(off, kCopyBytes);
    if (sr != 0) return sr;
    sm.seq = next_seq;
    sm.active_copy = target;
    return 0;
  }

  mutable std::mutex mu_;
  OnlineGrowPersistFile file_;
  size_t capacity_ = 0;
  std::vector<SlotMeta> slots_;
  std::unordered_map<uint64_t, size_t> fh_to_slot_;
  std::deque<size_t> free_slots_;
};

}  // namespace OssFileSystem

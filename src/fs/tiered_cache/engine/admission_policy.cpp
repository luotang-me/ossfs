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

#include "admission_policy.h"

#include <algorithm>

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

namespace {

constexpr size_t kCmsRows = 4;
constexpr uint64_t kRowSeeds[kCmsRows] = {
    0x9E3779B97F4A7C15ULL,
    0xBF58476D1CE4E5B9ULL,
    0x94D049BB133111EBULL,
    0xD6E8FEB86659FD93ULL,
};

inline uint64_t mix64(uint64_t x) {
  x ^= x >> 30;
  x *= 0xBF58476D1CE4E5B9ULL;
  x ^= x >> 27;
  x *= 0x94D049BB133111EBULL;
  x ^= x >> 31;
  return x;
}

inline size_t next_pow2(size_t v) {
  if (v < 64) return 64;
  size_t p = 64;
  while (p < v && p < (1ULL << 22)) p <<= 1;
  return p;
}

}  // namespace

WindowedTinyLfuPolicy::WindowedTinyLfuPolicy(Options opts) : opts_(opts) {
  opts_.width = next_pow2(opts_.width);
  if (opts_.min_frequency < 1) opts_.min_frequency = 1;
  if (opts_.min_frequency > 15) opts_.min_frequency = 15;
  if (opts_.reset_window < 256) opts_.reset_window = 256;
  width_mask_ = opts_.width - 1;
  table_.assign(kCmsRows * (opts_.width / 2), 0);
}

uint8_t WindowedTinyLfuPolicy::get_nibble_locked(size_t row, size_t col) const {
  const size_t idx = row * (opts_.width / 2) + (col >> 1);
  const uint8_t b = table_[idx];
  return (col & 1u) ? static_cast<uint8_t>((b >> 4) & 0x0Fu)
                    : static_cast<uint8_t>(b & 0x0Fu);
}

void WindowedTinyLfuPolicy::set_nibble_locked(size_t row, size_t col,
                                              uint8_t val) {
  const size_t idx = row * (opts_.width / 2) + (col >> 1);
  val &= 0x0Fu;
  if (col & 1u) {
    table_[idx] = static_cast<uint8_t>((table_[idx] & 0x0Fu) | (val << 4));
  } else {
    table_[idx] = static_cast<uint8_t>((table_[idx] & 0xF0u) | val);
  }
}

void WindowedTinyLfuPolicy::decay_locked() {
  for (uint8_t &b : table_) {
    const uint8_t lo = static_cast<uint8_t>((b & 0x0Fu) >> 1);
    const uint8_t hi = static_cast<uint8_t>(((b >> 4) & 0x0Fu) >> 1);
    b = static_cast<uint8_t>((hi << 4) | lo);
  }
  samples_ >>= 1;
  decays_.fetch_add(1, std::memory_order_relaxed);
}

uint32_t WindowedTinyLfuPolicy::estimate_locked(uint64_t key_hash) const {
  uint32_t min_cnt = 15;
  for (size_t r = 0; r < kCmsRows; ++r) {
    const size_t col = static_cast<size_t>(mix64(key_hash ^ kRowSeeds[r])) &
                       width_mask_;
    const uint32_t c = get_nibble_locked(r, col);
    if (c < min_cnt) min_cnt = c;
  }
  return min_cnt;
}

uint32_t WindowedTinyLfuPolicy::increment_and_estimate_locked(
    uint64_t key_hash) {
  uint32_t min_cnt = 15;
  for (size_t r = 0; r < kCmsRows; ++r) {
    const size_t col = static_cast<size_t>(mix64(key_hash ^ kRowSeeds[r])) &
                       width_mask_;
    uint8_t c = get_nibble_locked(r, col);
    if (c < 15) {
      ++c;
      set_nibble_locked(r, col, c);
    }
    if (c < min_cnt) min_cnt = c;
  }
  if (++samples_ >= opts_.reset_window) {
    decay_locked();
  }
  return min_cnt;
}

void WindowedTinyLfuPolicy::record_access(uint64_t key_hash) {
  std::lock_guard<std::mutex> lk(mu_);
  (void)increment_and_estimate_locked(key_hash);
}

bool WindowedTinyLfuPolicy::should_admit(uint64_t key_hash,
                                         double current_fill_ratio) {
  uint32_t freq = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    freq = increment_and_estimate_locked(key_hash);
  }
  if (current_fill_ratio < opts_.warmup_bypass_ratio ||
      freq >= opts_.min_frequency) {
    accepted_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  rejected_.fetch_add(1, std::memory_order_relaxed);
  return false;
}

uint32_t WindowedTinyLfuPolicy::estimate_frequency(uint64_t key_hash) const {
  std::lock_guard<std::mutex> lk(mu_);
  return estimate_locked(key_hash);
}

void WindowedTinyLfuPolicy::reset() {
  std::lock_guard<std::mutex> lk(mu_);
  std::fill(table_.begin(), table_.end(), 0);
  samples_ = 0;
}

SeqCutoffAdmissionPolicy::SeqCutoffAdmissionPolicy(Options opts) : opts_(opts) {
  if (opts_.seq_cutoff_bytes == 0) opts_.seq_cutoff_bytes = 4ULL * 1024 * 1024;
  if (opts_.max_tracked_streams < 64) opts_.max_tracked_streams = 64;
}

bool SeqCutoffAdmissionPolicy::should_admit(uint64_t /*key_hash*/,
                                            double /*current_fill_ratio*/) {
  accepted_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

bool SeqCutoffAdmissionPolicy::should_admit_block(uint64_t path_hash,
                                                  uint64_t block_index,
                                                  uint64_t block_size,
                                                  uint64_t /*key_hash*/,
                                                  double /*current_fill_ratio*/) {
  const uint64_t bsz = block_size > 0 ? block_size : 4096ULL;
  uint64_t run_bytes = bsz;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = streams_.find(path_hash);
    if (it == streams_.end()) {
      while (streams_.size() >= opts_.max_tracked_streams && !lru_.empty()) {
        uint64_t victim = lru_.back();
        lru_.pop_back();
        streams_.erase(victim);
      }
      lru_.push_front(path_hash);
      StreamState st;
      st.last_blk = block_index;
      st.run_bytes = bsz;
      st.lru_it = lru_.begin();
      streams_[path_hash] = st;
      run_bytes = bsz;
    } else {
      auto &st = it->second;
      lru_.splice(lru_.begin(), lru_, st.lru_it);
      if (block_index == st.last_blk + 1) {
        st.run_bytes += bsz;
      } else if (block_index != st.last_blk) {
        st.run_bytes = bsz;
      }
      st.last_blk = block_index;
      run_bytes = st.run_bytes;
    }
  }
  if (run_bytes > opts_.seq_cutoff_bytes) {
    rejected_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  accepted_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

void SeqCutoffAdmissionPolicy::reset() {
  std::lock_guard<std::mutex> lk(mu_);
  lru_.clear();
  streams_.clear();
}

std::unique_ptr<ICacheAdmissionPolicy> create_admission_policy(
    AdmissionPolicyKind kind, double warmup_bypass_ratio,
    uint64_t seq_cutoff_bytes) {
  if (kind == AdmissionPolicyKind::kTinyLfu) {
    WindowedTinyLfuPolicy::Options opts;
    opts.warmup_bypass_ratio = warmup_bypass_ratio;
    return std::make_unique<WindowedTinyLfuPolicy>(opts);
  }
  if (kind == AdmissionPolicyKind::kSeqCutoff) {
    SeqCutoffAdmissionPolicy::Options opts;
    opts.seq_cutoff_bytes = seq_cutoff_bytes;
    return std::make_unique<SeqCutoffAdmissionPolicy>(opts);
  }
  return std::make_unique<AlwaysAdmitPolicy>();
}

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

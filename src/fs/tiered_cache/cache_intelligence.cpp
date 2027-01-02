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

#include "cache_intelligence.h"

#include <algorithm>
#include <chrono>
#include <sstream>

namespace OssFileSystem {
namespace tiered_cache {

// ==================== OnDemandReadaheadTracker ====================

OnDemandReadaheadTracker::OnDemandReadaheadTracker(const Config &cfg)
    : cfg_(cfg) {
  if (cfg_.min_window_blocks == 0) cfg_.min_window_blocks = 1;
  if (cfg_.max_window_blocks < cfg_.min_window_blocks) {
    cfg_.max_window_blocks = cfg_.min_window_blocks;
  }
  if (cfg_.observation_hits == 0) cfg_.observation_hits = 1;
  if (cfg_.max_streams == 0) cfg_.max_streams = 256;
}

OnDemandReadaheadTracker::Plan OnDemandReadaheadTracker::on_read(
    const std::string &file_key, uint64_t block_index, uint64_t total_blocks,
    bool was_local_hit) {
  Plan plan;
  if (file_key.empty() || total_blocks <= block_index + 1) return plan;

  std::lock_guard<std::mutex> lk(mu_);
  auto it = slots_.find(file_key);
  if (it == slots_.end()) {
    while (slots_.size() >= cfg_.max_streams && !lru_.empty()) {
      slots_.erase(lru_.back());
      lru_.pop_back();
    }
    lru_.push_front(file_key);
    SequenceFlowSlot s;
    s.last_blk = block_index;
    s.start_pos = block_index;
    s.window_blocks = cfg_.min_window_blocks;
    s.in_observation = true;
    s.lru_it = lru_.begin();
    slots_.emplace(file_key, std::move(s));
    return plan;
  }

  lru_.splice(lru_.begin(), lru_, it->second.lru_it);
  auto &s = it->second;

  // Duplicate read of the same block does not advance stream state.
  if (block_index == s.last_blk) return plan;

  const bool is_sequential =
      (s.last_blk != UINT64_MAX) &&
      (block_index == s.last_blk + 1 ||
       (block_index > s.last_blk && block_index <= s.last_blk + 2));

  if (!is_sequential) {
    // Random seek / backward jump: reset stream cleanly to observation phase!
    s.last_blk = block_index;
    s.start_pos = block_index;
    s.read_ahead_start_pos = 0;
    s.async_read_ahead_pos = 0;
    s.read_ahead_end_pos = 0;
    s.seq_hits = 0;
    s.window_blocks = cfg_.min_window_blocks;
    s.prefetched_hits = 0;
    s.prefetched_misses = 0;
    s.in_observation = true;
    seek_resets_.fetch_add(1, std::memory_order_relaxed);
    return plan;
  }

  s.last_blk = block_index;
  ++s.seq_hits;

  // Hit/miss feedback when reading inside an active prefetched window.
  if (!s.in_observation && block_index >= s.read_ahead_start_pos &&
      block_index < s.read_ahead_end_pos) {
    if (was_local_hit) {
      ++s.prefetched_hits;
      hit_feedbacks_.fetch_add(1, std::memory_order_relaxed);
    } else {
      ++s.prefetched_misses;
      miss_feedbacks_.fetch_add(1, std::memory_order_relaxed);
      if (s.prefetched_misses >= 2 && s.window_blocks > cfg_.min_window_blocks) {
        s.window_blocks =
            std::max(cfg_.min_window_blocks, s.window_blocks / 2u);
      }
    }
  }

  // Exit observation phase once sequential streak hits `observation_hits`.
  if (s.in_observation) {
    if (s.seq_hits < cfg_.observation_hits) return plan;
    s.in_observation = false;
    const uint64_t next_start = block_index + 1;
    const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(
        s.window_blocks, total_blocks - next_start));
    if (cnt == 0) return plan;
    s.read_ahead_start_pos = next_start;
    s.read_ahead_end_pos = next_start + cnt;
    // Trigger next wave halfway through the current window (Linux kernel
    // PG_readahead watermark style).
    s.async_read_ahead_pos = next_start + (cnt / 2u);
    plan.should_prefetch = true;
    plan.start_block = next_start;
    plan.count = cnt;
    plan.window_blocks = s.window_blocks;
    triggers_.fetch_add(1, std::memory_order_relaxed);
    planned_blocks_.fetch_add(cnt, std::memory_order_relaxed);
    return plan;
  }

  // On-demand trigger: fire next async wave ONLY when reader reaches or passes
  // `async_read_ahead_pos`!
  if (block_index >= s.async_read_ahead_pos) {
    if (s.prefetched_hits >= s.prefetched_misses &&
        s.window_blocks < cfg_.max_window_blocks) {
      s.window_blocks =
          std::min(cfg_.max_window_blocks, s.window_blocks * 2u);
    }
    s.prefetched_hits = 0;
    s.prefetched_misses = 0;

    const uint64_t next_start =
        std::max<uint64_t>(block_index + 1, s.read_ahead_end_pos);
    if (next_start >= total_blocks) return plan;
    const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(
        s.window_blocks, total_blocks - next_start));
    if (cnt == 0) return plan;

    s.read_ahead_start_pos = next_start;
    s.read_ahead_end_pos = next_start + cnt;
    s.async_read_ahead_pos = next_start + (cnt / 2u);
    plan.should_prefetch = true;
    plan.start_block = next_start;
    plan.count = cnt;
    plan.window_blocks = s.window_blocks;
    triggers_.fetch_add(1, std::memory_order_relaxed);
    planned_blocks_.fetch_add(cnt, std::memory_order_relaxed);
  }
  return plan;
}

void OnDemandReadaheadTracker::forget_file(const std::string &file_key) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = slots_.find(file_key);
  if (it != slots_.end()) {
    lru_.erase(it->second.lru_it);
    slots_.erase(it);
  }
}

void OnDemandReadaheadTracker::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  slots_.clear();
  lru_.clear();
}

OnDemandReadaheadTracker::Stats OnDemandReadaheadTracker::stats() const {
  Stats s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    s.active_streams = slots_.size();
  }
  s.triggers = triggers_.load(std::memory_order_relaxed);
  s.planned_blocks = planned_blocks_.load(std::memory_order_relaxed);
  s.seek_resets = seek_resets_.load(std::memory_order_relaxed);
  s.hit_feedbacks = hit_feedbacks_.load(std::memory_order_relaxed);
  s.miss_feedbacks = miss_feedbacks_.load(std::memory_order_relaxed);
  return s;
}

// ==================== HierarchicalHotspotAnalyzer ====================

HierarchicalHotspotAnalyzer::HierarchicalHotspotAnalyzer(const Config &cfg)
    : cfg_(cfg) {
  if (cfg_.max_candidates == 0) cfg_.max_candidates = 1024;
  if (cfg_.max_hot_blocks == 0) cfg_.max_hot_blocks = 128;
  if (cfg_.hot_threshold == 0) cfg_.hot_threshold = 2;
  if (cfg_.window_sec == 0) cfg_.window_sec = 300;
}

uint64_t HierarchicalHotspotAnalyzer::steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string HierarchicalHotspotAnalyzer::make_block_key(
    const std::string &file_key, uint64_t block_index) {
  return file_key + "#" + std::to_string(block_index);
}

void HierarchicalHotspotAnalyzer::record_access(std::string_view scope,
                                                std::string_view path,
                                                const std::string &file_key,
                                                uint64_t block_index,
                                                uint64_t bytes,
                                                uint64_t now_override_us) {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_now_us();
  const uint64_t win_us = cfg_.window_sec * 1000000ULL;
  const std::string bkey = make_block_key(file_key, block_index);
  total_records_.fetch_add(1, std::memory_order_relaxed);

  std::lock_guard<std::mutex> lk(mu_);

  // Fast path: already promoted to Tier 2 hot block buffer.
  auto hit_it = hot_blocks_.find(bkey);
  if (hit_it != hot_blocks_.end()) {
    auto &he = hit_it->second;
    if (now_us > he.detail.last_seen_us + win_us) {
      he.detail.hits = 1;
      he.detail.bytes = bytes;
      he.detail.first_seen_us = now_us;
    } else {
      ++he.detail.hits;
      he.detail.bytes += bytes;
    }
    he.detail.last_seen_us = now_us;
    hot_lru_.splice(hot_lru_.begin(), hot_lru_, he.lru_it);
    return;
  }

  // Tier 1 candidate LRU buffer.
  auto cit = candidates_.find(bkey);
  if (cit == candidates_.end()) {
    while (candidates_.size() >= cfg_.max_candidates && !cand_lru_.empty()) {
      candidates_.erase(cand_lru_.back());
      cand_lru_.pop_back();
    }
    cand_lru_.push_front(bkey);
    CandidateEntry ce;
    ce.hits = 1;
    ce.bytes = bytes;
    ce.first_seen_us = now_us;
    ce.last_seen_us = now_us;
    ce.lru_it = cand_lru_.begin();
    cit = candidates_.emplace(bkey, std::move(ce)).first;
  } else {
    auto &ce = cit->second;
    if (now_us > ce.last_seen_us + win_us) {
      ce.hits = 1;
      ce.bytes = bytes;
      ce.first_seen_us = now_us;
    } else {
      ++ce.hits;
      ce.bytes += bytes;
    }
    ce.last_seen_us = now_us;
    cand_lru_.splice(cand_lru_.begin(), cand_lru_, ce.lru_it);
  }

  // Promote from Tier 1 candidate buffer to Tier 2 hot block buffer on threshold.
  if (cit->second.hits >= cfg_.hot_threshold) {
    while (hot_blocks_.size() >= cfg_.max_hot_blocks && !hot_lru_.empty()) {
      hot_blocks_.erase(hot_lru_.back());
      hot_lru_.pop_back();
    }
    hot_lru_.push_front(bkey);
    HotEntry he;
    he.detail.scope = std::string(scope);
    he.detail.path = std::string(path);
    he.detail.file_key = file_key;
    he.detail.block_index = block_index;
    he.detail.hits = cit->second.hits;
    he.detail.bytes = cit->second.bytes;
    he.detail.first_seen_us = cit->second.first_seen_us;
    he.detail.last_seen_us = cit->second.last_seen_us;
    he.lru_it = hot_lru_.begin();
    hot_blocks_.emplace(bkey, std::move(he));
    cand_lru_.erase(cit->second.lru_it);
    candidates_.erase(cit);
    promotions_.fetch_add(1, std::memory_order_relaxed);
  }
}

bool HierarchicalHotspotAnalyzer::is_hot(const std::string &file_key,
                                         uint64_t block_index,
                                         uint64_t now_override_us) const {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_now_us();
  const uint64_t win_us = cfg_.window_sec * 1000000ULL;
  const std::string bkey = make_block_key(file_key, block_index);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = hot_blocks_.find(bkey);
  if (it == hot_blocks_.end()) return false;
  return now_us <= it->second.detail.last_seen_us + win_us;
}

std::vector<HierarchicalHotspotAnalyzer::HotBlockDetail>
HierarchicalHotspotAnalyzer::top_hotspots(size_t limit,
                                          uint64_t now_override_us) const {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_now_us();
  const uint64_t win_us = cfg_.window_sec * 1000000ULL;
  std::vector<HotBlockDetail> out;
  {
    std::lock_guard<std::mutex> lk(mu_);
    out.reserve(hot_blocks_.size());
    for (const auto &[k, he] : hot_blocks_) {
      (void)k;
      if (now_us <= he.detail.last_seen_us + win_us) {
        out.push_back(he.detail);
      }
    }
  }
  std::sort(out.begin(), out.end(),
            [](const HotBlockDetail &a, const HotBlockDetail &b) {
              if (a.hits != b.hits) return a.hits > b.hits;
              return a.bytes > b.bytes;
            });
  if (limit > 0 && out.size() > limit) out.resize(limit);
  return out;
}

size_t HierarchicalHotspotAnalyzer::expire_stale(uint64_t now_override_us) {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_now_us();
  const uint64_t win_us = cfg_.window_sec * 1000000ULL;
  size_t removed = 0;
  std::lock_guard<std::mutex> lk(mu_);
  while (!cand_lru_.empty()) {
    auto it = candidates_.find(cand_lru_.back());
    if (it != candidates_.end() &&
        now_us > it->second.last_seen_us + win_us) {
      candidates_.erase(it);
      cand_lru_.pop_back();
      ++removed;
    } else {
      break;
    }
  }
  while (!hot_lru_.empty()) {
    auto it = hot_blocks_.find(hot_lru_.back());
    if (it != hot_blocks_.end() &&
        now_us > it->second.detail.last_seen_us + win_us) {
      hot_blocks_.erase(it);
      hot_lru_.pop_back();
      ++removed;
    } else {
      break;
    }
  }
  if (removed > 0) expirations_.fetch_add(removed, std::memory_order_relaxed);
  return removed;
}

void HierarchicalHotspotAnalyzer::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  candidates_.clear();
  cand_lru_.clear();
  hot_blocks_.clear();
  hot_lru_.clear();
}

HierarchicalHotspotAnalyzer::Stats HierarchicalHotspotAnalyzer::stats() const {
  Stats s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    s.candidate_entries = candidates_.size();
    s.hot_entries = hot_blocks_.size();
  }
  s.total_records = total_records_.load(std::memory_order_relaxed);
  s.promotions = promotions_.load(std::memory_order_relaxed);
  s.expirations = expirations_.load(std::memory_order_relaxed);
  return s;
}

std::string HierarchicalHotspotAnalyzer::format_json(
    size_t limit, uint64_t now_override_us) const {
  auto st = stats();
  auto top = top_hotspots(limit, now_override_us);
  auto escape = [](std::string_view sv) {
    std::string r;
    r.reserve(sv.size());
    for (char c : sv) {
      if (c == '"' || c == '\\') r.push_back('\\');
      if (static_cast<unsigned char>(c) >= 0x20) r.push_back(c);
    }
    return r;
  };
  std::ostringstream os;
  os << "{\"window_sec\":" << cfg_.window_sec
     << ",\"hot_threshold\":" << cfg_.hot_threshold
     << ",\"candidates\":" << st.candidate_entries
     << ",\"hot_entries\":" << st.hot_entries
     << ",\"total_records\":" << st.total_records
     << ",\"promotions\":" << st.promotions
     << ",\"hotspots\":[";
  for (size_t i = 0; i < top.size(); ++i) {
    const auto &d = top[i];
    if (i > 0) os << ",";
    os << "{\"scope\":\"" << escape(d.scope)
       << "\",\"path\":\"" << escape(d.path)
       << "\",\"block_index\":" << d.block_index
       << ",\"hits\":" << d.hits
       << ",\"bytes\":" << d.bytes << "}";
  }
  os << "]}";
  return os.str();
}

// ==================== UnalignedRangeLocker ====================

void UnalignedRangeLocker::RangeGuard::release() {
  if (!owner_) return;
  auto *o = owner_;
  std::string k = std::move(key_);
  uint64_t id = id_;
  owner_ = nullptr;
  id_ = 0;
  o->release_range(k, id);
}

UnalignedRangeLocker::RangeGuard UnalignedRangeLocker::acquire(
    const std::string &file_key, uint64_t offset, uint64_t len,
    uint64_t align_bytes) {
  if (len == 0) return RangeGuard{};
  const uint64_t align = (align_bytes > 0) ? align_bytes : 4096ULL;
  const uint64_t start = (offset / align) * align;
  const uint64_t end = ((offset + len + align - 1) / align) * align;

  std::unique_lock<std::mutex> lk(mu_);
  auto has_overlap = [&]() -> bool {
    auto it = active_.find(file_key);
    if (it == active_.end()) return false;
    for (const auto &r : it->second) {
      if (start < r.end && r.start < end) return true;
    }
    return false;
  };

  if (has_overlap()) {
    overlap_waits_.fetch_add(1, std::memory_order_relaxed);
    cv_.wait(lk, [&]() { return !has_overlap(); });
  }

  const uint64_t id = next_id_++;
  active_[file_key].push_back(ActiveRange{id, start, end});
  ++active_total_;
  if (active_total_ > max_active_total_) max_active_total_ = active_total_;
  acquired_total_.fetch_add(1, std::memory_order_relaxed);
  return RangeGuard(this, file_key, id);
}

void UnalignedRangeLocker::release_range(const std::string &file_key,
                                         uint64_t id) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = active_.find(file_key);
    if (it != active_.end()) {
      auto &vec = it->second;
      vec.erase(std::remove_if(vec.begin(), vec.end(),
                               [id](const ActiveRange &r) {
                                 return r.id == id;
                               }),
                vec.end());
      if (vec.empty()) active_.erase(it);
      if (active_total_ > 0) --active_total_;
    }
  }
  cv_.notify_all();
}

UnalignedRangeLocker::Stats UnalignedRangeLocker::stats() const {
  Stats s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    s.active_ranges = active_total_;
    s.max_active_ranges = max_active_total_;
  }
  s.acquired_total = acquired_total_.load(std::memory_order_relaxed);
  s.overlap_waits = overlap_waits_.load(std::memory_order_relaxed);
  return s;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

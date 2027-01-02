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

#include "coverage_observation.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <sstream>

namespace OssFileSystem {

namespace {

std::string json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (char c : sv) {
    if (c == '"' || c == '\\') out.push_back('\\');
    if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
  }
  return out;
}

uint64_t fnv1a_64(std::string_view sv) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : sv) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  return h;
}

std::string build_canonical_key(uint32_t point_id,
                                const std::vector<CoverageObservationManager::Kv> &dims,
                                const std::vector<CoverageObservationManager::Kv> &joins) {
  auto sorted_dims = dims;
  auto sorted_joins = joins;
  auto cmp = [](const CoverageObservationManager::Kv &a,
                const CoverageObservationManager::Kv &b) {
    return a.key < b.key;
  };
  std::sort(sorted_dims.begin(), sorted_dims.end(), cmp);
  std::sort(sorted_joins.begin(), sorted_joins.end(), cmp);

  std::string out = "p" + std::to_string(point_id);
  for (const auto &kv : sorted_dims) {
    out += "|d:" + kv.key + "=" + kv.val;
  }
  for (const auto &kv : sorted_joins) {
    out += "|j:" + kv.key + "=" + kv.val;
  }
  return out;
}

struct TlsCoverageCacheEntry {
  uint64_t epoch = 0;
  std::string canonical_key;
  size_t shard_idx = 0;
};

}  // namespace

CoverageObservationManager::CoverageObservationManager(const Config &cfg)
    : cfg_(cfg) {
  if (cfg_.max_keys == 0) cfg_.max_keys = 1024;
  if (cfg_.memory_limit_bytes == 0) cfg_.memory_limit_bytes = 4ULL * 1024 * 1024;
  if (cfg_.time_bucket_sec == 0) cfg_.time_bucket_sec = 60;
  if (cfg_.retention_buckets == 0) cfg_.retention_buckets = 8;
}

CoverageObservationManager &CoverageObservationManager::global() {
  static CoverageObservationManager inst;
  return inst;
}

uint64_t CoverageObservationManager::steady_now_sec() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

uint32_t CoverageObservationManager::register_point(PointDesc desc) {
  std::lock_guard<std::mutex> lk(reg_mu_);
  auto it = point_name_to_id_.find(desc.name);
  if (it != point_name_to_id_.end()) return it->second;
  const uint32_t id = static_cast<uint32_t>(points_.size());
  point_name_to_id_.emplace(desc.name, id);
  points_.push_back(std::move(desc));
  return id;
}

size_t CoverageObservationManager::reclaim_cold_keys_locked(
    Shard &shard, uint64_t cur_bucket_id) {
  if (cfg_.cold_key_idle_buckets == 0) return 0;
  size_t reclaimed = 0;
  for (auto it = shard.records.begin(); it != shard.records.end();) {
    if (cur_bucket_id > it->second.last_bucket_id &&
        (cur_bucket_id - it->second.last_bucket_id) >=
            cfg_.cold_key_idle_buckets) {
      const uint64_t bytes =
          sizeof(KeyRecord) + it->second.canonical_key.capacity() +
          it->second.buckets.capacity() * sizeof(Bucket);
      if (shard.est_bytes >= bytes) {
        shard.est_bytes -= bytes;
      } else {
        shard.est_bytes = 0;
      }
      if (estimated_mem_bytes_.load(std::memory_order_relaxed) >= bytes) {
        estimated_mem_bytes_.fetch_sub(bytes, std::memory_order_relaxed);
      }
      active_keys_.fetch_sub(1, std::memory_order_relaxed);
      it = shard.records.erase(it);
      ++reclaimed;
    } else {
      ++it;
    }
  }
  if (reclaimed > 0) {
    cold_keys_reclaimed_.fetch_add(reclaimed, std::memory_order_relaxed);
  }
  return reclaimed;
}

void CoverageObservationManager::record_hit(uint32_t point_id,
                                            const std::vector<Kv> &dims,
                                            const std::vector<Kv> &joins,
                                            uint64_t now_override_sec) {
  if (!enabled_.load(std::memory_order_relaxed)) return;

  const uint64_t cur_epoch = epoch_.load(std::memory_order_acquire);
  const std::string ckey = build_canonical_key(point_id, dims, joins);

  // Thread-local tiny direct-mapped shard cache avoiding repeated hashing.
  thread_local TlsCoverageCacheEntry tl_cache;
  size_t shard_idx = 0;
  if (tl_cache.epoch == cur_epoch && tl_cache.canonical_key == ckey) {
    shard_idx = tl_cache.shard_idx;
  } else {
    shard_idx = static_cast<size_t>(fnv1a_64(ckey) % kShardCount);
    tl_cache.epoch = cur_epoch;
    tl_cache.canonical_key = ckey;
    tl_cache.shard_idx = shard_idx;
  }

  const uint64_t now_sec =
      now_override_sec > 0 ? now_override_sec : steady_now_sec();
  const uint64_t bucket_id = now_sec / cfg_.time_bucket_sec;

  auto &shard = shards_[shard_idx];
  bool need_cross_shard_gc = false;
  {
    std::lock_guard<std::mutex> lk(shard.mu);
    auto it = shard.records.find(ckey);
    if (it != shard.records.end()) {
      auto &rec = it->second;
      ++rec.total_hits;
      rec.last_bucket_id = bucket_id;
      if (!rec.buckets.empty() && rec.buckets.back().bucket_id == bucket_id) {
        ++rec.buckets.back().hits;
      } else {
        rec.buckets.push_back(Bucket{bucket_id, 1});
        if (rec.buckets.size() > cfg_.retention_buckets) {
          rec.buckets.erase(rec.buckets.begin());
        }
      }
      total_hits_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (active_keys_.load(std::memory_order_relaxed) >= cfg_.max_keys ||
        estimated_mem_bytes_.load(std::memory_order_relaxed) >=
            cfg_.memory_limit_bytes) {
      (void)reclaim_cold_keys_locked(shard, bucket_id);
      if (active_keys_.load(std::memory_order_relaxed) >= cfg_.max_keys ||
          estimated_mem_bytes_.load(std::memory_order_relaxed) >=
              cfg_.memory_limit_bytes) {
        need_cross_shard_gc = true;
      }
    }
  }

  // When global key/memory cap is hit, sweep sibling shards outside `shard.mu`
  // to reclaim idle cold keys without any cross-shard lock ordering hazard.
  if (need_cross_shard_gc) {
    for (size_t s = 0; s < kShardCount; ++s) {
      if (s == shard_idx) continue;
      std::lock_guard<std::mutex> slk(shards_[s].mu);
      (void)reclaim_cold_keys_locked(shards_[s], bucket_id);
      if (active_keys_.load(std::memory_order_relaxed) < cfg_.max_keys &&
          estimated_mem_bytes_.load(std::memory_order_relaxed) <
              cfg_.memory_limit_bytes) {
        break;
      }
    }
  }

  std::lock_guard<std::mutex> lk(shard.mu);
  auto it = shard.records.find(ckey);
  if (it == shard.records.end()) {
    if (active_keys_.load(std::memory_order_relaxed) >= cfg_.max_keys) {
      dropped_key_limit_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (estimated_mem_bytes_.load(std::memory_order_relaxed) >=
        cfg_.memory_limit_bytes) {
      dropped_mem_limit_.fetch_add(1, std::memory_order_relaxed);
      return;
    }

    KeyRecord rec;
    rec.point_id = point_id;
    rec.canonical_key = ckey;
    rec.total_hits = 1;
    rec.last_bucket_id = bucket_id;
    rec.buckets.push_back(Bucket{bucket_id, 1});
    const uint64_t add_bytes =
        sizeof(KeyRecord) + rec.canonical_key.capacity() + sizeof(Bucket) * 2;
    shard.est_bytes += add_bytes;
    estimated_mem_bytes_.fetch_add(add_bytes, std::memory_order_relaxed);
    active_keys_.fetch_add(1, std::memory_order_relaxed);
    shard.records.emplace(ckey, std::move(rec));
    total_hits_.fetch_add(1, std::memory_order_relaxed);
    return;
  }

  auto &rec = it->second;
  ++rec.total_hits;
  rec.last_bucket_id = bucket_id;
  if (!rec.buckets.empty() && rec.buckets.back().bucket_id == bucket_id) {
    ++rec.buckets.back().hits;
  } else {
    rec.buckets.push_back(Bucket{bucket_id, 1});
    if (rec.buckets.size() > cfg_.retention_buckets) {
      rec.buckets.erase(rec.buckets.begin());
    }
  }
  total_hits_.fetch_add(1, std::memory_order_relaxed);
}

void CoverageObservationManager::reset() {
  epoch_.fetch_add(1, std::memory_order_acq_rel);
  for (size_t i = 0; i < kShardCount; ++i) {
    std::lock_guard<std::mutex> lk(shards_[i].mu);
    shards_[i].records.clear();
    shards_[i].est_bytes = 0;
  }
  total_hits_.store(0, std::memory_order_relaxed);
  active_keys_.store(0, std::memory_order_relaxed);
  estimated_mem_bytes_.store(0, std::memory_order_relaxed);
  dropped_key_limit_.store(0, std::memory_order_relaxed);
  dropped_mem_limit_.store(0, std::memory_order_relaxed);
  cold_keys_reclaimed_.store(0, std::memory_order_relaxed);
}

CoverageObservationManager::Stats CoverageObservationManager::stats() const {
  Stats s;
  s.enabled = enabled();
  s.epoch = epoch_.load(std::memory_order_acquire);
  {
    std::lock_guard<std::mutex> lk(reg_mu_);
    s.registered_points = points_.size();
  }
  s.active_keys = active_keys_.load(std::memory_order_relaxed);
  s.estimated_memory_bytes =
      estimated_mem_bytes_.load(std::memory_order_relaxed);
  s.total_hits = total_hits_.load(std::memory_order_relaxed);
  s.dropped_key_limit = dropped_key_limit_.load(std::memory_order_relaxed);
  s.dropped_mem_limit = dropped_mem_limit_.load(std::memory_order_relaxed);
  s.cold_keys_reclaimed = cold_keys_reclaimed_.load(std::memory_order_relaxed);
  s.key_limited = s.active_keys >= cfg_.max_keys;
  s.memory_limited = s.estimated_memory_bytes >= cfg_.memory_limit_bytes;
  return s;
}

std::string CoverageObservationManager::list_points_json() const {
  std::lock_guard<std::mutex> lk(reg_mu_);
  std::ostringstream os;
  os << "{\"points\":[";
  for (size_t i = 0; i < points_.size(); ++i) {
    if (i > 0) os << ",";
    os << "{\"id\":" << i
       << ",\"name\":\"" << json_escape(points_[i].name)
       << "\",\"module\":\"" << json_escape(points_[i].module)
       << "\",\"category\":\"" << json_escape(points_[i].category)
       << "\",\"description\":\"" << json_escape(points_[i].description)
       << "\"}";
  }
  os << "]}";
  return os.str();
}

std::string CoverageObservationManager::dump_json(size_t cursor,
                                                  size_t limit) const {
  if (limit == 0) limit = 128;
  std::vector<PointDesc> pts;
  {
    std::lock_guard<std::mutex> lk(reg_mu_);
    pts = points_;
  }
  std::vector<KeyRecord> all;
  for (size_t i = 0; i < kShardCount; ++i) {
    std::lock_guard<std::mutex> lk(shards_[i].mu);
    for (const auto &[k, r] : shards_[i].records) {
      (void)k;
      all.push_back(r);
    }
  }
  std::sort(all.begin(), all.end(),
            [](const KeyRecord &a, const KeyRecord &b) {
              return a.canonical_key < b.canonical_key;
            });

  const size_t start = std::min(cursor, all.size());
  const size_t end = std::min(start + limit, all.size());
  const size_t next_cursor = (end < all.size()) ? end : 0;

  std::ostringstream os;
  os << "{\"epoch\":" << epoch_.load(std::memory_order_acquire)
     << ",\"total_keys\":" << all.size()
     << ",\"cursor\":" << start
     << ",\"next_cursor\":" << next_cursor
     << ",\"has_more\":" << (end < all.size() ? "true" : "false")
     << ",\"entries\":[";
  for (size_t i = start; i < end; ++i) {
    const auto &r = all[i];
    if (i > start) os << ",";
    const std::string pname =
        (r.point_id < pts.size()) ? pts[r.point_id].name : "unknown";
    os << "{\"point\":\"" << json_escape(pname)
       << "\",\"key\":\"" << json_escape(r.canonical_key)
       << "\",\"total_hits\":" << r.total_hits
       << ",\"buckets\":[";
    for (size_t b = 0; b < r.buckets.size(); ++b) {
      if (b > 0) os << ",";
      os << "{\"id\":" << r.buckets[b].bucket_id
         << ",\"hits\":" << r.buckets[b].hits << "}";
    }
    os << "]}";
  }
  os << "]}";
  return os.str();
}

std::string CoverageObservationManager::stats_json() const {
  auto s = stats();
  std::ostringstream os;
  os << "{\"enabled\":" << (s.enabled ? "true" : "false")
     << ",\"epoch\":" << s.epoch
     << ",\"registered_points\":" << s.registered_points
     << ",\"active_keys\":" << s.active_keys
     << ",\"estimated_memory_bytes\":" << s.estimated_memory_bytes
     << ",\"total_hits\":" << s.total_hits
     << ",\"dropped_key_limit\":" << s.dropped_key_limit
     << ",\"dropped_mem_limit\":" << s.dropped_mem_limit
     << ",\"cold_keys_reclaimed\":" << s.cold_keys_reclaimed
     << ",\"key_limited\":" << (s.key_limited ? "true" : "false")
     << ",\"memory_limited\":" << (s.memory_limited ? "true" : "false") << "}";
  return os.str();
}

std::string CoverageObservationManager::handle_admin_command(
    std::string_view action, std::string_view param) {
  if (action == "coverage-enable") {
    set_enabled(true);
    return "{\"ok\":true,\"stats\":" + stats_json() + "}";
  }
  if (action == "coverage-disable") {
    set_enabled(false);
    return "{\"ok\":true,\"stats\":" + stats_json() + "}";
  }
  if (action == "coverage-reset") {
    reset();
    return "{\"ok\":true,\"stats\":" + stats_json() + "}";
  }
  if (action == "coverage-stats") {
    return stats_json();
  }
  if (action == "coverage-points") {
    return list_points_json();
  }
  if (action == "coverage-dump") {
    size_t cursor = 0;
    size_t limit = 128;
    if (!param.empty()) {
      std::string p(param);
      size_t sp = p.find(',');
      if (sp != std::string::npos) {
        cursor = std::strtoull(p.substr(0, sp).c_str(), nullptr, 10);
        limit = std::strtoull(p.substr(sp + 1).c_str(), nullptr, 10);
      } else {
        cursor = std::strtoull(p.c_str(), nullptr, 10);
      }
    }
    return dump_json(cursor, limit);
  }
  return {};
}

}  // namespace OssFileSystem

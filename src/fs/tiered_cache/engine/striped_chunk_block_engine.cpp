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

#include "striped_chunk_block_engine.h"

#include <algorithm>
#include <chrono>
#include <sstream>
#include <thread>

#include "common/logger.h"
#include "chunk_block_cache_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

uint64_t StripedChunkBlockEngine::steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

StripedChunkBlockEngine::StripedChunkBlockEngine(
    std::vector<ShardConfig> shards, Options opts)
    : opts_(opts) {
  shards_.reserve(shards.size());
  weight_cdf_.reserve(shards.size());
  total_weight_ = 0;
  for (size_t i = 0; i < shards.size(); ++i) {
    if (!shards[i].engine) continue;
    auto st = std::make_unique<ShardState>();
    st->label = shards[i].label.empty() ? ("shard_" + std::to_string(i))
                                        : std::move(shards[i].label);
    st->engine = std::move(shards[i].engine);
    st->weight = std::clamp<uint32_t>(shards[i].weight > 0 ? shards[i].weight : 1,
                                      1u, 1000u);
    if (shards_.empty() && st->engine->block_size() > 0) {
      block_size_ = st->engine->block_size();
    }
    total_weight_ += st->weight;
    weight_cdf_.push_back(total_weight_);
    shards_.push_back(std::move(st));
  }
}

StripedChunkBlockEngine::~StripedChunkBlockEngine() { shutdown(); }

size_t StripedChunkBlockEngine::shard_index_for(const TierCacheKey &key) const {
  if (shards_.empty()) return 0;
  const auto ph = key.path_hash128();
  uint64_t h = ph.first ^ (ph.second * 0x9E3779B97F4A7C15ULL) ^
               (key.block_index * 0xBF58476D1CE4E5B9ULL);
  h ^= h >> 33;
  h *= 0xFF51AFD7ED558CCDULL;
  h ^= h >> 33;
  if (total_weight_ == shards_.size() || weight_cdf_.empty()) {
    return static_cast<size_t>(h % shards_.size());
  }
  const uint64_t bucket = h % total_weight_;
  auto it = std::upper_bound(weight_cdf_.begin(), weight_cdf_.end(), bucket);
  size_t idx = static_cast<size_t>(it - weight_cdf_.begin());
  return idx < shards_.size() ? idx : (shards_.size() - 1);
}

std::shared_ptr<ICacheEngine> StripedChunkBlockEngine::shard_engine(
    size_t shard_idx) const {
  if (shard_idx >= shards_.size()) return nullptr;
  return shards_[shard_idx]->engine;
}

void StripedChunkBlockEngine::set_scope_quota(std::string_view scope,
                                              uint64_t max_bytes) {
  if (shards_.empty()) return;
  const uint64_t tw = total_weight_ > 0 ? total_weight_ : shards_.size();
  for (auto &s : shards_) {
    auto cb = std::dynamic_pointer_cast<ChunkBlockCacheEngine>(s->engine);
    if (!cb) continue;
    if (max_bytes == 0) {
      cb->set_scope_quota(scope, 0);
    } else {
      uint64_t share = (max_bytes / tw) * s->weight;
      if (share < cb->block_size()) share = cb->block_size();
      cb->set_scope_quota(scope, share);
    }
  }
}

uint64_t StripedChunkBlockEngine::scope_used_bytes(
    std::string_view scope) const {
  uint64_t total = 0;
  for (const auto &s : shards_) {
    auto cb = std::dynamic_pointer_cast<ChunkBlockCacheEngine>(s->engine);
    if (cb) total += cb->scope_used_bytes(scope);
  }
  return total;
}

bool StripedChunkBlockEngine::shard_available(ShardState &s) const {
  if (!s.engine || !s.engine->is_healthy()) return false;
  const uint64_t until = s.isolate_until_us.load(std::memory_order_acquire);
  if (until == 0) return true;
  if (steady_now_us() >= until) {
    s.isolate_until_us.store(0, std::memory_order_release);
    s.consec_errors.store(0, std::memory_order_release);
    return true;
  }
  return false;
}

bool StripedChunkBlockEngine::is_shard_isolated(size_t shard_idx) const {
  if (shard_idx >= shards_.size()) return true;
  const uint64_t until =
      shards_[shard_idx]->isolate_until_us.load(std::memory_order_acquire);
  return until != 0 && steady_now_us() < until;
}

void StripedChunkBlockEngine::record_shard_outcome(ShardState &s, bool ok) {
  if (ok) {
    s.consec_errors.store(0, std::memory_order_relaxed);
    return;
  }
  s.shard_errors.fetch_add(1, std::memory_order_relaxed);
  const uint32_t ce = s.consec_errors.fetch_add(1, std::memory_order_acq_rel) + 1;
  if (opts_.error_isolate_threshold > 0 && ce >= opts_.error_isolate_threshold) {
    const uint64_t cool_us =
        (opts_.isolate_cooldown_sec > 0 ? opts_.isolate_cooldown_sec : 15ULL) *
        1000000ULL;
    s.isolate_until_us.store(steady_now_us() + cool_us,
                             std::memory_order_release);
    LOG_WARN(
        "StripedChunkBlockEngine isolated degraded shard ` for `s after ` "
        "consecutive errors",
        s.label, opts_.isolate_cooldown_sec, ce);
  }
}

int StripedChunkBlockEngine::init() {
  if (initialized_.load(std::memory_order_acquire)) return 0;
  if (shards_.empty()) return -EINVAL;

  size_t ok_cnt = 0;
  int last_err = 0;
  for (auto &s : shards_) {
    int rc = s->engine->is_healthy() ? 0 : s->engine->init();
    if (rc == 0) {
      ++ok_cnt;
      if (s->engine->block_size() > 0) block_size_ = s->engine->block_size();
    } else {
      last_err = rc;
      LOG_WARN("StripedChunkBlockEngine shard ` failed init (rc=`)", s->label,
               rc);
    }
  }
  if (ok_cnt == 0) return last_err != 0 ? last_err : -EIO;
  initialized_.store(true, std::memory_order_release);
  return 0;
}

void StripedChunkBlockEngine::shutdown() {
  if (!initialized_.exchange(false, std::memory_order_acq_rel)) return;
  for (auto &s : shards_) {
    if (s->engine) s->engine->shutdown();
  }
}

size_t StripedChunkBlockEngine::healthy_shard_count() const {
  size_t n = 0;
  for (const auto &s : shards_) {
    if (shard_available(*s)) ++n;
  }
  return n;
}

bool StripedChunkBlockEngine::is_healthy() const {
  return initialized_.load(std::memory_order_acquire) &&
         healthy_shard_count() > 0;
}

ssize_t StripedChunkBlockEngine::read_block(const TierCacheKey &key,
                                            uint64_t off_in_blk, void *dst,
                                            size_t len, TierReadContext *ctx) {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty()) {
    return -ENOENT;
  }
  auto &s = *shards_[shard_index_for(key)];
  if (!shard_available(s)) {
    s.isolated_skips.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }
  ssize_t n = s.engine->read_block(key, off_in_blk, dst, len, ctx);
  if (n >= 0 || n == -ENOENT) {
    record_shard_outcome(s, true);
  } else {
    record_shard_outcome(s, false);
    return -ENOENT;  // Fail open to lower tiers on isolated disk I/O error.
  }
  return n;
}

size_t StripedChunkBlockEngine::read_blocks_batch(
    std::vector<BlockReadItem> &items) {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty() ||
      items.empty()) {
    return 0;
  }
  const size_t nshards = shards_.size();
  std::vector<std::vector<size_t>> shard_orig_idx(nshards);
  std::vector<std::vector<BlockReadItem>> shard_reqs(nshards);

  for (size_t i = 0; i < items.size(); ++i) {
    items[i].result = -ENOENT;
    const size_t si = shard_index_for(items[i].key);
    auto &s = *shards_[si];
    if (!shard_available(s)) {
      s.isolated_skips.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    shard_orig_idx[si].push_back(i);
    shard_reqs[si].push_back(items[i]);
  }

  std::vector<size_t> active_shards;
  for (size_t si = 0; si < nshards; ++si) {
    if (!shard_reqs[si].empty()) active_shards.push_back(si);
  }
  if (active_shards.empty()) return 0;

  auto run_shard = [&](size_t si) {
    auto &s = *shards_[si];
    auto &sub = shard_reqs[si];
    (void)s.engine->read_blocks_batch(sub);
    bool had_io_err = false;
    for (size_t k = 0; k < sub.size(); ++k) {
      ssize_t r = sub[k].result;
      if (r < 0 && r != -ENOENT) {
        had_io_err = true;
        r = -ENOENT;  // Fail open cleanly.
      }
      items[shard_orig_idx[si][k]].result = r;
    }
    record_shard_outcome(s, !had_io_err);
  };

  if (opts_.parallel_multi_shard_batch && active_shards.size() >= 2) {
    std::vector<std::thread> workers;
    workers.reserve(active_shards.size());
    for (size_t si : active_shards) {
      workers.emplace_back([&, si]() { run_shard(si); });
    }
    for (auto &w : workers) w.join();
  } else {
    for (size_t si : active_shards) run_shard(si);
  }

  size_t total_hits = 0;
  for (const auto &it : items) {
    if (it.result >= 0) ++total_hits;
  }
  return total_hits;
}

int StripedChunkBlockEngine::put_block(const TierCacheKey &key,
                                       const void *data, size_t len,
                                       const TierReadContext *ctx) {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty()) {
    return -EINVAL;
  }
  auto &s = *shards_[shard_index_for(key)];
  if (!shard_available(s)) {
    s.isolated_skips.fetch_add(1, std::memory_order_relaxed);
    return 0;  // Non-fatal skip on degraded shard.
  }
  int rc = s.engine->put_block(key, data, len, ctx);
  record_shard_outcome(s, rc == 0 || rc == -ENOSPC);
  return rc;
}

int StripedChunkBlockEngine::put_blocks_batch(
    const std::vector<BlockWriteItem> &items) {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty() ||
      items.empty()) {
    return 0;
  }
  const size_t nshards = shards_.size();
  std::vector<std::vector<BlockWriteItem>> shard_items(nshards);
  for (const auto &it : items) {
    const size_t si = shard_index_for(it.key);
    auto &s = *shards_[si];
    if (!shard_available(s)) {
      s.isolated_skips.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    shard_items[si].push_back(it);
  }

  std::vector<size_t> active_shards;
  for (size_t si = 0; si < nshards; ++si) {
    if (!shard_items[si].empty()) active_shards.push_back(si);
  }
  if (active_shards.empty()) return 0;

  std::atomic<int> last_err{0};
  auto run_shard = [&](size_t si) {
    auto &s = *shards_[si];
    int rc = s.engine->put_blocks_batch(shard_items[si]);
    record_shard_outcome(s, rc == 0 || rc == -ENOSPC);
    if (rc != 0) last_err.store(rc, std::memory_order_relaxed);
  };

  if (opts_.parallel_multi_shard_batch && active_shards.size() >= 2) {
    std::vector<std::thread> workers;
    workers.reserve(active_shards.size());
    for (size_t si : active_shards) {
      workers.emplace_back([&, si]() { run_shard(si); });
    }
    for (auto &w : workers) w.join();
  } else {
    for (size_t si : active_shards) run_shard(si);
  }
  return last_err.load(std::memory_order_relaxed);
}

bool StripedChunkBlockEngine::contains_block(const TierCacheKey &key) const {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty()) {
    return false;
  }
  auto &s = *shards_[shard_index_for(key)];
  if (!shard_available(s)) return false;
  return s.engine->contains_block(key);
}

void StripedChunkBlockEngine::invalidate_file(std::string_view scope,
                                              std::string_view path,
                                              std::string_view version) {
  for (auto &s : shards_) {
    if (s->engine && s->engine->is_healthy()) {
      s->engine->invalidate_file(scope, path, version);
    }
  }
}

void StripedChunkBlockEngine::clear() {
  for (auto &s : shards_) {
    if (s->engine && s->engine->is_healthy()) s->engine->clear();
  }
}

bool StripedChunkBlockEngine::lookup_cached_block_crc(const TierCacheKey &key,
                                                      uint32_t *crc_out,
                                                      uint32_t *len_out) {
  if (!initialized_.load(std::memory_order_acquire) || shards_.empty()) {
    return false;
  }
  auto &s = *shards_[shard_index_for(key)];
  if (!shard_available(s)) return false;
  return s.engine->lookup_cached_block_crc(key, crc_out, len_out);
}

DiskWatermarkLevel StripedChunkBlockEngine::watermark_level() const {
  DiskWatermarkLevel worst = DiskWatermarkLevel::kL0Normal;
  for (const auto &s : shards_) {
    if (!s->engine || !s->engine->is_healthy()) continue;
    auto w = s->engine->watermark_level();
    if (static_cast<uint8_t>(w) > static_cast<uint8_t>(worst)) worst = w;
  }
  return worst;
}

size_t StripedChunkBlockEngine::reclaim_bytes(uint64_t target_bytes) {
  if (shards_.empty() || target_bytes == 0) return 0;
  const uint64_t per_shard =
      (target_bytes + shards_.size() - 1) / shards_.size();
  size_t total = 0;
  for (auto &s : shards_) {
    if (shard_available(*s)) total += s->engine->reclaim_bytes(per_shard);
  }
  return total;
}

size_t StripedChunkBlockEngine::run_scrub(size_t max_slots) {
  if (shards_.empty() || max_slots == 0) return 0;
  const size_t per_shard = std::max<size_t>(
      1, (max_slots + shards_.size() - 1) / shards_.size());
  size_t corrupt = 0;
  for (auto &s : shards_) {
    if (shard_available(*s)) corrupt += s->engine->run_scrub(per_shard);
  }
  return corrupt;
}

int StripedChunkBlockEngine::flush_meta() {
  int last_err = 0;
  for (auto &s : shards_) {
    if (s->engine && s->engine->is_healthy()) {
      int rc = s->engine->flush_meta();
      if (rc != 0) last_err = rc;
    }
  }
  return last_err;
}

CacheEngineStats StripedChunkBlockEngine::engine_stats() const {
  CacheEngineStats agg;
  for (const auto &s : shards_) {
    if (!s->engine) continue;
    const auto st = s->engine->engine_stats();
    agg.capacity_bytes += st.capacity_bytes;
    agg.used_bytes += st.used_bytes;
    agg.item_count += st.item_count;
    agg.hits += st.hits;
    agg.misses += st.misses;
    agg.puts += st.puts;
    agg.batch_reads += st.batch_reads;
    agg.batch_puts += st.batch_puts;
    agg.evictions += st.evictions;
    agg.discards += st.discards;
    agg.errors += st.errors;
    agg.crc_errors += st.crc_errors;
    agg.admission_rejected += st.admission_rejected;
    agg.scrub_checked += st.scrub_checked;
    agg.scrub_corrupt += st.scrub_corrupt;
    agg.bytes_read += st.bytes_read;
    agg.bytes_written += st.bytes_written;
    if (static_cast<uint8_t>(st.watermark) >
        static_cast<uint8_t>(agg.watermark)) {
      agg.watermark = st.watermark;
    }
  }
  return agg;
}

std::string StripedChunkBlockEngine::stats_json() const {
  const auto agg = engine_stats();
  std::ostringstream os;
  os << "{\"engine\":\"striped_chunk_block\""
     << ",\"shard_count\":" << shards_.size()
     << ",\"healthy_shards\":" << healthy_shard_count()
     << ",\"capacity_bytes\":" << agg.capacity_bytes
     << ",\"used_bytes\":" << agg.used_bytes
     << ",\"items\":" << agg.item_count
     << ",\"hits\":" << agg.hits
     << ",\"misses\":" << agg.misses
     << ",\"puts\":" << agg.puts
     << ",\"batch_reads\":" << agg.batch_reads
     << ",\"batch_puts\":" << agg.batch_puts
     << ",\"evictions\":" << agg.evictions
     << ",\"discards\":" << agg.discards
     << ",\"crc_errors\":" << agg.crc_errors
     << ",\"scrub_checked\":" << agg.scrub_checked
     << ",\"scrub_corrupt\":" << agg.scrub_corrupt
     << ",\"shards\":[";
  for (size_t i = 0; i < shards_.size(); ++i) {
    if (i > 0) os << ",";
    const auto &s = *shards_[i];
    os << "{\"label\":\"" << s.label << "\""
       << ",\"isolated\":" << (is_shard_isolated(i) ? "true" : "false")
       << ",\"isolated_skips\":"
       << s.isolated_skips.load(std::memory_order_relaxed)
       << ",\"stats\":" << (s.engine ? s.engine->stats_json() : "{}") << "}";
  }
  os << "]}";
  return os.str();
}

void StripedChunkBlockEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  const auto agg = engine_stats();
  std::ostringstream os;
  os << prefix << "_ssd_engine_shards_total " << shards_.size() << "\n"
     << prefix << "_ssd_engine_shards_healthy " << healthy_shard_count() << "\n"
     << prefix
     << "_ssd_engine_capacity_bytes{engine=\"striped_chunk_block\"} "
     << agg.capacity_bytes << "\n"
     << prefix << "_ssd_engine_used_bytes{engine=\"striped_chunk_block\"} "
     << agg.used_bytes << "\n"
     << prefix << "_ssd_engine_items{engine=\"striped_chunk_block\"} "
     << agg.item_count << "\n"
     << prefix
     << "_ssd_engine_batch_reads_total{engine=\"striped_chunk_block\"} "
     << agg.batch_reads << "\n"
     << prefix
     << "_ssd_engine_batch_puts_total{engine=\"striped_chunk_block\"} "
     << agg.batch_puts << "\n";
  for (size_t i = 0; i < shards_.size(); ++i) {
    os << prefix << "_ssd_engine_shard_isolated{shard=\"" << i << "\"} "
       << (is_shard_isolated(i) ? 1 : 0) << "\n"
       << prefix << "_ssd_engine_shard_isolated_skips_total{shard=\"" << i
       << "\"} " << shards_[i]->isolated_skips.load(std::memory_order_relaxed)
       << "\n";
  }
  out.append(os.str());
}

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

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

#include "tiered_cache_pipeline.h"

#include <errno.h>

#include <algorithm>
#include <cstring>
#include <sstream>

#include "chain_builder.h"
#include "common/coverage_observation.h"
#include "common/fault_injector.h"
#include "common/utils.h"
#include "local_fs_tier.h"
#include "local_ssd_tier.h"
#include "p2p_agent_tier.h"
#include "p2p_root_fs.h"
#include "shm_file_cache.h"

namespace OssFileSystem {
namespace tiered_cache {

OSSFS2_DEFINE_FAULT(tiered_cache_promote_fail, "tiered_cache",
                    "Skip upper-tier promotion on cache hit for fault tests",
                    false);
OSSFS2_DEFINE_COVERAGE_POINT(tiered_cache_local_hit, "tiered_cache", "read",
                             "Local L1/L2 cache hit path");
OSSFS2_DEFINE_COVERAGE_POINT(tiered_cache_remote_fetch, "tiered_cache", "read",
                             "Lower tier P2P/Root/Remote fetch path");
OSSFS2_DEFINE_COVERAGE_POINT(tiered_cache_deadline_expired, "tiered_cache",
                             "deadline",
                             "Monotonic deadline expired before remote fetch");

TieredCachePipeline::TieredCachePipeline(Options opts) : opts_(opts) {
  if (opts_.block_size < 4096) opts_.block_size = 4096;
  if (opts_.parallel_fetch_concurrency == 0) opts_.parallel_fetch_concurrency = 1;
  if (opts_.enable_cross_req_coalesce) {
    AdjacentReadCoalescer::Config ccfg;
    ccfg.coalesce_window_us = opts_.coalesce_window_us;
    ccfg.max_coalesce_blocks =
        opts_.coalesce_max_blocks > 0 ? opts_.coalesce_max_blocks : 8;
    read_coalescer_ = std::make_unique<AdjacentReadCoalescer>(ccfg);
  }
}

TieredCachePipeline::~TieredCachePipeline() { stop_prefetch_worker(); }

void TieredCachePipeline::add_tier(std::shared_ptr<ICacheTier> tier) {
  if (tier) tiers_.push_back(std::move(tier));
}

std::shared_ptr<ICacheTier> TieredCachePipeline::find_tier(
    CacheTierKind kind) const {
  for (const auto &t : tiers_) {
    if (!t) continue;
    if (t->kind() == kind) return t;
    // Transparently unwrap composite LocalFsTier when caller asks for
    // kLocalShmMem or kLocalSsdFile (keeps FUSE passthrough & stats intact).
    if (t->kind() == CacheTierKind::kLocalFs &&
        (kind == CacheTierKind::kLocalShmMem ||
         kind == CacheTierKind::kLocalSsdFile)) {
      if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(t)) {
        if (kind == CacheTierKind::kLocalShmMem && lfs->shm_cache()) {
          return lfs->shm_cache();
        }
        if (kind == CacheTierKind::kLocalSsdFile && lfs->ssd_cache()) {
          return lfs->ssd_cache();
        }
      }
    }
  }
  return nullptr;
}

void TieredCachePipeline::wire_l1_to_l2_demotion() {
  if (!opts_.demote_shm_to_ssd_on_evict) return;
  if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(
          find_tier(CacheTierKind::kLocalFs))) {
    lfs->wire_mem_to_ssd_demotion();
    return;
  }
  auto l1 = std::dynamic_pointer_cast<ShmFileCache>(
      find_tier(CacheTierKind::kLocalShmMem));
  auto l2 = std::dynamic_pointer_cast<LocalSsdTier>(
      find_tier(CacheTierKind::kLocalSsdFile));
  if (!l1 || !l2) return;

  std::weak_ptr<LocalSsdTier> weak_l2 = l2;
  const uint64_t bs = opts_.block_size;
  l1->set_evict_demote_callback(
      [weak_l2, bs](const ShmFileCache::EvictedBlock &ev) {
        auto ssd = weak_l2.lock();
        if (!ssd || ev.path.empty() || ev.payload.empty()) return;
        TierCacheKey k;
        k.scope = ev.scope;
        k.path = ev.path;
        k.version = ev.version;
        k.file_size = ev.file_size;
        k.block_size = bs;
        k.block_index = ev.block_index;
        if (!ssd->contains_block(k)) {
          (void)ssd->put_block(k, ev.payload.data(), ev.payload.size());
        }
      });
}

void TieredCachePipeline::apply_runtime_bypass(TierReadContext *ctx) const {
  if (!ctx) return;
  if (rt_bypass_local_mem_.load(std::memory_order_relaxed)) {
    ctx->bypass_local_mem = true;
  }
  if (rt_bypass_local_ssd_.load(std::memory_order_relaxed)) {
    ctx->bypass_local_ssd = true;
  }
  if (rt_bypass_p2p_.load(std::memory_order_relaxed)) {
    ctx->bypass_p2p = true;
  }
  if (rt_bypass_root_.load(std::memory_order_relaxed)) {
    ctx->bypass_root = true;
  }
}

bool TieredCachePipeline::should_skip_tier(const ICacheTier &tier,
                                           const TierReadContext *ctx) const {
  if (!tier.is_healthy()) return true;
  const bool b_mem = rt_bypass_local_mem_.load(std::memory_order_relaxed) ||
                     (ctx && ctx->bypass_local_mem);
  const bool b_ssd = rt_bypass_local_ssd_.load(std::memory_order_relaxed) ||
                     (ctx && ctx->bypass_local_ssd);
  const bool b_p2p = rt_bypass_p2p_.load(std::memory_order_relaxed) ||
                     (ctx && ctx->bypass_p2p);
  const bool b_root = rt_bypass_root_.load(std::memory_order_relaxed) ||
                      (ctx && ctx->bypass_root);
  switch (tier.kind()) {
    case CacheTierKind::kLocalFs:
      return b_mem && b_ssd;
    case CacheTierKind::kLocalShmMem:
      return b_mem;
    case CacheTierKind::kLocalSsdFile:
      return b_ssd;
    case CacheTierKind::kP2pAgent:
      return b_p2p;
    case CacheTierKind::kRootFs:
      return b_root;
    default:
      return false;
  }
}

int TieredCachePipeline::apply_runtime_chain_spec(std::string_view spec,
                                                  std::string *error) {
  ChainSpec parsed;
  int rc = parse_chain_spec(spec, &parsed, error);
  if (rc != 0) return rc;
  if (parsed.is_auto) {
    rt_bypass_local_mem_.store(false, std::memory_order_release);
    rt_bypass_local_ssd_.store(false, std::memory_order_release);
    rt_bypass_p2p_.store(false, std::memory_order_release);
    rt_bypass_root_.store(false, std::memory_order_release);
    return 0;
  }
  auto has_stage = [&](ChainStageKind k) {
    return std::find(parsed.stages.begin(), parsed.stages.end(), k) !=
           parsed.stages.end();
  };
  const bool want_local = has_stage(ChainStageKind::kLocalFs);
  const bool want_mem =
      want_local &&
      (!parsed.has_local_media_override || parsed.local_mem_override);
  const bool want_ssd =
      want_local &&
      (!parsed.has_local_media_override || parsed.local_ssd_override);
  const bool want_p2p = has_stage(ChainStageKind::kP2pFs);
  const bool want_root = has_stage(ChainStageKind::kRootFs);

  rt_bypass_local_mem_.store(!want_mem, std::memory_order_release);
  rt_bypass_local_ssd_.store(!want_ssd, std::memory_order_release);
  rt_bypass_p2p_.store(!want_p2p, std::memory_order_release);
  rt_bypass_root_.store(!want_root, std::memory_order_release);
  return 0;
}

int TieredCachePipeline::update_p2p_roots(
    const std::vector<std::string> &roots) {
  int updated = 0;
  for (auto &t : tiers_) {
    if (!t) continue;
    if (auto agent = std::dynamic_pointer_cast<P2pAgentTier>(t)) {
      agent->root_selector().set_roots(roots);
      agent->connection_tracer().clear();
      agent->blacklist().clear();
      ++updated;
    } else if (auto rc = std::dynamic_pointer_cast<RootFsClientTier>(t)) {
      rc->root_selector().set_roots(roots);
      ++updated;
    }
  }
  return updated > 0 ? 0 : -ENOENT;
}

void TieredCachePipeline::promote_to_upper_tiers(size_t hit_idx,
                                                 const TierCacheKey &key,
                                                 const void *data, size_t len,
                                                 const TierReadContext *ctx) {
  if (!opts_.promote_on_hit || (ctx && !ctx->populate_on_miss)) return;
  if (!data || len == 0) return;
  if (OSSFS2_FAULT_HIT(tiered_cache_promote_fail)) return;

  // Populate upper writable tiers from closest-to-hit upward (e.g., L2 SSD
  // then L1 SHM), ignoring transient ENOSPC/ENOMEM cleanly.
  TierReadContext eff_ctx = ctx ? *ctx : TierReadContext{};
  apply_runtime_bypass(&eff_ctx);
  const size_t limit = std::min(hit_idx, tiers_.size());
  for (size_t i = limit; i > 0; --i) {
    auto &tier = tiers_[i - 1];
    if (!tier || !tier->is_writable_cache() ||
        should_skip_tier(*tier, &eff_ctx)) {
      continue;
    }
    if (tier->kind() == CacheTierKind::kLocalSsdFile &&
        eff_ctx.sse_c_no_disk_persist) {
      continue;
    }
    (void)tier->put_block(key, data, len, &eff_ctx);
  }
}

ssize_t TieredCachePipeline::fetch_block_lower_tiers(
    size_t start_idx, const TierCacheKey &key, uint64_t full_blk_len,
    std::string *block_out, TierReadContext *ctx,
    ICacheTier *origin_override) {
  block_out->resize(static_cast<size_t>(full_blk_len));

  int last_err = -ENOENT;
  bool tried_override = false;

  for (size_t i = start_idx; i < tiers_.size(); ++i) {
    auto &tier = tiers_[i];
    if (!tier) continue;
    // If caller supplied a live per-request origin_override, prefer it over a
    // placeholder static kRemoteOrigin tier.
    if (tier->kind() == CacheTierKind::kRemoteOrigin &&
        origin_override != nullptr) {
      tried_override = true;
      TierReadContext local_ctx = ctx ? *ctx : TierReadContext{};
      ssize_t n = origin_override->read_block(key, 0, block_out->data(),
                                              block_out->size(), &local_ctx);
      if (n >= 0) {
        block_out->resize(static_cast<size_t>(n));
        if (ctx) {
          ctx->hit_tier = local_ctx.hit_tier != CacheTierKind::kUnknown
                              ? local_ctx.hit_tier
                              : origin_override->kind();
          if (!local_ctx.resolved_version.empty()) {
            ctx->resolved_version = local_ctx.resolved_version;
          }
          ctx->redirect_hops += local_ctx.redirect_hops;
        }
        promote_to_upper_tiers(i, key, block_out->data(), block_out->size(),
                               ctx);
        return n;
      }
      if (n == -ESTALE) {
        invalidate_file(key.scope, key.path, key.version);
        return -ESTALE;
      }
      last_err = static_cast<int>(n);
      continue;
    }

    if (should_skip_tier(*tier, ctx)) continue;

    TierReadContext local_ctx = ctx ? *ctx : TierReadContext{};
    ssize_t n = tier->read_block(key, 0, block_out->data(), block_out->size(),
                                 &local_ctx);
    if (n >= 0) {
      block_out->resize(static_cast<size_t>(n));
      if (ctx) {
        ctx->hit_tier = (local_ctx.hit_tier != CacheTierKind::kUnknown)
                            ? local_ctx.hit_tier
                            : tier->kind();
        if (!local_ctx.resolved_version.empty()) {
          ctx->resolved_version = local_ctx.resolved_version;
        }
        ctx->redirect_hops += local_ctx.redirect_hops;
      }
      promote_to_upper_tiers(i, key, block_out->data(), block_out->size(), ctx);
      return n;
    }
    if (n == -ESTALE) {
      invalidate_file(key.scope, key.path, key.version);
      return -ESTALE;
    }
    if (n != -ENOENT) {
      last_err = static_cast<int>(n);
    }
  }

  if (origin_override != nullptr && !tried_override) {
    TierReadContext local_ctx = ctx ? *ctx : TierReadContext{};
    ssize_t n = origin_override->read_block(key, 0, block_out->data(),
                                            block_out->size(), &local_ctx);
    if (n >= 0) {
      block_out->resize(static_cast<size_t>(n));
      if (ctx) {
        ctx->hit_tier = (local_ctx.hit_tier != CacheTierKind::kUnknown)
                            ? local_ctx.hit_tier
                            : origin_override->kind();
        if (!local_ctx.resolved_version.empty()) {
          ctx->resolved_version = local_ctx.resolved_version;
        }
      }
      promote_to_upper_tiers(tiers_.size(), key, block_out->data(),
                             block_out->size(), ctx);
      return n;
    }
    if (n == -ESTALE) {
      invalidate_file(key.scope, key.path, key.version);
      return -ESTALE;
    }
    last_err = static_cast<int>(n);
  }

  block_out->clear();
  return last_err;
}

ssize_t TieredCachePipeline::read_block_local_only(
    const TierCacheKey &key, uint64_t offset_in_block, void *dst, size_t len,
    TierReadContext *ctx, size_t *first_remote_idx_out) {
  const uint64_t full_blk_len = key.expected_block_len();
  if (full_blk_len == 0 || offset_in_block >= full_blk_len) return 0;
  const size_t clamped_len =
      std::min<size_t>(len, static_cast<size_t>(full_blk_len - offset_in_block));

  TierReadContext eff_ctx = ctx ? *ctx : TierReadContext{};
  apply_runtime_bypass(&eff_ctx);

  size_t first_remote_idx = 0;
  for (size_t i = 0; i < tiers_.size(); ++i) {
    auto &tier = tiers_[i];
    if (!tier) continue;
    const bool is_local = (tier->kind() == CacheTierKind::kLocalFs ||
                           tier->kind() == CacheTierKind::kLocalShmMem ||
                           tier->kind() == CacheTierKind::kLocalSsdFile);
    if (!is_local) {
      first_remote_idx = i;
      break;
    }
    first_remote_idx = i + 1;
    if (should_skip_tier(*tier, &eff_ctx)) continue;

    bool has_active_upper_writable = false;
    if (tier->kind() == CacheTierKind::kLocalSsdFile && opts_.promote_on_hit &&
        eff_ctx.populate_on_miss) {
      for (size_t j = 0; j < i; ++j) {
        if (tiers_[j] && tiers_[j]->is_writable_cache() &&
            !should_skip_tier(*tiers_[j], &eff_ctx)) {
          has_active_upper_writable = true;
          break;
        }
      }
    }
    const bool want_promote_from_l2 = has_active_upper_writable;
    if (want_promote_from_l2 &&
        (offset_in_block != 0 || clamped_len != full_blk_len)) {
      std::string full_buf(static_cast<size_t>(full_blk_len), '\0');
      TierReadContext lctx = eff_ctx;
      ssize_t n =
          tier->read_block(key, 0, full_buf.data(), full_buf.size(), &lctx);
      if (n >= static_cast<ssize_t>(offset_in_block)) {
        size_t avail = std::min<size_t>(
            clamped_len, static_cast<size_t>(n) - offset_in_block);
        std::memcpy(dst, full_buf.data() + offset_in_block, avail);
        promote_to_upper_tiers(i, key, full_buf.data(), static_cast<size_t>(n),
                               &eff_ctx);
        if (ctx) {
          ctx->hit_tier = tier->kind();
          ctx->resolved_version =
              !lctx.resolved_version.empty() ? lctx.resolved_version : key.version;
        }
        total_read_bytes_.fetch_add(avail, std::memory_order_relaxed);
        return static_cast<ssize_t>(avail);
      }
      continue;
    }

    TierReadContext lctx = eff_ctx;
    ssize_t n = tier->read_block(key, offset_in_block, dst, clamped_len, &lctx);
    if (n >= 0) {
      if (want_promote_from_l2 && offset_in_block == 0 &&
          static_cast<uint64_t>(n) == full_blk_len) {
        promote_to_upper_tiers(i, key, dst, static_cast<size_t>(n), &eff_ctx);
      }
      if (ctx) {
        ctx->hit_tier = (lctx.hit_tier != CacheTierKind::kUnknown)
                            ? lctx.hit_tier
                            : tier->kind();
        ctx->resolved_version =
            !lctx.resolved_version.empty() ? lctx.resolved_version : key.version;
      }
      total_read_bytes_.fetch_add(static_cast<uint64_t>(n),
                                  std::memory_order_relaxed);
      return n;
    }
  }
  if (first_remote_idx_out) *first_remote_idx_out = first_remote_idx;
  return -ENOENT;
}

ssize_t TieredCachePipeline::read_block(const TierCacheKey &key,
                                        uint64_t offset_in_block, void *dst,
                                        size_t len, TierReadContext *ctx,
                                        ICacheTier *origin_override) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;
  if (ctx && ctx->is_expired()) {
    deadline_expired_reads_.fetch_add(1, std::memory_order_relaxed);
    OSSFS2_COVERAGE_HIT(
        tiered_cache_deadline_expired,
        (std::vector<CoverageObservationManager::Kv>{{"op", "read_block"}}),
        (std::vector<CoverageObservationManager::Kv>{{"scope", key.scope}}));
    return -ETIMEDOUT;
  }
  const uint64_t full_blk_len = key.expected_block_len();
  if (full_blk_len == 0 || offset_in_block >= full_blk_len) return 0;
  const size_t clamped_len =
      std::min<size_t>(len, static_cast<size_t>(full_blk_len - offset_in_block));

  total_reads_.fetch_add(1, std::memory_order_relaxed);

  // Fast Phase: probe local fast tiers (L1 SHM Mem, then L2 Local SSD/File)
  // directly without acquiring singleflight state.
  size_t first_remote_idx = 0;
  ssize_t local_n = read_block_local_only(key, offset_in_block, dst,
                                          clamped_len, ctx, &first_remote_idx);
  if (local_n >= 0) {
    hotspot_analyzer_.record_access(key.scope, key.path, key.file_key(),
                                    key.block_index,
                                    static_cast<uint64_t>(local_n));
    OSSFS2_COVERAGE_HIT(
        tiered_cache_local_hit,
        (std::vector<CoverageObservationManager::Kv>{
            {"tier", ctx ? cache_tier_kind_name(ctx->hit_tier) : "local"}}),
        (std::vector<CoverageObservationManager::Kv>{{"scope", key.scope}}));
    return local_n;
  }

  // Optional UniStore BlockProxy cross-request adjacent physical read
  // coalescing: when multiple concurrent readers miss on neighboring blocks
  // of the same file, coalesce into one multi-block batch RPC!
  if (read_coalescer_ && origin_override == nullptr) {
    TierReadContext eff_ctx = ctx ? *ctx : TierReadContext{};
    apply_runtime_bypass(&eff_ctx);
    size_t batch_tier_idx = tiers_.size();
    for (size_t ti = first_remote_idx; ti < tiers_.size(); ++ti) {
      auto &t = tiers_[ti];
      if (!t || should_skip_tier(*t, &eff_ctx)) continue;
      if (t->kind() == CacheTierKind::kP2pAgent ||
          t->kind() == CacheTierKind::kRootFs) {
        batch_tier_idx = ti;
        break;
      }
    }
    if (batch_tier_idx < tiers_.size()) {
      std::string coalesced_blk;
      const uint64_t dl = ctx ? ctx->deadline_us : 0;
      auto &btier = tiers_[batch_tier_idx];
      int crc = read_coalescer_->fetch_block(
          key.file_key(), key.block_index, dl,
          [&](uint64_t start_blk, size_t count, uint64_t min_dl,
              std::vector<std::string> *blocks_out) -> ssize_t {
            TierReadContext bctx = eff_ctx;
            if (min_dl > 0) bctx.deadline_us = min_dl;
            ssize_t got = btier->read_blocks_batch(key, start_blk, count,
                                                   blocks_out, &bctx);
            if (got > 0) {
              batch_fetches_.fetch_add(1, std::memory_order_relaxed);
              for (size_t k = 0; k < blocks_out->size() && k < count; ++k) {
                if ((*blocks_out)[k].empty()) continue;
                TierCacheKey bk = key;
                bk.block_index = start_blk + k;
                promote_to_upper_tiers(batch_tier_idx, bk,
                                       (*blocks_out)[k].data(),
                                       (*blocks_out)[k].size(), &bctx);
              }
            }
            return got;
          },
          &coalesced_blk);
      if (crc == 0 && offset_in_block < coalesced_blk.size()) {
        const size_t avail = std::min<size_t>(
            clamped_len, coalesced_blk.size() - offset_in_block);
        std::memcpy(dst, coalesced_blk.data() + offset_in_block, avail);
        if (ctx) ctx->hit_tier = btier->kind();
        total_read_bytes_.fetch_add(avail, std::memory_order_relaxed);
        return static_cast<ssize_t>(avail);
      }
      if (crc == -ETIMEDOUT || crc == -ESTALE || crc == -EDEADLK) return crc;
    }
  }

  // Slow Phase: local tiers missed -> singleflight coalesced fetch from
  // Tier 3 (P2P Agent) -> Tier 4 (Root FS) -> Tier 5 (Remote Origin).
  if (!opts_.enable_singleflight) {
    std::string full_buf;
    ssize_t n = fetch_block_lower_tiers(first_remote_idx, key, full_blk_len,
                                        &full_buf, ctx, origin_override);
    if (n < 0) return n;
    if (offset_in_block >= static_cast<uint64_t>(n)) return 0;
    size_t avail = std::min<size_t>(
        clamped_len, static_cast<size_t>(n) - offset_in_block);
    std::memcpy(dst, full_buf.data() + offset_in_block, avail);
    total_read_bytes_.fetch_add(avail, std::memory_order_relaxed);
    return static_cast<ssize_t>(avail);
  }

  const std::string sf_key =
      key.file_key() + "#" + std::to_string(key.block_index);
  std::shared_ptr<FlightState> flight;
  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(sf_mu_);
    auto it = inflight_.find(sf_key);
    if (it != inflight_.end()) {
      flight = it->second;
      singleflight_coalesced_.fetch_add(1, std::memory_order_relaxed);
    } else {
      flight = std::make_shared<FlightState>();
      inflight_.emplace(sf_key, flight);
      is_leader = true;
    }
  }

  if (is_leader) {
    TierReadContext lead_ctx = ctx ? *ctx : TierReadContext{};
    std::string fetched;
    ssize_t res = fetch_block_lower_tiers(first_remote_idx, key, full_blk_len,
                                          &fetched, &lead_ctx, origin_override);
    {
      std::lock_guard<std::mutex> lk(sf_mu_);
      inflight_.erase(sf_key);
    }
    {
      std::lock_guard<std::mutex> flk(flight->mu);
      flight->result = res;
      flight->hit_tier = lead_ctx.hit_tier;
      flight->resolved_version = lead_ctx.resolved_version;
      flight->redirect_hops = lead_ctx.redirect_hops;
      flight->block_data = std::move(fetched);
      flight->done = true;
    }
    flight->cv.notify_all();
  } else {
    std::unique_lock<std::mutex> flk(flight->mu);
    flight->cv.wait(flk, [&]() { return flight->done; });
  }

  if (flight->result < 0) {
    return flight->result;
  }
  if (offset_in_block >= flight->block_data.size()) return 0;
  const size_t avail = std::min<size_t>(
      clamped_len, flight->block_data.size() - offset_in_block);
  std::memcpy(dst, flight->block_data.data() + offset_in_block, avail);
  if (ctx) {
    ctx->hit_tier = flight->hit_tier;
    if (!flight->resolved_version.empty()) {
      ctx->resolved_version = flight->resolved_version;
    }
    ctx->redirect_hops += flight->redirect_hops;
  }
  total_read_bytes_.fetch_add(avail, std::memory_order_relaxed);
  hotspot_analyzer_.record_access(key.scope, key.path, key.file_key(),
                                  key.block_index, avail);
  OSSFS2_COVERAGE_HIT(
      tiered_cache_remote_fetch,
      (std::vector<CoverageObservationManager::Kv>{
          {"tier", cache_tier_kind_name(flight->hit_tier)}}),
      (std::vector<CoverageObservationManager::Kv>{{"scope", key.scope}}));
  return static_cast<ssize_t>(avail);
}

uint32_t TieredCachePipeline::observe_sequential_read(
    const TierCacheKey &last_key) {
  const std::string fkey = last_key.file_key();
  std::lock_guard<std::mutex> lk(seq_mu_);
  if (seq_states_.size() >= 256 && seq_states_.find(fkey) == seq_states_.end()) {
    seq_states_.erase(seq_states_.begin());
  }
  auto &st = seq_states_[fkey];
  if (st.last_blk != UINT64_MAX && last_key.block_index == st.last_blk + 1) {
    st.streak = std::min<uint32_t>(st.streak + 1, 16u);
  } else if (last_key.block_index != st.last_blk) {
    st.streak = 0;
  }
  st.last_blk = last_key.block_index;
  return st.streak;
}

void TieredCachePipeline::maybe_schedule_prefetch(const TierCacheKey &last_key,
                                                  const TierReadContext *ctx,
                                                  bool has_origin_override) {
  if (last_key.block_size == 0 || last_key.file_size == 0) return;
  const uint64_t total_blks =
      (last_key.file_size + last_key.block_size - 1) / last_key.block_size;
  if (last_key.block_index + 1 >= total_blks) return;

  TierReadContext eff_ctx = ctx ? *ctx : TierReadContext{};
  apply_runtime_bypass(&eff_ctx);

  // Prefetch only makes sense when at least one local writable tier can absorb
  // the warmed blocks (skip pure read-only SHM or cacheless chains).
  bool has_writable_local = false;
  size_t batch_tier_idx = tiers_.size();
  for (size_t i = 0; i < tiers_.size(); ++i) {
    const auto &t = tiers_[i];
    if (!t || should_skip_tier(*t, &eff_ctx)) continue;
    if ((t->kind() == CacheTierKind::kLocalFs ||
         t->kind() == CacheTierKind::kLocalShmMem ||
         t->kind() == CacheTierKind::kLocalSsdFile) &&
        t->is_writable_cache()) {
      has_writable_local = true;
    } else if (batch_tier_idx == tiers_.size() &&
               (t->kind() == CacheTierKind::kP2pAgent ||
                t->kind() == CacheTierKind::kRootFs)) {
      batch_tier_idx = i;
    }
  }
  if (!has_writable_local) return;

  auto local_has_block = [&](const TierCacheKey &nk) -> bool {
    for (const auto &t : tiers_) {
      if (!t || should_skip_tier(*t, &eff_ctx)) continue;
      if ((t->kind() == CacheTierKind::kLocalFs ||
           t->kind() == CacheTierKind::kLocalShmMem ||
           t->kind() == CacheTierKind::kLocalSsdFile) &&
          t->contains_block(nk)) {
        return true;
      }
    }
    return false;
  };

  // Path 1: Adaptive Sequential Multi-Block Batch Prefetch (`/p2p/v1/blocks`).
  // Uses ByteDrive SequenceFlowSlot on-demand readahead watermark + fallback
  // sequential streak so random seeks never waste bandwidth while steady
  // sequential streams smoothly scale window size up to 16 blocks!
  if (opts_.adaptive_batch_prefetch && batch_tier_idx < tiers_.size()) {
    const bool hit_local = local_has_block(last_key);
    auto ra_plan = readahead_tracker_.on_read(last_key.file_key(),
                                              last_key.block_index, total_blks,
                                              hit_local);
    const uint32_t streak = observe_sequential_read(last_key);
    if (ra_plan.should_prefetch || streak >= 1) {
      const uint32_t base_win =
          std::clamp<uint32_t>(opts_.adaptive_batch_prefetch_blocks, 2u, 16u);
      const uint32_t want_cnt = ra_plan.should_prefetch
                                    ? std::clamp<uint32_t>(ra_plan.count, 2u, 16u)
                                    : ((streak >= 4)
                                           ? std::min<uint32_t>(base_win * 2u, 8u)
                                           : base_win);
      const uint64_t lookahead_end = std::min<uint64_t>(
          total_blks, last_key.block_index + 1 + static_cast<uint64_t>(want_cnt) * 2);

      bool added = false;
      {
        std::lock_guard<std::mutex> lk(pf_mu_);
        if (!pf_stopping_ && pf_queue_.size() < 32) {
          // Find first missing, unqueued block within the lookahead window.
          uint64_t run_start = lookahead_end;
          for (uint64_t b = last_key.block_index + 1; b < lookahead_end; ++b) {
            TierCacheKey nk = last_key;
            nk.block_index = b;
            std::string qk = nk.file_key() + "#" + std::to_string(b);
            if (pf_queued_keys_.count(qk) > 0 || local_has_block(nk)) continue;
            run_start = b;
            break;
          }
          if (run_start < lookahead_end) {
            uint32_t run_cnt = 0;
            for (uint64_t b = run_start;
                 b < total_blks && run_cnt < want_cnt; ++b) {
              TierCacheKey nk = last_key;
              nk.block_index = b;
              std::string qk = nk.file_key() + "#" + std::to_string(b);
              if (pf_queued_keys_.count(qk) > 0 || local_has_block(nk)) break;
              pf_queued_keys_.insert(std::move(qk));
              ++run_cnt;
            }
            if (run_cnt >= 2) {
              PrefetchTask task;
              task.key = last_key;
              task.key.block_index = run_start;
              task.batch_count = run_cnt;
              task.batch_tier_idx = batch_tier_idx;
              task.is_batch = true;
              task.sse_c_no_disk_persist = eff_ctx.sse_c_no_disk_persist;
              pf_queue_.push_back(std::move(task));
              added = true;
            } else if (run_cnt == 1) {
              // Single tail block: enqueue single-block prefetch.
              PrefetchTask task;
              task.key = last_key;
              task.key.block_index = run_start;
              task.batch_count = 1;
              task.batch_tier_idx = batch_tier_idx;
              task.is_batch = false;
              task.sse_c_no_disk_persist = eff_ctx.sse_c_no_disk_persist;
              pf_queue_.push_back(std::move(task));
              added = true;
            }
          }
          if (added && !pf_started_) {
            pf_started_ = true;
            pf_thread_ =
                std::thread(&TieredCachePipeline::prefetch_worker_loop, this);
          }
        }
      }
      if (added) pf_cv_.notify_one();
      return;
    }
  }

  // Path 2: Explicit fixed-window read-ahead (`prefetch_blocks_ahead > 0`).
  if (opts_.prefetch_blocks_ahead == 0 || has_origin_override) return;

  bool added = false;
  {
    std::lock_guard<std::mutex> lk(pf_mu_);
    if (pf_stopping_) return;
    for (uint32_t i = 1; i <= opts_.prefetch_blocks_ahead; ++i) {
      const uint64_t next_blk = last_key.block_index + i;
      if (next_blk >= total_blks || pf_queue_.size() >= 64) break;
      TierCacheKey nk = last_key;
      nk.block_index = next_blk;
      if (local_has_block(nk)) continue;
      std::string qk = nk.file_key() + "#" + std::to_string(nk.block_index);
      if (pf_queued_keys_.insert(qk).second) {
        PrefetchTask task;
        task.key = std::move(nk);
        task.batch_count = 1;
        task.is_batch = false;
        task.sse_c_no_disk_persist = eff_ctx.sse_c_no_disk_persist;
        pf_queue_.push_back(std::move(task));
        added = true;
      }
    }
    if (added && !pf_started_) {
      pf_started_ = true;
      pf_thread_ = std::thread(&TieredCachePipeline::prefetch_worker_loop, this);
    }
  }
  if (added) pf_cv_.notify_one();
}

void TieredCachePipeline::stop_prefetch_worker() {
  std::thread th;
  {
    std::lock_guard<std::mutex> lk(pf_mu_);
    pf_stopping_ = true;
    pf_queue_.clear();
    pf_queued_keys_.clear();
    if (pf_started_) {
      th = std::move(pf_thread_);
      pf_started_ = false;
    }
  }
  pf_cv_.notify_all();
  if (th.joinable()) th.join();
}

void TieredCachePipeline::prefetch_worker_loop() {
  std::vector<char> scratch;
  while (true) {
    PrefetchTask task;
    {
      std::unique_lock<std::mutex> lk(pf_mu_);
      pf_cv_.wait(lk, [this]() { return pf_stopping_ || !pf_queue_.empty(); });
      if (pf_stopping_) break;
      task = std::move(pf_queue_.front());
      pf_queue_.pop_front();
    }

    if (task.is_batch && task.batch_count >= 2 &&
        task.batch_tier_idx < tiers_.size() && tiers_[task.batch_tier_idx]) {
      TierReadContext pctx;
      pctx.sse_c_no_disk_persist = task.sse_c_no_disk_persist;
      apply_runtime_bypass(&pctx);
      std::vector<std::string> batch_blks;
      ssize_t got = tiers_[task.batch_tier_idx]->read_blocks_batch(
          task.key, task.key.block_index, task.batch_count, &batch_blks, &pctx);
      if (got > 0) {
        batch_fetches_.fetch_add(1, std::memory_order_relaxed);
        for (size_t k = 0; k < batch_blks.size() && k < task.batch_count; ++k) {
          if (batch_blks[k].empty()) continue;
          TierCacheKey bk = task.key;
          bk.block_index = task.key.block_index + k;
          promote_to_upper_tiers(task.batch_tier_idx, bk, batch_blks[k].data(),
                                 batch_blks[k].size(), &pctx);
          prefetch_blocks_.fetch_add(1, std::memory_order_relaxed);
        }
      }
      {
        std::lock_guard<std::mutex> lk(pf_mu_);
        for (uint32_t k = 0; k < task.batch_count; ++k) {
          pf_queued_keys_.erase(task.key.file_key() + "#" +
                                std::to_string(task.key.block_index + k));
        }
      }
      continue;
    }

    const uint64_t blen = task.key.expected_block_len();
    if (blen > 0) {
      if (scratch.size() < blen) scratch.resize(static_cast<size_t>(blen));
      TierReadContext pctx;
      pctx.sse_c_no_disk_persist = task.sse_c_no_disk_persist;
      if (read_block(task.key, 0, scratch.data(), static_cast<size_t>(blen),
                     &pctx, nullptr) > 0) {
        prefetch_blocks_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    {
      std::lock_guard<std::mutex> lk(pf_mu_);
      pf_queued_keys_.erase(task.key.file_key() + "#" +
                            std::to_string(task.key.block_index));
    }
  }
}

ssize_t TieredCachePipeline::read_range(std::string_view scope,
                                        std::string_view path,
                                        std::string_view version,
                                        uint64_t file_size, uint64_t offset,
                                        void *dst, size_t len,
                                        TierReadContext *ctx,
                                        ICacheTier *origin_override) {
  if (!dst) return -EINVAL;
  if (len == 0 || offset >= file_size) return 0;
  if (ctx && ctx->is_expired()) {
    deadline_expired_reads_.fetch_add(1, std::memory_order_relaxed);
    OSSFS2_COVERAGE_HIT(
        tiered_cache_deadline_expired,
        (std::vector<CoverageObservationManager::Kv>{{"op", "read_range"}}),
        (std::vector<CoverageObservationManager::Kv>{
            {"scope", std::string(scope)}}));
    return -ETIMEDOUT;
  }

  const uint64_t bs = opts_.block_size;
  const size_t want =
      std::min<size_t>(len, static_cast<size_t>(file_size - offset));
  auto *out = static_cast<uint8_t *>(dst);

  struct SlicePlan {
    TierCacheKey key;
    uint64_t off_in_blk = 0;
    size_t out_off = 0;
    size_t step = 0;
    ssize_t got = -ENOENT;
    TierReadContext bctx;
  };

  std::vector<SlicePlan> slices;
  {
    size_t rem = want;
    uint64_t cur = offset;
    size_t dst_off = 0;
    while (rem > 0) {
      const uint64_t blk_idx = cur / bs;
      const uint64_t off_in_blk = cur % bs;
      const size_t step =
          std::min<size_t>(rem, static_cast<size_t>(bs - off_in_blk));
      SlicePlan sp;
      sp.key.scope = std::string(scope);
      sp.key.path = std::string(path);
      sp.key.version = std::string(version);
      sp.key.file_size = file_size;
      sp.key.block_size = bs;
      sp.key.block_index = blk_idx;
      sp.off_in_blk = off_in_blk;
      sp.out_off = dst_off;
      sp.step = step;
      sp.bctx = ctx ? *ctx : TierReadContext{};
      slices.push_back(std::move(sp));
      rem -= step;
      cur += step;
      dst_off += step;
    }
  }

  // Multi-block batch + parallel mode:
  //   1. Fast inline local-tier probe across all slices (zero threads on hit!).
  //   2. If >= 2 contiguous slices missed local tiers, attempt a single
  //      multi-block batch RPC (`GET /p2p/v1/blocks`) against the first
  //      eligible P2P/Root tier (safe even with Photon `origin_override`!).
  //   3. For any remaining misses, fetch inline (if origin_override != nullptr
  //      or parallel_fetch_concurrency <= 1) or in parallel across workers.
  std::vector<size_t> miss_indices;
  // Fast local probe: when reading >= 2 blocks and L2 LocalSsdTier uses
  // ChunkBlock / StripedChunkBlock (supporting true batched io_uring/libaio
  // submission), probe L1 SHM first and batch-read all remaining slices from
  // L2 SSD in ONE parallel submit_batch() call!
  TierReadContext local_probe_ctx = ctx ? *ctx : TierReadContext{};
  apply_runtime_bypass(&local_probe_ctx);
  auto batch_ssd = std::dynamic_pointer_cast<LocalSsdTier>(
      find_tier(CacheTierKind::kLocalSsdFile));
  const bool use_ssd_batch =
      slices.size() >= 2 && batch_ssd && batch_ssd->is_healthy() &&
      !local_probe_ctx.bypass_local_ssd && batch_ssd->cache_engine() &&
      batch_ssd->cache_engine()->engine_kind() ==
          engine::DiskCacheEngineKind::kChunkBlock;

  if (use_ssd_batch) {
    auto l1_shm = find_shm_cache();
    const bool try_shm = l1_shm && l1_shm->is_healthy() &&
                         !local_probe_ctx.bypass_local_mem;

    std::vector<size_t> ssd_cand_idx;
    std::vector<engine::BlockReadItem> ssd_reqs;
    ssd_cand_idx.reserve(slices.size());
    ssd_reqs.reserve(slices.size());

    for (size_t i = 0; i < slices.size(); ++i) {
      auto &sp = slices[i];
      if (try_shm) {
        ssize_t mn = l1_shm->read_block(sp.key, sp.off_in_blk, out + sp.out_off,
                                        sp.step, &sp.bctx);
        if (mn >= 0) {
          total_reads_.fetch_add(1, std::memory_order_relaxed);
          total_read_bytes_.fetch_add(static_cast<uint64_t>(mn),
                                      std::memory_order_relaxed);
          sp.got = mn;
          continue;
        }
      }
      engine::BlockReadItem ri;
      ri.key = sp.key;
      ri.off_in_blk = sp.off_in_blk;
      ri.dst = out + sp.out_off;
      ri.len = sp.step;
      ri.ctx = &sp.bctx;
      ssd_cand_idx.push_back(i);
      ssd_reqs.push_back(std::move(ri));
    }

    if (ssd_reqs.size() >= 2) {
      if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(
              find_tier(CacheTierKind::kLocalFs))) {
        lfs->flush_async_ssd();
      }
      (void)batch_ssd->read_blocks_batch(ssd_reqs);
      for (size_t k = 0; k < ssd_reqs.size(); ++k) {
        auto &sp = slices[ssd_cand_idx[k]];
        if (ssd_reqs[k].result >= 0) {
          sp.got = ssd_reqs[k].result;
          sp.bctx.hit_tier = CacheTierKind::kLocalSsdFile;
          total_reads_.fetch_add(1, std::memory_order_relaxed);
          total_read_bytes_.fetch_add(static_cast<uint64_t>(sp.got),
                                      std::memory_order_relaxed);
          if (try_shm && l1_shm->is_writable_cache() && opts_.promote_on_hit &&
              local_probe_ctx.populate_on_miss && sp.off_in_blk == 0 &&
              static_cast<uint64_t>(sp.got) == sp.key.expected_block_len()) {
            (void)l1_shm->put_block(sp.key, out + sp.out_off,
                                    static_cast<size_t>(sp.got),
                                    &local_probe_ctx);
          }
        } else {
          miss_indices.push_back(ssd_cand_idx[k]);
        }
      }
    } else if (ssd_reqs.size() == 1) {
      size_t idx = ssd_cand_idx[0];
      auto &sp = slices[idx];
      size_t dummy_idx = 0;
      ssize_t n = read_block_local_only(sp.key, sp.off_in_blk, out + sp.out_off,
                                        sp.step, &sp.bctx, &dummy_idx);
      if (n >= 0) {
        total_reads_.fetch_add(1, std::memory_order_relaxed);
        sp.got = n;
      } else {
        miss_indices.push_back(idx);
      }
    }
  } else {
    for (size_t i = 0; i < slices.size(); ++i) {
      auto &sp = slices[i];
      size_t dummy_idx = 0;
      ssize_t n = read_block_local_only(sp.key, sp.off_in_blk, out + sp.out_off,
                                        sp.step, &sp.bctx, &dummy_idx);
      if (n >= 0) {
        total_reads_.fetch_add(1, std::memory_order_relaxed);
        sp.got = n;
      } else {
        miss_indices.push_back(i);
      }
    }
  }

  // Try contiguous multi-block batch RPC on P2P Agent / Root FS tiers to
  // collapse N network RTTs into 1 framed batch RPC!
  if (miss_indices.size() >= 2) {
    TierReadContext probe_ctx = ctx ? *ctx : TierReadContext{};
    apply_runtime_bypass(&probe_ctx);
    size_t batch_tier_idx = tiers_.size();
    for (size_t ti = 0; ti < tiers_.size(); ++ti) {
      auto &t = tiers_[ti];
      if (!t || should_skip_tier(*t, &probe_ctx)) continue;
      if (t->kind() == CacheTierKind::kP2pAgent ||
          t->kind() == CacheTierKind::kRootFs) {
        batch_tier_idx = ti;
        break;
      }
    }
    if (batch_tier_idx < tiers_.size()) {
      auto &btier = tiers_[batch_tier_idx];
      size_t run_pos = 0;
      while (run_pos < miss_indices.size()) {
        size_t run_end = run_pos + 1;
        while (run_end < miss_indices.size() && (run_end - run_pos) < 16 &&
               slices[miss_indices[run_end]].key.block_index ==
                   slices[miss_indices[run_end - 1]].key.block_index + 1) {
          ++run_end;
        }
        const size_t run_cnt = run_end - run_pos;
        if (run_cnt >= 2) {
          std::vector<std::string> batch_blks;
          TierReadContext bctx = probe_ctx;
          ssize_t got_blks = btier->read_blocks_batch(
              slices[miss_indices[run_pos]].key,
              slices[miss_indices[run_pos]].key.block_index, run_cnt,
              &batch_blks, &bctx);
          if (got_blks > 0 && batch_blks.size() >= run_cnt) {
            batch_fetches_.fetch_add(1, std::memory_order_relaxed);
            for (size_t k = 0; k < run_cnt; ++k) {
              if (batch_blks[k].empty()) continue;
              auto &sp = slices[miss_indices[run_pos + k]];
              const auto &blk_data = batch_blks[k];
              promote_to_upper_tiers(batch_tier_idx, sp.key, blk_data.data(),
                                     blk_data.size(), &bctx);
              if (sp.off_in_blk < blk_data.size()) {
                const size_t avail = std::min<size_t>(
                    sp.step, blk_data.size() - sp.off_in_blk);
                std::memcpy(out + sp.out_off, blk_data.data() + sp.off_in_blk,
                            avail);
                sp.got = static_cast<ssize_t>(avail);
                sp.bctx.hit_tier = (bctx.hit_tier != CacheTierKind::kUnknown)
                                       ? bctx.hit_tier
                                       : btier->kind();
                sp.bctx.redirect_hops += bctx.redirect_hops;
                total_reads_.fetch_add(1, std::memory_order_relaxed);
                total_read_bytes_.fetch_add(avail, std::memory_order_relaxed);
              }
            }
          }
        }
        run_pos = run_end;
      }
      // Remove slices already satisfied by batch RPC.
      std::vector<size_t> rem_misses;
      rem_misses.reserve(miss_indices.size());
      for (size_t idx : miss_indices) {
        if (slices[idx].got < 0) rem_misses.push_back(idx);
      }
      miss_indices.swap(rem_misses);
    }
  }

  if (miss_indices.size() == 1 ||
      (miss_indices.size() >= 2 &&
       (opts_.parallel_fetch_concurrency <= 1 || origin_override != nullptr))) {
    for (size_t idx : miss_indices) {
      auto &sp = slices[idx];
      sp.got = read_block(sp.key, sp.off_in_blk, out + sp.out_off, sp.step,
                          &sp.bctx, origin_override);
    }
  } else if (miss_indices.size() >= 2) {
    parallel_fetches_.fetch_add(1, std::memory_order_relaxed);
    const size_t n_workers = std::min<size_t>(
        miss_indices.size(), opts_.parallel_fetch_concurrency);
    std::atomic<size_t> next_job{0};
    std::vector<std::thread> workers;
    workers.reserve(n_workers);
    for (size_t w = 0; w < n_workers; ++w) {
      workers.emplace_back([&]() {
        while (true) {
          size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
          if (j >= miss_indices.size()) break;
          auto &sp = slices[miss_indices[j]];
          sp.got = read_block(sp.key, sp.off_in_blk, out + sp.out_off, sp.step,
                              &sp.bctx, origin_override);
        }
      });
    }
    for (auto &w : workers) w.join();
  }

  size_t total_got = 0;
  CacheTierKind deepest_hit = CacheTierKind::kUnknown;
  for (const auto &sp : slices) {
    if (sp.got < 0) return sp.got;
    if (sp.got == 0) break;
    if (static_cast<uint8_t>(sp.bctx.hit_tier) >
        static_cast<uint8_t>(deepest_hit)) {
      deepest_hit = sp.bctx.hit_tier;
    }
    if (ctx) {
      ctx->redirect_hops += sp.bctx.redirect_hops;
      if (!sp.bctx.resolved_version.empty()) {
        ctx->resolved_version = sp.bctx.resolved_version;
      }
    }
    total_got += static_cast<size_t>(sp.got);
    if (static_cast<size_t>(sp.got) < sp.step) break;
  }
  if (ctx) ctx->hit_tier = deepest_hit;
  if (!slices.empty()) {
    maybe_schedule_prefetch(slices.back().key, ctx,
                            origin_override != nullptr);
  }
  return static_cast<ssize_t>(total_got);
}

ssize_t TieredCachePipeline::read_range_to_iov(
    std::string_view scope, std::string_view path, std::string_view version,
    uint64_t file_size, uint64_t offset, const struct iovec *iov, int iovcnt,
    TierReadContext *ctx, ICacheTier *origin_override) {
  if (!iov || iovcnt <= 0) return 0;
  size_t total = 0;
  uint64_t cur = offset;
  CacheTierKind deepest_hit = CacheTierKind::kUnknown;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len == 0) continue;
    TierReadContext sctx = ctx ? *ctx : TierReadContext{};
    ssize_t n = read_range(scope, path, version, file_size, cur,
                           iov[i].iov_base, iov[i].iov_len, &sctx,
                           origin_override);
    if (n < 0) return n;
    if (static_cast<uint8_t>(sctx.hit_tier) >
        static_cast<uint8_t>(deepest_hit)) {
      deepest_hit = sctx.hit_tier;
    }
    if (ctx) {
      ctx->redirect_hops += sctx.redirect_hops;
      if (!sctx.resolved_version.empty()) {
        ctx->resolved_version = sctx.resolved_version;
      }
    }
    total += static_cast<size_t>(n);
    cur += static_cast<uint64_t>(n);
    if (static_cast<size_t>(n) < iov[i].iov_len) break;
  }
  if (ctx) ctx->hit_tier = deepest_hit;
  return static_cast<ssize_t>(total);
}

int TieredCachePipeline::warm_local_block(const TierCacheKey &key,
                                          const void *data, size_t len,
                                          const TierReadContext *ctx) {
  int first_err = 0;
  for (auto &tier : tiers_) {
    if (!tier || !tier->is_writable_cache()) continue;
    if (tier->kind() != CacheTierKind::kLocalFs &&
        tier->kind() != CacheTierKind::kLocalShmMem &&
        tier->kind() != CacheTierKind::kLocalSsdFile) {
      continue;
    }
    if (tier->kind() == CacheTierKind::kLocalSsdFile && ctx &&
        ctx->sse_c_no_disk_persist) {
      continue;
    }
    int rc = tier->put_block(key, data, len, ctx);
    if (rc != 0 && first_err == 0) first_err = rc;
  }
  return first_err;
}

int TieredCachePipeline::stat_file(std::string_view scope,
                                   std::string_view path, uint64_t *size_out,
                                   std::string *version_out,
                                   TierReadContext *ctx,
                                   ICacheTier *origin_override) {
  for (auto &tier : tiers_) {
    if (!tier || should_skip_tier(*tier, ctx)) continue;
    int rc = tier->stat_file(scope, path, size_out, version_out, ctx);
    if (rc == 0) return 0;
    if (rc != -ENOTSUP && rc != -ENOENT) {
      // Allow fallback down the tier chain on transient P2P/Root errors.
      if (tier->kind() == CacheTierKind::kRemoteOrigin) return rc;
    }
  }
  if (origin_override) {
    return origin_override->stat_file(scope, path, size_out, version_out, ctx);
  }
  return -ENOENT;
}

void TieredCachePipeline::invalidate_file(std::string_view scope,
                                          std::string_view path,
                                          std::string_view version) {
  for (auto &tier : tiers_) {
    if (tier) tier->invalidate_file(scope, path, version);
  }
}

void TieredCachePipeline::clear() {
  for (auto &tier : tiers_) {
    if (tier && tier->is_writable_cache()) tier->clear();
  }
}

std::vector<TierStatsSnapshot> TieredCachePipeline::tier_stats() const {
  std::vector<TierStatsSnapshot> out;
  out.reserve(tiers_.size() + 2);
  for (const auto &tier : tiers_) {
    if (!tier) continue;
    out.push_back(tier->stats());
    // Also expose granular sub-media (l1_shm / l2_ssd) for composite LocalFsTier.
    if (tier->kind() == CacheTierKind::kLocalFs) {
      if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(tier)) {
        for (auto &sub : lfs->sub_tier_stats()) {
          out.push_back(std::move(sub));
        }
      }
    }
  }
  return out;
}

std::shared_ptr<ShmFileCache> TieredCachePipeline::find_shm_cache() const {
  for (const auto &t : tiers_) {
    if (!t) continue;
    if (auto shm = std::dynamic_pointer_cast<ShmFileCache>(t)) {
      return shm;
    }
    if (t->kind() == CacheTierKind::kLocalFs) {
      if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(t)) {
        if (auto shm = lfs->shm_cache()) return shm;
      }
    }
  }
  return nullptr;
}

std::string TieredCachePipeline::handle_admin_command(std::string_view action,
                                                      std::string_view param) {
  auto trim_sv = [](std::string_view sv) {
    while (!sv.empty() &&
           (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\n' ||
            sv.front() == '\r')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() &&
           (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\n' ||
            sv.back() == '\r')) {
      sv.remove_suffix(1);
    }
    if (sv.size() >= 2 &&
        ((sv.front() == '"' && sv.back() == '"') ||
         (sv.front() == '\'' && sv.back() == '\''))) {
      sv.remove_prefix(1);
      sv.remove_suffix(1);
    }
    return std::string(sv);
  };

  std::string_view cmd = action;
  if (cmd.size() > 3 && cmd.substr(0, 3) == "cd-") {
    cmd.remove_prefix(3);
  }

  if (cmd == "tiered-cache") {
    return stats_json();
  }
  if (cmd == "tiered-cache-hotspots") {
    size_t lim = 32;
    std::string arg = trim_sv(param);
    if (!arg.empty()) {
      unsigned long v = std::strtoul(arg.c_str(), nullptr, 10);
      if (v > 0) lim = std::min<size_t>(v, 256);
    }
    return hotspot_analyzer_.format_json(lim);
  }
  if (cmd.rfind("fault-", 0) == 0) {
    return DynamicFaultRegistry::global().handle_admin_command(cmd, param);
  }
  if (cmd.rfind("coverage-", 0) == 0) {
    return CoverageObservationManager::global().handle_admin_command(cmd, param);
  }
  if (cmd == "tiered-cache-chain") {
    std::string spec = trim_sv(param);
    if (spec.empty()) {
      return "{\"ok\":false,\"error\":\"usage: tiered-cache-chain <spec>\"}";
    }
    std::string err;
    if (apply_runtime_chain_spec(spec, &err) != 0) {
      return "{\"ok\":false,\"error\":\"" +
             (err.empty() ? std::string("invalid chain spec") : err) + "\"}";
    }
    return "{\"ok\":true,\"applied_chain\":\"" + spec +
           "\",\"stats\":" + stats_json() + "}";
  }
  if (cmd == "tiered-cache-roots") {
    std::string csv = trim_sv(param);
    auto roots = parse_addr_list(csv);
    if (roots.empty()) {
      return "{\"ok\":false,\"error\":\"usage: tiered-cache-roots <host1:port1,host2:port2>\"}";
    }
    if (update_p2p_roots(roots) != 0) {
      return "{\"ok\":false,\"error\":\"no P2P/Root tier active in pipeline\"}";
    }
    std::string out = "{\"ok\":true,\"roots\":[";
    for (size_t i = 0; i < roots.size(); ++i) {
      if (i > 0) out += ",";
      out += "\"" + roots[i] + "\"";
    }
    out += "]}";
    return out;
  }
  if (cmd == "shm-status") {
    auto shm = find_shm_cache();
    if (!shm) return "{\"enabled\":false}";
    return shm->status_json();
  }
  if (cmd == "shm-allocator") {
    auto shm = find_shm_cache();
    if (!shm) return "{\"enabled\":false}";
    return shm->allocator_json();
  }
  if (cmd == "shm-subsets") {
    auto shm = find_shm_cache();
    if (!shm) return "[]";
    return shm->subsets_json();
  }
  if (cmd == "shm-resize") {
    auto shm = find_shm_cache();
    if (!shm || !shm->initialized()) {
      return "{\"ok\":false,\"error\":\"shm_cache disabled\"}";
    }
    if (shm->read_only()) {
      return "{\"ok\":false,\"error\":\"shm_cache is read-only\"}";
    }
    std::string arg = trim_sv(param);
    auto parsed = parse_bytes_string(arg);
    if (!parsed.has_value() || *parsed == 0) {
      return "{\"ok\":false,\"error\":\"usage: shm-resize <size, e.g. 128MiB or 512MiB>\"}";
    }
    const uint64_t target = *parsed;
    const uint64_t cur = shm->shm_instance()
                             ? shm->shm_instance()->stats().data_capacity_bytes
                             : 0ULL;
    uint64_t reclaimed = 0;
    int rc = 0;
    const char *act = "noop";
    if (target > cur) {
      act = "expand";
      rc = shm->expand_capacity(target);
    } else if (target < cur) {
      act = "shrink";
      rc = shm->shrink_capacity(target, &reclaimed);
    }
    std::ostringstream os;
    os << "{\"ok\":" << (rc == 0 ? "true" : "false")
       << ",\"rc\":" << rc
       << ",\"action\":\"" << act << "\""
       << ",\"previous_bytes\":" << cur
       << ",\"target_bytes\":" << target
       << ",\"reclaimed_bytes\":" << reclaimed
       << ",\"status\":" << shm->status_json() << "}";
    return os.str();
  }
  if (cmd == "shm-rebalance") {
    auto shm = find_shm_cache();
    if (!shm || !shm->initialized()) {
      return "{\"ok\":false,\"error\":\"shm_cache disabled\"}";
    }
    if (shm->read_only()) {
      return "{\"ok\":false,\"error\":\"shm_cache is read-only\"}";
    }
    size_t moved = shm->run_class_rebalance();
    std::ostringstream os;
    os << "{\"ok\":true,\"moved_slabs\":" << moved
       << ",\"status\":" << shm->status_json() << "}";
    return os.str();
  }
  if (cmd == "ssd-status") {
    auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
        find_tier(CacheTierKind::kLocalSsdFile));
    if (!ssd) return "{\"enabled\":false}";
    return ssd->engine_stats_json();
  }
  if (cmd == "ssd-scrub") {
    auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
        find_tier(CacheTierKind::kLocalSsdFile));
    if (!ssd || !ssd->cache_engine()) {
      return "{\"ok\":false,\"error\":\"ssd_cache disabled\"}";
    }
    size_t max_slots = 64;
    std::string arg = trim_sv(param);
    if (!arg.empty()) {
      char *ep = nullptr;
      unsigned long v = std::strtoul(arg.c_str(), &ep, 10);
      if (ep && ep != arg.c_str() && v > 0) max_slots = v;
    }
    size_t corrupt = ssd->cache_engine()->run_scrub(max_slots);
    std::ostringstream os;
    os << "{\"ok\":true,\"corrupt_evicted\":" << corrupt
       << ",\"engine\":" << ssd->engine_stats_json() << "}";
    return os.str();
  }
  if (cmd == "ssd-scope-quota") {
    auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
        find_tier(CacheTierKind::kLocalSsdFile));
    if (!ssd) {
      return "{\"ok\":false,\"error\":\"ssd_cache disabled\"}";
    }
    std::string arg = trim_sv(param);
    size_t sep = arg.find('=');
    if (sep == std::string::npos) sep = arg.find_first_of(" \t");
    if (sep == std::string::npos || sep == 0 || sep + 1 >= arg.size()) {
      return "{\"ok\":false,\"error\":\"usage: ssd-scope-quota <scope> <bytes>\"}";
    }
    std::string sc = trim_sv(std::string_view(arg).substr(0, sep));
    std::string sz_s = trim_sv(std::string_view(arg).substr(sep + 1));
    char *ep = nullptr;
    unsigned long long v = std::strtoull(sz_s.c_str(), &ep, 10);
    if (!ep || ep == sz_s.c_str()) {
      return "{\"ok\":false,\"error\":\"invalid quota size\"}";
    }
    std::string suf(ep);
    for (char &c : suf) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    uint64_t mult = 1;
    if (suf == "k" || suf == "kb" || suf == "kib") mult = 1024ULL;
    else if (suf == "m" || suf == "mb" || suf == "mib") mult = 1024ULL * 1024;
    else if (suf == "g" || suf == "gb" || suf == "gib") mult = 1024ULL * 1024 * 1024;
    else if (suf == "t" || suf == "tb" || suf == "tib")
      mult = 1024ULL * 1024 * 1024 * 1024;
    const uint64_t quota_bytes = static_cast<uint64_t>(v) * mult;
    int rc = ssd->set_scope_quota(sc, quota_bytes);
    if (rc != 0) {
      return "{\"ok\":false,\"error\":\"ssd engine does not support scope quota\",\"errno\":" +
             std::to_string(-rc) + "}";
    }
    std::ostringstream os;
    os << "{\"ok\":true,\"scope\":\"" << sc << "\",\"quota_bytes\":"
       << quota_bytes << ",\"used_bytes\":" << ssd->scope_used_bytes(sc) << "}";
    return os.str();
  }
  if (cmd == "shm-touch") {
    auto shm = find_shm_cache();
    if (!shm) {
      return "{\"ok\":false,\"error\":\"shm_cache disabled\"}";
    }
    std::string arg = trim_sv(param);
    size_t sep = arg.find_first_of(" \t");
    if (sep == std::string::npos || sep == 0 || sep + 1 >= arg.size()) {
      return "{\"ok\":false,\"error\":\"usage: shm-touch <scope> <key>\"}";
    }
    std::string sc = trim_sv(std::string_view(arg).substr(0, sep));
    std::string key = trim_sv(std::string_view(arg).substr(sep + 1));
    bool touched = shm->touch_key(sc, key);
    std::ostringstream os;
    os << "{\"ok\":true,\"touched\":" << (touched ? "true" : "false") << "}";
    return os.str();
  }
  return {};
}

std::string TieredCachePipeline::stats_json() const {
  std::ostringstream os;
  os << "{\"block_size\":" << opts_.block_size
     << ",\"total_reads\":" << total_reads()
     << ",\"total_read_bytes\":" << total_read_bytes()
     << ",\"singleflight_coalesced\":" << singleflight_coalesced()
     << ",\"parallel_fetches\":" << parallel_fetches()
     << ",\"batch_fetches\":" << batch_fetches()
     << ",\"prefetch_blocks\":" << prefetch_blocks()
     << ",\"runtime_bypass\":{\"local_mem\":"
     << (rt_bypass_local_mem_.load(std::memory_order_relaxed) ? "true" : "false")
     << ",\"local_ssd\":"
     << (rt_bypass_local_ssd_.load(std::memory_order_relaxed) ? "true" : "false")
     << ",\"p2p\":"
     << (rt_bypass_p2p_.load(std::memory_order_relaxed) ? "true" : "false")
     << ",\"root\":"
     << (rt_bypass_root_.load(std::memory_order_relaxed) ? "true" : "false")
     << "},\"tiers\":[";
  auto snaps = tier_stats();
  for (size_t i = 0; i < snaps.size(); ++i) {
    const auto &s = snaps[i];
    if (i > 0) os << ",";
    os << "{\"tier\":\"" << cache_tier_kind_name(s.kind) << "\""
       << ",\"name\":\"" << s.name << "\""
       << ",\"healthy\":" << (s.healthy ? "true" : "false")
       << ",\"bypassed\":" << (s.bypassed ? "true" : "false")
       << ",\"capacity_bytes\":" << s.capacity_bytes
       << ",\"used_bytes\":" << s.used_bytes
       << ",\"entries\":" << s.entries
       << ",\"hits\":" << s.hits
       << ",\"misses\":" << s.misses
       << ",\"puts\":" << s.puts
       << ",\"evictions\":" << s.evictions
       << ",\"errors\":" << s.errors
       << ",\"bypass_skips\":" << s.bypass_skips
       << ",\"bytes_read\":" << s.bytes_read
       << ",\"bytes_written\":" << s.bytes_written
       << ",\"crc_errors\":" << s.crc_errors
       << ",\"redirects\":" << s.redirects << "}";
  }
  os << "]";
  if (auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
          find_tier(CacheTierKind::kLocalSsdFile))) {
    os << ",\"ssd_engine\":" << ssd->engine_stats_json();
  }
  os << "}";
  return os.str();
}

void TieredCachePipeline::append_prometheus_metrics(
    std::string &out, std::string_view prefix) const {
  auto emit_scalar = [&](const char *suffix, uint64_t val) {
    out.append(prefix);
    out.push_back('_');
    out.append(suffix);
    out.push_back(' ');
    out.append(std::to_string(val));
    out.push_back('\n');
  };
  emit_scalar("reads_total", total_reads());
  emit_scalar("read_bytes_total", total_read_bytes());
  emit_scalar("singleflight_coalesced_total", singleflight_coalesced());
  emit_scalar("parallel_fetches_total", parallel_fetches());
  emit_scalar("batch_fetches_total", batch_fetches());
  emit_scalar("prefetch_blocks_total", prefetch_blocks());

  for (const auto &s : tier_stats()) {
    const char *lbl = cache_tier_kind_name(s.kind);
    auto emit_tier = [&](const char *metric, uint64_t val) {
      out.append(prefix);
      out.push_back('_');
      out.append(metric);
      out.append("{tier=\"");
      out.append(lbl);
      out.append("\"} ");
      out.append(std::to_string(val));
      out.push_back('\n');
    };
    emit_tier("tier_healthy", s.healthy ? 1 : 0);
    emit_tier("tier_bypassed", s.bypassed ? 1 : 0);
    emit_tier("tier_capacity_bytes", s.capacity_bytes);
    emit_tier("tier_used_bytes", s.used_bytes);
    emit_tier("tier_entries", s.entries);
    emit_tier("tier_hits_total", s.hits);
    emit_tier("tier_misses_total", s.misses);
    emit_tier("tier_puts_total", s.puts);
    emit_tier("tier_evictions_total", s.evictions);
    emit_tier("tier_errors_total", s.errors);
    emit_tier("tier_bypass_skips_total", s.bypass_skips);
    emit_tier("tier_bytes_read_total", s.bytes_read);
    emit_tier("tier_bytes_written_total", s.bytes_written);
    emit_tier("tier_crc_errors_total", s.crc_errors);
    emit_tier("tier_redirects_total", s.redirects);
  }

  // Granular SHM memory pool metrics (when Local Mem SHM is active):
  if (auto shm = find_shm_cache(); shm && shm->shm_instance()) {
    const auto st = shm->shm_instance()->stats();
    emit_scalar("shm_data_capacity_bytes", st.data_capacity_bytes);
    emit_scalar("shm_data_used_bytes", st.data_used_bytes);
    emit_scalar("shm_meta_capacity_bytes", st.meta_capacity_bytes);
    emit_scalar("shm_meta_used_bytes", st.meta_used_bytes);
    emit_scalar("shm_data_segments", st.data_segments);
    emit_scalar("shm_items", st.item_count);
    emit_scalar("shm_rebalances_total", st.rebalances);
    emit_scalar("shm_cgroup_auto_shrinks_total", st.cgroup_auto_shrinks);
    emit_scalar("shm_mlocked_bytes", st.mlocked_bytes);
    emit_scalar("shm_ttl_evictions_total", st.ttl_evictions);
    emit_scalar("shm_quota_evictions_total", st.quota_evictions);
  }

  // Granular P2P Agent metrics (when Tier 3 P2P Agent is active):
  if (auto p2p = std::dynamic_pointer_cast<P2pAgentTier>(
          find_tier(CacheTierKind::kP2pAgent))) {
    emit_scalar("p2p_peer_hits_total", p2p->peer_hits());
    emit_scalar("p2p_root_hits_total", p2p->root_served_hits());
    emit_scalar("p2p_rdma_hits_total", p2p->rdma_hits());
    emit_scalar("p2p_rdma_zerocopy_hits_total", p2p->rdma_zerocopy_hits());
    emit_scalar("p2p_rdma_served_zerocopy_hits_total",
                p2p->rdma_served_zerocopy_hits());
    emit_scalar("p2p_sendfile_hits_total", p2p->sendfile_hits());
    emit_scalar("p2p_served_requests_total", p2p->served_requests());
    emit_scalar("p2p_served_bytes_total", p2p->served_bytes());
    emit_scalar("p2p_heartbeats_sent_total", p2p->heartbeats_sent());
    emit_scalar("p2p_async_invalidations_sent_total",
                p2p->async_invalidations_sent());
    emit_scalar("p2p_loop_detections_total", p2p->loop_detections());
    emit_scalar("p2p_batch_blocks_read_total", p2p->batch_blocks_read());
    emit_scalar("p2p_compressed_bytes_saved_total",
                p2p->compressed_bytes_saved());
    emit_scalar("p2p_pushed_invalidations_received_total",
                p2p->pushed_invalidations_received());
    emit_scalar("p2p_dns_refreshes_total", p2p->dns_refreshes());
    emit_scalar("p2p_auth_rejected_total", p2p->auth_rejected());
    emit_scalar("p2p_rdma_fence_resets_total", p2p->rdma_fence_resets());
    emit_scalar("p2p_budget_expired_reads_total", p2p->budget_expired_reads());
    const auto sh = p2p->subhealth_stats();
    emit_scalar("p2p_subhealth_local_slow_suppressed_total",
                sh.local_slow_suppressed);
    emit_scalar("p2p_subhealth_file_slow_suppressed_total",
                sh.file_slow_suppressed);
    emit_scalar("p2p_subhealth_peer_slow_ejections_total",
                sh.peer_slow_ejections);
    emit_scalar("p2p_subhealth_blackhole_quarantines_total",
                sh.blackhole_quarantines);
  }
  const auto cl = CompressInflightLimiter::global().stats();
  emit_scalar("p2p_compress_bypassed_inflight_total",
              cl.bypassed_thread_inflight + cl.bypassed_global_inflight);
  emit_scalar("p2p_compress_bypassed_silent_total",
              cl.bypassed_silent_breaker);
  emit_scalar("deadline_expired_reads_total", deadline_expired_reads());
  if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(
          find_tier(CacheTierKind::kLocalFs))) {
    emit_scalar("local_ssd_async_writes_queued_total",
                lfs->ssd_async_writes_queued());
    emit_scalar("local_ssd_async_writes_completed_total",
                lfs->ssd_async_writes_completed());
    emit_scalar("local_ssd_async_writes_dropped_total",
                lfs->ssd_async_writes_dropped());
    emit_scalar("local_ssd_admission_skips_total",
                lfs->ssd_admission_skips());
    emit_scalar("local_ssd_backpressure_skips_total",
                lfs->ssd_backpressure_skips());
  }
  if (auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
          find_tier(CacheTierKind::kLocalSsdFile))) {
    ssd->append_prometheus_metrics(out, std::string(prefix));
  }
  if (auto rc = std::dynamic_pointer_cast<RootFsClientTier>(
          find_tier(CacheTierKind::kRootFs))) {
    emit_scalar("root_client_rdma_hits_total", rc->rdma_hits());
    emit_scalar("root_client_rdma_zerocopy_hits_total",
                rc->rdma_zerocopy_hits());
  }
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

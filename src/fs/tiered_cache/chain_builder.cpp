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

#include "chain_builder.h"

#include <errno.h>

#include <algorithm>
#include <cctype>
#include <sstream>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {

namespace {

std::string trim_and_lower(std::string_view sv) {
  size_t b = 0;
  size_t e = sv.size();
  while (b < e && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
  std::string out;
  out.reserve(e - b);
  for (size_t i = b; i < e; ++i) {
    out.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i]))));
  }
  return out;
}

// Splits a chain string on top-level ',' or '->' (ignoring commas inside
// parentheses like "local(mem,ssd)->remote").
std::vector<std::string> split_chain_tokens(std::string_view sv) {
  std::vector<std::string> out;
  std::string cur;
  int paren_depth = 0;
  for (size_t i = 0; i < sv.size(); ++i) {
    char c = sv[i];
    if (c == '(') {
      ++paren_depth;
      cur.push_back(c);
    } else if (c == ')') {
      if (paren_depth > 0) --paren_depth;
      cur.push_back(c);
    } else if (paren_depth == 0 && c == ',') {
      std::string t = trim_and_lower(cur);
      if (!t.empty()) out.push_back(std::move(t));
      cur.clear();
    } else if (paren_depth == 0 && c == '-' && i + 1 < sv.size() &&
               sv[i + 1] == '>') {
      std::string t = trim_and_lower(cur);
      if (!t.empty()) out.push_back(std::move(t));
      cur.clear();
      ++i;  // skip '>'
    } else {
      cur.push_back(c);
    }
  }
  std::string t = trim_and_lower(cur);
  if (!t.empty()) out.push_back(std::move(t));
  return out;
}

}  // namespace

int parse_chain_spec(std::string_view spec, ChainSpec *out,
                     std::string *error) {
  if (!out) return -EINVAL;
  *out = ChainSpec{};

  std::string norm = trim_and_lower(spec);
  if (norm.empty() || norm == "auto") {
    out->is_auto = true;
    return 0;
  }

  out->is_auto = false;
  auto tokens = split_chain_tokens(norm);
  if (tokens.empty()) {
    out->is_auto = true;
    return 0;
  }

  auto push_unique = [&](ChainStageKind k) {
    if (std::find(out->stages.begin(), out->stages.end(), k) ==
        out->stages.end()) {
      out->stages.push_back(k);
    }
  };

  for (const auto &tok : tokens) {
    // Check for inline local(...) modifier, e.g. "local(mem,ssd)", "local(ssd)".
    size_t lp = tok.find('(');
    std::string base = (lp == std::string::npos) ? tok : trim_and_lower(tok.substr(0, lp));
    std::string args;
    if (lp != std::string::npos) {
      size_t rp = tok.rfind(')');
      if (rp == std::string::npos || rp <= lp) {
        if (error) *error = "unclosed parenthesis in chain token: " + tok;
        return -EINVAL;
      }
      args = tok.substr(lp + 1, rp - lp - 1);
    }

    if (base == "local" || base == "local_fs" || base == "localfs") {
      push_unique(ChainStageKind::kLocalFs);
      if (!args.empty()) {
        out->has_local_media_override = true;
        out->local_mem_override = false;
        out->local_ssd_override = false;
        size_t pos = 0;
        while (pos < args.size()) {
          size_t sep = args.find_first_of(",+&|", pos);
          std::string m = trim_and_lower(
              sep == std::string::npos ? args.substr(pos)
                                       : args.substr(pos, sep - pos));
          if (m == "mem" || m == "shm" || m == "ram" || m == "dram") {
            out->local_mem_override = true;
          } else if (m == "ssd" || m == "file" || m == "disk") {
            out->local_ssd_override = true;
          } else if (m == "all" || m == "both") {
            out->local_mem_override = true;
            out->local_ssd_override = true;
          } else if (m == "none" || m == "off") {
            out->local_mem_override = false;
            out->local_ssd_override = false;
          } else if (!m.empty()) {
            if (error) *error = "unknown local medium in chain: " + m;
            return -EINVAL;
          }
          if (sep == std::string::npos) break;
          pos = sep + 1;
        }
      }
    } else if (base == "p2p" || base == "p2p_fs" || base == "p2pfs" ||
               base == "agent" || base == "p2p_agent") {
      push_unique(ChainStageKind::kP2pFs);
    } else if (base == "root" || base == "root_fs" || base == "rootfs") {
      push_unique(ChainStageKind::kRootFs);
    } else if (base == "remote" || base == "remote_fs" || base == "remotefs" ||
               base == "origin") {
      push_unique(ChainStageKind::kRemoteFs);
    } else {
      if (error) *error = "unknown tiered_cache_chain stage: " + tok;
      return -EINVAL;
    }
  }
  return 0;
}

std::string format_chain_description(const TieredCachePipeline &pipeline) {
  std::ostringstream os;
  bool first = true;
  for (const auto &t : pipeline.tiers()) {
    if (!t) continue;
    if (!first) os << "->";
    first = false;
    if (auto lfs = std::dynamic_pointer_cast<LocalFsTier>(t)) {
      os << lfs->mode_description();
    } else {
      switch (t->kind()) {
        case CacheTierKind::kLocalShmMem:
          os << "local(mem)";
          break;
        case CacheTierKind::kLocalSsdFile:
          os << "local(ssd)";
          break;
        case CacheTierKind::kP2pAgent:
          os << "p2p";
          break;
        case CacheTierKind::kRootFs:
          os << "root";
          break;
        case CacheTierKind::kRemoteOrigin:
          os << "remote(" << t->name() << ")";
          break;
        default:
          os << t->name();
          break;
      }
    }
  }
  return os.str();
}

int build_tiered_cache_chain(const ChainBuildOptions &opts, BuiltChain *out,
                             std::string *error) {
  if (!out) return -EINVAL;
  *out = BuiltChain{};

  ChainSpec spec;
  int rc = parse_chain_spec(opts.chain_spec, &spec, error);
  if (rc != 0) return rc;

  bool want_local = false;
  bool want_mem = opts.enable_local_mem || (opts.existing_mem != nullptr);
  bool want_ssd = opts.enable_local_ssd || (opts.existing_ssd != nullptr);
  bool want_p2p = opts.enable_p2p;
  bool want_root = opts.enable_root_fs;
  bool want_remote = opts.allow_remote_fallback;

  std::vector<ChainStageKind> stages;
  if (spec.is_auto) {
    want_local = want_mem || want_ssd;
    if (want_local) stages.push_back(ChainStageKind::kLocalFs);
    if (want_p2p) stages.push_back(ChainStageKind::kP2pFs);
    if (want_root) stages.push_back(ChainStageKind::kRootFs);
    if (want_remote) stages.push_back(ChainStageKind::kRemoteFs);
  } else {
    stages = spec.stages;
    if (spec.has_local_media_override) {
      want_mem = spec.local_mem_override;
      want_ssd = spec.local_ssd_override;
    } else if (std::find(stages.begin(), stages.end(),
                         ChainStageKind::kLocalFs) != stages.end() &&
               !want_mem && !want_ssd) {
      // Explicit "local" without inline override and without mem/ssd flags ->
      // default to enabling mem (and ssd if configured with a directory or device).
      want_mem = true;
      want_ssd = !opts.ssd_opts.dir.empty() ||
                 !opts.ssd_opts.device_path.empty() ||
                 opts.ssd_opts.io_engine ==
                     storage::StorageIoEngineKind::kMemory;
    }
  }

  TieredCachePipeline::Options popts;
  popts.block_size = opts.block_size > 0 ? opts.block_size : 1024ULL * 1024;
  popts.enable_singleflight = opts.enable_singleflight;
  popts.promote_on_hit = opts.promote_on_hit;
  popts.demote_shm_to_ssd_on_evict = opts.demote_mem_to_ssd_on_evict;
  popts.parallel_fetch_concurrency = opts.parallel_fetch_concurrency;
  popts.prefetch_blocks_ahead = opts.prefetch_blocks_ahead;
  popts.adaptive_batch_prefetch = opts.adaptive_batch_prefetch;
  popts.adaptive_batch_prefetch_blocks = opts.adaptive_batch_prefetch_blocks;
  auto pipe = std::make_shared<TieredCachePipeline>(popts);

  for (ChainStageKind st : stages) {
    switch (st) {
      case ChainStageKind::kLocalFs: {
        std::shared_ptr<ShmFileCache> mem;
        if (want_mem) {
          if (opts.existing_mem) {
            mem = opts.existing_mem;
          } else {
            auto mopts = opts.mem_opts;
            if (mopts.block_size == 0) mopts.block_size = popts.block_size;
            auto shm = std::make_shared<ShmFileCache>(std::move(mopts));
            int mrc = shm->init();
            if (mrc == 0) {
              mem = std::move(shm);
            } else {
              LOG_WARN("ChainBuilder: Local FS mem (SHM) init failed (`)",
                       mrc);
            }
          }
        }
        std::shared_ptr<LocalSsdTier> ssd;
        if (want_ssd) {
          if (opts.existing_ssd) {
            ssd = opts.existing_ssd;
          } else if (!opts.ssd_opts.dir.empty() ||
                     !opts.ssd_opts.device_path.empty() ||
                     opts.ssd_opts.io_engine ==
                         storage::StorageIoEngineKind::kMemory) {
            auto dopts = opts.ssd_opts;
            if (dopts.block_size == 0) dopts.block_size = popts.block_size;
            auto s = std::make_shared<LocalSsdTier>(std::move(dopts));
            int src = s->init();
            if (src == 0) {
              ssd = std::move(s);
            } else {
              LOG_WARN("ChainBuilder: Local FS ssd/file init failed at ` (`)",
                       !opts.ssd_opts.device_path.empty()
                           ? opts.ssd_opts.device_path
                           : opts.ssd_opts.dir,
                       src);
            }
          }
        }
        if (mem || ssd) {
          auto lfs = std::make_shared<LocalFsTier>(
              mem, ssd, opts.promote_on_hit, opts.demote_mem_to_ssd_on_evict,
              popts.block_size, opts.async_ssd_writeback,
              opts.ssd_admit_min_hits,
              opts.ssd_backpressure_high_watermark_pct);
          (void)lfs->init();
          pipe->add_tier(lfs);
          out->local_fs = std::move(lfs);
          out->shm_cache = std::move(mem);
          out->ssd_tier = std::move(ssd);
        }
        break;
      }
      case ChainStageKind::kP2pFs: {
        if (!opts.p2p_opts.root_addrs.empty() ||
            !opts.p2p_opts.root_discovery_dns.empty() ||
            !opts.p2p_opts.listen_addr.empty()) {
          auto agent = std::make_shared<P2pAgentTier>(opts.p2p_opts);
          pipe->add_tier(agent);
          out->p2p_agent = std::move(agent);
        }
        break;
      }
      case ChainStageKind::kRootFs: {
        if (!opts.root_opts.root_addrs.empty() ||
            !opts.root_opts.root_discovery_dns.empty()) {
          auto root_cli = std::make_shared<RootFsClientTier>(opts.root_opts);
          pipe->add_tier(root_cli);
          out->root_client = std::move(root_cli);
        }
        break;
      }
      case ChainStageKind::kRemoteFs: {
        if (opts.remote_tier) {
          pipe->add_tier(opts.remote_tier);
          out->remote_tier = opts.remote_tier;
        }
        break;
      }
    }
  }

  pipe->wire_l1_to_l2_demotion();

  if (out->p2p_agent) {
    out->p2p_agent->bind_serving_pipeline(pipe);
    if (opts.start_p2p_server && !opts.p2p_opts.listen_addr.empty()) {
      int prc = out->p2p_agent->start_server();
      if (prc != 0) {
        LOG_WARN("ChainBuilder: P2P Agent listener failed to start on ` (`)",
                 opts.p2p_opts.listen_addr, prc);
      }
    }
  }

  out->chain_description = format_chain_description(*pipe);
  out->pipeline = std::move(pipe);
  return 0;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

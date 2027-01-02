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

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cache_tier.h"
#include "local_fs_tier.h"
#include "p2p_agent_tier.h"
#include "p2p_root_fs.h"
#include "tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {

// Declarative FS cache topology builder supporting arbitrary layer chains:
//   - Full 4-FS chain:
//       "local(mem,ssd)->p2p->root->remote"  (or "local,p2p,root,remote")
//   - Local FS directly over Remote FS (skipping P2P & Root):
//       "local(mem,ssd)->remote" / "local(mem)->remote" / "local(ssd)->remote"
//   - Local FS over Root FS over Remote FS (skipping P2P Agent):
//       "local->root->remote"
//   - Thin client (no Local FS):
//       "p2p->root->remote" / "root->remote"
//   - Pure pass-through:
//       "remote"
//   - Automatic derivation from explicit boolean toggles:
//       "auto" (or empty string)
enum class ChainStageKind : uint8_t {
  kLocalFs = 1,
  kP2pFs = 2,
  kRootFs = 3,
  kRemoteFs = 4,
};

struct ChainSpec {
  bool is_auto = true;
  std::vector<ChainStageKind> stages;
  // Inline media override inside "local(mem,ssd)" / "local(mem)" / "local(ssd)":
  bool has_local_media_override = false;
  bool local_mem_override = false;
  bool local_ssd_override = false;
};

// Parses a declarative chain specification string (comma or "->" separated,
// case-insensitive). Returns 0 on success or -EINVAL with *error set.
int parse_chain_spec(std::string_view spec, ChainSpec *out,
                     std::string *error = nullptr);

// Formats a canonical human-readable chain string (e.g.
// "local(mem,ssd)->p2p->root->remote").
std::string format_chain_description(const TieredCachePipeline &pipeline);

struct ChainBuildOptions {
  // Declarative chain string ("auto", "local,p2p,root,remote",
  // "local(mem,ssd)->remote", "local(ssd)->remote", "local,root,remote", etc.)
  std::string chain_spec = "auto";
  uint64_t block_size = 1024ULL * 1024;
  bool enable_singleflight = true;
  bool promote_on_hit = true;
  bool demote_mem_to_ssd_on_evict = false;
  bool async_ssd_writeback = true;
  uint32_t ssd_admit_min_hits = 1;
  uint32_t ssd_backpressure_high_watermark_pct = 75;
  uint32_t parallel_fetch_concurrency = 4;
  uint32_t prefetch_blocks_ahead = 0;
  bool adaptive_batch_prefetch = true;
  uint32_t adaptive_batch_prefetch_blocks = 4;

  // Local FS toggles & options (used when stage kLocalFs is included or in auto):
  bool enable_local_mem = false;
  ShmFileCache::Options mem_opts;
  bool enable_local_ssd = false;
  LocalSsdTier::Options ssd_opts;
  // Optional pre-existing LocalSsdTier (e.g. wrapping CloudDrive SparseReadCache)
  // or pre-existing ShmFileCache:
  std::shared_ptr<ShmFileCache> existing_mem;
  std::shared_ptr<LocalSsdTier> existing_ssd;

  // P2P FS (Agent) toggles & options:
  bool enable_p2p = false;
  P2pAgentTier::Options p2p_opts;
  bool start_p2p_server = true;

  // Root FS direct client toggles & options:
  bool enable_root_fs = false;
  RootFsClientTier::Options root_opts;

  // Remote FS (Tier 5 origin) — optional if caller passes origin_override per call:
  bool allow_remote_fallback = true;
  std::shared_ptr<ICacheTier> remote_tier;
};

struct BuiltChain {
  std::shared_ptr<TieredCachePipeline> pipeline;
  std::shared_ptr<LocalFsTier> local_fs;
  std::shared_ptr<ShmFileCache> shm_cache;
  std::shared_ptr<LocalSsdTier> ssd_tier;
  std::shared_ptr<P2pAgentTier> p2p_agent;
  std::shared_ptr<RootFsClientTier> root_client;
  std::shared_ptr<ICacheTier> remote_tier;
  std::string chain_description;
};

// Constructs and wires a complete composable TieredCachePipeline according to
// `opts`. Returns 0 on success or negative errno with *error populated.
int build_tiered_cache_chain(const ChainBuildOptions &opts, BuiltChain *out,
                             std::string *error = nullptr);

}  // namespace tiered_cache
}  // namespace OssFileSystem

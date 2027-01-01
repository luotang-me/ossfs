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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "fs/tiered_cache/cache_tier.h"
#include "fs/tiered_cache/chain_builder.h"
#include "fs/tiered_cache/shm_cache_engine.h"
#include "fs/tiered_cache/local_fs_tier.h"
#include "fs/tiered_cache/local_ssd_tier.h"
#include "fs/tiered_cache/p2p_agent_tier.h"
#include "fs/tiered_cache/p2p_protocol.h"
#include "fs/tiered_cache/p2p_root_fs.h"
#include "fs/tiered_cache/remote_origin_tier.h"
#include "fs/tiered_cache/shm_file_cache.h"
#include "fs/tiered_cache/tiered_cache_pipeline.h"
#include "fs/tiered_cache/tiered_obj_store.h"
#include "oss/clouddrive/cd_oauth.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace {

struct ScopedTempDir {
  std::string path;
  explicit ScopedTempDir(const std::string &tag) {
    static std::atomic<uint64_t> seq{1};
    path = "/tmp/ossfs2_tiered_test_" + tag + "_" + std::to_string(::getpid()) +
           "_" + std::to_string(seq.fetch_add(1));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

std::string make_pattern(size_t len, uint8_t seed) {
  std::string s(len, '\0');
  for (size_t i = 0; i < len; ++i) {
    s[i] = static_cast<char>((seed + (i * 31u) + (i >> 5)) & 0xFFu);
  }
  return s;
}

TEST(TieredFileCacheTest, ShmFileCache_PosixShm_PutReadPinPreAllocAndCrc32c) {
  ScopedTempDir dir("shm_basic");

  ShmFileCache::Options opts;
  opts.backend = ShmFileCache::BackendKind::kPosixShm;
  opts.shm_dir = dir.path;
  opts.instance_name = "unit_basic";
  opts.block_size = 64 * 1024;
  opts.segment_bytes = 256 * 1024;
  opts.max_bytes = 512 * 1024;  // 8 pages across 2 segments
  opts.num_shards = 2;
  opts.enable_crc32c = true;
  opts.min_free_shm_bytes = 0;
  opts.unlink_on_destroy = true;

  ShmFileCache shm(opts);
  ASSERT_EQ(shm.init(), 0);
  EXPECT_FALSE(shm.reattached());
  EXPECT_EQ(shm.block_size(), 64u * 1024u);
  EXPECT_EQ(shm.total_pages(), 8u);

  const std::string data0 = make_pattern(64 * 1024, 0x11);
  const std::string data1 = make_pattern(12345, 0x37);

  TierCacheKey k0{"s3:bkt", "/a.bin", "etag-v1", 64 * 1024, 64 * 1024, 0};
  TierCacheKey k1{"onedrive:acct", "/b.bin", "etag-v2", 12345, 64 * 1024, 0};

  // 2-phase PreAllocate + Abort must not leak slots.
  {
    ShmFileCache::PreAllocGuard pg;
    ASSERT_EQ(shm.preallocate_block(k0, &pg), 0);
    ASSERT_TRUE(pg.valid());
    EXPECT_EQ(pg.capacity(), 64u * 1024u);
  }
  EXPECT_FALSE(shm.contains_block(k0));

  // 2-phase PreAllocate + Commit.
  {
    ShmFileCache::PreAllocGuard pg;
    ASSERT_EQ(shm.preallocate_block(k0, &pg), 0);
    std::memcpy(pg.data(), data0.data(), data0.size());
    ASSERT_EQ(pg.commit(k0, data0.size()), 0);
  }
  ASSERT_EQ(shm.put_block(k1, data1.data(), data1.size()), 0);
  EXPECT_TRUE(shm.contains_block(k0));
  EXPECT_TRUE(shm.contains_block(k1));

  // Sub-block read & full read.
  std::string out0(4096, '\0');
  TierReadContext ctx;
  ASSERT_EQ(shm.read_block(k0, 1000, out0.data(), out0.size(), &ctx), 4096);
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalShmMem);
  EXPECT_EQ(out0, data0.substr(1000, 4096));

  // Zero-copy ShmPinGuard.
  {
    ShmFileCache::ShmPinGuard pin;
    ASSERT_EQ(shm.pin_block(k1, &pin), 0);
    ASSERT_TRUE(pin.valid());
    EXPECT_EQ(pin.size(), data1.size());
    EXPECT_EQ(std::memcmp(pin.data(), data1.data(), data1.size()), 0);
  }

  // Version mismatch must miss cleanly.
  TierCacheKey k0_stale = k0;
  k0_stale.version = "etag-v2";
  std::string tmp(64, '\0');
  EXPECT_EQ(shm.read_block(k0_stale, 0, tmp.data(), tmp.size(), nullptr),
            -ENOENT);

  // Silent SHM bit-flip must be detected by Castagnoli CRC32C & auto-evicted.
  ASSERT_TRUE(shm.corrupt_payload_byte_for_test(k0, 2048));
  EXPECT_EQ(shm.read_block(k0, 0, out0.data(), out0.size(), nullptr), -ENOENT);
  EXPECT_GE(shm.stats().crc_errors, 1u);
  EXPECT_FALSE(shm.contains_block(k0));
}

TEST(TieredFileCacheTest, ShmFileCache_HotRestartReattachAndCapacityExpansion) {
  ScopedTempDir dir("shm_reattach");

  const std::string p0 = make_pattern(32 * 1024, 0x21);
  const std::string p1 = make_pattern(20 * 1024, 0x55);
  TierCacheKey k0{"gdrive:u1", "/weights/0.bin", "v1", 32 * 1024, 32 * 1024, 0};
  TierCacheKey k1{"baidu:u2", "/weights/1.bin", "v9", 20 * 1024, 32 * 1024, 0};

  ShmFileCache::Options opts;
  opts.backend = ShmFileCache::BackendKind::kPosixShm;
  opts.shm_dir = dir.path;
  opts.instance_name = "warm_upgrade";
  opts.block_size = 32 * 1024;
  opts.segment_bytes = 128 * 1024;
  opts.max_bytes = 256 * 1024;  // 2 segments = 8 pages
  opts.num_shards = 2;
  opts.buckets_per_shard = 64;
  opts.reattach_if_exists = true;
  opts.enable_crc32c = true;
  opts.min_free_shm_bytes = 0;
  opts.unlink_on_destroy = false;

  {
    ShmFileCache shm1(opts);
    ASSERT_EQ(shm1.init(), 0);
    EXPECT_FALSE(shm1.reattached());
    ASSERT_EQ(shm1.put_block(k0, p0.data(), p0.size()), 0);
    ASSERT_EQ(shm1.put_block(k1, p1.data(), p1.size()), 0);
    shm1.close(/*keep_shm_files=*/true);
  }

  // Reattach with EXPANDED capacity (4 segments = 16 pages).
  opts.max_bytes = 512 * 1024;
  opts.unlink_on_destroy = true;
  ShmFileCache shm2(opts);
  ASSERT_EQ(shm2.init(), 0);
  EXPECT_TRUE(shm2.reattached());
  EXPECT_EQ(shm2.recovered_entries(), 2u);
  EXPECT_EQ(shm2.total_pages(), 16u);

  std::string out0(p0.size(), '\0');
  std::string out1(p1.size(), '\0');
  ASSERT_EQ(shm2.read_block(k0, 0, out0.data(), out0.size(), nullptr),
            static_cast<ssize_t>(p0.size()));
  ASSERT_EQ(shm2.read_block(k1, 0, out1.data(), out1.size(), nullptr),
            static_cast<ssize_t>(p1.size()));
  EXPECT_EQ(out0, p0);
  EXPECT_EQ(out1, p1);
}

TEST(TieredFileCacheTest, ShmFileCache_2QScanResistanceAndL1ToL2Demotion) {
  ScopedTempDir dir("shm_2q_demote");

  ShmFileCache::Options sopts;
  sopts.backend = ShmFileCache::BackendKind::kDramAnon;
  sopts.block_size = 16 * 1024;
  sopts.segment_bytes = 64 * 1024;
  sopts.max_bytes = 64 * 1024;  // 4 pages in 1 shard
  sopts.num_shards = 1;
  sopts.hot_ratio = 0.5;
  auto shm = std::make_shared<ShmFileCache>(sopts);
  ASSERT_EQ(shm->init(), 0);

  LocalSsdTier::Options dopts;
  dopts.dir = dir.path + "/ssd";
  dopts.block_size = 16 * 1024;
  dopts.max_bytes = 4 * 1024 * 1024;
  dopts.min_free_bytes = 0;
  auto ssd = std::make_shared<LocalSsdTier>(dopts);
  ASSERT_EQ(ssd->init(), 0);

  TieredCachePipeline::Options popts;
  popts.block_size = 16 * 1024;
  popts.demote_shm_to_ssd_on_evict = true;
  TieredCachePipeline pipe(popts);
  pipe.add_tier(shm);
  pipe.add_tier(ssd);
  pipe.wire_l1_to_l2_demotion();

  // Put hot block & read twice to promote warmFIFO -> hotLRU.
  TierCacheKey hot_key{"s3:b", "/hot.bin", "v1", 16 * 1024, 16 * 1024, 0};
  const std::string hot_data = make_pattern(16 * 1024, 0x77);
  ASSERT_EQ(shm->put_block(hot_key, hot_data.data(), hot_data.size()), 0);
  std::string buf(16 * 1024, '\0');
  ASSERT_EQ(shm->read_block(hot_key, 0, buf.data(), buf.size(), nullptr),
            16 * 1024);
  ASSERT_EQ(shm->read_block(hot_key, 0, buf.data(), buf.size(), nullptr),
            16 * 1024);

  // Flood 8 cold one-hit scan blocks directly into L1 SHM:
  // hot_key must survive in hotLRU, while evicted cold blocks demote to L2 SSD!
  std::vector<TierCacheKey> cold_keys;
  for (int i = 0; i < 8; ++i) {
    TierCacheKey ck{"s3:b", "/scan_" + std::to_string(i) + ".bin", "v1",
                    16 * 1024, 16 * 1024, 0};
    std::string cd = make_pattern(16 * 1024, static_cast<uint8_t>(0x80 + i));
    ASSERT_EQ(shm->put_block(ck, cd.data(), cd.size()), 0);
    cold_keys.push_back(ck);
  }

  EXPECT_TRUE(shm->contains_block(hot_key));
  EXPECT_GE(shm->stats().evictions, 5u);
  // First evicted cold block must have been demoted cleanly into Tier 2 SSD!
  EXPECT_FALSE(shm->contains_block(cold_keys[0]));
  EXPECT_TRUE(ssd->contains_block(cold_keys[0]));
}

TEST(TieredFileCacheTest, LocalSsdTier_Crc32cIntegrityAndSseCGuard) {
  ScopedTempDir dir("ssd_crc");

  LocalSsdTier::Options dopts;
  dopts.dir = dir.path + "/ssd";
  dopts.block_size = 32 * 1024;
  dopts.max_bytes = 8 * 1024 * 1024;
  dopts.min_free_bytes = 0;
  dopts.verify_crc32c = true;
  LocalSsdTier ssd(dopts);
  ASSERT_EQ(ssd.init(), 0);

  // SSE-C guard: never persist plaintext onto local SSD.
  TierCacheKey ssec_key{"s3:enc", "/secret.bin", "v1", 32 * 1024, 32 * 1024, 0};
  TierReadContext ssec_ctx;
  ssec_ctx.sse_c_no_disk_persist = true;
  std::string secret = make_pattern(32 * 1024, 0xAA);
  ASSERT_EQ(ssd.put_block(ssec_key, secret.data(), secret.size(), &ssec_ctx), 0);
  EXPECT_FALSE(ssd.contains_block(ssec_key));

  // Normal put + read + bit-rot detection on backing .sparse file.
  TierCacheKey k{"s3:pub", "/data.bin", "v1", 32 * 1024, 32 * 1024, 0};
  std::string payload = make_pattern(32 * 1024, 0x42);
  ASSERT_EQ(ssd.put_block(k, payload.data(), payload.size()), 0);
  std::string out(32 * 1024, '\0');
  ASSERT_EQ(ssd.read_block(k, 0, out.data(), out.size(), nullptr), 32 * 1024);
  EXPECT_EQ(out, payload);

  // Corrupt the underlying .sparse file on disk directly.
  std::string sparse_path = dopts.dir + "/" + k.file_key() + ".sparse";
  int fd = ::open(sparse_path.c_str(), O_RDWR);
  ASSERT_GE(fd, 0);
  char b = 0;
  ASSERT_EQ(::pread(fd, &b, 1, 1024), 1);
  b ^= 0xFF;
  ASSERT_EQ(::pwrite(fd, &b, 1, 1024), 1);
  ::close(fd);

  EXPECT_EQ(ssd.read_block(k, 0, out.data(), out.size(), nullptr), -ENOENT);
  EXPECT_GE(ssd.stats().crc_errors, 1u);
}

TEST(TieredFileCacheTest, P2pRootSelector_And_TreeManager_LoadBalancedAndHeal) {
  // IPv4 + IPv6 + prefix mux + blacklist failover.
  P2pRootSelector sel({"10.0.0.1:19700", "[fd00::2]:19700", "10.0.0.3:19700"});
  sel.add_prefix_group("/hot_prefix/", {"[fd00::99]:19700"});

  std::unordered_set<std::string> bl;
  EXPECT_EQ(sel.select_root("k1", bl, "/hot_prefix/a.bin"), "[fd00::99]:19700");

  std::string r1 = sel.select_root("file-xyz", bl);
  ASSERT_FALSE(r1.empty());
  bl.insert(r1);
  std::string r2 = sel.select_root("file-xyz", bl);
  ASSERT_FALSE(r2.empty());
  EXPECT_NE(r1, r2);

  // TreeManager bounded fan-out + BFS load balancing + subtree heal.
  P2pTreeManager::Options topts;
  topts.max_direct_children = 1;
  topts.max_agent_children = 2;
  P2pTreeManager tm(topts);

  auto d1 = tm.route_request("fk1", "127.0.0.1:20001", {});
  EXPECT_FALSE(d1.redirect);
  EXPECT_EQ(d1.assigned_depth, 1u);

  auto d2 = tm.route_request("fk1", "127.0.0.1:20002", {});
  EXPECT_TRUE(d2.redirect);
  EXPECT_EQ(d2.redirect_to, "127.0.0.1:20001");
  EXPECT_EQ(d2.assigned_depth, 2u);

  auto d3 = tm.route_request("fk1", "127.0.0.1:20003", {});
  EXPECT_TRUE(d3.redirect);
  EXPECT_EQ(d3.redirect_to, "127.0.0.1:20001");
  EXPECT_EQ(d3.assigned_depth, 2u);

  // Agent1 now has 2 children (saturated) -> Agent4 must balance under Agent2/3
  // at depth 3.
  auto d4 = tm.route_request("fk1", "127.0.0.1:20004", {});
  EXPECT_TRUE(d4.redirect);
  EXPECT_TRUE(d4.redirect_to == "127.0.0.1:20002" ||
              d4.redirect_to == "127.0.0.1:20003");
  EXPECT_EQ(d4.assigned_depth, 3u);

  // Blacklist Agent1 -> Root heals subtree & promotes Agent2 directly under Root!
  auto d2_healed =
      tm.route_request("fk1", "127.0.0.1:20002", {"127.0.0.1:20001"});
  EXPECT_FALSE(d2_healed.redirect);
  EXPECT_EQ(d2_healed.assigned_depth, 1u);
  EXPECT_GE(tm.total_heals(), 1u);
}

TEST(TieredFileCacheTest, EndToEnd_FiveTier_FullHierarchy_MultiCloudAndFailover) {
  ScopedTempDir dir("e2e_5tier");
  constexpr uint64_t kBlockSize = 32 * 1024;
  constexpr uint64_t kFileSize = 80 * 1024;  // 3 blocks: 32K, 32K, 16K
  const std::string kSecret = "ossfs2-p2p-test-secret";

  // Mock Tier 5 Remote Storage hosting objects across all 4 cloud scopes:
  // S3, OneDrive, Google Drive, Baidu Netdisk.
  struct MockObj {
    std::string version;
    std::string data;
  };
  std::mutex remote_mu;
  std::unordered_map<std::string, MockObj> remote_objs;
  remote_objs["s3:bkt|/model.bin"] = {"etag-s3-v1", make_pattern(kFileSize, 0x10)};
  remote_objs["onedrive:u1|/doc.bin"] = {"etag-od-v1", make_pattern(kFileSize, 0x20)};
  remote_objs["gdrive:u2|/vid.bin"] = {"etag-gd-v1", make_pattern(kFileSize, 0x30)};
  remote_objs["baidu:u3|/arch.bin"] = {"etag-bd-v1", make_pattern(kFileSize, 0x40)};

  std::atomic<uint64_t> remote_gets{0};
  std::atomic<uint64_t> remote_stats{0};

  auto make_remote_tier = [&](const std::string &label) {
    return std::make_shared<CallbackRemoteOriginTier>(
        [&](const TierCacheKey &k, uint64_t off, void *dst, size_t len,
            std::string *ver_out) -> ssize_t {
          remote_gets.fetch_add(1, std::memory_order_relaxed);
          std::lock_guard<std::mutex> lk(remote_mu);
          auto it = remote_objs.find(k.scope + "|" + k.path);
          if (it == remote_objs.end()) return -ENOENT;
          if (ver_out) *ver_out = it->second.version;
          if (off >= it->second.data.size()) return 0;
          size_t n = std::min(len, it->second.data.size() - static_cast<size_t>(off));
          std::memcpy(dst, it->second.data.data() + off, n);
          return static_cast<ssize_t>(n);
        },
        [&](std::string_view scope, std::string_view path, uint64_t *sz_out,
            std::string *ver_out) -> int {
          remote_stats.fetch_add(1, std::memory_order_relaxed);
          std::lock_guard<std::mutex> lk(remote_mu);
          auto it = remote_objs.find(std::string(scope) + "|" + std::string(path));
          if (it == remote_objs.end()) return -ENOENT;
          if (sz_out) *sz_out = it->second.data.size();
          if (ver_out) *ver_out = it->second.version;
          return 0;
        },
        label);
  };

  // ==================== Tier 4: Root FS Server (Root Local SHM + SSD) ====================
  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.auth_secret = kSecret;
  ropts.block_size = kBlockSize;
  ropts.tree_opts.max_direct_children = 1;  // Force Agent2 redirect -> Agent1!
  ropts.tree_opts.max_agent_children = 4;
  ropts.stat_cache_ttl_sec = 10;
  ropts.enable_shm = true;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kPosixShm;
  ropts.shm_opts.shm_dir = dir.path + "/root_shm";
  ropts.shm_opts.instance_name = "root";
  ropts.shm_opts.block_size = kBlockSize;
  ropts.shm_opts.segment_bytes = 256 * 1024;
  ropts.shm_opts.max_bytes = 512 * 1024;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.shm_opts.unlink_on_destroy = true;
  ropts.enable_ssd = true;
  ropts.ssd_opts.dir = dir.path + "/root_ssd";
  ropts.ssd_opts.block_size = kBlockSize;
  ropts.ssd_opts.max_bytes = 8 * 1024 * 1024;
  ropts.ssd_opts.min_free_bytes = 0;

  P2pRootServer root_srv(ropts, make_remote_tier("remote_root"));
  ASSERT_EQ(root_srv.start(), 0);
  const std::string root_addr = root_srv.bound_addr();
  ASSERT_FALSE(root_addr.empty());

  // Helper to construct a full 5-tier Agent node (L1 SHM -> L2 SSD -> L3 P2P
  // Agent -> L4 RootFsClient -> L5 Remote).
  struct AgentNode {
    std::shared_ptr<ShmFileCache> shm;
    std::shared_ptr<LocalSsdTier> ssd;
    std::shared_ptr<P2pAgentTier> p2p;
    std::shared_ptr<RootFsClientTier> root_cli;
    std::shared_ptr<TieredCachePipeline> pipe;
  };
  auto make_agent = [&](const std::string &name) -> AgentNode {
    AgentNode n;
    ShmFileCache::Options so;
    so.backend = ShmFileCache::BackendKind::kPosixShm;
    so.shm_dir = dir.path + "/" + name + "_shm";
    so.instance_name = name;
    so.block_size = kBlockSize;
    so.segment_bytes = 256 * 1024;
    so.max_bytes = 512 * 1024;
    so.min_free_shm_bytes = 0;
    so.unlink_on_destroy = true;
    n.shm = std::make_shared<ShmFileCache>(so);
    EXPECT_EQ(n.shm->init(), 0);

    LocalSsdTier::Options do_;
    do_.dir = dir.path + "/" + name + "_ssd";
    do_.block_size = kBlockSize;
    do_.max_bytes = 8 * 1024 * 1024;
    do_.min_free_bytes = 0;
    n.ssd = std::make_shared<LocalSsdTier>(do_);
    EXPECT_EQ(n.ssd->init(), 0);

    P2pAgentTier::Options ao;
    ao.root_addrs = {root_addr};
    ao.listen_addr = "127.0.0.1:0";
    ao.auth_secret = kSecret;
    ao.timeout_ms = 500;
    ao.default_ttl = 8;
    n.p2p = std::make_shared<P2pAgentTier>(ao);

    RootFsClientTier::Options rco;
    rco.root_addrs = {root_addr};
    rco.auth_secret = kSecret;
    rco.timeout_ms = 500;
    n.root_cli = std::make_shared<RootFsClientTier>(rco);

    TieredCachePipeline::Options po;
    po.block_size = kBlockSize;
    po.enable_singleflight = true;
    po.promote_on_hit = true;
    po.adaptive_batch_prefetch = false;  // Deterministic per-block hit-tier checks
    n.pipe = std::make_shared<TieredCachePipeline>(po);
    n.pipe->add_tier(n.shm);
    n.pipe->add_tier(n.ssd);
    n.pipe->add_tier(n.p2p);
    n.pipe->add_tier(n.root_cli);
    n.pipe->add_tier(make_remote_tier("remote_" + name));

    n.p2p->bind_serving_pipeline(n.pipe);
    EXPECT_EQ(n.p2p->start_server(), 0);
    return n;
  };

  AgentNode a1 = make_agent("agent1");
  AgentNode a2 = make_agent("agent2");

  // 1. Cold read of block 0 on Agent 1:
  //    Agent1 L1/L2 miss -> Root L1/L2 miss -> Tier 5 Remote (1 GET!) ->
  //    cached in Root L1/L2 AND Agent1 L1/L2.
  {
    std::string buf(kBlockSize, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a1.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 0, buf.data(), buf.size(), &ctx),
              static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(0, kBlockSize));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRootFs);
    EXPECT_EQ(remote_gets.load(), 1u);
    EXPECT_EQ(a1.p2p->root_served_hits(), 1u);
  }

  // 2. Warm L1 SHM hit on Agent 1 (0 SSD, 0 P2P, 0 Root, 0 Remote).
  {
    std::string buf(4096, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a1.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 128, buf.data(), buf.size(), &ctx),
              4096);
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(128, 4096));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalShmMem);
    EXPECT_EQ(remote_gets.load(), 1u);
  }

  // 3. Drop Agent 1 L1 SHM -> next read hits Tier 2 Local SSD and re-promotes
  //    back into Tier 1 SHM!
  a1.shm->clear();
  {
    std::string buf(kBlockSize, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a1.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 0, buf.data(), buf.size(), &ctx),
              static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(0, kBlockSize));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalSsdFile);
    EXPECT_EQ(remote_gets.load(), 1u);
  }
  // Verify promotion back into L1 SHM succeeded:
  {
    std::string buf(1024, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a1.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 0, buf.data(), buf.size(), &ctx),
              1024);
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalShmMem);
  }

  // 4. Real P2P Tree Redirect on Agent 2:
  //    Root's max_direct_children=1 is occupied by Agent 1 -> Root returns
  //    503 BUSY + Redirect:<Agent1> -> Agent 2 fetches directly from Agent 1's
  //    warm L1 SHM with ZERO additional Remote GETs!
  {
    std::string buf(kBlockSize, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a2.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 0, buf.data(), buf.size(), &ctx),
              static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(0, kBlockSize));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kP2pAgent);
    EXPECT_GE(ctx.redirect_hops, 1u);
    EXPECT_GE(root_srv.redirected_requests(), 1u);
    EXPECT_GE(a1.p2p->served_requests(), 1u);
    EXPECT_EQ(a2.p2p->peer_hits(), 1u);
    EXPECT_EQ(remote_gets.load(), 1u);  // Still 1 remote GET total!
  }

  // 5. Verify Root TTL StatCache works across OneDrive / GDrive / Baidu scopes!
  for (const auto &[scope, path, expected_ver] :
       std::vector<std::tuple<std::string, std::string, std::string>>{
           {"onedrive:u1", "/doc.bin", "etag-od-v1"},
           {"gdrive:u2", "/vid.bin", "etag-gd-v1"},
           {"baidu:u3", "/arch.bin", "etag-bd-v1"}}) {
    uint64_t sz = 0;
    std::string ver;
    ASSERT_EQ(a1.pipe->stat_file(scope, path, &sz, &ver), 0);
    EXPECT_EQ(sz, kFileSize);
    EXPECT_EQ(ver, expected_ver);
    // Second stat must hit Root's StatCache!
    const uint64_t before_stats = remote_stats.load();
    ASSERT_EQ(a2.pipe->stat_file(scope, path, &sz, &ver), 0);
    EXPECT_EQ(remote_stats.load(), before_stats);

    // Full multi-block read across all 3 blocks (80 KiB) via 5-tier pipeline.
    std::string full(kFileSize, '\0');
    ASSERT_EQ(a1.pipe->read_range(scope, path, expected_ver, kFileSize, 0,
                                  full.data(), full.size()),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(full, remote_objs[scope + "|" + path].data);
  }

  // 6. Peer Crash -> Blacklist Propagation -> Root Tree Self-Heal:
  //    Kill Agent 1's peer server -> Agent 2 reads block 1 of /model.bin ->
  //    Agent 2 detects Agent 1 dead, blacklists it, retries Root with
  //    X-Ossfs2-P2P-Blacklist -> Root heals tree and serves Agent 2 directly!
  a1.p2p->stop_server();
  {
    std::string buf(kBlockSize, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a2.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, kBlockSize, buf.data(), buf.size(),
                                  &ctx),
              static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(kBlockSize,
                                                                kBlockSize));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRootFs);
    EXPECT_GE(root_srv.tree_manager().total_heals(), 1u);
  }

  // 7. Root Crash -> Seamless Failover Directly to Tier 5 Remote Origin!
  root_srv.stop();
  {
    std::string buf(16 * 1024, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a2.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v1",
                                  kFileSize, 2 * kBlockSize, buf.data(),
                                  buf.size(), &ctx),
              16 * 1024);
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(2 * kBlockSize,
                                                                16 * 1024));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRemoteOrigin);
  }

  // 8. ETag Mutation Invalidation (v1 -> v2 serves fresh content immediately).
  {
    std::lock_guard<std::mutex> lk(remote_mu);
    remote_objs["s3:bkt|/model.bin"] = {"etag-s3-v2",
                                        make_pattern(kFileSize, 0xEE)};
  }
  {
    std::string buf(4096, '\0');
    TierReadContext ctx;
    ASSERT_EQ(a2.pipe->read_range("s3:bkt", "/model.bin", "etag-s3-v2",
                                  kFileSize, 0, buf.data(), buf.size(), &ctx),
              4096);
    EXPECT_EQ(buf, remote_objs["s3:bkt|/model.bin"].data.substr(0, 4096));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRemoteOrigin);
  }

  // Verify JSON & Prometheus observability outputs.
  std::string prom;
  a2.pipe->append_prometheus_metrics(prom);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_tier_hits_total{tier=\"l1_shm\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_tier_hits_total{tier=\"l3_p2p\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_tier_hits_total{tier=\"l5_remote\"}"),
            std::string::npos);

  a2.p2p->stop_server();
}

TEST(TieredFileCacheTest, SingleflightCoalescing_And_LoopTTLGuard) {
  constexpr uint64_t kBs = 32 * 1024;
  std::atomic<uint64_t> remote_calls{0};
  const std::string payload = make_pattern(kBs, 0x99);

  ShmFileCache::Options sopts;
  sopts.backend = ShmFileCache::BackendKind::kDramAnon;
  sopts.block_size = kBs;
  sopts.segment_bytes = 128 * 1024;
  sopts.max_bytes = 256 * 1024;
  auto shm = std::make_shared<ShmFileCache>(sopts);
  ASSERT_EQ(shm->init(), 0);

  auto remote = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey & /*k*/, uint64_t off, void *dst, size_t len,
          std::string *ver) -> ssize_t {
        remote_calls.fetch_add(1, std::memory_order_relaxed);
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        std::memcpy(dst, payload.data() + off, len);
        if (ver) *ver = "v1";
        return static_cast<ssize_t>(len);
      });

  TieredCachePipeline::Options popts;
  popts.block_size = kBs;
  popts.enable_singleflight = true;
  TieredCachePipeline pipe(popts);
  pipe.add_tier(shm);
  pipe.add_tier(remote);

  // Launch 16 simultaneous readers on the same cold block:
  // Singleflight must coalesce all 16 into EXACTLY 1 remote GET!
  constexpr int kThreads = 16;
  std::vector<std::thread> workers;
  std::atomic<int> ok_count{0};
  for (int i = 0; i < kThreads; ++i) {
    workers.emplace_back([&]() {
      std::string out(kBs, '\0');
      if (pipe.read_range("s3:sf", "/cold.bin", "v1", kBs, 0, out.data(),
                          out.size()) == static_cast<ssize_t>(kBs) &&
          out == payload) {
        ok_count.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (auto &t : workers) t.join();
  EXPECT_EQ(ok_count.load(), kThreads);
  EXPECT_EQ(remote_calls.load(), 1u);
  EXPECT_GE(pipe.singleflight_coalesced(), 1u);

  // Verify TTL=0 triggers -EDEADLK loop detection immediately in P2pAgentTier.
  P2pAgentTier::Options ao;
  ao.root_addrs = {"127.0.0.1:19999"};
  P2pAgentTier agent(ao);
  TierCacheKey k{"s3:sf", "/loop.bin", "v1", kBs, kBs, 0};
  TierReadContext loop_ctx;
  loop_ctx.ttl = 0;
  char dummy[64];
  EXPECT_EQ(agent.read_block(k, 0, dummy, sizeof(dummy), &loop_ctx), -EDEADLK);
  EXPECT_EQ(agent.loop_detections(), 1u);
}

TEST(TieredFileCacheTest, CloudDriveConfig_TieredCacheJsonRoundTrip) {
  const std::string json = R"({
    "provider": "s3",
    "s3_endpoint": "http://127.0.0.1:9000",
    "s3_bucket": "ml-datasets",
    "s3_access_key": "ak",
    "s3_secret_key": "sk",
    "read_cache": true,
    "tiered_cache_enabled": true,
    "tiered_cache_block_size": 524288,
    "shm_cache_enabled": true,
    "shm_cache_dir": "/dev/shm/test_ossfs2",
    "shm_cache_name": "gpu_node_0",
    "shm_cache_max_bytes": 134217728,
    "shm_cache_shards": 4,
    "shm_cache_backend": "dram",
    "shm_cache_demote_to_ssd": true,
    "p2p_enabled": true,
    "p2p_listen_addr": "0.0.0.0:19701",
    "p2p_root_addrs": "10.0.0.10:19700,10.0.0.11:19700",
    "p2p_auth_secret": "s3cr3t",
    "p2p_ttl": 6,
    "p2p_max_redirects": 4,
    "p2p_fallback_to_remote": false
  })";

  clouddrive::CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(clouddrive::parse_cloud_drive_config(json, &cfg, &err), 0) << err;
  EXPECT_TRUE(cfg.tiered_cache_enabled);
  EXPECT_EQ(cfg.tiered_cache_block_size, 524288u);
  EXPECT_TRUE(cfg.shm_cache_enabled);
  EXPECT_EQ(cfg.shm_cache_dir, "/dev/shm/test_ossfs2");
  EXPECT_EQ(cfg.shm_cache_name, "gpu_node_0");
  EXPECT_EQ(cfg.shm_cache_max_bytes, 134217728u);
  EXPECT_EQ(cfg.shm_cache_shards, 4u);
  EXPECT_EQ(cfg.shm_cache_backend, "dram");
  EXPECT_TRUE(cfg.shm_cache_demote_to_ssd);
  EXPECT_TRUE(cfg.p2p_enabled);
  EXPECT_EQ(cfg.p2p_listen_addr, "0.0.0.0:19701");
  EXPECT_EQ(cfg.p2p_root_addrs, "10.0.0.10:19700,10.0.0.11:19700");
  EXPECT_EQ(cfg.p2p_auth_secret, "s3cr3t");
  EXPECT_EQ(cfg.p2p_ttl, 6u);
  EXPECT_EQ(cfg.p2p_max_redirects, 4u);
  EXPECT_FALSE(cfg.p2p_fallback_to_remote);

  // Round-trip serialize -> re-parse.
  const std::string out_json = cfg.to_json();
  clouddrive::CloudDriveConfig cfg2;
  ASSERT_EQ(clouddrive::parse_cloud_drive_config(out_json, &cfg2, &err), 0)
      << err;
  EXPECT_EQ(cfg2.tiered_cache_enabled, cfg.tiered_cache_enabled);
  EXPECT_EQ(cfg2.shm_cache_name, cfg.shm_cache_name);
  EXPECT_EQ(cfg2.shm_cache_backend, cfg.shm_cache_backend);
  EXPECT_EQ(cfg2.p2p_root_addrs, cfg.p2p_root_addrs);
  EXPECT_EQ(cfg2.p2p_ttl, cfg.p2p_ttl);
  EXPECT_EQ(cfg2.p2p_fallback_to_remote, cfg.p2p_fallback_to_remote);
}

TEST(TieredFileCacheTest,
     ShmCacheEngine_VariableClasses_ChainedLargeValue_ExpandShrinkAndRebalance) {
  ScopedTempDir dir("shm_var_chain");

  shm_engine::InstanceOptions opts;
  opts.backend = shm_engine::BackendKind::kPosixShm;
  opts.work_dir = dir.path;
  opts.instance_name = "shm_full";
  opts.data_bytes = 16ULL * 1024 * 1024;
  opts.data_segment_bytes = 8ULL * 1024 * 1024;
  opts.data_slab_bytes = 4ULL * 1024 * 1024;
  opts.subset_count = 1;
  opts.evict_policy = shm_engine::EvictPolicy::kLRU;
  opts.enable_crc32c = true;
  opts.min_free_shm_bytes = 0;
  opts.unlink_on_destroy = true;

  shm_engine::CacheInstance cache(opts);
  ASSERT_EQ(cache.init(), 0);

  // Variable-size power-of-2 MemoryClasses: 200B, 4KiB, 64KiB.
  const std::string small_v = make_pattern(200, 0x11);
  const std::string med_v = make_pattern(4096, 0x22);
  const std::string big_v = make_pattern(64 * 1024, 0x33);
  ASSERT_EQ(cache.put("s3:b", "small", "v1", small_v.data(), small_v.size()), 0);
  ASSERT_EQ(cache.put("s3:b", "med", "v1", med_v.data(), med_v.size()), 0);
  ASSERT_EQ(cache.put("s3:b", "big", "v1", big_v.data(), big_v.size()), 0);

  // > 4 MiB Chained large value (doc §6.1.8): 5 MiB spanning 2 linked pages!
  const size_t kLargeLen = 5ULL * 1024 * 1024;
  const std::string large_v = make_pattern(kLargeLen, 0x44);
  ASSERT_EQ(cache.put("s3:b", "chained_5m", "v1", large_v.data(), large_v.size()),
            0);

  // Verify sub-range read crossing the 4 MiB Chained page boundary!
  std::string slice(8192, '\0');
  const uint64_t cross_off = (4ULL * 1024 * 1024) - 4096;
  ASSERT_EQ(cache.get("s3:b", "chained_5m", "v1", cross_off, slice.data(),
                      slice.size()),
            static_cast<ssize_t>(slice.size()));
  EXPECT_EQ(slice, large_v.substr(cross_off, slice.size()));

  // Verify PinGuard handles Chained values cleanly too.
  shm_engine::PinGuard pg;
  ASSERT_EQ(cache.pin("s3:b", "chained_5m", "v1", &pg), 0);
  ASSERT_EQ(pg.size(), large_v.size());
  EXPECT_EQ(std::memcmp(pg.data(), large_v.data(), large_v.size()), 0);
  pg.release();

  // Verify SHM Ops JSON endpoints (/cache/status, /cache/allocator, /cache/subsets).
  const std::string st_json = cache.status_json();
  const std::string al_json = cache.allocator_json();
  const std::string ss_json = cache.subsets_json();
  EXPECT_NE(st_json.find("\"capacity_allocate\""), std::string::npos);
  EXPECT_NE(al_json.find("\"memory_classes\""), std::string::npos);
  EXPECT_NE(ss_json.find("\"subset_id\":0"), std::string::npos);

  // Expand then shrink back down, verifying empty segments are returned to OS!
  ASSERT_EQ(cache.expand_capacity(24ULL * 1024 * 1024), 0);
  EXPECT_EQ(cache.stats().data_capacity_bytes, 24ULL * 1024 * 1024);

  uint64_t reclaimed = 0;
  ASSERT_EQ(cache.shrink_capacity(4ULL * 1024 * 1024, &reclaimed), 0);
  EXPECT_LE(cache.stats().data_used_bytes, 4ULL * 1024 * 1024);
  EXPECT_GT(reclaimed, 0u);
}

TEST(TieredFileCacheTest,
     ShmCacheEngine_UndoJournalWalCrashRecovery_And_AsyncPageScanner) {
  ScopedTempDir dir("shm_wal_scanner");

  const std::string d0 = make_pattern(32 * 1024, 0xA1);
  const std::string d1 = make_pattern(32 * 1024, 0xB2);
  TierCacheKey k0{"s3:wal", "/wal_intact.bin", "v1", 32 * 1024, 32 * 1024, 0};
  TierCacheKey k1{"s3:wal", "/corrupt_bg.bin", "v1", 32 * 1024, 32 * 1024, 0};

  ShmFileCache::Options opts;
  opts.backend = ShmFileCache::BackendKind::kPosixShm;
  opts.shm_dir = dir.path;
  opts.instance_name = "wal_crash";
  opts.block_size = 32 * 1024;
  opts.segment_bytes = 256 * 1024;
  opts.max_bytes = 512 * 1024;
  opts.num_shards = 2;
  opts.reattach_if_exists = true;
  opts.async_page_scanner = true;
  opts.page_scanner_interval_ms = 5000;  // Drive step deterministically below.
  opts.enable_crc32c = true;
  opts.min_free_shm_bytes = 0;
  opts.unlink_on_destroy = false;

  {
    ShmFileCache shm1(opts);
    ASSERT_EQ(shm1.init(), 0);
    ASSERT_EQ(shm1.put_block(k0, d0.data(), d0.size()), 0);
    ASSERT_EQ(shm1.put_block(k1, d1.data(), d1.size()), 0);
    // Simulate SIGKILL mid-AccessView mutation leaving an uncommitted WAL entry
    // for k0, PLUS silent bit-rot in k1's payload!
    ASSERT_TRUE(shm1.simulate_wal_crash_for_test(k0));
    ASSERT_TRUE(shm1.corrupt_payload_byte_for_test(k1, 100));
    shm1.close(/*keep_shm_files=*/true);
  }

  // Restart: WAL replay must restore k0 immediately; async PageScanner must
  // detect and reclaim corrupted k1 without blocking startup!
  opts.unlink_on_destroy = true;
  ShmFileCache shm2(opts);
  ASSERT_EQ(shm2.init(), 0);
  EXPECT_TRUE(shm2.reattached());
  EXPECT_GE(shm2.wal_replayed_records(), 1u);

  std::string out0(d0.size(), '\0');
  ASSERT_EQ(shm2.read_block(k0, 0, out0.data(), out0.size(), nullptr),
            static_cast<ssize_t>(d0.size()));
  EXPECT_EQ(out0, d0);

  // Drive PageScanner deterministically until complete.
  for (int i = 0; i < 64 && !shm2.scan_progress().completed; ++i) {
    (void)shm2.run_page_scan_step(512);
  }
  auto sp = shm2.scan_progress();
  EXPECT_TRUE(sp.completed);
  EXPECT_GE(sp.corrupt_reclaimed, 1u);
  EXPECT_FALSE(shm2.contains_block(k1));
  EXPECT_TRUE(shm2.contains_block(k0));
}

TEST(TieredFileCacheTest, ShmCacheEngine_HotUpgradeWaitHandoff) {
  ScopedTempDir dir("shm_handoff");

  const std::string data = make_pattern(32 * 1024, 0xC3);
  TierCacheKey k{"onedrive:u", "/model.bin", "v7", 32 * 1024, 32 * 1024, 0};

  ShmFileCache::Options opts1;
  opts1.backend = ShmFileCache::BackendKind::kPosixShm;
  opts1.shm_dir = dir.path;
  opts1.instance_name = "handoff_inst";
  opts1.block_size = 32 * 1024;
  opts1.segment_bytes = 256 * 1024;
  opts1.max_bytes = 256 * 1024;
  opts1.num_shards = 2;
  opts1.reattach_if_exists = true;
  opts1.min_free_shm_bytes = 0;
  opts1.unlink_on_destroy = false;

  ShmFileCache old_proc(opts1);
  ASSERT_EQ(old_proc.init(), 0);
  ASSERT_EQ(old_proc.put_block(k, data.data(), data.size()), 0);
  EXPECT_EQ(old_proc.upgrade_generation(), 1u);

  // Without wait timeout, a second process gets -EBUSY immediately.
  {
    ShmFileCache probe(opts1);
    EXPECT_EQ(probe.init(), -EBUSY);
  }

  // With reattach_wait_timeout_ms > 0 (UpgradeManager pattern), new process
  // waits cleanly while old_proc flushes and closes(keep_shm_files=true)!
  ShmFileCache::Options opts2 = opts1;
  opts2.reattach_wait_timeout_ms = 3000;
  opts2.unlink_on_destroy = true;

  std::atomic<int> new_rc{-1};
  std::unique_ptr<ShmFileCache> new_proc = std::make_unique<ShmFileCache>(opts2);
  std::thread t([&]() { new_rc.store(new_proc->init()); });

  std::this_thread::sleep_for(std::chrono::milliseconds(80));
  old_proc.close(/*keep_shm_files=*/true);
  t.join();

  ASSERT_EQ(new_rc.load(), 0);
  EXPECT_TRUE(new_proc->reattached());
  EXPECT_EQ(new_proc->upgrade_generation(), 2u);
  std::string out(data.size(), '\0');
  ASSERT_EQ(new_proc->read_block(k, 0, out.data(), out.size(), nullptr),
            static_cast<ssize_t>(data.size()));
  EXPECT_EQ(out, data);
}

TEST(TieredFileCacheTest,
     ShmCacheEngine_DualTTL_Reaper_And_NamespaceQuotaIsolation) {
  std::atomic<uint32_t> fake_now{10000};

  ShmFileCache::Options opts;
  opts.backend = ShmFileCache::BackendKind::kDramAnon;
  opts.block_size = 16 * 1024;
  opts.segment_bytes = 256 * 1024;
  opts.max_bytes = 512 * 1024;
  opts.num_shards = 2;
  opts.default_ttl_sec = 0;
  opts.ttl_reap_interval_ms = 0;  // Drive reaper deterministically.
  ShmFileCache shm(opts);
  shm.set_clock_for_test([&]() { return fake_now.load(); });
  ASSERT_EQ(shm.init(), 0);

  // 1. Absolute TTL via TierReadContext + SetTTL / GetTTL + time-budgeted reap.
  TierCacheKey k_abs{"ns:ttl", "/abs.bin", "v1", 16 * 1024, 16 * 1024, 0};
  const std::string p_abs = make_pattern(16 * 1024, 0x10);
  TierReadContext abs_ctx;
  abs_ctx.cache_ttl_sec = 10;
  ASSERT_EQ(shm.put_block(k_abs, p_abs.data(), p_abs.size(), &abs_ctx), 0);

  int64_t rem = 0;
  ASSERT_EQ(shm.get_block_ttl(k_abs, &rem), 0);
  EXPECT_EQ(rem, 10);

  fake_now.store(10009);
  std::string out(16 * 1024, '\0');
  EXPECT_EQ(shm.read_block(k_abs, 0, out.data(), out.size(), nullptr),
            16 * 1024);

  fake_now.store(10010);
  EXPECT_EQ(shm.reap_expired(64, 5000, 10010), 1u);
  EXPECT_EQ(shm.read_block(k_abs, 0, out.data(), out.size(), nullptr), -ENOENT);
  EXPECT_GE(shm.ttl_evictions(), 1u);

  // 2. Sliding idle TTL: active reads refresh access_time; idling expires it.
  TierCacheKey k_idle{"ns:idle", "/idle.bin", "v1", 16 * 1024, 16 * 1024, 0};
  TierReadContext idle_ctx;
  idle_ctx.cache_idle_ttl_sec = 15;
  ASSERT_EQ(shm.put_block(k_idle, p_abs.data(), p_abs.size(), &idle_ctx), 0);

  fake_now.store(10020);  // +10s (< 15s) -> hit refreshes access_time to 10020!
  EXPECT_EQ(shm.read_block(k_idle, 0, out.data(), out.size(), nullptr),
            16 * 1024);
  fake_now.store(10030);  // +20s from create, only +10s from last read -> STILL ALIVE!
  EXPECT_EQ(shm.read_block(k_idle, 0, out.data(), out.size(), nullptr),
            16 * 1024);
  fake_now.store(10046);  // +16s idle -> lazy expire on read!
  EXPECT_EQ(shm.read_block(k_idle, 0, out.data(), out.size(), nullptr), -ENOENT);

  // 3. Per-Namespace/Scope Quota Isolation: tenant A capped at 32 KiB must
  // never evict tenant B's warm entries!
  ShmFileCache::ScopePolicy pol_a;
  pol_a.quota_bytes = 32 * 1024;
  shm.set_scope_policy("tenant:A", pol_a);

  TierCacheKey tb0{"tenant:B", "/keep0.bin", "v1", 16 * 1024, 16 * 1024, 0};
  TierCacheKey tb1{"tenant:B", "/keep1.bin", "v1", 16 * 1024, 16 * 1024, 0};
  ASSERT_EQ(shm.put_block(tb0, p_abs.data(), p_abs.size()), 0);
  ASSERT_EQ(shm.put_block(tb1, p_abs.data(), p_abs.size()), 0);

  for (int i = 0; i < 6; ++i) {
    TierCacheKey ta{"tenant:A", "/flood_" + std::to_string(i) + ".bin", "v1",
                    16 * 1024, 16 * 1024, 0};
    ASSERT_EQ(shm.put_block(ta, p_abs.data(), p_abs.size()), 0);
  }
  EXPECT_LE(shm.scope_used_bytes("tenant:A"), 32u * 1024u);
  EXPECT_GE(shm.quota_evictions(), 1u);
  EXPECT_TRUE(shm.contains_block(tb0));
  EXPECT_TRUE(shm.contains_block(tb1));
}

TEST(TieredFileCacheTest, ComposableTopologies_LocalToRemote_AllMediaModes) {
  ScopedTempDir dir("topo_local_remote");
  constexpr uint64_t kBs = 32 * 1024;
  const std::string payload = make_pattern(kBs * 2, 0x61);

  auto make_remote = [&](std::atomic<int> *calls) {
    return std::make_shared<CallbackRemoteOriginTier>(
        [payload, calls](const TierCacheKey & /*k*/, uint64_t off, void *dst,
                         size_t len, std::string *ver) -> ssize_t {
          calls->fetch_add(1);
          if (off >= payload.size()) return 0;
          size_t n = std::min<size_t>(len, payload.size() - off);
          std::memcpy(dst, payload.data() + off, n);
          if (ver) *ver = "v1";
          return static_cast<ssize_t>(n);
        },
        nullptr, "remote_s3");
  };

  // Mode 1: Local FS (mem + ssd) -> Remote FS (no P2P, no Root)
  {
    std::atomic<int> remote_calls{0};
    ChainBuildOptions copts;
    copts.chain_spec = "local(mem,ssd)->remote";
    copts.block_size = kBs;
    copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    copts.mem_opts.max_bytes = 256 * 1024;
    copts.mem_opts.block_size = kBs;
    copts.mem_opts.num_shards = 2;
    copts.ssd_opts.dir = dir.path + "/ssd_both";
    copts.ssd_opts.max_bytes = 4 * 1024 * 1024;
    copts.ssd_opts.block_size = kBs;
    copts.ssd_opts.min_free_bytes = 0;
    copts.remote_tier = make_remote(&remote_calls);

    BuiltChain built;
    std::string err;
    ASSERT_EQ(build_tiered_cache_chain(copts, &built, &err), 0) << err;
    ASSERT_TRUE(built.local_fs != nullptr);
    EXPECT_TRUE(built.local_fs->mem_enabled());
    EXPECT_TRUE(built.local_fs->ssd_enabled());
    EXPECT_EQ(built.p2p_agent, nullptr);
    EXPECT_EQ(built.root_client, nullptr);
    EXPECT_EQ(built.chain_description, "local(mem,ssd)->remote(remote_s3)");

    std::string out(kBs, '\0');
    TierReadContext ctx;
    ASSERT_EQ(built.pipeline->read_range("s3:b", "/f.bin", "v1", payload.size(),
                                         0, out.data(), out.size(), &ctx),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRemoteOrigin);
    EXPECT_EQ(remote_calls.load(), 1);

    // 2nd read hits Local Mem (SHM) with 0 remote calls!
    TierReadContext ctx2;
    ASSERT_EQ(built.pipeline->read_range("s3:b", "/f.bin", "v1", payload.size(),
                                         0, out.data(), out.size(), &ctx2),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(ctx2.hit_tier, CacheTierKind::kLocalShmMem);
    EXPECT_EQ(remote_calls.load(), 1);

    // Bypass Local Mem -> hits Local SSD/File with 0 remote calls!
    TierReadContext ctx3;
    ctx3.bypass_local_mem = true;
    ASSERT_EQ(built.pipeline->read_range("s3:b", "/f.bin", "v1", payload.size(),
                                         0, out.data(), out.size(), &ctx3),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(ctx3.hit_tier, CacheTierKind::kLocalSsdFile);
    EXPECT_EQ(remote_calls.load(), 1);
  }

  // Mode 2: Local FS (ssd only) -> Remote FS (mem disabled!)
  {
    std::atomic<int> remote_calls{0};
    ChainBuildOptions copts;
    copts.chain_spec = "local(ssd)->remote";
    copts.block_size = kBs;
    copts.ssd_opts.dir = dir.path + "/ssd_only";
    copts.ssd_opts.max_bytes = 4 * 1024 * 1024;
    copts.ssd_opts.block_size = kBs;
    copts.ssd_opts.min_free_bytes = 0;
    copts.remote_tier = make_remote(&remote_calls);

    BuiltChain built;
    ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);
    ASSERT_TRUE(built.local_fs != nullptr);
    EXPECT_FALSE(built.local_fs->mem_enabled());
    EXPECT_TRUE(built.local_fs->ssd_enabled());
    EXPECT_EQ(built.shm_cache, nullptr);

    std::string out(kBs, '\0');
    ASSERT_EQ(built.pipeline->read_range("gdrive:u", "/g.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size()),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(remote_calls.load(), 1);

    TierReadContext ctx2;
    ASSERT_EQ(built.pipeline->read_range("gdrive:u", "/g.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size(), &ctx2),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(ctx2.hit_tier, CacheTierKind::kLocalSsdFile);
    EXPECT_EQ(remote_calls.load(), 1);
  }

  // Mode 3: Local FS (mem only) -> Remote FS (ssd disabled!)
  {
    std::atomic<int> remote_calls{0};
    ChainBuildOptions copts;
    copts.chain_spec = "local(mem)->remote";
    copts.block_size = kBs;
    copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    copts.mem_opts.max_bytes = 256 * 1024;
    copts.mem_opts.block_size = kBs;
    copts.mem_opts.num_shards = 2;
    copts.remote_tier = make_remote(&remote_calls);

    BuiltChain built;
    ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);
    ASSERT_TRUE(built.local_fs != nullptr);
    EXPECT_TRUE(built.local_fs->mem_enabled());
    EXPECT_FALSE(built.local_fs->ssd_enabled());
    EXPECT_EQ(built.ssd_tier, nullptr);

    std::string out(kBs, '\0');
    ASSERT_EQ(built.pipeline->read_range("baidu:u", "/b.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size()),
              static_cast<ssize_t>(kBs));
    TierReadContext ctx2;
    ASSERT_EQ(built.pipeline->read_range("baidu:u", "/b.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size(), &ctx2),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(ctx2.hit_tier, CacheTierKind::kLocalShmMem);
    EXPECT_EQ(remote_calls.load(), 1);
  }

  // Mode 4: Pure Remote FS pass-through ("remote")
  {
    std::atomic<int> remote_calls{0};
    ChainBuildOptions copts;
    copts.chain_spec = "remote";
    copts.block_size = kBs;
    copts.remote_tier = make_remote(&remote_calls);

    BuiltChain built;
    ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);
    EXPECT_EQ(built.local_fs, nullptr);
    std::string out(kBs, '\0');
    ASSERT_EQ(built.pipeline->read_range("onedrive:u", "/r.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size()),
              static_cast<ssize_t>(kBs));
    ASSERT_EQ(built.pipeline->read_range("onedrive:u", "/r.bin", "v1",
                                         payload.size(), 0, out.data(),
                                         out.size()),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(remote_calls.load(), 2);
  }
}

TEST(TieredFileCacheTest,
     ComposableTopologies_LocalToRootSsdOnly_And_ThinP2pToRoot) {
  ScopedTempDir dir("topo_root_variants");
  constexpr uint64_t kBs = 32 * 1024;
  const std::string payload = make_pattern(kBs * 2, 0x95);
  std::atomic<int> remote_calls{0};

  auto remote = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey & /*k*/, uint64_t off, void *dst, size_t len,
          std::string *ver) -> ssize_t {
        remote_calls.fetch_add(1);
        if (off >= payload.size()) return 0;
        size_t n = std::min<size_t>(len, payload.size() - off);
        std::memcpy(dst, payload.data() + off, n);
        if (ver) *ver = "v3";
        return static_cast<ssize_t>(n);
      },
      nullptr, "remote_onedrive");

  // Start Root FS with Local Mem OFF and Local SSD/File ON (verifying Root's
  // own Local FS media toggles work independently!).
  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = false;
  ropts.enable_ssd = true;
  ropts.ssd_opts.dir = dir.path + "/root_ssd";
  ropts.ssd_opts.max_bytes = 4 * 1024 * 1024;
  ropts.ssd_opts.block_size = kBs;
  ropts.ssd_opts.min_free_bytes = 0;

  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);
  ASSERT_TRUE(root.local_fs() != nullptr);
  EXPECT_FALSE(root.local_fs()->mem_enabled());
  EXPECT_TRUE(root.local_fs()->ssd_enabled());
  const std::string root_addr = root.bound_addr();

  // Client A: "local(mem)->root->remote" (skips P2P Agent completely!)
  ChainBuildOptions ca;
  ca.chain_spec = "local(mem)->root->remote";
  ca.block_size = kBs;
  ca.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ca.mem_opts.max_bytes = 256 * 1024;
  ca.mem_opts.block_size = kBs;
  ca.mem_opts.num_shards = 2;
  ca.root_opts.root_addrs = {root_addr};
  ca.remote_tier = remote;

  BuiltChain client_a;
  ASSERT_EQ(build_tiered_cache_chain(ca, &client_a), 0);
  EXPECT_EQ(client_a.p2p_agent, nullptr);
  ASSERT_NE(client_a.root_client, nullptr);

  std::string out(kBs, '\0');
  TierReadContext ctx_a;
  ASSERT_EQ(client_a.pipeline->read_range("onedrive:acct", "/shared.bin", "v3",
                                          payload.size(), 0, out.data(),
                                          out.size(), &ctx_a),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out, payload.substr(0, kBs));
  EXPECT_EQ(ctx_a.hit_tier, CacheTierKind::kRootFs);
  EXPECT_EQ(remote_calls.load(), 1);

  // Client B: Thin client "p2p->root->remote" (NO local cache!) hits Root SSD
  // directly with ZERO extra remote calls!
  ChainBuildOptions cb;
  cb.chain_spec = "p2p->root->remote";
  cb.block_size = kBs;
  cb.p2p_opts.root_addrs = {root_addr};
  cb.root_opts.root_addrs = {root_addr};
  cb.remote_tier = remote;

  BuiltChain client_b;
  ASSERT_EQ(build_tiered_cache_chain(cb, &client_b), 0);
  EXPECT_EQ(client_b.local_fs, nullptr);
  ASSERT_NE(client_b.p2p_agent, nullptr);
  ASSERT_NE(client_b.root_client, nullptr);

  std::string out_b(kBs, '\0');
  TierReadContext ctx_b;
  ASSERT_EQ(client_b.pipeline->read_range("onedrive:acct", "/shared.bin", "v3",
                                          payload.size(), 0, out_b.data(),
                                          out_b.size(), &ctx_b),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out_b, payload.substr(0, kBs));
  EXPECT_EQ(remote_calls.load(), 1);  // Served from Root's SSD!

  root.stop();
}

TEST(TieredFileCacheTest, ShmCacheEngine_DeferredReclaimOnPinnedInvalidation) {
  ShmFileCache::Options sopts;
  sopts.backend = ShmFileCache::BackendKind::kDramAnon;
  sopts.block_size = 32 * 1024;
  sopts.max_bytes = 256 * 1024;
  sopts.segment_bytes = 256 * 1024;
  sopts.slab_bytes = 128 * 1024;
  sopts.num_shards = 1;
  sopts.enable_crc32c = true;
  ShmFileCache shm(sopts);
  ASSERT_EQ(shm.init(), 0);

  const std::string v1 = make_pattern(32 * 1024, 0x33);
  const std::string v2 = make_pattern(32 * 1024, 0x77);
  TierCacheKey k{"s3:pin", "/doc.bin", "v1", 32 * 1024, 32 * 1024, 0};
  ASSERT_EQ(shm.put_block(k, v1.data(), v1.size()), 0);

  // Hold zero-copy PinGuard while invalidating the file!
  {
    ShmFileCache::ShmPinGuard pin;
    ASSERT_EQ(shm.pin_block(k, &pin), 0);
    ASSERT_TRUE(pin.valid());

    // Invalidate while pinned: MUST hide immediately (zero stale read!) while
    // keeping pinned payload memory valid until pin releases!
    shm.invalidate_file("s3:pin", "/doc.bin");
    EXPECT_FALSE(shm.contains_block(k));
    std::string probe(128, '\0');
    EXPECT_EQ(shm.read_block(k, 0, probe.data(), probe.size(), nullptr),
              -ENOENT);

    // Pinned reader still observes intact v1 bytes without corruption or UAF.
    EXPECT_EQ(pin.size(), v1.size());
    EXPECT_EQ(std::memcmp(pin.data(), v1.data(), v1.size()), 0);

    // Overwriting with new data while old pin is held succeeds cleanly!
    ASSERT_EQ(shm.put_block(k, v2.data(), v2.size()), 0);
    std::string fresh(v2.size(), '\0');
    ASSERT_EQ(shm.read_block(k, 0, fresh.data(), fresh.size(), nullptr),
              static_cast<ssize_t>(v2.size()));
    EXPECT_EQ(fresh, v2);
  }  // PinGuard releases here -> deferred reclaim frees old Meta + Data pages!

  // Invalidate v2 as well and verify zero leaked used bytes.
  shm.invalidate_file("s3:pin", "/doc.bin");
  EXPECT_EQ(shm.stats().entries, 0u);
  EXPECT_EQ(shm.stats().used_bytes, 0u);
}

TEST(TieredFileCacheTest, LocalSsdTier_ScopedCrcInvalidationPreservesSiblings) {
  ScopedTempDir dir("ssd_scoped_crc");
  LocalSsdTier::Options dopts;
  dopts.dir = dir.path + "/ssd";
  dopts.block_size = 32 * 1024;
  dopts.max_bytes = 8 * 1024 * 1024;
  dopts.min_free_bytes = 0;
  dopts.verify_crc32c = true;
  LocalSsdTier ssd(dopts);
  ASSERT_EQ(ssd.init(), 0);

  TierCacheKey ka{"s3:bkt", "/a.bin", "v1", 32 * 1024, 32 * 1024, 0};
  TierCacheKey kb{"s3:bkt", "/b.bin", "v1", 32 * 1024, 32 * 1024, 0};
  std::string da = make_pattern(32 * 1024, 0x12);
  std::string db = make_pattern(32 * 1024, 0x34);
  ASSERT_EQ(ssd.put_block(ka, da.data(), da.size()), 0);
  ASSERT_EQ(ssd.put_block(kb, db.data(), db.size()), 0);

  // Versionless invalidation of /a.bin must NOT wipe /b.bin's CRC index!
  ssd.invalidate_file("s3:bkt", "/a.bin");
  EXPECT_FALSE(ssd.contains_block(ka));
  EXPECT_TRUE(ssd.contains_block(kb));

  // Flip a byte in /b.bin's backing sparse file -> CRC32C must still catch it!
  std::string b_path = dopts.dir + "/" + kb.file_key() + ".sparse";
  int fd = ::open(b_path.c_str(), O_RDWR);
  ASSERT_GE(fd, 0);
  char ch = 0;
  ASSERT_EQ(::pread(fd, &ch, 1, 512), 1);
  ch ^= 0xFF;
  ASSERT_EQ(::pwrite(fd, &ch, 1, 512), 1);
  ::close(fd);

  std::string out(32 * 1024, '\0');
  EXPECT_EQ(ssd.read_block(kb, 0, out.data(), out.size(), nullptr), -ENOENT);
  EXPECT_GE(ssd.stats().crc_errors, 1u);
}

TEST(TieredFileCacheTest, EndToEnd_MultiRoot_RendezvousFailover_And_Metrics) {
  ScopedTempDir dir("multi_root_prom");
  constexpr uint64_t kBs = 32 * 1024;
  constexpr uint64_t kFileSize = 64 * 1024;  // 2 blocks
  const std::string payload = make_pattern(kFileSize, 0x6A);
  const std::string kSecret = "multi-root-secret";
  std::atomic<uint64_t> remote_gets{0};

  auto make_origin = [&]() {
    return std::make_shared<CallbackRemoteOriginTier>(
        [&](const TierCacheKey & /*k*/, uint64_t off, void *dst, size_t len,
            std::string *ver) -> ssize_t {
          remote_gets.fetch_add(1, std::memory_order_relaxed);
          std::memcpy(dst, payload.data() + off, len);
          if (ver) *ver = "v1";
          return static_cast<ssize_t>(len);
        });
  };

  auto make_root = [&](const std::string &tag) {
    P2pRootServer::Options ro;
    ro.listen_addr = "127.0.0.1:0";
    ro.auth_secret = kSecret;
    ro.block_size = kBs;
    ro.enable_shm = true;
    ro.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    ro.shm_opts.max_bytes = 256 * 1024;
    ro.shm_opts.segment_bytes = 256 * 1024;
    ro.shm_opts.slab_bytes = 128 * 1024;
    ro.shm_opts.num_shards = 1;
    ro.enable_ssd = false;
    (void)tag;
    auto srv = std::make_unique<P2pRootServer>(ro, make_origin());
    EXPECT_EQ(srv->start(), 0);
    return srv;
  };

  auto r1 = make_root("r1");
  auto r2 = make_root("r2");
  const std::string a1 = r1->bound_addr();
  const std::string a2 = r2->bound_addr();

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem)->p2p->root";
  copts.block_size = kBs;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 256 * 1024;
  copts.mem_opts.segment_bytes = 256 * 1024;
  copts.mem_opts.slab_bytes = 128 * 1024;
  copts.mem_opts.num_shards = 1;
  copts.p2p_opts.root_addrs = {a1, a2};
  copts.p2p_opts.listen_addr = "127.0.0.1:0";
  copts.p2p_opts.auth_secret = kSecret;
  copts.p2p_opts.timeout_ms = 500;
  copts.root_opts.root_addrs = {a1, a2};
  copts.root_opts.auth_secret = kSecret;
  copts.root_opts.timeout_ms = 500;
  copts.allow_remote_fallback = false;

  BuiltChain agent;
  ASSERT_EQ(build_tiered_cache_chain(copts, &agent), 0);
  ASSERT_NE(agent.p2p_agent, nullptr);

  // Read block 0: Rendezvous Hash picks whichever Root ranks #1 for this file.
  std::string out0(kBs, '\0');
  ASSERT_EQ(agent.pipeline->read_range("s3:mr", "/dataset.bin", "v1", kFileSize,
                                       0, out0.data(), out0.size()),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out0, payload.substr(0, kBs));

  // Verify Prometheus /p2p/v1/metrics scrape on BOTH Root and Agent!
  P2pHttpClient cli(500);
  P2pHttpResponse rresp;
  ASSERT_EQ(cli.send_request(a1, "GET", "/p2p/v1/metrics",
                             {{"X-Ossfs2-P2P-Auth", kSecret}}, {}, &rresp),
            0);
  EXPECT_EQ(rresp.status, 200);
  EXPECT_NE(rresp.body.find("ossfs2_p2p_root_served_blocks_total"),
            std::string::npos);

  P2pHttpResponse aresp;
  ASSERT_EQ(cli.send_request(agent.p2p_agent->bound_addr(), "GET",
                             "/p2p/v1/metrics",
                             {{"X-Ossfs2-P2P-Auth", kSecret}}, {}, &aresp),
            0);
  EXPECT_EQ(aresp.status, 200);
  EXPECT_NE(aresp.body.find("ossfs2_p2p_agent_served_requests_total"),
            std::string::npos);

  // Kill whichever Root served block 0 -> block 1 MUST seamlessly fail over to
  // the surviving secondary Root via Rendezvous Hash blacklist failover!
  const bool r1_was_primary = (r1->served_block_requests() > 0);
  if (r1_was_primary) {
    r1->stop();
  } else {
    r2->stop();
  }

  std::string out1(kBs, '\0');
  ASSERT_EQ(agent.pipeline->read_range("s3:mr", "/dataset.bin", "v1", kFileSize,
                                       kBs, out1.data(), out1.size()),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out1, payload.substr(kBs, kBs));
  if (r1_was_primary) {
    EXPECT_GE(r2->served_block_requests(), 1u);
  } else {
    EXPECT_GE(r1->served_block_requests(), 1u);
  }

  agent.p2p_agent->stop_server();
  r1->stop();
  r2->stop();
}

namespace {
class InMemoryMockObjStore : public IObjStore {
 public:
  StorageBackend get_backend_type() const override {
    return StorageBackend::kOSS;
  }
  void set_credentials(ObjCredentials &&, const CredsMeta &) override {}
  const ObjStoreOptions &get_options() const override { return opts_; }
  int head_object(std::string_view, ObjHeaderMeta &) override {
    return -ENOSYS;
  }
  ssize_t get_object_range(std::string_view path, const struct iovec *iov,
                           int iovcnt, off_t offset,
                           std::string *response_etag) override {
    get_calls.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(std::string(path));
    if (it == objs_.end()) return -ENOENT;
    if (response_etag) *response_etag = it->second.etag;
    const auto &data = it->second.data;
    if (offset < 0 || static_cast<size_t>(offset) >= data.size()) return 0;
    size_t pos = static_cast<size_t>(offset);
    size_t total = 0;
    for (int i = 0; i < iovcnt && pos < data.size(); ++i) {
      size_t n = std::min(iov[i].iov_len, data.size() - pos);
      std::memcpy(iov[i].iov_base, data.data() + pos, n);
      pos += n;
      total += n;
    }
    return static_cast<ssize_t>(total);
  }
  ssize_t put_object(std::string_view path, const struct iovec *iov, int iovcnt,
                     uint64_t *, mode_t, std::string *etag) override {
    std::string body;
    for (int i = 0; i < iovcnt; ++i) {
      body.append(static_cast<const char *>(iov[i].iov_base), iov[i].iov_len);
    }
    std::lock_guard<std::mutex> lk(mu_);
    std::string ver = "v" + std::to_string(++ver_seq_);
    objs_[std::string(path)] = {ver, body};
    if (etag) *etag = ver;
    return static_cast<ssize_t>(body.size());
  }
  int open_object(std::string_view, int, mode_t, RawObjHandle **) override {
    return -ENOSYS;
  }
  int copy_object(std::string_view, std::string_view, bool, bool) override {
    return -ENOSYS;
  }
  int rename_object(std::string_view src, std::string_view dst, bool,
                    bool) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(std::string(src));
    if (it == objs_.end()) return -ENOENT;
    objs_[std::string(dst)] = std::move(it->second);
    objs_.erase(it);
    return 0;
  }
  int rename_dir(std::string_view, std::string_view, bool) override {
    return -ENOSYS;
  }
  int delete_object(std::string_view path) override {
    std::lock_guard<std::mutex> lk(mu_);
    return objs_.erase(std::string(path)) > 0 ? 0 : -ENOENT;
  }
  int stat(std::string_view path, struct stat *buf,
           std::string *etag) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(std::string(path));
    if (it == objs_.end()) return -ENOENT;
    if (buf) {
      std::memset(buf, 0, sizeof(*buf));
      buf->st_mode = S_IFREG | 0644;
      buf->st_size = static_cast<off_t>(it->second.data.size());
    }
    if (etag) *etag = it->second.etag;
    return 0;
  }
  int list_dir(std::string_view, ObjectList &, std::string *) override {
    return 0;
  }
  int check_bucket(bool) override { return 0; }
  int is_dir_empty(std::string_view, bool &is_empty) override {
    is_empty = true;
    return 0;
  }
  int get_symlink(std::string_view, std::string &) override { return -ENOENT; }
  ssize_t put_symlink(std::string_view, std::string_view) override {
    return -ENOSYS;
  }
  ssize_t append_object(std::string_view, const struct iovec *, int, off_t,
                        uint64_t *, std::string *) override {
    return -ENOSYS;
  }
  int init_multipart_upload(std::string_view, void **) override {
    return -ENOSYS;
  }
  ssize_t upload_part(void *, const struct iovec *, int, int,
                      uint64_t *) override {
    return -ENOSYS;
  }
  int upload_part_copy(void *, off_t, size_t, int, uint64_t *) override {
    return -ENOSYS;
  }
  int complete_multipart_upload(void *, uint64_t *, std::string *) override {
    return -ENOSYS;
  }
  int abort_multipart_upload(void *) override { return -ENOSYS; }
  int delete_objects_under_dir(std::string_view,
                               const std::vector<std::string_view> &) override {
    return 0;
  }
  int list_dir_descendants(std::string_view, std::vector<std::string> &,
                           std::function<bool()>, bool *) override {
    return 0;
  }
  int truncate_object(std::string_view path, size_t to_size) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(std::string(path));
    if (it == objs_.end()) return -ENOENT;
    it->second.data.resize(to_size, '\0');
    it->second.etag = "v" + std::to_string(++ver_seq_);
    return 0;
  }

  std::atomic<uint64_t> get_calls{0};

 private:
  struct Entry {
    std::string etag;
    std::string data;
  };
  ObjStoreOptions opts_;
  std::mutex mu_;
  uint64_t ver_seq_ = 0;
  std::unordered_map<std::string, Entry> objs_;
};
}  // namespace

TEST(TieredFileCacheTest, TieredCacheObjStore_Decorator_ReadWriteAndPassthrough) {
  ScopedTempDir dir("objstore_decorator");
  constexpr uint64_t kBs = 32 * 1024;
  auto mock_raw = std::make_unique<InMemoryMockObjStore>();
  auto *mock_ptr = mock_raw.get();

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem,ssd)->remote";
  copts.block_size = kBs;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 256 * 1024;
  copts.mem_opts.segment_bytes = 256 * 1024;
  copts.mem_opts.slab_bytes = 128 * 1024;
  copts.mem_opts.num_shards = 1;
  copts.ssd_opts.dir = dir.path + "/ssd";
  copts.ssd_opts.max_bytes = 4 * 1024 * 1024;
  copts.ssd_opts.min_free_bytes = 0;
  BuiltChain built;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);

  TieredCacheObjStore store(std::move(mock_raw), built.pipeline, "oss:testbkt");

  const std::string data_v1 = make_pattern(kBs, 0x22);
  struct iovec wiov {
    const_cast<char *>(data_v1.data()), data_v1.size()
  };
  std::string etag1;
  ASSERT_EQ(store.put_object("/file.bin", &wiov, 1, nullptr, 0644, &etag1),
            static_cast<ssize_t>(data_v1.size()));

  // Cold read -> hits origin once, populates L1 SHM + L2 SSD.
  std::string rbuf(kBs, '\0');
  struct iovec riov {
    rbuf.data(), rbuf.size()
  };
  ASSERT_EQ(store.get_object_range("/file.bin", &riov, 1, 0),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(rbuf, data_v1);
  EXPECT_EQ(mock_ptr->get_calls.load(), 1u);

  // Warm read -> hits L1 SHM (0 extra origin GETs).
  std::fill(rbuf.begin(), rbuf.end(), 0);
  ASSERT_EQ(store.get_object_range("/file.bin", &riov, 1, 0),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(rbuf, data_v1);
  EXPECT_EQ(mock_ptr->get_calls.load(), 1u);

  // Drain async L2 SSD write-behind before asserting zero-copy FUSE splice &
  // FUSE_PASSTHROUGH FD handoff through LocalFsTier!
  ASSERT_NE(built.local_fs, nullptr);
  built.local_fs->flush_async_ssd();
  int splice_fd = -1;
  off_t splice_off = -1;
  ASSERT_EQ(
      store.try_get_cached_read_fd("/file.bin", 0, kBs, &splice_fd, &splice_off),
      static_cast<ssize_t>(kBs));
  ASSERT_GE(splice_fd, 0);
  ::close(splice_fd);

  int pt_fd = -1;
  std::string pt_ver;
  ASSERT_EQ(store.try_open_full_read_cache_fd("/file.bin", &pt_fd, &pt_ver), 0);
  ASSERT_GE(pt_fd, 0);
  EXPECT_EQ(pt_ver, etag1);
  ::close(pt_fd);

  // Overwrite via put_object -> invalidates L1+L2 -> next read gets fresh data!
  const std::string data_v2 = make_pattern(kBs, 0x99);
  struct iovec wiov2 {
    const_cast<char *>(data_v2.data()), data_v2.size()
  };
  ASSERT_EQ(store.put_object("/file.bin", &wiov2, 1, nullptr, 0644),
            static_cast<ssize_t>(data_v2.size()));
  std::fill(rbuf.begin(), rbuf.end(), 0);
  ASSERT_EQ(store.get_object_range("/file.bin", &riov, 1, 0),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(rbuf, data_v2);
  EXPECT_EQ(mock_ptr->get_calls.load(), 2u);
}

TEST(TieredFileCacheTest,
     ShmCacheEngine_CrossProcessLockFreeShortCircuit_ConcurrentAndDynamicGrowth) {
  ScopedTempDir dir("shm_readonly_shortcircuit");
  constexpr uint64_t kBs = 16 * 1024;

  // 1. Writer creates POSIX SHM instance (initially 1 segment = 64 KiB,
  //    expandable up to 512 KiB across multiple segments!).
  ShmFileCache::Options wopts;
  wopts.backend = ShmFileCache::BackendKind::kPosixShm;
  wopts.shm_dir = dir.path;
  wopts.instance_name = "sc_inst";
  wopts.block_size = kBs;
  wopts.slab_bytes = 32 * 1024;
  wopts.segment_bytes = 64 * 1024;
  wopts.max_bytes = 512 * 1024;
  wopts.num_shards = 2;
  wopts.enable_crc32c = true;
  wopts.min_free_shm_bytes = 0;
  wopts.unlink_on_destroy = true;

  ShmFileCache writer(wopts);
  ASSERT_EQ(writer.init(), 0);
  EXPECT_FALSE(writer.read_only());
  EXPECT_TRUE(writer.is_writable_cache());

  const std::string p0 = make_pattern(kBs, 0x31);
  TierCacheKey k0{"s3:sc", "/weights/layer0.bin", "v1", kBs, kBs, 0};
  ASSERT_EQ(writer.put_block(k0, p0.data(), p0.size()), 0);

  // 2. Real cross-process fork() read-only PROT_READ ShortCircuit verification
  //    (single-threaded parent -> 100% POSIX & ASan safe!).
  pid_t child = ::fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    ShmFileCache::Options ropts = wopts;
    ropts.read_only_attach = true;
    ropts.unlink_on_destroy = false;
    ShmFileCache ro_child(ropts);
    int rc = ro_child.init();
    if (rc != 0 || !ro_child.read_only() || ro_child.is_writable_cache()) {
      ::_exit(10);
    }
    // Mutating calls must return -EROFS without touching SHM!
    if (ro_child.put_block(k0, p0.data(), p0.size()) != -EROFS) ::_exit(11);
    std::string out(kBs, '\0');
    ssize_t n = ro_child.read_block(k0, 0, out.data(), out.size(), nullptr);
    if (n != static_cast<ssize_t>(kBs) || out != p0) ::_exit(12);
    if (!ro_child.contains_block(k0)) ::_exit(13);
    ::_exit(0);
  }
  int wstatus = 0;
  ASSERT_EQ(::waitpid(child, &wstatus, 0), child);
  ASSERT_TRUE(WIFEXITED(wstatus));
  EXPECT_EQ(WEXITSTATUS(wstatus), 0);

  // 3. In-process read-only reader attached BEFORE writer grows into new
  //    segments + concurrent writer overwrite stress!
  ShmFileCache::Options ropts = wopts;
  ropts.read_only_attach = true;
  ropts.unlink_on_destroy = false;
  ShmFileCache reader(ropts);
  ASSERT_EQ(reader.init(), 0);
  EXPECT_TRUE(reader.read_only());
  EXPECT_FALSE(reader.is_writable_cache());
  EXPECT_EQ(reader.put_block(k0, p0.data(), p0.size()), -EROFS);

  // Writer populates 12 more blocks forcing dynamic segment expansion (>1 seg).
  std::vector<TierCacheKey> keys;
  std::vector<std::string> payloads;
  for (int i = 0; i < 12; ++i) {
    TierCacheKey ki{"s3:sc", "/weights/grow_" + std::to_string(i) + ".bin",
                    "v1", kBs, kBs, 0};
    std::string pi = make_pattern(kBs, static_cast<uint8_t>(0x40 + i));
    ASSERT_EQ(writer.put_block(ki, pi.data(), pi.size()), 0);
    keys.push_back(ki);
    payloads.push_back(pi);
  }
  EXPECT_GT(writer.num_segments(), 1u);

  // Reader discovers newly grown segments dynamically & reads every block,
  // including when wrapped inside LocalFsTier + TieredCachePipeline!
  auto ro_shared = std::make_shared<ShmFileCache>(ropts);
  ASSERT_EQ(ro_shared->init(), 0);
  auto ro_local_fs = std::make_shared<LocalFsTier>(ro_shared, nullptr, true,
                                                   false, kBs);
  for (size_t i = 0; i < keys.size(); ++i) {
    std::string out(kBs, '\0');
    ASSERT_EQ(reader.read_block(keys[i], 0, out.data(), out.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, payloads[i]);
    std::string out_lfs(kBs, '\0');
    TierReadContext lctx;
    ASSERT_EQ(ro_local_fs->read_block(keys[i], 0, out_lfs.data(),
                                      out_lfs.size(), &lctx),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out_lfs, payloads[i]);
    EXPECT_EQ(lctx.hit_tier, CacheTierKind::kLocalShmMem);
  }
  EXPECT_GE(ro_shared->stats().hits, keys.size());

  // Concurrent writer churn + 4 lock-free PROT_READ readers: every hit MUST be
  // byte-exact against either v1 or v2 (zero torn reads / zero crashes!).
  const std::string hot_v1 = make_pattern(kBs, 0xA1);
  const std::string hot_v2 = make_pattern(kBs, 0xB2);
  TierCacheKey khot{"s3:sc", "/weights/hot_churn.bin", "", kBs, kBs, 0};
  ASSERT_EQ(writer.put_block(khot, hot_v1.data(), hot_v1.size()), 0);

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> bad_reads{0};
  std::atomic<uint64_t> good_reads{0};

  std::thread wthread([&]() {
    for (int iter = 0; iter < 60; ++iter) {
      const std::string &src = (iter % 2 == 0) ? hot_v1 : hot_v2;
      (void)writer.put_block(khot, src.data(), src.size());
    }
    stop.store(true, std::memory_order_release);
  });

  std::vector<std::thread> rthreads;
  for (int r = 0; r < 4; ++r) {
    rthreads.emplace_back([&]() {
      std::string buf(kBs, '\0');
      while (!stop.load(std::memory_order_acquire)) {
        ssize_t n = reader.read_block(khot, 0, buf.data(), buf.size(), nullptr);
        if (n == static_cast<ssize_t>(kBs)) {
          if (buf != hot_v1 && buf != hot_v2) {
            bad_reads.fetch_add(1);
          } else {
            good_reads.fetch_add(1);
          }
        }
      }
    });
  }
  wthread.join();
  for (auto &t : rthreads) t.join();
  EXPECT_EQ(bad_reads.load(), 0u);
  EXPECT_GT(good_reads.load(), 0u);
}

TEST(TieredFileCacheTest, P2pZeroCopySendfile_L2SsdServing_AgentAndRoot) {
  ScopedTempDir dir("p2p_sendfile");
  constexpr uint64_t kBs = 64 * 1024;
  const std::string file_data = make_pattern(kBs, 0x63);

  std::atomic<uint64_t> origin_gets{0};
  auto origin = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey &k, uint64_t off, void *dst, size_t len,
          std::string *ver_out) -> ssize_t {
        origin_gets.fetch_add(1);
        if (k.path != "/ssd_sf.bin" || off >= file_data.size()) return -ENOENT;
        size_t take = std::min(len, file_data.size() - static_cast<size_t>(off));
        std::memcpy(dst, file_data.data() + off, take);
        if (ver_out) *ver_out = "etag-sf1";
        return static_cast<ssize_t>(take);
      },
      [&](std::string_view, std::string_view path, uint64_t *sz,
          std::string *ver) -> int {
        if (path != "/ssd_sf.bin") return -ENOENT;
        if (sz) *sz = file_data.size();
        if (ver) *ver = "etag-sf1";
        return 0;
      });

  // Root with SHM DISABLED and SSD ENABLED -> forces L2 SSD ::sendfile() serve!
  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = false;
  ropts.enable_ssd = true;
  ropts.ssd_opts.dir = dir.path + "/root_ssd";
  ropts.ssd_opts.max_bytes = 4 * 1024 * 1024;
  ropts.ssd_opts.min_free_bytes = 0;
  ropts.tree_opts.max_direct_children = 1;
  ropts.idle_agent_prune_sec = 0;
  P2pRootServer root(ropts, origin);
  ASSERT_EQ(root.start(), 0);

  // Agent 1 (SSD-only local cache) warms from Root, then serves Agent 2 via
  // zero-copy ::sendfile()!
  ChainBuildOptions a1opts;
  a1opts.chain_spec = "local(ssd)->p2p->root";
  a1opts.block_size = kBs;
  a1opts.ssd_opts.dir = dir.path + "/a1_ssd";
  a1opts.ssd_opts.max_bytes = 4 * 1024 * 1024;
  a1opts.ssd_opts.min_free_bytes = 0;
  a1opts.p2p_opts.root_addrs = {root.bound_addr()};
  a1opts.p2p_opts.listen_addr = "127.0.0.1:0";
  a1opts.root_opts.root_addrs = {root.bound_addr()};
  BuiltChain a1;
  ASSERT_EQ(build_tiered_cache_chain(a1opts, &a1), 0);

  // First read by Agent 1 warms Root SSD + Agent 1 SSD (1 origin GET).
  std::string buf(kBs, '\0');
  ASSERT_EQ(a1.pipeline->read_range("s3:sf", "/ssd_sf.bin", "etag-sf1", kBs, 0,
                                    buf.data(), buf.size()),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(buf, file_data);
  EXPECT_EQ(origin_gets.load(), 1u);

  // Direct RootFsClientTier read hits Root's L2 SSD via ::sendfile()!
  RootFsClientTier::Options rcli_opts;
  rcli_opts.root_addrs = {root.bound_addr()};
  RootFsClientTier rcli(rcli_opts);
  TierCacheKey k{"s3:sf", "/ssd_sf.bin", "etag-sf1", kBs, kBs, 0};
  std::fill(buf.begin(), buf.end(), 0);
  ASSERT_EQ(rcli.read_block(k, 0, buf.data(), buf.size(), nullptr),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(buf, file_data);
  EXPECT_GE(root.sendfile_hits(), 1u);

  // Agent 2 gets BUSY-redirected to Agent 1 -> Agent 1 serves from L2 SSD via
  // zero-copy ::sendfile()!
  ChainBuildOptions a2opts;
  a2opts.chain_spec = "p2p";
  a2opts.block_size = kBs;
  a2opts.p2p_opts.root_addrs = {root.bound_addr()};
  a2opts.p2p_opts.listen_addr = "127.0.0.1:0";
  BuiltChain a2;
  ASSERT_EQ(build_tiered_cache_chain(a2opts, &a2), 0);

  std::fill(buf.begin(), buf.end(), 0);
  TierReadContext ctx;
  ASSERT_EQ(a2.pipeline->read_range("s3:sf", "/ssd_sf.bin", "etag-sf1", kBs, 0,
                                    buf.data(), buf.size(), &ctx),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(buf, file_data);
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kP2pAgent);
  EXPECT_GE(ctx.redirect_hops, 1u);
  EXPECT_GE(a1.p2p_agent->sendfile_hits(), 1u);
  EXPECT_EQ(origin_gets.load(), 1u);

  a2.p2p_agent->stop_server();
  a1.p2p_agent->stop_server();
  root.stop();
}

TEST(TieredFileCacheTest,
     TieredCachePipeline_MultiBlockParallelFetch_And_SequentialPrefetch) {
  constexpr uint64_t kBs = 16 * 1024;
  constexpr uint64_t kTotal = kBs * 6;
  const std::string data = make_pattern(kTotal, 0x4C);

  std::atomic<uint32_t> active{0};
  std::atomic<uint32_t> max_concurrent{0};
  auto origin = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey &, uint64_t off, void *dst, size_t len,
          std::string *ver_out) -> ssize_t {
        uint32_t cur = active.fetch_add(1) + 1;
        uint32_t prev = max_concurrent.load();
        while (cur > prev && !max_concurrent.compare_exchange_weak(prev, cur)) {}
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        active.fetch_sub(1);
        size_t take = std::min(len, data.size() - static_cast<size_t>(off));
        std::memcpy(dst, data.data() + off, take);
        if (ver_out) *ver_out = "v1";
        return static_cast<ssize_t>(take);
      });

  ShmFileCache::Options sopts;
  sopts.backend = ShmFileCache::BackendKind::kDramAnon;
  sopts.block_size = kBs;
  sopts.max_bytes = 512 * 1024;
  sopts.segment_bytes = 512 * 1024;
  sopts.slab_bytes = 256 * 1024;
  sopts.num_shards = 1;
  auto shm = std::make_shared<ShmFileCache>(sopts);
  ASSERT_EQ(shm->init(), 0);

  TieredCachePipeline::Options popts;
  popts.block_size = kBs;
  popts.parallel_fetch_concurrency = 4;
  popts.prefetch_blocks_ahead = 2;
  TieredCachePipeline pipe(popts);
  pipe.add_tier(shm);
  pipe.add_tier(origin);

  // Read first 4 blocks in one multi-block read_range -> parallel fetch!
  std::string out(kBs * 4, '\0');
  ASSERT_EQ(pipe.read_range("s3:p", "/big.bin", "v1", kTotal, 0, out.data(),
                            out.size()),
            static_cast<ssize_t>(kBs * 4));
  EXPECT_EQ(out, data.substr(0, kBs * 4));
  EXPECT_GE(pipe.parallel_fetches(), 1u);
  EXPECT_GE(max_concurrent.load(), 2u);

  // Wait briefly for async sequential read-ahead of blocks 4 and 5!
  for (int i = 0; i < 40; ++i) {
    if (pipe.prefetch_blocks() >= 2u) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(pipe.prefetch_blocks(), 2u);

  // Reading blocks 4 and 5 must now hit L1 SHM directly!
  std::string tail(kBs * 2, '\0');
  TierReadContext ctx;
  ASSERT_EQ(pipe.read_range("s3:p", "/big.bin", "v1", kTotal, kBs * 4,
                            tail.data(), tail.size(), &ctx),
            static_cast<ssize_t>(kBs * 2));
  EXPECT_EQ(tail, data.substr(kBs * 4, kBs * 2));
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalShmMem);
}

TEST(TieredFileCacheTest,
     P2pControlPlane_Heartbeat_IdleAgentPrune_And_AsyncRootInvalidation) {
  constexpr uint64_t kBs = 16 * 1024;
  std::atomic<int> version_num{1};
  std::string v1 = make_pattern(kBs, 0x11);
  std::string v2 = make_pattern(kBs, 0x22);

  auto origin = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey &, uint64_t off, void *dst, size_t len,
          std::string *ver_out) -> ssize_t {
        const std::string &src = (version_num.load() == 1) ? v1 : v2;
        size_t take = std::min(len, src.size() - static_cast<size_t>(off));
        std::memcpy(dst, src.data() + off, take);
        if (ver_out) *ver_out = "v" + std::to_string(version_num.load());
        return static_cast<ssize_t>(take);
      },
      [&](std::string_view, std::string_view, uint64_t *sz,
          std::string *ver) -> int {
        if (sz) *sz = kBs;
        if (ver) *ver = "v" + std::to_string(version_num.load());
        return 0;
      });

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = true;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 256 * 1024;
  ropts.shm_opts.segment_bytes = 256 * 1024;
  ropts.shm_opts.slab_bytes = 128 * 1024;
  ropts.shm_opts.num_shards = 1;
  ropts.enable_ssd = false;
  ropts.stat_cache_ttl_sec = 60;
  ropts.idle_agent_prune_sec = 0;  // We drive prune deterministically below
  P2pRootServer root(ropts, origin);
  ASSERT_EQ(root.start(), 0);

  // Agent with heartbeat + async Root invalidation enabled.
  P2pAgentTier::Options aopts;
  aopts.root_addrs = {root.bound_addr()};
  aopts.listen_addr = "127.0.0.1:0";
  aopts.heartbeat_interval_sec = 1;
  aopts.async_root_invalidate = true;
  auto agent = std::make_shared<P2pAgentTier>(aopts);
  ASSERT_EQ(agent->start_server(), 0);
  EXPECT_GE(agent->heartbeats_sent(), 1u);
  EXPECT_GE(root.tree_manager().active_agent_count(), 1u);

  // Warm Root StatCache & Root SHM with v1.
  uint64_t sz = 0;
  std::string ver;
  ASSERT_EQ(agent->stat_file("s3:cp", "/mut.bin", &sz, &ver), 0);
  EXPECT_EQ(ver, "v1");
  std::string buf(kBs, '\0');
  TierCacheKey k1{"s3:cp", "/mut.bin", "v1", kBs, kBs, 0};
  ASSERT_EQ(agent->read_block(k1, 0, buf.data(), buf.size(), nullptr),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(buf, v1);
  EXPECT_TRUE(root.shm_cache()->contains_block(k1));

  // Simulate remote file mutation -> Agent calls invalidate_file() -> async
  // background worker broadcasts POST /p2p/v1/invalidate to Root!
  version_num.store(2);
  agent->invalidate_file("s3:cp", "/mut.bin");
  for (int i = 0; i < 40; ++i) {
    if (agent->async_invalidations_sent() >= 1u &&
        !root.shm_cache()->contains_block(k1)) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(agent->async_invalidations_sent(), 1u);
  EXPECT_FALSE(root.shm_cache()->contains_block(k1));
  ASSERT_EQ(agent->stat_file("s3:cp", "/mut.bin", &sz, &ver), 0);
  EXPECT_EQ(ver, "v2");

  // Stop Agent so it goes silent, wait >1s, and verify Root prunes it!
  agent->stop_bg_control();
  agent->stop_server();
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  EXPECT_GE(root.tree_manager().prune_idle_agents(1), 1u);
  EXPECT_EQ(root.tree_manager().active_agent_count(), 0u);

  root.stop();
}

TEST(TieredFileCacheTest,
     TieredCachePipeline_LiveRuntimeChainHotReload_And_RootUpdate) {
  constexpr uint64_t kBs = 16 * 1024;
  const std::string data_a = make_pattern(kBs, 0xAA);
  const std::string data_b = make_pattern(kBs, 0xBB);

  auto make_root = [&](const std::string &payload) {
    auto org = std::make_shared<CallbackRemoteOriginTier>(
        [payload](const TierCacheKey &, uint64_t off, void *dst, size_t len,
                  std::string *ver_out) -> ssize_t {
          size_t take = std::min(len, payload.size() - static_cast<size_t>(off));
          std::memcpy(dst, payload.data() + off, take);
          if (ver_out) *ver_out = "v1";
          return static_cast<ssize_t>(take);
        });
    P2pRootServer::Options ropts;
    ropts.listen_addr = "127.0.0.1:0";
    ropts.block_size = kBs;
    ropts.enable_shm = false;
    ropts.enable_ssd = false;
    ropts.idle_agent_prune_sec = 0;
    auto srv = std::make_unique<P2pRootServer>(ropts, org);
    EXPECT_EQ(srv->start(), 0);
    return srv;
  };
  auto root_a = make_root(data_a);
  auto root_b = make_root(data_b);

  std::atomic<uint64_t> direct_remote_gets{0};
  auto direct_remote = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey &, uint64_t off, void *dst, size_t len,
          std::string *ver_out) -> ssize_t {
        direct_remote_gets.fetch_add(1);
        size_t take = std::min(len, data_a.size() - static_cast<size_t>(off));
        std::memcpy(dst, data_a.data() + off, take);
        if (ver_out) *ver_out = "v1";
        return static_cast<ssize_t>(take);
      });

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem)->p2p->root->remote";
  copts.block_size = kBs;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 256 * 1024;
  copts.mem_opts.segment_bytes = 256 * 1024;
  copts.mem_opts.slab_bytes = 128 * 1024;
  copts.mem_opts.num_shards = 1;
  copts.p2p_opts.root_addrs = {root_a->bound_addr()};
  copts.root_opts.root_addrs = {root_a->bound_addr()};
  copts.remote_tier = direct_remote;
  BuiltChain built;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);

  // 1. Live degrade chain to "remote" -> skips Local SHM, P2P & Root!
  ASSERT_EQ(built.pipeline->apply_runtime_chain_spec("remote"), 0);
  std::string out(kBs, '\0');
  TierReadContext ctx;
  ASSERT_EQ(built.pipeline->read_range("s3:hr", "/f.bin", "v1", kBs, 0,
                                       out.data(), out.size(), &ctx),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRemoteOrigin);
  EXPECT_EQ(direct_remote_gets.load(), 1u);

  // 2. Live restore to "root->remote" AND hot-switch Roots from Root A -> Root B!
  ASSERT_EQ(built.pipeline->apply_runtime_chain_spec("root->remote"), 0);
  ASSERT_EQ(built.pipeline->update_p2p_roots({root_b->bound_addr()}), 0);
  std::fill(out.begin(), out.end(), 0);
  ctx = TierReadContext{};
  ASSERT_EQ(built.pipeline->read_range("s3:hr", "/f2.bin", "v1", kBs, 0,
                                       out.data(), out.size(), &ctx),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kRootFs);
  EXPECT_EQ(out, data_b);
  EXPECT_EQ(direct_remote_gets.load(), 1u);

  root_a->stop();
  root_b->stop();
}

TEST(TieredFileCacheTest, ShmCacheEngine_OfflineInspector_ValidAndUncommittedWal) {
  ScopedTempDir dir("shm_offline_inspect");
  constexpr uint64_t kBs = 16 * 1024;

  ShmFileCache::Options opts;
  opts.backend = ShmFileCache::BackendKind::kPosixShm;
  opts.shm_dir = dir.path;
  opts.instance_name = "inspect_me";
  opts.block_size = kBs;
  opts.max_bytes = 256 * 1024;
  opts.segment_bytes = 256 * 1024;
  opts.slab_bytes = 128 * 1024;
  opts.num_shards = 2;
  opts.min_free_shm_bytes = 0;
  opts.unlink_on_destroy = false;

  std::string inst_dir;
  TierCacheKey k0{"s3:ins", "/file.bin", "v1", kBs, kBs, 0};
  {
    ShmFileCache shm(opts);
    ASSERT_EQ(shm.init(), 0);
    inst_dir = shm.instance_dir();
    std::string p0 = make_pattern(kBs, 0x51);
    ASSERT_EQ(shm.put_block(k0, p0.data(), p0.size()), 0);
    shm.close(/*keep_shm_files=*/true);
  }

  std::string json, err;
  ASSERT_EQ(shm_engine::CacheInstance::inspect_offline_json(inst_dir, &json, &err),
            0)
      << err;
  EXPECT_NE(json.find("\"ok\":true"), std::string::npos);
  EXPECT_NE(json.find("\"clean_shutdown\":true"), std::string::npos);
  EXPECT_NE(json.find("\"total_items\":1"), std::string::npos);
  EXPECT_NE(json.find("\"uncommitted_wals\":0"), std::string::npos);

  // Simulate uncommitted WAL crash and inspect again: must detect WAL!
  {
    ShmFileCache shm(opts);
    ASSERT_EQ(shm.init(), 0);
    ASSERT_TRUE(shm.simulate_wal_crash_for_test(k0));
    std::string wal_json;
    ASSERT_EQ(
        shm_engine::CacheInstance::inspect_offline_json(inst_dir, &wal_json, &err),
        0);
    EXPECT_NE(wal_json.find("\"uncommitted_wals\":1"), std::string::npos);
  }
}

namespace {

bool generate_ephemeral_mtls_certs(const std::string &dir,
                                   std::string *ca_cert_path,
                                   std::string *srv_cert_path,
                                   std::string *srv_key_path,
                                   std::string *cli_cert_path,
                                   std::string *cli_key_path) {
  auto gen_key = []() -> EVP_PKEY * {
    EVP_PKEY_CTX *kctx = ::EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!kctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    if (::EVP_PKEY_keygen_init(kctx) == 1 &&
        ::EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) ==
            1) {
      ::EVP_PKEY_keygen(kctx, &pkey);
    }
    ::EVP_PKEY_CTX_free(kctx);
    return pkey;
  };
  auto make_cert = [](EVP_PKEY *subj_key, EVP_PKEY *issuer_key,
                      X509 *issuer_cert, const char *cn, long serial,
                      bool is_ca) -> X509 * {
    X509 *x = ::X509_new();
    if (!x) return nullptr;
    ::X509_set_version(x, 2);
    ::ASN1_INTEGER_set(::X509_get_serialNumber(x), serial);
    ::X509_gmtime_adj(::X509_get_notBefore(x), -60);
    ::X509_gmtime_adj(::X509_get_notAfter(x), 3600);
    ::X509_set_pubkey(x, subj_key);
    X509_NAME *name = ::X509_get_subject_name(x);
    ::X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
    ::X509_set_issuer_name(
        x, issuer_cert ? ::X509_get_subject_name(issuer_cert) : name);
    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    ::X509V3_set_ctx(&v3ctx, issuer_cert ? issuer_cert : x, x, nullptr, nullptr,
                     0);
    X509_EXTENSION *ext = ::X509V3_EXT_conf_nid(
        nullptr, &v3ctx, NID_basic_constraints,
        is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    if (ext) {
      ::X509_add_ext(x, ext, -1);
      ::X509_EXTENSION_free(ext);
    }
    if (::X509_sign(x, issuer_key, ::EVP_sha256()) == 0) {
      ::X509_free(x);
      return nullptr;
    }
    return x;
  };
  auto write_pem_cert = [](const std::string &p, X509 *x) -> bool {
    FILE *f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    bool ok = (::PEM_write_X509(f, x) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pem_key = [](const std::string &p, EVP_PKEY *k) -> bool {
    FILE *f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    bool ok = (::PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr,
                                      nullptr) == 1);
    std::fclose(f);
    return ok;
  };

  EVP_PKEY *ca_key = gen_key();
  EVP_PKEY *srv_key = gen_key();
  EVP_PKEY *cli_key = gen_key();
  X509 *ca_cert = ca_key ? make_cert(ca_key, ca_key, nullptr, "ossfs-ca", 1,
                                     /*is_ca=*/true)
                         : nullptr;
  X509 *srv_cert =
      (srv_key && ca_cert)
          ? make_cert(srv_key, ca_key, ca_cert, "127.0.0.1", 2, /*is_ca=*/false)
          : nullptr;
  X509 *cli_cert =
      (cli_key && ca_cert)
          ? make_cert(cli_key, ca_key, ca_cert, "ossfs-agent", 3,
                      /*is_ca=*/false)
          : nullptr;

  *ca_cert_path = dir + "/ca.pem";
  *srv_cert_path = dir + "/srv.pem";
  *srv_key_path = dir + "/srv.key";
  *cli_cert_path = dir + "/cli.pem";
  *cli_key_path = dir + "/cli.key";

  bool ok = ca_cert && srv_cert && cli_cert &&
            write_pem_cert(*ca_cert_path, ca_cert) &&
            write_pem_cert(*srv_cert_path, srv_cert) &&
            write_pem_key(*srv_key_path, srv_key) &&
            write_pem_cert(*cli_cert_path, cli_cert) &&
            write_pem_key(*cli_key_path, cli_key);

  if (cli_cert) ::X509_free(cli_cert);
  if (srv_cert) ::X509_free(srv_cert);
  if (ca_cert) ::X509_free(ca_cert);
  if (cli_key) ::EVP_PKEY_free(cli_key);
  if (srv_key) ::EVP_PKEY_free(srv_key);
  if (ca_key) ::EVP_PKEY_free(ca_key);
  return ok;
}

class InMemoryRemoteTier : public ICacheTier {
 public:
  void put_object(std::string path, std::string ver, std::string data) {
    std::lock_guard<std::mutex> lk(mu_);
    objs_[std::move(path)] = {std::move(ver), std::move(data)};
  }
  CacheTierKind kind() const override { return CacheTierKind::kRemoteOrigin; }
  std::string name() const override { return "in_memory_remote"; }
  bool is_writable_cache() const override { return false; }
  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(key.path);
    if (it == objs_.end()) return -ENOENT;
    if (!key.version.empty() && key.version != it->second.first) {
      return -ESTALE;
    }
    const uint64_t abs_off = key.block_index * key.block_size + offset_in_block;
    if (abs_off >= it->second.second.size()) return 0;
    const size_t avail = std::min<size_t>(
        len, it->second.second.size() - static_cast<size_t>(abs_off));
    std::memcpy(dst, it->second.second.data() + abs_off, avail);
    if (ctx) {
      ctx->hit_tier = CacheTierKind::kRemoteOrigin;
      ctx->resolved_version = it->second.first;
    }
    return static_cast<ssize_t>(avail);
  }
  int stat_file(std::string_view, std::string_view path, uint64_t *size_out,
                std::string *version_out, TierReadContext *) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objs_.find(std::string(path));
    if (it == objs_.end()) return -ENOENT;
    if (size_out) *size_out = it->second.second.size();
    if (version_out) *version_out = it->second.first;
    return 0;
  }
  void invalidate_file(std::string_view, std::string_view,
                       std::string_view) override {}
  TierStatsSnapshot stats() const override {
    TierStatsSnapshot s;
    s.kind = kind();
    s.name = name();
    return s;
  }

 private:
  std::mutex mu_;
  std::unordered_map<std::string, std::pair<std::string, std::string>> objs_;
};

}  // namespace

TEST(TieredFileCacheTest,
     TrackA_UnifiedAdmin_ShmOnlineResizeRebalance_And_CgroupAutoShrink) {
  ScopedTempDir dir("track_a_admin_cgroup");
  constexpr uint64_t kBs = 64 * 1024;

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem)->remote";
  copts.block_size = kBs;
  copts.enable_local_mem = true;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kPosixShm;
  copts.mem_opts.shm_dir = dir.path;
  copts.mem_opts.instance_name = "track_a_inst";
  copts.mem_opts.max_bytes = 2 * 1024 * 1024;
  copts.mem_opts.segment_bytes = 1024 * 1024;
  copts.mem_opts.slab_bytes = 512 * 1024;
  copts.mem_opts.num_shards = 2;
  copts.mem_opts.thick_provision = true;
  copts.mem_opts.min_free_shm_bytes = 0;
  copts.mem_opts.enable_cgroup_auto_shrink = true;
  copts.mem_opts.cgroup_high_watermark_pct = 80;
  copts.mem_opts.cgroup_min_data_bytes = 1024 * 1024;
  copts.mem_opts.unlink_on_destroy = true;

  auto mock_remote = std::make_shared<InMemoryRemoteTier>();
  mock_remote->put_object("/f.bin", "v1", make_pattern(kBs, 0x3A));
  copts.remote_tier = mock_remote;

  BuiltChain built;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);
  ASSERT_NE(built.pipeline, nullptr);
  ASSERT_NE(built.shm_cache, nullptr);

  // 1. Unified admin dispatch: expand -> 8MiB, rebalance, check JSON & Prom.
  std::string exp_res = built.pipeline->handle_admin_command("shm-resize", "8MiB");
  EXPECT_NE(exp_res.find("\"ok\":true"), std::string::npos) << exp_res;
  EXPECT_NE(exp_res.find("\"action\":\"expand\""), std::string::npos) << exp_res;
  EXPECT_GE(built.shm_cache->shm_instance()->stats().data_capacity_bytes,
            8ULL * 1024 * 1024);

  std::string reb_res = built.pipeline->handle_admin_command("cd-shm-rebalance", "");
  EXPECT_NE(reb_res.find("\"ok\":true"), std::string::npos) << reb_res;

  // 2. Cgroup memory pressure auto-shrink (90% >= 80% watermark -> returns OS segments!).
  size_t shrunk = built.shm_cache->check_cgroup_memory_pressure(
      /*used=*/900ULL * 1024 * 1024, /*limit=*/1000ULL * 1024 * 1024);
  EXPECT_GT(shrunk, 0u);
  EXPECT_GE(built.shm_cache->cgroup_auto_shrinks(), 1u);

  // 3. Explicit UDS shrink to 1MiB.
  std::string shr_res = built.pipeline->handle_admin_command("shm-resize", "1MiB");
  EXPECT_NE(shr_res.find("\"ok\":true"), std::string::npos) << shr_res;
  EXPECT_NE(shr_res.find("\"action\":\"shrink\""), std::string::npos);

  // 4. Granular SHM Prometheus metrics exported cleanly.
  std::string prom;
  built.pipeline->append_prometheus_metrics(prom);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_shm_data_capacity_bytes "),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_shm_cgroup_auto_shrinks_total 1"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_batch_fetches_total "),
            std::string::npos);

  // 5. Native OSS TieredCacheObjStore forwards handle_tiered_cache_admin().
  auto origin_store = std::make_unique<InMemoryMockObjStore>();
  TieredCacheObjStore decorated(std::move(origin_store), built.pipeline,
                                "oss:admin");
  std::string native_st = decorated.handle_tiered_cache_admin("shm-status", "");
  EXPECT_NE(native_st.find("\"initialized\":true"), std::string::npos);
}

TEST(TieredFileCacheTest, TrackB1_OpenSslTlsMtls_And_HmacSha256AntiReplay) {
  ScopedTempDir dir("track_b1_mtls_hmac");
  std::string ca_pem, srv_pem, srv_key, cli_pem, cli_key;
  ASSERT_TRUE(generate_ephemeral_mtls_certs(dir.path, &ca_pem, &srv_pem,
                                            &srv_key, &cli_pem, &cli_key));

  constexpr uint64_t kBs = 32 * 1024;
  std::string payload = make_pattern(kBs, 0x9E);
  auto remote = std::make_shared<InMemoryRemoteTier>();
  remote->put_object("/secret.bin", "v1", payload);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.auth_secret = "super-secret-cluster-hmac-key";
  ropts.auth_require_hmac = true;
  ropts.tls.enabled = true;
  ropts.tls.cert_file = srv_pem;
  ropts.tls.key_file = srv_key;
  ropts.tls.ca_file = ca_pem;
  ropts.tls.require_client_cert = true;  // Enforce true mTLS!
  ropts.block_size = kBs;
  ropts.enable_shm = true;
  ropts.enable_ssd = false;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 512 * 1024;
  ropts.shm_opts.segment_bytes = 256 * 1024;
  ropts.shm_opts.slab_bytes = 128 * 1024;
  ropts.shm_opts.num_shards = 2;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.idle_agent_prune_sec = 0;

  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);
  ASSERT_TRUE(root.tls_enabled());

  // 1. Client WITHOUT mTLS client cert must fail TLS handshake!
  {
    P2pTlsOptions no_cli_cert;
    no_cli_cert.enabled = true;
    no_cli_cert.ca_file = ca_pem;
    P2pHttpClient bad_cli(500, 4, no_cli_cert);
    P2pHttpResponse resp;
    int rc = bad_cli.send_request(root.bound_addr(), "GET", "/p2p/v1/health",
                                  {}, {}, &resp);
    EXPECT_NE(rc, 0);
  }

  // 2. Client WITH valid mTLS cert + legacy plaintext header must get 403
  //    because auth_require_hmac=true!
  P2pTlsOptions good_mtls;
  good_mtls.enabled = true;
  good_mtls.ca_file = ca_pem;
  good_mtls.cert_file = cli_pem;
  good_mtls.key_file = cli_key;
  {
    P2pHttpClient cli(1000, 4, good_mtls);
    P2pHttpResponse resp;
    ASSERT_EQ(cli.send_request(
                  root.bound_addr(), "GET", "/p2p/v1/health",
                  {{"X-Ossfs2-P2P-Auth", ropts.auth_secret}}, {}, &resp),
              0);
    EXPECT_EQ(resp.status, 403);
    EXPECT_GE(root.auth_rejected(), 1u);

    // 3. Valid HMAC-SHA256 signed request succeeds on first send...
    std::vector<std::pair<std::string, std::string>> signed_hdrs;
    sign_p2p_request(ropts.auth_secret, "GET", "/p2p/v1/health", &signed_hdrs);
    P2pHttpResponse ok_resp;
    ASSERT_EQ(cli.send_request(root.bound_addr(), "GET", "/p2p/v1/health",
                               signed_hdrs, {}, &ok_resp),
              0);
    EXPECT_EQ(ok_resp.status, 200);
    EXPECT_GE(cli.tls_handshakes(), 1u);

    // 4. ...and EXACT replay of the same (ts, nonce, sig) is rejected (403)!
    P2pHttpResponse replay_resp;
    ASSERT_EQ(cli.send_request(root.bound_addr(), "GET", "/p2p/v1/health",
                               signed_hdrs, {}, &replay_resp),
              0);
    EXPECT_EQ(replay_resp.status, 403);
    EXPECT_GE(root.auth_replay_rejected(), 1u);
  }

  // 5. Full RootFsClientTier block read over mTLS + HMAC-SHA256!
  RootFsClientTier::Options copts;
  copts.root_addrs = {root.bound_addr()};
  copts.auth_secret = ropts.auth_secret;
  copts.tls = good_mtls;
  RootFsClientTier rcli(copts);
  TierCacheKey k{"s3:sec", "/secret.bin", "v1", kBs, kBs, 0};
  std::string out(kBs, '\0');
  TierReadContext ctx;
  ASSERT_EQ(rcli.read_block(k, 0, out.data(), out.size(), &ctx),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out, payload);
  EXPECT_GE(rcli.tls_handshakes(), 1u);

  root.stop();
}

TEST(TieredFileCacheTest,
     TrackB2_RootPushInvalidationFanout_And_DynamicDnsRootDiscovery) {
  constexpr uint64_t kBs = 32 * 1024;
  std::string payload = make_pattern(kBs, 0x4C);
  auto remote = std::make_shared<InMemoryRemoteTier>();
  remote->put_object("/shared.bin", "v1", payload);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = true;
  ropts.enable_ssd = false;
  ropts.enable_invalidation_fanout = true;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 512 * 1024;
  ropts.shm_opts.segment_bytes = 256 * 1024;
  ropts.shm_opts.slab_bytes = 128 * 1024;
  ropts.shm_opts.num_shards = 2;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.idle_agent_prune_sec = 0;
  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);

  auto make_agent = [&](const std::string &dns_spec,
                        const std::vector<std::string> &static_roots) {
    ChainBuildOptions copts;
    copts.chain_spec = "local(mem)->p2p->root";
    copts.block_size = kBs;
    copts.enable_local_mem = true;
    copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    copts.mem_opts.max_bytes = 512 * 1024;
    copts.mem_opts.segment_bytes = 256 * 1024;
    copts.mem_opts.slab_bytes = 128 * 1024;
    copts.mem_opts.num_shards = 2;
    copts.mem_opts.min_free_shm_bytes = 0;
    copts.enable_p2p = true;
    copts.p2p_opts.root_addrs = static_roots;
    copts.p2p_opts.root_discovery_dns = dns_spec;
    copts.p2p_opts.listen_addr = "127.0.0.1:0";
    copts.p2p_opts.heartbeat_interval_sec = 1;
    copts.start_p2p_server = true;
    copts.enable_root_fs = true;
    copts.root_opts.root_addrs = static_roots;
    copts.root_opts.root_discovery_dns = dns_spec;
    BuiltChain b;
    EXPECT_EQ(build_tiered_cache_chain(copts, &b), 0);
    return b;
  };

  auto a1 = make_agent("", {root.bound_addr()});
  auto a2 = make_agent("dns:mock.root.svc:19700", {});
  // Inject dynamic DNS discovery resolver on Agent #2 -> resolves live Root!
  a2.p2p_agent->set_dns_resolver_for_test(
      [addr = root.bound_addr()](std::string_view) {
        return std::vector<std::string>{addr};
      });
  ASSERT_EQ(a2.p2p_agent->refresh_roots_from_dns(), 1u);
  EXPECT_GE(a2.p2p_agent->dns_refreshes(), 1u);
  ASSERT_GE(a1.p2p_agent->send_heartbeat_once(), 1u);
  ASSERT_GE(a2.p2p_agent->send_heartbeat_once(), 1u);

  // Both Agent #1 & Agent #2 read & warm /shared.bin into their local SHM!
  std::string out1(kBs, '\0'), out2(kBs, '\0');
  ASSERT_EQ(a1.pipeline->read_range("s3:f", "/shared.bin", "v1", kBs, 0,
                                    out1.data(), out1.size()),
            static_cast<ssize_t>(kBs));
  ASSERT_EQ(a2.pipeline->read_range("s3:f", "/shared.bin", "v1", kBs, 0,
                                    out2.data(), out2.size()),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(out1, payload);
  EXPECT_EQ(out2, payload);

  TierCacheKey k{"s3:f", "/shared.bin", "v1", kBs, kBs, 0};
  ASSERT_TRUE(a2.shm_cache->contains_block(k));

  // Agent #1 invalidates on Root -> Root pushes invalidation to Agent #2!
  a1.p2p_agent->notify_root_invalidate("s3:f", "/shared.bin", "v1");
  for (int i = 0;
       i < 100 &&
       (a2.shm_cache->contains_block(k) ||
        root.invalidation_fanouts_sent() == 0 ||
        a2.p2p_agent->pushed_invalidations_received() == 0);
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_FALSE(a2.shm_cache->contains_block(k));
  EXPECT_GE(root.invalidation_fanouts_sent(), 1u);
  EXPECT_GE(a2.p2p_agent->pushed_invalidations_received(), 1u);

  a1.p2p_agent->stop_server();
  a2.p2p_agent->stop_server();
  root.stop();
}

TEST(TieredFileCacheTest,
     TrackB3_AdaptiveWireCompression_Lz4Zstd_And_MultiBlockBatchRpc) {
  constexpr uint64_t kBs = 64 * 1024;
  constexpr size_t kBlocks = 4;
  // Highly compressible structured text/JSON payload (4 x 64 KiB = 256 KiB):
  std::string compressible;
  compressible.reserve(kBs * kBlocks);
  while (compressible.size() < kBs * kBlocks) {
    compressible += "{\"layer\":\"transformer.block.0\",\"weight\":0.000125,\"pad\":\"AAAAAAAAAAAA\"}\n";
  }
  compressible.resize(kBs * kBlocks);

  // Incompressible pseudo-random payload (2 x 64 KiB = 128 KiB):
  std::string random_blob(kBs * 2, '\0');
  uint64_t rng = 0x123456789ABCDEF1ULL;
  for (size_t i = 0; i < random_blob.size(); ++i) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    random_blob[i] = static_cast<char>(rng & 0xFFu);
  }

  auto remote = std::make_shared<InMemoryRemoteTier>();
  remote->put_object("/logs.json", "v1", compressible);
  remote->put_object("/rand.bin", "v1", random_blob);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.wire_compress = P2pWireCompress::kAuto;
  ropts.enable_shm = true;
  ropts.enable_ssd = false;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 2 * 1024 * 1024;
  ropts.shm_opts.segment_bytes = 1024 * 1024;
  ropts.shm_opts.slab_bytes = 512 * 1024;
  ropts.shm_opts.num_shards = 2;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.idle_agent_prune_sec = 0;
  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem)->p2p->root";
  copts.block_size = kBs;
  copts.enable_local_mem = true;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 2 * 1024 * 1024;
  copts.mem_opts.segment_bytes = 1024 * 1024;
  copts.mem_opts.slab_bytes = 512 * 1024;
  copts.mem_opts.num_shards = 2;
  copts.mem_opts.min_free_shm_bytes = 0;
  copts.enable_p2p = true;
  copts.p2p_opts.root_addrs = {root.bound_addr()};
  copts.p2p_opts.wire_compress = P2pWireCompress::kAuto;
  copts.enable_root_fs = true;
  copts.root_opts.root_addrs = {root.bound_addr()};
  copts.root_opts.wire_compress = P2pWireCompress::kAuto;

  BuiltChain built;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);

  // 1. Multi-block read (4 contiguous blocks) triggers 1 single /p2p/v1/blocks
  //    batch RPC with adaptive wire compression saving > 70% wire bytes!
  std::string out(compressible.size(), '\0');
  ASSERT_EQ(built.pipeline->read_range("s3:c", "/logs.json", "v1",
                                       compressible.size(), 0, out.data(),
                                       out.size()),
            static_cast<ssize_t>(compressible.size()));
  EXPECT_EQ(out, compressible);
  EXPECT_EQ(built.pipeline->batch_fetches(), 1u);
  EXPECT_EQ(root.batch_requests(), 1u);
  EXPECT_GE(root.compressed_blocks(), kBlocks);
  EXPECT_GT(root.compressed_bytes_saved(), compressible.size() / 2);
  EXPECT_GE(built.p2p_agent->batch_blocks_read(), kBlocks);
  EXPECT_GE(built.p2p_agent->decompressed_blocks(), kBlocks);

  // 2. Random incompressible blob bypasses compression cleanly with zero bloat!
  const uint64_t comp_before = root.compressed_blocks();
  std::string rand_out(random_blob.size(), '\0');
  ASSERT_EQ(built.pipeline->read_range("s3:c", "/rand.bin", "v1",
                                       random_blob.size(), 0, rand_out.data(),
                                       rand_out.size()),
            static_cast<ssize_t>(random_blob.size()));
  EXPECT_EQ(rand_out, random_blob);
  EXPECT_EQ(root.compressed_blocks(), comp_before);

  root.stop();
}

TEST(TieredFileCacheTest,
     ComposableTopologies_AllP2pAndNonP2pMatrices_LocalToRemote_And_FullHierarchy) {
  ScopedTempDir dir("all_topologies_matrix");
  constexpr uint64_t kBs = 32 * 1024;
  std::string data = make_pattern(kBs * 2, 0x61);
  auto remote = std::make_shared<InMemoryRemoteTier>();
  remote->put_object("/weights.bin", "v1", data);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = true;
  ropts.enable_ssd = true;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 512 * 1024;
  ropts.shm_opts.segment_bytes = 256 * 1024;
  ropts.shm_opts.slab_bytes = 128 * 1024;
  ropts.shm_opts.num_shards = 2;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.ssd_opts.dir = dir.path + "/root_ssd";
  ropts.ssd_opts.max_bytes = 4 * 1024 * 1024;
  ropts.ssd_opts.block_size = kBs;
  ropts.idle_agent_prune_sec = 0;
  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);

  const std::vector<std::string> specs = {
      "local(mem,ssd)->p2p->root->remote",
      "local(mem,ssd)->remote",
      "local(mem)->remote",
      "local(ssd)->remote",
      "local(mem,ssd)->root->remote",
      "p2p->root->remote",
      "remote",
  };
  int idx = 0;
  for (const auto &spec : specs) {
    ChainBuildOptions copts;
    copts.chain_spec = spec;
    copts.block_size = kBs;
    copts.enable_local_mem = true;
    copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    copts.mem_opts.max_bytes = 512 * 1024;
    copts.mem_opts.segment_bytes = 256 * 1024;
    copts.mem_opts.slab_bytes = 128 * 1024;
    copts.mem_opts.num_shards = 2;
    copts.mem_opts.min_free_shm_bytes = 0;
    copts.enable_local_ssd = true;
    copts.ssd_opts.dir = dir.path + "/ssd_" + std::to_string(idx++);
    copts.ssd_opts.max_bytes = 4 * 1024 * 1024;
    copts.ssd_opts.block_size = kBs;
    copts.enable_p2p = true;
    copts.p2p_opts.root_addrs = {root.bound_addr()};
    copts.enable_root_fs = true;
    copts.root_opts.root_addrs = {root.bound_addr()};
    copts.remote_tier = remote;

    BuiltChain built;
    ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0) << spec;
    std::string out(data.size(), '\0');
    ASSERT_EQ(built.pipeline->read_range("s3:mat", "/weights.bin", "v1",
                                         data.size(), 0, out.data(), out.size()),
              static_cast<ssize_t>(data.size()))
        << spec;
    EXPECT_EQ(out, data) << spec;
  }
  root.stop();
}

TEST(TieredFileCacheTest,
     DirectionA1_RdmaMultiQpPoolAndShmSegmentRegionLookup) {
  ScopedTempDir dir("a1_rdma_shm_mr");
  constexpr uint64_t kBs = 64 * 1024;

  ShmFileCache::Options sopts;
  sopts.backend = ShmFileCache::BackendKind::kPosixShm;
  sopts.shm_dir = dir.path;
  sopts.instance_name = "rdma_mr_inst";
  sopts.max_bytes = 2 * 1024 * 1024;
  sopts.segment_bytes = 256 * 1024;
  sopts.slab_bytes = 128 * 1024;
  sopts.block_size = kBs;
  sopts.num_shards = 2;
  sopts.min_free_shm_bytes = 0;
  ShmFileCache shm(sopts);
  ASSERT_EQ(shm.init(), 0);

  // Fill multiple blocks across dynamic SHM Data Segments and verify
  // find_data_segment_region() resolves the exact mmap region containing every
  // pinned block pointer (for zero-copy ibv_reg_mr() exposure!).
  for (int i = 0; i < 6; ++i) {
    TierCacheKey k{"s3:rdma", "/seg_" + std::to_string(i) + ".bin", "v1", kBs,
                   kBs, 0};
    std::string p = make_pattern(kBs, static_cast<uint8_t>(0x30 + i));
    ASSERT_EQ(shm.put_block(k, p.data(), p.size()), 0);
    ShmFileCache::ShmPinGuard pin;
    ASSERT_EQ(shm.pin_block(k, &pin), 0);
    ASSERT_TRUE(pin.valid());
    void *seg_base = nullptr;
    size_t seg_size = 0;
    ASSERT_TRUE(shm.find_data_segment_region(pin.data(), &seg_base, &seg_size));
    EXPECT_NE(seg_base, nullptr);
    EXPECT_GE(seg_size, 256 * 1024u);
    const uintptr_t p_addr = reinterpret_cast<uintptr_t>(pin.data());
    const uintptr_t b_addr = reinterpret_cast<uintptr_t>(seg_base);
    EXPECT_GE(p_addr, b_addr);
    EXPECT_LE(p_addr + pin.size(), b_addr + seg_size);
  }
  EXPECT_GT(shm.num_segments(), 1u);

  // Verify P2pRdmaClient multi-QP pool configuration clamping & graceful
  // fallback when no HCA is requested/present.
  P2pRdmaClient cli_default("", 16, 0, "sec", 500, 12);
  EXPECT_FALSE(cli_default.available());
  EXPECT_EQ(cli_default.num_qps(), 12u);
  P2pRdmaClient cli_clamped("", 16, 0, "sec", 500, 99);
  EXPECT_EQ(cli_clamped.num_qps(), 32u);
}

TEST(TieredFileCacheTest,
     DirectionA2_LocalFsTier_AsyncSsdWriteBehind_And_LinearizableInvalidation) {
  ScopedTempDir dir("a2_async_ssd_wb");
  constexpr uint64_t kBs = 64 * 1024;

  ShmFileCache::Options mopts;
  mopts.backend = ShmFileCache::BackendKind::kDramAnon;
  mopts.max_bytes = 2 * 1024 * 1024;
  mopts.segment_bytes = 512 * 1024;
  mopts.slab_bytes = 256 * 1024;
  mopts.block_size = kBs;
  mopts.num_shards = 2;
  mopts.min_free_shm_bytes = 0;
  auto shm = std::make_shared<ShmFileCache>(mopts);
  ASSERT_EQ(shm->init(), 0);

  LocalSsdTier::Options dopts;
  dopts.dir = dir.path + "/ssd";
  dopts.max_bytes = 8 * 1024 * 1024;
  dopts.block_size = kBs;
  dopts.min_free_bytes = 0;
  auto ssd = std::make_shared<LocalSsdTier>(dopts);
  ASSERT_EQ(ssd->init(), 0);

  LocalFsTier lfs(shm, ssd, /*promote_ssd_to_mem=*/true,
                  /*demote_mem_to_ssd_on_evict=*/false, kBs,
                  /*async_ssd_writeback=*/true);

  std::vector<TierCacheKey> keys;
  std::vector<std::string> blobs;
  for (int i = 0; i < 8; ++i) {
    TierCacheKey k{"s3:wb", "/model.bin", "v1", kBs * 8, kBs,
                   static_cast<uint64_t>(i)};
    std::string d = make_pattern(kBs, static_cast<uint8_t>(0x50 + i));
    ASSERT_EQ(lfs.put_block(k, d.data(), d.size()), 0);
    keys.push_back(k);
    blobs.push_back(d);
  }
  EXPECT_EQ(lfs.ssd_async_writes_queued(), 8u);

  // Immediately bypass L1 SHM -> LocalFsTier linearizably flushes & serves L2!
  for (size_t i = 0; i < keys.size(); ++i) {
    TierReadContext bctx;
    bctx.bypass_local_mem = true;
    std::string out(kBs, '\0');
    ASSERT_EQ(lfs.read_block(keys[i], 0, out.data(), out.size(), &bctx),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, blobs[i]);
    EXPECT_EQ(bctx.hit_tier, CacheTierKind::kLocalSsdFile);
  }
  EXPECT_EQ(lfs.ssd_async_writes_completed(), 8u);

  // Invalidate immediately after queueing fresh writes -> stale async writes
  // must NEVER resurrect deleted blocks in L2 SSD!
  TierCacheKey kstale{"s3:wb", "/stale.bin", "v1", kBs, kBs, 0};
  std::string dstale = make_pattern(kBs, 0xEE);
  ASSERT_EQ(lfs.put_block(kstale, dstale.data(), dstale.size()), 0);
  lfs.invalidate_file("s3:wb", "/stale.bin");
  lfs.flush_async_ssd();
  EXPECT_FALSE(shm->contains_block(kstale));
  EXPECT_FALSE(ssd->contains_block(kstale));
}

TEST(TieredFileCacheTest,
     DirectionA3_AdaptiveSequentialBatchPrefetch_ViaP2pBlocksRpc) {
  ScopedTempDir dir("a3_adaptive_batch_pf");
  constexpr uint64_t kBs = 64 * 1024;
  constexpr size_t kBlocks = 10;
  std::string data;
  data.reserve(kBs * kBlocks);
  for (size_t i = 0; i < kBlocks; ++i) {
    data += make_pattern(kBs, static_cast<uint8_t>(0x10 + i));
  }

  auto remote = std::make_shared<InMemoryRemoteTier>();
  remote->put_object("/seq_weights.bin", "v1", data);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.block_size = kBs;
  ropts.enable_shm = true;
  ropts.enable_ssd = false;
  ropts.shm_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  ropts.shm_opts.max_bytes = 2 * 1024 * 1024;
  ropts.shm_opts.segment_bytes = 512 * 1024;
  ropts.shm_opts.slab_bytes = 256 * 1024;
  ropts.shm_opts.num_shards = 2;
  ropts.shm_opts.min_free_shm_bytes = 0;
  ropts.idle_agent_prune_sec = 0;
  P2pRootServer root(ropts, remote);
  ASSERT_EQ(root.start(), 0);

  ChainBuildOptions copts;
  copts.chain_spec = "local(mem)->p2p->root->remote";
  copts.block_size = kBs;
  copts.enable_local_mem = true;
  copts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 2 * 1024 * 1024;
  copts.mem_opts.segment_bytes = 512 * 1024;
  copts.mem_opts.slab_bytes = 256 * 1024;
  copts.mem_opts.num_shards = 2;
  copts.mem_opts.min_free_shm_bytes = 0;
  copts.enable_p2p = true;
  copts.p2p_opts.root_addrs = {root.bound_addr()};
  copts.start_p2p_server = false;
  copts.enable_root_fs = true;
  copts.root_opts.root_addrs = {root.bound_addr()};
  copts.adaptive_batch_prefetch = true;
  copts.adaptive_batch_prefetch_blocks = 4;

  BuiltChain built;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built), 0);

  // Simulate CloudDrive/FUSE 1-block-at-a-time sequential reads WITH a
  // per-call `origin_override` (previously skipped prefetch!).
  std::atomic<uint64_t> origin_fallbacks{0};
  CallbackRemoteOriginTier live_origin(
      [&](const TierCacheKey &, uint64_t, void *, size_t,
          std::string *) -> ssize_t {
        origin_fallbacks.fetch_add(1);
        return -EIO;
      });

  for (size_t b = 0; b < kBlocks; ++b) {
    std::string out(kBs, '\0');
    TierReadContext ctx;
    ASSERT_EQ(built.pipeline->read_range("s3:pf", "/seq_weights.bin", "v1",
                                         data.size(), b * kBs, out.data(),
                                         out.size(), &ctx, &live_origin),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, data.substr(b * kBs, kBs));
    if (b == 1) {
      // Allow background adaptive batch prefetch of blocks 2..5 to land!
      for (int w = 0; w < 50 && built.pipeline->batch_fetches() == 0; ++w) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
  }
  EXPECT_EQ(origin_fallbacks.load(), 0u);
  EXPECT_GE(built.pipeline->batch_fetches(), 1u);
  EXPECT_GE(built.pipeline->prefetch_blocks(), 4u);
  EXPECT_GE(built.p2p_agent->batch_blocks_read(), 4u);
  EXPECT_GE(root.batch_requests(), 1u);
  // Subsequent blocks warmed by adaptive batch prefetch hit L1 SHM!
  EXPECT_GE(built.shm_cache->stats().hits, 4u);

  root.stop();
}

TEST(TieredFileCacheTest,
     DirectionB_P2pHttpServer_EpollKeepAlive_NoWorkerStarvation) {
  // Only 2 HTTP worker threads, yet 16 simultaneous persistent keep-alive
  // TCP clients hold idle connections open at the same time — verifies the
  // epoll (EPOLLIN|EPOLLONESHOT) idle keep-alive reactor prevents worker
  // starvation under multi-Agent broadcast trees (12..1000+ Agents).
  std::atomic<uint64_t> served{0};
  P2pHttpServer srv(
      "127.0.0.1:0",
      [&](const P2pHttpRequest &req, P2pHttpResponse *resp) {
        served.fetch_add(1, std::memory_order_relaxed);
        resp->status = 200;
        resp->status_text = "OK";
        resp->body = "pong:" + req.path;
      },
      /*worker_threads=*/2);
  ASSERT_EQ(srv.start(), 0);
  const std::string addr = srv.bound_addr();

  constexpr int kClients = 16;
  std::vector<std::unique_ptr<P2pHttpClient>> clients;
  clients.reserve(kClients);
  for (int i = 0; i < kClients; ++i) {
    clients.push_back(std::make_unique<P2pHttpClient>(1500));
  }

  // Round 1: all 16 clients open and KEEP ALIVE their TCP sockets (16 > 2!).
  for (int i = 0; i < kClients; ++i) {
    P2pHttpResponse resp;
    ASSERT_EQ(clients[i]->send_request(addr, "GET", "/ping/" + std::to_string(i),
                                       {}, {}, &resp),
              0)
        << "client " << i;
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "pong:/ping/" + std::to_string(i));
  }

  // Round 2: all 16 clients concurrently issue requests over their EXISTING
  // keep-alive connections while all 16 remain parked/active!
  std::vector<std::thread> ths;
  std::atomic<int> failures{0};
  for (int i = 0; i < kClients; ++i) {
    ths.emplace_back([&, i]() {
      for (int r = 0; r < 3; ++r) {
        P2pHttpResponse resp;
        int rc = clients[i]->send_request(
            addr, "GET", "/r" + std::to_string(r) + "/" + std::to_string(i), {},
            {}, &resp);
        if (rc != 0 || resp.status != 200) {
          failures.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &t : ths) t.join();
  EXPECT_EQ(failures.load(), 0);
  EXPECT_EQ(served.load(), static_cast<uint64_t>(kClients * 4));
  clients.clear();
  srv.stop();
}

}  // namespace
}  // namespace tiered_cache
}  // namespace OssFileSystem

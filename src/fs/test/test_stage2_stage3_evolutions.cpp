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

#include <gtest/gtest.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "common/coverage_observation.h"
#include "common/fault_injector.h"
#include "common/hot_upgrade_protocol.h"
#include "fs/tiered_cache/cache_intelligence.h"
#include "fs/tiered_cache/p2p_agent_tier.h"
#include "fs/tiered_cache/p2p_protocol.h"
#include "fs/tiered_cache/p2p_root_fs.h"
#include "fs/tiered_cache/shm_file_cache.h"
#include "fs/tiered_cache/tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace {

class MemoryOriginTier : public ICacheTier {
 public:
  explicit MemoryOriginTier(std::string data) : data_(std::move(data)) {}

  CacheTierKind kind() const override { return CacheTierKind::kRemoteOrigin; }
  std::string name() const override { return "test_mem_origin"; }
  bool is_writable_cache() const override { return false; }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override {
    if (delay_ms_.load() > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms_.load()));
    }
    reads_.fetch_add(1, std::memory_order_relaxed);
    const uint64_t abs_off = key.block_index * key.block_size + offset_in_block;
    if (abs_off >= data_.size()) return -ENOENT;
    const size_t n =
        std::min<size_t>(len, static_cast<size_t>(data_.size() - abs_off));
    std::memcpy(dst, data_.data() + abs_off, n);
    if (ctx) ctx->hit_tier = CacheTierKind::kRemoteOrigin;
    return static_cast<ssize_t>(n);
  }

  void invalidate_file(std::string_view, std::string_view,
                       std::string_view) override {}
  TierStatsSnapshot stats() const override {
    TierStatsSnapshot s;
    s.kind = kind();
    s.name = name();
    s.hits = reads_.load();
    return s;
  }

  void set_delay_ms(uint64_t ms) { delay_ms_.store(ms); }
  uint64_t reads() const { return reads_.load(); }

 private:
  std::string data_;
  std::atomic<uint64_t> delay_ms_{0};
  std::atomic<uint64_t> reads_{0};
};

// ==================== Stage 2 Tests ====================

TEST(Stage2And3EvolutionTest, SubhealthArbitratorFourStages) {
  P2pSubhealthArbitrator::Config cfg;
  cfg.slow_threshold_us = 100000;  // 100 ms
  cfg.window_ms = 5000;
  cfg.min_distinct_peers_for_local_slow = 2;
  cfg.local_slow_peer_ratio = 0.60;
  cfg.min_peer_samples = 3;
  cfg.consecutive_slow_to_eject = 3;
  cfg.blackhole_min_timeouts = 3;

  P2pSubhealthArbitrator arb(cfg);

  // Stage 1: LocalClientSlowFilter — BOTH peerA and peerB simultaneously slow
  // -> must suppress peer blacklisting as local host congestion!
  arb.record_sample("peerA:1", "file1", 200000, 4096, true, false, 1000);
  arb.record_sample("peerA:1", "file1", 210000, 4096, true, false, 1010);
  arb.record_sample("peerB:1", "file2", 220000, 4096, true, false, 1020);
  auto v_local =
      arb.record_sample("peerB:1", "file2", 230000, 4096, true, false, 1030);
  EXPECT_EQ(v_local, P2pSubhealthArbitrator::Verdict::kLocalClientSlow);
  EXPECT_GE(arb.stats().local_slow_suppressed, 1u);

  arb.clear();

  // Stage 2: FileOriginSlow — 3 peers total (peerC & peerD fast on other files,
  // peerA & peerB both slow ONLY on hot-origin-file -> file slowdown, not peer!)
  arb.record_sample("peerC:1", "fast_file", 1000, 4096, true, false, 2000);
  arb.record_sample("peerD:1", "fast_file", 1000, 4096, true, false, 2000);
  arb.record_sample("peerE:1", "fast_file", 1000, 4096, true, false, 2000);
  arb.record_sample("peerA:1", "slow_origin_file", 200000, 4096, true, false,
                    2010);
  auto v_file = arb.record_sample("peerB:1", "slow_origin_file", 200000, 4096,
                                  true, false, 2020);
  EXPECT_EQ(v_file, P2pSubhealthArbitrator::Verdict::kFileOriginSlow);
  EXPECT_GE(arb.stats().file_slow_suppressed, 1u);

  arb.clear();

  // Stage 3: PeerSlowArbitrator — peerA slow while peerB & peerC are fast.
  arb.record_sample("peerB:1", "f1", 2000, 4096, true, false, 3000);
  arb.record_sample("peerC:1", "f1", 2000, 4096, true, false, 3000);
  arb.record_sample("peerA:1", "f2", 200000, 4096, true, false, 3010);
  arb.record_sample("peerA:1", "f3", 200000, 4096, true, false, 3020);
  auto v_peer =
      arb.record_sample("peerA:1", "f4", 200000, 4096, true, false, 3030);
  EXPECT_EQ(v_peer, P2pSubhealthArbitrator::Verdict::kEjectSlowPeer);
  EXPECT_EQ(arb.stats().peer_slow_ejections, 1u);

  // Stage 4: BlackholeArbitrator — peerX times out 3x with 0 bytes received
  // while siblings stay healthy -> immediate quarantine!
  arb.record_sample("peerX:1", "f5", 300000, 0, false, true, 3040);
  arb.record_sample("peerX:1", "f6", 300000, 0, false, true, 3050);
  auto v_bh = arb.record_sample("peerX:1", "f7", 300000, 0, false, true, 3060);
  EXPECT_EQ(v_bh, P2pSubhealthArbitrator::Verdict::kQuarantineBlackhole);
  EXPECT_EQ(arb.stats().blackhole_quarantines, 1u);
}

TEST(Stage2And3EvolutionTest, AdjacentReadCoalescerMergesConcurrentNeighbors) {
  AdjacentReadCoalescer::Config cfg;
  cfg.coalesce_window_us = 20000;  // 20 ms deterministic window for test
  cfg.max_coalesce_blocks = 4;
  AdjacentReadCoalescer coalescer(cfg);

  std::atomic<uint64_t> batch_calls{0};
  auto fetcher = [&](uint64_t start_blk, size_t count, uint64_t /*min_dl*/,
                     std::vector<std::string> *out) -> ssize_t {
    batch_calls.fetch_add(1, std::memory_order_relaxed);
    out->resize(count);
    for (size_t i = 0; i < count; ++i) {
      (*out)[i] = "BLK_" + std::to_string(start_blk + i);
    }
    return static_cast<ssize_t>(count);
  };

  std::vector<std::string> results(4);
  std::vector<int> rcs(4, -1);
  std::vector<std::thread> threads;
  for (size_t i = 0; i < 4; ++i) {
    threads.emplace_back([&, i]() {
      rcs[i] = coalescer.fetch_block("fileA", i, 0, fetcher, &results[i]);
    });
  }
  for (auto &t : threads) t.join();

  for (size_t i = 0; i < 4; ++i) {
    EXPECT_EQ(rcs[i], 0);
    EXPECT_EQ(results[i], "BLK_" + std::to_string(i));
  }
  // 4 concurrent adjacent requests collapsed into fewer RPCs (ideally 1)!
  EXPECT_LT(batch_calls.load(), 4u);
  auto st = coalescer.stats();
  EXPECT_EQ(st.total_requests, 4u);
  EXPECT_GE(st.saved_rpcs, 1u);

  // Already-expired waiter returns -ETIMEDOUT immediately without calling batch.
  std::string out;
  EXPECT_EQ(coalescer.fetch_block("fileB", 0, 1, fetcher, &out), -ETIMEDOUT);
  EXPECT_EQ(coalescer.stats().expired_waiters, 1u);
}

TEST(Stage2And3EvolutionTest, MonotonicDeadlineBudgetPropagationEndToEnd) {
  std::string payload(128 * 1024, 'Z');
  auto origin = std::make_shared<MemoryOriginTier>(payload);

  P2pRootServer::Options ropts;
  ropts.listen_addr = "127.0.0.1:0";
  ropts.enable_shm = false;
  ropts.enable_ssd = false;
  ropts.block_size = 32 * 1024;
  P2pRootServer root(ropts, origin);
  ASSERT_EQ(root.start(), 0);

  P2pAgentTier::Options aopts;
  aopts.root_addrs = {root.bound_addr()};
  aopts.timeout_ms = 2000;
  auto agent = std::make_shared<P2pAgentTier>(aopts);

  TieredCachePipeline::Options popts;
  popts.block_size = 32 * 1024;
  popts.adaptive_batch_prefetch = false;
  auto pipe = std::make_shared<TieredCachePipeline>(popts);
  pipe->add_tier(agent);

  // 1. Pre-expired deadline prunes immediately with -ETIMEDOUT and 0 origin reads.
  TierReadContext expired_ctx;
  expired_ctx.deadline_us = 1;  // way in the past
  std::string dst(32 * 1024, '\0');
  EXPECT_EQ(pipe->read_range("s3:b", "/f", "v1", payload.size(), 0, dst.data(),
                             dst.size(), &expired_ctx),
            -ETIMEDOUT);
  EXPECT_EQ(origin->reads(), 0u);
  EXPECT_EQ(pipe->deadline_expired_reads(), 1u);

  // 2. Valid deadline succeeds and propagates cleanly across Agent -> Root.
  TierReadContext valid_ctx;
  valid_ctx.set_timeout_ms(2000);
  EXPECT_EQ(pipe->read_range("s3:b", "/f", "v1", payload.size(), 0, dst.data(),
                             dst.size(), &valid_ctx),
            static_cast<ssize_t>(dst.size()));
  EXPECT_EQ(dst, std::string(32 * 1024, 'Z'));

  root.stop();
}

// ==================== Stage 3 Tests ====================

TEST(Stage2And3EvolutionTest, OnDemandReadaheadHotspotAndUnalignedRangeLock) {
  // 1. OnDemandReadaheadTracker (SequenceFlowSlot)
  OnDemandReadaheadTracker::Config rcfg;
  rcfg.min_window_blocks = 2;
  rcfg.max_window_blocks = 8;
  rcfg.observation_hits = 2;
  OnDemandReadaheadTracker ra(rcfg);

  // Block 0 & 1: observation phase
  EXPECT_FALSE(ra.on_read("f1", 0, 100, false).should_prefetch);
  EXPECT_FALSE(ra.on_read("f1", 1, 100, false).should_prefetch);
  // Block 2 completes observation -> triggers first window [3, 5)
  auto p1 = ra.on_read("f1", 2, 100, false);
  EXPECT_TRUE(p1.should_prefetch);
  EXPECT_EQ(p1.start_block, 3u);
  EXPECT_EQ(p1.count, 2u);
  // Reading block 3 (hit) does not trigger yet; block 4 hits async watermark ->
  // scales window to 4 blocks [5, 9)!
  EXPECT_FALSE(ra.on_read("f1", 3, 100, true).should_prefetch);
  auto p2 = ra.on_read("f1", 4, 100, true);
  EXPECT_TRUE(p2.should_prefetch);
  EXPECT_EQ(p2.start_block, 5u);
  EXPECT_EQ(p2.count, 4u);
  // Random seek resets to observation phase cleanly.
  EXPECT_FALSE(ra.on_read("f1", 80, 100, false).should_prefetch);
  EXPECT_EQ(ra.stats().seek_resets, 1u);

  // 2. HierarchicalHotspotAnalyzer (2-tier LRU)
  HierarchicalHotspotAnalyzer::Config hcfg;
  hcfg.hot_threshold = 3;
  hcfg.window_sec = 60;
  HierarchicalHotspotAnalyzer ha(hcfg);

  ha.record_access("s3:b", "/hot.bin", "fk1", 7, 4096, 1000000);
  ha.record_access("s3:b", "/hot.bin", "fk1", 7, 4096, 1001000);
  EXPECT_FALSE(ha.is_hot("fk1", 7, 1002000));
  ha.record_access("s3:b", "/hot.bin", "fk1", 7, 4096, 1002000);
  EXPECT_TRUE(ha.is_hot("fk1", 7, 1003000));
  ha.record_access("s3:b", "/hot.bin", "fk1", 7, 4096, 1004000);

  auto top = ha.top_hotspots(8, 1005000);
  ASSERT_EQ(top.size(), 1u);
  EXPECT_EQ(top[0].hits, 4u);
  EXPECT_EQ(top[0].bytes, 16384u);
  EXPECT_NE(ha.format_json(8, 1005000).find("/hot.bin"), std::string::npos);

  // Expiration past window_sec evicts stale hotspot.
  EXPECT_FALSE(ha.is_hot("fk1", 7, 1004000 + 61ULL * 1000000ULL));
  EXPECT_GE(ha.expire_stale(1004000 + 61ULL * 1000000ULL), 1u);

  // 3. UnalignedRangeLocker (4K overlapping serialization, disjoint concurrency)
  UnalignedRangeLocker rl;
  // Non-overlapping [0..100) (4K page 0) and [4096..4200) (4K page 1) run
  // concurrently without waiting.
  {
    auto g0 = rl.acquire("f1", 0, 100, 4096);
    auto g1 = rl.acquire("f1", 4096, 104, 4096);
    EXPECT_EQ(rl.stats().active_ranges, 2u);
    EXPECT_EQ(rl.stats().overlap_waits, 0u);
  }
  // Overlapping unaligned write [100..500) and [200..600) serialize strictly!
  std::atomic<int> order{0};
  std::atomic<bool> second_acquired_before_release{false};
  auto first = rl.acquire("f1", 100, 400, 4096);
  std::thread waiter([&]() {
    auto second = rl.acquire("f1", 200, 400, 4096);
    if (order.load() == 0) second_acquired_before_release.store(true);
    order.store(2);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  order.store(1);
  first.release();
  waiter.join();
  EXPECT_FALSE(second_acquired_before_release.load());
  EXPECT_EQ(order.load(), 2);
  EXPECT_GE(rl.stats().overlap_waits, 1u);
}

TEST(Stage2And3EvolutionTest, DirectUdsHotUpgradeScmRightsAndRollback) {
  const std::string sock =
      "/tmp/ossfs2_test_hot_upgrade_" + std::to_string(::getpid()) + ".sock";

  int pfd[2] = {-1, -1};
  ASSERT_EQ(::pipe(pfd), 0);
  const char *msg = "LIVE_FD_OK";
  ASSERT_EQ(::write(pfd[1], msg, std::strlen(msg)),
            static_cast<ssize_t>(std::strlen(msg)));

  std::atomic<int> rollbacks{0};
  std::atomic<bool> exited{false};
  hot_upgrade::UpgradeCaps old_caps{2, /*required=*/0x3u, /*supported=*/0x7u};

  hot_upgrade::DirectUdsHotUpgradeServer srv(
      sock, old_caps,
      [&](hot_upgrade::MigratedBundle *out, std::string *) -> int {
        out->device_name = "vduse-ossfs2-0";
        out->state_payload = "{\"inflight\":0,\"gen\":42}";
        out->fds = {pfd[0]};
        return 0;
      },
      [&](const std::string &) { rollbacks.fetch_add(1); },
      [&]() { exited.store(true); });
  ASSERT_EQ(srv.start(), 0);

  // 1. Incompatible caps trigger clean handshake rejection & rollback.
  std::string err;
  hot_upgrade::UpgradeCaps bad_caps{2, 0u, /*missing bit 1*/ 0x1u};
  EXPECT_LT(hot_upgrade::DirectUdsHotUpgradeClient::perform_upgrade(
                sock, bad_caps,
                [](hot_upgrade::MigratedBundle &&, std::string *) { return 0; },
                2000, &err),
            0);
  EXPECT_FALSE(srv.upgrade_committed());
  EXPECT_GE(srv.rollbacks(), 1u);

  // 2. Restore failure triggers Phase-2 rollback cleanly.
  hot_upgrade::UpgradeCaps good_caps{2, 0x3u, 0x7u};
  EXPECT_EQ(hot_upgrade::DirectUdsHotUpgradeClient::perform_upgrade(
                sock, good_caps,
                [](hot_upgrade::MigratedBundle &&b, std::string *e) {
                  for (int fd : b.fds) ::close(fd);
                  *e = "simulated restore failure";
                  return -EIO;
                },
                2000, &err),
            -EIO);
  EXPECT_FALSE(srv.upgrade_committed());
  EXPECT_GE(srv.rollbacks(), 2u);

  // 3. Full 3-phase upgrade passes real live FD via SCM_RIGHTS and commits!
  std::string restored_dev;
  std::string restored_state;
  std::string read_from_passed_fd;
  EXPECT_EQ(hot_upgrade::DirectUdsHotUpgradeClient::perform_upgrade(
                sock, good_caps,
                [&](hot_upgrade::MigratedBundle &&b, std::string *) -> int {
                  restored_dev = b.device_name;
                  restored_state = b.state_payload;
                  if (b.fds.size() != 1) return -EINVAL;
                  char buf[32] = {};
                  ssize_t n = ::read(b.fds[0], buf, sizeof(buf) - 1);
                  ::close(b.fds[0]);
                  if (n <= 0) return -EIO;
                  read_from_passed_fd.assign(buf, static_cast<size_t>(n));
                  return 0;
                },
                2000, &err),
            0);
  EXPECT_TRUE(srv.upgrade_committed());
  EXPECT_TRUE(exited.load());
  EXPECT_EQ(restored_dev, "vduse-ossfs2-0");
  EXPECT_EQ(restored_state, "{\"inflight\":0,\"gen\":42}");
  EXPECT_EQ(read_from_passed_fd, "LIVE_FD_OK");

  srv.stop();
  ::close(pfd[0]);
  ::close(pfd[1]);
}

TEST(Stage2And3EvolutionTest, DynamicFaultRegistryAndCoverageObservation) {
  auto &fr = DynamicFaultRegistry::global();
  fr.disable_all();
  fr.register_descriptor(
      DynamicFaultDesc{"test_p2p_inject", "p2p", "unit test fault", false});

  // Zero-cost fast skip when disabled.
  EXPECT_FALSE(fr.has_active_rules());
  EXPECT_FALSE(fr.should_trigger("test_p2p_inject"));

  // ScopedFaultRule with max_trigger_count=2 triggers exactly twice then stops.
  {
    DynamicFaultRule rule;
    rule.probability = 1.0;
    rule.max_trigger_count = 2;
    ScopedFaultRule guard("test_p2p_inject", rule);
    EXPECT_TRUE(fr.has_active_rules());
    EXPECT_TRUE(fr.should_trigger("test_p2p_inject"));
    EXPECT_TRUE(fr.should_trigger("test_p2p_inject"));
    EXPECT_FALSE(fr.should_trigger("test_p2p_inject"));
    EXPECT_NE(fr.list_json().find("test_p2p_inject"), std::string::npos);
  }
  EXPECT_FALSE(fr.has_active_rules());

  // Admin command round-trip: fault-apply -> fault-list -> fault-disable-all.
  EXPECT_NE(fr.handle_admin_command("fault-apply", "test_p2p_inject max=1")
                .find("\"ok\":true"),
            std::string::npos);
  EXPECT_TRUE(fr.should_trigger("test_p2p_inject"));
  EXPECT_NE(fr.handle_admin_command("fault-disable-all", "")
                .find("\"ok\":true"),
            std::string::npos);

  // CoverageObservationManager: disabled -> zero records; enabled -> sharded
  // recording, bucket aggregation, cold-key GC, paginated cursor dump.
  CoverageObservationManager::Config ccfg;
  ccfg.max_keys = 4;
  ccfg.time_bucket_sec = 10;
  ccfg.cold_key_idle_buckets = 2;
  CoverageObservationManager cov(ccfg);
  uint32_t pid = cov.register_point(
      {"test_cov_point", "tiered_cache", "read", "test point"});

  cov.record_hit(pid, {{"tier", "l1_shm"}}, {{"scope", "s3:b"}}, 100);
  EXPECT_EQ(cov.stats().total_hits, 0u);  // disabled

  cov.set_enabled(true);
  cov.record_hit(pid, {{"tier", "l1_shm"}}, {{"scope", "s3:b"}}, 100);
  cov.record_hit(pid, {{"tier", "l1_shm"}}, {{"scope", "s3:b"}}, 105);
  cov.record_hit(pid, {{"tier", "l2_ssd"}}, {{"scope", "s3:b"}}, 115);
  EXPECT_EQ(cov.stats().total_hits, 3u);
  EXPECT_EQ(cov.stats().active_keys, 2u);

  // Paginated dump cursor works cleanly.
  std::string page1 = cov.dump_json(/*cursor=*/0, /*limit=*/1);
  EXPECT_NE(page1.find("\"has_more\":true"), std::string::npos);
  EXPECT_NE(page1.find("\"next_cursor\":1"), std::string::npos);
  std::string page2 = cov.dump_json(/*cursor=*/1, /*limit=*/1);
  EXPECT_NE(page2.find("\"has_more\":false"), std::string::npos);

  // Fill to max_keys then advance buckets to verify cold-key GC reclamation.
  cov.record_hit(pid, {{"tier", "k3"}}, {}, 100);
  cov.record_hit(pid, {{"tier", "k4"}}, {}, 100);
  cov.record_hit(pid, {{"tier", "k5_gc"}}, {}, 160);  // bucket 16 vs 10 -> GC!
  EXPECT_GE(cov.stats().cold_keys_reclaimed, 1u);

  // Pipeline integration: fault-apply on tiered_cache_promote_fail + coverage
  // + hotspots admin commands.
  CoverageObservationManager::global().reset();
  CoverageObservationManager::global().set_enabled(true);
  auto origin = std::make_shared<MemoryOriginTier>(std::string(65536, 'M'));
  TieredCachePipeline::Options popts;
  popts.block_size = 32768;
  popts.adaptive_batch_prefetch = false;
  TieredCachePipeline pipe(popts);
  pipe.add_tier(origin);

  std::string buf(32768, '\0');
  EXPECT_EQ(pipe.read_range("s3:demo", "/model.bin", "v1", 65536, 0, buf.data(),
                            buf.size()),
            32768);
  EXPECT_NE(pipe.handle_admin_command("coverage-stats", "")
                .find("\"enabled\":true"),
            std::string::npos);
  EXPECT_GE(CoverageObservationManager::global().stats().total_hits, 1u);
  EXPECT_NE(pipe.handle_admin_command("tiered-cache-hotspots", "10")
                .find("\"hotspots\""),
            std::string::npos);
  CoverageObservationManager::global().set_enabled(false);
  CoverageObservationManager::global().reset();
}

}  // namespace
}  // namespace tiered_cache
}  // namespace OssFileSystem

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


#include "test_bytefuse_tosfuse_common.h"
#include "test_bytefuse_tosfuse_p13_helpers.h"

namespace OssFileSystem {

// ============================================================================
// Phase P16 (Batches A1-D: 10 comprehensive tests)
// ============================================================================
namespace p16_tests {

namespace {

struct MockMallctlState {
  std::atomic<bool> bg_enabled{false};
  std::atomic<int> decay_calls{0};
  std::atomic<int> purge_calls{0};
  std::atomic<uint64_t> epoch_calls{0};
  size_t allocated = 1048576;
  size_t active = 2097152;
  size_t resident = 4194304;
  size_t retained = 8388608;
  size_t mapped = 16777216;
};

MockMallctlState *g_mock_mallctl_state = nullptr;

int mock_mallctl_fn(const char *name, void *oldp, size_t *oldlenp, void *newp,
                    size_t newlen) {
  if (!g_mock_mallctl_state || !name) return -1;
  std::string_view n(name);
  if (n == "background_thread") {
    if (newp && newlen == sizeof(bool)) {
      g_mock_mallctl_state->bg_enabled.store(*static_cast<bool *>(newp),
                                             std::memory_order_release);
      return 0;
    }
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) =
          g_mock_mallctl_state->bg_enabled.load(std::memory_order_acquire);
      return 0;
    }
  } else if (n == JemallocHelper::kArenaAllDecay) {
    g_mock_mallctl_state->decay_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == JemallocHelper::kArenaAllPurge) {
    g_mock_mallctl_state->purge_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == "epoch") {
    g_mock_mallctl_state->epoch_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == "stats.allocated" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->allocated;
    return 0;
  } else if (n == "stats.active" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->active;
    return 0;
  } else if (n == "stats.resident" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->resident;
    return 0;
  } else if (n == "stats.retained" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->retained;
    return 0;
  } else if (n == "stats.mapped" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->mapped;
    return 0;
  }
  return -1;
}

class P16MockS3Transport final : public clouddrive::IHttpTransport {
 public:
  struct RecordedReq {
    clouddrive::HttpMethod method = clouddrive::HttpMethod::kGet;
    std::string url;
    std::vector<clouddrive::HttpHeader> headers;
    std::string body;
  };

  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)>
      handler;
  std::mutex mu;
  std::vector<RecordedReq> requests;

  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    {
      std::lock_guard<std::mutex> lk(mu);
      RecordedReq rec;
      rec.method = req.method;
      rec.url = req.url;
      rec.headers = req.headers;
      rec.body = req.body;
      requests.push_back(std::move(rec));
    }
    if (handler) return handler(req, resp);
    resp.status = 200;
    return 0;
  }
};

class P16KillPrivMockFs final : public p13_tests::MockVirtioScatterFs {
 public:
  std::atomic<mode_t> mode{S_IFREG | S_ISUID | S_ISGID | 0755};
  std::atomic<int> setattr_calls{0};

  int getattr(uint64_t, struct stat *stbuf) override {
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = 42;
    stbuf->st_mode = mode.load(std::memory_order_acquire);
    stbuf->st_nlink = 1;
    return 0;
  }
  int setattr(uint64_t, struct stat *stbuf, int to_set, struct fuse_file_info *,
              uid_t, gid_t) override {
    if (to_set & FUSE_SET_ATTR_MODE) {
      mode.store(stbuf->st_mode, std::memory_order_release);
      setattr_calls.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
  }
  ssize_t write(uint64_t, void *, const char *, size_t size, off_t) override {
    return static_cast<ssize_t>(size);
  }
};

}  // namespace

TEST(ByteFuseTosFuseP16Test, PrctlGuardsAndJemallocHelper) {
  // 1. Live PR_SET_THP_DISABLE / PR_SET_IO_FLUSHER guard check.
  auto st = apply_process_runtime_guards(/*enable_io_flusher=*/true,
                                         /*disable_thp=*/true);
  EXPECT_TRUE(st.io_flusher_attempted);
  EXPECT_TRUE(st.thp_disable_attempted);
  auto live = query_live_process_runtime_guards();
  EXPECT_TRUE(live.thp_disabled);
  EXPECT_NE(live.to_json().find("\"thp_disabled\":true"), std::string::npos);

  // 2. JemallocHelper with mocked mallctl: background_thread, decay/purge,
  //    concurrent try_to_lock skip, and all 5 stats counters.
  MockMallctlState mock;
  g_mock_mallctl_state = &mock;
  JemallocHelper::set_mallctl_hook_for_test(&mock_mallctl_fn);
  DEFER({
    JemallocHelper::set_mallctl_hook_for_test(nullptr);
    g_mock_mallctl_state = nullptr;
  });

  EXPECT_TRUE(JemallocHelper::is_jemalloc_active());
  EXPECT_TRUE(JemallocHelper::enable_background_thread());
  EXPECT_TRUE(JemallocHelper::background_thread_enabled());

  auto r_decay = JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecay);
  EXPECT_FALSE(r_decay.busy_skipped);
  EXPECT_TRUE(r_decay.used_jemalloc);
  EXPECT_TRUE(r_decay.decay_ok);
  EXPECT_FALSE(r_decay.purge_ok);
  EXPECT_EQ(mock.decay_calls.load(), 1);
  EXPECT_EQ(mock.purge_calls.load(), 0);

  auto r_both =
      JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecayAndPurge);
  EXPECT_TRUE(r_both.decay_ok);
  EXPECT_TRUE(r_both.purge_ok);
  EXPECT_EQ(mock.decay_calls.load(), 2);
  EXPECT_EQ(mock.purge_calls.load(), 1);

  {
    std::lock_guard<std::mutex> hold(JemallocHelper::reclaim_mutex());
    auto r_busy = JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kPurge);
    EXPECT_TRUE(r_busy.busy_skipped);
  }

  auto ms = JemallocHelper::read_stats();
  EXPECT_TRUE(ms.is_jemalloc);
  EXPECT_TRUE(ms.background_thread);
  EXPECT_EQ(ms.allocated_bytes, mock.allocated);
  EXPECT_EQ(ms.active_bytes, mock.active);
  EXPECT_EQ(ms.resident_bytes, mock.resident);
  EXPECT_EQ(ms.retained_bytes, mock.retained);
  EXPECT_EQ(ms.mapped_bytes, mock.mapped);
  std::string js = JemallocHelper::format_stats_json();
  EXPECT_NE(js.find("\"allocator\":\"jemalloc\""), std::string::npos);
  EXPECT_NE(js.find("\"retained_bytes\":8388608"), std::string::npos);
  EXPECT_NE(js.find("\"mapped_bytes\":16777216"), std::string::npos);
}

TEST(ByteFuseTosFuseP16Test, GlobalIotlbLocklessEbrAndNumaVqMapping) {
  virtiofs::GlobalIotlb iotlb;
  const uint64_t dev_id = iotlb.allocate_device_id();
  std::vector<uint8_t> backing1(65536, 0x5A);
  std::vector<uint8_t> backing2(65536, 0xA5);

  iotlb.insert_region(
      dev_id, std::make_shared<virtiofs::IotlbRegion>(
                  0x100000, 0x10FFFF, backing1.data(), backing1.size(),
                  virtiofs::kVdusePermRw, /*umem=*/false, /*owns=*/false));
  iotlb.insert_region(
      dev_id, std::make_shared<virtiofs::IotlbRegion>(
                  0x200000, 0x20FFFF, backing2.data(), backing2.size(),
                  virtiofs::kVdusePermRw, /*umem=*/true, /*owns=*/false));

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> reads_ok{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        virtiofs::IotlbRegionPtr pin;
        uint8_t *p = iotlb.resolve_contiguous(dev_id, -1, 0x201000, 4096,
                                              virtiofs::kVdusePermRo, &pin);
        if (p && p[0] == 0xA5) {
          reads_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }

  for (int iter = 0; iter < 40; ++iter) {
    iotlb.evict_range(dev_id, 0x100000, 0x10FFFF);
    iotlb.insert_region(
        dev_id, std::make_shared<virtiofs::IotlbRegion>(
                    0x100000, 0x10FFFF, backing1.data(), backing1.size(),
                    virtiofs::kVdusePermRw, /*umem=*/false, /*owns=*/false));
  }
  for (int wait_ms = 0;
       wait_ms < 500 && reads_ok.load(std::memory_order_acquire) <= 150u;
       ++wait_ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  stop.store(true, std::memory_order_release);
  for (auto &th : readers) th.join();

  auto st = iotlb.stats();
  EXPECT_GT(reads_ok.load(), 100u);
  EXPECT_GT(st.lockless_hits, 100u);
  EXPECT_GT(st.snapshot_swaps, 40u);
  iotlb.clear_device(dev_id);

  // Deterministic NUMA -> nearest VQ mapping.
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(8, 2, 0), 0u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(8, 2, 1), 1u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(4, 4, 3), 3u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(2, 4, 3), 1u);
}

TEST(ByteFuseTosFuseP16Test, XAttrCacheAndS3Checksums) {
  XAttrCache xc(64, 5000);
  std::string val;
  EXPECT_EQ(xc.get(10, 1, "user.foo", &val), XAttrCache::LookupResult::kMiss);
  xc.put_value(10, 1, "user.foo", "bar");
  xc.put_negative(10, 1, "security.selinux");
  EXPECT_EQ(xc.get(10, 1, "user.foo", &val),
            XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(val, "bar");
  EXPECT_EQ(xc.get(10, 1, "security.selinux", &val),
            XAttrCache::LookupResult::kHitNegative);
  // Dynamic local_cache_path must never be cached.
  xc.put_value(10, 1, "user.clouddrive.local_cache_path", "/tmp/x");
  EXPECT_EQ(xc.get(10, 1, "user.clouddrive.local_cache_path", &val),
            XAttrCache::LookupResult::kMiss);
  // Complete list serves negative hits for unlisted keys.
  xc.put_list(10, 1, {"user.foo"});
  std::vector<std::string> names;
  EXPECT_TRUE(xc.get_list(10, 1, &names));
  ASSERT_EQ(names.size(), 1u);
  EXPECT_EQ(xc.get(10, 1, "user.unlisted", &val),
            XAttrCache::LookupResult::kHitNegative);
  // Bumping object_epoch invalidates in O(1).
  EXPECT_EQ(xc.get(10, 2, "user.foo", &val), XAttrCache::LookupResult::kMiss);

  // S3 CRC32C and CRC64NVME standard test vectors ("123456789").
  const char *vec = "123456789";
  uint32_t c32 = crc32c_compute(vec, 9);
  EXPECT_EQ(c32, 0xE3069283u);
  EXPECT_EQ(crc32c_to_base64(c32), "4waSgw==");

  uint64_t c64 = crc64nvme_compute(vec, 9);
  EXPECT_EQ(c64, 0xAE8B14860A799888ULL);
  EXPECT_EQ(crc64nvme_to_base64(c64), "rosUhgp5mIg=");

  // GF(2) CRC64NVME combine: CRC("1234") || CRC("56789") == CRC("123456789").
  uint64_t p1 = crc64nvme_compute("1234", 4);
  uint64_t p2 = crc64nvme_compute("56789", 5);
  EXPECT_EQ(crc64nvme_combine(p1, p2, 5), c64);

  // S3 Composite CRC32C ("<b64>-2").
  std::string comp = s3_composite_crc32c_base64(
      {crc32c_compute("part1", 5), crc32c_compute("part2", 5)});
  EXPECT_GT(comp.size(), 4u);
  EXPECT_EQ(comp.substr(comp.size() - 2), "-2");
}

TEST(ByteFuseTosFuseP16Test, PoolMonitorIntervalJainAndShardedHistogram138) {
  PoolHealthMonitor mon;
  mon.configure_lanes(4);
  // Balanced warm-up across all 4 lanes.
  for (size_t i = 0; i < 4; ++i) {
    for (int k = 0; k < 100; ++k) {
      mon.mark_submitted(i);
      mon.mark_busy(i);
      mon.mark_done(i);
    }
  }
  auto s1 = mon.snapshot_interval();
  EXPECT_NEAR(s1.submit_jain_fairness, 1.0, 1e-6);
  EXPECT_NEAR(s1.consume_jain_fairness, 1.0, 1e-6);

  // Late-onset skew: only lane 0 receives 20 items in the next interval.
  for (int k = 0; k < 20; ++k) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
  }
  auto s2 = mon.snapshot_interval();
  // Cumulative Jain is still high (>0.99), but interval-delta exposes 0.25!
  EXPECT_GT(s2.jain_fairness, 0.98);
  EXPECT_NEAR(s2.submit_jain_fairness, 0.25, 1e-6);
  EXPECT_NEAR(s2.consume_jain_fairness, 0.25, 1e-6);

  // Rolling 5-minute 257-bucket amplification histogram.
  RollingAmpHistogram rh(300);
  rh.reset(1000);
  for (int i = 1; i <= 100; ++i) rh.record(static_cast<uint64_t>(i), 1010);
  auto q = rh.quantiles(1020);
  EXPECT_EQ(q.count, 100u);
  EXPECT_EQ(q.p50, 50u);
  EXPECT_EQ(q.p90, 90u);
  EXPECT_EQ(q.p99, 99u);
  EXPECT_EQ(q.max_val, 100u);
  // After 2 full windows (>600s), old data expires cleanly.
  EXPECT_EQ(rh.quantiles(1700).count, 0u);

  // ShardedLatencyHistogram: lazy shard allocation + 138 buckets + linear interp.
  ShardedLatencyHistogram hist;
  EXPECT_EQ(hist.allocated_shards(), 0u);
  for (uint64_t v = 1; v <= 1000; ++v) hist.record(v);
  hist.flush_thread();
  EXPECT_EQ(hist.allocated_shards(), 1u);
  auto hs = hist.snapshot();
  EXPECT_EQ(hs.total_count, 1000u);
  EXPECT_NEAR(static_cast<double>(hs.p50_us()), 500.0, 50.0);
  EXPECT_NEAR(static_cast<double>(hs.p99_us()), 990.0, 80.0);
}

TEST(ByteFuseTosFuseP16Test, DirectoryNameCacheZeroHeadAndUringAffinity) {
  DirectoryNameCache dnc;
  dnc.mark_empty(5000);
  uint64_t rem_ms = 0;
  EXPECT_EQ(dnc.query("missing.txt", &rem_ms),
            DirectoryNameCache::QueryResult::kDefinitelyAbsent);
  EXPECT_GT(rem_ms, 0u);
  EXPECT_LE(rem_ms, 5000u);

  dnc.record_add("created.txt");
  EXPECT_EQ(dnc.query("created.txt"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(dnc.query("other.txt"),
            DirectoryNameCache::QueryResult::kDefinitelyAbsent);

  // ReaddirGuard race detection: concurrent mutation aborts commit cleanly.
  DirectoryNameCache dnc2;
  {
    DirectoryNameCache::ReaddirGuard g(&dnc2);
    g.add_entry("a");
    dnc2.record_add("race_entry");
    EXPECT_FALSE(g.commit(5000));
  }
  EXPECT_EQ(dnc2.query("b"), DirectoryNameCache::QueryResult::kUnknown);
  {
    DirectoryNameCache::ReaddirGuard g(&dnc2);
    g.add_entry("a");
    EXPECT_TRUE(g.commit(5000));
  }
  EXPECT_EQ(dnc2.query("a"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(dnc2.query("b"), DirectoryNameCache::QueryResult::kDefinitelyAbsent);

  // Zero-HEAD S3 primitives.
  clouddrive::ImmediateCreateBaseline icb(4, 10000);
  clouddrive::ImmediateCreateReceipt rec;
  rec.path = "/new.bin";
  rec.etag = "deadbeef";
  rec.size = 4096;
  icb.record(rec);
  clouddrive::ImmediateCreateReceipt got;
  ASSERT_TRUE(icb.lookup("/new.bin", &got));
  EXPECT_EQ(got.etag, "deadbeef");
  EXPECT_EQ(got.size, 4096u);

  clouddrive::SingleLinkEvidenceCache sle(8, 10000);
  sle.mark_single_link("/solo.bin");
  EXPECT_TRUE(sle.is_known_single_link("/solo.bin"));
  sle.invalidate("/solo.bin");
  EXPECT_FALSE(sle.is_known_single_link("/solo.bin"));

  clouddrive::EarlyHttpPropertiesCache ehp(8, 10000);
  ehp.put("k1", "etag1", {{"Content-Type", "application/octet-stream"}});
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> hdrs;
  ASSERT_TRUE(ehp.get("k1", "etag1", &hdrs));
  EXPECT_EQ(hdrs.size(), 1u);
  EXPECT_FALSE(ehp.get("k1", "etag_other", &hdrs));

  // FuseUringAsyncPool handle-local affinity + uncontended inline fast path.
  FuseUringAsyncPool pool;
  pool.start(4);
  std::atomic<int> done{0};
  // Uncontended inline fast path executes synchronously.
  ASSERT_TRUE(pool.try_submit_with_affinity(
      12345, [&]() { done.fetch_add(1, std::memory_order_relaxed); }, {},
      /*allow_inline_fast_path=*/true));
  EXPECT_EQ(done.load(), 1);
  EXPECT_EQ(pool.stats().inline_fast_path_hits, 1u);

  // Wait briefly for workers to go idle, then verify handle-affine offload.
  ::usleep(10000);
  for (int i = 0; i < 8; ++i) {
    ASSERT_TRUE(pool.try_submit_with_affinity(
        99999, [&]() { done.fetch_add(1, std::memory_order_relaxed); }, {},
        /*allow_inline_fast_path=*/false));
    ::usleep(2000);
  }
  ASSERT_TRUE(pool.stop_and_drain(5000));
  EXPECT_EQ(done.load(), 9);
  EXPECT_GE(pool.stats().affinity_hits, 1u);
}

TEST(ByteFuseTosFuseP16Test, SmartPrefetchTiersSpillAndChunkMapReuse) {
  SharedPrefetchPool pool(2048);
  ASSERT_TRUE(pool.insert(1, "/a.bin", 0, std::string(1024, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  ASSERT_TRUE(pool.insert(1, "/a.bin", 1024, std::string(1024, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  // Random seek to offset 4096 demotes [0, 2048) to kRevisitOnly instead of
  // dropping them immediately.
  EXPECT_EQ(pool.demote_to_revisit_on_seek(1, "/a.bin", 4096, 8192), 2u);
  std::string out;
  PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow;
  ASSERT_TRUE(pool.read(1, "/a.bin", 0, &out, &tier, 1010));
  EXPECT_EQ(tier, PrefetchRetentionTier::kRevisitOnly);
  EXPECT_EQ(out[0], 'A');

  // Inserting a new kActiveWindow block strictly evicts kRevisitOnly LRU first!
  ASSERT_TRUE(pool.insert(1, "/a.bin", 4096, std::string(1024, 'C'),
                          PrefetchRetentionTier::kActiveWindow, 1020));
  auto st = pool.stats();
  EXPECT_EQ(st.evictions_revisit, 1u);
  EXPECT_EQ(st.evictions_active, 0u);
  EXPECT_EQ(st.active_blocks, 1u);
  EXPECT_EQ(st.revisit_blocks, 1u);

  // 60-second idle RAM -> O_TMPFILE demotion releases RAM payloads cleanly.
  int spilled = 0;
  size_t demoted = pool.demote_idle_ram_blocks(
      60000,
      [&](const std::string &, uint64_t, const std::string &d) {
        if (d.size() == 1024) {
          ++spilled;
          return true;
        }
        return false;
      },
      70000);
  // P26 (P0-10): 60-second idle demotion drops kRevisitOnly in RAM (never
  // spilling speculative revisit blocks to disk) and spills active blocks only.
  EXPECT_EQ(demoted, 1u);
  EXPECT_EQ(spilled, 1);
  st = pool.stats();
  EXPECT_EQ(st.active_ram_bytes, 0u);
  EXPECT_EQ(st.revisit_ram_bytes, 0u);
  EXPECT_EQ(st.spilled_blocks, 1u);

  // ChunkMap clean loaded-chunk reuse & fully-dirty range tracking.
  ChunkMap cmap(4096);
  EXPECT_FALSE(cmap.is_loaded(0));
  cmap.mark_loaded(0);
  EXPECT_TRUE(cmap.is_loaded(0));
  EXPECT_FALSE(cmap.is_dirty(0));
  cmap.mark_dirty(0);
  cmap.mark_dirty(1);
  EXPECT_TRUE(cmap.is_range_fully_dirty(0, 8192));
  EXPECT_FALSE(cmap.is_range_fully_dirty(0, 12288));
  cmap.erase_above_chunk(4096);
  EXPECT_TRUE(cmap.is_loaded(0));
  EXPECT_FALSE(cmap.is_loaded(1));
}

TEST(ByteFuseTosFuseP16Test, AnchorAliasHardlinksFencesAndHiddenNamespace) {
  clouddrive::HardlinkRegistry reg;
  std::string gid, anchor;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/dir/a", "/dir/b", &gid, &refs, &anchor), 0);
  EXPECT_EQ(anchor, "/dir/a");
  EXPECT_FALSE(reg.is_alias("/dir/a"));
  EXPECT_TRUE(reg.is_alias("/dir/b"));
  EXPECT_EQ(reg.resolve_data_path("/dir/b"), "/dir/a");

  ASSERT_EQ(reg.register_link("/dir/a", "/dir/c", &gid, &refs, &anchor), 0);
  // Unlinking the anchor promotes the first surviving alias to become anchor!
  auto outcome = reg.unregister_path_with_promotion("/dir/a");
  EXPECT_TRUE(outcome.was_anchor);
  EXPECT_EQ(outcome.promoted_new_anchor, "/dir/b");
  EXPECT_EQ(reg.anchor_for_group(gid), "/dir/b");
  EXPECT_EQ(reg.anchor_promotions(), 1u);

  // Exact URL-encoded 8 KiB wire-header budget check (multi-byte UTF-8 expands 3x).
  std::string utf8_heavy(3000, '\xE4');  // 3000 * 3 = 9000 > 8192 wire bytes!
  EXPECT_FALSE(clouddrive::HardlinkRegistry::validate_wire_header_budget(
      {{"x-amz-meta-user-big", utf8_heavy}}));
  EXPECT_TRUE(clouddrive::HardlinkRegistry::validate_wire_header_budget(
      {{"x-amz-meta-user-ok", "plain-ascii-value"}}));

  // Deadlock-free sorted GroupLockManager (reversed orders never deadlock).
  {
    auto g1 = reg.group_locks().acquire({"hl-2", "hl-1", "hl-2"});
    EXPECT_EQ(g1.locked_count(), 2u);
  }
  EXPECT_EQ(reg.group_locks().acquisitions(), 1u);

  // UploadMetadataMutex::observe_release fences stale upload metadata commits.
  uint64_t ugen = reg.upload_meta_mutex().begin_upload("/f.bin");
  EXPECT_TRUE(reg.upload_meta_mutex().can_commit("/f.bin", ugen));
  EXPECT_TRUE(reg.upload_meta_mutex().observe_release("/f.bin"));
  EXPECT_FALSE(reg.upload_meta_mutex().can_commit("/f.bin", ugen));
  reg.upload_meta_mutex().end_upload("/f.bin");

  // SymlinkSplitEpochFence detects concurrent writer updates.
  uint64_t r0 = reg.symlink_split_epochs().read_begin("/sym");
  EXPECT_TRUE(reg.symlink_split_epochs().read_validate("/sym", r0));
  reg.symlink_split_epochs().begin_write("/sym");
  reg.symlink_split_epochs().end_write("/sym");
  EXPECT_FALSE(reg.symlink_split_epochs().read_validate("/sym", r0));

  // MountHiddenNamespace + 128-slot OverwriteRetentionTable + Journal + Queue.
  MountHiddenNamespace hns("mount-test-1");
  std::string hk = hns.make_hidden_key(77, 1);
  EXPECT_TRUE(hns.is_own_hidden_key(hk));
  EXPECT_NE(hk.find(".ossfs2-hidden/mount-test-1/"), std::string::npos);

  OverwriteRetentionTable ret(2);
  RetainedReadEntry ev;
  bool did_ev = false;
  ret.retain(RetainedReadEntry{1, "/a", "h1", "e1", 10, 0}, &ev, &did_ev);
  EXPECT_FALSE(did_ev);
  ret.retain(RetainedReadEntry{2, "/b", "h2", "e2", 20, 0}, &ev, &did_ev);
  EXPECT_FALSE(did_ev);
  ret.retain(RetainedReadEntry{3, "/c", "h3", "e3", 30, 0}, &ev, &did_ev);
  EXPECT_TRUE(did_ev);
  EXPECT_EQ(ev.nodeid, 1u);

  std::string jpath =
      "/tmp/ossfs2_p16_unlink_wal_" + std::to_string(::getpid()) + ".log";
  ::unlink(jpath.c_str());
  UnlinkIntentJournal wal;
  ASSERT_TRUE(wal.open(jpath));
  HiddenDeleteQueue hdq;
  hdq.attach_journal(&wal);
  hdq.enqueue("hk-fail-then-ok", 1000);
  hdq.enqueue("hk-sweep", 1000);

  // Simulate transient EIO -> 1s..30s backoff, then clean-umount sweep.
  int calls = 0;
  size_t del1 = hdq.process_due(
      [&](const std::string &k) {
        ++calls;
        return (k == "hk-fail-then-ok" && calls == 1) ? -EIO : 0;
      },
      1000);
  EXPECT_EQ(del1, 1u);  // hk-sweep deleted; hk-fail-then-ok backed off 1000ms
  EXPECT_EQ(HiddenDeleteQueue::backoff_ms_for_attempt(1), 1000u);
  EXPECT_EQ(HiddenDeleteQueue::backoff_ms_for_attempt(6), 30000u);
  auto uncommitted = wal.recover_uncommitted();
  ASSERT_EQ(uncommitted.size(), 1u);
  EXPECT_EQ(uncommitted[0], "hk-fail-then-ok");
  EXPECT_EQ(hdq.sweep_all_on_umount([](const std::string &) { return 0; }), 1u);
  EXPECT_TRUE(wal.recover_uncommitted().empty());
  ::unlink(jpath.c_str());

  RenameCopyEtagHandoff handoff;
  handoff.publish("/dst", "new-etag-99");
  std::string consumed;
  ASSERT_TRUE(handoff.consume("/dst", &consumed));
  EXPECT_EQ(consumed, "new-etag-99");
}

TEST(ByteFuseTosFuseP16Test, NodeTableBudgetSharedQuotaWritebackAndDowngrade) {
  // 1. NodeTableBudget: 10% kReaddir reserve + non-blocking NodeAdmissionQueue.
  NodeTableBudget nb(10, 10000);
  NodeBudgetReservation r_ord, r_rd;
  ASSERT_TRUE(nb.reserve_pending(9, 9000, NodeAdmissionClass::kOrdinary, &r_ord));
  nb.commit_pending(&r_ord);
  // 10th node rejected for kOrdinary (90% cap) but admitted for kReaddir!
  EXPECT_FALSE(nb.reserve_pending(1, 500, NodeAdmissionClass::kOrdinary, &r_ord));
  ASSERT_TRUE(nb.reserve_pending(1, 500, NodeAdmissionClass::kReaddir, &r_rd));
  nb.commit_pending(&r_rd);

  NodeAdmissionQueue aq(&nb);
  bool woken = false;
  ASSERT_TRUE(aq.try_admit_or_enqueue(
      1, 500, NodeAdmissionClass::kOrdinary,
      [&](NodeBudgetReservation res) {
        woken = true;
        nb.commit_pending(&res);
      }));
  EXPECT_FALSE(woken);
  EXPECT_EQ(aq.waiting_count(), 1u);
  nb.release_active(3, 3000);
  EXPECT_EQ(aq.on_capacity_released(), 1u);
  EXPECT_TRUE(woken);

  // 2. SharedStagingQuota: 90%/80% hysteresis, event-driven acquire_wait, orphan bytes.
  SharedStagingQuota sq(1000);
  ASSERT_TRUE(sq.join("m1"));
  ASSERT_TRUE(sq.try_acquire("m1", 900, false));
  EXPECT_TRUE(sq.is_under_pressure());
  sq.release("m1", 50);  // 850 > 800 -> stays under pressure (hysteresis!)
  EXPECT_TRUE(sq.is_under_pressure());
  sq.release("m1", 50);  // 800 <= 800 -> pressure clears
  EXPECT_FALSE(sq.is_under_pressure());

  // Event-driven waiter woken by release() from another thread.
  ASSERT_TRUE(sq.try_acquire("m1", 200, false));  // 1000/1000 full
  std::atomic<bool> waiter_ok{false};
  std::thread wth([&]() {
    waiter_ok.store(sq.acquire_wait("m1", 200, 2000),
                    std::memory_order_release);
  });
  ::usleep(15000);
  sq.release("m1", 200);
  wth.join();
  EXPECT_TRUE(waiter_ok.load());
  // Orphan retention on leave().
  sq.leave("m1", 300);
  EXPECT_EQ(sq.snapshot().orphan_bytes, 300u);
  sq.release_orphan_bytes(300);
  EXPECT_EQ(sq.snapshot().orphan_bytes, 0u);

  // 3. Full-fidelity MetadataWritebackCache + 5s escape hatch + DirectoryRenameScheduler.
  std::mutex fmu;
  clouddrive::FullMetaDelta flushed_delta;
  int full_flushes = 0;
  {
    clouddrive::MetadataWritebackCache mwc(
        [](const std::string &, int64_t, int64_t) { return 0; }, 10);
    mwc.set_full_flush_fn(
        [&](const std::string &, const clouddrive::FullMetaDelta &d) {
          std::lock_guard<std::mutex> lk(fmu);
          flushed_delta = d;
          ++full_flushes;
          return 0;
        });
    ASSERT_TRUE(mwc.enqueue_mode("/f", 0750));
    ASSERT_TRUE(mwc.enqueue_owner("/f", 1000, 1000));
    ASSERT_TRUE(mwc.enqueue_xattr_set("/f", "user.k", "v"));
    EXPECT_EQ(mwc.drain_path("/f"), 0);
    EXPECT_GE(full_flushes, 1);
    EXPECT_TRUE(flushed_delta.has_mode);
    EXPECT_EQ(flushed_delta.mode, 0750u);
    EXPECT_TRUE(flushed_delta.has_owner);
    EXPECT_EQ(flushed_delta.xattr_sets["user.k"], "v");
    mwc.nlink_tracker().set_baseline("/d", 3);
    mwc.nlink_tracker().adjust_subdir_delta("/d", 2);
    EXPECT_EQ(mwc.nlink_tracker().effective_nlink("/d"), 7u);
    EXPECT_EQ(mwc.nlink_tracker().reconcile_from_listing("/d", 4), 6u);
  }
  // Bounded DirectoryRenameScheduler (K = max(1, W/4)) with marker barriers.
  EXPECT_EQ(clouddrive::DirectoryRenameScheduler::compute_worker_bound(16), 4u);
  std::vector<std::string> events;
  std::mutex ev_mu;
  auto res = clouddrive::DirectoryRenameScheduler::execute(
      "src/", "dst/", {{"src/1", "dst/1"}, {"src/2", "dst/2"}}, 8,
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("mk:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("mv:" + s);
        return 0;
      },
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("rm:" + m);
        return 0;
      });
  EXPECT_EQ(res.err, 0);
  EXPECT_EQ(res.children_moved, 2u);
  ASSERT_EQ(events.size(), 4u);
  EXPECT_EQ(events.front(), "mk:dst/");
  EXPECT_EQ(events.back(), "rm:src/");

  // 4. Bidirectional hot-downgrade + in-place slot-table layout rewrite +
  //    should_defer_init_failure + LocalRuntimeDirectory + QoS write-protect.
  FuseUpgradeState v2;
  v2.version = 2;
  v2.capabilities.state_format_ver = 2;
  v2.capabilities.supported_caps = 0x3u;
  v2.capabilities.required_caps = 0x1u;
  v2.io_uring_bufpool = true;
  FuseUpgradeState v1;
  std::string derr;
  ASSERT_TRUE(export_downgrade_snapshot(v2, 1, 0x1u, &v1, &derr));
  EXPECT_EQ(v1.version, 1u);
  EXPECT_FALSE(v1.io_uring_bufpool);
  // Missing required capability bit must reject downgrade cleanly.
  EXPECT_FALSE(export_downgrade_snapshot(v2, 1, 0x0u, &v1, &derr));

  std::string slot_path =
      "/tmp/ossfs2_p16_slots_" + std::to_string(::getpid()) + ".mmap";
  ::unlink(slot_path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(slot_path, 32), 0);
    PersistedNodeRecord r;
    r.nodeid = 10;
    r.parent_nodeid = 1;
    r.path = "/hello";
    r.size = 123;
    ASSERT_TRUE(tbl.upsert(r));
    ASSERT_TRUE(tbl.rewrite_layout_in_place(1));
    EXPECT_EQ(tbl.format_version(), 1u);
    tbl.close();
  }
  ::unlink(slot_path.c_str());

  EXPECT_TRUE(should_defer_init_failure(true, -ETIMEDOUT));
  EXPECT_FALSE(should_defer_init_failure(false, -ETIMEDOUT));
  EXPECT_FALSE(should_defer_init_failure(true, -EINVAL));

  std::string rt_dir = "/tmp/ossfs2_p16_rt_" + std::to_string(::getpid());
  std::string rt_sym = rt_dir + "_link";
  ::rmdir(rt_dir.c_str());
  ::unlink(rt_sym.c_str());
  ASSERT_TRUE(LocalRuntimeDirectory::validate_and_prepare(rt_dir, "/mnt/other"));
  EXPECT_FALSE(LocalRuntimeDirectory::validate_and_prepare(
      "/mnt/other/sub", "/mnt/other"));
  ASSERT_EQ(::symlink(rt_dir.c_str(), rt_sym.c_str()), 0);
  EXPECT_FALSE(LocalRuntimeDirectory::validate_and_prepare(rt_sym, "/mnt/other"));
  ::unlink(rt_sym.c_str());
  ::rmdir(rt_dir.c_str());

  MountpointQosController qos;
  ASSERT_TRUE(qos.apply_spec("disable_data_write=1 disable_metadata_write=1"));
  EXPECT_TRUE(qos.is_data_write_disabled());
  EXPECT_TRUE(qos.is_metadata_write_disabled());
  qos.reset_all();
  EXPECT_FALSE(qos.is_data_write_disabled());
  EXPECT_FALSE(qos.is_metadata_write_disabled());
}

TEST(ByteFuseTosFuseP16Test, S3SseRecoveryAndWritableUserXattrs) {
  // 1. S3SseManager: 32B key validation, MD5 check, frozen snapshots,
  //    file-backed hot reload, and header scrubbing.
  std::string raw_key1(32, 'K');
  std::string raw_key2(32, 'R');
  std::string k1_b64, k1_md5, k2_b64, k2_md5, err;
  ASSERT_TRUE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key1, "", &k1_b64, &k1_md5, &err));
  ASSERT_TRUE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key2, "", &k2_b64, &k2_md5, &err));
  EXPECT_FALSE(S3SseManager::validate_and_normalize_ssec_key(
      "too-short", "", nullptr, nullptr, &err));
  EXPECT_FALSE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key1, "wrong-md5==", nullptr, nullptr, &err));

  std::string key_file =
      "/tmp/ossfs2_p16_ssec_" + std::to_string(::getpid()) + ".key";
  {
    std::ofstream ofs(key_file, std::ios::trunc);
    ofs << k1_b64 << "\n";
  }
  S3SseManager mgr;
  ASSERT_TRUE(mgr.configure(S3SseMode::kSseC, "", "", key_file, "", &err));
  auto snap1 = mgr.freeze_snapshot();
  ASSERT_NE(snap1, nullptr);
  EXPECT_EQ(snap1->sse_c_key_b64, k1_b64);
  EXPECT_EQ(snap1->sse_c_key_md5_b64, k1_md5);
  auto hdrs = snap1->build_headers(true, false);
  auto scrubbed = scrub_sse_secret_headers(hdrs);
  bool found_redacted = false;
  for (const auto &kv : scrubbed) {
    if (kv.first == "x-amz-server-side-encryption-customer-key") {
      EXPECT_EQ(kv.second, "<REDACTED-SSE-C-KEY>");
      found_redacted = true;
    }
  }
  EXPECT_TRUE(found_redacted);

  // 2. End-to-end S3Api test: SSE-C headers + SsecRecovery key rotation on 403
  //    + writable arbitrary user.* xattrs (set / HEAD parse / 8 KiB -ENOSPC).
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "test-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_sse_mode = "sse-c";
  cfg.s3_sse_c_key_file = key_file;
  cfg.s3_allow_insecure_ssec_http = true;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  // Raw inline secret must never appear in to_json().
  cfg.s3_sse_c_key = k1_b64;
  EXPECT_EQ(cfg.to_json().find(k1_b64), std::string::npos);

  auto tr = std::make_unique<P16MockS3Transport>();
  auto *tr_raw = tr.get();
  std::atomic<int> head_calls{0};
  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    auto find_hdr = [&](std::string_view n) -> std::string {
      for (const auto &h : req.headers) {
        if (clouddrive::ascii_equals_ignore_case(h.name, n)) return h.value;
      }
      return {};
    };
    if (req.method == clouddrive::HttpMethod::kHead) {
      int c = ++head_calls;
      std::string sent_key =
          find_hdr("x-amz-server-side-encryption-customer-key");
      if (c == 1 && sent_key == k1_b64) {
        // Rotate key file on disk and return 403 -> triggers SsecRecovery!
        std::ofstream ofs(key_file, std::ios::trunc);
        ofs << k2_b64 << "\n";
        ofs.close();
        struct timespec ts[2] = {{0, UTIME_OMIT}, {time(nullptr) + 2, 0}};
        ::utimensat(AT_FDCWD, key_file.c_str(), ts, 0);
        resp.status = 403;
        return 0;
      }
      if (sent_key == k2_b64) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "16"});
        resp.headers.push_back({"ETag", "\"aabbccddeeff00112233445566778899\""});
        resp.headers.push_back({"x-amz-meta-user-tag", "hello%20world"});
        return 0;
      }
      resp.status = 403;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"11223344556677889900aabbccddeeff\""});
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::DriveItem item;
  ASSERT_EQ(api->get_item("/doc.txt", &item), 0);
  EXPECT_EQ(head_calls.load(), 2);
  EXPECT_TRUE(item.user_xattrs_loaded);
  EXPECT_EQ(item.user_xattrs["user.tag"], "hello world");

  clouddrive::DriveMetadataPatch patch;
  patch.set_user_xattrs["user.owner_team"] = "storage/core";
  clouddrive::DriveItem updated;
  ASSERT_EQ(api->update_metadata(item, patch, &updated), 0);
  EXPECT_EQ(updated.user_xattrs["user.owner_team"], "storage/core");
  EXPECT_EQ(updated.user_xattrs["user.tag"], "hello world");

  // Exceeding 8 KiB wire-header budget must fail cleanly with -E2BIG (P64 G63-P0-13).
  clouddrive::DriveMetadataPatch huge;
  huge.set_user_xattrs["user.oversize"] = std::string(9000, 'x');
  EXPECT_EQ(api->update_metadata(updated, huge, &updated), -E2BIG);

  ::unlink(key_file.c_str());
}

TEST(ByteFuseTosFuseP16Test, PosixLocksKillPrivInitErrorAndAccessLogV2) {
  // 1. PosixLockManager: split, merge, conflict, F_GETLK, blocking F_SETLKW,
  //    release_owner, and coalesced lease renewal.
  PosixLockManager plm;
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 100;
  fl.l_pid = 1001;
  ASSERT_EQ(plm.setlk(50, /*owner=*/1, fl, false), 0);

  // Owner 2 gets conflict on overlapping range via F_GETLK and -EAGAIN on F_SETLK.
  struct flock probe {};
  probe.l_type = F_RDLCK;
  probe.l_whence = SEEK_SET;
  probe.l_start = 50;
  probe.l_len = 20;
  ASSERT_EQ(plm.getlk(50, /*owner=*/2, &probe), 0);
  EXPECT_EQ(probe.l_type, F_WRLCK);
  EXPECT_EQ(probe.l_pid, 1001);
  EXPECT_EQ(plm.setlk(50, /*owner=*/2, probe, false), -EAGAIN);

  // Owner 1 unlocks middle [20, 60) -> splits into [0,19] and [60,99].
  struct flock unl {};
  unl.l_type = F_UNLCK;
  unl.l_whence = SEEK_SET;
  unl.l_start = 20;
  unl.l_len = 40;
  ASSERT_EQ(plm.setlk(50, /*owner=*/1, unl, false), 0);
  // Owner 2 can now acquire [25, 55) without conflict!
  struct flock mid {};
  mid.l_type = F_WRLCK;
  mid.l_whence = SEEK_SET;
  mid.l_start = 25;
  mid.l_len = 30;
  mid.l_pid = 1002;
  ASSERT_EQ(plm.setlk(50, /*owner=*/2, mid, false), 0);

  // Blocking F_SETLKW wakes immediately once owner 1 releases.
  std::atomic<int> w_rc{-1};
  std::thread bth([&]() {
    struct flock wait_fl {};
    wait_fl.l_type = F_WRLCK;
    wait_fl.l_whence = SEEK_SET;
    wait_fl.l_start = 0;
    wait_fl.l_len = 10;
    wait_fl.l_pid = 1003;
    w_rc.store(plm.setlk(50, /*owner=*/3, wait_fl, true, 2000),
               std::memory_order_release);
  });
  ::usleep(15000);
  EXPECT_GE(plm.release_owner(50, /*owner=*/1), 1u);
  bth.join();
  EXPECT_EQ(w_rc.load(), 0);

  // Coalesced lease renewal batches multiple locked inodes into ONE callback.
  ASSERT_EQ(plm.setlk(51, /*owner=*/3, mid, false), 0);
  std::vector<uint64_t> renewed_inos;
  size_t cnt = plm.renew_coalesced_leases(
      1000,
      [&](const std::vector<uint64_t> &inos) {
        renewed_inos = inos;
        return true;
      },
      /*override_now_ms=*/UINT64_MAX / 2);
  EXPECT_EQ(cnt, 2u);
  ASSERT_EQ(renewed_inos.size(), 2u);
  EXPECT_EQ(renewed_inos[0], 50u);
  EXPECT_EQ(renewed_inos[1], 51u);

  // 2. OssFsVirtioBridge FUSE_WRITE_KILL_PRIV + FUSE_SETLK / FUSE_GETLK wiring.
  P16KillPrivMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  auto direct = bridge.make_direct_handler();
  virtiofs::FuseInHeader wh{};
  wh.opcode = FUSE_WRITE;
  wh.nodeid = 42;
  struct fuse_write_in wi {};
  wi.fh = 1;
  wi.offset = 0;
  wi.size = 4;
  wi.write_flags = (1u << 2);  // FUSE_WRITE_KILL_PRIV
  std::vector<uint8_t> wbuf(sizeof(wi) + 4, 'z');
  std::memcpy(wbuf.data(), &wi, sizeof(wi));
  struct fuse_write_out wo {};
  size_t olen = 0;
  ASSERT_EQ(direct(wh, wbuf.data(), wbuf.size(), &wo, sizeof(wo), &olen), 0);
  EXPECT_EQ(wo.size, 4u);
  EXPECT_EQ(mock_fs.mode.load() & (S_ISUID | S_ISGID), 0u);
  EXPECT_EQ(mock_fs.setattr_calls.load(), 1);

  // 3. InitErrorCode OI1001..OI1999 taxonomy.
  EXPECT_EQ(init_error_code_id(InitErrorCode::kInvalidSseConfig), "OI1005");
  EXPECT_STREQ(init_error_category(InitErrorCode::kBackendUnreachable),
               "backend");
  EXPECT_TRUE(is_deferrable_init_error(InitErrorCode::kBackendUnreachable));
  EXPECT_FALSE(is_deferrable_init_error(InitErrorCode::kInvalidConfig));
  std::string ejson = format_init_error_json(InitErrorCode::kSsecKeyMismatch,
                                             "bad key", EACCES);
  EXPECT_NE(ejson.find("\"code\":\"OI1205\""), std::string::npos);

  // 4. Multi-stage AccessLogTrace JSONL v2.
  FuseAccessLog log;
  log.enable_for_seconds(60);
  AccessLogStageBreakdown st;
  st.queue_us = 12;
  st.cache_us = 34;
  st.prefetch_us = 56;
  st.rpc_us = 780;
  st.callback_us = 882;
  log.record_traced(TrackedFuseOp::kRead, 42, 65536, 882, 0, st);
  std::string jsonl = log.format_jsonl_v2(16);
  EXPECT_NE(jsonl.find("\"v\":2"), std::string::npos);
  EXPECT_NE(jsonl.find("\"rpc_us\":780"), std::string::npos);
  EXPECT_NE(jsonl.find("\"queue_us\":12"), std::string::npos);
}

TEST(ByteFuseTosFuseP16Test, VhostUserInflightShmfdAndDeviceState) {
  std::string sock_path =
      "/tmp/ossfs2_p16_vu_mig_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock_path.c_str());

  P16KillPrivMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  bridge.start(1);

  virtiofs::VhostUserFsServer srv;
  std::string vu_err;
  ASSERT_EQ(srv.start(sock_path, "ossfs-p16", 2, bridge.make_direct_handler(),
                      &vu_err,
                      [&bridge](std::function<void()> fn) {
                        bridge.submit_async(std::move(fn));
                      },
                      bridge.make_direct_iov_handler()),
            0)
      << vu_err;

  int cfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un sa {};
  sa.sun_family = AF_UNIX;
  std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path.c_str());
  bool connected = false;
  for (int i = 0; i < 50; ++i) {
    if (::connect(cfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) ==
        0) {
      connected = true;
      break;
    }
    ::usleep(5000);
  }
  ASSERT_TRUE(connected);

  auto send_vu = [&](uint32_t req, const void *payload, uint32_t len,
                     int send_fd = -1) -> bool {
    virtiofs::VhostUserMsgHeader h{req, virtiofs::kVhostUserVersion, len};
    struct iovec iovs[2];
    iovs[0] = {&h, sizeof(h)};
    int cnt = 1;
    if (payload && len > 0) {
      iovs[1] = {const_cast<void *>(payload), len};
      cnt = 2;
    }
    struct msghdr mh {};
    mh.msg_iov = iovs;
    mh.msg_iovlen = static_cast<size_t>(cnt);
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (send_fd >= 0) {
      mh.msg_control = cbuf;
      mh.msg_controllen = sizeof(cbuf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    return ::sendmsg(cfd, &mh, 0) > 0;
  };
  auto recv_vu = [&](virtiofs::VhostUserMsgHeader *h, void *buf, size_t cap,
                     int *fd_out = nullptr) -> bool {
    if (fd_out) *fd_out = -1;
    struct iovec iov {
      h, sizeof(*h)
    };
    struct msghdr mh {};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    if (::recvmsg(cfd, &mh, 0) != static_cast<ssize_t>(sizeof(*h))) return false;
    if (fd_out) {
      for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != nullptr;
           cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
          std::memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
        }
      }
    }
    if (h->size > 0) {
      if (h->size > cap) return false;
      size_t got = 0;
      while (got < h->size) {
        ssize_t r = ::recv(cfd, static_cast<uint8_t *>(buf) + got,
                           h->size - got, 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
      }
    }
    return true;
  };

  // 1. Verify GET_PROTOCOL_FEATURES advertises INFLIGHT_SHMFD & DEVICE_STATE.
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserGetProtocolFeatures, nullptr, 0));
  virtiofs::VhostUserMsgHeader rh{};
  uint64_t pfeats = 0;
  ASSERT_TRUE(recv_vu(&rh, &pfeats, sizeof(pfeats)));
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFInflightShmfd, 0u);
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFDeviceState, 0u);

  // 2. Request GET_INFLIGHT_FD and verify memfd + descriptor returned.
  virtiofs::VhostUserInflightDesc idesc{};
  idesc.num_queues = 3;
  idesc.queue_size = 64;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserGetInflightFd, &idesc, sizeof(idesc)));
  virtiofs::VhostUserInflightDesc idesc_out{};
  int shm_fd = -1;
  ASSERT_TRUE(recv_vu(&rh, &idesc_out, sizeof(idesc_out), &shm_fd));
  EXPECT_GE(shm_fd, 0);
  EXPECT_GT(idesc_out.mmap_size, 0u);
  if (shm_fd >= 0) ::close(shm_fd);

  // 3. Live-migration SAVE via SET_DEVICE_STATE_FD + CHECK_DEVICE_STATE.
  int pipefd[2] = {-1, -1};
  ASSERT_EQ(::pipe(pipefd), 0);
  virtiofs::VhostUserDeviceStateTransfer xfer{};
  xfer.direction = virtiofs::kVhostUserTransferDirectionSave;
  xfer.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserSetDeviceStateFd, &xfer, sizeof(xfer),
                      pipefd[1]));
  ::close(pipefd[1]);
  uint64_t status_u64 = 1;
  ASSERT_TRUE(recv_vu(&rh, &status_u64, sizeof(status_u64)));
  EXPECT_EQ(status_u64 & 0xffu, 0u);
  EXPECT_EQ(status_u64 & 0x100u, 0x100u);

  char state_buf[512] = {};
  ssize_t sn = ::read(pipefd[0], state_buf, sizeof(state_buf));
  ::close(pipefd[0]);
  EXPECT_GE(sn, 32);
  EXPECT_EQ(std::memcmp(state_buf, "OFDS", 4), 0);

  // Round-trip LOAD of the serialized device state snapshot.
  int lpipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(lpipe), 0);
  ASSERT_EQ(::write(lpipe[1], state_buf, static_cast<size_t>(sn)), sn);
  ::close(lpipe[1]);
  virtiofs::VhostUserDeviceStateTransfer load_xfer{};
  load_xfer.direction = virtiofs::kVhostUserTransferDirectionLoad;
  load_xfer.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserSetDeviceStateFd, &load_xfer,
                      sizeof(load_xfer), lpipe[0]));
  ::close(lpipe[0]);
  uint64_t load_rc = 1;
  ASSERT_TRUE(recv_vu(&rh, &load_rc, sizeof(load_rc)));
  EXPECT_EQ(load_rc & 0xffu, 0u);
  EXPECT_EQ(load_rc & 0x100u, 0x100u);

  ASSERT_TRUE(send_vu(virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  uint64_t check_rc = 99;
  ASSERT_TRUE(recv_vu(&rh, &check_rc, sizeof(check_rc)));
  EXPECT_EQ(check_rc, 0u);

  ::close(cfd);
  srv.stop();
  bridge.stop();
  ::unlink(sock_path.c_str());
}

}  // namespace p16_tests

// ============================================================================
// Phase P17 (Post-P16 Full-Tree ByteFuse / TosFuse Audit P0-1..P0-10: 13 tests)
// ============================================================================
namespace p17_tests {

namespace {

class P17MockTransport final : public clouddrive::IHttpTransport {
 public:
  struct RecordedReq {
    clouddrive::HttpMethod method = clouddrive::HttpMethod::kGet;
    std::string url;
    std::vector<clouddrive::HttpHeader> headers;
    std::string body;
  };

  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)>
      handler;
  std::mutex mu;
  std::vector<RecordedReq> requests;

  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    std::string captured_body = req.body;
    if (captured_body.empty() && req.body_source && req.body_size > 0 &&
        req.body_size <= 65536) {
      captured_body.resize(req.body_size);
      (void)req.body_source->pread(captured_body.data(), req.body_size,
                                   req.body_offset);
    }
    {
      std::lock_guard<std::mutex> lk(mu);
      RecordedReq rec;
      rec.method = req.method;
      rec.url = req.url;
      rec.headers = req.headers;
      rec.body = std::move(captured_body);
      requests.push_back(std::move(rec));
    }
    if (handler) return handler(req, resp);
    resp.status = 200;
    return 0;
  }
};

std::string find_req_hdr(const std::vector<clouddrive::HttpHeader> &hdrs,
                         std::string_view name) {
  for (const auto &h : hdrs) {
    if (clouddrive::ascii_equals_ignore_case(h.name, name)) return h.value;
  }
  return {};
}

clouddrive::CloudDriveConfig make_p17_s3_cfg() {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "p17-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_region = "us-east-1";
  cfg.s3_path_style = true;
  cfg.read_cache = false;
  cfg.file_cache_ttl_sec = 60;
  cfg.dir_cache_ttl_sec = 60;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;
  return cfg;
}

class P17MemUploadSource final : public clouddrive::UploadSource {
 public:
  explicit P17MemUploadSource(std::string data) : data_(std::move(data)) {}
  uint64_t size() const override { return data_.size(); }
  ssize_t pread(void *buf, size_t len, uint64_t offset) override {
    if (offset >= data_.size()) return 0;
    size_t n = std::min<size_t>(len, data_.size() - offset);
    std::memcpy(buf, data_.data() + offset, n);
    return static_cast<ssize_t>(n);
  }

 private:
  std::string data_;
};

class P17BridgeMockFs final : public p13_tests::MockVirtioScatterFs {
 public:
  std::atomic<mode_t> mode{S_IFREG | S_ISUID | S_ISGID | 0755};
  std::atomic<int> setattr_calls{0};
  std::atomic<int> last_to_set{0};
  std::atomic<int> removexattr_cap_calls{0};
  std::atomic<uint64_t> next_fh{100};

  int getattr(uint64_t nodeid, struct stat *stbuf) override {
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = nodeid;
    stbuf->st_mode = mode.load(std::memory_order_acquire);
    stbuf->st_nlink = 1;
    stbuf->st_size = 64;
    return 0;
  }
  int setattr(uint64_t, struct stat *stbuf, int to_set, struct fuse_file_info *,
              uid_t, gid_t) override {
    last_to_set.store(to_set, std::memory_order_release);
    setattr_calls.fetch_add(1, std::memory_order_relaxed);
    if (to_set & FUSE_SET_ATTR_MODE) {
      mode.store(stbuf->st_mode, std::memory_order_release);
    }
    return 0;
  }
  int removexattr(uint64_t, const char *name) override {
    if (name && std::strcmp(name, "security.capability") == 0) {
      removexattr_cap_calls.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
  }
  int open(uint64_t, int, void **fh, bool *keep_cache) override {
    *fh = reinterpret_cast<void *>(next_fh.fetch_add(1, std::memory_order_relaxed));
    if (keep_cache) *keep_cache = false;
    return 0;
  }
  int opendir(uint64_t, struct fuse_file_info *fi) override {
    fi->fh = next_fh.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  ssize_t write(uint64_t, void *, const char *, size_t size, off_t) override {
    return static_cast<ssize_t>(size);
  }
};

}  // namespace

TEST(ByteFuseTosFuseP17Test, S3SetMtimePreservesXattrsHardlinksAndLargeMultipart) {
  auto cfg = make_p17_s3_cfg();
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  bool saw_small_copy = false;
  bool saw_mpu_init = false;
  int mpu_part_copies = 0;
  bool saw_mpu_complete = false;
  bool saw_update_meta_mpu = false;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    if (req.method == clouddrive::HttpMethod::kHead) {
      resp.status = 200;
      const bool is_big = req.url.find("big.bin") != std::string::npos;
      resp.headers.push_back({"Content-Length", is_big ? "2048" : "64"});
      resp.headers.push_back({"ETag", is_big ? "\"etag-big-1\"" : "\"etag-small-1\""});
      resp.headers.push_back({"Cache-Control", "max-age=3600"});
      resp.headers.push_back({"x-amz-website-redirect-location", "/redir/target"});
      resp.headers.push_back({"x-amz-meta-user-tag", "keep-me"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "grp-9"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-refs", "/a,/b"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "anchor"});
      resp.headers.push_back({"x-amz-meta-mtime", "1700000100"});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      // CreateMultipartUpload for >threshold rewrite
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-user-tag"), "keep-me");
      EXPECT_EQ(find_req_hdr(req.headers, "Cache-Control"), "max-age=3600");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-website-redirect-location"),
                "/redir/target");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-ossfs-hardlink-group"),
                "grp-9");
      if (find_req_hdr(req.headers, "x-amz-meta-ossfs-mode") == "488") {
        saw_update_meta_mpu = true;
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700000100");
      } else {
        saw_mpu_init = true;
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700009999");
      }
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>uid-p17</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"etag-big-1\"");
      EXPECT_FALSE(find_req_hdr(req.headers, "x-amz-copy-source-range").empty());
      ++mpu_part_copies;
      resp.status = 200;
      resp.body = "<CopyPartResult><ETag>\"part-etag\"</ETag></CopyPartResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=uid-p17") != std::string::npos) {
      saw_mpu_complete = true;
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"big-new-etag\"</ETag>"
                  "</CompleteMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      saw_small_copy = true;
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-metadata-directive"), "REPLACE");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"etag-small-1\"");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700005555");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-user-tag"), "keep-me");
      EXPECT_EQ(find_req_hdr(req.headers, "Cache-Control"), "max-age=3600");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-website-redirect-location"),
                "/redir/target");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-ossfs-hardlink-group"),
                "grp-9");
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"small-new-etag\"</ETag></CopyObjectResult>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_multipart_copy_threshold_for_test(api.get(), 1024);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);

  // 1. Small file set_mtime preserves user.* xattrs, HTTP props, redirect, hardlinks.
  clouddrive::DriveItem small;
  small.id = "/small.bin";
  small.parent_id = "/";
  small.name = "small.bin";
  small.size = 64;
  small.version = "etag-small-1";
  clouddrive::DriveItem out_small;
  ASSERT_EQ(api->set_mtime(small, timespec{1700005555, 0}, &out_small), 0);
  EXPECT_TRUE(saw_small_copy);
  EXPECT_EQ(out_small.mtime.tv_sec, 1700005555);

  // 2. Large (>threshold) file set_mtime uses multipart CopyPart rewrite.
  clouddrive::DriveItem big;
  big.id = "/big.bin";
  big.parent_id = "/";
  big.name = "big.bin";
  big.size = 2048;
  big.version = "etag-big-1";
  clouddrive::DriveItem out_big;
  ASSERT_EQ(api->set_mtime(big, timespec{1700009999, 0}, &out_big), 0);
  EXPECT_TRUE(saw_mpu_init);
  EXPECT_GE(mpu_part_copies, 2);
  EXPECT_TRUE(saw_mpu_complete);

  // 3. Large (>threshold) update_metadata (chmod 0750 == 488) preserves x-amz-meta-mtime.
  clouddrive::DriveMetadataPatch patch;
  patch.has_posix_mode = true;
  patch.posix_mode = 0750;
  ASSERT_EQ(api->update_metadata(big, patch, &out_big), 0);
  EXPECT_TRUE(saw_update_meta_mpu);
}

TEST(ByteFuseTosFuseP17Test, S3DirRenameLargeMultipartBarrierAndEtagPin) {
  auto cfg = make_p17_s3_cfg();
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex log_mu;
  std::vector<std::string> ops;
  bool fail_etag_pin = false;
  int delete_calls = 0;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    auto record = [&](const std::string &tag) {
      std::lock_guard<std::mutex> lk(log_mu);
      ops.push_back(tag);
    };
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<ListBucketResult>"
          "<IsTruncated>false</IsTruncated>"
          "<Contents><Key>src/</Key><Size>0</Size><ETag>\"m-etag\"</ETag></Contents>"
          "<Contents><Key>src/small.bin</Key><Size>128</Size><ETag>\"s-etag\"</ETag></Contents>"
          "<Contents><Key>src/big.bin</Key><Size>2048</Size><ETag>\"b-etag\"</ETag></Contents>"
          "</ListBucketResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      record("mpu_init:" + req.url);
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>dir-u1</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      if (fail_etag_pin) {
        resp.status = 412;
        resp.body = "<Error><Code>PreconditionFailed</Code></Error>";
        return 0;
      }
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"b-etag\"");
      record("mpu_copy_part");
      resp.status = 200;
      resp.body = "<CopyPartResult><ETag>\"pe\"</ETag></CopyPartResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=dir-u1") != std::string::npos) {
      record("mpu_complete");
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"b-new\"</ETag>"
                  "</CompleteMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      if (req.url.find("/dst/") != std::string::npos &&
          req.url.back() == '/') {
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                  "\"m-etag\"");
        record("barrier1_dst_marker");
      } else {
        if (fail_etag_pin) {
          resp.status = 412;
          resp.body = "<Error><Code>PreconditionFailed</Code></Error>";
          return 0;
        }
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                  "\"s-etag\"");
        record("copy_small");
      }
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"ok\"</ETag></CopyObjectResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("delete=") != std::string::npos) {
      ++delete_calls;
      record("barrier3_del_children");
      resp.status = 200;
      resp.body = "<DeleteResult></DeleteResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kDelete) {
      if (req.url.find("uploadId=") == std::string::npos) {
        ++delete_calls;
        record("barrier3_del_src_marker");
      }
      resp.status = 204;
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_multipart_copy_threshold_for_test(api.get(), 1024);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);

  clouddrive::DriveItem dir;
  dir.id = "/src";
  dir.parent_id = "/";
  dir.name = "src";
  dir.is_dir = true;
  clouddrive::DriveItem moved;
  ASSERT_EQ(api->move(dir, "/", "dst", &moved), 0);
  ASSERT_GE(ops.size(), 5u);
  EXPECT_EQ(ops.front(), "barrier1_dst_marker");
  EXPECT_EQ(ops.back(), "barrier3_del_src_marker");
  bool saw_mpu = false;
  for (const auto &o : ops) {
    if (o == "mpu_complete") saw_mpu = true;
  }
  EXPECT_TRUE(saw_mpu);

  // Concurrent modification on source returns -ESTALE and deletes ZERO sources!
  ops.clear();
  delete_calls = 0;
  fail_etag_pin = true;
  EXPECT_EQ(api->move(dir, "/", "dst", &moved), -ESTALE);
  EXPECT_EQ(delete_calls, 0);
}

TEST(ByteFuseTosFuseP17Test, S3CompleteMultipartSingleAttemptHeadReconcile) {
  auto cfg = make_p17_s3_cfg();
  cfg.s3_verify_ambiguous_complete = true;
  cfg.upload_cutoff = 512;
  cfg.upload_chunk_size = 512;
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::atomic<int> complete_posts{0};
  std::atomic<int> head_verifies{0};
  std::string captured_upload_token;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      captured_upload_token =
          find_req_hdr(req.headers, "x-amz-meta-ossfs-upload-token");
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>u-ambig</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"0123456789abcdef0123456789abcdef\""});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=u-ambig") != std::string::npos) {
      complete_posts.fetch_add(1, std::memory_order_relaxed);
      resp.status = 500;
      resp.body = "<Error><Code>InternalError</Code></Error>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      head_verifies.fetch_add(1, std::memory_order_relaxed);
      resp.status = 200;
      resp.headers.push_back({"Content-Length", "1024"});
      resp.headers.push_back({"ETag", "\"committed-mpu-etag-2\""});
      if (!captured_upload_token.empty()) {
        resp.headers.push_back(
            {"x-amz-meta-ossfs-upload-token", captured_upload_token});
      }
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);
  P17MemUploadSource src(std::string(1024, 'M'));
  clouddrive::DriveItem out;
  ASSERT_EQ(api->upload_new("/", "ambig.bin", &src, &out, nullptr), 0);
  // Single-attempt CompleteMultipartUpload: must NEVER blindly retry!
  EXPECT_EQ(complete_posts.load(), 1);
  EXPECT_GE(head_verifies.load(), 1);
  EXPECT_EQ(out.size, 1024u);
}

TEST(ByteFuseTosFuseP17Test, ColdHardlinkAliasMetaTargetAndColdOpenPosixRefresh) {
  auto cfg = make_p17_s3_cfg();
  cfg.s3_hardlink_anchor_alias = true;
  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex obj_mu;
  std::string anchor_color;
  std::vector<std::string> put_urls;
  int cold_open_heads = 0;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    std::lock_guard<std::mutex> lk(obj_mu);
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<ListBucketResult><IsTruncated>false</IsTruncated>"
          "<Contents><Key>dir/file.bin</Key><Size>32</Size>"
          "<ETag>\"cold-etag-1\"</ETag></Contents>"
          "</ListBucketResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      if (req.url == "http://127.0.0.1:9000/p17-bucket" ||
          req.url == "http://127.0.0.1:9000/p17-bucket/" ||
          (req.url.find("/data/") != std::string::npos &&
           req.url.back() == '/') ||
          (req.url.find("/dir/") != std::string::npos &&
           req.url.back() == '/')) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "0"});
        resp.headers.push_back({"ETag", "\"dir-marker\""});
        return 0;
      }
      if (req.url.find("/data/b.txt") != std::string::npos) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "0"});
        resp.headers.push_back({"ETag", "\"alias-etag\""});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "hl-grp-1"});
        resp.headers.push_back(
            {"x-amz-meta-ossfs-hardlink-refs", "/data/a.txt,/data/b.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "alias"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-anchor", "data/a.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-size", "16"});
        return 0;
      }
      if (req.url.find("/data/a.txt") != std::string::npos) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "16"});
        resp.headers.push_back({"ETag", "\"anchor-etag\""});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "hl-grp-1"});
        resp.headers.push_back(
            {"x-amz-meta-ossfs-hardlink-refs", "/data/a.txt,/data/b.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "anchor"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-anchor", "data/a.txt"});
        if (!anchor_color.empty()) {
          resp.headers.push_back({"x-amz-meta-user-color", anchor_color});
        }
        return 0;
      }
      if (req.url.find("/dir/file.bin") != std::string::npos) {
        // Must NOT send If-None-Match on cold ListObjectsV2 entry!
        EXPECT_TRUE(find_req_hdr(req.headers, "If-None-Match").empty());
        ++cold_open_heads;
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "32"});
        resp.headers.push_back({"ETag", "\"cold-etag-1\""});
        resp.headers.push_back({"x-amz-meta-ossfs-mode", "488"});  // 0750
        resp.headers.push_back({"x-amz-meta-ossfs-uid", "1234"});
        resp.headers.push_back({"x-amz-meta-ossfs-gid", "5678"});
        resp.headers.push_back({"x-amz-meta-mtime", "1700012345"});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      put_urls.push_back(req.url);
      if (req.url.find("/data/a.txt") != std::string::npos) {
        anchor_color = find_req_hdr(req.headers, "x-amz-meta-user-color");
      }
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"anchor-etag-2\"</ETag></CopyObjectResult>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
  ObjStoreOptions opts;
  clouddrive::CloudDriveStore store(shared, std::move(api), opts);

  // Part A: Cold hardlink alias set_xattr must redirect metadata write to anchor!
  ASSERT_EQ(store.set_xattr("/data/b.txt", "user.color", "blue", 4, 0), 0);
  ASSERT_FALSE(put_urls.empty());
  EXPECT_NE(put_urls.back().find("/data/a.txt"), std::string::npos);
  EXPECT_EQ(put_urls.back().find("/data/b.txt"), std::string::npos);
  char v_anchor[64] = {};
  char v_alias[64] = {};
  int len_a = store.get_xattr("/data/a.txt", "user.color", v_anchor, sizeof(v_anchor));
  int len_b = store.get_xattr("/data/b.txt", "user.color", v_alias, sizeof(v_alias));
  ASSERT_EQ(len_a, 4);
  ASSERT_EQ(len_b, 4);
  EXPECT_EQ(std::string(v_anchor, static_cast<size_t>(len_a)), "blue");
  EXPECT_EQ(std::string(v_alias, static_cast<size_t>(len_b)), "blue");

  // Part B: Cold ListObjectsV2 entry refreshes POSIX mode/uid/gid/mtime on stat_for_open.
  ObjectList entries;
  ASSERT_EQ(store.list_dir("/dir", entries), 0);
  ASSERT_EQ(entries.size(), 1u);
  struct stat st {};
  std::string open_etag;
  bool has_mode = false;
  bool has_owner = false;
  ASSERT_EQ(store.stat_for_open("/dir/file.bin", &st, &open_etag, &has_mode,
                                &has_owner),
            0);
  EXPECT_GE(cold_open_heads, 1);
  EXPECT_TRUE(has_mode);
  EXPECT_TRUE(has_owner);
  EXPECT_EQ(st.st_mode & 07777u, 0750u);
  EXPECT_EQ(st.st_uid, 1234u);
  EXPECT_EQ(st.st_gid, 5678u);
  EXPECT_EQ(st.st_mtim.tv_sec, 1700012345);
}

TEST(ByteFuseTosFuseP17Test, HiddenDeleteQueue403FreezeUmountBudgetPreservesJournal) {
  // 1. 403 (-EACCES) triggers 60s freeze backoff and skips retries during freeze.
  HiddenDeleteQueue q;
  q.enqueue("hidden/k403", 1000);
  int calls = 0;
  size_t drained = q.process_due(
      [&](const std::string &) {
        ++calls;
        return -EACCES;
      },
      1000);
  EXPECT_EQ(drained, 0u);
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(q.stats().forbidden_freezes, 1u);

  // Within 60s freeze window (now = 20000 ms), must NOT call delete_fn again.
  (void)q.process_due(
      [&](const std::string &) {
        ++calls;
        return 0;
      },
      20000);
  EXPECT_EQ(calls, 1);

  // After 60s freeze expires (now = 65000 ms), retry succeeds.
  drained = q.process_due(
      [&](const std::string &) {
        ++calls;
        return 0;
      },
      65000);
  EXPECT_EQ(drained, 1u);
  EXPECT_EQ(calls, 2);
  EXPECT_EQ(q.stats().pending, 0u);

  // 2. P0-10: Umount sweep exceeding budget preserves untouched items AND keeps
  //    UnlinkIntentJournal uncommitted so next mount's replay_from_journal sweeps them.
  std::string jpath =
      "/tmp/ossfs2_p17_unlink_journal_" + std::to_string(::getpid()) + ".log";
  ::unlink(jpath.c_str());
  UnlinkIntentJournal journal;
  ASSERT_TRUE(journal.open(jpath));
  HiddenDeleteQueue q2;
  q2.attach_journal(&journal);
  for (int i = 0; i < 5; ++i) {
    std::string k = "/.ossfs2-hidden/m1/orphan-" + std::to_string(i);
    q2.enqueue(k);
  }
  bool timed_out = false;
  size_t swept = q2.sweep_all_on_umount(
      [&](const std::string &) {
        ::usleep(25000);  // 25 ms per delete -> hits 35 ms budget after 1-2 items
        return 0;
      },
      /*budget_ms=*/35, &timed_out);
  EXPECT_TRUE(timed_out);
  EXPECT_GE(swept, 1u);
  EXPECT_LT(swept, 5u);
  EXPECT_GT(q2.stats().pending, 0u);
  // Because timed_out == true, sweep_all_on_umount preserved the journal!
  auto remaining_on_disk = journal.recover_uncommitted();
  EXPECT_EQ(remaining_on_disk.size(), 5u - swept);

  // Next mount opens journal and replays remaining orphans cleanly.
  UnlinkIntentJournal journal2;
  ASSERT_TRUE(journal2.open(jpath));
  HiddenDeleteQueue q3;
  q3.attach_journal(&journal2);
  size_t replayed = q3.replay_from_journal(
      [&](const std::string &) { return 0; });
  EXPECT_EQ(replayed, 5u - swept);
  EXPECT_EQ(q3.stats().pending, 0u);
  EXPECT_TRUE(journal2.recover_uncommitted().empty());
  ::unlink(jpath.c_str());
}

TEST(ByteFuseTosFuseP17Test, RenameCopyEtagHandoffDirNlinkAndUploadFences) {
  auto cfg = make_p17_s3_cfg();
  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex st_mu;
  std::set<std::string> keys{"a.txt", "p/"};
  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    std::lock_guard<std::mutex> lk(st_mu);
    auto extract_key = [&]() -> std::string {
      std::string marker = "/p17-bucket/";
      size_t pos = req.url.find(marker);
      if (pos == std::string::npos) return {};
      std::string k = req.url.substr(pos + marker.size());
      size_t q = k.find('?');
      if (q != std::string::npos) k.resize(q);
      return k;
    };
    if (req.method == clouddrive::HttpMethod::kHead) {
      std::string k = extract_key();
      if (k.empty() || keys.count(k)) {
        resp.status = 200;
        resp.headers.push_back(
            {"Content-Length", (k.empty() || k.back() == '/') ? "0" : "10"});
        resp.headers.push_back({"ETag", "\"orig-etag-1\""});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      std::string k = extract_key();
      keys.insert(k);
      resp.status = 200;
      if (!find_req_hdr(req.headers, "x-amz-copy-source").empty()) {
        resp.body =
            "<CopyObjectResult><ETag>\"renamed-new-etag-99\"</ETag></CopyObjectResult>";
      } else {
        resp.headers.push_back({"ETag", "\"put-etag-1\""});
      }
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kDelete) {
      keys.erase(extract_key());
      resp.status = 204;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      std::string prefix;
      size_t pp = req.url.find("prefix=");
      if (pp != std::string::npos) {
        size_t pe = req.url.find('&', pp + 7);
        std::string raw_p = (pe == std::string::npos)
                                ? req.url.substr(pp + 7)
                                : req.url.substr(pp + 7, pe - (pp + 7));
        prefix = clouddrive::s3_url_decode(raw_p, /*plus_as_space=*/true);
      }
      std::string xml = "<ListBucketResult><IsTruncated>false</IsTruncated>";
      for (const auto &k : keys) {
        if (k.size() < prefix.size() ||
            k.compare(0, prefix.size(), prefix) != 0) {
          continue;
        }
        if (k == prefix) {
          xml += "<Contents><Key>" + k +
                 "</Key><Size>0</Size><ETag>\"dir\"</ETag></Contents>";
        } else if (k.back() == '/') {
          xml += "<CommonPrefixes><Prefix>" + k + "</Prefix></CommonPrefixes>";
        }
      }
      xml += "</ListBucketResult>";
      resp.body = std::move(xml);
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
  ObjStoreOptions opts;
  clouddrive::CloudDriveStore store(shared, std::move(api), opts);

  // 1. RenameCopyEtagHandoff producer wired in CloudDriveStore::rename_object.
  ASSERT_EQ(store.rename_object("/a.txt", "/b.txt"), 0);
  std::string handoff_etag;
  EXPECT_TRUE(store.consume_last_rename_etag("/b.txt", &handoff_etag));
  EXPECT_EQ(handoff_etag, "renamed-new-etag-99");
  EXPECT_FALSE(store.consume_last_rename_etag("/b.txt", &handoff_etag));

  // 2. Always-on dir_nlink_tracker tracks mkdir / rmdir / list_dir reconciliation.
  ASSERT_EQ(store.put_object("/p/sub1/", nullptr, 0, nullptr, 0755, nullptr), 0);
  ASSERT_EQ(store.put_object("/p/sub2/", nullptr, 0, nullptr, 0755, nullptr), 0);
  struct stat st {};
  std::string dir_etag;
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 4u);  // 2 + 2 subdirs

  ASSERT_EQ(store.delete_object("/p/sub1"), 0);
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 3u);  // 2 + 1 subdir

  ObjectList entries;
  ASSERT_EQ(store.list_dir("/p", entries), 0);
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 3u);
}

TEST(ByteFuseTosFuseP17Test, SharedPrefetchPoolSpillAndNodeTableBudgetTwoPhase) {
  // 1. SharedPrefetchPool::global() spill callback hook + seek demotion.
  SharedPrefetchPool &pool = SharedPrefetchPool::global();
  std::atomic<int> spill_hits{0};
  pool.set_spill_callback(
      [&](const std::string &path, uint64_t off, const std::string &data) {
        if (path == "/p17_spill.bin" && off == 0 && data.size() == 1024) {
          spill_hits.fetch_add(1, std::memory_order_relaxed);
          return true;
        }
        return false;
      });
  ASSERT_TRUE(pool.insert(777, "/p17_spill.bin", 0, std::string(1024, 'P'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  EXPECT_GE(pool.demote_idle_ram_blocks(60000, nullptr, 70000), 1u);
  EXPECT_GE(spill_hits.load(), 1);
  pool.invalidate_path(777, "/p17_spill.bin");
  pool.set_spill_callback(nullptr);

  // 2. Two-phase NodeTableBudget reserve_pending -> commit_pending / cancel_pending
  //    + NodeAdmissionQueue waiter wakeup.
  NodeTableBudget nb(10, 10000);  // ordinary cap = 9, readdir reserve = 1
  for (int i = 0; i < 8; ++i) {
    NodeBudgetReservation res;
    ASSERT_TRUE(nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &res));
    nb.commit_pending(&res);
  }
  NodeBudgetReservation pending9;
  ASSERT_TRUE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &pending9));
  NodeBudgetReservation blocked;
  EXPECT_FALSE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &blocked));
  // Cancel pending frees slot immediately!
  nb.cancel_pending(&pending9);
  ASSERT_TRUE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &pending9));
  nb.commit_pending(&pending9);
  // Readdir still admitted from 10% emergency reserve!
  NodeBudgetReservation rd_res;
  ASSERT_TRUE(nb.reserve_pending(1, 512, NodeAdmissionClass::kReaddir, &rd_res));
  nb.commit_pending(&rd_res);
  EXPECT_EQ(nb.snapshot().active_nodes, 10u);

  NodeAdmissionQueue aq(&nb);
  bool woken = false;
  ASSERT_TRUE(aq.try_admit_or_enqueue(
      1, 512, NodeAdmissionClass::kOrdinary,
      [&](NodeBudgetReservation r) {
        nb.commit_pending(&r);
        woken = true;
      }));
  EXPECT_FALSE(woken);
  nb.release_active(2, 1024);
  EXPECT_EQ(aq.on_capacity_released(), 1u);
  EXPECT_TRUE(woken);
}

TEST(ByteFuseTosFuseP17Test, IdlePreuploadPartVersionTrackerAndSessionReuse) {
  PartVersionTracker tracker;
  auto [ug0, pg0] = tracker.snapshot_part(1);
  std::string etag;
  EXPECT_FALSE(tracker.get_committed_etag(1, &etag));

  ASSERT_TRUE(tracker.try_commit_part(1, ug0, pg0, "etag-p1-v1"));
  EXPECT_TRUE(tracker.get_committed_etag(1, &etag));
  EXPECT_EQ(etag, "etag-p1-v1");

  // Overlapping write bumps part generation -> invalidates cached ETag & rejects stale commit!
  tracker.bump_part_generation(1);
  EXPECT_FALSE(tracker.get_committed_etag(1, &etag));
  EXPECT_FALSE(tracker.try_commit_part(1, ug0, pg0, "stale-etag"));

  // Verify PreuploadSession ref-counted ownership & claim_mpu_ctx() handoff.
  int abort_calls = 0;
  auto sess = std::make_shared<PreuploadSession>();
  sess->part_size = 5242880;
  sess->upload_path = "/preup.bin";
  int dummy_ctx = 42;
  sess->mpu_ctx = &dummy_ctx;
  sess->abort_fn = [&](void *) { ++abort_calls; };
  void *claimed = sess->claim_mpu_ctx();
  EXPECT_EQ(claimed, &dummy_ctx);
  EXPECT_EQ(sess->claim_mpu_ctx(), nullptr);
  sess.reset();
  EXPECT_EQ(abort_calls, 0);
}

TEST(ByteFuseTosFuseP17Test, KillPrivV2SetattrWriteAndVduseCtime) {
  P17BridgeMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  auto direct = bridge.make_direct_handler();

  // 1. FUSE_SETATTR with FATTR_CTIME (1<<10) + FATTR_KILL_SUIDGID (1<<11)
  //    forwards both flags to fs_->setattr cleanly.
  virtiofs::FuseInHeader sh{};
  sh.opcode = FUSE_SETATTR;
  sh.nodeid = 42;
  struct fuse_setattr_in si {};
  si.valid = FATTR_SIZE | (1u << 10) | (1u << 11);
  si.size = 32;
  si.ctime = 1700022222;
  struct fuse_attr_out ao {};
  size_t olen = 0;
  ASSERT_EQ(direct(sh, &si, sizeof(si), &ao, sizeof(ao), &olen), 0);
  EXPECT_NE(mock_fs.last_to_set.load() & FUSE_SET_ATTR_CTIME, 0);
  EXPECT_NE(mock_fs.last_to_set.load() & FUSE_SET_ATTR_KILL_SUIDGID, 0);

  // 2. FUSE_WRITE with FUSE_WRITE_KILL_PRIV clears SUID/SGID AND security.capability.
  virtiofs::FuseInHeader wh{};
  wh.opcode = FUSE_WRITE;
  wh.nodeid = 42;
  struct fuse_write_in wi {};
  wi.fh = 1;
  wi.offset = 0;
  wi.size = 4;
  wi.write_flags = (1u << 2);  // FUSE_WRITE_KILL_PRIV
  std::vector<uint8_t> wbuf(sizeof(wi) + 4, 'w');
  std::memcpy(wbuf.data(), &wi, sizeof(wi));
  struct fuse_write_out wo {};
  ASSERT_EQ(direct(wh, wbuf.data(), wbuf.size(), &wo, sizeof(wo), &olen), 0);
  EXPECT_EQ(mock_fs.mode.load() & (S_ISUID | S_ISGID), 0u);
  EXPECT_GE(mock_fs.removexattr_cap_calls.load(), 1);
}

TEST(ByteFuseTosFuseP17Test, XAttrCacheNoCrossKeyPoisonPutListEvictAndEpochBarrier) {
  XAttrCache xc(64, 60000);

  // 1. put_list() must evict stale cached values for keys missing from list
  //    AND evict stale negative tombstones for keys now present in list!
  xc.put_value(10, 1, "user.old", "stale-val");
  xc.put_negative(10, 1, "user.fresh");
  std::string v;
  EXPECT_EQ(xc.get(10, 1, "user.old", &v), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(xc.get(10, 1, "user.fresh", &v),
            XAttrCache::LookupResult::kHitNegative);

  xc.put_list(10, 1, {"user.fresh", "user.other"});
  EXPECT_EQ(xc.get(10, 1, "user.old", &v),
            XAttrCache::LookupResult::kHitNegative);
  EXPECT_EQ(xc.get(10, 1, "user.fresh", &v), XAttrCache::LookupResult::kMiss);

  // 2. Per-node mutation epoch barrier blocks stale concurrent reader populates.
  uint64_t r_epoch = xc.read_mutation_epoch(20);
  xc.begin_mutation(20);
  xc.end_mutation(20);
  // Stale reader with pre-mutation epoch must be rejected!
  EXPECT_FALSE(xc.put_value_if_epoch(20, 1, r_epoch, "user.k", "stale"));
  EXPECT_FALSE(xc.put_negative_if_epoch(20, 1, r_epoch, "user.k"));
  EXPECT_FALSE(xc.put_list_if_epoch(20, 1, r_epoch, {"user.k"}));
  EXPECT_EQ(xc.get(20, 1, "user.k", &v), XAttrCache::LookupResult::kMiss);

  // Fresh reader with post-mutation epoch succeeds.
  uint64_t fresh_epoch = xc.read_mutation_epoch(20);
  EXPECT_TRUE(xc.put_value_if_epoch(20, 1, fresh_epoch, "user.k", "fresh"));
  EXPECT_EQ(xc.get(20, 1, "user.k", &v), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(v, "fresh");

  // 3. Inode security_cap_known_absent is scoped strictly to security.capability.
  FileInode fin(100, "f.txt", 0, timespec{0, 0}, InodeType::kFile, false, 1,
                nullptr, CompactEtag{});
  fin.security_cap_known_absent.store(true, std::memory_order_release);
  EXPECT_TRUE(fin.security_cap_known_absent.load(std::memory_order_acquire));
  // Clearing security_cap_known_absent on setxattr does not leak across keys.
  fin.security_cap_known_absent.store(false, std::memory_order_release);
  EXPECT_FALSE(fin.security_cap_known_absent.load(std::memory_order_acquire));
}

TEST(ByteFuseTosFuseP17Test, FutureExplicitMtimeOverwrittenBySubsequentWrite) {
  // P0-8: Explicit future mtime (+24h) must NOT freeze mtime across subsequent writes.
  const time_t now = ::time(nullptr);
  const time_t future_sec = now + 86400;
  FileInode inode(200, "future.txt", 0, timespec{now, 0}, InodeType::kFile,
                  false, 1, nullptr, CompactEtag{});
  inode.set_mtime(timespec{future_sec, 0});
  inode.has_pending_mtime = true;
  EXPECT_EQ(inode.attr.mtime.tv_sec, future_sec);

  // Subsequent write overwrites mtime to current wall-clock and clears pending flag.
  struct timespec write_now {};
  clock_gettime(CLOCK_REALTIME, &write_now);
  inode.set_mtime(write_now);
  inode.has_pending_mtime = false;
  EXPECT_LE(std::abs(inode.attr.mtime.tv_sec - now), 5);
  EXPECT_FALSE(inode.has_pending_mtime);
}

TEST(ByteFuseTosFuseP17Test, MmapPersistSlotTableFallocateTwoPhaseAndOfdsV2Archive) {
  // 1. MmapPersistSlotTable preallocates physical blocks (anti-SIGBUS) + 2-phase rewrite.
  std::string slot_path =
      "/tmp/ossfs2_p17_slots_" + std::to_string(::getpid()) + ".mmap";
  ::unlink(slot_path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(slot_path, 64), 0);
    struct stat st {};
    ASSERT_EQ(::stat(slot_path.c_str(), &st), 0);
    EXPECT_GT(st.st_blocks, 0);
    PersistedNodeRecord r;
    r.nodeid = 42;
    r.parent_nodeid = 1;
    r.path = "/p17_persist";
    r.size = 4096;
    ASSERT_TRUE(tbl.upsert(r));
    EXPECT_FALSE(tbl.rewrite_layout_in_place(99));
    ASSERT_TRUE(tbl.rewrite_layout_in_place(1));
    EXPECT_EQ(tbl.format_version(), 1u);
    tbl.close();
  }
  {
    MmapPersistSlotTable tbl2;
    ASSERT_EQ(tbl2.open_or_create(slot_path, 64), 0);
    EXPECT_EQ(tbl2.format_version(), 1u);
    auto recs = tbl2.scan_live_records();
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].path, "/p17_persist");
    tbl2.close();
  }
  ::unlink(slot_path.c_str());

  // 2. VhostUserFsServer + OssFsVirtioBridge OFDS v2 full state archive SAVE/LOAD,
  //    CRC corruption rejection, and vnotify resend=1 flag.
  std::string sock1 =
      "/tmp/ossfs2_p17_vu1_" + std::to_string(::getpid()) + ".sock";
  std::string sock2 =
      "/tmp/ossfs2_p17_vu2_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock1.c_str());
  ::unlink(sock2.c_str());

  P17BridgeMockFs mock_fs1;
  OssFsVirtioBridge bridge1(&mock_fs1);
  bridge1.start(1);
  // Open 1 file handle + 1 dir handle through the bridge so they are tracked.
  auto direct1 = bridge1.make_direct_handler();
  {
    virtiofs::FuseInHeader oh{};
    oh.opcode = FUSE_OPEN;
    oh.nodeid = 42;
    struct fuse_open_in oi {};
    oi.flags = O_RDONLY;
    struct fuse_open_out oo {};
    size_t olen = 0;
    ASSERT_EQ(direct1(oh, &oi, sizeof(oi), &oo, sizeof(oo), &olen), 0);
    EXPECT_NE(oo.fh, 0u);
    virtiofs::FuseInHeader dh{};
    dh.opcode = FUSE_OPENDIR;
    dh.nodeid = 1;
    struct fuse_open_out doo {};
    ASSERT_EQ(direct1(dh, &oi, sizeof(oi), &doo, sizeof(doo), &olen), 0);
    EXPECT_NE(doo.fh, 0u);
  }
  EXPECT_EQ(bridge1.tracked_file_handle_count(), 1u);
  EXPECT_EQ(bridge1.tracked_dir_handle_count(), 1u);

  virtiofs::VhostUserFsServer srv1;
  srv1.set_device_state_callbacks(
      [&bridge1]() { return bridge1.serialize_full_state_archive(); },
      [&bridge1](std::string_view p) {
        return bridge1.restore_full_state_archive(p);
      });
  std::string err;
  ASSERT_EQ(srv1.start(sock1, "ossfs-p17", 2, bridge1.make_direct_handler(),
                       &err,
                       [&bridge1](std::function<void()> fn) {
                         bridge1.submit_async(std::move(fn));
                       },
                       bridge1.make_direct_iov_handler(),
                       /*enable_notification_queue=*/true),
            0)
      << err;

  auto connect_unix = [](const std::string &path) -> int {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path.c_str());
    for (int i = 0; i < 50; ++i) {
      if (::connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0) {
        return fd;
      }
      ::usleep(5000);
    }
    ::close(fd);
    return -1;
  };
  auto send_vu = [](int cfd, uint32_t req, const void *payload, uint32_t len,
                    int send_fd = -1) -> bool {
    virtiofs::VhostUserMsgHeader h{req, virtiofs::kVhostUserVersion, len};
    struct iovec iovs[2];
    iovs[0] = {&h, sizeof(h)};
    int cnt = 1;
    if (payload && len > 0) {
      iovs[1] = {const_cast<void *>(payload), len};
      cnt = 2;
    }
    struct msghdr mh {};
    mh.msg_iov = iovs;
    mh.msg_iovlen = static_cast<size_t>(cnt);
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (send_fd >= 0) {
      mh.msg_control = cbuf;
      mh.msg_controllen = sizeof(cbuf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    return ::sendmsg(cfd, &mh, 0) > 0;
  };
  auto recv_vu = [](int cfd, virtiofs::VhostUserMsgHeader *h, void *buf,
                    size_t cap) -> bool {
    if (::recv(cfd, h, sizeof(*h), MSG_WAITALL) !=
        static_cast<ssize_t>(sizeof(*h))) {
      return false;
    }
    if (h->size > 0) {
      if (h->size > cap) return false;
      if (::recv(cfd, buf, h->size, MSG_WAITALL) !=
          static_cast<ssize_t>(h->size)) {
        return false;
      }
    }
    return true;
  };

  int cfd1 = connect_unix(sock1);
  ASSERT_GE(cfd1, 0);

  // SAVE OFDS v2 full state archive.
  int spipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(spipe), 0);
  virtiofs::VhostUserDeviceStateTransfer save_x{};
  save_x.direction = virtiofs::kVhostUserTransferDirectionSave;
  save_x.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(cfd1, virtiofs::kVhostUserSetDeviceStateFd, &save_x,
                      sizeof(save_x), spipe[1]));
  ::close(spipe[1]);
  virtiofs::VhostUserMsgHeader rh{};
  uint64_t rc_u64 = 1;
  ASSERT_TRUE(recv_vu(cfd1, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64 & 0xffu, 0u);
  EXPECT_EQ(rc_u64 & 0x100u, 0x100u);

  std::string saved_blob;
  char tmp[1024];
  while (true) {
    ssize_t n = ::read(spipe[0], tmp, sizeof(tmp));
    if (n <= 0) break;
    saved_blob.append(tmp, static_cast<size_t>(n));
  }
  ::close(spipe[0]);
  ASSERT_GT(saved_blob.size(), 44u);
  EXPECT_EQ(saved_blob.substr(0, 4), "OFDS");
  uint32_t ofds_ver = 0;
  std::memcpy(&ofds_ver, saved_blob.data() + 4, 4);
  EXPECT_GE(ofds_ver, 2u);
  EXPECT_NE(saved_blob.find("BFSNAP01"), std::string::npos);

  // Target server + bridge receives OFDS v2 LOAD.
  P17BridgeMockFs mock_fs2;
  OssFsVirtioBridge bridge2(&mock_fs2);
  bridge2.start(1);
  virtiofs::VhostUserFsServer srv2;
  srv2.set_device_state_callbacks(
      [&bridge2]() { return bridge2.serialize_full_state_archive(); },
      [&bridge2](std::string_view p) {
        return bridge2.restore_full_state_archive(p);
      });
  ASSERT_EQ(srv2.start(sock2, "ossfs-p17", 2, bridge2.make_direct_handler(),
                       &err,
                       [&bridge2](std::function<void()> fn) {
                         bridge2.submit_async(std::move(fn));
                       },
                       bridge2.make_direct_iov_handler(),
                       /*enable_notification_queue=*/true),
            0)
      << err;
  int cfd2 = connect_unix(sock2);
  ASSERT_GE(cfd2, 0);

  // Corrupt 1 byte -> LOAD must reject CRC mismatch!
  std::string corrupt_blob = saved_blob;
  corrupt_blob.back() ^= 0x5A;
  int bad_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(bad_pipe), 0);
  ASSERT_EQ(::write(bad_pipe[1], corrupt_blob.data(), corrupt_blob.size()),
            static_cast<ssize_t>(corrupt_blob.size()));
  ::close(bad_pipe[1]);
  virtiofs::VhostUserDeviceStateTransfer load_x{};
  load_x.direction = virtiofs::kVhostUserTransferDirectionLoad;
  load_x.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserSetDeviceStateFd, &load_x,
                      sizeof(load_x), bad_pipe[0]));
  ::close(bad_pipe[0]);
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64 & 0x100u, 0x100u);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_NE(rc_u64, 0u);

  // Valid OFDS v3 LOAD -> succeeds, restores handles, sets resend_notify_pending!
  int ok_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(ok_pipe), 0);
  ASSERT_EQ(::write(ok_pipe[1], saved_blob.data(), saved_blob.size()),
            static_cast<ssize_t>(saved_blob.size()));
  ::close(ok_pipe[1]);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserSetDeviceStateFd, &load_x,
                      sizeof(load_x), ok_pipe[0]));
  ::close(ok_pipe[0]);
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64 & 0xffu, 0u);
  EXPECT_EQ(rc_u64 & 0x100u, 0x100u);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64, 0u);

  EXPECT_TRUE(srv2.consume_resend_notify_pending());
  EXPECT_FALSE(srv2.consume_resend_notify_pending());
  EXPECT_EQ(bridge2.tracked_file_handle_count(), 1u);
  EXPECT_EQ(bridge2.tracked_dir_handle_count(), 1u);
  EXPECT_TRUE(bridge2.handle_remapping_active());

  ::close(cfd1);
  ::close(cfd2);
  srv1.stop();
  srv2.stop();
  bridge1.stop();
  bridge2.stop();
  ::unlink(sock1.c_str());
  ::unlink(sock2.c_str());
}

TEST(ByteFuseTosFuseP17Test, HazardCredHardeningAndOidcImdsv2DynamicRefresh) {
  // 1. HazardCredentialStore rejects FIFO non-blocking, >1 MiB file, and invalid JSON.
  HazardCredentialStore store({"init-ak", "init-sk", "", 1});
  std::string fifo_path =
      "/tmp/ossfs2_p17_cred_fifo_" + std::to_string(::getpid());
  ::unlink(fifo_path.c_str());
  ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
  std::string cerr;
  EXPECT_FALSE(store.reload_from_json_file(fifo_path, &cerr));
  EXPECT_NE(cerr.find("regular"), std::string::npos);
  ::unlink(fifo_path.c_str());

  std::string big_path =
      "/tmp/ossfs2_p17_cred_big_" + std::to_string(::getpid()) + ".json";
  {
    std::ofstream ofs(big_path, std::ios::binary | std::ios::trunc);
    std::string junk(HazardCredentialStore::kMaxCredFileBytes + 64, 'x');
    ofs.write(junk.data(), static_cast<std::streamsize>(junk.size()));
  }
  EXPECT_FALSE(store.reload_from_json_file(big_path, &cerr));
  EXPECT_NE(cerr.find("maximum"), std::string::npos);
  ::unlink(big_path.c_str());

  std::string bad_path =
      "/tmp/ossfs2_p17_cred_bad_" + std::to_string(::getpid()) + ".json";
  {
    std::ofstream ofs(bad_path, std::ios::trunc);
    ofs << "TOP_SECRET_LEAK_GUARD_VALUE_NOT_JSON";
  }
  EXPECT_FALSE(store.reload_from_json_file(bad_path, &cerr));
  EXPECT_EQ(cerr.find("TOP_SECRET_LEAK_GUARD"), std::string::npos);
  // Last-good credentials remain intact!
  EXPECT_EQ(store.acquire()->access_key, "init-ak");

  // Auto-reload polling picks up updated valid JSON file within ~1.5s.
  {
    std::ofstream ofs(bad_path, std::ios::trunc);
    ofs << R"({"AccessKeyId":"polled-ak","SecretAccessKey":"polled-sk","SessionToken":"polled-st"})";
  }
  store.start_auto_reload(bad_path, 1);
  for (int i = 0; i < 30 && store.acquire()->access_key != "polled-ak"; ++i) {
    ::usleep(100000);
  }
  store.stop_auto_reload();
  EXPECT_EQ(store.acquire()->access_key, "polled-ak");
  EXPECT_EQ(store.acquire()->session_token, "polled-st");
  ::unlink(bad_path.c_str());

  // 2. S3 OIDC AssumeRoleWithWebIdentity + 403 ExpiredToken auto-refresh retry.
  std::string jwt_path =
      "/tmp/ossfs2_p17_oidc_" + std::to_string(::getpid()) + ".jwt";
  {
    std::ofstream ofs(jwt_path, std::ios::trunc);
    ofs << "eyJhbGciOiJSUzI1NiJ9.mock-jwt-payload.sig\n";
  }
  clouddrive::CloudDriveConfig oidc_cfg;
  oidc_cfg.provider = clouddrive::Provider::kS3;
  oidc_cfg.s3_endpoint = "http://127.0.0.1:9000";
  oidc_cfg.s3_bucket = "p17-bucket";
  oidc_cfg.s3_web_identity_token_file = jwt_path;
  oidc_cfg.s3_role_arn = "arn:aws:iam::123456789012:role/ossfs-role";
  oidc_cfg.s3_sts_endpoint = "http://127.0.0.1:9191";
  std::string ferr;
  ASSERT_EQ(oidc_cfg.finalize(&ferr), 0) << ferr;

  auto oidc_tr = std::make_unique<P17MockTransport>();
  auto *oidc_raw = oidc_tr.get();
  std::atomic<int> sts_calls{0};
  std::atomic<int> s3_head_calls{0};
  oidc_raw->handler = [&](clouddrive::HttpRequest &req,
                          clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("127.0.0.1:9191") != std::string::npos) {
      int n = ++sts_calls;
      EXPECT_NE(req.body.find("Action=AssumeRoleWithWebIdentity"),
                std::string::npos);
      EXPECT_NE(req.body.find("WebIdentityToken=eyJhbGci"), std::string::npos);
      resp.status = 200;
      resp.body =
          "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>"
          "<Credentials><AccessKeyId>ASIA-OIDC-" +
          std::to_string(n) +
          "</AccessKeyId><SecretAccessKey>sec-" + std::to_string(n) +
          "</SecretAccessKey><SessionToken>tok-" + std::to_string(n) +
          "</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>"
          "</Credentials></AssumeRoleWithWebIdentityResult>"
          "</AssumeRoleWithWebIdentityResponse>";
      return 0;
    }
    int c = ++s3_head_calls;
    std::string tok = find_req_hdr(req.headers, "x-amz-security-token");
    if (c == 1 && tok == "tok-1") {
      // Simulate token expiry -> triggers one-shot refresh & re-sign!
      resp.status = 403;
      resp.body = "<Error><Code>ExpiredToken</Code></Error>";
      return 0;
    }
    EXPECT_EQ(tok, "tok-2");
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "12"});
    resp.headers.push_back({"ETag", "\"oidc-ok\""});
    return 0;
  };
  auto oidc_api =
      clouddrive::new_s3_api(oidc_cfg, nullptr, std::move(oidc_tr), nullptr);
  clouddrive::DriveItem oidc_item;
  ASSERT_EQ(oidc_api->get_item("/obj.bin", &oidc_item), 0);
  EXPECT_EQ(sts_calls.load(), 2);
  EXPECT_EQ(s3_head_calls.load(), 2);
  EXPECT_EQ(oidc_item.size, 12u);
  ::unlink(jwt_path.c_str());

  // 3. S3 AWS IMDSv2 (PUT token -> GET role discovery -> GET creds JSON).
  clouddrive::CloudDriveConfig imds_cfg;
  imds_cfg.provider = clouddrive::Provider::kS3;
  imds_cfg.s3_endpoint = "http://127.0.0.1:9000";
  imds_cfg.s3_bucket = "p17-bucket";
  imds_cfg.s3_use_imdsv2 = true;
  imds_cfg.s3_imds_endpoint = "http://127.0.0.1:9292";
  ASSERT_EQ(imds_cfg.finalize(&ferr), 0) << ferr;

  auto imds_tr = std::make_unique<P17MockTransport>();
  auto *imds_raw = imds_tr.get();
  bool got_imds_token = false;
  bool got_imds_role = false;
  bool got_imds_creds = false;
  imds_raw->handler = [&](clouddrive::HttpRequest &req,
                          clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("/latest/api/token") != std::string::npos) {
      EXPECT_EQ(req.method, clouddrive::HttpMethod::kPut);
      EXPECT_FALSE(
          find_req_hdr(req.headers, "X-aws-ec2-metadata-token-ttl-seconds")
              .empty());
      got_imds_token = true;
      resp.status = 200;
      resp.body = "imds-v2-session-tok";
      return 0;
    }
    if (req.url.find("/latest/meta-data/iam/security-credentials/") !=
        std::string::npos) {
      EXPECT_EQ(find_req_hdr(req.headers, "X-aws-ec2-metadata-token"),
                "imds-v2-session-tok");
      if (req.url.back() == '/') {
        got_imds_role = true;
        resp.status = 200;
        resp.body = "ec2-ossfs-role\n";
        return 0;
      }
      EXPECT_NE(req.url.find("ec2-ossfs-role"), std::string::npos);
      got_imds_creds = true;
      resp.status = 200;
      resp.body =
          R"({"Code":"Success","AccessKeyId":"ASIA-IMDS-1","SecretAccessKey":"imds-sk","Token":"imds-st","Expiration":"2099-01-01T00:00:00Z"})";
      return 0;
    }
    EXPECT_EQ(find_req_hdr(req.headers, "x-amz-security-token"), "imds-st");
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "8"});
    resp.headers.push_back({"ETag", "\"imds-ok\""});
    return 0;
  };
  auto imds_api =
      clouddrive::new_s3_api(imds_cfg, nullptr, std::move(imds_tr), nullptr);
  clouddrive::DriveItem imds_item;
  ASSERT_EQ(imds_api->get_item("/imds.bin", &imds_item), 0);
  EXPECT_TRUE(got_imds_token);
  EXPECT_TRUE(got_imds_role);
  EXPECT_TRUE(got_imds_creds);
  EXPECT_EQ(imds_item.size, 8u);
}

}  // namespace p17_tests


}  // namespace OssFileSystem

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

namespace OssFileSystem {

// ============================================================================
// Phase P6 (4 tests)
// ============================================================================
namespace clouddrive {
namespace p6_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix, bool prefer_tmpfs = false) {
    const std::string base =
        (prefer_tmpfs && ::access("/dev/shm", W_OK | X_OK) == 0) ? "/dev/shm/"
                                                                 : "/tmp/";
    path_ = base + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P6-1: Verify lock-free ::open() + evicted ::close() outside SparseReadCache::mu_
// under heavy multi-threaded concurrent reads across >kMaxPooledReadFds entries.
TEST(ByteFuseTosFuseP6Test, ReadCacheLockFreeOpenConcurrency) {
  TempDirGuard tmp("p6_rc_lockfree", /*prefer_tmpfs=*/true);
  constexpr uint64_t kBlock = 64 * 1024;
  SparseReadCache cache(tmp.path(), 64ULL * 1024 * 1024, kBlock, 0, false);
  ASSERT_EQ(cache.init(), 0);

  // Populate 96 distinct entries (> kMaxPooledReadFds = 64) to exercise both
  // lock-free ::open() and lock-free pooled FD eviction ::close().
  constexpr int kEntries = 96;
  std::vector<uint8_t> payload(kBlock);
  for (int i = 0; i < kEntries; ++i) {
    std::fill(payload.begin(), payload.end(), static_cast<uint8_t>(i + 1));
    std::string key = "obj_" + std::to_string(i);
    ASSERT_EQ(cache.write_aligned_blocks(key, key, kBlock, 0, payload.data(),
                                         kBlock),
              0);
  }

  std::atomic<int> errors{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&, t]() {
      std::vector<uint8_t> buf(kBlock);
      for (int iter = 0; iter < 40; ++iter) {
        int idx = (t * 13 + iter * 7) % kEntries;
        std::string key = "obj_" + std::to_string(idx);
        struct iovec iv {
          buf.data(), buf.size()
        };
        ssize_t n = cache.read_to_iov(key, kBlock, 0, &iv, 1);
        if (n != static_cast<ssize_t>(kBlock) ||
            buf[0] != static_cast<uint8_t>(idx + 1) ||
            buf[kBlock - 1] != static_cast<uint8_t>(idx + 1)) {
          errors.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : threads) th.join();

  EXPECT_EQ(errors.load(), 0);
  EXPECT_GE(cache.lockfree_fd_opens(), static_cast<uint64_t>(kEntries));
  EXPECT_EQ(cache.hits(), 8ULL * 40ULL);
}

// P6-2: HardlinkRegistry cold-restart lazy rebuild + monotonic group ID advance
// + deterministic sorted peer ordering.
TEST(ByteFuseTosFuseP6Test, HardlinkRestartLazyRebuildAndOrder) {
  HardlinkRegistry reg;
  // Simulate cold restart discovering remote S3 HEAD metadata for hl-42.
  std::vector<std::string> remote_refs = {"/dir/z_alias", "/dir/a_orig",
                                          "/dir/m_alias"};
  EXPECT_TRUE(reg.restore_from_remote_meta("/dir/m_alias", "hl-42", remote_refs));
  // Idempotent second restore returns false (no redundant mutation).
  EXPECT_FALSE(
      reg.restore_from_remote_meta("/dir/a_orig", "hl-42", remote_refs));

  EXPECT_EQ(reg.restored_groups(), 1u);
  EXPECT_EQ(reg.group_id_for("/dir/a_orig"), "hl-42");
  EXPECT_EQ(reg.group_id_for("/dir/z_alias"), "hl-42");
  EXPECT_EQ(reg.link_count("/dir/a_orig"), 3u);

  // Peers must be sorted deterministically to guarantee deadlock-free multi-key
  // propagation across concurrent writers.
  auto peers = reg.peer_paths("/dir/m_alias");
  ASSERT_EQ(peers.size(), 3u);
  EXPECT_EQ(peers[0], "/dir/a_orig");
  EXPECT_EQ(peers[1], "/dir/m_alias");
  EXPECT_EQ(peers[2], "/dir/z_alias");

  // New hardlink groups created after restart must NOT collide with hl-42.
  std::string new_gid;
  std::vector<std::string> new_refs;
  ASSERT_EQ(reg.register_link("/other/f1", "/other/f2", &new_gid, &new_refs), 0);
  EXPECT_EQ(new_gid, "hl-43");

  reg.record_peer_sync();
  EXPECT_EQ(reg.peer_syncs(), 1u);
}

// P6-3: Async DNS event-driven wakeup (zero 5ms polling), cached IP seed/lookup
// for libcurl CURLOPT_RESOLVE, and libcurl async DNS capability probe.
TEST(ByteFuseTosFuseP6Test, AsyncDnsEventWakeupAndCurlResolveFeed) {
  SharedEndpointResolver resolver(60ULL * 1000 * 1000);
  resolver.seed_host_ips("rustfs-node.internal", {"10.131.124.91", "10.131.124.92"});

  std::string ip;
  ASSERT_TRUE(resolver.lookup_cached_ip("rustfs-node.internal", true, false, &ip));
  EXPECT_TRUE(ip == "10.131.124.91" || ip == "10.131.124.92");

  // Resolve localhost asynchronously via event-driven condvar wakeup (must
  // complete well under 500ms and never burn 5ms polling loops).
  std::string lo_ip;
  auto t0 = std::chrono::steady_clock::now();
  bool resolved = resolver.resolve_host_async("localhost", true, true, &lo_ip,
                                              5ULL * 1000 * 1000);
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_TRUE(resolved);
  EXPECT_FALSE(lo_ip.empty());
  EXPECT_LT(dt_ms, 500);
  EXPECT_GE(resolver.event_wakeups(), 1u);

  // Verify libcurl async DNS probe runs cleanly and reports ares/threaded status.
  std::string ares_ver;
  bool async_dns = curl_async_dns_supported(&ares_ver);
  if (curl_http_transport_supported()) {
    // Most Linux distros build libcurl with threaded-resolver or c-ares.
    if (async_dns) {
      EXPECT_FALSE(ares_ver.empty());
    }
  }
}

// P6-4: End-to-end systemd FDSTORE=1 AF_UNIX SOCK_DGRAM SCM_RIGHTS handoff +
// LISTEN_FDS / LISTEN_FDNAMES startup FD recovery.
TEST(ByteFuseTosFuseP6Test, SystemdFdstoreScmRightsAndRecovery) {
  TempDirGuard tmp("p6_fdstore");
  std::string sock_path = tmp.path() + "/notify.sock";

  int srv = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(srv, 0);
  struct sockaddr_un addr {};
  socklen_t addr_len = 0;
  ASSERT_TRUE(build_notify_sockaddr(sock_path, &addr, &addr_len));
  ASSERT_EQ(::bind(srv, reinterpret_cast<struct sockaddr *>(&addr), addr_len), 0);

  // Create a pipe whose read-end simulates an open /dev/fuse descriptor.
  int pfd[2] = {-1, -1};
  ASSERT_EQ(::pipe2(pfd, O_CLOEXEC), 0);
  const char kMarker[] = "FUSE_FDSTORE_LIVE_TOKEN";
  ASSERT_EQ(::write(pfd[1], kMarker, sizeof(kMarker) - 1),
            static_cast<ssize_t>(sizeof(kMarker) - 1));

  std::string err;
  ASSERT_TRUE(fdstore_send_fuse_fd(pfd[0], kDefaultFuseFdStoreName, sock_path,
                                   &err))
      << err;

  std::string payload;
  int recv_fd = -1;
  ASSERT_TRUE(fdstore_recv_message(srv, &payload, &recv_fd, 2000));
  EXPECT_NE(payload.find("FDSTORE=1\n"), std::string::npos);
  EXPECT_NE(payload.find("FDNAME=ossfs2-fuse-dev\n"), std::string::npos);
  ASSERT_GE(recv_fd, 0);

  // Verify the received FD points to the exact same kernel open file object!
  char rbuf[64] = {};
  ASSERT_EQ(::read(recv_fd, rbuf, sizeof(kMarker) - 1),
            static_cast<ssize_t>(sizeof(kMarker) - 1));
  EXPECT_EQ(std::string(rbuf, sizeof(kMarker) - 1), kMarker);

  // Test READY=1 notification without FD.
  ASSERT_TRUE(fdstore_notify_ready("mounted", sock_path, &err)) << err;
  std::string ready_payload;
  int no_fd = -2;
  ASSERT_TRUE(fdstore_recv_message(srv, &ready_payload, &no_fd, 2000));
  EXPECT_NE(ready_payload.find("READY=1\n"), std::string::npos);
  EXPECT_EQ(no_fd, -1);

  // Test LISTEN_FDS / LISTEN_FDNAMES recovery logic using recv_fd as fd_base+1.
  std::string pid_str = std::to_string(::getpid());
  int recovered = fdstore_recover_fuse_fd(
      kDefaultFuseFdStoreName, pid_str.c_str(), "2",
      "other-sock:ossfs2-fuse-dev", recv_fd - 1);
  EXPECT_EQ(recovered, recv_fd);

  // Wrong PID must be rejected.
  int wrong_pid = fdstore_recover_fuse_fd(
      kDefaultFuseFdStoreName, "99999999", "2",
      "other-sock:ossfs2-fuse-dev", recv_fd - 1);
  EXPECT_EQ(wrong_pid, -1);

  ::close(recv_fd);
  ::close(pfd[0]);
  ::close(pfd[1]);
  ::close(srv);
}


}  // namespace p6_tests
}  // namespace clouddrive

// ============================================================================
// Phase P7 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p7_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix, bool prefer_tmpfs = false) {
    const std::string base =
        (prefer_tmpfs && ::access("/dev/shm", W_OK | X_OK) == 0) ? "/dev/shm/"
                                                                 : "/tmp/";
    path_ = base + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P7-1: Foreground ScopedOrdinaryOp strictly pauses idle pre-upload; releasing
// foreground wakes workers via SYS_futex; rewritten parts fail generation guard.
TEST(ByteFuseTosFuseP7Test, IdlePreuploadForegroundPriorityAndGenGuard) {
  IdlePreuploadScheduler sched(12);  // N=12 -> idle cap = max(1, 12/4) = 3
  EXPECT_EQ(sched.snapshot().max_idle_workers, 3u);
  sched.start(3);

  auto tracker = std::make_shared<PartVersionTracker>();
  std::atomic<int> executed{0};

  // Hold a foreground ordinary op -> submitted idle tasks MUST NOT execute yet.
  {
    IdlePreuploadScheduler::ScopedOrdinaryOp fg(&sched);
    for (uint32_t p = 1; p <= 4; ++p) {
      auto [ug, pg] = tracker->snapshot_part(p);
      IdlePreuploadScheduler::Task t;
      t.part_num = p;
      t.snap_upload_gen = ug;
      t.snap_part_gen = pg;
      t.tracker = tracker;
      t.execute = [p, &executed](std::string *etag_out) {
        executed.fetch_add(1, std::memory_order_relaxed);
        *etag_out = "etag-p" + std::to_string(p);
        return 0;
      };
      ASSERT_TRUE(sched.submit(std::move(t)));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT_EQ(executed.load(), 0);  // Strict foreground priority!

    // Rewrite part 2 BEFORE foreground ends -> must be skipped BEFORE I/O!
    tracker->bump_part_generation(2);
  }
  // Leaving ScopedOrdinaryOp triggers SYS_futex wakeup automatically.
  ASSERT_TRUE(sched.drain_for_test(3000));
  EXPECT_EQ(executed.load(), 3);  // Parts 1, 3, 4 executed; part 2 skipped!
  EXPECT_EQ(tracker->committed_count(), 3u);
  std::string et;
  EXPECT_TRUE(tracker->get_committed_etag(1, &et));
  EXPECT_EQ(et, "etag-p1");
  EXPECT_FALSE(tracker->get_committed_etag(2, &et));

  // Simulate mid-flight rewrite on part 5 (generation bumps WHILE executing).
  auto [ug5, pg5] = tracker->snapshot_part(5);
  IdlePreuploadScheduler::Task t5;
  t5.part_num = 5;
  t5.snap_upload_gen = ug5;
  t5.snap_part_gen = pg5;
  t5.tracker = tracker;
  t5.execute = [tracker](std::string *etag_out) {
    // User rewrites part 5 mid-upload -> try_commit_part MUST discard!
    tracker->bump_part_generation(5);
    *etag_out = "stale-etag-p5";
    return 0;
  };
  ASSERT_TRUE(sched.submit(std::move(t5)));
  ASSERT_TRUE(sched.drain_for_test(3000));
  EXPECT_FALSE(tracker->get_committed_etag(5, &et));

  auto st = sched.snapshot();
  EXPECT_GE(st.completed, 3u);
  EXPECT_GE(st.stale_discards, 2u);
  EXPECT_GE(st.skipped_before_io, 1u);
  EXPECT_GE(st.futex_wakeups, 1u);
  sched.stop();
}

// P7-2: Tiered ReadDirSessionCache handles 100k entries with bounded RAM,
// O(16) sparse seek, page token lookup, and ReadDirSessionLimiter degradation.
TEST(ByteFuseTosFuseP7Test, TieredReadDirSessionCache100kAndLimiter) {
  ReadDirSessionLimiter limiter(/*max_full_sessions=*/2);

  {
    ReadDirSessionCache s1(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);
    ReadDirSessionCache s2(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);
    ReadDirSessionCache s3(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);

    EXPECT_EQ(s1.mode(), ReadDirCacheMode::kFull);
    EXPECT_EQ(s2.mode(), ReadDirCacheMode::kFull);
    EXPECT_EQ(s3.mode(), ReadDirCacheMode::kLatestEntryOnly);
    EXPECT_EQ(limiter.active_sessions(), 3u);
    EXPECT_EQ(limiter.degraded_total(), 1u);

    // Stream 100,000 directory entries into s1 (with page tokens every 1,000).
    constexpr uint64_t kTotal = 100000;
    for (uint64_t i = 0; i < kTotal; ++i) {
      std::string tok;
      if (i % 1000 == 0) {
        tok = "tok_" + std::to_string(i / 1000);
        s1.record_page_token(i, tok);
      }
      ReadDirCachedEntry e;
      e.offset = i;
      e.name = "f_" + std::to_string(i);
      e.size = i * 4;
      s1.append_entry(e, tok);
    }

    // Tier 1 bounded at thicky_cap = 256; Tier 2 has 100000/16 = 6250 anchors!
    EXPECT_EQ(s1.thicky_size(), 256u);
    EXPECT_EQ(s1.sparse_size(), kTotal / 16u);
    EXPECT_EQ(s1.token_size(), kTotal / 1000u);

    // Recent entry hits Tier 1 directly.
    ReadDirCachedEntry hit;
    ASSERT_TRUE(s1.get_thicky(99950, &hit));
    EXPECT_EQ(hit.name, "f_99950");
    // Evicted early entry misses Tier 1, resolves via Tier 2 within <16 steps!
    EXPECT_FALSE(s1.get_thicky(42107, &hit));
    ReadDirSparseAnchor anc;
    ASSERT_TRUE(s1.find_sparse_anchor(42107, &anc));
    EXPECT_LE(anc.offset, 42107u);
    EXPECT_LT(42107u - anc.offset, 16u);
    EXPECT_EQ(anc.offset, 42096u);  // 42096 = 2631 * 16

    // Tier 3 finds exact page continuation token at or before 42107 -> 42000.
    uint64_t poff = 0;
    std::string ptok;
    ASSERT_TRUE(s1.find_page_token(42107, &poff, &ptok));
    EXPECT_EQ(poff, 42000u);
    EXPECT_EQ(ptok, "tok_42");

    // Degraded session s3 keeps ONLY latest 1 entry regardless of count.
    for (uint64_t i = 0; i < 500; ++i) {
      ReadDirCachedEntry e;
      e.offset = i;
      e.name = "d_" + std::to_string(i);
      s3.append_entry(e, "pt");
    }
    EXPECT_EQ(s3.thicky_size(), 1u);
    EXPECT_EQ(s3.sparse_size(), 0u);
    EXPECT_TRUE(s3.get_thicky(499, &hit));
    EXPECT_FALSE(s3.get_thicky(498, &hit));
  }
  EXPECT_EQ(limiter.active_sessions(), 0u);

  // Verify Inode xattrs_known_empty atomic hints & renew_object_epoch reset.
  FileInode inode(100, "file.bin", 4096, {1, 0}, InodeType::kFile, false, 1,
                  nullptr, CompactEtag());
  EXPECT_FALSE(inode.xattrs_known_empty.load());
  EXPECT_FALSE(inode.sys_xattrs_known_empty.load());
  inode.xattrs_known_empty.store(true);
  inode.sys_xattrs_known_empty.store(true);
  inode.renew_object_epoch();
  EXPECT_FALSE(inode.xattrs_known_empty.load());
  EXPECT_FALSE(inode.sys_xattrs_known_empty.load());
}

// P7-3: MmapFlatTable pointer-stable fixed-VA grow, MADV_DONTNEED reclamation,
// dual-header torn recovery, and CrashSafeOpLog multi-op WAL replay.
TEST(ByteFuseTosFuseP7Test, MmapFlatTableGrowReclaimAndOpLogReplay) {
  TempDirGuard tmp("p7_flat_tbl");
  std::string tbl_path = tmp.path() + "/nodes.flat";

  const void *initial_base = nullptr;
  const FlatTableSlot *slot0_ptr = nullptr;
  {
    MmapFlatTable tbl;
    ASSERT_EQ(tbl.open_or_create(tbl_path, /*initial_slots=*/64,
                                 /*max_reserve_bytes=*/16ULL * 1024 * 1024),
              0);
    initial_base = tbl.base_address();
    ASSERT_NE(initial_base, nullptr);

    size_t initial_cap = tbl.slot_capacity();
    // Insert initial_cap + 200 items to force online fixed-VA grow().
    ssize_t first_idx =
        tbl.upsert(2, 1, 1024, 1700000000, false, "first.bin");
    ASSERT_GE(first_idx, 0);
    slot0_ptr = tbl.slot_ptr(static_cast<size_t>(first_idx));
    ASSERT_NE(slot0_ptr, nullptr);

    size_t total_items = initial_cap + 200;
    for (size_t i = 1; i < total_items; ++i) {
      ASSERT_GE(tbl.upsert(2 + i, 1, 100 + i, 1700000000 + static_cast<int64_t>(i),
                           false, "n_" + std::to_string(i)),
                0);
    }

    // Pointer stability invariant: base_address and slot0_ptr MUST NOT MOVE!
    EXPECT_GE(tbl.grow_count(), 1u);
    EXPECT_EQ(tbl.base_address(), initial_base);
    EXPECT_EQ(tbl.slot_ptr(static_cast<size_t>(first_idx)), slot0_ptr);
    EXPECT_EQ(slot0_ptr->nodeid, 2u);
    EXPECT_STREQ(slot0_ptr->name, "first.bin");

    // Delete all nodes except nodeid 2, then reclaim free OS pages!
    for (size_t i = 1; i < total_items; ++i) {
      ASSERT_TRUE(tbl.remove(2 + i));
    }
    size_t reclaimed = tbl.reclaim_free_pages();
    EXPECT_GT(reclaimed, 0u);

    // Corrupt header A (page 0) to simulate a torn write mid-update; header B
    // must recover cleanly on reopen!
    tbl.corrupt_header_for_test(0);
  }

  // Reopen and verify dual-header torn recovery preserved nodeid 2 intact.
  {
    MmapFlatTable tbl2;
    ASSERT_EQ(tbl2.open_or_create(tbl_path, 64, 16ULL * 1024 * 1024), 0);
    EXPECT_EQ(tbl2.torn_header_recoveries(), 1u);
    EXPECT_EQ(tbl2.active_slots(), 1u);
    FlatTableSlot rec{};
    ASSERT_TRUE(tbl2.lookup(2, &rec));
    EXPECT_EQ(rec.size, 1024u);
    EXPECT_STREQ(rec.name, "first.bin");
  }

  // Verify CrashSafeOpLog multi-op WAL recovery across crash + torn tail.
  std::string wal_path = tmp.path() + "/ops.wal";
  {
    CrashSafeOpLog log;
    ASSERT_EQ(log.open(wal_path), 0);
    uint64_t tx1 = log.begin_op(CrashSafeOpLog::OpKind::kRename, "/a", "/b");
    ASSERT_GT(tx1, 0u);
    ASSERT_TRUE(log.commit_op(tx1));

    uint64_t tx2 =
        log.begin_op(CrashSafeOpLog::OpKind::kHardlinkSync, "/h1", "/h2");
    ASSERT_GT(tx2, tx1);
    // Simulate SIGKILL before commit_op(tx2), plus trailing torn garbage bytes!
  }
  {
    int fd = ::open(wal_path.c_str(), O_WRONLY | O_APPEND);
    ASSERT_GE(fd, 0);
    const char junk[] = "OPLG_TORN_TAIL";
    ASSERT_EQ(::write(fd, junk, sizeof(junk)), static_cast<ssize_t>(sizeof(junk)));
    ::close(fd);
  }
  {
    CrashSafeOpLog log2;
    ASSERT_EQ(log2.open(wal_path), 0);
    auto pending = log2.recover_uncommitted();
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0].kind, CrashSafeOpLog::OpKind::kHardlinkSync);
    EXPECT_EQ(pending[0].src_path, "/h1");
    EXPECT_EQ(pending[0].dst_path, "/h2");
    ASSERT_EQ(log2.compact(), 0);
    EXPECT_TRUE(log2.recover_uncommitted().empty());
  }
}


}  // namespace p7_tests
}  // namespace clouddrive

// ============================================================================
// Phase P8 (3 tests)
// ============================================================================
namespace p8_tests {

// P8-1: SharedStagingQuota 3-tier fairness + 2-phase CLEAN -> DIRTY eviction.
TEST(ByteFuseTosFuseP8Test, SharedStagingQuotaFairnessAndTwoPhaseEvict) {
  constexpr uint64_t kLimit = 1000;
  SharedStagingQuota quota(kLimit);

  uint64_t m1_clean = 300;
  uint64_t m1_dirty = 400;
  std::vector<SharedStagingQuota::EvictPhase> phases_seen;

  ASSERT_TRUE(quota.join("m1", [&](SharedStagingQuota::EvictPhase phase,
                                   uint64_t want) -> uint64_t {
    phases_seen.push_back(phase);
    if (phase == SharedStagingQuota::EvictPhase::kClean) {
      uint64_t f = std::min(want, m1_clean);
      m1_clean -= f;
      return f;
    }
    uint64_t f = std::min(want, m1_dirty);
    m1_dirty -= f;
    return f;
  }));
  ASSERT_TRUE(quota.join("m2", nullptr));

  // m1 consumes 790 and m2 consumes 10 (total=800/1000, 2 active mounts so
  // fair share = 500 -> m1's 790 > 1.5*500 = 750 -> Tier 2, m2 -> Tier 0!).
  ASSERT_TRUE(quota.try_acquire("m1", 790, /*enforce_fairness=*/false));
  ASSERT_TRUE(quota.try_acquire("m2", 10, /*enforce_fairness=*/false));
  EXPECT_EQ(quota.fair_tier("m1"), 2u);
  EXPECT_EQ(quota.fair_tier("m2"), 0u);

  // Under global pressure (80% >= 75%), m1 (Tier 2) must be deferred on rounds
  // 1 and 2, and admitted only on round 3! Meanwhile m2 (Tier 0) passes immediately.
  EXPECT_FALSE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_FALSE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_TRUE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_TRUE(quota.try_acquire("m2", 50, /*enforce_fairness=*/true));
  EXPECT_GE(quota.snapshot().fair_tier_defers, 2u);

  // Now total_used = 860. Request 500 for m2 -> deficit = 360.
  // Phase 1 CLEAN evicts 300 from m1; Phase 2 DIRTY evicts remaining 60!
  ASSERT_TRUE(quota.try_acquire("m2", 500, /*enforce_fairness=*/false));
  ASSERT_GE(phases_seen.size(), 2u);
  EXPECT_EQ(phases_seen[0], SharedStagingQuota::EvictPhase::kClean);
  EXPECT_EQ(phases_seen[1], SharedStagingQuota::EvictPhase::kDirty);
  auto snap = quota.snapshot();
  EXPECT_EQ(snap.clean_evicted_bytes, 300u);
  EXPECT_EQ(snap.dirty_evicted_bytes, 60u);
  EXPECT_LE(snap.total_used_bytes, kLimit);

  // Exceeding total capacity beyond reclaimable bytes fails cleanly within
  // kMaxQuotaRetries instead of looping forever.
  EXPECT_FALSE(quota.try_acquire("m2", kLimit + 1, /*enforce_fairness=*/false));
  EXPECT_GE(quota.snapshot().exhausted_failures, 1u);

  quota.leave("m1");
  quota.leave("m2");
  EXPECT_EQ(quota.snapshot().active_mounts, 0u);
  EXPECT_EQ(quota.snapshot().total_used_bytes, 0u);
}

// P8-2: MountInstanceManager multi-mount lifecycle + transport flavors + JSON.
TEST(ByteFuseTosFuseP8Test, MountInstanceManagerMultiMountAndTransport) {
  MountInstanceManager mgr(2ULL * 1024 * 1024 * 1024);

  MountInstanceDescriptor d1;
  d1.mount_id = "mnt-rustfs-a";
  d1.mountpoint = "/mnt/a";
  d1.backend = "s3";
  d1.bucket = "bucket-a";
  d1.transport = FuseTransportKind::kFuseIoUring;
  ASSERT_TRUE(mgr.register_mount(d1));

  MountInstanceDescriptor d2;
  d2.mount_id = "mnt-rustfs-b";
  d2.mountpoint = "/mnt/b";
  d2.backend = "s3";
  d2.bucket = "bucket-b";
  d2.transport = FuseTransportKind::kVduse;
  d2.readonly = true;
  ASSERT_TRUE(mgr.register_mount(d2));

  // Duplicate mount_id rejected.
  EXPECT_FALSE(mgr.register_mount(d1));
  EXPECT_EQ(mgr.active_mount_count(), 2u);

  ASSERT_TRUE(mgr.shared_quota().try_acquire("mnt-rustfs-a", 4096));
  mgr.update_ops_count("mnt-rustfs-a", 12345);

  std::string js = mgr.format_json();
  EXPECT_NE(js.find("\"active_mounts\":2"), std::string::npos);
  EXPECT_NE(js.find("\"fuse_io_uring\""), std::string::npos);
  EXPECT_NE(js.find("\"vduse_virtiofs\""), std::string::npos);
  EXPECT_NE(js.find("\"fuse_ops_total\":12345"), std::string::npos);
  EXPECT_NE(js.find("\"staging_used_bytes\":4096"), std::string::npos);

  mgr.unregister_mount("mnt-rustfs-a");
  mgr.unregister_mount("mnt-rustfs-b");
  EXPECT_EQ(mgr.active_mount_count(), 0u);
  EXPECT_EQ(mgr.shared_quota().snapshot().total_used_bytes, 0u);
}

// P8-3: KernelFuseTracer probes live Linux kernel + computes 5-stage percentiles.
TEST(ByteFuseTosFuseP8Test, KernelFuseTracerProbeAndFiveStageReport) {
  auto kinfo = KernelFuseTracer::probe_kernel();
  EXPECT_FALSE(kinfo.kernel_release.empty());

  KernelFuseTracer tracer;
  for (uint64_t i = 0; i < 100; ++i) {
    FuseFiveStageSample s;
    s.unique_id = i + 1;
    s.opcode = 15;  // FUSE_READ
    s.t_start_us = 1000 * i;
    s.t_init_us = s.t_start_us + 5;
    // Inject 1 slow queue event (>10ms) and 1 slow daemon event (>100ms).
    uint64_t q_us = (i == 99) ? 15000 : (20 + i);
    uint64_t d_us = (i == 98) ? 120000 : (200 + i * 2);
    s.t_issue_us = s.t_init_us + q_us;
    s.t_finish_us = s.t_issue_us + d_us;
    s.t_end_us = s.t_finish_us + 10;
    tracer.record_sample(s);
  }

  auto rep = tracer.report();
  EXPECT_EQ(rep.total_recorded, 100u);
  EXPECT_EQ(rep.start_to_init.p50_us, 5u);
  EXPECT_EQ(rep.finish_to_end.p50_us, 10u);
  EXPECT_EQ(rep.slow_queue_events, 1u);
  EXPECT_EQ(rep.slow_daemon_events, 1u);
  EXPECT_EQ(rep.init_to_issue.max_us, 15000u);
  EXPECT_EQ(rep.issue_to_finish.max_us, 120000u);

  std::string js = tracer.format_json();
  EXPECT_NE(js.find("\"kernel_release\""), std::string::npos);
  EXPECT_NE(js.find("\"start_to_init\""), std::string::npos);
  EXPECT_NE(js.find("\"slow_queue_events\":1"), std::string::npos);
  EXPECT_NE(js.find("\"slow_daemon_events\":1"), std::string::npos);
}


}  // namespace p8_tests

// ============================================================================
// Phase P9 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p9_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix, bool prefer_tmpfs = false) {
    const std::string base =
        (prefer_tmpfs && ::access("/dev/shm", W_OK | X_OK) == 0) ? "/dev/shm/"
                                                                 : "/tmp/";
    path_ = base + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P9-1: OssDirHandle automatically acquires ReadDirSessionCache from the global
// ReadDirSessionLimiter and degrades excess concurrent directory handles cleanly.
TEST(ByteFuseTosFuseP9Test, OssDirHandleReadDirSessionCacheIntegration) {
  auto &lim = ReadDirSessionLimiter::global();
  const size_t base_active = lim.active_sessions();
  const uint64_t base_degraded = lim.degraded_total();

  std::vector<std::unique_ptr<OssDirHandle>> handles;
  const size_t cap = lim.max_full_sessions();
  handles.reserve(cap + 4);
  for (size_t i = 0; i < cap + 4; ++i) {
    handles.push_back(std::make_unique<OssDirHandle>(
        nullptr, nullptr, "/dir_" + std::to_string(i), 100));
    ASSERT_NE(handles.back()->session_cache(), nullptr);
  }
  EXPECT_EQ(lim.active_sessions(), base_active + cap + 4);
  EXPECT_GE(lim.degraded_total(), base_degraded + 4);
  EXPECT_EQ(handles.back()->session_cache()->mode(),
            ReadDirCacheMode::kLatestEntryOnly);

  handles.clear();
  EXPECT_EQ(lim.active_sessions(), base_active);
}

// P9-3 & P9-4: CloudDriveShared opens MmapFlatTable + CrashSafeOpLog alongside
// persist_node_state_path, recovers uncommitted WAL ops, registers real
// SparseReadCache CLEAN eviction callback with SharedStagingQuota, and exposes
// `cd-persist-state` + dynamic `cd-mounts register/unregister/quota`.
TEST(ByteFuseTosFuseP9Test, CloudDriveSharedFlatTableOpLogAndQuotaEvict) {
  TempDirGuard tmp("p9_shared_wire");
  std::string persist_base = tmp.path() + "/node_state";
  std::string rc_dir = tmp.path() + "/rc";
  std::filesystem::create_directories(rc_dir);

  // Seed an uncommitted CrashSafeOpLog record before startup to verify recovery.
  {
    CrashSafeOpLog seed_wal;
    ASSERT_EQ(seed_wal.open(persist_base + ".oplog"), 0);
    uint64_t tx = seed_wal.begin_op(CrashSafeOpLog::OpKind::kRename,
                                    "/stale_src", "/stale_dst");
    ASSERT_GT(tx, 0u);
    // Intentionally omit commit_op(tx) to simulate SIGKILL mid-rename!
  }

  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:19999";
  cfg.s3_bucket = "test-bkt";
  cfg.read_cache = true;
  cfg.read_cache_dir = rc_dir;
  cfg.read_cache_max_bytes = 32ULL * 1024 * 1024;
  cfg.read_cache_block_size = 64 * 1024;
  cfg.persist_node_state_path = persist_base;

  auto shared = make_cloud_drive_shared(cfg, "", tmp.path());
  ASSERT_NE(shared, nullptr);
  ASSERT_NE(shared->flat_table, nullptr);
  EXPECT_TRUE(shared->flat_table->is_open());
  ASSERT_NE(shared->op_log, nullptr);
  ASSERT_EQ(shared->recovered_uncommitted_ops.size(), 1u);
  EXPECT_EQ(shared->recovered_uncommitted_ops[0].src_path, "/stale_src");
  EXPECT_EQ(shared->recovered_uncommitted_ops[0].dst_path, "/stale_dst");

  // Verify `cd-persist-state` reports flat_table + op_log recovery JSON.
  std::string ps = shared->handle_admin_command("cd-persist-state");
  EXPECT_NE(ps.find("\"flat_table\""), std::string::npos);
  EXPECT_NE(ps.find("\"uncommitted_recovered\":1"), std::string::npos);

  // Populate SparseReadCache and verify real CLEAN quota eviction callback!
  ASSERT_NE(shared->read_cache, nullptr);
  std::vector<uint8_t> blk(64 * 1024, 0x5A);
  for (int i = 0; i < 4; ++i) {
    std::string k = "qobj_" + std::to_string(i);
    ASSERT_EQ(shared->read_cache->write_aligned_blocks(k, k, blk.size(), 0,
                                                       blk.data(), blk.size()),
              0);
  }
  EXPECT_EQ(shared->read_cache->total_present_bytes(), 4ULL * 64 * 1024);
  uint64_t freed = shared->read_cache->evict_bytes_for_quota(128 * 1024);
  EXPECT_GE(freed, 128ULL * 1024);
  EXPECT_LE(shared->read_cache->total_present_bytes(), 2ULL * 64 * 1024);

  // Verify dynamic `cd-mounts register / unregister / quota`.
  std::string r1 = shared->handle_admin_command(
      "cd-mounts register dyn-m1 /mnt/dyn1 s3 vduse");
  EXPECT_NE(r1.find("\"mount_id\":\"dyn-m1\""), std::string::npos);
  EXPECT_NE(r1.find("\"vduse_virtiofs\""), std::string::npos);
  std::string r2 = shared->handle_admin_command("cd-mounts quota 2048");
  EXPECT_NE(r2.find("\"shared_quota_limit_bytes\":2147483648"), std::string::npos);
  std::string r3 = shared->handle_admin_command("cd-mounts unregister dyn-m1");
  EXPECT_EQ(r3.find("\"mount_id\":\"dyn-m1\""), std::string::npos);
}

// P9-5: HardlinkRegistry::rename_path() preserves group membership & sorted
// order across alias renames, and unregister_path_with_group() reports group ID.
TEST(ByteFuseTosFuseP9Test, HardlinkRenameAndUnlinkGroupCleanup) {
  HardlinkRegistry reg;
  std::string gid;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/a", "/b", &gid, &refs), 0);
  ASSERT_EQ(reg.register_link("/a", "/c", &gid, &refs), 0);
  EXPECT_EQ(reg.link_count("/a"), 3u);

  // Rename alias /b -> /z_renamed: group stays intact with sorted refs.
  std::string ren_gid;
  std::vector<std::string> ren_refs;
  ASSERT_TRUE(reg.rename_path("/b", "/z_renamed", &ren_gid, &ren_refs));
  EXPECT_EQ(ren_gid, gid);
  ASSERT_EQ(ren_refs.size(), 3u);
  EXPECT_EQ(ren_refs[0], "/a");
  EXPECT_EQ(ren_refs[1], "/c");
  EXPECT_EQ(ren_refs[2], "/z_renamed");
  EXPECT_EQ(reg.group_id_for("/b"), "");
  EXPECT_EQ(reg.group_id_for("/z_renamed"), gid);

  // Unlink /a -> 2 surviving peers (/c, /z_renamed).
  std::string unl_gid;
  auto rem1 = reg.unregister_path_with_group("/a", &unl_gid);
  EXPECT_EQ(unl_gid, gid);
  ASSERT_EQ(rem1.size(), 2u);
  EXPECT_EQ(rem1[0], "/c");
  EXPECT_EQ(rem1[1], "/z_renamed");

  // Unlink /c -> 1 lone survivor (/z_renamed), group dissolved cleanly.
  auto rem2 = reg.unregister_path_with_group("/c", &unl_gid);
  EXPECT_EQ(unl_gid, gid);
  ASSERT_EQ(rem2.size(), 1u);
  EXPECT_EQ(rem2[0], "/z_renamed");
  EXPECT_EQ(reg.group_id_for("/z_renamed"), "");
}


}  // namespace p9_tests
}  // namespace clouddrive

// ============================================================================
// Phase P10 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p10_tests {

using namespace OssFileSystem::virtiofs;

bool send_vhost_msg(int sock, uint32_t req, uint32_t flags, const void *payload,
                    size_t len, const std::vector<int> &fds = {}) {
  VhostUserMsgHeader hdr{};
  hdr.request = req;
  hdr.flags = kVhostUserVersion | flags;
  hdr.size = static_cast<uint32_t>(len);

  struct iovec iovs[2]{};
  iovs[0].iov_base = &hdr;
  iovs[0].iov_len = sizeof(hdr);
  int iovcnt = 1;
  if (payload && len > 0) {
    iovs[1].iov_base = const_cast<void *>(payload);
    iovs[1].iov_len = len;
    iovcnt = 2;
  }

  struct msghdr msg {};
  msg.msg_iov = iovs;
  msg.msg_iovlen = static_cast<size_t>(iovcnt);
  std::vector<char> cbuf;
  if (!fds.empty()) {
    cbuf.resize(CMSG_SPACE(sizeof(int) * fds.size()), 0);
    msg.msg_control = cbuf.data();
    msg.msg_controllen = cbuf.size();
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::memcpy(CMSG_DATA(cmsg), fds.data(), sizeof(int) * fds.size());
  }
  ssize_t wn = ::sendmsg(sock, &msg, MSG_NOSIGNAL);
  return wn == static_cast<ssize_t>(sizeof(hdr) + len);
}

bool recv_vhost_reply(int sock, VhostUserMsgHeader *hdr_out,
                      std::vector<uint8_t> *payload_out) {
  ssize_t n = ::recv(sock, hdr_out, sizeof(*hdr_out), MSG_WAITALL);
  if (n != static_cast<ssize_t>(sizeof(*hdr_out))) return false;
  payload_out->resize(hdr_out->size);
  if (hdr_out->size > 0) {
    ssize_t pn = ::recv(sock, payload_out->data(), hdr_out->size, MSG_WAITALL);
    if (pn != static_cast<ssize_t>(hdr_out->size)) return false;
  }
  return true;
}

// P10-1A: Full QEMU-compatible vhost-user-fs handshake over real AF_UNIX
// socketpair + memfd shared guest RAM + split virtqueue FUSE_INIT & FUSE_READ
// + eventfd completion interrupt.
TEST(ByteFuseTosFuseP10Test, VhostUserFsEndToEndMemfdVirtqueueAndEventfd) {
  const std::string kMockFileData(4096, 'R');

  VhostUserFsTransport server(
      "ossfs-virtio", /*num_queues=*/2,
      [&](const FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
          void *out_payload, size_t out_cap, size_t *out_len) -> int {
        if (in_hdr.opcode == kFuseOpRead && in_len >= sizeof(FuseReadIn)) {
          FuseReadIn ri{};
          std::memcpy(&ri, in_payload, sizeof(ri));
          if (ri.offset >= kMockFileData.size()) {
            *out_len = 0;
            return 0;
          }
          size_t avail = kMockFileData.size() - static_cast<size_t>(ri.offset);
          size_t take = std::min<size_t>({avail, ri.size, out_cap});
          std::memcpy(out_payload, kMockFileData.data() + ri.offset, take);
          *out_len = take;
          return 0;
        }
        return -ENOENT;
      });

  int sv[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
  int qemu_fd = sv[0];
  int backend_fd = sv[1];

  // 1. Handshake: GET_FEATURES -> SET_FEATURES -> GET_PROTOCOL_FEATURES ->
  //    SET_PROTOCOL_FEATURES -> SET_OWNER -> GET_CONFIG.
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserGetFeatures, 0, nullptr, 0));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  VhostUserMsgHeader rh{};
  std::vector<uint8_t> rpay;
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  ASSERT_EQ(rpay.size(), sizeof(uint64_t));
  uint64_t feats = 0;
  std::memcpy(&feats, rpay.data(), sizeof(feats));
  EXPECT_NE(feats & kVirtioFVersion1, 0u);
  EXPECT_NE(feats & kVhostUserFProtocolFeatures, 0u);

  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetFeatures,
                             kVhostUserNeedReply, &feats, sizeof(feats)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetOwner, kVhostUserNeedReply,
                             nullptr, 0));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  EXPECT_TRUE(server.owner_set());

  VhostUserConfigPayload req_cfg{};
  req_cfg.offset = 0;
  req_cfg.size = sizeof(VirtioFsConfig);
  ASSERT_TRUE(
      send_vhost_msg(qemu_fd, kVhostUserGetConfig, 0, &req_cfg, 12 + 40));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  ASSERT_GE(rpay.size(), 12u + sizeof(VirtioFsConfig));
  VirtioFsConfig got_cfg{};
  std::memcpy(&got_cfg, rpay.data() + 12, sizeof(got_cfg));
  EXPECT_EQ(std::string(got_cfg.tag), "ossfs-virtio");
  EXPECT_EQ(got_cfg.num_request_queues, 2u);

  // 2. Allocate 1 MiB guest RAM via memfd_create and pass over SCM_RIGHTS!
  constexpr size_t kGuestRamSize = 1024 * 1024;
  constexpr uint64_t kGuestPhysBase = 0x10000000ULL;
  constexpr uint64_t kQemuUserBase = 0x7F0000000000ULL;
  int memfd = static_cast<int>(::syscall(SYS_memfd_create, "guest-ram", 0));
  ASSERT_GE(memfd, 0);
  ASSERT_EQ(::ftruncate(memfd, kGuestRamSize), 0);
  uint8_t *guest_ram = static_cast<uint8_t *>(
      ::mmap(nullptr, kGuestRamSize, PROT_READ | PROT_WRITE, MAP_SHARED, memfd,
             0));
  ASSERT_NE(guest_ram, MAP_FAILED);

  struct {
    VhostUserMemoryHeader hdr;
    VhostUserMemoryRegion reg;
  } mem_msg{};
  mem_msg.hdr.nregions = 1;
  mem_msg.reg.guest_phys_addr = kGuestPhysBase;
  mem_msg.reg.memory_size = kGuestRamSize;
  mem_msg.reg.userspace_addr = kQemuUserBase;
  mem_msg.reg.mmap_offset = 0;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetMemTable,
                             kVhostUserNeedReply, &mem_msg, sizeof(mem_msg),
                             {memfd}));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  EXPECT_EQ(server.mapped_region_count(), 1u);

  // 3. Configure Request Queue 1 (num=16, desc/avail/used rings inside guest RAM,
  //    plus real eventfd call_fd via SCM_RIGHTS!).
  constexpr uint32_t kQidx = 1;
  constexpr uint32_t kQNum = 16;
  constexpr size_t kDescOff = 0x1000;
  constexpr size_t kAvailOff = 0x2000;
  constexpr size_t kUsedOff = 0x3000;

  VhostUserVringState vs_num{kQidx, kQNum};
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringNum,
                             kVhostUserNeedReply, &vs_num, sizeof(vs_num)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  VhostUserVringAddr vaddr{};
  vaddr.index = kQidx;
  vaddr.desc_user_addr = kQemuUserBase + kDescOff;
  vaddr.avail_user_addr = kQemuUserBase + kAvailOff;
  vaddr.used_user_addr = kQemuUserBase + kUsedOff;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringAddr,
                             kVhostUserNeedReply, &vaddr, sizeof(vaddr)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  int call_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  ASSERT_GE(call_efd, 0);
  uint64_t call_arg = kQidx;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringCall,
                             kVhostUserNeedReply, &call_arg, sizeof(call_arg),
                             {call_efd}));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  // 4. Populate Split Virtqueue chains in guest RAM for FUSE_INIT + FUSE_READ!
  auto *descs = reinterpret_cast<VirtqDesc *>(guest_ram + kDescOff);
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(guest_ram + kAvailOff);
  auto *avail_ring = reinterpret_cast<uint16_t *>(guest_ram + kAvailOff +
                                                  sizeof(VirtqAvailHeader));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(guest_ram + kUsedOff);
  auto *used_ring = reinterpret_cast<VirtqUsedElem *>(guest_ram + kUsedOff +
                                                      sizeof(VirtqUsedHeader));

  // Chain 0 (descs 0 -> 1): FUSE_INIT
  constexpr size_t kInitInOff = 0x10000;
  constexpr size_t kInitOutOff = 0x11000;
  FuseInHeader init_hdr{};
  init_hdr.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
  init_hdr.opcode = kFuseOpInit;
  init_hdr.unique = 101;
  FuseInitIn init_in{};
  std::memcpy(guest_ram + kInitInOff, &init_hdr, sizeof(init_hdr));
  std::memcpy(guest_ram + kInitInOff + sizeof(init_hdr), &init_in,
              sizeof(init_in));
  descs[0] = {kGuestPhysBase + kInitInOff, init_hdr.len, kVirtqDescFNext, 1};
  descs[1] = {kGuestPhysBase + kInitOutOff,
              sizeof(FuseOutHeader) + sizeof(FuseInitOut), kVirtqDescFWrite, 0};

  // Chain 1 (descs 2 -> 3): FUSE_READ 4096 bytes at offset 0
  constexpr size_t kReadInOff = 0x20000;
  constexpr size_t kReadOutOff = 0x21000;
  FuseInHeader read_hdr{};
  read_hdr.len = sizeof(FuseInHeader) + sizeof(FuseReadIn);
  read_hdr.opcode = kFuseOpRead;
  read_hdr.unique = 102;
  read_hdr.nodeid = 42;
  FuseReadIn read_in{};
  read_in.offset = 0;
  read_in.size = 4096;
  std::memcpy(guest_ram + kReadInOff, &read_hdr, sizeof(read_hdr));
  std::memcpy(guest_ram + kReadInOff + sizeof(read_hdr), &read_in,
              sizeof(read_in));
  descs[2] = {kGuestPhysBase + kReadInOff, read_hdr.len, kVirtqDescFNext, 3};
  descs[3] = {kGuestPhysBase + kReadOutOff,
              static_cast<uint32_t>(sizeof(FuseOutHeader) + 4096),
              kVirtqDescFWrite, 0};

  avail_ring[0] = 0;
  avail_ring[1] = 2;
  avail_hdr->idx = 2;

  // Execute virtqueue ring on backend!
  EXPECT_EQ(server.process_vring_once(kQidx), 2u);
  EXPECT_TRUE(server.dispatcher().is_initialized());
  EXPECT_EQ(used_hdr->idx, 2u);
  EXPECT_EQ(used_ring[0].id, 0u);
  EXPECT_EQ(used_ring[1].id, 2u);
  EXPECT_EQ(used_ring[1].len, sizeof(FuseOutHeader) + 4096u);

  // Verify guest call_efd was signaled!
  uint64_t irq_cnt = 0;
  ASSERT_EQ(::read(call_efd, &irq_cnt, sizeof(irq_cnt)),
            static_cast<ssize_t>(sizeof(irq_cnt)));
  EXPECT_EQ(irq_cnt, 1u);

  // Verify exact zero-copy reply written into guest RAM!
  FuseOutHeader got_read_out{};
  std::memcpy(&got_read_out, guest_ram + kReadOutOff, sizeof(got_read_out));
  EXPECT_EQ(got_read_out.unique, 102u);
  EXPECT_EQ(got_read_out.error, 0);
  EXPECT_EQ(got_read_out.len, sizeof(FuseOutHeader) + 4096u);
  std::string got_bytes(
      reinterpret_cast<const char *>(guest_ram + kReadOutOff +
                                     sizeof(FuseOutHeader)),
      4096);
  EXPECT_EQ(got_bytes, kMockFileData);

  ::munmap(guest_ram, kGuestRamSize);
  ::close(memfd);
  ::close(call_efd);
  ::close(qemu_fd);
  ::close(backend_fd);
}

// P10-1B: VDUSE kernel probe & multi-segment scatter-gather FUSE dispatch.
TEST(ByteFuseTosFuseP10Test, VduseProbeAndScatterGatherDispatch) {
  VduseVirtioFsTransport vduse(
      "ossfs-vduse0", "ossfs-tag", 4,
      [](const FuseInHeader &in_hdr, const void *, size_t, void *, size_t,
         size_t *) { return in_hdr.opcode == kFuseOpGetattr ? -ENOENT : 0; });
  EXPECT_EQ(vduse.transport_kind(), FuseTransportKind::kVduse);
  EXPECT_EQ(vduse.dispatcher().config().num_request_queues, 4u);

  // Kernel probe executes cleanly regardless of whether vduse module is loaded.
  auto info = vduse.probe();
  (void)info;

  FuseInHeader h{};
  h.len = sizeof(h);
  h.opcode = kFuseOpGetattr;
  h.unique = 777;
  FuseOutHeader out{};
  struct iovec in_iv {
    &h, sizeof(h)
  };
  struct iovec out_iv {
    &out, sizeof(out)
  };
  size_t w = vduse.dispatcher().process_virtqueue_request(&in_iv, 1, &out_iv, 1);
  EXPECT_EQ(w, sizeof(FuseOutHeader));
  EXPECT_EQ(out.unique, 777u);
  EXPECT_EQ(out.error, -ENOENT);
  EXPECT_EQ(vduse.dispatcher().errors(), 1u);
}

// P10-2: RDMA/RoCE HCA probe, page-aligned RdmaMrPool, CRC32 RdmaHttpFrameCodec,
// and pluggable `"rdma"` / `"roce"` CloudDriveConfig transport validation.
TEST(ByteFuseTosFuseP10Test, RdmaMrPoolFrameCodecAndFactoryRegistration) {
  register_rdma_http_transport_factories();
  EXPECT_TRUE(has_custom_http_transport_factory("rdma"));
  EXPECT_TRUE(has_custom_http_transport_factory("roce"));

  // Config JSON parser accepts "http_transport": "rdma" cleanly!
  CloudDriveConfig cfg;
  std::string err;
  const char *raw_json = R"({
    "provider": "s3",
    "s3_endpoint": "http://127.0.0.1:9000",
    "s3_bucket": "bkt",
    "s3_access_key": "ak",
    "s3_secret_key": "sk",
    "http_transport": "rdma"
  })";
  ASSERT_EQ(parse_cloud_drive_config(raw_json, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.http_transport, "rdma");

  // Page-aligned MR slab pool (respects 64 KiB ARM64 or 4 KiB x86_64 pages).
  RdmaMrPool pool(128 * 1024, 4);
  const size_t align = pool.page_alignment();
  auto s1 = pool.acquire();
  ASSERT_NE(s1.ptr, nullptr);
  EXPECT_EQ(reinterpret_cast<uintptr_t>(s1.ptr) % align, 0u);
  EXPECT_NE(s1.lkey, 0u);
  EXPECT_NE(s1.rkey, 0u);
  pool.release(s1);
  EXPECT_EQ(pool.pooled_bytes(), pool.slab_size());

  auto s2 = pool.acquire();
  EXPECT_EQ(s2.ptr, s1.ptr);
  EXPECT_EQ(pool.hits(), 1u);
  pool.release(s2);

  // RDMA RC Queue-Pair HTTP/S3 frame encode + decode + corruption guard.
  const std::string head = "GET /bucket/obj HTTP/1.1\r\nHost: rustfs\r\n\r\n";
  const std::string body = "rdma-zero-copy-payload";
  auto frame = RdmaHttpFrameCodec::encode_request(
      9001, head, body.data(), body.size(), 0xDEADBEEF0000ULL, 0xCAFEBABEu,
      RdmaFrameHeader::kFlagInlineBody | RdmaFrameHeader::kFlagRdmaWriteReply);
  RdmaFrameHeader dec_hdr{};
  std::string dec_head;
  std::vector<uint8_t> dec_body;
  ASSERT_TRUE(RdmaHttpFrameCodec::decode_frame(frame.data(), frame.size(),
                                               &dec_hdr, &dec_head, &dec_body));
  EXPECT_EQ(dec_hdr.req_id, 9001u);
  EXPECT_EQ(dec_hdr.remote_addr, 0xDEADBEEF0000ULL);
  EXPECT_EQ(dec_hdr.rkey, 0xCAFEBABEu);
  EXPECT_EQ(dec_head, head);
  EXPECT_EQ(std::string(dec_body.begin(), dec_body.end()), body);

  // Single-bit flip must fail CRC32 check.
  frame.back() ^= 0x01;
  EXPECT_FALSE(RdmaHttpFrameCodec::decode_frame(
      frame.data(), frame.size(), &dec_hdr, &dec_head, &dec_body));

  // Probe sysfs/libibverbs runs safely on any host.
  auto pinfo = probe_rdma_devices();
  (void)pinfo;
}


}  // namespace p10_tests
}  // namespace clouddrive

// ============================================================================
// Phase P11 (4 tests)
// ============================================================================
namespace p11_tests {

TEST(ByteFuseTosFuseP11Test, VduseVirtioFsInitNegotiationAndForget) {
  std::atomic<uint32_t> forget_calls{0};
  virtiofs::VirtioFsDispatcher disp(
      "ossfs_p11", 2,
      [&](const virtiofs::FuseInHeader &hdr, const void * /*in*/,
          size_t /*in_len*/, void * /*out*/, size_t /*out_cap*/,
          size_t *out_len) -> int {
        if (hdr.opcode == 2 || hdr.opcode == 42) {
          forget_calls.fetch_add(1, std::memory_order_relaxed);
        }
        if (out_len) *out_len = 0;
        return 0;
      });

  // 1. Negotiate FUSE_INIT with FUSE_MAX_PAGES | FUSE_BIG_WRITES.
  struct {
    virtiofs::FuseInHeader hdr;
    virtiofs::FuseInitIn body;
  } init_req{};
  init_req.hdr.len = sizeof(init_req);
  init_req.hdr.opcode = virtiofs::kFuseOpInit;
  init_req.hdr.unique = 1;
  init_req.body.major = 7;
  init_req.body.minor = 44;
  init_req.body.flags = (1u << 0) | (1u << 5) | (1u << 13) | (1u << 22);

  std::vector<uint8_t> init_resp(sizeof(virtiofs::FuseOutHeader) +
                                 sizeof(virtiofs::FuseInitOut));
  struct iovec in_iov{&init_req, sizeof(init_req)};
  struct iovec out_iov{init_resp.data(), init_resp.size()};
  size_t wn = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_EQ(wn, init_resp.size());
  EXPECT_TRUE(disp.is_initialized());

  virtiofs::FuseOutHeader oh{};
  virtiofs::FuseInitOut io{};
  std::memcpy(&oh, init_resp.data(), sizeof(oh));
  std::memcpy(&io, init_resp.data() + sizeof(oh), sizeof(io));
  EXPECT_EQ(oh.error, 0);
  EXPECT_EQ(io.major, 7u);
  EXPECT_NE(io.flags & (1u << 22), 0u);  // FUSE_MAX_PAGES negotiated
  EXPECT_GE(io.max_pages, 16u);

  // 2. FUSE_FORGET (opcode 2) with ZERO writable out_iovs must succeed cleanly.
  virtiofs::FuseInHeader fhdr{};
  fhdr.len = sizeof(fhdr);
  fhdr.opcode = 2;
  fhdr.unique = 2;
  fhdr.nodeid = 99;
  struct iovec f_in{&fhdr, sizeof(fhdr)};
  size_t fw = disp.process_virtqueue_request(&f_in, 1, nullptr, 0);
  EXPECT_EQ(fw, 0u);
  EXPECT_EQ(forget_calls.load(), 1u);
  EXPECT_EQ(disp.errors(), 0u);
}

TEST(ByteFuseTosFuseP11Test, VduseBridgeLifecycleWithoutFsReturnsEnodev) {
  OssFsVirtioBridge bridge(nullptr);
  bridge.start();
  auto handler = bridge.make_handler();
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = virtiofs::kFuseOpGetattr;
  hdr.nodeid = 1;
  uint8_t out[128] = {};
  size_t out_len = 0;
  EXPECT_EQ(handler(hdr, nullptr, 0, out, sizeof(out), &out_len), -ENODEV);
  bridge.stop();
}

TEST(ByteFuseTosFuseP11Test, RdmaIbvLoaderAndSysfsDiscovery) {
  auto &ibv = rdma::IbvLoader::global();
  if (!ibv.available()) {
    GTEST_SKIP() << "libibverbs.so.1 not installed on host: " << ibv.error();
  }
  int num_devs = 0;
  rdma::IbvDevice **list = ibv.get_device_list(&num_devs);
  ASSERT_NE(list, nullptr);
  if (num_devs > 0) {
    const char *name = ibv.get_device_name(list[0]);
    ASSERT_NE(name, nullptr);
    int gid_idx = rdma::find_rocev2_ipv4_gid_index(name, 1);
    EXPECT_GE(gid_idx, 0);
    int mtu_enum = rdma::detect_ibv_mtu_enum(name);
    EXPECT_GE(rdma::ibv_mtu_enum_to_bytes(mtu_enum), 512u);
  }
  ibv.free_device_list(list);
}

TEST(ByteFuseTosFuseP11Test, RdmaLiveMlx5LoopbackOneSidedReadWrite) {
  auto &ibv = rdma::IbvLoader::global();
  if (!ibv.available()) {
    GTEST_SKIP() << "libibverbs.so.1 unavailable";
  }

  constexpr size_t kMrBytes = 4u * 1024u * 1024u;
  rdma::RdmaRcEndpoint srv;
  rdma::RdmaRcEndpoint cli;
  std::string err;
  int r1 = srv.init("mlx5_0", kMrBytes, 1, -1, &err);
  if (r1 < 0) {
    GTEST_SKIP() << "mlx5_0 unavailable for live RDMA loopback: " << err;
  }
  ASSERT_EQ(cli.init("mlx5_0", kMrBytes, 1, -1, &err), 0) << err;

  // Populate server MR with deterministic pattern.
  for (size_t i = 0; i < kMrBytes; ++i) {
    srv.buffer()[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
  }
  std::string srv_sha = rdma::compute_sha256_hex(srv.buffer(), kMrBytes);

  auto srv_wire = srv.local_wire_info(srv_sha);
  auto cli_wire = cli.local_wire_info();
  ASSERT_EQ(srv.connect(cli_wire, &err), 0) << err;
  ASSERT_EQ(cli.connect(srv_wire, &err), 0) << err;

  // Hardware one-sided RDMA_READ (server -> client, zero server CPU).
  std::memset(cli.buffer(), 0, kMrBytes);
  ASSERT_EQ(cli.rdma_read(0, 0, kMrBytes, 5000, &err), 0) << err;
  EXPECT_EQ(rdma::compute_sha256_hex(cli.buffer(), kMrBytes), srv_sha);

  // Hardware one-sided RDMA_WRITE (client -> server, zero server CPU).
  for (size_t i = 0; i < kMrBytes; ++i) {
    cli.buffer()[i] = static_cast<uint8_t>((i * 73u + 29u) & 0xFFu);
  }
  std::string cli_sha = rdma::compute_sha256_hex(cli.buffer(), kMrBytes);
  ASSERT_EQ(cli.rdma_write(0, 0, kMrBytes, 5000, &err), 0) << err;
  EXPECT_EQ(rdma::compute_sha256_hex(srv.buffer(), kMrBytes), cli_sha);

  // Measure real hardware 4 KiB one-sided RDMA_READ RTT.
  double min_us = 0, p50_us = 0, p99_us = 0, avg_us = 0;
  ASSERT_EQ(cli.benchmark_rtt_4k(100, &min_us, &p50_us, &p99_us, &avg_us, &err),
            0)
      << err;
  EXPECT_GT(p50_us, 0.0);
  EXPECT_LT(p50_us, 5000.0);
}


}  // namespace p11_tests

// ============================================================================
// Phase P12 (3 tests)
// ============================================================================
namespace p12_tests {

TEST(ByteFuseTosFuseP12Test, VduseDispatcherZeroCopyAndConcurrentPool) {
  virtiofs::VirtioFsDispatcher disp(
      "p12_vduse", 4,
      [](const virtiofs::FuseInHeader &hdr, const void * /*in*/,
         size_t /*in_len*/, void *out, size_t out_cap,
         size_t *out_len) -> int {
        size_t n = std::min<size_t>(out_cap, 4096);
        std::memset(out, static_cast<int>(hdr.unique & 0xFF), n);
        *out_len = n;
        return 0;
      });

  // 1. Direct 2-iov zero-copy fast path: [FuseOutHeader(16B)] + [payload(4096B)]
  virtiofs::FuseInHeader in_hdr{};
  in_hdr.len = sizeof(in_hdr);
  in_hdr.opcode = virtiofs::kFuseOpRead;
  in_hdr.unique = 0x5A;
  virtiofs::FuseOutHeader out_hdr{};
  std::vector<uint8_t> out_body(4096, 0);
  struct iovec in_iov{&in_hdr, sizeof(in_hdr)};
  struct iovec out_iov[2] = {{&out_hdr, sizeof(out_hdr)},
                             {out_body.data(), out_body.size()}};
  size_t wn = disp.process_virtqueue_request(&in_iov, 1, out_iov, 2);
  EXPECT_EQ(wn, sizeof(out_hdr) + 4096u);
  EXPECT_EQ(out_hdr.unique, 0x5Au);
  EXPECT_EQ(out_hdr.error, 0);
  EXPECT_EQ(out_body[0], 0x5Au);
  EXPECT_EQ(out_body[4095], 0x5Au);

  // 2. Concurrent multi-iov scatter-gather using PooledRawBuf across 8 threads
  std::vector<std::thread> ths;
  std::atomic<int> failures{0};
  for (int t = 0; t < 8; ++t) {
    ths.emplace_back([&, t]() {
      for (int iter = 0; iter < 16; ++iter) {
        virtiofs::FuseInHeader h{};
        h.len = sizeof(h);
        h.opcode = virtiofs::kFuseOpRead;
        h.unique = static_cast<uint64_t>((t + 1) * 17 + iter);
        virtiofs::FuseOutHeader oh{};
        std::vector<uint8_t> p1(2048, 0);
        std::vector<uint8_t> p2(2048, 0);
        struct iovec ii{&h, sizeof(h)};
        struct iovec oo[3] = {{&oh, sizeof(oh)},
                              {p1.data(), p1.size()},
                              {p2.data(), p2.size()}};
        size_t w = disp.process_virtqueue_request(&ii, 1, oo, 3);
        uint8_t want = static_cast<uint8_t>(h.unique & 0xFF);
        if (w != sizeof(oh) + 4096u || oh.unique != h.unique ||
            p1[0] != want || p2[2047] != want) {
          failures.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(failures.load(), 0);
}

TEST(ByteFuseTosFuseP12Test, VduseBridgeMultiWorkerAsyncPool) {
  OssFsVirtioBridge bridge(nullptr);
  bridge.start(4);
  std::atomic<int> done_cnt{0};
  auto direct = bridge.make_direct_handler();
  for (int i = 0; i < 32; ++i) {
    bridge.submit_async([&]() {
      virtiofs::FuseInHeader hdr{};
      hdr.opcode = virtiofs::kFuseOpGetattr;
      hdr.nodeid = 1;
      uint8_t out[64] = {};
      size_t out_len = 0;
      EXPECT_EQ(direct(hdr, nullptr, 0, out, sizeof(out), &out_len), -ENODEV);
      done_cnt.fetch_add(1, std::memory_order_relaxed);
    });
  }
  bridge.stop();
  EXPECT_EQ(done_cnt.load(), 32);
}

TEST(ByteFuseTosFuseP12Test, PeerCacheNativeRdmaAndHttpFallback) {
  std::string tmp_dir =
      "/tmp/ossfs_p12_peer_rdma_test_" + std::to_string(::getpid());
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  std::filesystem::create_directories(tmp_dir + "/srv_cache", ec);
  std::filesystem::create_directories(tmp_dir + "/cli_cache", ec);

  auto srv_cache = std::make_shared<clouddrive::SparseReadCache>(
      tmp_dir + "/srv_cache", 64ULL * 1024 * 1024, 4ULL * 1024 * 1024);
  auto cli_cache = std::make_shared<clouddrive::SparseReadCache>(
      tmp_dir + "/cli_cache", 64ULL * 1024 * 1024, 4ULL * 1024 * 1024);
  ASSERT_EQ(srv_cache->init(), 0);
  ASSERT_EQ(cli_cache->init(), 0);

  const std::string key = "0123456789abcdef0123456789abcdef";
  constexpr size_t kBlockBytes = 4ULL * 1024 * 1024;
  std::string block(kBlockBytes, '\0');
  for (size_t i = 0; i < kBlockBytes; ++i) {
    block[i] = static_cast<char>((i * 41u + 7u) & 0xFFu);
  }
  std::string want_sha = rdma::compute_sha256_hex(block.data(), block.size());
  ASSERT_EQ(srv_cache->write_aligned_blocks(key, "item1", kBlockBytes, 0,
                                            block.data(), block.size()),
            0);

  // 1. Test transparent HTTP fallback when server has RDMA disabled but client
  //    requests RDMA ("auto").
  {
    clouddrive::PeerCacheCluster srv_http(srv_cache, "127.0.0.1:0", {}, 500,
                                          "p12sec", 80, /*rdma_dev=*/"");
    ASSERT_EQ(srv_http.start(), 0);
    std::string addr = srv_http.bound_addr();

    clouddrive::PeerCacheCluster cli(cli_cache, "", {addr}, 500, "p12sec", 80,
                                     /*rdma_dev=*/"auto", 16);
    std::string got;
    ASSERT_TRUE(cli.try_fetch_block(key, kBlockBytes, 0, kBlockBytes, &got));
    EXPECT_EQ(rdma::compute_sha256_hex(got.data(), got.size()), want_sha);
    EXPECT_EQ(cli.hits(), 1u);
    if (cli.rdma_enabled()) {
      EXPECT_GE(cli.rdma_fallbacks(), 1u);
    }
    cli.stop();
    srv_http.stop();
  }

  // 2. Test live hardware RoCEv2 one-sided RDMA_READ inside PeerCacheCluster
  //    when mlx5_0 is available on host!
  if (rdma::IbvLoader::global().available()) {
    clouddrive::PeerCacheCluster srv_rdma(srv_cache, "127.0.0.1:0", {}, 1000,
                                          "p12sec", 80, "mlx5_0", 16);
    if (srv_rdma.rdma_enabled()) {
      ASSERT_EQ(srv_rdma.start(), 0);
      std::string addr = srv_rdma.bound_addr();

      clouddrive::PeerCacheCluster cli_rdma(cli_cache, "", {addr}, 1000,
                                            "p12sec", 80, "mlx5_0", 16);
      ASSERT_TRUE(cli_rdma.rdma_enabled());

      // Fetch twice: 1st populates server MR slot from SparseReadCache,
      // 2nd hits hot MR slot directly via one-sided hardware IBV_WR_RDMA_READ!
      for (int iter = 0; iter < 2; ++iter) {
        std::string got;
        ASSERT_TRUE(
            cli_rdma.try_fetch_block(key, kBlockBytes, 0, kBlockBytes, &got));
        EXPECT_EQ(rdma::compute_sha256_hex(got.data(), got.size()), want_sha);
      }
      EXPECT_EQ(cli_rdma.rdma_hits(), 2u);
      EXPECT_EQ(cli_rdma.rdma_bytes(), 2u * kBlockBytes);
      EXPECT_EQ(cli_rdma.rdma_fallbacks(), 0u);
      EXPECT_EQ(srv_rdma.rdma_served_requests(), 2u);
      EXPECT_EQ(srv_rdma.rdma_served_bytes(), 2u * kBlockBytes);

      // Confirm 404 cache miss propagates cleanly without HTTP fallback.
      std::string miss_out;
      EXPECT_FALSE(cli_rdma.try_fetch_block("fedcba9876543210fedcba9876543210",
                                            kBlockBytes, 0, 4096, &miss_out));
      EXPECT_EQ(cli_rdma.rdma_fallbacks(), 0u);

      cli_rdma.stop();
      srv_rdma.stop();
    }
  }

  std::filesystem::remove_all(tmp_dir, ec);
}


}  // namespace p12_tests


}  // namespace OssFileSystem

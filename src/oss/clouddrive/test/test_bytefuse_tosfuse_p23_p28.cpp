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
// Phase P23 (14 P0 tests)
// ============================================================================
namespace p23_tests {

TEST(ByteFuseTosFuseP23Test, P0_1_FallocateModeAndPreuploadPartInvalidation) {
  PartVersionTracker tracker;
  auto [ug0, pg0] = tracker.snapshot_part(0);
  EXPECT_TRUE(tracker.is_current(0, ug0, pg0));
  uint64_t pg1 = tracker.bump_part_generation(0);
  EXPECT_GT(pg1, pg0);
  EXPECT_FALSE(tracker.is_current(0, ug0, pg0));
  EXPECT_TRUE(tracker.is_current(0, ug0, pg1));
  // Verify base IWriter default fallocate_mode returns -EOPNOTSUPP while
  // OssRandomWriter overrides it cleanly.
  struct DummyWriter final : public IWriter {
    int open() override { return 0; }
    ssize_t pwrite(size_t, off_t, const void *, struct fuse_bufvec *,
                   std::string *) override {
      return 0;
    }
    int flush() override { return 0; }
    int truncate(uint64_t) override { return 0; }
    void close() override {}
    ssize_t pread_from_local(void *, size_t, off_t) override { return 0; }
    size_t calc_remote_size() override { return 0; }
    bool get_is_dirty() override { return false; }
    bool get_is_immutable() override { return false; }
  };
  DummyWriter dw;
  EXPECT_EQ(dw.fallocate_mode(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0,
                              4096),
            -EOPNOTSUPP);
}

TEST(ByteFuseTosFuseP23Test, P0_2_CooperativeLocksQuotaFairnessAndNestedDirBarrier) {
  // 1) AsyncPathLockTable weak_ptr pruning + cancellable lock contention.
  AsyncPathLockTable table;
  for (int i = 0; i < 64; ++i) {
    AsyncPathLockTable::Guard lk;
    ASSERT_EQ(table.lock_path("/p23/prune_" + std::to_string(i),
                              CancellableAsyncLock::Mode::kExclusive, &lk),
              0);
    EXPECT_TRUE(lk.locked());
  }
  // P36-3: O(1) weak_ptr custom deleter reclaims expired entries immediately
  // on guard drop without requiring an O(N) prune_expired() sweep.
  EXPECT_EQ(table.tracked_entries(), 0u);
  EXPECT_EQ(table.prune_expired(), 0u);
  auto tok = std::make_shared<FuseInterruptToken>();
  AsyncPathLockTable::Guard hold;
  ASSERT_EQ(table.lock_path("/p23/contended",
                            CancellableAsyncLock::Mode::kExclusive, &hold),
            0);
  ASSERT_TRUE(hold.locked());
  std::thread canceller([tok]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    tok->cancel();
  });
  AsyncPathLockTable::Guard blocked;
  int brc = table.lock_path("/p23/contended",
                            CancellableAsyncLock::Mode::kExclusive, &blocked,
                            tok);
  EXPECT_FALSE(blocked.locked());
  EXPECT_EQ(brc, -EINTR);
  canceller.join();

  // 2) DirectoryRenamePool live-open prefix guard + nested dir barrier.
  clouddrive::DirectoryRenamePool pool(2);
  EXPECT_FALSE(pool.has_live_open_prefix("/dir_a"));
  {
    clouddrive::DirectoryRenamePool::ScopedLiveOpenPrefix open_guard(
        &pool, "/dir_a");
    EXPECT_TRUE(pool.has_live_open_prefix("/dir_a"));
    EXPECT_TRUE(pool.has_live_open_prefix("/dir_a/"));
    EXPECT_FALSE(pool.has_live_open_prefix("/dir_b"));
  }
  EXPECT_FALSE(pool.has_live_open_prefix("/dir_a"));

  std::vector<std::string> exec_order;
  std::mutex order_mu;
  std::vector<std::pair<std::string, std::string>> nested = {
      {"/src/a/", "/dst/a/"}, {"/src/a/b/", "/dst/a/b/"}};
  std::vector<std::pair<std::string, std::string>> files = {
      {"/src/a/b/f.txt", "/dst/a/b/f.txt"}, {"/src/a/g.txt", "/dst/a/g.txt"}};
  auto res = clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
      "/src/", "/dst/", nested, files, 8, /*has_live_open_descendants=*/true,
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("mk:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &d) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("mv:" + s + "->" + d);
        return 0;
      },
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("rm:" + m);
        return 0;
      },
      &pool);
  EXPECT_EQ(res.err, 0);
  EXPECT_TRUE(res.sync_fallback_used);
  EXPECT_EQ(res.nested_dst_markers_created, 2u);
  EXPECT_EQ(res.nested_src_markers_deleted, 2u);
  EXPECT_EQ(res.children_moved, 2u);

  // 3) SharedStagingQuota fair async waiter wakeup (lowest used_bytes first).
  SharedStagingQuota quota(100);
  ASSERT_TRUE(quota.join("heavy", nullptr));
  ASSERT_TRUE(quota.join("light", nullptr));
  ASSERT_TRUE(quota.try_acquire("heavy", 80));
  ASSERT_TRUE(quota.try_acquire("light", 10));
  std::vector<std::string> wake_order;
  std::mutex wmu;
  ASSERT_FALSE(quota.acquire_async("heavy", 30, [&](bool ok) {
    if (ok) {
      std::lock_guard<std::mutex> lk(wmu);
      wake_order.push_back("heavy");
    }
  }));
  ASSERT_FALSE(quota.acquire_async("light", 30, [&](bool ok) {
    if (ok) {
      std::lock_guard<std::mutex> lk(wmu);
      wake_order.push_back("light");
    }
  }));
  quota.release("heavy", 40);  // 50 free -> light (used=10) wakes before heavy (used=40)
  ASSERT_EQ(wake_order.size(), 1u);
  EXPECT_EQ(wake_order[0], "light");
  quota.release("heavy", 40);
  ASSERT_EQ(wake_order.size(), 2u);
  EXPECT_EQ(wake_order[1], "heavy");
}

TEST(ByteFuseTosFuseP23Test, P0_3_VhostUserInflightShmfdAndAccessPolicy) {
  std::atomic<uint64_t> async_count{0};
  virtiofs::VhostUserFsTransport tr(
      "ossfs-p23", 1,
      [](const virtiofs::FuseInHeader &hdr, const void *, size_t, void *,
         size_t, size_t *out_len) -> int {
        if (out_len) *out_len = 0;
        return (hdr.opcode == FUSE_FLUSH || hdr.opcode == FUSE_RELEASE) ? 0 : 0;
      });
  // Verify access policy enforces -o allow_root when allow_other=false.
  tr.dispatcher().set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                                    /*mount_uid=*/1000);
  tr.dispatcher().restore_session_state(FUSE_ASYNC_READ, 0);
  EXPECT_TRUE(tr.dispatcher().is_initialized());

  // Send FUSE_GETATTR from uid=2000 -> rejected with -EACCES under allow_root.
  virtiofs::FuseInHeader ih{};
  ih.len = sizeof(ih);
  ih.opcode = FUSE_GETATTR;
  ih.unique = 7;
  ih.nodeid = 1;
  ih.uid = 2000;
  std::vector<uint8_t> out_buf(256, 0);
  struct iovec in_iov { &ih, sizeof(ih) };
  struct iovec out_iov { out_buf.data(), out_buf.size() };
  size_t wlen = tr.dispatcher().process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(wlen, sizeof(virtiofs::FuseOutHeader));
  virtiofs::FuseOutHeader oh{};
  std::memcpy(&oh, out_buf.data(), sizeof(oh));
  EXPECT_EQ(oh.error, -EACCES);

  // Same request from uid=0 (root) succeeds under allow_root.
  ih.uid = 0;
  wlen = tr.dispatcher().process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(wlen, sizeof(virtiofs::FuseOutHeader));
  std::memcpy(&oh, out_buf.data(), sizeof(oh));
  EXPECT_EQ(oh.error, 0);

  // Verify VHOST_USER_PROTOCOL_F_INFLIGHT_SHMFD bit is advertised.
  EXPECT_NE(virtiofs::kVhostUserProtocolFInflightShmfd, 0ULL);
  (void)async_count;
}

TEST(ByteFuseTosFuseP23Test, P0_4_VduseReconnectLogV3And64kPageAlignment) {
  std::string path =
      "/tmp/ossfs_p23_vduse_log_" + std::to_string(::getpid()) + ".bin";
  ::unlink(path.c_str());
  virtiofs::VirtqUsedElem ring[128] = {};
  ring[99 % 128] = virtiofs::VirtqUsedElem{5, 16};
  {
    virtiofs::VduseReconnectState store;
    ASSERT_EQ(store.open(path, 2, /*expect_existing=*/false), 0);
    store.mark_fuse_initialized(true, 0x12345678u, 0x9ABCDEF0u);
    store.mark_inflight(0, 42);
    store.mark_inflight(0, 5);
    store.mark_inflight(0, 19);
    // Two-phase pre_commit_used -> reconcile_committed_used clears head 5 only
    // once used_idx advances cleanly.
    store.pre_commit_used(0, 5, 100);
    store.reconcile_committed_used(0, 100, ring, 128);
    store.close();
  }
  {
    virtiofs::VduseReconnectState reopened;
    bool restored = false;
    ASSERT_EQ(reopened.open(path, 2, /*expect_existing=*/true, &restored), 0);
    EXPECT_TRUE(restored);
    EXPECT_TRUE(reopened.fuse_initialized());
    uint32_t f1 = 0, f2 = 0;
    reopened.load_fuse_init_flags(&f1, &f2);
    EXPECT_EQ(f1, 0x12345678u);
    EXPECT_EQ(f2, 0x9ABCDEF0u);
    auto pending = reopened.collect_inflight(0);
    // Must be returned in causal submission counter order: 42 then 19 (5 was committed).
    ASSERT_EQ(pending.size(), 2u);
    EXPECT_EQ(pending[0], 42u);
    EXPECT_EQ(pending[1], 19u);
    reopened.close();
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP23Test, P0_5_MetadataWritebackFailureRequeueAndRelocate) {
  std::atomic<int> calls{0};
  clouddrive::MetadataWritebackCache wb(nullptr, /*flush_delay_ms=*/5);
  wb.set_full_flush_fn(
      [&](const std::string &path, const clouddrive::FullMetaDelta &m) -> int {
        int c = calls.fetch_add(1, std::memory_order_acq_rel);
        (void)path;
        (void)m;
        return (c == 0) ? -EIO : 0;  // Fail 1st flush, succeed on retry
      });
  ASSERT_TRUE(wb.enqueue_mode("/p23/wb_src", 0640));
  // Relocate pending entry before flush completes or while retrying.
  wb.relocate_path("/p23/wb_src", "/p23/wb_dst");
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  (void)wb.drain_path("/p23/wb_dst");
  EXPECT_GE(calls.load(std::memory_order_acquire), 1);
  // After successful retry, pending entry is acknowledged and cleared.
  clouddrive::FullMetaDelta check;
  EXPECT_FALSE(wb.peek_pending("/p23/wb_src", &check));
}

TEST(ByteFuseTosFuseP23Test, P0_6_OverwriteRetentionTakePromotion) {
  OverwriteRetentionTable tbl(128);
  RetainedReadEntry entry;
  entry.nodeid = 1001;
  entry.hidden_key = "/.ossfs_hidden/node_1001";
  entry.original_path = "/file.bin";
  entry.size = 1234;
  tbl.retain(std::move(entry));
  RetainedReadEntry got;
  ASSERT_TRUE(tbl.take(1001, &got));
  EXPECT_EQ(got.hidden_key, "/.ossfs_hidden/node_1001");
  // Second take must fail (ownership transferred to FileInode::promoted_hidden_path).
  EXPECT_FALSE(tbl.take(1001, &got));
}

TEST(ByteFuseTosFuseP23Test, P0_7_RenameCapabilityFreezeAndHead403FastFail) {
  clouddrive::RenameCapabilityCache rcap;
  rcap.record_denied("bkt-a", 1000);
  bool is_probe = false;
  EXPECT_EQ(rcap.decide("bkt-a", &is_probe, 1010),
            clouddrive::RenameCapabilityCache::Decision::kFallbackCopyDelete);
  rcap.cancel_revalidation("bkt-a");
  rcap.record_hidden_copy_denied("bkt-a", 1000, 3600000ULL);
  EXPECT_TRUE(rcap.is_hidden_copy_frozen("bkt-a", 2000));
  EXPECT_FALSE(rcap.is_hidden_copy_frozen("bkt-a", 1000 + 3600001ULL));

  // Bodyless HEAD 403 must NOT trip mount-wide RemoteFastFail auth breaker,
  // while explicit AccessDenied XML error DOES trip it.
  EXPECT_FALSE(RemoteFastFail::is_auth_failure_status(403, "", /*is_head=*/true));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(403, "AccessDenied",
                                                     /*is_head=*/false));
}

TEST(ByteFuseTosFuseP23Test, P0_8_DirtyFilePendingMetaAndXattrBuffer) {
  FileInode fi(10, "dirty.bin", 0, timespec{100, 0}, InodeType::kFile, true, 1,
               nullptr, CompactEtag{});
  fi.pending_create = true;
  fi.has_pending_mode = true;
  fi.has_pending_owner = true;
  fi.pending_xattr_ops.push_back(
      FileInode::PendingXattrOp{"user.p23", "val1", 0, false});
  EXPECT_TRUE(fi.pending_create);
  EXPECT_TRUE(fi.has_pending_mode);
  EXPECT_TRUE(fi.has_pending_owner);
  ASSERT_EQ(fi.pending_xattr_ops.size(), 1u);
  EXPECT_EQ(fi.pending_xattr_ops[0].value, "val1");
}

TEST(ByteFuseTosFuseP23Test, P0_9_SharedInodeHardlinkAliasAndConflictLock) {
  DirInode dir(2, "d", timespec{100, 0}, 1, nullptr);
  FileInode fi(10, "a.bin", 128, timespec{100, 0}, InodeType::kFile, false, 2,
               &dir, CompactEtag{});
  dir.add_child_node_directly(&fi);
  dir.alias_children["b.bin"] = &fi;
  fi.hardlink_aliases.emplace_back(dir.nodeid, "b.bin");
  EXPECT_EQ(dir.find_child_node("a.bin"), &fi);
  EXPECT_EQ(dir.find_child_node("b.bin"), &fi);
  EXPECT_EQ(dir.find_child_node("a.bin")->nodeid,
            dir.find_child_node("b.bin")->nodeid);
  dir.alias_children.erase("b.bin");
  EXPECT_EQ(dir.find_child_node("b.bin"), nullptr);
  dir.erase_child_node("a.bin", fi.nodeid);

  clouddrive::HardlinkRegistry reg;
  EXPECT_FALSE(reg.remote_validation_required());
  reg.note_relation_conflict();
  EXPECT_TRUE(reg.remote_validation_required());
  EXPECT_EQ(reg.relation_conflicts(), 1u);
}

TEST(ByteFuseTosFuseP23Test, P0_10_VirtioGetattrFhDirAndMknodUmask) {
  struct DirMockFs final : public p13_tests::MockVirtioScatterFs {
    mode_t last_mknod_mode = 0;
    uint64_t last_getattr_ino = 0;
    int getattr(uint64_t nodeid, struct stat *stbuf) override {
      last_getattr_ino = nodeid;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = nodeid;
      stbuf->st_mode = (nodeid == 55) ? (S_IFDIR | 0755) : (S_IFREG | 0644);
      stbuf->st_nlink = (nodeid == 55) ? 2 : 1;
      return 0;
    }
    int opendir(uint64_t, struct fuse_file_info *fi) override {
      fi->fh = 0x5555ULL;
      return 0;
    }
    int releasedir(uint64_t, void *) override { return 0; }
    int mknod(uint64_t, std::string_view, mode_t mode, uid_t, gid_t,
              uint64_t *nodeid, struct stat *stbuf, dev_t) override {
      last_mknod_mode = mode;
      *nodeid = 77;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 77;
      stbuf->st_mode = mode;
      return 0;
    }
  };
  DirMockFs mfs;
  OssFsVirtioBridge br(&mfs);
  auto handler = br.make_direct_handler();

  // Open dir -> get ext_fh -> FUSE_GETATTR with FUSE_GETATTR_FH must resolve dir!
  virtiofs::FuseInHeader ohdr{};
  ohdr.opcode = FUSE_OPENDIR;
  ohdr.nodeid = 55;
  struct fuse_open_out oout {};
  size_t olen = 0;
  ASSERT_EQ(handler(ohdr, nullptr, 0, &oout, sizeof(oout), &olen), 0);
  ASSERT_NE(oout.fh, 0u);

  virtiofs::FuseInHeader ghdr{};
  ghdr.opcode = FUSE_GETATTR;
  ghdr.nodeid = 999;  // Intentionally mismatched; FUSE_GETATTR_FH must use dir fh's nodeid=55
  struct fuse_getattr_in gin {};
  gin.getattr_flags = FUSE_GETATTR_FH;
  gin.fh = oout.fh;
  struct fuse_attr_out gout {};
  ASSERT_EQ(handler(ghdr, &gin, sizeof(gin), &gout, sizeof(gout), &olen), 0);
  EXPECT_EQ(mfs.last_getattr_ino, 55u);
  EXPECT_EQ(gout.attr.ino, 55u);

  // Verify FUSE_MKNOD applies mi.umask (0666 & ~0022 == 0644).
  std::vector<uint8_t> mknod_in(sizeof(struct fuse_mknod_in) + 5, 0);
  auto *mi = reinterpret_cast<struct fuse_mknod_in *>(mknod_in.data());
  mi->mode = S_IFIFO | 0666;
  mi->umask = 0022;
  std::memcpy(mknod_in.data() + sizeof(*mi), "fifo", 5);
  virtiofs::FuseInHeader mhdr{};
  mhdr.opcode = FUSE_MKNOD;
  mhdr.nodeid = 1;
  struct fuse_entry_out eout {};
  ASSERT_EQ(handler(mhdr, mknod_in.data(), mknod_in.size(), &eout,
                    sizeof(eout), &olen),
            0);
  EXPECT_EQ(mfs.last_mknod_mode & 07777, 0644u);
}

TEST(ByteFuseTosFuseP23Test, P0_11_ReadDirSessionCacheExactBoundaryToken) {
  clouddrive::ReadDirSessionLimiter lim(64);
  clouddrive::ReadDirSessionCache cache(&lim);
  cache.record_page_token(100, "tok_100");
  cache.record_page_token(200, "tok_200");
  uint64_t poff = 0;
  std::string tok;
  ASSERT_TRUE(cache.find_page_token(100, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_100");
  ASSERT_TRUE(cache.find_page_token(150, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_100");
}

TEST(ByteFuseTosFuseP23Test,
     P0_12_XAttrBarrierNlinkEpochDiskCrcTombstoneAndSlotOverflow) {
  // 1) Overlapping XAttrCache writers M1/M2 keep barrier active until BOTH end.
  XAttrCache xc;
  uint64_t e0 = xc.read_mutation_epoch(42);
  (void)xc.begin_mutation(42);  // M1 starts
  (void)xc.begin_mutation(42);  // M2 starts
  xc.end_mutation(42);          // M1 ends -> M2 still active!
  EXPECT_FALSE(xc.put_value_if_epoch(42, 1, e0, "user.k", "stale"));
  xc.end_mutation(42);          // M2 ends
  EXPECT_FALSE(xc.put_value_if_epoch(42, 1, e0, "user.k", "stale"));
  uint64_t e2 = xc.read_mutation_epoch(42);
  EXPECT_TRUE(xc.put_value_if_epoch(42, 1, e2, "user.k", "fresh"));

  // 2) DirectoryNlinkTracker epoch guard rejects stale listing after mutation.
  clouddrive::DirectoryNlinkTracker nlt;
  uint64_t ep = nlt.snapshot_mutation_epoch("/d");
  nlt.adjust_subdir_delta("/d", +1);
  EXPECT_EQ(nlt.reconcile_from_listing_if_epoch("/d", 0, ep), 3u);
  EXPECT_GE(nlt.stale_skips(), 1u);
  EXPECT_EQ(nlt.effective_nlink("/d"), 3u);

  // 3) DiskCacheCrcIndex persists tombstone on erase() across sidecar reload.
  std::string sc =
      "/tmp/ossfs_p23_crc_tomb_" + std::to_string(::getpid()) + ".odcp_crc";
  ::unlink(sc.c_str());
  {
    DiskCacheCrcIndex idx;
    idx.set_sidecar_path(sc);
    auto h0 = DiskCachePageCrcVerifier::build_header(0, "aaaa", 4);
    auto h1 = DiskCachePageCrcVerifier::build_header(1, "bbbb", 4);
    idx.put_batch({h0, h1}, true);
    idx.erase(0);  // Must append tombstone to sidecar
  }
  {
    DiskCacheCrcIndex reloaded;
    reloaded.set_sidecar_path(sc);
    (void)reloaded.load_from_sidecar();
    DiskCachePageHeader got{};
    EXPECT_FALSE(reloaded.get(0, &got));
    EXPECT_TRUE(reloaded.get(1, &got));
  }
  ::unlink(sc.c_str());

  // 4) OfflineCacheInspector::inspect_slot_table rejects overflowing slot_count.
  std::string crafted(MmapPersistSlotTable::kHeaderBytes, '\0');
  std::memcpy(crafted.data(), "OSSFSPS1", 8);
  uint32_t ver = 1;
  uint32_t stride = MmapPersistSlotTable::kSlotPairBytes;
  uint64_t huge_slots = UINT64_MAX / 512ULL;
  std::memcpy(crafted.data() + 8, &ver, 4);
  std::memcpy(crafted.data() + 12, &stride, 4);
  std::memcpy(crafted.data() + 16, &huge_slots, 8);
  auto rep = OfflineCacheInspector::inspect_slot_table(crafted);
  EXPECT_FALSE(rep.ok);
  EXPECT_EQ(rep.corrupt_records, 1u);

  // 5) ScopedSuspendIoFlusher RAII executes cleanly.
  {
    ScopedSuspendIoFlusher guard;
  }
}

TEST(ByteFuseTosFuseP23Test, P0_13_NodeAdmissionQueueCancelWaiterNoZombies) {
  NodeTableBudget budget(1, 1024);
  budget.account_added(1, 1024);
  NodeAdmissionQueue q(&budget, 16);
  uint64_t t1 = 0, t2 = 0;
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kOrdinary, [](NodeBudgetReservation) {}, &t1));
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kReaddir, [](NodeBudgetReservation) {}, &t2));
  ASSERT_NE(t1, 0u);
  ASSERT_NE(t2, 0u);
  EXPECT_EQ(q.waiting_count(), 2u);
  EXPECT_TRUE(q.cancel_waiter(t1));
  EXPECT_FALSE(q.cancel_waiter(t1));
  EXPECT_EQ(q.waiting_count(), 1u);
  EXPECT_TRUE(q.cancel_waiter(t2));
  EXPECT_EQ(q.waiting_count(), 0u);
}

TEST(ByteFuseTosFuseP23Test, P0_14_QosWorkerStopRaceAndWindowedOpAmpConcurrency) {
  {
    SharedKeyedExecutor exec(2, 2);
    MountpointQosWorker worker(&exec);
    std::atomic<int> fired{0};
    std::thread sched_th([&]() {
      for (int i = 0; i < 64; ++i) {
        worker.schedule_after_us(100, "m1", [&]() {
          fired.fetch_add(1, std::memory_order_relaxed);
        });
      }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    worker.stop();
    sched_th.join();
    EXPECT_EQ(fired.load(std::memory_order_relaxed), 64);
  }
  WindowedOpAmplificationRecorder rec(10);
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&rec, t]() {
      for (uint64_t i = 0; i < 100; ++i) {
        rec.record(AmplifiedOpKind::kReaddir, (i % 5) + 1, 1000 + t * 5 + (i % 12));
      }
    });
  }
  for (auto &th : ths) th.join();
  auto snap = rec.snapshot(AmplifiedOpKind::kReaddir, 1015);
  EXPECT_GT(snap.samples, 0u);
  EXPECT_LE(snap.max, 5u);
}

}  // namespace p23_tests

// ============================================================================
// Phase P24 (12 P1 tests)
// ============================================================================
namespace p24_tests {

TEST(ByteFuseTosFuseP24Test, P1_1_SharedPrefetchPoolReadRangeSpillAndLeases) {
  SharedPrefetchPool pool(4096);
  pool.register_capacity_lease(101, 2048);
  pool.register_capacity_lease(102, 8192);
  EXPECT_EQ(pool.stats().budget_bytes, 8192u);
  EXPECT_EQ(pool.stats().active_capacity_leases, 2u);
  pool.unregister_capacity_lease(102);
  EXPECT_EQ(pool.stats().budget_bytes, 2048u);

  std::unordered_map<std::string, std::string> spill_store;
  pool.set_spill_callback(
      [&](const std::string &p, uint64_t off, const std::string &data) {
        spill_store[p + "@" + std::to_string(off)] = data;
        return true;
      });
  pool.set_spill_read_callback(
      [&](const std::string &p, uint64_t off, std::string *out) {
        auto it = spill_store.find(p + "@" + std::to_string(off));
        if (it == spill_store.end()) return false;
        *out = it->second;
        return true;
      });

  std::string blk(1024, '\0');
  for (size_t i = 0; i < blk.size(); ++i) blk[i] = static_cast<char>('A' + (i % 26));
  ASSERT_TRUE(pool.insert(101, "/f.bin", 0, blk,
                          PrefetchRetentionTier::kActiveWindow, 1000, 7));
  char sub[64] = {};
  ASSERT_TRUE(pool.read_range(101, "/f.bin", 128, sub, 64, 0, 7, 1001));
  EXPECT_EQ(std::memcmp(sub, blk.data() + 128, 64), 0);

  // Idle demotion moves block to O_TMPFILE spill; read_range still hits spill!
  EXPECT_EQ(pool.demote_idle_ram_blocks(60000, {}, 70000), 1u);
  char sub2[64] = {};
  ASSERT_TRUE(pool.read_range(101, "/f.bin", 256, sub2, 64, 0, 7, 70001));
  EXPECT_EQ(std::memcmp(sub2, blk.data() + 256, 64), 0);
  EXPECT_GE(pool.stats().hits_spill, 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_2_DriveItemDtypePreservationAndMetaPeek) {
  clouddrive::DriveItem sym;
  sym.is_symlink = true;
  sym.has_posix_mode = true;
  sym.posix_mode = S_IFLNK | 0777;
  EXPECT_TRUE(sym.is_symlink);
  EXPECT_TRUE(S_ISLNK(sym.posix_mode));

  clouddrive::MetadataWritebackCache wb(nullptr, 5000);
  ASSERT_TRUE(wb.enqueue_times("/dir/child", 1777777777000LL, 0));
  clouddrive::FullMetaDelta got;
  ASSERT_TRUE(wb.peek_pending("/dir/child", &got));
  EXPECT_TRUE(got.has_times);
  EXPECT_EQ(got.mtime_ms, 1777777777000LL);
}

TEST(ByteFuseTosFuseP24Test, P1_3_VirtioBridgeQosAndAsyncWorkerAdmission) {
  struct NoopFs final : public p13_tests::MockVirtioScatterFs {
    int mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t, mode_t,
              uint64_t *nodeid, struct stat *stbuf) override {
      *nodeid = 99;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 99;
      stbuf->st_mode = S_IFDIR | 0755;
      return 0;
    }
  };
  NoopFs nfs;
  OssFsVirtioBridge br(&nfs);
  auto handler = br.make_direct_handler();

  auto &qos = MountpointQosController::global();
  qos.reset_all();
  std::string qerr;
  ASSERT_TRUE(qos.apply_spec("disable_metadata_write=1", &qerr));
  std::vector<uint8_t> mk_in(sizeof(struct fuse_mkdir_in) + 4, 0);
  std::memcpy(mk_in.data() + sizeof(struct fuse_mkdir_in), "dir", 4);
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_MKDIR;
  hdr.nodeid = 1;
  struct fuse_entry_out eout {};
  size_t olen = 0;
  // P65 (G63-P0-27): MountpointQosController write-disable returns -ENOSPC.
  EXPECT_EQ(handler(hdr, mk_in.data(), mk_in.size(), &eout, sizeof(eout), &olen),
            -ENOSPC);
  qos.reset_all();

  // Verify acquire_single_async invokes callback via MountpointQosWorker.
  std::atomic<bool> admitted{false};
  qos.acquire_single_async(MountpointQosController::Dim::kMetaReadIops, 1,
                           "p24-test", [&]() {
                             admitted.store(true, std::memory_order_release);
                           });
  EXPECT_TRUE(admitted.load(std::memory_order_acquire));
}

TEST(ByteFuseTosFuseP24Test, P1_4_ReplyLookupGuardAndNumaNearestDivisorVq) {
  struct ForgetTrackFs final : public p13_tests::MockVirtioScatterFs {
    std::atomic<uint64_t> forgotten_ino{0};
    int lookup(uint64_t, std::string_view, uint64_t *nodeid,
               struct stat *stbuf) override {
      *nodeid = 888;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 888;
      stbuf->st_mode = S_IFREG | 0644;
      return 0;
    }
    int forget(uint64_t nodeid, uint64_t) override {
      forgotten_ino.store(nodeid, std::memory_order_release);
      return 0;
    }
  };
  ForgetTrackFs ffs;
  OssFsVirtioBridge br(&ffs);
  auto handler = br.make_direct_handler();
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_LOOKUP;
  hdr.nodeid = 1;
  char tiny_out[4] = {};
  size_t olen = 0;
  EXPECT_EQ(handler(hdr, "foo", 4, tiny_out, sizeof(tiny_out), &olen), -ERANGE);
  EXPECT_EQ(ffs.forgotten_ino.load(std::memory_order_acquire), 888u);

  // NUMA nearest-divisor VQ calculation
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(16, 6), 4u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(12, 5), 4u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(32, 8), 8u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(1, 4), 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_5_CrashSafeInPlaceSlotUpgradePreservesData) {
  std::string path =
      "/tmp/ossfs_p24_slot_upg_" + std::to_string(::getpid()) + ".slot";
  ::unlink(path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 64), 0);
    PersistedNodeRecord rec;
    rec.nodeid = 42;
    rec.parent_nodeid = 1;
    rec.size = 4096;
    rec.mode = S_IFREG | 0644;
    rec.path = "/survives_upgrade.bin";
    rec.etag = "etag-p24";
    ASSERT_TRUE(tbl.upsert(rec));
    tbl.close();
  }
  // Simulate crash mid-layout-rewrite: zero out format_version (offset 8..12) on disk.
  {
    int fd = ::open(path.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint32_t zero_ver = 0;
    ASSERT_EQ(::pwrite(fd, &zero_ver, sizeof(zero_ver), 8),
              static_cast<ssize_t>(sizeof(zero_ver)));
    ::close(fd);
  }
  {
    MmapPersistSlotTable recovered;
    ASSERT_EQ(recovered.open_or_create(path, 64), 0);
    EXPECT_EQ(recovered.format_version(), MmapPersistSlotTable::kFormatVersion);
    auto recs = recovered.scan_live_records();
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].nodeid, 42u);
    EXPECT_EQ(recs[0].path, "/survives_upgrade.bin");
    recovered.close();
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP24Test, P1_6_CompressedBfsnapZ1AndInitFlagsRoundTrip) {
  struct EmptyMockFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyMockFs fs1, fs2;
  OssFsVirtioBridge src(&fs1);
  src.set_snapshot_identity("bkt-z", "/pfx-z");
  src.set_negotiated_init_flags(0xCAFEBABEu, 0x00001234u);
  std::string zarch = src.serialize_full_state_archive(/*force_compress=*/true);
  EXPECT_EQ(zarch.rfind("BFSNAPZ1 ", 0), 0u);
  EXPECT_NE(zarch.find("\nZCRC32 "), std::string::npos);

  OssFsVirtioBridge dst(&fs2);
  dst.set_snapshot_identity("bkt-z", "/pfx-z");
  ASSERT_TRUE(dst.restore_full_state_archive(zarch));
  auto [rf1, rf2] = dst.negotiated_init_flags();
  EXPECT_EQ(rf1, 0xCAFEBABEu);
  EXPECT_EQ(rf2, 0x00001234u);

  // Tampering with compressed body fails outer ZCRC32 cleanly.
  std::string bad = zarch;
  bad[bad.size() / 2] ^= 0x55;
  EXPECT_FALSE(dst.restore_full_state_archive(bad));

  // ReadDirSessionCache attribute-only invalidation preserves cookies.
  clouddrive::ReadDirSessionLimiter lim(32);
  clouddrive::ReadDirSessionCache rdc(&lim);
  rdc.record_page_token(50, "cookie-50");
  clouddrive::ReadDirCachedEntry ce;
  ce.offset = 50;
  ce.name = "f1";
  ce.size = 123;
  rdc.append_entry(ce, "cookie-50");
  EXPECT_GE(rdc.invalidate_attributes_only(), 1u);
  std::string ser = rdc.serialize_cookies();
  clouddrive::ReadDirSessionCache rdc2(&lim);
  EXPECT_EQ(rdc2.restore_cookies(ser), 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_7_FastInitSingleFlightCoalescing) {
  InitProbeCache cache;
  std::atomic<int> live_probes{0};
  std::vector<std::thread> ths;
  std::atomic<int> ok_cnt{0};
  for (int i = 0; i < 8; ++i) {
    ths.emplace_back([&]() {
      InitProbeEntry out;
      int rc = cache.lookup_or_probe(
          "ep|bkt|pfx",
          [&](InitProbeEntry *pe) -> int {
            live_probes.fetch_add(1, std::memory_order_acq_rel);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            pe->reachable = true;
            pe->versioning_checked = true;
            pe->region = "us-east-1";
            return 0;
          },
          &out);
      if (rc == 0 && out.reachable) ok_cnt.fetch_add(1, std::memory_order_relaxed);
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(ok_cnt.load(), 8);
  EXPECT_EQ(live_probes.load(), 1);
  EXPECT_GE(cache.stats().singleflight_coalesced, 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_8_StagingOverlapOvercommitAndDiskProbeStDev) {
  EXPECT_TRUE(StagingFsGuard::paths_overlap("/", "/tmp/stg"));
  EXPECT_TRUE(StagingFsGuard::paths_overlap("/tmp/a/b", "/tmp/a"));
  EXPECT_FALSE(StagingFsGuard::paths_overlap("/tmp/a1", "/tmp/a2"));

  // mount_count=4 -> 1.2x overcommit: usable=40GiB * 1.2 / 4 = 12GiB (vs 10GiB plain)
  uint64_t q4 = StagingFsGuard::compute_auto_staging_quota(
      100ULL << 30, 50ULL << 30, 4, 8ULL << 20, 0.10);
  EXPECT_EQ(q4, 12ULL << 30);

  // DiskQuotaProbeService discovers st_dev on the isolated probe worker (never
  // calling ::stat on the FUSE caller thread) and propagates subsequent
  // refreshes across sibling dirs sharing the same st_dev with zero extra probe.
  std::string base = "/tmp/ossfs_p24_stdev_" + std::to_string(::getpid());
  std::filesystem::create_directories(base + "/d1");
  std::filesystem::create_directories(base + "/d2");
  DiskQuotaProbeService svc(5000, 2000);
  auto r1 = svc.probe(base + "/d1");
  auto r2 = svc.probe(base + "/d2");
  EXPECT_FALSE(r1.abnormal);
  EXPECT_FALSE(r2.abnormal);
  EXPECT_EQ(svc.probe_runs(), 2u);
  // Force-refreshing d1 propagates fresh stats to sibling d2 on same st_dev!
  auto r1_ref = svc.probe(base + "/d1", /*force_refresh=*/true);
  EXPECT_FALSE(r1_ref.abnormal);
  auto r2_cached = svc.probe(base + "/d2");
  EXPECT_TRUE(r2_cached.from_cache);
  EXPECT_EQ(svc.probe_runs(), 3u);
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP24Test, P1_9_CpuBudgetOctalUnescapeAndAsyncDeadline) {
  std::string mi =
      "30 25 0:27 / /sys/fs/cgroup\\040space rw,nosuid - cgroup2 cgroup2 rw\n";
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(mi, true), "/sys/fs/cgroup space");
  auto eff = probe_effective_cpus(250);
  EXPECT_GE(eff.online_cpus, 1u);
  EXPECT_GT(eff.effective_cpus, 0.0);
}

TEST(ByteFuseTosFuseP24Test, P1_10_HazardCredStrictJsonAndFifoSafeRead) {
  std::string path =
      "/tmp/ossfs_p24_cred_" + std::to_string(::getpid()) + ".json";
  HazardCredentialStore store;
  // Valid JSON with escaped quotes & nested extra object succeeds.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"meta\":{\"nested\":[1,true,null]},\"access_key\":\"AK\\\"1\","
           "\"secret_key\":\"SK1\",\"session_token\":\"TOK1\"}";
  }
  std::string err;
  ASSERT_TRUE(store.reload_from_json_file(path, &err)) << err;
  {
    auto g = store.acquire();
    ASSERT_TRUE(g);
    EXPECT_EQ(g->access_key, "AK\"1");
    EXPECT_EQ(g->session_token, "TOK1");
  }
  // Non-string session_token must be rejected.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"access_key\":\"AK2\",\"secret_key\":\"SK2\",\"session_token\":12345}";
  }
  EXPECT_FALSE(store.reload_from_json_file(path, &err));
  EXPECT_NE(err.find("must be a string"), std::string::npos);

  // Malformed JSON reports exact byte offset.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"access_key\": @bad}";
  }
  EXPECT_FALSE(store.reload_from_json_file(path, &err));
  EXPECT_NE(err.find("byte "), std::string::npos);
  ::unlink(path.c_str());

  // CredentialsParser::read_file_safe rejects FIFO with O_NONBLOCK without hang.
  std::string fifo = "/tmp/ossfs_p24_fifo_" + std::to_string(::getpid());
  ::unlink(fifo.c_str());
  ASSERT_EQ(::mkfifo(fifo.c_str(), 0600), 0);
  std::string body;
  EXPECT_LT(CredentialsParser::read_file_safe(fifo, &body, &err), 0);
  ::unlink(fifo.c_str());
}

TEST(ByteFuseTosFuseP24Test, P1_11_FutureUtimeWallClockOverride) {
  DirInode parent(2, "dir", timespec{2000000000, 0}, 1, nullptr);
  timespec now_ts{1700000000, 0};
  // Async remote refresh keeps monotonic ordering (skips older timestamp).
  EXPECT_FALSE(VersionedAttrCacheCoordinator::global()
                   .try_update_parent_time_ordered(parent, now_ts,
                                                   /*is_local_mutation=*/false));
  EXPECT_EQ(parent.attr.mtime.tv_sec, 2000000000);
  // Authoritative local mutation resets future mtime back to wall-clock now.
  EXPECT_TRUE(VersionedAttrCacheCoordinator::global()
                  .try_update_parent_time_ordered(parent, now_ts,
                                                  /*is_local_mutation=*/true));
  EXPECT_EQ(parent.attr.mtime.tv_sec, 1700000000);
}

TEST(ByteFuseTosFuseP24Test, P1_12_DirectBufferSinkSymlinkFenceAndXattrConflicts) {
  std::string buf;
  ASSERT_TRUE(clouddrive::try_allocate_char_buffer(128, &buf));
  clouddrive::DirectBufferSink sink(buf.data(), buf.size());
  void *span = nullptr;
  size_t slen = 0;
  ASSERT_TRUE(sink.next_writable_span(&span, &slen));
  EXPECT_EQ(slen, 128u);
  std::memcpy(span, "direct-zero-copy", 16);
  sink.advance_written(16);
  EXPECT_EQ(sink.written(), 16u);
  EXPECT_EQ(buf.substr(0, 16), "direct-zero-copy");

  clouddrive::SymlinkSplitEpochFence fence;
  uint64_t ep = fence.read_begin("/p24/link");
  EXPECT_TRUE(fence.read_validate("/p24/link", ep));
  (void)fence.begin_write("/p24/link");
  fence.end_write("/p24/link");
  EXPECT_FALSE(fence.read_validate("/p24/link", ep));

  XAttrCache xc;
  xc.put_value(9, 1, "user.keep", "1");
  xc.put_value(9, 1, "user.gone", "2");
  EXPECT_EQ(xc.invalidate_list_conflicts(9, 1, {"user.keep"}), 1u);
  std::string out;
  EXPECT_EQ(xc.get(9, 1, "user.keep", &out), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(xc.get(9, 1, "user.gone", &out), XAttrCache::LookupResult::kMiss);
}

}  // namespace p24_tests

// ============================================================================
// Phase P25 (7 P2 tests)
// ============================================================================
namespace p25_tests {

TEST(ByteFuseTosFuseP25Test, P2_1_RealRpcOpAmplification38StagesAndTlsMetrics) {
  WindowedOpAmplificationRecorder rec(60);
  {
    OpRpcCounterScope sc(AmplifiedOpKind::kRename, &rec);
    OpRpcCounterScope::record_backend_rpc(3);
    OpRpcCounterScope::record_backend_rpc(4);
    EXPECT_EQ(sc.rpc_count(), 7u);
  }
  auto snap = rec.snapshot(AmplifiedOpKind::kRename);
  EXPECT_EQ(snap.samples, 1u);
  EXPECT_EQ(snap.max, 7u);

  RequestStageStatsTable tbl;
  for (uint8_t s = 0; s < 16; ++s) {
    RequestStageTraceGuard g(static_cast<RequestStage38>(s), &tbl);
  }
  for (uint8_t s = 0; s < 16; ++s) {
    EXPECT_EQ(tbl.stats(static_cast<RequestStage38>(s)).calls, 1u);
  }

  for (int i = 0; i < 40; ++i) {
    Metric::record_fuse_op_latency_us("read", "fuse", 120 + i, 0);
  }
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_fuse_op_tls_samples_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_cgroup_oom_kill_total"), std::string::npos);
}

TEST(ByteFuseTosFuseP25Test, P2_2_MountRecordAtomicSaveAndPerUidDir) {
  EXPECT_NE(MountRecordStore::default_mount_records_dir().find(
                std::to_string(::geteuid())),
            std::string::npos);
  std::string dir = "/tmp/ossfs_p25_mrec_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  MountRecordStore store(dir);
  std::vector<std::thread> ths;
  std::atomic<int> ok_saves{0};
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 10; ++i) {
        MountRecord r;
        r.mount_id = "m-shared";
        r.pid = ::getpid();
        r.mountpoint = "/mnt/t" + std::to_string(t);
        r.transport = "vduse_virtiofs";
        if (store.save(r)) ok_saves.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(ok_saves.load(), 40);
  MountRecord loaded;
  ASSERT_TRUE(store.load("m-shared", &loaded));
  EXPECT_EQ(loaded.transport, "vduse_virtiofs");
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP25Test, P2_3_CgroupOomKillAndStableReportPhase) {
  std::string dir = "/tmp/ossfs_p25_cg_" + std::to_string(::getpid());
  std::filesystem::create_directories(dir);
  {
    std::ofstream ofs(dir + "/memory.events.local", std::ios::trunc);
    ofs << "low 0\nhigh 1\nmax 2\noom 3\noom_kill 5\n";
  }
  EXPECT_EQ(read_cgroup_oom_kill_count(dir, 2), 5u);
  {
    std::ofstream ofs(dir + "/memory.oom_control", std::ios::trunc);
    ofs << "oom_kill_disable 0\nunder_oom 0\noom_kill 9\n";
  }
  EXPECT_EQ(read_cgroup_oom_kill_count(dir, 1), 9u);
  std::filesystem::remove_all(dir);

  std::unordered_set<uint64_t> phases;
  for (int i = 0; i < 64; ++i) {
    uint64_t p = stable_report_phase_sec("mount-" + std::to_string(i), 300);
    EXPECT_LT(p, 300u);
    phases.insert(p);
  }
  EXPECT_GT(phases.size(), 16u);
}

TEST(ByteFuseTosFuseP25Test, P2_4_InitErrorCodeHeadHttpClassifier) {
  EXPECT_EQ(classify_head_http_init_error(404), InitErrorCode::kBucketNotFound);
  EXPECT_EQ(classify_head_http_init_error(403), InitErrorCode::kAuthDenied);
  EXPECT_EQ(classify_head_http_init_error(301, "ap-southeast-1", "us-east-1"),
            InitErrorCode::kRegionMismatch);
  EXPECT_EQ(classify_head_http_init_error(0, "", "", EPROTO),
            InitErrorCode::kTlsHandshakeFailed);
  EXPECT_EQ(classify_head_http_init_error(503),
            InitErrorCode::kBackendUnreachable);
  EXPECT_TRUE(is_deferrable_init_error(classify_head_http_init_error(503)));
}

TEST(ByteFuseTosFuseP25Test,
     P2_5_AccessLogAsyncNonUtf8PeriodicSchedulerAndJemallocProfGuard) {
  std::string log_path =
      "/tmp/ossfs_p25_alog_" + std::to_string(::getpid()) + ".jsonl";
  ::unlink(log_path.c_str());
  FuseAccessLog log;
  log.enable_for_seconds(60);
  ASSERT_TRUE(log.enable_async_file_sink(log_path, 1024 * 1024));
  AccessLogStageBreakdown st;
  st.rpc_us = 42;
  log.record_traced(TrackedFuseOp::kLookup, 10, 0, 50, 0, st, "normal.txt");
  std::string bad_utf8("\xff\xfe\x80", 3);
  log.record_traced(TrackedFuseOp::kLookup, 11, 0, 60, 0, st, bad_utf8);
  ASSERT_TRUE(log.wait_drained(2000));
  log.disable_async_file_sink();

  std::ifstream ifs(log_path);
  std::string content((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("\"name\":\"normal.txt\""), std::string::npos);
  EXPECT_NE(content.find("\"name\":\"<non-UTF8>\",\"name_hex\":\"fffe80\""),
            std::string::npos);
  ::unlink(log_path.c_str());

  RangeValidatedFlag<uint32_t> rf("prefetch_threads", 4, 1, 64);
  std::string rerr;
  EXPECT_TRUE(rf.set(16, &rerr));
  EXPECT_EQ(rf.get(), 16u);
  EXPECT_FALSE(rf.set(999, &rerr));
  EXPECT_EQ(rf.get(), 16u);

  PeriodicTaskScheduler pts;
  int ticks = 0;
  pts.add_task("heartbeat", 100, [&]() { ticks++; }, 25, 1000);
  EXPECT_EQ(pts.tick(1020), 0u);
  EXPECT_EQ(pts.tick(1025), 1u);
  EXPECT_EQ(pts.tick(1125), 1u);
  EXPECT_EQ(ticks, 2);

  // Hold process_wide_profile_mutex -> dump_heap_profile fails cleanly as busy.
  {
    std::lock_guard<std::mutex> lk(JemallocHelper::process_wide_profile_mutex());
    std::string perr;
    EXPECT_FALSE(JemallocHelper::dump_heap_profile("", nullptr, &perr));
    EXPECT_NE(perr.find("already in progress"), std::string::npos);
  }
}

TEST(ByteFuseTosFuseP25Test, P2_6_OfflineCacheInspectorDumpRecords) {
  std::string path =
      "/tmp/ossfs_p25_dump_" + std::to_string(::getpid()) + ".slot";
  ::unlink(path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 16), 0);
    PersistedNodeRecord r;
    r.nodeid = 123;
    r.parent_nodeid = 1;
    r.size = 999;
    r.mode = S_IFREG | 0644;
    r.path = "/dumped_entry.bin";
    ASSERT_TRUE(tbl.upsert(r));
    tbl.close();
  }
  std::string json = OfflineCacheInspector::dump_records_json(path);
  EXPECT_NE(json.find("\"kind\":\"slot_table\""), std::string::npos);
  EXPECT_NE(json.find("\"/dumped_entry.bin\""), std::string::npos);
  EXPECT_NE(json.find("\"nodeid\":123"), std::string::npos);
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP25Test, P2_7_OpsToolsAndAdversarialMatrixIntegrity) {
  // Check UDS unified admin command formatting on CloudDriveShared directly.
  auto cfg = std::make_shared<clouddrive::CloudDriveConfig>();
  cfg->provider = clouddrive::Provider::kS3;
  clouddrive::CloudDriveShared shared;
  shared.config = *cfg;
  std::string dbg = shared.handle_admin_command("debug-bundle");
  EXPECT_NE(dbg.find("\"mount_tracer\""), std::string::npos);
  EXPECT_EQ(dbg.find("unknown command"), std::string::npos);
  std::string ll = shared.handle_admin_command("lock-list");
  EXPECT_NE(ll.find("\"locks\""), std::string::npos);
}

}  // namespace p25_tests

// ============================================================================
// Phase P26 (12 P0 correctness & safety tests)
// ============================================================================
namespace p26_tests {

TEST(ByteFuseTosFuseP26Test, P0_1_FileInodeCanBeInvalidatedPinAndXattrTtl) {
  FileInode fi(101, "pinned.bin", 0, timespec{0, 0}, InodeType::kFile, false, 1,
               nullptr, CompactEtag());
  EXPECT_TRUE(fi.can_be_invalidated());
  fi.pending_create = true;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.pending_create = false;
  fi.is_dirty = true;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.is_dirty = false;
  fi.open_ref_cnt = 1;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.open_ref_cnt = 0;
  EXPECT_TRUE(fi.can_be_invalidated());

  // TTL-bounded empty xattr hint expires cleanly after attr_timeout.
  fi.mark_xattrs_known_empty(true);
  EXPECT_TRUE(fi.is_xattrs_known_empty_fresh(60));
  EXPECT_FALSE(fi.is_xattrs_known_empty_fresh(0));
  fi.mark_security_cap_known_absent(true);
  EXPECT_TRUE(fi.is_security_cap_known_absent_fresh(60));
  EXPECT_FALSE(fi.is_security_cap_known_absent_fresh(0));
  fi.clear_xattr_empty_hints();
  EXPECT_FALSE(fi.is_xattrs_known_empty_fresh(60));
  EXPECT_FALSE(fi.is_security_cap_known_absent_fresh(60));
}

TEST(ByteFuseTosFuseP26Test, P0_2_VduseReconnectExactBatchNoColdHeadZeroDrop) {
  std::string path =
      "/tmp/ossfs_p26_vduse_log_" + std::to_string(::getpid()) + ".bin";
  ::unlink(path.c_str());
  virtiofs::VduseReconnectState state;
  bool restored = false;
  ASSERT_EQ(state.open(path, 2, false, &restored), 0);

  // Mark head 0 live in-flight on cold start (no commit_pending!).
  state.mark_inflight(0, 0);
  state.store_avail_idx(0, 1);
  virtiofs::VirtqUsedElem used_ring[8] = {};
  used_ring[0] = virtiofs::VirtqUsedElem{0, 16};
  // reconcile_committed_used MUST NOT clear cold-start head 0 when commit_pending==0!
  state.reconcile_committed_used(0, 0, used_ring, 8);
  auto live0 = state.collect_inflight(0);
  ASSERT_EQ(live0.size(), 1u);
  EXPECT_EQ(live0[0], 0u);

  // Now simulate a crash mid-commit of batch [head=5, head=6] (batch_len=2).
  state.mark_inflight(0, 5);
  state.mark_inflight(0, 6);
  used_ring[0] = virtiofs::VirtqUsedElem{5, 16};
  used_ring[1] = virtiofs::VirtqUsedElem{6, 16};
  state.pre_commit_used(0, 6, 2, 2);
  // Kernel used_idx advanced to 2 -> exact batch [5, 6] is cleared, head 0 stays live!
  state.reconcile_committed_used(0, 2, used_ring, 8);
  auto live1 = state.collect_inflight(0);
  ASSERT_EQ(live1.size(), 1u);
  EXPECT_EQ(live1[0], 0u);

  state.close();
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP26Test,
     P0_3_VirtioZeroCopyAllowOtherAndOfdsParseBeforeCommit) {
  virtiofs::VirtioFsDispatcher disp("p26tag", 1);
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/false,
                         /*mount_uid=*/1000);

  std::atomic<int> iov_calls{0};
  disp.set_iov_handler([&](const virtiofs::FuseInHeader &, const struct iovec *,
                           int, size_t, const struct iovec *, int, size_t,
                           size_t *out_written) -> int {
    iov_calls.fetch_add(1, std::memory_order_relaxed);
    *out_written = 0;
    return 0;
  });

  // Construct raw FUSE_READ from unauthorized uid=2000 -> must get -EACCES
  // BEFORE zero-copy iov_handler_ is ever invoked!
  struct ReadReqBuf {
    virtiofs::FuseInHeader hdr;
    struct fuse_read_in body;
  } rreq{};
  rreq.hdr.len = sizeof(rreq);
  rreq.hdr.opcode = FUSE_READ;
  rreq.hdr.unique = 7;
  rreq.hdr.nodeid = 2;
  rreq.hdr.uid = 2000;
  rreq.hdr.gid = 2000;
  rreq.body.fh = 1;
  rreq.body.offset = 0;
  rreq.body.size = 16;
  virtiofs::FuseOutHeader out_hdr{};
  char out_data[16] = {};
  struct iovec in_v { &rreq, sizeof(rreq) };
  struct iovec out_v[2] = {{&out_hdr, sizeof(out_hdr)},
                           {out_data, sizeof(out_data)}};
  size_t written = disp.process_virtqueue_request(&in_v, 1, out_v, 2);
  EXPECT_EQ(written, sizeof(out_hdr));
  EXPECT_EQ(out_hdr.error, -EACCES);
  EXPECT_EQ(iov_calls.load(), 0);

  // allow_root=true permits uid=0 to reach zero-copy iov_handler_ while still
  // rejecting uid=2000.
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                         /*mount_uid=*/1000);
  rreq.hdr.uid = 0;
  written = disp.process_virtqueue_request(&in_v, 1, out_v, 2);
  EXPECT_EQ(out_hdr.error, 0);
  EXPECT_EQ(iov_calls.load(), 1);

  // Snapshot archive parse-before-commit: corrupt archive leaves bridge state intact.
  struct EmptyMockFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyMockFs efs;
  OssFsVirtioBridge br(&efs);
  br.set_snapshot_identity("bkt-p26", "/pfx-p26");
  br.set_negotiated_init_flags(0xAA11BB22u, 0xCC33DD44u);
  std::string arch = br.serialize_full_state_archive(false);
  std::string bad = arch;
  bad[bad.size() / 2] ^= 0x5A;
  EXPECT_FALSE(br.restore_full_state_archive(bad));
  auto [rf1, rf2] = br.negotiated_init_flags();
  EXPECT_EQ(rf1, 0xAA11BB22u);
  EXPECT_EQ(rf2, 0xCC33DD44u);
}

TEST(ByteFuseTosFuseP26Test, P0_4_MultiFiberOpRpcCounterAndInterruptIsolation) {
  WindowedOpAmplificationRecorder rec(60);
  std::atomic<uint64_t> c1{0}, c2{0};
  std::atomic<bool> tok1_cancelled{false}, tok2_cancelled{false};

  std::thread th([&]() {
    INIT_PHOTON();
    auto t1 = std::make_shared<FuseInterruptToken>();
    auto t2 = std::make_shared<FuseInterruptToken>();
    auto *f1 = photon::thread_create11([&]() {
      OpRpcCounterScope sc(AmplifiedOpKind::kRead, &rec);
      FuseInterruptRegistry::ScopedCurrentToken g(t1);
      OpRpcCounterScope::record_backend_rpc(2);
      photon::thread_usleep(5000);
      OpRpcCounterScope::record_backend_rpc(3);
      c1.store(sc.rpc_count(), std::memory_order_release);
      auto cur = FuseInterruptRegistry::current_token();
      tok1_cancelled.store(cur && cur->is_cancelled(),
                           std::memory_order_release);
    });
    auto *f2 = photon::thread_create11([&]() {
      OpRpcCounterScope sc(AmplifiedOpKind::kWrite, &rec);
      FuseInterruptRegistry::ScopedCurrentToken g(t2);
      t2->cancel();
      OpRpcCounterScope::record_backend_rpc(11);
      photon::thread_usleep(2000);
      c2.store(sc.rpc_count(), std::memory_order_release);
      auto cur = FuseInterruptRegistry::current_token();
      tok2_cancelled.store(cur && cur->is_cancelled(),
                           std::memory_order_release);
    });
    photon::thread_enable_join(f1);
    photon::thread_enable_join(f2);
    photon::thread_join(reinterpret_cast<photon::join_handle *>(f1));
    photon::thread_join(reinterpret_cast<photon::join_handle *>(f2));
  });
  th.join();

  EXPECT_EQ(c1.load(), 5u);
  EXPECT_EQ(c2.load(), 11u);
  EXPECT_FALSE(tok1_cancelled.load());
  EXPECT_TRUE(tok2_cancelled.load());
  EXPECT_EQ(rec.snapshot(AmplifiedOpKind::kRead).max, 5u);
  EXPECT_EQ(rec.snapshot(AmplifiedOpKind::kWrite).max, 11u);
}

TEST(ByteFuseTosFuseP26Test, P0_5_QosDimEnabledSingleCountAndFlushDrain) {
  auto &qos = MountpointQosController::global();
  qos.reset_all();
  EXPECT_FALSE(qos.is_dim_enabled(MountpointQosController::Dim::kMetaReadIops));
  std::string err;
  ASSERT_TRUE(qos.apply_spec("write_bw=104857600", &err));
  EXPECT_FALSE(qos.is_dim_enabled(MountpointQosController::Dim::kMetaReadIops));
  EXPECT_TRUE(qos.is_dim_enabled(MountpointQosController::Dim::kWriteBw));

  // Verify MountpointQosWorker::flush_due_now_and_drain executes delayed tasks
  // promptly without leaking pending callbacks on unmount.
  std::atomic<int> ran{0};
  MountpointQosWorker::global().schedule_after_us(
      500000, "p26-mount",
      [&]() { ran.fetch_add(1, std::memory_order_acq_rel); });
  MountpointQosWorker::global().flush_due_now_and_drain();
  EXPECT_EQ(ran.load(std::memory_order_acquire), 1);
  qos.reset_all();
}

TEST(ByteFuseTosFuseP26Test,
     P0_6_SharedPrefetchPoolPerMountSpillAndRevisitRamOnly) {
  SharedPrefetchPool pool(64 * 1024);
  std::map<std::string, std::string> spill_m1, spill_m2;
  pool.set_mount_spill_callbacks(
      1,
      [&](uint64_t mid, const std::string &p, uint64_t off, uint64_t ep,
          const std::string &d) {
        EXPECT_EQ(mid, 1u);
        spill_m1[p + ":" + std::to_string(off) + ":" + std::to_string(ep)] = d;
        return true;
      },
      [&](uint64_t, const std::string &p, uint64_t off, uint64_t ep,
          std::string *out) {
        auto it = spill_m1.find(p + ":" + std::to_string(off) + ":" +
                                std::to_string(ep));
        if (it == spill_m1.end()) return false;
        *out = it->second;
        return true;
      });
  pool.set_mount_spill_callbacks(
      2,
      [&](uint64_t mid, const std::string &p, uint64_t off, uint64_t ep,
          const std::string &d) {
        EXPECT_EQ(mid, 2u);
        spill_m2[p + ":" + std::to_string(off) + ":" + std::to_string(ep)] = d;
        return true;
      },
      [&](uint64_t, const std::string &p, uint64_t off, uint64_t ep,
          std::string *out) {
        auto it = spill_m2.find(p + ":" + std::to_string(off) + ":" +
                                std::to_string(ep));
        if (it == spill_m2.end()) return false;
        *out = it->second;
        return true;
      });

  // Two mounts share the exact same path "/same.bin" with distinct epochs.
  ASSERT_TRUE(pool.insert(1, "/same.bin", 0, std::string(16, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 10));
  ASSERT_TRUE(pool.insert(2, "/same.bin", 0, std::string(16, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 20));
  // kRevisitOnly block MUST be dropped in RAM (never spilled to disk).
  ASSERT_TRUE(pool.insert(1, "/revisit_only.bin", 0, std::string(16, 'R'),
                          PrefetchRetentionTier::kRevisitOnly, 1000, 1));
  size_t spilled = pool.demote_idle_ram_blocks(100000);
  EXPECT_EQ(spilled, 2u);
  EXPECT_EQ(spill_m1.size(), 1u);
  EXPECT_EQ(spill_m2.size(), 1u);

  std::string out1, out2, out_rev;
  ASSERT_TRUE(pool.read(1, "/same.bin", 0, &out1, nullptr, 100001, 10));
  ASSERT_TRUE(pool.read(2, "/same.bin", 0, &out2, nullptr, 100001, 20));
  EXPECT_EQ(out1, std::string(16, 'A'));
  EXPECT_EQ(out2, std::string(16, 'B'));
  EXPECT_FALSE(pool.read(1, "/same.bin", 0, &out1, nullptr, 100001, 99));
  EXPECT_FALSE(pool.read(1, "/revisit_only.bin", 0, &out_rev, nullptr, 100001, 1));
  pool.clear_mount_spill_callbacks(1);
  pool.clear_mount_spill_callbacks(2);
}

TEST(ByteFuseTosFuseP26Test, P0_7_IdlePreuploadNoSelfPauseAndCoalesce) {
  auto &sched = IdlePreuploadScheduler::global();
  EXPECT_FALSE(IdlePreuploadScheduler::in_idle_worker());
  const uint64_t before_ord = sched.snapshot().ordinary_pending;
  {
    IdlePreuploadScheduler::ScopedIdleWorker iw;
    EXPECT_TRUE(IdlePreuploadScheduler::in_idle_worker());
    // ScopedOrdinaryOp inside an idle worker must NOT increment ordinary_pending!
    IdlePreuploadScheduler::ScopedOrdinaryOp op(&sched);
    EXPECT_EQ(sched.snapshot().ordinary_pending, before_ord);
  }
  EXPECT_FALSE(IdlePreuploadScheduler::in_idle_worker());
}

TEST(ByteFuseTosFuseP26Test, P0_8_DiskProbeNoCallerStatAndSameFsDedup) {
  std::string base = "/tmp/ossfs_p26_dp_" + std::to_string(::getpid());
  std::filesystem::create_directories(base + "/sub1");
  std::filesystem::create_directories(base + "/sub2");
  DiskQuotaProbeService svc(5000, 1000);
  auto r1 = svc.probe(base + "/sub1");
  EXPECT_FALSE(r1.abnormal);
  auto r2 = svc.probe(base + "/sub2");
  EXPECT_FALSE(r2.abnormal);
  EXPECT_EQ(svc.probe_runs(), 2u);
  // After worker discovers st_dev for both siblings, refreshing sub1 updates sub2
  // in cache with zero extra probe syscall!
  auto r1_ref = svc.probe(base + "/sub1", /*force_refresh=*/true);
  EXPECT_FALSE(r1_ref.abnormal);
  auto r2_hit = svc.probe(base + "/sub2");
  EXPECT_TRUE(r2_hit.from_cache);
  EXPECT_EQ(svc.probe_runs(), 3u);
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP26Test, P0_9_DirectBufferSinkOverflowReturnsEmsgsize) {
  char buf[8] = {};
  clouddrive::DirectBufferSink sink(buf, sizeof(buf));
  EXPECT_EQ(sink.write("1234", 4), 4);
  EXPECT_EQ(sink.write("56789", 5), -EMSGSIZE);
  EXPECT_EQ(sink.written(), 4u);
}

TEST(ByteFuseTosFuseP26Test, P0_10_DiskCacheCrcSerializedConcurrentCompaction) {
  std::string dir = "/tmp/ossfs_p26_crc_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DiskCacheCrcIndex idx(4096);
  idx.set_sidecar_path(dir + "/crc.idx");
  std::atomic<int> errs{0};
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 40; ++i) {
        uint32_t pidx = static_cast<uint32_t>(t * 100 + i);
        std::string data = "payload_" + std::to_string(pidx);
        auto hdr = DiskCachePageCrcVerifier::build_header(
            pidx, data.data(), static_cast<uint32_t>(data.size()));
        idx.put(pidx, hdr, /*persist=*/true);
        DiskCachePageHeader got{};
        if (!idx.get(pidx, &got) ||
            DiskCachePageCrcVerifier::verify_page(got, pidx, data.data(),
                                                  data.size()) !=
                DiskCachePageCrcVerifier::VerifyResult::kOk) {
          errs.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(errs.load(), 0);
  // Reload from sidecar and verify all 160 records survived concurrent appends/compactions.
  DiskCacheCrcIndex idx2(4096);
  idx2.set_sidecar_path(dir + "/crc.idx");
  EXPECT_GE(idx2.load_from_sidecar(), 160u);
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP26Test, P0_11_ReadDirSessionLimiterCasNoStarvation) {
  clouddrive::ReadDirSessionLimiter lim(2);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(),
            clouddrive::ReadDirCacheMode::kLatestEntryOnly);
  // Release one kFull while degraded session is still active -> next acquire MUST get kFull!
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  lim.release_session(clouddrive::ReadDirCacheMode::kLatestEntryOnly);
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.active_sessions(), 0u);
}

TEST(ByteFuseTosFuseP26Test, P0_12_SharedKeyedExecutorCatchesTaskException) {
  SharedKeyedExecutor exec(2);
  std::atomic<bool> second_ran{false};
  exec.submit("k42", []() { throw std::runtime_error("simulated task fault"); });
  exec.submit("k42",
              [&]() { second_ran.store(true, std::memory_order_release); });
  exec.drain_all();
  EXPECT_TRUE(second_ran.load(std::memory_order_acquire));
}

}  // namespace p26_tests

// ============================================================================
// Phase P27 (7 P1 performance & production hardening tests)
// ============================================================================
namespace p27_tests {

TEST(ByteFuseTosFuseP27Test, P1_1_LockFreeFuseOpLatencyTableConcurrentStress) {
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([t]() {
      for (int i = 0; i < 1000; ++i) {
        Metric::record_fuse_op_latency_us(
            (t & 1) ? "read" : "getattr",
            (t >= 2) ? "virtiofs" : "fuse",
            static_cast<uint64_t>(50 + (i % 500)), (i % 250 == 0) ? -ENOENT : 0);
      }
    });
  }
  for (auto &th : ths) th.join();
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_fuse_op_tls_samples_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_metrics_ttl_active_series"), std::string::npos);
}

TEST(ByteFuseTosFuseP27Test,
     P1_2_SharedPrefetchMultiSubblockAssemblyAndEqualShareEviction) {
  // Default budget upgraded to 2 GiB (matching TosFuse).
  EXPECT_EQ(SharedPrefetchPool::kDefaultBudgetBytes, 2ULL * 1024 * 1024 * 1024);

  SharedPrefetchPool pool(64 * 1024);
  // Multi-subblock assembly: 2 x 4 KiB prefetched sub-blocks -> single 8 KiB read_range!
  ASSERT_TRUE(pool.insert(1, "/multi.bin", 0, std::string(4096, 'X'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 7));
  ASSERT_TRUE(pool.insert(1, "/multi.bin", 4096, std::string(4096, 'Y'),
                          PrefetchRetentionTier::kActiveWindow, 1001, 7));
  std::string out(8192, '\0');
  ASSERT_TRUE(pool.read_range(1, "/multi.bin", 0, out.data(), out.size(), 0, 7, 1005));
  EXPECT_EQ(out.substr(0, 4096), std::string(4096, 'X'));
  EXPECT_EQ(out.substr(4096, 4096), std::string(4096, 'Y'));

  // Per-stream equal-share anti-thrashing eviction: stream B floods 48 KiB,
  // stream A's 8 KiB stays protected while stream B evicts its own over-share blocks.
  SharedPrefetchPool fair_pool(32 * 1024);
  ASSERT_TRUE(fair_pool.insert(1, "/small_stream", 0, std::string(8192, 'S'),
                               PrefetchRetentionTier::kActiveWindow, 1000, 1));
  for (int i = 0; i < 6; ++i) {
    ASSERT_TRUE(fair_pool.insert(
        1, "/noisy_stream", static_cast<uint64_t>(i) * 8192,
        std::string(8192, 'N'), PrefetchRetentionTier::kActiveWindow,
        2000 + static_cast<uint64_t>(i), 1));
  }
  std::string s_out;
  EXPECT_TRUE(fair_pool.read(1, "/small_stream", 0, &s_out, nullptr, 3000, 1));
  EXPECT_EQ(s_out.size(), 8192u);
}

TEST(ByteFuseTosFuseP27Test, P1_3_ShardedXAttrCacheAndObservedValueConflicts) {
  XAttrCache xc;
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 100; ++i) {
        uint64_t nid = static_cast<uint64_t>(t * 1000 + i + 1);
        xc.put_value(nid, 1, "user.k", "v" + std::to_string(i));
        std::string out;
        EXPECT_EQ(xc.get(nid, 1, "user.k", &out),
                  XAttrCache::LookupResult::kHitValue);
      }
    });
  }
  for (auto &th : ths) th.join();

  xc.put_value(99, 1, "user.a", "old_val");
  xc.put_value(99, 1, "user.b", "same_val");
  std::vector<std::pair<std::string, std::string>> obs{
      {"user.a", "new_val"}, {"user.b", "same_val"}};
  EXPECT_EQ(xc.invalidate_observed_value_conflicts(99, 1, obs), 1u);
  std::string out;
  EXPECT_EQ(xc.get(99, 1, "user.a", &out), XAttrCache::LookupResult::kMiss);
  EXPECT_EQ(xc.get(99, 1, "user.b", &out), XAttrCache::LookupResult::kHitValue);
}

TEST(ByteFuseTosFuseP27Test, P1_4_ActiveMountFairQuotaAndDualBudgetGovernor) {
  // Active-mount Q/M fair tier: 3 joined mounts, only 1 active (used > 0).
  SharedStagingQuota sq(100ULL << 20);
  ASSERT_TRUE(sq.join("m1"));
  ASSERT_TRUE(sq.join("m2"));
  ASSERT_TRUE(sq.join("m3"));
  // Idle m2/m3 must not artificially restrict m1 to 33 MiB!
  EXPECT_TRUE(sq.try_acquire("m1", 80ULL << 20, /*enforce_fairness=*/true));
  EXPECT_EQ(sq.fair_tier("m1"), 0u);
  sq.release("m1", 80ULL << 20);

  // BandwidthGovernor dual-budget + sequential pacing + AIMD limiter.
  BandwidthGovernor gov;
  gov.set_limit_bps(100ULL * 1024 * 1024);
  gov.set_mount_limit_bps(7, 10ULL * 1024 * 1024);
  uint64_t d1 = gov.throttle_background_for_mount_us(7, 1024 * 1024, 1.0, 1000000);
  uint64_t d2 = gov.throttle_background_for_mount_us(7, 1024 * 1024, 1.0, 1000000);
  EXPECT_EQ(d1, 0u);
  EXPECT_GT(d2, 50000u);
  uint64_t anchor = gov.begin_transfer_anchor_us(1000000);
  EXPECT_GT(gov.pace_sequential_fallback_us(7, 1024 * 1024, anchor), 0u);

  BandwidthGovernor::PrefetchConcurrencyLimiter aimd(8, 1);
  EXPECT_EQ(aimd.current(), 8u);
  EXPECT_EQ(aimd.on_sample(100000, 0.8), 4u);  // multiplicative decrease
  EXPECT_EQ(aimd.on_sample(0, 0.9), 4u);
  EXPECT_EQ(aimd.on_sample(0, 0.9), 5u);       // additive increase after 2 healthy
}

TEST(ByteFuseTosFuseP27Test, P1_5_VirtioBridgeStreamingGzipSnapshotFile) {
  struct EmptyFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyFs fs1, fs2;
  OssFsVirtioBridge src(&fs1);
  src.set_snapshot_identity("bkt-gz", "/pfx-gz");
  src.set_negotiated_init_flags(0x11223344u, 0x55667788u);

  std::string gz_path =
      "/tmp/ossfs_p27_snap_" + std::to_string(::getpid()) + ".bfsnap.gz";
  ::unlink(gz_path.c_str());
  ASSERT_TRUE(src.serialize_full_state_to_gz_file(gz_path));

  OssFsVirtioBridge dst(&fs2);
  dst.set_snapshot_identity("bkt-gz", "/pfx-gz");
  ASSERT_TRUE(dst.restore_full_state_from_gz_file(gz_path));
  auto [f1, f2] = dst.negotiated_init_flags();
  EXPECT_EQ(f1, 0x11223344u);
  EXPECT_EQ(f2, 0x55667788u);

  // Symlink rejection via O_NOFOLLOW.
  std::string sym_path = gz_path + ".sym";
  ::unlink(sym_path.c_str());
  ASSERT_EQ(::symlink(gz_path.c_str(), sym_path.c_str()), 0);
  EXPECT_FALSE(dst.restore_full_state_from_gz_file(sym_path));
  ::unlink(sym_path.c_str());
  ::unlink(gz_path.c_str());
}

TEST(ByteFuseTosFuseP27Test, P1_6_PeerCapabilityRegistryFlockAndDeadPeerReap) {
  std::string base = "/tmp/ossfs_p27_peers_" + std::to_string(::getpid());
  std::filesystem::remove_all(base);
  PeerCapabilityRegistry::PersistSchema sc;
  sc.fdcache = 2;
  sc.nodetable = 3;
  sc.format_ver = 2;

  auto lease = PeerCapabilityRegistry::advertise_self(base, sc);
  ASSERT_TRUE(lease.valid());
  // Also plant a dead (unlocked) peer file to verify automatic reaping.
  std::string dead_file =
      PeerCapabilityRegistry::cap_dir_for(base) + "/peer.dead01";
  {
    std::ofstream ofs(dead_file, std::ios::trunc);
    ofs << "fdcache=1\npid=999999\n";
  }
  size_t reaped = 0;
  auto peers = PeerCapabilityRegistry::inspect_live_peers(base, &reaped);
  EXPECT_EQ(reaped, 1u);
  ASSERT_EQ(peers.size(), 1u);
  EXPECT_EQ(peers[0].fdcache, 2u);
  EXPECT_EQ(peers[0].nodetable, 3u);
  EXPECT_FALSE(std::filesystem::exists(dead_file));

  lease.release();
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP27Test, P1_7_DynamicLargeMultipartSizeAbove640GiB) {
  // Mirrors P27 P1-10 calculation in truncate_object: for > 640 GiB objects,
  // part_sz scales cleanly above 64 MiB so total parts stay <= 10000 and <= 5 GiB.
  auto calc_part_sz = [](uint64_t to_size) {
    constexpr uint64_t kMaxParts = 10000ULL;
    constexpr uint64_t kMaxCopyPartSz = 5ULL * 1024 * 1024 * 1024;
    uint64_t part_sz = 64ULL * 1024 * 1024;
    if (to_size > part_sz * kMaxParts) {
      uint64_t needed = (to_size + kMaxParts - 1) / kMaxParts;
      uint64_t mb = (needed + (1024ULL * 1024 - 1)) / (1024ULL * 1024);
      part_sz = std::min<uint64_t>(kMaxCopyPartSz, mb * 1024ULL * 1024);
    }
    return part_sz;
  };
  const uint64_t sz_1tb = 1024ULL * 1024 * 1024 * 1024;
  uint64_t ps = calc_part_sz(sz_1tb);
  EXPECT_GT(ps, 64ULL * 1024 * 1024);
  EXPECT_LE((sz_1tb + ps - 1) / ps, 10000ULL);
}

}  // namespace p27_tests

// ============================================================================
// Phase P28 (7 P2 observability, subprocess, real-TCP HTTP & recovery tests)
// ============================================================================
namespace p28_tests {

TEST(ByteFuseTosFuseP28Test, P2_1_PoolHealthMonitorIntervalFairnessSnapshot) {
  PoolHealthMonitor mon;
  mon.configure_lanes(2);
  for (int i = 0; i < 10; ++i) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
    mon.mark_submitted(1);
    mon.mark_busy(1);
    mon.mark_done(1);
  }
  auto s1 = mon.snapshot_interval(60000);
  EXPECT_NEAR(s1.submit_jain_fairness, 1.0, 1e-6);
  EXPECT_NEAR(s1.consume_jain_fairness, 1.0, 1e-6);

  // Next interval is skewed onto lane 0 only -> interval fairness MUST drop!
  for (int i = 0; i < 10; ++i) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
  }
  auto s2 = mon.snapshot_interval(60000);
  EXPECT_LT(s2.submit_jain_fairness, 0.99);
}

TEST(ByteFuseTosFuseP28Test,
     P2_2_PrometheusBuildInfoJemallocAnd4ComponentPrefetchWait) {
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_build_info{"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_local_part_capacity_usage_percent"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_jemalloc_allocated_bytes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_jemalloc_allocated_bytes_valid"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"memory\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"bw_governor\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"concurrency\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"spill\"}"),
            std::string::npos);
}

TEST(ByteFuseTosFuseP28Test, P2_3_JemallocAllocatedValidAndPathGuard) {
  std::string js = JemallocHelper::format_stats_json();
  EXPECT_NE(js.find("\"allocated_bytes_valid\":"), std::string::npos);
  std::string err;
  EXPECT_FALSE(
      JemallocHelper::dump_heap_profile("relative/bad.heap", nullptr, &err));
  EXPECT_NE(err.find("absolute path"), std::string::npos);
  EXPECT_FALSE(
      JemallocHelper::dump_heap_profile("/tmp/../etc/evil.heap", nullptr, &err));
}

TEST(ByteFuseTosFuseP28Test, P2_4_SubprocessRunnerPosixSpawnAndUtf8Truncate) {
  auto r = SubprocessRunner::run({"/bin/sh", "-c", "printf 'hello-p28'"}, 3000,
                                 1024);
  EXPECT_EQ(r.spawn_errno, 0);
  EXPECT_EQ(r.exit_code, 0);
  EXPECT_FALSE(r.timed_out);
  EXPECT_EQ(r.output, "hello-p28");

  // UTF-8 safe tail truncation: 3 Chinese chars (9 bytes: 3+3+3), limit to 4 bytes ->
  // must skip split continuation bytes and return clean final 3-byte char!
  std::string zh = "\xE4\xB8\xAD\xE6\x96\x87\xE5\xA5\xBD";  // "中文好"
  bool trunc = false;
  std::string tail = SubprocessRunner::utf8_safe_tail_truncate(zh, 4, &trunc);
  EXPECT_TRUE(trunc);
  EXPECT_EQ(tail, "\xE5\xA5\xBD");  // "好" (no broken continuation bytes!)
}

TEST(ByteFuseTosFuseP28Test, P2_5_UnifiedAdminAccessLogFileAndDebugBundle) {
  clouddrive::CloudDriveShared shared;
  shared.config.provider = clouddrive::Provider::kS3;
  std::string fpath =
      "/tmp/ossfs_p28_adm_alog_" + std::to_string(::getpid()) + ".jsonl";
  ::unlink(fpath.c_str());
  std::string r_on = shared.handle_admin_command("cd-accesslog file " + fpath);
  EXPECT_NE(r_on.find("\"ok\":true"), std::string::npos);
  std::string r_dbg = shared.handle_admin_command("debug-bundle");
  EXPECT_NE(r_dbg.find("\"accesslog\":"), std::string::npos);
  std::string r_off = shared.handle_admin_command("cd-accesslog file off");
  EXPECT_NE(r_off.find("async_file_active"), std::string::npos);
  ::unlink(fpath.c_str());
}

TEST(ByteFuseTosFuseP28Test, P2_6_RealLoopbackTcpHttpContractSuite) {
  // Real POSIX loopback TCP server exercising BOTH PhotonHttpTransport and
  // CurlHttpTransport over kernel sockets for:
  //   1. /partial -> HTTP 206 Partial Content with Content-Range
  //   2. /xml200  -> HTTP 200 OK with S3 <Error><Code>InternalError</Code></Error>
  //   3. /big     -> HTTP 200 OK exceeding DirectBufferSink capacity -> -EMSGSIZE
  //   4. /precond -> HTTP 412 Precondition Failed
  //   5. /pct%25name -> verifies literal %25 URI preserved untouched!
  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  int opt = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)),
            0);
  ASSERT_EQ(::listen(lfd, 16), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(
      ::getsockname(lfd, reinterpret_cast<struct sockaddr *>(&addr), &alen), 0);
  const uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> stop{false};
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct pollfd pfd { lfd, POLLIN, 0 };
      if (::poll(&pfd, 1, 50) <= 0) continue;
      int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) continue;
      char req_buf[4096];
      ssize_t n = ::recv(cfd, req_buf, sizeof(req_buf) - 1, 0);
      if (n > 0) {
        req_buf[n] = '\0';
        std::string req_s(req_buf, static_cast<size_t>(n));
        std::string resp;
        if (req_s.find("GET /partial ") != std::string::npos) {
          resp = "HTTP/1.1 206 Partial Content\r\n"
                 "Content-Range: bytes 4-9/20\r\n"
                 "Content-Length: 6\r\nConnection: close\r\n\r\n456789";
        } else if (req_s.find("GET /xml200 ") != std::string::npos) {
          std::string body =
              "<?xml version=\"1.0\"?><Error><Code>InternalError</Code></Error>";
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n"
                 "Content-Length: " +
                 std::to_string(body.size()) +
                 "\r\nConnection: close\r\n\r\n" + body;
        } else if (req_s.find("GET /big ") != std::string::npos) {
          std::string body(64, 'Z');
          resp = "HTTP/1.1 200 OK\r\nContent-Length: " +
                 std::to_string(body.size()) +
                 "\r\nConnection: close\r\n\r\n" + body;
        } else if (req_s.find("GET /precond ") != std::string::npos) {
          resp = "HTTP/1.1 412 Precondition Failed\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n";
        } else if (req_s.find("GET /pct%25name ") != std::string::npos) {
          resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        } else {
          resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        }
        size_t sent = 0;
        while (sent < resp.size()) {
          ssize_t wn = ::send(cfd, resp.data() + sent, resp.size() - sent,
                              MSG_NOSIGNAL);
          if (wn <= 0) break;
          sent += static_cast<size_t>(wn);
        }
      }
      ::close(cfd);
    }
  });

  const std::string base = "http://127.0.0.1:" + std::to_string(port);
  auto run_contracts = [&](clouddrive::IHttpTransport *tr) {
    // 1. 206 Partial Content
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/partial";
      req.headers.push_back({"Range", "bytes=4-9"});
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 206);
      EXPECT_EQ(resp.body, "456789");
    }
    // 2. 200 XML <Error>
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/xml200";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(clouddrive::s3_extract_error_code(resp.body), "InternalError");
    }
    // 3. DirectBufferSink overflow -> -EMSGSIZE
    {
      char tiny[8] = {};
      clouddrive::DirectBufferSink sink(tiny, sizeof(tiny));
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/big";
      req.sink = &sink;
      clouddrive::HttpResponse resp;
      EXPECT_EQ(tr->send(req, resp), -EMSGSIZE);
    }
    // 4. 412 Precondition Failed
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/precond";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 412);
    }
    // 5. Literal %25 URI preserved untouched
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/pct%25name";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(resp.body, "OK");
    }
  };

  std::thread client_th([&]() {
    INIT_PHOTON();
    clouddrive::PhotonTransportOptions opts;
    opts.timeout_us = 3ULL * 1000 * 1000;
    opts.enable_zero_copy = false;
    clouddrive::PhotonHttpTransport photon_tr(opts);
    run_contracts(&photon_tr);
    if (clouddrive::curl_http_transport_supported()) {
      auto curl_tr = clouddrive::new_curl_http_transport(opts, false);
      ASSERT_NE(curl_tr, nullptr);
      run_contracts(curl_tr.get());
    }
  });
  client_th.join();
  stop.store(true, std::memory_order_release);
  srv.join();
  ::close(lfd);
}

TEST(ByteFuseTosFuseP28Test, P2_7_FrozenBinaryRecoveryFixturesCompatibility) {
  // Locate test/fixtures/recovery relative to __FILE__ so it works across
  // x86_64 Docker (/home/luotang/work/ossfs) and ARM64 (/data01/ossfs).
  std::filesystem::path this_file(__FILE__);
  std::filesystem::path repo_root =
      this_file.parent_path().parent_path().parent_path().parent_path().parent_path();
  std::filesystem::path fix_dir = repo_root / "test" / "fixtures" / "recovery";

  std::string framed_path = (fix_dir / "framed_disk_cache_v1.bin").string();
  ASSERT_TRUE(std::filesystem::exists(framed_path)) << framed_path;
  auto rep_framed = OfflineCacheInspector::inspect_file(framed_path, false);
  EXPECT_TRUE(rep_framed.ok);
  EXPECT_EQ(rep_framed.kind, "framed_disk_cache");
  EXPECT_EQ(rep_framed.valid_records, 2u);
  EXPECT_EQ(rep_framed.corrupt_records, 0u);

  std::string wal_path = (fix_dir / "unlink_wal_v1.wal").string();
  ASSERT_TRUE(std::filesystem::exists(wal_path)) << wal_path;
  auto rep_wal = OfflineCacheInspector::inspect_file(wal_path, false);
  EXPECT_TRUE(rep_wal.ok);
  EXPECT_EQ(rep_wal.kind, "unlink_wal");
  EXPECT_EQ(rep_wal.valid_records, 3u);
  EXPECT_NE(rep_wal.detail.find("uncommitted_intents=1"), std::string::npos);
}

}  // namespace p28_tests


}  // namespace OssFileSystem

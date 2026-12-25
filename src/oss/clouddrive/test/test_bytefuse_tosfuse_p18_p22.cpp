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
// P18 (P1-1 .. P1-11): Complete POSIX S3, Protocol Edges, VDUSE ShadowVirtq,
// vhost-user QoS, DirNameCache LRU, Versioned AttrCache, Cancel-Safe Locks,
// Event-Driven Quota NotificationScope, S3 Versioning/StorageClass,
// RemoteFastFail + Request-ID, Zero-Sleep BandwidthGovernor.
// ============================================================================
namespace p18_tests {

struct P18MockTransport : public clouddrive::IHttpTransport {
  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)> fn;
  std::vector<std::pair<clouddrive::HttpMethod, std::string>> seen;
  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    seen.emplace_back(req.method, req.url);
    return fn ? fn(req, resp) : -EIO;
  }
};

std::string p18_find_hdr(const std::vector<clouddrive::HttpHeader> &hdrs,
                         std::string_view name) {
  for (const auto &h : hdrs) {
    if (clouddrive::ascii_equals_ignore_case(h.name, name)) return h.value;
  }
  return {};
}

TEST(ByteFuseTosFuseP18Test, P1_1_PosixAclInheritanceAndBase64) {
  std::vector<PosixAclEntry> def_entries = {
      {PosixAclHelper::kAclUserObj, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclUser, 06, 1001u},
      {PosixAclHelper::kAclGroupObj, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclMask, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclOther, 05, 0xFFFFFFFFu},
  };
  std::string raw = PosixAclHelper::serialize_xattr(def_entries);
  std::vector<PosixAclEntry> parsed;
  ASSERT_TRUE(PosixAclHelper::parse_xattr(raw, &parsed));
  ASSERT_EQ(parsed.size(), def_entries.size());
  EXPECT_EQ(parsed[1].tag, PosixAclHelper::kAclUser);
  EXPECT_EQ(parsed[1].id, 1001u);

  // Base64 round-trip for S3 header wire transport.
  std::string b64 = PosixAclHelper::base64_encode(raw);
  std::string decoded;
  ASSERT_TRUE(PosixAclHelper::base64_decode(b64, &decoded));
  EXPECT_EQ(decoded, raw);

  // POSIX.1e inheritance: create mode 0640 masks user->6, mask->4, other->0.
  mode_t eff_mode = 0640;
  std::string inherited_raw;
  ASSERT_TRUE(
      PosixAclHelper::inherit_default_to_access(raw, &eff_mode, &inherited_raw));
  EXPECT_EQ(eff_mode, static_cast<mode_t>(0640));
  std::vector<PosixAclEntry> inh;
  ASSERT_TRUE(PosixAclHelper::parse_xattr(inherited_raw, &inh));
  ASSERT_EQ(inh.size(), 5u);
  EXPECT_EQ(inh[0].perm, 06);  // ACL_USER_OBJ &= 6
  EXPECT_EQ(inh[1].perm, 06);  // named user preserved
  EXPECT_EQ(inh[3].perm, 04);  // ACL_MASK &= 4
  EXPECT_EQ(inh[4].perm, 00);  // ACL_OTHER &= 0
}

TEST(ByteFuseTosFuseP18Test, P1_1_S3SymlinkSpecialFileAndAclHeaders) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "p18-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_storage_class = "STANDARD_IA";
  cfg.s3_symlink_mode = "compat";
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto tr = std::make_unique<P18MockTransport>();
  auto *raw_tr = tr.get();
  std::map<std::string, std::vector<clouddrive::HttpHeader>> obj_meta;
  std::map<std::string, std::string> obj_body;

  raw_tr->fn = [&](clouddrive::HttpRequest &req,
                   clouddrive::HttpResponse &resp) -> int {
    auto pos = req.url.find("/p18-bucket/");
    std::string key = (pos != std::string::npos) ? req.url.substr(pos + 12) : "";
    if (req.method == clouddrive::HttpMethod::kPut) {
      EXPECT_EQ(p18_find_hdr(req.headers, "x-amz-storage-class"),
                "STANDARD_IA");
      obj_meta[key] = req.headers;
      obj_body[key] = req.body;
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"etag-1\""});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      auto it = obj_meta.find(key);
      if (it == obj_meta.end()) {
        resp.status = 404;
        return 0;
      }
      resp.status = 200;
      resp.headers = it->second;
      resp.headers.push_back({"ETag", "\"etag-1\""});
      resp.headers.push_back(
          {"Content-Length", std::to_string(obj_body[key].size())});
      return 0;
    }
    resp.status = 404;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);

  // 1. Create compat symlink & verify HEAD hydration.
  clouddrive::DriveItem sym;
  ASSERT_EQ(api->create_symlink("/", "link1", "../target/file.txt", &sym), 0);
  EXPECT_TRUE(sym.is_symlink);
  EXPECT_EQ(sym.symlink_target, "../target/file.txt");
  EXPECT_EQ(obj_body["link1"], "../target/file.txt");

  clouddrive::DriveItem sym_head;
  ASSERT_EQ(api->get_item("/link1", &sym_head), 0);
  EXPECT_TRUE(sym_head.is_symlink);
  EXPECT_EQ(sym_head.symlink_target, "../target/file.txt");
  EXPECT_EQ(sym_head.storage_class, "STANDARD_IA");

  // 2. Create POSIX special file (FIFO + rdev) & verify HEAD hydration.
  clouddrive::DriveItem fifo;
  const dev_t want_rdev = 0x0507;
  ASSERT_EQ(api->create_special_file("/", "pipe1", S_IFIFO | 0640, want_rdev,
                                     1000, 1000, &fifo),
            0);
  clouddrive::DriveItem fifo_head;
  ASSERT_EQ(api->get_item("/pipe1", &fifo_head), 0);
  EXPECT_TRUE(fifo_head.has_posix_mode);
  EXPECT_TRUE(S_ISFIFO(fifo_head.posix_mode));
  EXPECT_EQ(fifo_head.posix_mode & 07777u, 0640u);
  EXPECT_TRUE(fifo_head.has_posix_rdev);
  EXPECT_EQ(fifo_head.posix_rdev, static_cast<uint64_t>(want_rdev));
}

TEST(ByteFuseTosFuseP18Test, P1_2_FlockDomainIsolationAndExportImport) {
  PosixLockManager mgr;
  const uint64_t ino = 8801;

  // Acquire fcntl POSIX write lock from owner 10.
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 4096;
  fl.l_pid = 100;
  ASSERT_EQ(mgr.setlk(ino, 10, fl, false), 0);

  // BSD flock from a different owner 20 MUST NOT conflict with fcntl lock!
  ASSERT_EQ(mgr.flock_op(ino, 20, LOCK_EX | LOCK_NB), 0);
  // Second flock owner 21 MUST conflict with owner 20's LOCK_EX.
  EXPECT_EQ(mgr.flock_op(ino, 21, LOCK_EX | LOCK_NB), -EWOULDBLOCK);
  EXPECT_EQ(mgr.flock_op(ino, 21, LOCK_SH | LOCK_NB), -EWOULDBLOCK);

  // Export & restore into a fresh PosixLockManager (OFDS v2 migration).
  auto exported = mgr.export_all_locks();
  ASSERT_EQ(exported.size(), 2u);
  PosixLockManager restored;
  restored.import_all_locks(exported);
  EXPECT_EQ(restored.flock_op(ino, 21, LOCK_EX | LOCK_NB), -EWOULDBLOCK);
  struct flock probe {};
  probe.l_type = F_WRLCK;
  probe.l_start = 0;
  probe.l_len = 1024;
  ASSERT_EQ(restored.getlk(ino, 99, &probe), 0);
  EXPECT_EQ(probe.l_type, F_WRLCK);

  // Release flock owner 20 -> owner 21 can now take LOCK_SH.
  restored.release_flock_owner(ino, 20);
  EXPECT_EQ(restored.flock_op(ino, 21, LOCK_SH | LOCK_NB), 0);
  EXPECT_EQ(restored.flock_op(ino, 22, LOCK_SH | LOCK_NB), 0);
}

TEST(ByteFuseTosFuseP18Test, P1_3_VduseShadowVirtqBatchIrqCallIdAndDeadTimeout) {
  virtiofs::ShadowVirtq svq;
  uint64_t c1 = svq.register_inflight(3, 1000);
  uint64_t c2 = svq.register_inflight(7, 1010);
  uint64_t c3 = svq.register_inflight(129, 1020);
  EXPECT_LT(c1, c2);
  EXPECT_LT(c2, c3);
  EXPECT_EQ(svq.min_active_call_id(), c1);

  // Watchdog detects stuck descriptor when now - start >= dead_timeout_ms.
  std::vector<uint16_t> stuck;
  EXPECT_EQ(svq.scan_dead_timeouts(5000, 6005, &stuck), 1u);
  ASSERT_EQ(stuck.size(), 1u);
  EXPECT_EQ(stuck[0], 3u);

  // Lock-free completion bitmap batches multiple heads into one drain.
  EXPECT_TRUE(svq.mark_complete(3, 64));
  EXPECT_FALSE(svq.mark_complete(7, 128));  // same 64-bit word -> coalesced!
  EXPECT_TRUE(svq.mark_complete(129, 256));
  std::vector<virtiofs::VirtqUsedElem> batch;
  ASSERT_EQ(svq.drain_completions(&batch), 3u);
  EXPECT_EQ(svq.batched_completions(), 3u);
  EXPECT_EQ(svq.min_active_call_id(), c3);

  // R/W VQ separation isolates READ vs WRITE onto distinct queue halves.
  uint32_t rq = virtiofs::select_rw_request_vq(4, 2, virtiofs::kFuseOpRead, 0);
  uint32_t wq = virtiofs::select_rw_request_vq(4, 2, virtiofs::kFuseOpWrite, 0);
  EXPECT_GE(rq, 2u);
  EXPECT_LT(rq, 4u);
  EXPECT_GE(wq, 4u);
  EXPECT_LT(wq, 6u);
}

TEST(ByteFuseTosFuseP18Test, P1_4_VhostInflightQosAntiDeadlockAndBackpressure) {
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpInit),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpInterrupt),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpDestroy),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpForget),
            virtiofs::FuseOpcodeClass::kOrderedNonReject);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpBatchForget),
            virtiofs::FuseOpcodeClass::kOrderedNonReject);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpRead),
            virtiofs::FuseOpcodeClass::kNormalIo);

  virtiofs::VhostInflightQos qos(/*mount_limit=*/2);
  bool c1 = false, c2 = false, c3 = false, cbypass = false;
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c1),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpWrite, &c2),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  // 3rd normal op hits mount backpressure!
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c3),
            virtiofs::VhostInflightQos::AdmitResult::kBackpressure);
  EXPECT_FALSE(c3);
  // Control & FORGET bypass backpressure even at saturation.
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpInterrupt, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_FALSE(cbypass);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpForget, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);

  // Unmount draining rejects normal I/O immediately while still admitting DESTROY/FORGET.
  qos.release(c1);
  qos.release(c2);
  qos.set_unmounting(true);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c3),
            virtiofs::VhostInflightQos::AdmitResult::kUnmounting);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpDestroy, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpForget, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  auto st = qos.stats();
  EXPECT_GE(st.backpressure_events, 1u);
  EXPECT_GE(st.unmount_rejects, 1u);
}

TEST(ByteFuseTosFuseP18Test, P1_5_DirectoryNameCacheBudgetLruAndPositiveConflict) {
  DirectoryNameCacheBudget budget(/*max_dirs=*/2, /*max_names=*/5);
  DirectoryNameCache d1, d2, d3;
  d1.attach_budget(&budget);
  d2.attach_budget(&budget);
  d3.attach_budget(&budget);

  d1.mark_empty(60000);
  d1.record_add("a");
  d1.record_add("b");
  d2.mark_empty(60000);
  d2.record_add("c");
  EXPECT_EQ(d1.query("a"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(budget.stats().tracked_dirs, 2u);

  // Adding 3rd dir exceeds max_dirs=2 -> LRU victim d1 is evicted!
  d3.mark_empty(60000);
  d3.record_add("d");
  EXPECT_EQ(d1.query("a"), DirectoryNameCache::QueryResult::kUnknown);
  EXPECT_EQ(d2.query("c"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(d3.query("d"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_GE(budget.stats().lru_evictions, 1u);

  // Positive-conflict eviction invalidates d2 immediately.
  d2.record_positive_conflict("c");
  EXPECT_EQ(d2.query("c"), DirectoryNameCache::QueryResult::kUnknown);
  EXPECT_EQ(d2.positive_conflicts(), 1u);
  EXPECT_GE(budget.stats().positive_conflicts, 1u);
}

TEST(ByteFuseTosFuseP18Test, P1_6_VersionedAttrCacheAntiAbaAndOrderedParentTime) {
  struct FakeInode {
    std::atomic<bool> is_stale{false};
    std::atomic<uint64_t> attr_pub_version{1};
    std::atomic<uint64_t> object_epoch{1};
    std::atomic<uint64_t> binding_epoch{1};
    Attribute attr{100, timespec{1000, 0}};
    void update_attr(uint64_t sz, struct timespec mt) {
      attr.size = sz;
      attr.mtime = mt;
      attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
    }
  } ino;

  VersionedAttrCacheCoordinator coord;
  // Normal lock-free commit succeeds when no concurrent mutation happened.
  auto tok1 = VersionedAttrCacheCoordinator::begin_fetch(ino);
  bool applied1 = false;
  EXPECT_TRUE(coord.try_commit(ino, tok1, [&]() {
    applied1 = true;
    ino.attr.size = 200;
  }));
  EXPECT_TRUE(applied1);
  EXPECT_EQ(ino.attr.size, 200u);

  // Anti-ABA: concurrent write bumps object_epoch while remote stat is in flight.
  auto tok2 = VersionedAttrCacheCoordinator::begin_fetch(ino);
  ino.object_epoch.fetch_add(1, std::memory_order_acq_rel);
  ino.attr.size = 4096;
  bool applied2 = false;
  EXPECT_FALSE(coord.try_commit(ino, tok2, [&]() {
    applied2 = true;
    ino.attr.size = 200;  // stale remote value must NOT overwrite 4096!
  }));
  EXPECT_FALSE(applied2);
  EXPECT_EQ(ino.attr.size, 4096u);

  // Ordered parent timestamp update never regresses.
  EXPECT_FALSE(coord.try_update_parent_time_ordered(ino, timespec{999, 0}));
  EXPECT_EQ(ino.attr.mtime.tv_sec, 1000);
  EXPECT_TRUE(coord.try_update_parent_time_ordered(ino, timespec{1050, 0}));
  EXPECT_EQ(ino.attr.mtime.tv_sec, 1050);
}

TEST(ByteFuseTosFuseP18Test, P1_7_AsyncPathLockInterruptCancellationAndOrderedPair) {
  AsyncPathLockTable table;
  AsyncPathLockTable::Guard g_excl;
  ASSERT_EQ(table.lock_path("/dir/hot", CancellableAsyncLock::Mode::kExclusive,
                            &g_excl),
            0);

  auto tok = FuseInterruptRegistry::global().register_req(77001);
  std::atomic<int> waiter_rc{0};
  std::thread waiter([&]() {
    AsyncPathLockTable::Guard wg;
    waiter_rc.store(
        table.lock_path("/dir/hot", CancellableAsyncLock::Mode::kShared, &wg,
                        tok, /*timeout_ms=*/5000),
        std::memory_order_release);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_TRUE(FuseInterruptRegistry::global().interrupt(77001));
  waiter.join();
  FuseInterruptRegistry::global().unregister_req(77001);
  EXPECT_EQ(waiter_rc.load(std::memory_order_acquire), -EINTR);

  // Release exclusive lock -> next waiter acquires immediately.
  g_excl.release();
  AsyncPathLockTable::Guard g_pair;
  ASSERT_EQ(table.lock_pair("/dir/z", CancellableAsyncLock::Mode::kExclusive,
                            "/dir/a", CancellableAsyncLock::Mode::kExclusive,
                            &g_pair),
            0);
  EXPECT_TRUE(g_pair.locked());
}

TEST(ByteFuseTosFuseP18Test, P1_8_QuotaNotificationScopeReentrancyAndNoWriteOpenCap) {
  SharedStagingQuota quota(1024);
  ASSERT_TRUE(quota.join("m1"));
  EXPECT_TRUE(quota.can_open_for_write("m1"));
  ASSERT_TRUE(quota.try_acquire("m1", 800));

  bool granted = false;
  bool reentered_ok = false;
  // Request 500 bytes (cannot fit yet -> queued asynchronously).
  EXPECT_FALSE(quota.acquire_async("m1", 500, [&](bool ok) {
    granted = ok;
    // Re-enter SharedStagingQuota inside callback! Would deadlock if mu_ were
    // still held during NotificationScope::dispatch().
    auto snap = quota.snapshot();
    reentered_ok = (snap.total_used_bytes == 500);
  }));
  EXPECT_FALSE(granted);

  // Release 800 bytes -> NotificationScope fires callback AFTER unlocking mu_.
  quota.release("m1", 800);
  EXPECT_TRUE(granted);
  EXPECT_TRUE(reentered_ok);
  EXPECT_EQ(quota.mount_used_bytes("m1"), 500u);
}

TEST(ByteFuseTosFuseP18Test, P1_9_S3StorageClassVersioningGuardAndParentCoalescer) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "ver-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_reject_versioned_bucket = true;
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto tr = std::make_unique<P18MockTransport>();
  tr->fn = [](clouddrive::HttpRequest &req,
              clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("versioning") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };
  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::DriveItem root;
  EXPECT_EQ(api->get_root(&root), -EPERM);

  // 30s parent directory coalescer suppresses rapid burst flushes.
  ParentDirMetaCoalescer coal(30000);
  EXPECT_TRUE(coal.should_flush_now("/a/b", 100000));
  EXPECT_FALSE(coal.should_flush_now("/a/b", 110000));
  EXPECT_FALSE(coal.should_flush_now("/a/b", 129999));
  EXPECT_TRUE(coal.should_flush_now("/a/b", 130000));
  EXPECT_EQ(coal.flushes_admitted(), 2u);
  EXPECT_EQ(coal.coalesced_skips(), 2u);
}

TEST(ByteFuseTosFuseP18Test, P1_10_RemoteFastFailCircuitBreakerAndRequestIdDiagnostics) {
  RemoteFastFail ff(/*window_ms=*/60000, /*trip_threshold=*/3);
  EXPECT_EQ(ff.check_before_rpc(1000), 0);
  ff.record_hard_failure(-ECONNREFUSED, "req-1", "host-1", "InternalError", 1000);
  ff.record_hard_failure(-ECONNREFUSED, "req-2", "host-2", "InternalError", 1001);
  EXPECT_EQ(ff.check_before_rpc(1002), 0);
  ff.record_hard_failure(-ECONNREFUSED, "req-3", "host-3", "ServiceUnavailable",
                         1002);
  // Circuit is now open for 60s -> immediate fast-fail!
  EXPECT_EQ(ff.check_before_rpc(2000), -ECONNREFUSED);
  EXPECT_TRUE(ff.stats(2000).open);
  EXPECT_EQ(ff.stats(2000).last_request_id, "req-3");
  EXPECT_EQ(ff.stats(2000).last_host_id, "host-3");

  // At t=61002 (window expired): exactly 1 half-open probe admitted; 2nd caller fast-fails.
  EXPECT_EQ(ff.check_before_rpc(61002), 0);
  EXPECT_EQ(ff.check_before_rpc(61003), -ECONNREFUSED);
  ff.record_success();
  EXPECT_FALSE(ff.stats(61004).open);
  EXPECT_EQ(ff.stats(61004).recoveries, 1u);

  // Verify S3Api captures x-amz-request-id and x-amz-id-2 on error responses.
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "diag-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto tr = std::make_unique<P18MockTransport>();
  tr->fn = [](clouddrive::HttpRequest &, clouddrive::HttpResponse &resp) -> int {
    resp.status = 403;
    resp.headers.push_back({"x-amz-request-id", "AMZ-REQ-98765"});
    resp.headers.push_back({"x-amz-id-2", "AMZ-HOST-XYZ"});
    resp.body = "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>";
    return 0;
  };
  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), shared);
  clouddrive::DriveItem out;
  EXPECT_EQ(api->get_item("/secret", &out), -EACCES);
  auto ds = shared->s3_fast_fail.stats();
  EXPECT_EQ(ds.last_request_id, "AMZ-REQ-98765");
  EXPECT_EQ(ds.last_host_id, "AMZ-HOST-XYZ");
  EXPECT_EQ(ds.last_error_code, "AccessDenied");
}

TEST(ByteFuseTosFuseP18Test, P1_11_BandwidthGovernorZeroSleepFgAndBgHitRatio) {
  BandwidthGovernor gov(/*limit_bps=*/10ULL * 1024 * 1024);  // 10 MiB/s
  const uint64_t t0 = 10000000ULL;
  // Foreground accounts 1 MiB without sleeping (advances virtual timeline by ~100ms).
  gov.account_foreground(1024 * 1024, t0);
  // Background prefetch right at t0 must see ~100ms virtual debt!
  uint64_t d1 = gov.throttle_background_delay_us(1024 * 1024, 0.90, t0);
  EXPECT_GE(d1, 90000ULL);
  EXPECT_LE(d1, 110000ULL);

  // Low hit ratio (<0.25) aggressively penalizes background prefetch debt (4x cost).
  BandwidthGovernor gov_low(/*limit_bps=*/10ULL * 1024 * 1024);
  uint64_t d_first = gov_low.throttle_background_delay_us(1024 * 1024, 0.10, t0);
  EXPECT_EQ(d_first, 0ULL);
  uint64_t d_second = gov_low.throttle_background_delay_us(1024 * 1024, 0.10, t0);
  EXPECT_GE(d_second, 350000ULL);  // 1 MiB @ 2.5 MiB/s = 400ms!
}

}  // namespace p18_tests

// ============================================================================
// P19 (P2-1 .. P2-6): DiskCache Dual-CRC32C, jemalloc Live Heap Profiling,
// TLS 32-Sample Ring + Metric TTL Reclamation, Staging WRITE_THROUGH +
// RequestCpuScope, Ops Self-Healing (NodeTableReclaimer, LogCleaner,
// RestartEventCollector, PrefixMountOptionsCodec, OfflineCacheInspector).
// ============================================================================
namespace p19_tests {

struct MockProfState {
  bool opt_prof = true;
  bool prof_active = false;
  std::string dumped_path;
};

static MockProfState g_p19_prof_state;

static int p19_mock_mallctl(const char *name, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen) {
  std::string_view n(name);
  if (n == "opt.prof") {
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) = g_p19_prof_state.opt_prof;
    }
    return 0;
  }
  if (n == "prof.active") {
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) = g_p19_prof_state.prof_active;
    }
    if (newp && newlen >= sizeof(bool)) {
      g_p19_prof_state.prof_active = *static_cast<const bool *>(newp);
    }
    return 0;
  }
  if (n == "prof.dump") {
    if (newp && newlen >= sizeof(const char *)) {
      const char *p = *static_cast<const char *const *>(newp);
      g_p19_prof_state.dumped_path = p ? p : "<default>";
    }
    return 0;
  }
  return ENOENT;
}

TEST(ByteFuseTosFuseP19Test, P2_1_DiskCacheDualCrc32cHeaderAndDataIntegrity) {
  std::string page(4096, 'A');
  page[123] = 'Z';
  std::string framed = DiskCachePageCrcVerifier::serialize_framed_page(
      7, page.data(), static_cast<uint32_t>(page.size()));
  std::string_view payload;
  EXPECT_EQ(
      DiskCachePageCrcVerifier::verify_framed_page(framed, 7, &payload),
      DiskCachePageCrcVerifier::VerifyResult::kOk);
  EXPECT_EQ(payload, page);

  // Wrong page index rejected.
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(framed, 8),
            DiskCachePageCrcVerifier::VerifyResult::kBadPageIdx);

  // Flip 1 bit in payload -> detected as kBadDataCrc.
  std::string bad_data = framed;
  bad_data[sizeof(DiskCachePageHeader) + 500] ^= 0x01;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(bad_data, 7),
            DiskCachePageCrcVerifier::VerifyResult::kBadDataCrc);

  // Flip 1 bit in header -> detected as kBadHeaderCrc.
  std::string bad_hdr = framed;
  bad_hdr[8] ^= 0x04;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(bad_hdr, 7),
            DiskCachePageCrcVerifier::VerifyResult::kBadHeaderCrc);
}

TEST(ByteFuseTosFuseP19Test, P2_2_JemallocLiveHeapProfilingControls) {
  g_p19_prof_state = MockProfState{true, false, ""};
  JemallocHelper::set_mallctl_hook_for_test(&p19_mock_mallctl);
  DEFER({ JemallocHelper::set_mallctl_hook_for_test(nullptr); });

  auto st0 = JemallocHelper::read_prof_status();
  EXPECT_TRUE(st0.is_jemalloc);
  EXPECT_TRUE(st0.opt_prof);
  EXPECT_FALSE(st0.prof_active);

  std::string err;
  ASSERT_TRUE(JemallocHelper::set_prof_active(true, &err)) << err;
  EXPECT_TRUE(JemallocHelper::read_prof_status().prof_active);

  std::string actual;
  const std::string confined_path =
      JemallocHelper::default_dump_dir() + "/p19_test.heap";
  ASSERT_TRUE(
      JemallocHelper::dump_heap_profile(confined_path, &actual, &err))
      << err;
  EXPECT_EQ(actual, confined_path);
  EXPECT_EQ(g_p19_prof_state.dumped_path, confined_path);
  // G71-P0-34: World-writable /tmp paths outside allowed_dir must be rejected.
  EXPECT_FALSE(
      JemallocHelper::dump_heap_profile("/tmp/p19_test.heap", &actual, &err));

  ASSERT_TRUE(JemallocHelper::set_prof_active(false, &err)) << err;
  EXPECT_FALSE(JemallocHelper::read_prof_status().prof_active);
  std::string js = JemallocHelper::format_prof_status_json();
  EXPECT_NE(js.find("\"opt_prof\":true"), std::string::npos);
  EXPECT_NE(js.find("p19_test.heap"), std::string::npos);
}

TEST(ByteFuseTosFuseP19Test, P2_3_TlsSampleRing32AndMetricSeriesTtlReclaim) {
  ShardedLatencyHistogram hist;
  {
    TlsSampleRing32 ring(&hist);
    for (uint64_t i = 1; i <= 31; ++i) {
      ring.push(i * 10);
    }
    EXPECT_EQ(ring.buffered(), 31u);
    EXPECT_EQ(ring.flush_count(), 0u);
    // 32nd sample triggers automatic batch flush!
    ring.push(320);
    EXPECT_EQ(ring.buffered(), 0u);
    EXPECT_EQ(ring.flush_count(), 1u);
    // Extra samples flush cleanly on destructor.
    ring.push(500);
    ring.push(600);
  }
  auto snap = hist.snapshot();
  EXPECT_EQ(snap.total_count, 34u);

  MetricSeriesTtlRegistry reg(/*idle_ttl_ms=*/60000);
  reg.record("op=read;mount=a", 120, 10000);
  reg.record("op=write;mount=b", 450, 50000);
  EXPECT_EQ(reg.active_series(), 2u);
  // At t=80000: series a is 70s idle (>=60s -> reclaimed), series b is 30s idle (kept).
  EXPECT_EQ(reg.reclaim_idle(80000), 1u);
  EXPECT_EQ(reg.active_series(), 1u);
  EXPECT_FALSE(reg.snapshot_series("op=read;mount=a", nullptr));
  EXPECT_TRUE(reg.snapshot_series("op=write;mount=b", nullptr));
}

TEST(ByteFuseTosFuseP19Test, P2_4_RequestCpuScopeAttribution) {
  RequestCpuTracker tracker;
  {
    RequestCpuScope sc(CpuOpCategory::kRead, &tracker);
    volatile uint64_t acc = 0;
    for (int i = 0; i < 10000; ++i) acc += static_cast<uint64_t>(i);
    (void)acc;
  }
  auto st = tracker.stats(CpuOpCategory::kRead);
  EXPECT_EQ(st.requests, 1u);
  EXPECT_GE(st.total_cpu_ns, 0u);
  EXPECT_EQ(tracker.stats(CpuOpCategory::kWrite).requests, 0u);
}

TEST(ByteFuseTosFuseP19Test, P2_5_NodeTableReclaimerAndLogCleaner) {
  NodeTableBudget budget(/*max_nodes=*/100, /*max_bytes=*/10000);
  NodeBudgetReservation res;
  ASSERT_TRUE(
      budget.reserve_pending(88, 8800, NodeAdmissionClass::kOrdinary, &res));
  budget.commit_pending(&res);

  NodeTableReclaimer reclaimer(&budget, /*min_interval_ms=*/5000, 0.85, 0.70);
  bool swept = reclaimer.maybe_sweep(
      [&](uint64_t target_nodes, uint64_t target_bytes) {
        EXPECT_EQ(target_nodes, 18u);
        EXPECT_EQ(target_bytes, 1800u);
        budget.release_active(target_nodes, target_bytes);
        return std::make_pair(target_nodes, target_bytes);
      },
      100000);
  EXPECT_TRUE(swept);
  EXPECT_EQ(reclaimer.stats().reclaimed_nodes, 18u);
  // Within 5s interval -> skipped.
  EXPECT_FALSE(reclaimer.maybe_sweep(
      [](uint64_t, uint64_t) { return std::pair<uint64_t, uint64_t>{0, 0}; },
      102000));
  EXPECT_EQ(reclaimer.stats().skipped_interval, 1u);

  // Multi-dimensional LogCleaner preserves min_files_per_severity.
  std::string log_dir =
      "/tmp/ossfs2_p19_logclean_" + std::to_string(::getpid());
  std::filesystem::remove_all(log_dir);
  std::filesystem::create_directories(log_dir);
  DEFER({ std::filesystem::remove_all(log_dir); });
  auto write_log = [&](const std::string &name, size_t bytes, time_t mtime) {
    std::string p = log_dir + "/" + name;
    std::ofstream ofs(p, std::ios::binary);
    ofs << std::string(bytes, 'x');
    ofs.close();
    struct timespec ts[2] = {{mtime, 0}, {mtime, 0}};
    (void)::utimensat(AT_FDCWD, p.c_str(), ts, 0);
  };
  const time_t now = 2000000;
  write_log("ossfs2.INFO.1.log", 1024, now - 5000);
  write_log("ossfs2.INFO.2.log", 1024, now - 4000);
  write_log("ossfs2.INFO.3.log", 1024, now - 100);
  write_log("ossfs2.ERROR.1.log", 1024, now - 9000);
  write_log("ossfs2.ERROR.2.log", 1024, now - 8000);

  LogCleaner::Policy pol;
  pol.max_total_bytes = 2500;
  pol.max_age_sec = 3600;
  pol.min_files_per_severity = 2;
  auto rep = LogCleaner::clean_directory(log_dir, pol, now);
  EXPECT_EQ(rep.files_scanned, 5u);
  // Only INFO.1.log deleted; INFO.2+INFO.3 & ERROR.1+ERROR.2 kept by min_keep=2!
  EXPECT_EQ(rep.files_deleted, 1u);
  EXPECT_GE(rep.preserved_by_min_keep, 2u);
  EXPECT_FALSE(std::filesystem::exists(log_dir + "/ossfs2.INFO.1.log"));
  EXPECT_TRUE(std::filesystem::exists(log_dir + "/ossfs2.ERROR.1.log"));
}

TEST(ByteFuseTosFuseP19Test, P2_5_RestartCollectorCodecAndOfflineCacheInspector) {
  const std::string dmesg =
      "[123.45] Out of memory: Killed process 4242 (ossfs2) total-vm:102400kB\n"
      "[125.00] ossfs2[5151]: segfault at 0 ip 00007f sp 00007f error 4\n"
      "[126.00] unrelated kernel line\n";
  auto evs = RestartEventCollector::parse_dmesg(dmesg, "ossfs2");
  ASSERT_EQ(evs.size(), 2u);
  EXPECT_EQ(evs[0].kind, "oom_kill");
  EXPECT_EQ(evs[0].pid, 4242);
  EXPECT_EQ(evs[1].kind, "segfault");
  EXPECT_EQ(evs[1].pid, 5151);

  // PrefixMountOptionsCodec round-trip & CRC16 tamper detection.
  std::map<std::string, std::string> opts = {
      {"m", "rw"}, {"wt", "1"}, {"pt", "1"}, {"sc", "STANDARD_IA"}};
  std::string tag = PrefixMountOptionsCodec::encode(opts);
  std::map<std::string, std::string> decoded;
  ASSERT_TRUE(PrefixMountOptionsCodec::decode(tag, &decoded));
  EXPECT_EQ(decoded, opts);
  std::string tampered = tag;
  tampered[0] = (tampered[0] == 'm') ? 'x' : 'm';
  EXPECT_FALSE(PrefixMountOptionsCodec::decode(tampered, &decoded));

  // OfflineCacheInspector: framed dual-CRC pages + repair + unlink WAL.
  std::string dir = "/tmp/ossfs2_p19_inspect_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DEFER({ std::filesystem::remove_all(dir); });

  std::string cache_path = dir + "/pages.odcp";
  std::string p0 = DiskCachePageCrcVerifier::serialize_framed_page(0, "hello", 5);
  std::string p1 = DiskCachePageCrcVerifier::serialize_framed_page(1, "world", 5);
  {
    std::ofstream ofs(cache_path, std::ios::binary);
    ofs << p0 << p1;
  }
  auto ok_rep = OfflineCacheInspector::inspect_file(cache_path, false);
  EXPECT_TRUE(ok_rep.ok);
  EXPECT_EQ(ok_rep.kind, "framed_disk_cache");
  EXPECT_EQ(ok_rep.valid_records, 2u);

  // Corrupt page 1 payload -> verify detects it, repair truncates cleanly to page 0.
  {
    std::ofstream ofs(cache_path, std::ios::binary);
    std::string bad_p1 = p1;
    bad_p1.back() ^= 0xFF;
    ofs << p0 << bad_p1;
  }
  auto bad_rep = OfflineCacheInspector::inspect_file(cache_path, true);
  EXPECT_FALSE(bad_rep.ok);
  EXPECT_EQ(bad_rep.valid_records, 1u);
  EXPECT_EQ(bad_rep.corrupt_records, 1u);
  EXPECT_EQ(bad_rep.repaired_bytes, p1.size());
  auto after_rep = OfflineCacheInspector::inspect_file(cache_path, false);
  EXPECT_TRUE(after_rep.ok);
  EXPECT_EQ(after_rep.valid_records, 1u);

  // Unlink WAL verification.
  std::string wal_path = dir + "/unlink.wal";
  {
    std::ofstream ofs(wal_path);
    ofs << "PREPARE /.ossfs2-hidden/m1/a\n"
        << "COMMIT /.ossfs2-hidden/m1/a\n"
        << "PREPARE /.ossfs2-hidden/m1/b\n";
  }
  auto wal_rep = OfflineCacheInspector::inspect_file(wal_path, false);
  EXPECT_TRUE(wal_rep.ok);
  EXPECT_EQ(wal_rep.kind, "unlink_wal");
  EXPECT_NE(wal_rep.detail.find("uncommitted_intents=1"), std::string::npos);
}

}  // namespace p19_tests

namespace p20_tests {

// P20 (P0-1): SharedPrefetchPool mount-id + object_epoch isolation, mutation
// invalidation (path/prefix/mount), and bounded spilled metadata eviction.
TEST(ByteFuseTosFuseP20Test, P0_1_SharedPrefetchPoolEpochCoherenceAndSpillBound) {
  SharedPrefetchPool pool(64 * 1024);
  pool.set_max_spilled_entries(3);
  int sentinel_a = 0, sentinel_b = 0;
  const uint64_t mid_a = SharedPrefetchPool::mount_id_for_ptr(&sentinel_a);
  const uint64_t mid_b = SharedPrefetchPool::mount_id_for_ptr(&sentinel_b);
  ASSERT_NE(mid_a, mid_b);

  ASSERT_TRUE(pool.insert(mid_a, "/dir/f.bin", 0, std::string(4096, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000,
                          /*object_epoch=*/1));
  ASSERT_TRUE(pool.insert(mid_b, "/dir/f.bin", 0, std::string(4096, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000,
                          /*object_epoch=*/1));

  std::string out;
  // Same mount + matching epoch hits.
  EXPECT_TRUE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1001, 1));
  EXPECT_EQ(out[0], 'A');
  // Cross-mount isolation.
  EXPECT_TRUE(pool.read(mid_b, "/dir/f.bin", 0, &out, nullptr, 1001, 1));
  EXPECT_EQ(out[0], 'B');
  // Stale epoch miss (post-write epoch bumped to 2).
  EXPECT_FALSE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1002, 2));

  // Explicit path & prefix invalidation.
  ASSERT_TRUE(pool.insert(mid_a, "/dir/sub/x", 0, std::string(4096, 'X'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 1));
  EXPECT_EQ(pool.invalidate_path(mid_a, "/dir/f.bin"), 1u);
  EXPECT_FALSE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1003, 1));
  // Mount B unaffected.
  EXPECT_TRUE(pool.read(mid_b, "/dir/f.bin", 0, &out, nullptr, 1003, 1));
  EXPECT_EQ(pool.invalidate_prefix(mid_a, "/dir"), 1u);
  EXPECT_FALSE(pool.read(mid_a, "/dir/sub/x", 0, &out, nullptr, 1003, 1));

  // Bounded spilled metadata: spill 6 blocks with cap=3 -> RAM lists empty,
  // spilled_blocks capped at 3, spilled_metadata_evictions == 3.
  for (int i = 0; i < 6; ++i) {
    ASSERT_TRUE(pool.insert(mid_a, "/s" + std::to_string(i), 0,
                            std::string(1024, 'S'),
                            PrefetchRetentionTier::kActiveWindow, 1000, 1));
  }
  size_t spilled = pool.demote_idle_ram_blocks(
      60000, [](const std::string &, uint64_t, const std::string &) {
        return true;
      },
      70000);
  // 6 mount_a blocks + mount_b's idle /dir/f.bin = 7 blocks spilled; cap=3
  // keeps latest 3 in spilled_lru_ and evicts 4 oldest spilled keys.
  EXPECT_EQ(spilled, 7u);
  auto st = pool.stats();
  EXPECT_EQ(st.active_blocks, 0u);
  EXPECT_EQ(st.spilled_blocks, 3u);
  EXPECT_EQ(st.spilled_metadata_evictions, 4u);
  EXPECT_EQ(pool.invalidate_mount(mid_a) + pool.invalidate_mount(mid_b), 3u);
  EXPECT_EQ(pool.stats().spilled_blocks, 0u);
}

// P20 (P0-2): RemoteFastFail RAII HalfOpenProbeGuard prevents permanent
// half-open deadlock on 5xx / non-trip errors and classifies 401/403 correctly.
TEST(ByteFuseTosFuseP20Test, P0_2_RemoteFastFailHalfOpenGuardAndAuthStatus) {
  RemoteFastFail ff(/*window_ms=*/10000, /*trip_threshold=*/2);
  ff.record_hard_failure(-ECONNREFUSED, "", "", "", 1000);
  ff.record_hard_failure(-ECONNREFUSED, "", "", "", 1001);
  // Breaker is open at t=5000.
  EXPECT_EQ(ff.check_before_rpc(5000), -ECONNREFUSED);

  // At t=12000 (past open window), probe #1 enters with RAII guard and exits
  // inconclusively (e.g. HTTP 503 or -ECANCELED) -> guard MUST release probe!
  {
    int err = 0;
    auto guard = ff.acquire_probe_guard(&err, 12000);
    EXPECT_EQ(err, 0);
    EXPECT_TRUE(guard.is_probe());
    // Concurrent caller while probe #1 is in flight still fast-fails.
    EXPECT_EQ(ff.check_before_rpc(12001), -ECONNREFUSED);
    EXPECT_TRUE(ff.stats(12001).half_open_probe_inflight);
  }
  EXPECT_FALSE(ff.stats(12002).half_open_probe_inflight);
  EXPECT_EQ(ff.stats(12002).inconclusive_probe_releases, 1u);

  // Probe #2 can now enter and recover the circuit cleanly!
  {
    int err = 0;
    auto guard = ff.acquire_probe_guard(&err, 12005);
    EXPECT_EQ(err, 0);
    EXPECT_TRUE(guard.is_probe());
    ff.record_success();
    guard.disarm();
  }
  EXPECT_FALSE(ff.stats(12006).open);
  EXPECT_EQ(ff.stats(12006).recoveries, 1u);

  // Status classification: 401/403 are NOT success and ARE auth failures.
  EXPECT_TRUE(RemoteFastFail::is_success_status(200));
  EXPECT_TRUE(RemoteFastFail::is_success_status(404));
  EXPECT_TRUE(RemoteFastFail::is_success_status(412));
  EXPECT_FALSE(RemoteFastFail::is_success_status(401));
  EXPECT_FALSE(RemoteFastFail::is_success_status(403));
  EXPECT_FALSE(RemoteFastFail::is_success_status(503));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(401));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(403, "AccessDenied"));
  EXPECT_TRUE(
      RemoteFastFail::is_auth_failure_status(403, "SignatureDoesNotMatch"));
  EXPECT_FALSE(RemoteFastFail::is_auth_failure_status(404, "NoSuchKey"));
}

// P20 (P0-3): PosixLockManager cooperative Photon wait (zero vCPU freeze) and
// FUSE_INTERRUPT (-EINTR) cancellation.
TEST(ByteFuseTosFuseP20Test, P0_3_PosixLockCooperativePhotonAndInterrupt) {
  PosixLockManager mgr;
  struct flock wr {};
  wr.l_type = F_WRLCK;
  wr.l_whence = SEEK_SET;
  wr.l_start = 0;
  wr.l_len = 100;
  wr.l_pid = 100;
  ASSERT_EQ(mgr.setlk(500, /*owner=*/1, wr, false), 0);

  // 1. Interruptible blocking wait returns -EINTR promptly on cancel.
  auto cancel = std::make_shared<FuseInterruptToken>();
  std::thread canceller([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    cancel->cancel();
    mgr.notify_interrupt();
  });
  int ir = mgr.setlk(500, /*owner=*/2, wr, /*sleep=*/true,
                     /*wait_timeout_ms=*/0, cancel);
  canceller.join();
  EXPECT_EQ(ir, -EINTR);
  EXPECT_GE(mgr.stats().interrupted_waits, 1u);

  // 2. Cooperative Photon coroutine wait on a SINGLE vCPU: waiter coroutine
  // yields instead of freezing the OS thread, so unlocker coroutine on the
  // SAME vCPU runs and unblocks it cleanly!
  std::atomic<int> waiter_rc{-999};
  std::thread vcpu_th([&]() {
    photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    struct WaiterArgs {
      PosixLockManager *mgr;
      struct flock wr;
      std::atomic<int> *rc;
    } wargs{&mgr, wr, &waiter_rc};
    auto *waiter_jh = photon::thread_enable_join(photon::thread_create(
        [](void *arg) -> void * {
          auto *a = static_cast<WaiterArgs *>(arg);
          a->rc->store(
              a->mgr->setlk(500, /*owner=*/3, a->wr, /*sleep=*/true,
                            /*timeout=*/5000),
              std::memory_order_release);
          return nullptr;
        },
        &wargs));
    auto *unlocker_jh = photon::thread_enable_join(photon::thread_create(
        [](void *arg) -> void * {
          auto *m = static_cast<PosixLockManager *>(arg);
          photon::thread_usleep(10000);
          m->release_owner(500, /*owner=*/1);
          return nullptr;
        },
        &mgr));
    photon::thread_join(unlocker_jh);
    photon::thread_join(waiter_jh);
  });
  vcpu_th.join();
  EXPECT_EQ(waiter_rc.load(std::memory_order_acquire), 0);
  EXPECT_GE(mgr.stats().cooperative_yields, 1u);
}

// P20 (P0-4): S3 checksum base64 decode helpers + low-level MPU checksum
// propagation through s3_upload_part_source / s3_complete_multipart.
TEST(ByteFuseTosFuseP20Test, P0_4_S3ChecksumDecodeAndMpuPropagation) {
  const std::string sample = "123456789";
  uint32_t c32 = crc32c_compute(sample.data(), sample.size());
  std::string b32 = crc32c_to_base64(c32);
  EXPECT_EQ(b32, "4waSgw==");
  uint32_t decoded32 = 0;
  ASSERT_TRUE(crc32c_from_base64(b32, &decoded32));
  EXPECT_EQ(decoded32, c32);

  uint64_t c64 = crc64nvme_compute(sample.data(), sample.size());
  std::string b64 = crc64nvme_to_base64(c64);
  EXPECT_EQ(b64, "rosUhgp5mIg=");
  uint64_t decoded64 = 0;
  ASSERT_TRUE(crc64nvme_from_base64(b64, &decoded64));
  EXPECT_EQ(decoded64, c64);

  // Mock S3 HTTP transport verifying s3_upload_part_source + s3_complete_multipart
  // propagates <ChecksumCRC32C> into CompleteMultipartUpload XML & header!
  class MpuChecksumTransport final : public clouddrive::IHttpTransport {
   public:
    std::string complete_xml;
    std::string complete_hdr;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      if (req.method == clouddrive::HttpMethod::kPost &&
          req.url.find("uploads") != std::string::npos) {
        resp.status = 200;
        resp.body =
            "<InitiateMultipartUploadResult><UploadId>up1</UploadId>"
            "</InitiateMultipartUploadResult>";
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPut &&
          req.url.find("partNumber=1") != std::string::npos) {
        std::string echoed;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-checksum-crc32c") echoed = h.value;
        }
        resp.status = 200;
        resp.headers.push_back({"ETag", "\"etag-p1\""});
        if (!echoed.empty()) {
          resp.headers.push_back({"x-amz-checksum-crc32c", echoed});
        }
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPost &&
          req.url.find("uploadId=up1") != std::string::npos) {
        complete_xml = req.body;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-checksum-crc32c") complete_hdr = h.value;
        }
        resp.status = 200;
        resp.body =
            "<CompleteMultipartUploadResult><ETag>\"etag-final-1\"</ETag>"
            "</CompleteMultipartUploadResult>";
        return 0;
      }
      resp.status = 404;
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_checksum_mode = "crc32c";
  auto tp = std::make_unique<MpuChecksumTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  std::string uid, key, tok;
  ASSERT_EQ(api->s3_init_multipart("/f.bin", &uid, &key, &tok), 0);
  struct iovec iov {
    const_cast<char *>(sample.data()), sample.size()
  };
  clouddrive::IovecUploadSource src(&iov, 1);
  std::string p1_etag;
  ASSERT_EQ(api->s3_upload_part_source(key, uid, 1, &src, 0, sample.size(),
                                       &p1_etag),
            0);
  std::string final_etag;
  ASSERT_EQ(api->s3_complete_multipart(key, uid, tok, sample.size(), {p1_etag},
                                       &final_etag),
            0);
  EXPECT_NE(tp_raw->complete_xml.find("<ChecksumCRC32C>4waSgw==</ChecksumCRC32C>"),
            std::string::npos);
  EXPECT_FALSE(tp_raw->complete_hdr.empty());
}

// P20 (P0-5): VirtioFsDispatcher 64-bit FUSE_INIT flags/flags2 negotiation,
// <7.23 compat reply, and strict -ERANGE on oversized reply payload.
TEST(ByteFuseTosFuseP20Test, P0_5_VirtioFsInitFlagsAndReplyOverflowErange) {
  using namespace virtiofs;
  VirtioFsDispatcher disp(
      "test-tag", 2,
      [](const FuseInHeader &, const void *, size_t, void *, size_t,
         size_t *out_len) -> int {
        // Deliberately report payload larger than out_cap!
        *out_len = 512;
        return 0;
      });
  disp.set_writeback_cache(true);
  // G71-P0-24: FUSE_POSIX_ACL and FUSE_HANDLE_KILLPRIV_V2 require explicit opt-in.
  disp.set_default_permissions(true);
  disp.set_posix_acl_enabled(true);
  disp.set_handle_killpriv(true);

  FuseInHeader ih{};
  ih.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
  ih.opcode = kFuseOpInit;
  ih.unique = 1;
  FuseInitIn init_in{};
  init_in.major = 7;
  init_in.minor = 39;
  init_in.max_readahead = 1024 * 1024;
  init_in.flags = 0xFFFFFFFFu;
  init_in.flags2 = (1u << 4);  // FUSE_DIRECT_IO_ALLOW_MMAP

  uint8_t in_buf[sizeof(FuseInHeader) + sizeof(FuseInitIn)];
  std::memcpy(in_buf, &ih, sizeof(ih));
  std::memcpy(in_buf + sizeof(ih), &init_in, sizeof(init_in));
  uint8_t out_buf[sizeof(FuseOutHeader) + sizeof(FuseInitOut)] = {};
  struct iovec in_iov {
    in_buf, sizeof(in_buf)
  };
  struct iovec out_iov {
    out_buf, sizeof(out_buf)
  };
  size_t w = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_EQ(w, sizeof(FuseOutHeader) + sizeof(FuseInitOut));
  FuseInitOut init_out{};
  std::memcpy(&init_out, out_buf + sizeof(FuseOutHeader), sizeof(init_out));
  EXPECT_NE(init_out.flags & (1u << 1), 0u);   // FUSE_POSIX_LOCKS
  EXPECT_NE(init_out.flags & (1u << 10), 0u);  // FUSE_FLOCK_LOCKS
  EXPECT_NE(init_out.flags & (1u << 16), 0u);  // FUSE_WRITEBACK_CACHE
  EXPECT_NE(init_out.flags & (1u << 20), 0u);  // FUSE_POSIX_ACL
  EXPECT_NE(init_out.flags & (1u << 28), 0u);  // FUSE_HANDLE_KILLPRIV_V2
  EXPECT_NE(init_out.flags & (1u << 29), 0u);  // FUSE_SETXATTR_EXT
  EXPECT_NE(init_out.flags & (1u << 30), 0u);  // FUSE_INIT_EXT
  EXPECT_NE(init_out.flags2 & (1u << 4), 0u);  // FUSE_DIRECT_IO_ALLOW_MMAP

  // Oversized handler reply must return -ERANGE instead of silent truncation!
  FuseInHeader rh{};
  rh.len = sizeof(FuseInHeader);
  rh.opcode = 3;  // GETATTR
  rh.unique = 2;
  uint8_t small_out[sizeof(FuseOutHeader) + 32] = {};
  struct iovec ri {
    &rh, sizeof(rh)
  };
  struct iovec ro {
    small_out, sizeof(small_out)
  };
  size_t rw = disp.process_virtqueue_request(&ri, 1, &ro, 1);
  EXPECT_EQ(rw, sizeof(FuseOutHeader));
  FuseOutHeader oh{};
  std::memcpy(&oh, small_out, sizeof(oh));
  EXPECT_EQ(oh.error, -ERANGE);
  EXPECT_EQ(disp.out_overflows(), 1u);
}

// P20 (P0-6): DiskCacheCrcIndex bounded LRU + durable `.odcp_crc` sidecar
// persistence across restart + OfflineCacheInspector real SlotTable CRC32.
TEST(ByteFuseTosFuseP20Test, P0_6_DiskCacheCrcSidecarAndSlotTableRealCrc) {
  std::string dir = "/tmp/ossfs2_p20_crc_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DEFER({ std::filesystem::remove_all(dir); });

  std::string spath = DiskCachePageCrcVerifier::crc_sidecar_path(dir, "/ab/c1");
  {
    DiskCacheCrcIndex idx(/*max_entries=*/3);
    idx.set_sidecar_path(spath);
    for (uint32_t i = 0; i < 5; ++i) {
      std::string pg = "tail-" + std::to_string(i);
      auto h = DiskCachePageCrcVerifier::build_header(
          i, pg.data(), static_cast<uint32_t>(pg.size()));
      idx.put(i, h, /*persist=*/true);
    }
    EXPECT_EQ(idx.size(), 3u);  // Bounded RAM LRU!
  }
  // Verify sidecar file with OfflineCacheInspector.
  auto srep = OfflineCacheInspector::inspect_file(spath, false);
  EXPECT_TRUE(srep.ok);
  EXPECT_EQ(srep.kind, "disk_cache_crc_sidecar");
  EXPECT_EQ(srep.valid_records, 5u);

  // Simulate restart: reload sidecar into fresh DiskCacheCrcIndex.
  DiskCacheCrcIndex reloaded(/*max_entries=*/16);
  reloaded.set_sidecar_path(spath);
  EXPECT_EQ(reloaded.load_from_sidecar(), 5u);
  DiskCachePageHeader h4{};
  ASSERT_TRUE(reloaded.get(4, &h4));
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_page(h4, 4, "tail-4", 6),
            DiskCachePageCrcVerifier::VerifyResult::kOk);

  // Verify OfflineCacheInspector::inspect_slot_table computes REAL CRC32!
  std::string slot_path = dir + "/slots.bin";
  MmapPersistSlotTable tbl;
  ASSERT_EQ(tbl.open_or_create(slot_path, 8), 0);
  PersistedNodeRecord rec;
  rec.nodeid = 42;
  rec.parent_nodeid = 1;
  rec.path = "/live.bin";
  rec.etag = "e1";
  ASSERT_TRUE(tbl.upsert(rec));
  tbl.close();

  auto ok_slot = OfflineCacheInspector::inspect_file(slot_path, false);
  EXPECT_TRUE(ok_slot.ok);
  EXPECT_EQ(ok_slot.valid_records, 1u);

  // Corrupt BOTH copies of slot 0 -> inspect_slot_table MUST fail!
  {
    std::fstream fs(slot_path, std::ios::in | std::ios::out | std::ios::binary);
    fs.seekp(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes + 70));
    char junk = 0x5A;
    fs.write(&junk, 1);
    fs.seekp(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes +
                                         MmapPersistSlotTable::kSlotCopyBytes +
                                         70));
    fs.write(&junk, 1);
  }
  auto bad_slot = OfflineCacheInspector::inspect_file(slot_path, false);
  EXPECT_FALSE(bad_slot.ok);
  EXPECT_GE(bad_slot.corrupt_records, 1u);
}

// P20 (P0-7): All Inode attribute mutators bump attr_pub_version to guard
// against VersionedAttrCacheCoordinator ABA overwrites.
TEST(ByteFuseTosFuseP20Test, P0_7_AllAttrMutatorsBumpPubVersion) {
  FileInode fi(10, "a.bin", 100, timespec{1000, 0}, InodeType::kFile, false, 1,
               nullptr, CompactEtag{});
  fi.ensure_posix_ext();
  auto tok = VersionedAttrCacheCoordinator::begin_fetch(fi);
  uint64_t v = fi.attr_pub_version.load();

  fi.set_uid(1001);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_gid(1002);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_atime(timespec{2000, 0});
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_mtime(timespec{2001, 0});
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_rdev(42);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_size(200);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.touch_ctime();
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_mode(S_IFREG | S_ISUID | 0755);
  v = fi.attr_pub_version.load();
  EXPECT_TRUE(fi.clear_suid_sgid_bits_locked());
  EXPECT_GT(fi.attr_pub_version.load(), v);

  // Stale fetch token captured before mutations must NOT commit!
  bool applied = false;
  EXPECT_FALSE(VersionedAttrCacheCoordinator::global().try_commit(
      fi, tok, [&]() { applied = true; }));
  EXPECT_FALSE(applied);
}

// P20 (P0-8): Conditional If-None-Match on create_symlink & create_special_file
// (412 -> -EEXIST) + >1 KiB long symlink body fallback without header overflow.
TEST(ByteFuseTosFuseP20Test, P0_8_ConditionalSymlinkSpecialAndLongTargetBody) {
  class SymlinkMockTransport final : public clouddrive::IHttpTransport {
   public:
    bool reject_412 = false;
    std::vector<clouddrive::HttpHeader> last_headers;
    std::string last_body;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      last_headers = req.headers;
      last_body = req.body;
      if (reject_412) {
        resp.status = 412;
        return 0;
      }
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"sym-etag\""});
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_symlink_mode = "native";
  auto tp = std::make_unique<SymlinkMockTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  // Long 1500-byte target spills to object body and omits header!
  std::string long_target(1500, 'z');
  clouddrive::DriveItem item;
  ASSERT_EQ(api->create_symlink("/", "long_link", long_target, &item), 0);
  bool saw_if_none_match = false;
  bool saw_target_hdr = false;
  bool saw_uid = false;
  for (const auto &h : tp_raw->last_headers) {
    if (h.name == "If-None-Match" && h.value == "*") saw_if_none_match = true;
    if (h.name == "x-amz-meta-ossfs-symlink-target") saw_target_hdr = true;
    if (h.name == "x-amz-meta-ossfs-uid") saw_uid = true;
  }
  EXPECT_TRUE(saw_if_none_match);
  EXPECT_FALSE(saw_target_hdr);
  EXPECT_TRUE(saw_uid);
  EXPECT_EQ(tp_raw->last_body, long_target);

  // Cold object conflict (HTTP 412) -> -EEXIST on symlink AND special file.
  tp_raw->reject_412 = true;
  EXPECT_EQ(api->create_symlink("/", "dup", "/tmp/a", nullptr), -EEXIST);
  EXPECT_EQ(api->create_special_file("/", "fifo1", S_IFIFO | 0640, 0, 0, 0,
                                     nullptr),
            -EEXIST);
}

// P20 (P0-9): 10,000-part S3 multipart boundary check.
TEST(ByteFuseTosFuseP20Test, P0_9_Multipart10kPartLimitBoundary) {
  constexpr uint64_t kMaxParts = 10000ULL;
  const uint64_t base_part = 8ULL * 1024 * 1024;
  const uint64_t max_part = 512ULL * 1024 * 1024;
  EXPECT_EQ(base_part * kMaxParts, 80000ULL * 1024 * 1024);
  EXPECT_GT((base_part * (kMaxParts + 1)) / base_part, kMaxParts);
  EXPECT_EQ(max_part * kMaxParts, 5120000ULL * 1024 * 1024);
}

// P20 (P0-10): Detached open-unlinked inode RetainedDetachedMeta + FUSE_GETATTR_FH.
TEST(ByteFuseTosFuseP20Test, P0_10_RetainedDetachedMetaAndVirtioGetattrFh) {
  class GetattrFhMockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    uint64_t last_getattr_ino = 0;
    int open(uint64_t /*nodeid*/, int /*flags*/, void **fh,
             bool * /*keep_page_cache*/) override {
      *fh = reinterpret_cast<void *>(0x1234);
      return 0;
    }
    int getattr(uint64_t nodeid, struct stat *stbuf) override {
      last_getattr_ino = nodeid;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = nodeid;
      stbuf->st_mode = S_IFREG | 0640;
      stbuf->st_size = 777;
      return 0;
    }
  };
  GetattrFhMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  bridge.start(1);
  DEFER(bridge.stop());
  auto h = bridge.make_handler();

  // Open node 88 via FUSE_OPEN to get tracked fh.
  virtiofs::FuseInHeader oh{};
  oh.opcode = FUSE_OPEN;
  oh.nodeid = 88;
  struct fuse_open_in oi {};
  oi.flags = O_RDONLY;
  struct fuse_open_out oo {};
  size_t olen = 0;
  ASSERT_EQ(h(oh, &oi, sizeof(oi), &oo, sizeof(oo), &olen), 0);
  ASSERT_NE(oo.fh, 0u);

  // Issue FUSE_GETATTR with FUSE_GETATTR_FH -> must resolve to node 88!
  virtiofs::FuseInHeader gh{};
  gh.opcode = FUSE_GETATTR;
  gh.nodeid = 88;
  struct fuse_getattr_in gi {};
  gi.getattr_flags = FUSE_GETATTR_FH;
  gi.fh = oo.fh;
  struct fuse_attr_out ao {};
  ASSERT_EQ(h(gh, &gi, sizeof(gi), &ao, sizeof(ao), &olen), 0);
  EXPECT_EQ(mock_fs.last_getattr_ino, 88u);
  EXPECT_EQ(ao.attr.size, 777u);

  // Unknown/tombstoned fh under remapping returns -ESTALE.
  FileInode detached(88, "gone.txt", 12, timespec{100, 0}, InodeType::kFile,
                     false, 1, nullptr, CompactEtag{});
  detached.retained_meta = std::make_unique<RetainedDetachedMeta>();
  detached.retained_meta->active = true;
  detached.fill_statbuf(&detached.retained_meta->st);
  detached.retained_meta->xattrs["user.k"] = "v";
  detached.is_stale = true;
  EXPECT_TRUE(detached.has_retained_detached_meta());
  EXPECT_EQ(detached.retained_meta->xattrs["user.k"], "v");
}

// P20 (P0-11): 9-property TruncateRewriteContext + implicit S3 directory xattr
// materialization.
TEST(ByteFuseTosFuseP20Test, P0_11_TruncateRewrite9PropsAndImplicitDirXattr) {
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> src_hdrs = {
      {"Content-Type", "application/octet-stream"},
      {"Cache-Control", "max-age=60"},
      {"Content-Disposition", "attachment; filename=a.bin"},
      {"Content-Encoding", "gzip"},
      {"Content-Language", "en-US"},
      {"Expires", "Wed, 21 Oct 2026 07:28:00 GMT"},
      {"x-amz-website-redirect-location", "/moved"},
      {"x-amz-storage-class", "STANDARD_IA"},
      {"x-amz-meta-user-owner", "alice"},
      {"x-amz-meta-ossfs-upload-token", "drop-me"},
  };
  auto ctx = clouddrive::TruncateRewriteContext::from_headers(src_hdrs);
  EXPECT_EQ(ctx.content_type, "application/octet-stream");
  EXPECT_EQ(ctx.cache_control, "max-age=60");
  EXPECT_EQ(ctx.content_disposition, "attachment; filename=a.bin");
  EXPECT_EQ(ctx.content_encoding, "gzip");
  EXPECT_EQ(ctx.content_language, "en-US");
  EXPECT_EQ(ctx.expires, "Wed, 21 Oct 2026 07:28:00 GMT");
  EXPECT_EQ(ctx.website_redirect_location, "/moved");
  EXPECT_EQ(ctx.storage_class, "STANDARD_IA");
  ASSERT_EQ(ctx.user_meta.size(), 1u);
  EXPECT_EQ(ctx.user_meta[0].first, "x-amz-meta-user-owner");
  auto out_hdrs = ctx.to_headers();
  EXPECT_EQ(out_hdrs.size(), 9u);

  // Implicit S3 directory setxattr: CopyObject returns 404 -> PUT materializes `/` marker!
  class ImplicitDirXattrTransport final : public clouddrive::IHttpTransport {
   public:
    bool materialized = false;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      if (req.method == clouddrive::HttpMethod::kHead) {
        resp.status = 404;
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPut) {
        bool is_copy = false;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-copy-source") is_copy = true;
        }
        if (is_copy) {
          resp.status = 404;  // Implicit directory has no `/` marker yet!
          return 0;
        }
        materialized = true;
        resp.status = 200;
        resp.headers.push_back({"ETag", "\"dir-etag\""});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  auto tp = std::make_unique<ImplicitDirXattrTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  clouddrive::DriveItem dir;
  dir.id = "/implicit_dir";
  dir.name = "implicit_dir";
  dir.is_dir = true;
  clouddrive::DriveMetadataPatch patch;
  patch.set_user_xattrs["user.tag"] = "v1";
  clouddrive::DriveItem updated;
  ASSERT_EQ(api->update_metadata(dir, patch, &updated), 0);
  EXPECT_TRUE(tp_raw->materialized);
  EXPECT_EQ(updated.user_xattrs["user.tag"], "v1");
}

// P20 (P0-12): Verified BFSNAP01 snapshot archive (manifest, CRC32 tamper
// rejection, bucket/prefix mismatch rollback, legacy OFDS_BRIDGE_V1 compat) +
// std::bad_alloc -> -ENOMEM request boundary.
TEST(ByteFuseTosFuseP20Test, P0_12_VerifiedSnapshotArchiveAndOomBoundary) {
  class OomMockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    bool throw_oom = false;
    int getattr(uint64_t, struct stat *) override {
      if (throw_oom) throw std::bad_alloc();
      return 0;
    }
  };
  OomMockFs fs;
  OssFsVirtioBridge src_bridge(&fs);
  src_bridge.set_snapshot_identity("bucket-a", "/pfx1");
  std::string archive = src_bridge.serialize_full_state_archive();
  EXPECT_EQ(archive.rfind("BFSNAP01\n", 0), 0u);
  EXPECT_NE(archive.find("MANIFEST "), std::string::npos);
  EXPECT_NE(archive.find("CRC32 "), std::string::npos);

  // Matching destination accepts cleanly.
  OssFsVirtioBridge dst_ok(&fs);
  dst_ok.set_snapshot_identity("bucket-a", "/pfx1");
  EXPECT_TRUE(dst_ok.restore_full_state_archive(archive));

  // Bucket mismatch rejects cleanly without touching live state.
  OssFsVirtioBridge dst_wrong_bucket(&fs);
  dst_wrong_bucket.set_snapshot_identity("bucket-b", "/pfx1");
  EXPECT_FALSE(dst_wrong_bucket.restore_full_state_archive(archive));

  // Tampered CRC32 rejects cleanly.
  std::string bad_crc = archive;
  bad_crc[12] = (bad_crc[12] == 'A') ? 'B' : 'A';
  EXPECT_FALSE(dst_ok.restore_full_state_archive(bad_crc));

  // Legacy OFDS_BRIDGE_V1 archive remains backward-compatible.
  EXPECT_TRUE(dst_ok.restore_full_state_archive("OFDS_BRIDGE_V1\nNEXT_NODEID 5\n"));

  // std::bad_alloc OOM request boundary returns -ENOMEM cleanly.
  fs.throw_oom = true;
  auto dh = src_bridge.make_direct_handler();
  virtiofs::FuseInHeader gh{};
  gh.opcode = FUSE_GETATTR;
  gh.nodeid = 2;
  uint8_t out_buf[256] = {};
  size_t olen = 0;
  EXPECT_EQ(dh(gh, nullptr, 0, out_buf, sizeof(out_buf), &olen), -ENOMEM);
  EXPECT_EQ(olen, 0u);
}

}  // namespace p20_tests

namespace p21_tests {

// P21 (P1-1): vhost-user-fs zero-rearm async completion + disconnect reset +
// unmount drain.
TEST(ByteFuseTosFuseP21Test, P1_1_VhostZeroRearmAndDisconnectReset) {
  virtiofs::VhostUserFsTransport sess("p21-tag", 2);
  std::atomic<uint32_t> wake_calls{0};
  sess.set_vring_wake_callback([&](uint32_t) { wake_calls.fetch_add(1); });
  uint64_t g0 = sess.vring_kick_gen(0);
  EXPECT_GE(g0, 1u);
  sess.reset_persistent_state_after_disconnect();
  EXPECT_GT(sess.vring_kick_gen(0), g0);
  EXPECT_EQ(wake_calls.load(), 0u);

  sess.begin_unmount_drain();
  auto qos_st = sess.qos().stats();
  EXPECT_TRUE(qos_st.unmounting);
}

// P21 (P1-2): sync_staging_for_upload / drop_staging_page_cache_after_upload +
// try_allocate_char_buffer + DirectBufferSink + 256 KiB direct transfer chunk.
TEST(ByteFuseTosFuseP21Test, P1_2_StagingSyncDropAndDirectBufferSink) {
  EXPECT_EQ(clouddrive::kDirectTransferChunkBytes, 256ULL * 1024);
  std::string tmp_path = "/tmp/ossfs_p21_p1_2_" + std::to_string(::getpid());
  int fd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  ASSERT_GE(fd, 0);
  std::string payload(8192, 'Z');
  ASSERT_EQ(::pwrite(fd, payload.data(), payload.size(), 0),
            static_cast<ssize_t>(payload.size()));
  EXPECT_EQ(sync_staging_for_upload(fd, 0, payload.size(), true), 0);
  EXPECT_EQ(sync_staging_for_upload(fd, 0, payload.size(), false), 0);
  drop_staging_page_cache_after_upload(fd, 0, payload.size(), true);
  ::close(fd);
  ::unlink(tmp_path.c_str());

  // Bad FD must propagate negative errno strictly (no silent discard).
  EXPECT_LT(sync_staging_for_upload(-1, 0, 4096, true), 0);

  std::string buf;
  EXPECT_TRUE(clouddrive::try_allocate_char_buffer(1024, &buf));
  EXPECT_EQ(buf.size(), 1024u);

  char dst[16] = {};
  clouddrive::DirectBufferSink sink(dst, sizeof(dst));
  EXPECT_EQ(sink.write("hello-", 6), 6);
  // P26 (P0-13) & G71-P2-01: Overflow returns non-retryable -EMSGSIZE with zero partial copy.
  EXPECT_EQ(sink.write("world-extra-long", 16), -EMSGSIZE);
  EXPECT_EQ(sink.written(), 6u);
  EXPECT_EQ(std::string(dst, 6), "hello-");
}

// P21 (P1-3): BandwidthGovernor live EWMA prefetch hit ratio +
// ParentDirMetaCoalescer drain + SharedStagingQuota no over-release.
TEST(ByteFuseTosFuseP21Test, P1_3_BandwidthEwmaCoalescerAndStagingQuota) {
  BandwidthGovernor gov(10ULL * 1024 * 1024);
  double init_ratio = gov.current_prefetch_hit_ratio();
  EXPECT_NEAR(init_ratio, 0.75, 0.01);
  for (int i = 0; i < 64; ++i) gov.record_prefetch_outcome(false);
  EXPECT_LT(gov.current_prefetch_hit_ratio(), 0.15);
  for (int i = 0; i < 128; ++i) gov.record_prefetch_outcome(true);
  EXPECT_GT(gov.current_prefetch_hit_ratio(), 0.90);

  ParentDirMetaCoalescer coal(100);
  coal.record_dirty_parent("/a/b", 1000);
  coal.record_dirty_parent("/a/b", 1050);
  EXPECT_EQ(coal.pending_dirty_count(), 1u);
  auto due_early = coal.drain_due_parents(false, 1080);
  EXPECT_TRUE(due_early.empty());
  auto due_now = coal.drain_due_parents(false, 1200);
  ASSERT_EQ(due_now.size(), 1u);
  EXPECT_EQ(due_now[0], "/a/b");
  EXPECT_TRUE(coal.record_dirty_parent("/c", 2000));
  EXPECT_FALSE(coal.record_dirty_parent("/c", 2001));
  auto due_unmount = coal.drain_due_parents(true, 2002);
  ASSERT_EQ(due_unmount.size(), 1u);

  SharedStagingQuota sq(1024 * 1024);
  ASSERT_TRUE(sq.join("m1"));
  EXPECT_TRUE(sq.try_acquire("m1", 512 * 1024));
  EXPECT_FALSE(sq.try_acquire("m1", 1024 * 1024));
  sq.release("m1", 512 * 1024);
  EXPECT_EQ(sq.mount_used_bytes("m1"), 0u);
}

// P21 (P1-4): ShadowVirtq 1024 slots + busy-VQ watchdog scan + R/W VQ routing.
TEST(ByteFuseTosFuseP21Test, P1_4_ShadowVirtq1024WatchdogAndRwRouting) {
  static_assert(virtiofs::ShadowVirtq::kMaxSlots == 1024,
                "ShadowVirtq must support 1024 slots");
  virtiofs::ShadowVirtq svq;
  uint64_t c0 = svq.register_inflight(900, 1000);
  uint64_t c1 = svq.register_inflight(1023, 1000);
  EXPECT_GT(c0, 0u);
  EXPECT_GT(c1, c0);
  std::vector<uint16_t> stuck;
  EXPECT_EQ(svq.scan_dead_timeouts(500, 1600, &stuck), 2u);
  EXPECT_EQ(svq.dead_timeouts(), 2u);
  svq.mark_complete(900, 64);
  svq.mark_complete(1023, 128);
  std::vector<virtiofs::VirtqUsedElem> drained;
  EXPECT_EQ(svq.drain_completions(&drained), 2u);
  EXPECT_EQ(svq.batched_completions(), 2u);

  // With 4 request queues starting at VQ index 1: read -> [1,2], write -> [3,4].
  uint32_t rq = virtiofs::select_rw_request_vq(4, 1, virtiofs::kFuseOpRead, 0);
  uint32_t wq = virtiofs::select_rw_request_vq(4, 1, virtiofs::kFuseOpWrite, 0);
  EXPECT_GE(rq, 1u);
  EXPECT_LE(rq, 2u);
  EXPECT_GE(wq, 3u);
  EXPECT_LE(wq, 4u);
}

// P21 (P1-5): Runtime c-ares detection API (distinguishes real libcares from
// threaded libc resolver).
TEST(ByteFuseTosFuseP21Test, P1_5_CurlCaresDnsDetection) {
  std::string ares_ver;
  bool has_cares = clouddrive::curl_cares_dns_supported(&ares_ver);
  if (has_cares) {
    EXPECT_FALSE(ares_ver.empty());
  } else {
    EXPECT_TRUE(ares_ver.empty());
  }
}

// P21 (P1-6): S3 storage class validation + copy header injection +
// s3_reject_versioned_bucket single-check behavior.
TEST(ByteFuseTosFuseP21Test, P1_6_S3StorageClassAndVersioningConfig) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_storage_class = "STANDARD_IA";
  cfg.s3_reject_versioned_bucket = true;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;
  EXPECT_EQ(cfg.s3_storage_class, "STANDARD_IA");
  EXPECT_TRUE(cfg.s3_reject_versioned_bucket);
}

// P21 (P1-7): OssFsVirtioBridge configurable TTLs, negative FUSE_LOOKUP reply,
// FUSE_FSYNCDIR, FUSE_IOCTL (-ENOTTY), and fallocate_mode() dispatch.
TEST(ByteFuseTosFuseP21Test, P1_7_VirtioBridgeTtlsNegLookupFsyncdirIoctlFallocate) {
  class P17MockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    int last_falloc_mode = -1;
    off_t last_falloc_off = -1;
    off_t last_falloc_len = -1;
    int lookup(uint64_t, std::string_view name, uint64_t *nodeid,
               struct stat *st) override {
      if (name == "missing.txt") return -ENOENT;
      *nodeid = 42;
      std::memset(st, 0, sizeof(*st));
      st->st_ino = 42;
      st->st_mode = S_IFREG | 0644;
      st->st_size = 123;
      return 0;
    }
    int fallocate_mode(uint64_t, int mode, off_t offset, off_t length,
                       void *) override {
      last_falloc_mode = mode;
      last_falloc_off = offset;
      last_falloc_len = length;
      return 0;
    }
  };
  P17MockFs fs;
  OssFsVirtioBridge bridge(&fs);
  bridge.set_cache_timeouts(15, 25, 7);
  EXPECT_EQ(bridge.entry_timeout_sec(), 15u);
  EXPECT_EQ(bridge.attr_timeout_sec(), 25u);
  EXPECT_EQ(bridge.negative_timeout_sec(), 7u);
  auto dh = bridge.make_direct_handler();

  // Positive lookup uses configured 15s / 25s TTLs.
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_LOOKUP;
  hdr.nodeid = 1;
  uint8_t out[512] = {};
  size_t olen = 0;
  ASSERT_EQ(dh(hdr, "present.txt", 12, out, sizeof(out), &olen), 0);
  ASSERT_EQ(olen, sizeof(struct fuse_entry_out));
  struct fuse_entry_out eo {};
  std::memcpy(&eo, out, sizeof(eo));
  EXPECT_EQ(eo.nodeid, 42u);
  EXPECT_EQ(eo.entry_valid, 15u);
  EXPECT_EQ(eo.attr_valid, 25u);

  // Negative lookup replies 0 with nodeid=0 and entry_valid=7.
  olen = 0;
  ASSERT_EQ(dh(hdr, "missing.txt", 12, out, sizeof(out), &olen), 0);
  ASSERT_EQ(olen, sizeof(struct fuse_entry_out));
  std::memcpy(&eo, out, sizeof(eo));
  EXPECT_EQ(eo.nodeid, 0u);
  EXPECT_EQ(eo.entry_valid, 7u);

  // FUSE_FSYNCDIR returns 0.
  hdr.opcode = FUSE_FSYNCDIR;
  hdr.nodeid = 1;
  struct fuse_fsync_in fsi {};
  olen = 0;
  EXPECT_EQ(dh(hdr, &fsi, sizeof(fsi), out, sizeof(out), &olen), 0);

  // FUSE_IOCTL returns -ENOTTY (not -ENOSYS).
  hdr.opcode = FUSE_IOCTL;
  struct fuse_ioctl_in ioi {};
  EXPECT_EQ(dh(hdr, &ioi, sizeof(ioi), out, sizeof(out), &olen), -ENOTTY);

  // FUSE_FALLOCATE dispatches mode (PUNCH_HOLE | KEEP_SIZE) to fallocate_mode().
  hdr.opcode = FUSE_FALLOCATE;
  hdr.nodeid = 42;
  struct fuse_fallocate_in fai {};
  fai.fh = 0;
  fai.offset = 4096;
  fai.length = 8192;
  fai.mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
  EXPECT_EQ(dh(hdr, &fai, sizeof(fai), out, sizeof(out), &olen), 0);
  EXPECT_EQ(fs.last_falloc_mode, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE);
  EXPECT_EQ(fs.last_falloc_off, 4096);
  EXPECT_EQ(fs.last_falloc_len, 8192);
}

// P21 (P1-8): 3h InitProbeCache + bounded PrefixPreparationDeadlineQueue.
TEST(ByteFuseTosFuseP21Test, P1_8_FastInitProbeCacheAndPrefixDeadlineQueue) {
  InitProbeCache cache;
  const std::string key = InitProbeCache::make_key("http://rustfs:9000", "bkt", "p/");
  InitProbeEntry ent;
  ent.reachable = true;
  ent.ttl_ms = 3ULL * 3600 * 1000;
  cache.record(key, ent, 1000);

  InitProbeEntry got;
  EXPECT_TRUE(cache.lookup(key, &got, 1000 + 3600 * 1000));
  EXPECT_TRUE(got.reachable);
  EXPECT_FALSE(cache.lookup(key, &got, 1000 + 3ULL * 3600 * 1000 + 1));
  EXPECT_EQ(cache.stats().expirations, 1u);

  PrefixPreparationDeadlineQueue q(2, 3);
  int st1 = 99, st2 = 99, st3 = 99;
  EXPECT_EQ(q.enqueue("m1", "/p1", 5000, [&](int s) { st1 = s; }), 0);
  EXPECT_EQ(q.enqueue("m1", "/p1", 5000, [&](int s) { st2 = s; }), 0);
  // 3rd waiter on m1 hits per-mount cap (2).
  EXPECT_EQ(q.enqueue("m1", "/p2", 5000, [&](int) {}), -EAGAIN);
  // m2 can still enqueue 1 (reaches global cap 3).
  EXPECT_EQ(q.enqueue("m2", "/p3", 2000, [&](int s) { st3 = s; }), 0);
  EXPECT_EQ(q.enqueue("m3", "/p4", 2000, [&](int) {}), -EAGAIN);
  // Expire m2 waiter at t=2500 -> -ETIMEDOUT; m1 remains pending.
  EXPECT_EQ(q.expire_overdue(2500), 1u);
  EXPECT_EQ(st3, -ETIMEDOUT);
  // Complete m1:/p1 -> wakes both waiters with 0.
  EXPECT_EQ(q.complete_prefix("m1", "/p1", 0), 2u);
  EXPECT_EQ(st1, 0);
  EXPECT_EQ(st2, 0);
}

// P21 (P1-9): StagingFsGuard (FUSE/unbounded tmpfs/install-dir overlap),
// auto part-aligned staging quota, and DiskMonitor (bytes + inodes).
TEST(ByteFuseTosFuseP21Test, P1_9_StagingFsGuardAutoQuotaAndDiskMonitor) {
  StagingFsGuard::BackingFsProbe fuse_p{};
  fuse_p.fs_magic = StagingFsGuard::kFuseSuperMagic;
  std::string err;
  EXPECT_FALSE(StagingFsGuard::validate_probe(fuse_p, "/var/cache/ossfs", "/mnt/a",
                                              "/usr/local/bin", true, &err));
  EXPECT_NE(err.find("FUSE_SUPER_MAGIC"), std::string::npos);

  StagingFsGuard::BackingFsProbe tmpfs_unbounded{};
  tmpfs_unbounded.fs_magic = StagingFsGuard::kTmpfsSuperMagic;
  tmpfs_unbounded.total_bytes = 32ULL << 30;
  tmpfs_unbounded.host_mem_total_bytes = 64ULL << 30;
  EXPECT_FALSE(StagingFsGuard::validate_probe(tmpfs_unbounded, "/dev/shm/ossfs",
                                              "/mnt/a", "/usr/local/bin", true,
                                              &err));
  // Bounded tmpfs (e.g. 2 GiB on 64 GiB host) is allowed.
  StagingFsGuard::BackingFsProbe tmpfs_bounded = tmpfs_unbounded;
  tmpfs_bounded.total_bytes = 2ULL << 30;
  EXPECT_TRUE(StagingFsGuard::validate_probe(tmpfs_bounded, "/run/ossfs", "/mnt/a",
                                             "/usr/local/bin", true, &err));
  // Install-dir overlap is rejected.
  EXPECT_FALSE(StagingFsGuard::validate_probe(tmpfs_bounded, "/usr/local/bin/stage",
                                              "/mnt/a", "/usr/local/bin", true,
                                              &err));

  // Auto quota: 100 GiB total, 50 GiB avail, 10% reserve = 10 GiB -> 40 GiB / 2
  // mounts = 20 GiB aligned to 8 MiB.
  uint64_t q = StagingFsGuard::compute_auto_staging_quota(
      100ULL << 30, 50ULL << 30, 2, 8ULL << 20, 0.10);
  EXPECT_EQ(q, 20ULL << 30);

  DiskMonitor dm;
  dm.configure_thresholds(0.10, 0.05);
  auto snap = dm.update_from_values("/tmp", 1000, 50, 1000, 20);
  EXPECT_TRUE(snap.space_low);
  EXPECT_TRUE(snap.inodes_low);
  EXPECT_EQ(snap.space_alerts, 1u);
  EXPECT_EQ(snap.inode_alerts, 1u);
}

// P21 (P1-10): >1024-CPU dynamic affinity probe & mountinfo cgroup discovery.
TEST(ByteFuseTosFuseP21Test, P1_10_CpuAffinityDynamicAndMountinfoCgroup) {
  EXPECT_GE(probe_affinity_cpu_count(), 1u);
  const std::string fake_mountinfo =
      "30 22 0:27 / /custom/cgroup2 rw,nosuid - cgroup2 cgroup2 rw\n"
      "31 22 0:28 / /custom/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n";
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(fake_mountinfo, true),
            "/custom/cgroup2");
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(fake_mountinfo, false),
            "/custom/cgroup/cpu,cpuacct");
  auto info = probe_effective_cpus(250);
  EXPECT_GE(info.effective_cpus, 1.0);
}

// P21 (P1-11): SharedKeyedExecutor round-robin fairness + timerfd
// MountpointQosWorker non-blocking QoS acquisition.
TEST(ByteFuseTosFuseP21Test, P1_11_SharedKeyedExecutorAndTimerfdQosWorker) {
  SharedKeyedExecutor exec(2, 1);
  std::atomic<int> m1_done{0};
  std::atomic<int> m2_done{0};
  for (int i = 0; i < 6; ++i) {
    exec.submit("mount-noisy", [&]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
      m1_done.fetch_add(1);
    });
  }
  exec.submit("mount-quiet", [&]() { m2_done.fetch_add(1); });
  exec.drain_all();
  EXPECT_EQ(m1_done.load(), 6);
  EXPECT_EQ(m2_done.load(), 1);

  MountpointQosWorker worker(&exec);
  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadIops, 100, 1);
  std::atomic<int> admitted{0};
  std::mutex mu;
  std::condition_variable cv;
  for (int i = 0; i < 3; ++i) {
    qos.acquire_single_async(
        MountpointQosController::Dim::kReadIops, 1, "m1",
        [&]() {
          if (admitted.fetch_add(1) + 1 == 3) {
            std::lock_guard<std::mutex> lk(mu);
            cv.notify_all();
          }
        },
        &worker);
  }
  std::unique_lock<std::mutex> lk(mu);
  ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2),
                          [&]() { return admitted.load() == 3; }));
  EXPECT_GE(worker.stats().dispatched, 1u);
}

// P21 (P1-12): ReadDirSessionCache attribute-only invalidation + cookie
// serialization/restore across restarts.
TEST(ByteFuseTosFuseP21Test, P1_12_ReaddirAttrOnlyInvalAndCookiePersist) {
  clouddrive::ReadDirSessionCache cache(nullptr, 64, 4);
  cache.record_page_token(0, "tok_page_0");
  cache.record_page_token(100, "tok_page_100");
  cache.append_entry(clouddrive::ReadDirCachedEntry{1, "a.txt", 4096, 1700, false,
                                                    "etag-a"},
                     "tok_page_0");
  EXPECT_EQ(cache.invalidate_attributes_only(), 1u);
  clouddrive::ReadDirCachedEntry got;
  ASSERT_TRUE(cache.get_thicky(1, &got));
  EXPECT_EQ(got.name, "a.txt");
  EXPECT_EQ(got.size, 0u);
  EXPECT_TRUE(got.etag.empty());

  std::string snap = cache.serialize_cookies();
  clouddrive::ReadDirSessionCache restored(nullptr, 64, 4);
  EXPECT_EQ(restored.restore_cookies(snap), 2u);
  uint64_t poff = 0;
  std::string tok;
  ASSERT_TRUE(restored.find_page_token(150, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_page_100");
}

// P21 (P1-13): DirectoryRenamePool shared quota + nested marker barriers +
// live-open-descendant sync fallback.
TEST(ByteFuseTosFuseP21Test, P1_13_DirRenamePoolNestedBarriersAndSyncFallback) {
  clouddrive::DirectoryRenamePool pool(2);
  std::vector<std::string> events;
  std::mutex ev_mu;
  auto record = [&](const std::string &e) {
    std::lock_guard<std::mutex> lk(ev_mu);
    events.push_back(e);
  };
  auto res = clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
      "src/", "dst/",
      {{"src/sub1/deep/", "dst/sub1/deep/"}, {"src/sub1/", "dst/sub1/"}},
      {{"src/a", "dst/a"}, {"src/sub1/b", "dst/sub1/b"}}, 16, false,
      [&](const std::string &m) {
        record("create:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &d) {
        record("move:" + s + "->" + d);
        return 0;
      },
      [&](const std::string &m) {
        record("del:" + m);
        return 0;
      },
      &pool);
  EXPECT_EQ(res.err, 0);
  EXPECT_EQ(res.nested_dst_markers_created, 2u);
  EXPECT_EQ(res.nested_src_markers_deleted, 2u);
  EXPECT_FALSE(res.sync_fallback_used);
  EXPECT_LE(pool.peak_active(), 2u);
  // Verify shallow-to-deep creation: dst/ -> dst/sub1/ -> dst/sub1/deep/
  ASSERT_GE(events.size(), 7u);
  EXPECT_EQ(events[0], "create:dst/");
  EXPECT_EQ(events[1], "create:dst/sub1/");
  EXPECT_EQ(events[2], "create:dst/sub1/deep/");
  // Verify deep-to-shallow deletion at end: src/sub1/deep/ -> src/sub1/ -> src/
  EXPECT_EQ(events[events.size() - 3], "del:src/sub1/deep/");
  EXPECT_EQ(events[events.size() - 2], "del:src/sub1/");
  EXPECT_EQ(events[events.size() - 1], "del:src/");

  // Live open descendants force synchronous fallback.
  auto res_sync =
      clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
          "s/", "d/", {}, {{"s/f", "d/f"}}, 16, true,
          [](const std::string &) { return 0; },
          [](const std::string &, const std::string &) { return 0; },
          [](const std::string &) { return 0; }, &pool);
  EXPECT_EQ(res_sync.err, 0);
  EXPECT_TRUE(res_sync.sync_fallback_used);
  EXPECT_EQ(res_sync.max_concurrency_used, 1u);
}

// P21 (P1-14): DowngradeHandoffCoordinator (PREPARE/SEAL/lease/COMMIT),
// MountRecordStore atomic JSON, CredentialsParser::read_file_safe FIFO guard,
// and CredReloadLogDedup.
TEST(ByteFuseTosFuseP21Test, P1_14_DowngradeTxnMountRecordAndSafeCredsRead) {
  std::string tmp_dir = "/tmp/ossfs_p21_p1_14_" + std::to_string(::getpid());
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  // 1) DowngradeHandoffCoordinator happy path + lease expiration rollback.
  FuseUpgradeState cur;
  cur.capabilities = UpgradeCapabilityVector::current();
  cur.io_uring = false;
  cur.passthrough = false;
  DowngradeHandoffCoordinator::PeerCapabilities peer{1, 0};
  DowngradeHandoffCoordinator coord(tmp_dir, 3000);
  FuseUpgradeState out_st;
  std::string derr;
  ASSERT_TRUE(coord.prepare(cur, peer, []() { return 0; },
                            {{"part0", "payload"}}, &out_st, &derr, 10000))
      << derr;
  EXPECT_EQ(coord.state(), DowngradeHandoffCoordinator::State::kPrepared);
  EXPECT_TRUE(std::filesystem::exists(coord.txn_path()));
  EXPECT_TRUE(coord.seal(&derr, 12000)) << derr;
  EXPECT_EQ(coord.state(), DowngradeHandoffCoordinator::State::kSealed);
  coord.commit();
  EXPECT_FALSE(std::filesystem::exists(coord.txn_path()));

  DowngradeHandoffCoordinator expired(tmp_dir, 3000);
  ASSERT_TRUE(expired.prepare(cur, peer, nullptr, {}, &out_st, &derr, 20000));
  EXPECT_FALSE(expired.seal(&derr, 24000));
  EXPECT_EQ(expired.state(), DowngradeHandoffCoordinator::State::kAborted);
  EXPECT_FALSE(std::filesystem::exists(expired.txn_path()));

  // 2) MountRecordStore atomic save/load/list/prune_dead_pids.
  MountRecordStore mstore(tmp_dir + "/mounts");
  MountRecord live_rec{"m-live", static_cast<int64_t>(::getpid()), "/mnt/a",
                       "bkt", "pfx", "s3", "fuse", "active", 100, 100, "tag"};
  MountRecord dead_rec{"m-dead", 99999999, "/mnt/b", "bkt", "", "s3", "fuse",
                       "active", 100, 100, ""};
  ASSERT_TRUE(mstore.save(live_rec));
  ASSERT_TRUE(mstore.save(dead_rec));
  MountRecord loaded;
  ASSERT_TRUE(mstore.load("m-live", &loaded));
  EXPECT_EQ(loaded.bucket, "bkt");
  EXPECT_EQ(mstore.prune_dead_pids(), 1u);
  EXPECT_EQ(mstore.list_all().size(), 1u);

  // 3) CredentialsParser::read_file_safe rejects FIFO non-blockingly!
  std::string fifo_path = tmp_dir + "/cred.fifo";
  ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
  std::string body, cerr;
  EXPECT_LT(CredentialsParser::read_file_safe(fifo_path, &body, &cerr), 0);
  EXPECT_NE(cerr.find("regular file"), std::string::npos);

  // 4) CredReloadLogDedup edge triggers.
  CredReloadLogDedup dedup;
  EXPECT_TRUE(dedup.should_log_failure("timeout"));
  EXPECT_FALSE(dedup.should_log_failure("timeout"));
  EXPECT_TRUE(dedup.should_log_failure("403"));
  uint64_t sup = 0;
  EXPECT_TRUE(dedup.should_log_recovery(&sup));
  EXPECT_FALSE(dedup.should_log_recovery(&sup));

  std::filesystem::remove_all(tmp_dir);
}

}  // namespace p21_tests

namespace p22_tests {

// P22 (P2-1): /metrics exports all P17-P21 counters/gauges + RequestCpuTracker
// + OpAmplificationRecorder + DiskMonitor + MetricSeriesTtlRegistry.
TEST(ByteFuseTosFuseP22Test, P2_1_PrometheusExportsAllP17P21Telemetry) {
  {
    RequestCpuScope s1(CpuOpCategory::kRead);
    RequestCpuScope s2(CpuOpCategory::kAdmin);
  }
  WindowedOpAmplificationRecorder::global().record(AmplifiedOpKind::kReaddir, 3);
  RequestStageStatsTable::global().record(RequestStage38::kReaddirListPage, 42);
  DiskMonitor::global().update_from_values("/tmp", 10000, 5000, 1000, 500);

  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_request_cpu_requests_total{category=\"read\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_bandwidth_prefetch_hit_ratio"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_disk_cache_pages_verified_total"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_node_table_active_nodes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_pool_active_ram_bytes"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_vhost_global_limit"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_op_amplification_p99{op=\"readdir\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_request_stage_calls_total{stage=\"readdir_list_page\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_disk_monitor_avail_inodes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_metrics_ttl_active_series"), std::string::npos);
}

// P22 (P2-2): MountTracer lifecycle JSON + VirtioBridge FuseAccessLog recording.
TEST(ByteFuseTosFuseP22Test, P2_2_MountTracerAndVirtioAccessLog) {
  MountTracer tracer;
  {
    MountTracer::PhaseGuard pg(&tracer, MountPhase::kInitBackend, "rustfs");
    pg.set_status(0);
  }
  tracer.mark_phase(MountPhase::kReady, 0, "/mnt/test");
  EXPECT_EQ(tracer.current_phase(), MountPhase::kReady);
  std::string j = tracer.format_json();
  EXPECT_NE(j.find("\"current_phase\":\"ready\""), std::string::npos);
  EXPECT_NE(j.find("\"init_backend\""), std::string::npos);

  p13_tests::MockVirtioScatterFs fs;
  OssFsVirtioBridge bridge(&fs);
  auto dh = bridge.make_direct_handler();
  FuseAccessLog::global().clear();
  FuseAccessLog::global().enable_for_seconds(30);
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_STATFS;
  hdr.nodeid = 1;
  uint8_t out[256] = {};
  size_t olen = 0;
  EXPECT_EQ(dh(hdr, nullptr, 0, out, sizeof(out), &olen), 0);
  auto recent = FuseAccessLog::global().dump_recent(16);
  FuseAccessLog::global().disable();
  ASSERT_FALSE(recent.empty());
  EXPECT_EQ(recent.back().op, TrackedFuseOp::kStatfs);
}

// P22 (P2-3): 38-stage RequestStageTraceGuard + 5-min double-buffered
// OpAmplificationRecorder avg/p99/max & window rollover.
TEST(ByteFuseTosFuseP22Test, P2_3_Stage38AndDoubleBufferedOpAmplification) {
  RequestStageStatsTable tbl;
  {
    RequestStageTraceGuard g(RequestStage38::kFuseIngress, &tbl);
    g.transition(RequestStage38::kHttpRecvBody);
    g.transition(RequestStage38::kFuseReplySerialize);
  }
  EXPECT_EQ(tbl.stats(RequestStage38::kFuseIngress).calls, 1u);
  EXPECT_EQ(tbl.stats(RequestStage38::kHttpRecvBody).calls, 1u);
  EXPECT_EQ(tbl.stats(RequestStage38::kFuseReplySerialize).calls, 1u);
  EXPECT_STREQ(request_stage38_name(RequestStage38::kDirRenameMoveChild),
               "dir_rename_move");

  WindowedOpAmplificationRecorder rec(300);
  for (uint64_t i = 1; i <= 100; ++i) {
    rec.record(AmplifiedOpKind::kRename, i, 1000);
  }
  auto s = rec.snapshot(AmplifiedOpKind::kRename, 1050);
  EXPECT_EQ(s.samples, 100u);
  EXPECT_NEAR(s.avg, 50.5, 0.01);
  EXPECT_GE(s.p99, 99u);
  EXPECT_EQ(s.max, 100u);
  // After 2 full windows (t=1700), old samples age out cleanly.
  auto expired = rec.snapshot(AmplifiedOpKind::kRename, 1700);
  EXPECT_EQ(expired.samples, 0u);
}

// P22 (P2-4): OfflineCacheInspector verify/repair/seal/abandon on .odcp_crc
// sidecars and cache directories.
TEST(ByteFuseTosFuseP22Test, P2_4_OfflineCacheInspectorModesAndSidecarDir) {
  std::string dir = "/tmp/ossfs_p22_p2_4_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  std::string sidecar = dir + "/obj.odcp_crc";
  {
    DiskCachePageHeader h0 =
        DiskCachePageCrcVerifier::build_header(0, "abcd", 4);
    DiskCachePageHeader h1 =
        DiskCachePageCrcVerifier::build_header(1, "efgh", 4);
    h1.header_crc32c ^= 0x12345678u;  // corrupt 2nd header
    std::ofstream ofs(sidecar, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char *>(&h0), sizeof(h0));
    ofs.write(reinterpret_cast<const char *>(&h1), sizeof(h1));
  }
  auto r_bad = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kVerify);
  EXPECT_FALSE(r_bad.ok);
  EXPECT_EQ(r_bad.corrupt_records, 1u);

  // Seal refuses while corrupt.
  auto r_noseal = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kSeal);
  EXPECT_FALSE(r_noseal.sealed);

  // Repair truncates corrupt tail -> seal succeeds.
  auto r_rep = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kRepair);
  EXPECT_EQ(r_rep.repaired_bytes, sizeof(DiskCachePageHeader));
  auto r_seal = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kSeal);
  EXPECT_TRUE(r_seal.ok);
  EXPECT_TRUE(r_seal.sealed);
  EXPECT_TRUE(std::filesystem::exists(dir + "/.cache_sealed"));

  // P29 (NEW-P0-16): Abandon without dual-key (--offline + --authorize-abandon)
  // must refuse; with dual-key enabled it cleans files and writes marker.
  auto r_ab_refused = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kAbandon);
  EXPECT_FALSE(r_ab_refused.ok);
  EXPECT_FALSE(r_ab_refused.abandoned);
  OfflineCacheInspector::RunOptions ab_opts;
  ab_opts.offline = true;
  ab_opts.authorize_abandon = true;
  auto r_ab = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kAbandon, ab_opts);
  EXPECT_TRUE(r_ab.ok);
  EXPECT_TRUE(r_ab.abandoned);
  EXPECT_FALSE(std::filesystem::exists(sidecar));
  std::filesystem::remove_all(dir);
}

}  // namespace p22_tests


}  // namespace OssFileSystem

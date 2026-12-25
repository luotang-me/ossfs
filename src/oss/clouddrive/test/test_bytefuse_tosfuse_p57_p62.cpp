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

// P57-P62 Comprehensive Non-Vacuous Regression & Alignment Test Suite:
// Verifies every critical fix across Waves P57, P58, P59, P60, P61, and P62
// including live production ABI fixture loading across all 8 frozen formats.

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "admin/http_server.h"
#include "common/cgroup_mem.h"
#include "common/control_worker.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/fuse_client_proxy.h"
#include "common/mmap_flat_table.h"
#include "common/net_address.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/persisted_dir_cursor.h"
#include "common/sharded_doubly_buffered_data.h"
#include "common/shared_keyed_executor.h"
#include "common/staging_fs_guard.h"
#include "common/vduse_global_iotlb.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "fs/disk_cache.h"
#include "fs/hidden_namespace.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"
#include "fs/vduse_bridge.h"
#include "fs/xattr_cache.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_part_update.h"
#include "oss/clouddrive/cd_s3.h"

namespace OssFileSystem {
namespace {

std::string make_p57_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{1};
  std::string dir = "/tmp/ossfs2_p57_p62_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
  std::filesystem::create_directories(dir);
  return dir;
}

TEST(ByteFuseTosFuseP57P62Test, P57_Http206XattrBarrierMetaWbAndTombstone) {
  // N-P0-03: HTTP 206 missing Content-Range MUST fail closed with -EIO for S3.
  clouddrive::HttpResponse resp206;
  resp206.status = 206;
  resp206.sink_bytes = 16;
  std::string reason;
  EXPECT_EQ(clouddrive::validate_range_response(resp206, 4096, 16, 65536,
                                                nullptr, &reason, true),
            -EIO);
  EXPECT_NE(reason.find("missing HTTP 206 Content-Range"), std::string::npos);
  // Valid Content-Range passes.
  resp206.headers.push_back({"Content-Range", "bytes 4096-4111/65536"});
  EXPECT_EQ(clouddrive::validate_range_response(resp206, 4096, 16, 65536,
                                                nullptr, &reason, true),
            0);

  // N-P0-12: XAttrCache evicted_barrier_floor never regresses to 0 on prune.
  XAttrCache xc;
  xc.bump_refill_epoch(999);
  EXPECT_GT(xc.read_mutation_epoch(999), 0u);
  // Even after many other nodes are mutated and barriers pruned, evicted node
  // epoch must stay >= floor (non-zero!).
  for (uint64_t nid = 1000; nid < 1200; ++nid) {
    xc.bump_refill_epoch(nid);
  }
  EXPECT_GT(xc.read_mutation_epoch(999), 0u);

  // N-P0-04 / N-P0-05: MetadataWritebackCache data-dirty freeze & dual-path
  // rename barrier + prefix retirement.
  clouddrive::MetadataWritebackCache mwb(
      [](const std::string &, int64_t, int64_t) { return 0; }, 10000);
  mwb.set_full_flush_fn(
      [](const std::string &, const clouddrive::FullMetaDelta &) { return 0; });
  mwb.mark_data_dirty("/dir/a.txt");
  EXPECT_TRUE(mwb.enqueue_mode("/dir/a.txt", 0600));
  clouddrive::FullMetaDelta frozen;
  EXPECT_TRUE(mwb.freeze_for_put("/dir/a.txt", &frozen));
  EXPECT_TRUE(frozen.has_mode);
  EXPECT_EQ(frozen.mode, 0600u);
  mwb.restore_frozen_delta("/dir/a.txt", frozen);
  mwb.mark_data_clean("/dir/a.txt");
  EXPECT_EQ(mwb.begin_rename("/dir/a.txt", "/dir/b.txt", /*is_dir=*/false), 0);
  mwb.end_rename("/dir/a.txt", "/dir/b.txt", /*is_dir=*/false,
                 /*succeeded=*/true, /*uncertain=*/false);
  mwb.retire_prefix("/dir");

  // N-P0-11: MmapNodeTable persists kFlagDeleted tombstones across reopen!
  const std::string td = make_p57_temp_dir("tombstone");
  {
    MmapNodeTable mnt;
    ASSERT_EQ(mnt.open_or_recover(td + "/nt.tbl", td + "/nt.wal", 32), 0);
    MmapNodeTable::NodeRecord nr;
    nr.nodeid = 777;
    nr.parent_nodeid = 1;
    nr.name = "gone.bin";
    ASSERT_EQ(mnt.upsert_node(nr, true), 0);
    ASSERT_EQ(mnt.remove_node(777, true), 0);
    EXPECT_TRUE(mnt.is_deleted_nodeid(777));
    mnt.close();
  }
  {
    MmapNodeTable mnt2;
    ASSERT_EQ(mnt2.open_or_recover(td + "/nt.tbl", td + "/nt.wal", 32), 0);
    EXPECT_TRUE(mnt2.is_deleted_nodeid(777));
    MmapNodeTable::NodeRecord nr;
    nr.nodeid = 777;
    nr.parent_nodeid = 1;
    nr.name = "resurrect.bin";
    EXPECT_EQ(mnt2.upsert_node(nr, false), -ESTALE);
    mnt2.close();
  }
  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP57P62Test, P58_SharedCurlMultiQosWorkerDbdAndWatchdogs) {
  // N-P1-02: SharedCurlPool cross-mount CURLM* pool + unavailable telemetry.
  clouddrive::SharedCurlPool pool(2);
  int dummy_multi = 42;
  bool reused = false;
  EXPECT_EQ(pool.acquire_shared_multi("https://s3.local:9000", &reused), nullptr);
  EXPECT_TRUE(pool.release_shared_multi("https://s3.local:9000", &dummy_multi));
  EXPECT_EQ(pool.acquire_shared_multi("https://s3.local:9000", &reused),
            &dummy_multi);
  EXPECT_TRUE(reused);
  pool.record_acquire_unavailable();
  EXPECT_EQ(pool.stats().acquire_unavailable_count, 1u);
  EXPECT_TRUE(pool.release_shared_multi("https://s3.local:9000", &dummy_multi));
  static int drained = 0;
  static void *expected_multi_ptr = nullptr;
  drained = 0;
  expected_multi_ptr = &dummy_multi;
  pool.drain_shared_multi([](void *m) {
    EXPECT_EQ(m, expected_multi_ptr);
    drained++;
  });
  EXPECT_EQ(drained, 1);

  // N-P1-07: MountpointQosWorker compacts cancelled items before max_pending.
  MountpointQosWorker dq(nullptr, /*max_pending=*/2);
  uint64_t h1 = dq.schedule_after_us_handle(5000000ULL, "m1", []() {});
  uint64_t h2 = dq.schedule_after_us_handle(5000000ULL, "m1", []() {});
  ASSERT_NE(h1, 0u);
  ASSERT_NE(h2, 0u);
  EXPECT_TRUE(dq.cancel(h1));
  // After cancelling h1, scheduling h3 MUST succeed via lazy compaction!
  uint64_t h3 = dq.schedule_after_us_handle(5000000ULL, "m1", []() {});
  EXPECT_NE(h3, 0u);
  dq.stop();

  // N-P1-08: ShardedDoublyBufferedData multi-threaded reads without global
  // lock regression + clean instance teardown.
  {
    ShardedDoublyBufferedData<uint64_t> dbd(100);
    std::vector<std::thread> readers;
    std::atomic<uint64_t> sum{0};
    for (int t = 0; t < 4; ++t) {
      readers.emplace_back([&]() {
        for (int i = 0; i < 1000; ++i) {
          auto r = dbd.read();
          sum.fetch_add(*r, std::memory_order_relaxed);
        }
      });
    }
    dbd.modify([](uint64_t &v) { v = 200; });
    for (auto &th : readers) th.join();
    EXPECT_GE(sum.load(), 400000ULL);
  }

  // N-P1-08 & G71-P1-26: MY_HOST_IP / MY_HOST_IPV6 dual-stack precedence.
  const char *saved_v6 = ::getenv("MY_HOST_IPV6");
  std::string saved_v6_str = saved_v6 ? saved_v6 : "";
  ::setenv("MY_HOST_IP", "10.99.88.77", 1);
  ::setenv("MY_HOST_IPV6", "2001:db8::42", 1);
  EXPECT_EQ(discover_routable_host_ip(/*prefer_ipv6=*/true), "2001:db8::42");
  EXPECT_EQ(discover_routable_host_ip(/*prefer_ipv6=*/false), "10.99.88.77");
  ::unsetenv("MY_HOST_IPV6");
  EXPECT_EQ(discover_routable_host_ip(/*prefer_ipv6=*/true), "10.99.88.77");
  ::unsetenv("MY_HOST_IP");
  if (saved_v6) {
    ::setenv("MY_HOST_IPV6", saved_v6_str.c_str(), 1);
  }
}

TEST(ByteFuseTosFuseP57P62Test, P59_FuseClientProxyOwnershipHttpUdsAndSubproc) {
  // N-P0-24: FuseClientProxy MUST NOT evict an already-active mount owner on
  // EEXIST / EBUSY / AlreadyExist / HasMounted conflicts!
  DaemonPool::Config pcfg;
  pcfg.pool_size = 2;
  pcfg.soft_mount_limit = 2;
  pcfg.hard_mount_limit = 4;
  DaemonPool pool(pcfg);
  ASSERT_EQ(pool.spawn_slot(0, 5001), 0);
  ASSERT_EQ(pool.spawn_slot(1, 5002), 0);
  FuseClientProxy proxy(&pool, /*max_retries=*/2);

  auto ok1 = proxy.mount(
      {"c1", "/mnt/shared", ""},
      [](const DaemonPool::Assignment &, const FuseClientProxy::MountRequest &) {
        return ControlError{};
      });
  ASSERT_TRUE(ok1.ok);
  ASSERT_EQ(pool.snapshot_slots()[ok1.slot_id].active_mounts, 1u);

  // Simulate duplicate mount returning EEXIST -> MUST keep active_mounts == 1!
  auto dup = proxy.mount(
      {"c2", "/mnt/shared", ""},
      [](const DaemonPool::Assignment &, const FuseClientProxy::MountRequest &) {
        ControlError ce;
        ce.code = EEXIST;
        ce.detail_code = "AlreadyExist";
        return ce;
      });
  EXPECT_FALSE(dup.ok);
  EXPECT_EQ(pool.snapshot_slots()[ok1.slot_id].active_mounts, 1u);

  // N-P0-23: Live HTTP-UDS server sanitizes CRLF/JSON injection in request_id
  // AND parses whitespace-formatted JSON bodies (e.g. `"mountpoint" : "/mnt/a"`).
  {
    const std::string htd = make_p57_temp_dir("httpuds");
    const std::string sock = htd + "/ctrl.socket";
    std::atomic<bool> stop_srv{false};
    ControlAdmissionGate gate(/*max_inflight=*/4, /*window_ms=*/5000);
    std::thread srv([&]() {
      (void)Admin::start_http_uds_server(stop_srv, sock, &gate, nullptr);
    });
    for (int i = 0; i < 100 && !std::filesystem::exists(sock); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    Admin::HttpUdsResponse resp;
    ASSERT_EQ(Admin::send_http_uds_request(
                  sock, "POST", "/v1/mount",
                  "{ \"mountpoint\" : \"/mnt/spaced\" }",
                  "req-1\r\nX-Injected: bad\"\\<>", &resp),
              0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_NE(resp.body.find("\"ok\":true"), std::string::npos);
    EXPECT_EQ(resp.body.find('\r'), std::string::npos);
    EXPECT_EQ(resp.body.find("X-Injected"), std::string::npos);
    EXPECT_EQ(resp.body.find('\\'), std::string::npos);

    ASSERT_EQ(Admin::send_http_uds_request(
                  sock, "POST", "/v1/umount",
                  "{ \"mountpoint\" : \"/mnt/spaced\" }", "ok\"bad\\rid", &resp),
              0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body.find("ok\"bad"), std::string::npos);
    EXPECT_EQ(resp.body.find('\\'), std::string::npos);
    stop_srv.store(true, std::memory_order_release);
    srv.join();
    std::error_code ec;
    std::filesystem::remove_all(htd, ec);
  }

  // P2-8: SubprocessRunner kills entire process group (-pid) on timeout so a
  // spawned grandchild sleep holding stdout never hangs SubprocessRunner!
  auto t0 = std::chrono::steady_clock::now();
  auto sr = SubprocessRunner::run(
      {"/bin/sh", "-c", "sleep 30 & sleep 30"}, /*timeout_ms=*/250);
  auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
  EXPECT_TRUE(sr.timed_out);
  EXPECT_LT(elapsed_ms, 3000);
}

TEST(ByteFuseTosFuseP57P62Test, P60_DiskCacheOverflowCrcAndPartUpdateAndS3) {
  // N-P0-09: DiskCacheCrcIndex MUST retain CRC verification beyond hot-LRU cap
  // (previously silently skipped verification for >256 MiB files!).
  DiskCacheCrcIndex idx(/*max_entries=*/4);
  std::string p0(4096, 'A');
  DiskCachePageHeader h0 =
      DiskCachePageCrcVerifier::build_header(0, p0.data(), p0.size());
  idx.put(0, h0, /*persist=*/false);
  for (uint32_t i = 1; i <= 10; ++i) {
    std::string px(4096, static_cast<char>('A' + (i % 26)));
    idx.put(i, DiskCachePageCrcVerifier::build_header(i, px.data(), px.size()),
            /*persist=*/false);
  }
  DiskCachePageHeader got{};
  ASSERT_TRUE(idx.get(0, &got));
  EXPECT_EQ(got.data_crc32c, h0.data_crc32c);
  EXPECT_EQ(idx.overflow_hits(), 1u);
  EXPECT_FALSE(idx.has_untracked_evictions());
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_page(got, 0, p0.data(), p0.size()),
            DiskCachePageCrcVerifier::VerifyResult::kOk);

  // N-P0-27: Real TOS FNS PartUpdate wire protocol + failure classification +
  // 0-0 readback probe + SSE-C guard.
  EXPECT_EQ(clouddrive::PartUpdateProtocol::build_readback_probe_range(),
            "bytes=0-0");
  EXPECT_EQ(clouddrive::PartUpdateProtocol::classify_failure(412, "PreconditionFailed"),
            clouddrive::PartUpdateFailureClass::kPreconditionFail);
  EXPECT_EQ(clouddrive::PartUpdateProtocol::classify_failure(409, "OffsetNotMatch"),
            clouddrive::PartUpdateFailureClass::kConflict);
  EXPECT_EQ(clouddrive::PartUpdateProtocol::classify_failure(200, "", true),
            clouddrive::PartUpdateFailureClass::kSsecBlocked);
}

TEST(ByteFuseTosFuseP57P62Test, P61_UapiShadowVirtqQosFlatTableIotlbPremountEbpf) {
  // N-P0-13: Exact UAPI sizes & constants.
  EXPECT_EQ(sizeof(virtiofs::VirtioFsConfig2Uapi), 384u);
  EXPECT_EQ(sizeof(virtiofs::VduseVqInflightShmUapi), 16u);
  EXPECT_EQ(sizeof(virtiofs::VduseGiovadUapi), 40u);
  EXPECT_EQ(virtiofs::kFuseFopenInvalAttr, (1u << 31));
  EXPECT_EQ(virtiofs::kFuseWritebackPerFile, (1u << 26));
  EXPECT_EQ(virtiofs::kIoctlVduseDevGetStatus, 0xc001811bUL);
  EXPECT_EQ(virtiofs::kVduseVdpaDisconnect, 256u);

  // N-P0-14: Concurrent ShadowVirtq register/clear stress never pins stale ID.
  virtiofs::ShadowVirtq svq;
  std::thread w1([&]() {
    for (int i = 0; i < 2000; ++i) {
      uint16_t h = static_cast<uint16_t>(i % 64);
      (void)svq.register_inflight(h, 100);
      svq.clear_inflight(h);
    }
  });
  std::thread w2([&]() {
    for (int i = 0; i < 2000; ++i) {
      (void)svq.min_active_call_id();
    }
  });
  w1.join();
  w2.join();
  EXPECT_EQ(svq.min_active_call_id(), svq.next_call_id());

  // N-P0-15: VhostInflightQos rejects FUSE_INIT during unmount!
  virtiofs::VhostInflightQos qos(16);
  qos.set_unmounting(true);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpInit),
            virtiofs::VhostInflightQos::AdmitResult::kUnmounting);

  // N-P0-18: VirtioFsDispatcher stateless auto-reconnect avoids -EPROTO when
  // /tmp reconnect state file was missing on live mount restart.
  virtiofs::VirtioFsDispatcher disp("vduse-reconn", 1,
      [](const virtiofs::FuseInHeader &, const void *, size_t, void *, size_t,
         size_t *out_len) -> int {
        *out_len = 0;
        return 0;
      });
  disp.set_require_init_before_ops(true);
  disp.set_allow_stateless_reconnect(true);
  virtiofs::FuseInHeader in_hdr{};
  in_hdr.len = sizeof(in_hdr);
  in_hdr.opcode = 3;  // FUSE_GETATTR
  in_hdr.unique = 11;
  in_hdr.nodeid = 1;
  virtiofs::FuseOutHeader out_hdr{};
  struct iovec in_iov { &in_hdr, sizeof(in_hdr) };
  struct iovec out_iov { &out_hdr, sizeof(out_hdr) };
  size_t w = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1, 0, nullptr,
                                            /*is_replay=*/true);
  EXPECT_EQ(w, sizeof(out_hdr));
  EXPECT_EQ(out_hdr.error, 0);
  EXPECT_TRUE(disp.is_initialized());
  EXPECT_EQ(disp.replay_requests_total(), 1u);

  // N-P0-19: Real GlobalIotlb::export_mmap() returns active mapped regions +
  // VirtioForgetQueue::close_forget_queue(false) preserves unapplied forgets!
  auto &iotlb = virtiofs::GlobalIotlb::instance();
  uint64_t dev_id = iotlb.allocate_device_id();
  uint8_t dummy_buf[4096] = {};
  auto reg = std::make_shared<virtiofs::IotlbRegion>();
  reg->start = 0x10000;
  reg->last = 0x10fff;
  reg->host_va = dummy_buf;
  reg->len = sizeof(dummy_buf);
  reg->mmap_base = nullptr;
  reg->mmap_len = sizeof(dummy_buf);
  reg->perm = virtiofs::kVdusePermRw;
  reg->is_umem = true;
  reg->owns_mmap = false;
  iotlb.insert_region(dev_id, reg);
  auto exported = iotlb.export_mmap(dev_id);
  ASSERT_EQ(exported.size(), 1u);
  EXPECT_EQ(exported[0].iova_start, 0x10000u);
  EXPECT_EQ(exported[0].host_addr, dummy_buf);
  EXPECT_EQ(exported[0].len, sizeof(dummy_buf));
  iotlb.clear_device(dev_id);

  OssFsVirtioBridge::VirtioForgetQueue fq;
  ASSERT_TRUE(fq.enqueue(101, 2));
  ASSERT_TRUE(fq.enqueue(102, 1));
  std::vector<OssFsVirtioBridge::ForgetEntry> preserved;
  EXPECT_EQ(fq.close_forget_queue(/*reply_on_close=*/false, &preserved), 2u);
  EXPECT_EQ(preserved.size(), 2u);
  EXPECT_FALSE(fq.enqueue(103, 1));

  // N-P0-20: PreMountGuardFs allows read-only ops during kFreezing, pins
  // placeholder wire inodes, and persists/reloads state!
  const std::string td = make_p57_temp_dir("premount");
  PreMountGuardFs pmg;
  uint64_t wino = 0;
  ASSERT_EQ(pmg.mkdir_placeholder(1, "tenantA", 0755, &wino), 0);
  ASSERT_EQ(pmg.begin_freeze(), 0);
  EXPECT_TRUE(pmg.is_placeholder_readable_phase());
  EXPECT_TRUE(pmg.is_pinned_placeholder(wino));
  struct stat pst {};
  EXPECT_EQ(pmg.getattr_placeholder(wino, &pst), 0);
  EXPECT_EQ(pmg.opendir_placeholder(wino), 0);
  // P65 (G63-P0-26): kFreezing rejects placeholder mutations with -EAGAIN.
  EXPECT_EQ(pmg.mkdir_placeholder(1, "blocked", 0755, nullptr), -EAGAIN);
  ASSERT_EQ(pmg.save_state_to_file(td + "/pmg.state"), 0);
  PreMountGuardFs pmg2;
  (void)pmg2.load_state_from_file(td + "/pmg.state");
  EXPECT_TRUE(pmg2.is_pinned_placeholder(wino));

  // N-P1-26: NativeEbpfFuseCollector::start validates explicit ELF magic.
  NativeEbpfFuseCollector ebpf;
  std::string eerr;
  EXPECT_EQ(ebpf.start(td + "/missing.bpf.o", &eerr), -ENOENT);
  std::ofstream bad_elf(td + "/not_elf.bpf.o");
  bad_elf << "NOT_AN_ELF_FILE";
  bad_elf.close();
  EXPECT_EQ(ebpf.start(td + "/not_elf.bpf.o", &eerr), -EINVAL);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP57P62Test, P62_All8FrozenBinaryAbiFixturesLiveLoadersAndEtag) {
  // Locate test/fixtures/recovery relative to __FILE__.
  std::filesystem::path this_file(__FILE__);
  std::filesystem::path repo_root =
      this_file.parent_path().parent_path().parent_path().parent_path().parent_path();
  std::filesystem::path fix_dir = repo_root / "test" / "fixtures" / "recovery";
  ASSERT_TRUE(std::filesystem::exists(fix_dir)) << fix_dir.string();

  // Optional one-shot fixture generator (only when explicitly invoked with
  // OSSFS2_GENERATE_ABI_FIXTURES=1) using the real production writers.
  const char *gen_env = ::getenv("OSSFS2_GENERATE_ABI_FIXTURES");
  if (gen_env && std::string_view(gen_env) == "1") {
    // 3. Generate mmap_node_table_v2.bin + .wal
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "mmap_node_table_v2.bin", ec);
      std::filesystem::remove(fix_dir / "mmap_node_table_v2.wal", ec);
      MmapNodeTable mnt;
      ASSERT_EQ(mnt.open_or_recover((fix_dir / "mmap_node_table_v2.bin").string(),
                                    (fix_dir / "mmap_node_table_v2.wal").string(),
                                    32),
                0);
      MmapNodeTable::NodeRecord r42;
      r42.nodeid = 42;
      r42.parent_nodeid = 1;
      r42.size = 1024;
      r42.mode = S_IFREG | 0644;
      r42.name = "abi_node_42.bin";
      ASSERT_EQ(mnt.upsert_node(r42, true), 0);
      MmapNodeTable::NodeRecord r43;
      r43.nodeid = 43;
      r43.parent_nodeid = 1;
      r43.name = "abi_deleted_43.bin";
      ASSERT_EQ(mnt.upsert_node(r43, true), 0);
      ASSERT_EQ(mnt.remove_node(43, true), 0);
      mnt.close();
    }
    // 4. Generate global_meta_store.bin
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "global_meta_store.bin", ec);
      MmapFlatTable ft;
      ASSERT_EQ(ft.open_or_create((fix_dir / "global_meta_store.bin").string(),
                                  16, 65536),
                0);
      ASSERT_GE(ft.upsert(101, 1, 4096, 1700000000, false, "abi_flat_101"), 0);
      ft.close();
    }
    // 5. Generate oplog_store.bin
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "oplog_store.bin", ec);
      CrashSafeOpLog oplog;
      ASSERT_EQ(oplog.open((fix_dir / "oplog_store.bin").string()), 0);
      uint64_t tx_done =
          oplog.begin_op(CrashSafeOpLog::OpKind::kUnlink, "/abi/done", "");
      ASSERT_NE(tx_done, 0u);
      ASSERT_TRUE(oplog.commit_op(tx_done));
      uint64_t tx_pend = oplog.begin_op(CrashSafeOpLog::OpKind::kRename,
                                        "/abi/src", "/abi/dst");
      ASSERT_NE(tx_pend, 0u);
      oplog.close();
    }
    // 6. Generate persisted_dir_cursor.bin
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "persisted_dir_cursor.bin", ec);
      PersistedDirCursorStore dcs;
      ASSERT_EQ(
          dcs.open_or_recover((fix_dir / "persisted_dir_cursor.bin").string(),
                              16, /*create_file=*/true),
          0);
      PersistedDirCursorRecord cur;
      cur.fh = 7001;
      cur.dir_nodeid = 1;
      cur.offset = 128;
      cur.last_marker_name = "marker_page_7";
      cur.is_eof = false;
      ASSERT_EQ(dcs.upsert(cur), 0);
      dcs.close();
    }
    // 7. Generate persist_slot_table.bin
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "persist_slot_table.bin", ec);
      MmapPersistSlotTable pst;
      ASSERT_EQ(
          pst.open_or_create((fix_dir / "persist_slot_table.bin").string(), 16),
          0);
      PersistedNodeRecord rec;
      rec.nodeid = 8001;
      rec.parent_nodeid = 1;
      rec.size = 8192;
      rec.mode = S_IFREG | 0644;
      rec.path = "/abi/slot_8001";
      rec.etag = "etag-abi-8001";
      ASSERT_TRUE(pst.upsert(rec));
      pst.close();
    }
    // 8. Generate vhost_device_state.bin
    {
      std::error_code ec;
      std::filesystem::remove(fix_dir / "vhost_device_state.bin", ec);
      virtiofs::VduseReconnectState vrs;
      ASSERT_EQ(vrs.open((fix_dir / "vhost_device_state.bin").string(),
                         /*vq_num=*/2, /*expect_existing=*/false),
                0);
      vrs.mark_fuse_initialized(true, 0x12345678u, 0x9abcdef0u);
      vrs.store_avail_idx(0, 17u);
      vrs.close();
    }
  }

  // 1. framed_disk_cache_v1.bin + N-P1-31 fail-closed ETag check!
  std::string framed_path = (fix_dir / "framed_disk_cache_v1.bin").string();
  ASSERT_TRUE(std::filesystem::exists(framed_path));
  OfflineCacheInspector::RunOptions bad_etag_opts;
  bad_etag_opts.expected_etag = "wrong-etag-must-fail-closed";
  auto bad_rep = OfflineCacheInspector::run_mode(
      framed_path, OfflineCacheInspector::Mode::kVerify, bad_etag_opts);
  EXPECT_FALSE(bad_rep.ok)
      << "framed_disk_cache MUST NOT silently skip expected_etag check!";

  // 2. unlink_wal_v1.wal via LIVE UnlinkIntentJournal loader!
  const std::string td = make_p57_temp_dir("abi8");
  std::string wal_copy = td + "/unlink_wal_v1.wal";
  std::filesystem::copy_file(fix_dir / "unlink_wal_v1.wal", wal_copy);
  UnlinkIntentJournal uij;
  ASSERT_TRUE(uij.open(wal_copy));
  auto pending_unlinks = uij.recover_records();
  ASSERT_EQ(pending_unlinks.size(), 1u);
  EXPECT_EQ(pending_unlinks[0].hidden_key,
            "/bucket/.ossfs_hidden/orphan_obj_v1");

  // 3. mmap_node_table_v2.bin (+ .wal) via LIVE MmapNodeTable loader!
  std::string nt_bin = (fix_dir / "mmap_node_table_v2.bin").string();
  std::string nt_wal = (fix_dir / "mmap_node_table_v2.wal").string();
  ASSERT_TRUE(std::filesystem::exists(nt_bin)) << nt_bin;
  std::string nt_bin_cp = td + "/mmap_node_table_v2.bin";
  std::string nt_wal_cp = td + "/mmap_node_table_v2.wal";
  std::filesystem::copy_file(nt_bin, nt_bin_cp);
  if (std::filesystem::exists(nt_wal)) {
    std::filesystem::copy_file(nt_wal, nt_wal_cp);
  }
  MmapNodeTable mnt;
  ASSERT_EQ(mnt.open_or_recover(nt_bin_cp, nt_wal_cp, 32), 0);
  MmapNodeTable::NodeRecord rec;
  ASSERT_TRUE(mnt.get_node(42, &rec));
  EXPECT_EQ(rec.name, "abi_node_42.bin");
  EXPECT_TRUE(mnt.is_deleted_nodeid(43));
  mnt.close();

  // 4. global_meta_store.bin via LIVE MmapFlatTable loader!
  std::string gm_bin = (fix_dir / "global_meta_store.bin").string();
  ASSERT_TRUE(std::filesystem::exists(gm_bin)) << gm_bin;
  std::string gm_cp = td + "/global_meta_store.bin";
  std::filesystem::copy_file(gm_bin, gm_cp);
  MmapFlatTable ft;
  ASSERT_EQ(ft.open_or_create(gm_cp, 16), 0);
  FlatTableSlot fslot{};
  ASSERT_TRUE(ft.lookup(101, &fslot));
  EXPECT_EQ(fslot.size, 4096u);
  EXPECT_STREQ(fslot.name, "abi_flat_101");
  ft.close();

  // 5. oplog_store.bin via LIVE CrashSafeOpLog loader!
  std::string op_bin = (fix_dir / "oplog_store.bin").string();
  ASSERT_TRUE(std::filesystem::exists(op_bin)) << op_bin;
  std::string op_cp = td + "/oplog_store.bin";
  std::filesystem::copy_file(op_bin, op_cp);
  CrashSafeOpLog oplog;
  ASSERT_EQ(oplog.open(op_cp), 0);
  auto pops = oplog.recover_uncommitted();
  ASSERT_EQ(pops.size(), 1u);
  EXPECT_EQ(pops[0].src_path, "/abi/src");
  EXPECT_EQ(pops[0].dst_path, "/abi/dst");

  // 6. persisted_dir_cursor.bin via LIVE PersistedDirCursorStore loader!
  std::string dc_bin = (fix_dir / "persisted_dir_cursor.bin").string();
  ASSERT_TRUE(std::filesystem::exists(dc_bin)) << dc_bin;
  std::string dc_cp = td + "/persisted_dir_cursor.bin";
  std::filesystem::copy_file(dc_bin, dc_cp);
  PersistedDirCursorStore dcs;
  ASSERT_EQ(dcs.open_or_recover(dc_cp, 16, /*create_file=*/false), 0);
  PersistedDirCursorRecord cur_rec;
  ASSERT_TRUE(dcs.get(7001, &cur_rec));
  EXPECT_EQ(cur_rec.last_marker_name, "marker_page_7");
  EXPECT_EQ(cur_rec.offset, 128u);
  dcs.close();

  // 7. persist_slot_table.bin via LIVE MmapPersistSlotTable loader!
  std::string ps_bin = (fix_dir / "persist_slot_table.bin").string();
  ASSERT_TRUE(std::filesystem::exists(ps_bin)) << ps_bin;
  std::string ps_cp = td + "/persist_slot_table.bin";
  std::filesystem::copy_file(ps_bin, ps_cp);
  MmapPersistSlotTable pst;
  ASSERT_EQ(pst.open_or_create(ps_cp, 16), 0);
  bool found_8001 = false;
  for (const auto &r : pst.recovered_records()) {
    if (r.nodeid == 8001) {
      found_8001 = true;
      EXPECT_EQ(r.size, 8192u);
      EXPECT_EQ(r.path, "/abi/slot_8001");
      EXPECT_EQ(r.etag, "etag-abi-8001");
    }
  }
  EXPECT_TRUE(found_8001);
  pst.close();

  // 8. vhost_device_state.bin via LIVE VduseReconnectState loader!
  std::string vd_bin = (fix_dir / "vhost_device_state.bin").string();
  ASSERT_TRUE(std::filesystem::exists(vd_bin)) << vd_bin;
  std::string vd_cp = td + "/vhost_device_state.bin";
  std::filesystem::copy_file(vd_bin, vd_cp);
  virtiofs::VduseReconnectState vrs;
  bool restored = false;
  ASSERT_EQ(vrs.open(vd_cp, /*vq_num=*/2, /*expect_existing=*/true, &restored),
            0);
  EXPECT_TRUE(restored);
  EXPECT_TRUE(vrs.fuse_initialized());
  uint32_t f1 = 0, f2 = 0;
  vrs.load_fuse_init_flags(&f1, &f2);
  EXPECT_EQ(f1, 0x12345678u);
  EXPECT_EQ(f2, 0x9abcdef0u);
  EXPECT_EQ(vrs.load_avail_idx(0), 17u);
  vrs.close();

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

}  // namespace
}  // namespace OssFileSystem

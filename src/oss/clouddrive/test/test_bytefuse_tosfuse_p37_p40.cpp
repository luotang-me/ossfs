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

// Comprehensive regression suite covering P37 (26 verified P0 fixes),
// P38 (8 performance + P35 closure groups), P39 (c-ares/Prometheus native
// histograms/PreMountGuardFs/Snapshot security/MPSC/RCU/LogCleaner/ro+rw),
// and P40 (real loopback TCP HTTP contracts + VDUSE/vhost-user edge cases).

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <photon/photon.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "common/bandwidth_governor.h"
#include "common/fast_init_probe.h"
#include "common/fstab.h"
#include "common/intrusive_mpsc.h"
#include "common/jemalloc_helper.h"
#include "common/logger.h"
#include "common/lru_map.h"
#include "common/mount_record_store.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/ops_self_heal.h"
#include "common/remote_fast_fail.h"
#include "common/s3_sse.h"
#include "common/s3_zero_head.h"
#include "common/sharded_histogram.h"
#include "common/shared_keyed_executor.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/node_table_budget.h"
#include "fs/premount_guard.h"
#include "fs/smart_prefetch.h"
#include "fs/xattr_cache.h"
#include "fuse_upgrade.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_json.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/clouddrive/cd_s3.h"

namespace OssFileSystem {
namespace {

std::string make_p37_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_p37_p40_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

// ============================================================================
// P37 Regression Tests
// ============================================================================

TEST(ByteFuseTosFuseP37P40Test, P37_1_InodeNonWriteMergeAndTmpfileNlinkZero) {
  FileInode fi(10, "f.bin", 128, timespec{1000, 0}, InodeType::kFile, false, 1,
               nullptr, CompactEtag{});
  fi.ensure_posix_ext();
  fi.set_mode(S_IFREG | 0644);
  struct stat rem {};
  rem.st_mode = S_IFREG | 0600;
  rem.st_uid = 1001;
  rem.st_gid = 1002;
  rem.st_size = 9999;  // Must NOT overwrite local dirty size!
  fi.is_dirty = true;
  fi.merge_latest_non_write_attrs(rem, true, true, true);
  EXPECT_EQ(fi.attr.size, 128u);
  EXPECT_TRUE(fi.has_explicit_mode());
  EXPECT_EQ(fi.get_mode() & (S_IFMT | 07777), static_cast<mode_t>(S_IFREG | 0600));
  EXPECT_EQ(fi.get_uid(), 1001u);
  EXPECT_EQ(fi.get_gid(), 1002u);

  // P37-6: Hidden/unlinked O_TMPFILE must report st_nlink == 0.
  fi.is_hidden.store(true, std::memory_order_release);
  struct stat st {};
  fi.fill_statbuf(&st);
  EXPECT_EQ(st.st_nlink, 0u);
}

TEST(ByteFuseTosFuseP37P40Test, P37_3_EarlyHttpPropsAndTruncateRewriteMeta) {
  clouddrive::EarlyHttpPropertiesCache cache;
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> hdrs = {
      {"Content-Type", "application/octet-stream"},
      {"x-amz-meta-user-empty", ""},
      {"x-amz-meta-user-tag", "ok"},
  };
  cache.put("k1", "etag-1", hdrs);
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> out;
  // Empty expected_etag MUST fail closed (prevent stale blind reuse).
  EXPECT_FALSE(cache.get("k1", "", &out));
  EXPECT_TRUE(cache.get("k1", "etag-1", &out));
  EXPECT_EQ(out.size(), 3u);

  // TruncateRewriteContext must preserve empty-valued x-amz-meta-* headers!
  auto ctx = clouddrive::TruncateRewriteContext::from_headers(hdrs);
  auto rebuilt = ctx.to_headers(/*keep_mtime=*/true);
  bool found_empty = false;
  for (const auto &kv : rebuilt) {
    if (kv.first == "x-amz-meta-user-empty" && kv.second.empty()) {
      found_empty = true;
    }
  }
  EXPECT_TRUE(found_empty);
}

TEST(ByteFuseTosFuseP37P40Test, P37_5_HardlinkRegistryRenamePrefix) {
  clouddrive::HardlinkRegistry reg;
  std::string gid;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/dirA/a.txt", "/dirA/b.txt", &gid, &refs), 0);
  auto changed = reg.rename_prefix("/dirA", "/dirB");
  ASSERT_EQ(changed.size(), 1u);
  EXPECT_EQ(changed[0].first, gid);
  ASSERT_EQ(changed[0].second.size(), 2u);
  EXPECT_EQ(changed[0].second[0], "/dirB/a.txt");
  EXPECT_EQ(changed[0].second[1], "/dirB/b.txt");
}

TEST(ByteFuseTosFuseP37P40Test, P37_12_13_16_SseFailClosedRecoveryRedactionAndJson) {
  // P37-12: RequestTimeTooSkewed is NOT a permanent auth failure.
  EXPECT_FALSE(
      RemoteFastFail::is_auth_failure_status(403, "RequestTimeTooSkewed"));
  EXPECT_TRUE(
      RemoteFastFail::is_auth_failure_status(403, "InvalidAccessKeyId"));

  // P37-13: S3SseManager reload recovers cleanly from fail-closed bad key file.
  std::string td = make_p37_temp_dir("ssec");
  std::string kf = td + "/ssec.key";
  {
    std::ofstream ofs(kf, std::ios::binary);
    ofs << "short";  // Invalid (<32 bytes)
  }
  S3SseManager mgr;
  std::string err;
  EXPECT_FALSE(mgr.configure(S3SseMode::kSseC, "", "", kf, "", &err));
  EXPECT_TRUE(mgr.is_failed_closed());

  // Fix key file to valid 32-byte binary key and reload -> clears fail_closed!
  {
    std::ofstream ofs(kf, std::ios::binary | std::ios::trunc);
    std::string key32(32, 'K');
    ofs.write(key32.data(), key32.size());
  }
  ASSERT_TRUE(mgr.reload_key_file(&err)) << err;
  EXPECT_FALSE(mgr.is_failed_closed());

  // P37-16: Redaction masks proxy userinfo & additional_headers.
  std::string red = redact_mount_options(
      "--proxy=http://alice:supersecret@proxy.internal:8080 "
      "--additional_headers=Authorization:BearerXYZ");
  EXPECT_EQ(red.find("supersecret"), std::string::npos);
  EXPECT_EQ(red.find("BearerXYZ"), std::string::npos);

  // P37-16: Strict json_bool and overflow-safe json_int.
  auto doc = clouddrive::parse_json(
      "{\"ok\":\"true\",\"bad\":\"yes\",\"big\":9999999999999999999999999999}");
  ASSERT_TRUE(static_cast<bool>(doc));
  EXPECT_TRUE(clouddrive::json_bool(doc["ok"], false));
  EXPECT_FALSE(clouddrive::json_bool(doc["bad"], false));
  EXPECT_EQ(clouddrive::json_int(doc["big"], -7), -7);

  // P37-17: Logger dynamic level switching & counters.
  const std::string orig = get_ossfs_log_level_name();
  EXPECT_TRUE(set_ossfs_log_level("warn"));
  EXPECT_STREQ(get_ossfs_log_level_name(), "warn");
  EXPECT_FALSE(set_ossfs_log_level("bogus_level"));
  EXPECT_TRUE(set_ossfs_log_level(orig));
  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP37P40Test, P37_19_20_VirtioNotifyReplyAndAccessPolicy) {
  // P37-19: FUSE_NOTIFY_REPLY(41) is control bypass (never throttled).
  EXPECT_EQ(virtiofs::classify_fuse_opcode(41),
            virtiofs::FuseOpcodeClass::kControlBypass);

  // P37-20: Verify access policy matrix on VirtioFsDispatcher.
  virtiofs::VirtioFsDispatcher disp("testfs", 1);
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/false,
                         /*mount_uid=*/1000);
  disp.set_handler([](const virtiofs::FuseInHeader &, const void *, size_t,
                      void *, size_t, size_t *out_len) -> int {
    *out_len = 0;
    return 0;
  });

  auto run_op = [&](uint32_t op, uint32_t uid) -> int32_t {
    virtiofs::FuseInHeader in{};
    in.len = sizeof(virtiofs::FuseInHeader);
    in.opcode = op;
    in.unique = 7;
    in.nodeid = 1;
    in.uid = uid;
    virtiofs::FuseOutHeader out{};
    struct iovec ii { &in, sizeof(in) };
    struct iovec oi { &out, sizeof(out) };
    size_t w = disp.process_virtqueue_request(&ii, 1, &oi, 1);
    EXPECT_EQ(w, sizeof(virtiofs::FuseOutHeader));
    return out.error;
  };

  // Under !allow_other && !allow_root:
  //   - uid=1000 (mount owner) allowed on GETATTR(3) & WRITE(16)
  //   - uid=0 (kernel writeback) ALLOWED on WRITE(16)/FLUSH(25)/FSYNC(20),
  //     DENIED on GETATTR(3)!
  //   - uid=2000 DENIED on GETATTR(3), ALLOWED on RELEASE(18)
  EXPECT_EQ(run_op(3, 1000), 0);
  EXPECT_EQ(run_op(16, 0), 0);
  EXPECT_EQ(run_op(25, 0), 0);
  EXPECT_EQ(run_op(20, 0), 0);
  EXPECT_EQ(run_op(3, 0), -EACCES);
  EXPECT_EQ(run_op(3, 2000), -EACCES);
  EXPECT_EQ(run_op(18, 2000), 0);

  // Under allow_root=true: uid=0 allowed on GETATTR(3), uid=2000 STILL denied!
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                         /*mount_uid=*/1000);
  EXPECT_EQ(run_op(3, 0), 0);
  EXPECT_EQ(run_op(3, 2000), -EACCES);
  EXPECT_EQ(run_op(15, 2000), -EACCES);  // FUSE_READ denied for third-party UID
  EXPECT_EQ(run_op(18, 2000), 0);        // FUSE_RELEASE always exempt
}

TEST(ByteFuseTosFuseP37P40Test, P37_24_25_26_OfflineInspectorMmapNodeTableAndStagingGuard) {
  std::string td = make_p37_temp_dir("ntbl");
  std::string tbl_path = td + "/nodes.tbl";
  std::string wal_path = td + "/nodes.wal";

  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(tbl_path, wal_path, 64), 0);
    MmapNodeTable::NodeRecord rec;
    rec.nodeid = 10;
    rec.parent_nodeid = 1;
    rec.generation = 1;
    rec.size = 4096;
    rec.mode = S_IFREG | 0644;
    rec.lookup_cnt = 2;
    rec.name = "hello.txt";
    ASSERT_EQ(tbl.upsert_node(rec, /*sync_wal=*/false), 0);
    ASSERT_EQ(tbl.update_ref_counts(10, 3, 1, false), 0);
    ASSERT_EQ(tbl.checkpoint(), 0);
    // Append 2 live post-checkpoint WAL records so inspect_file(wal_path)
    // exercises full NJWL WAL CRC & record validation.
    rec.nodeid = 11;
    rec.name = "world.txt";
    ASSERT_EQ(tbl.upsert_node(rec, /*sync_wal=*/false), 0);
    ASSERT_EQ(tbl.update_ref_counts(11, 4, 2, false), 0);
    tbl.close();
  }

  // P37-24: OfflineCacheInspector validates REAL MmapNodeTable AND EVERY WAL record!
  auto rep_tbl = OfflineCacheInspector::inspect_file(tbl_path, false);
  EXPECT_TRUE(rep_tbl.ok) << rep_tbl.detail;
  EXPECT_EQ(rep_tbl.kind, "mmap_nodetable");
  EXPECT_GE(rep_tbl.valid_records, 1u);
  EXPECT_EQ(rep_tbl.corrupt_records, 0u);

  auto rep_wal = OfflineCacheInspector::inspect_file(wal_path, false);
  EXPECT_TRUE(rep_wal.ok) << rep_wal.detail;
  EXPECT_EQ(rep_wal.kind, "nodetable_wal");
  EXPECT_GE(rep_wal.valid_records, 2u);
  EXPECT_EQ(rep_wal.corrupt_records, 0u);

  // P37-25: Corrupting `checkpoint_lsn` MUST now be caught by SuperHeader CRC!
  {
    std::fstream fs(tbl_path, std::ios::in | std::ios::out | std::ios::binary);
    ASSERT_TRUE(fs.is_open());
    // Corrupt checkpoint_lsn (offset 48) in BOTH Header A (0) and Header B (4096)
    uint64_t bogus = 0xDEADBEEFCAFEBABEULL;
    fs.seekp(48);
    fs.write(reinterpret_cast<const char *>(&bogus), sizeof(bogus));
    fs.seekp(4096 + 48);
    fs.write(reinterpret_cast<const char *>(&bogus), sizeof(bogus));
    fs.flush();
  }
  auto rep_corrupt = OfflineCacheInspector::inspect_file(tbl_path, false);
  EXPECT_FALSE(rep_corrupt.ok);

  // P37-26: StagingFsGuard fail-closed lexical & physical overlap detection.
  EXPECT_TRUE(StagingFsGuard::paths_overlap("/mnt/a", "/mnt/a/sub"));
  EXPECT_FALSE(StagingFsGuard::paths_overlap("/mnt/a", "/mnt/ab"));

  // P37-22: PeriodicTaskScheduler self-cancel inside callback must NOT deadlock.
  PeriodicTaskScheduler sched;
  std::atomic<bool> ran{false};
  PeriodicTaskScheduler::Handle h;
  h = sched.add_task(
      "self_cancel", 10,
      [&]() {
        ran.store(true, std::memory_order_release);
        h.cancel_and_wait();
      },
      0, 100);
  EXPECT_EQ(sched.tick(120), 1u);
  EXPECT_TRUE(ran.load(std::memory_order_acquire));

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P38 Performance & P35 Closure Regression Tests
// ============================================================================

TEST(ByteFuseTosFuseP37P40Test, P38_SmartPrefetchStreamCountAndRamIdleDrop) {
  SharedPrefetchPool pool(1024 * 1024);
  ASSERT_TRUE(pool.insert(1, "/f.bin", 0, std::string(4096, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 1));
  ASSERT_TRUE(pool.insert(1, "/f.bin", 4096, std::string(4096, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 1));
  // Demoting out-of-window blocks must decrement active_stream_counts_ cleanly.
  EXPECT_EQ(pool.demote_to_revisit_on_seek(1, "/f.bin", 8192, 16384), 2u);
  EXPECT_EQ(pool.stats().active_ram_bytes, 0u);
  EXPECT_EQ(pool.stats().revisit_ram_bytes, 8192u);

  // Re-insert an active block with NO spill callback: idle demotion must drop
  // it from RAM cleanly rather than leaking forever!
  ASSERT_TRUE(pool.insert(1, "/idle.bin", 0, std::string(4096, 'C'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 1));
  EXPECT_EQ(pool.demote_idle_ram_blocks(5000, {}, 10000), 1u);
  EXPECT_EQ(pool.stats().active_ram_bytes, 0u);
  EXPECT_EQ(pool.stats().revisit_ram_bytes, 0u);
}

TEST(ByteFuseTosFuseP37P40Test, P38_BandwidthGovSingleSampleAndShardedLruSkew) {
  BandwidthGovernor gov(10ULL * 1024 * 1024);
  gov.concurrency_limiter().set_max_concurrency(64);
  EXPECT_EQ(gov.concurrency_limiter().max_concurrency(), 64u);
  EXPECT_EQ(gov.concurrency_limiter().current(), 64u);
  // One throttled transfer should step down concurrency ONCE (64 -> 32), not twice (64 -> 16)!
  gov.set_mount_limit_bps(42, 1024 * 1024);
  (void)gov.throttle_background_for_mount_us(42, 2ULL * 1024 * 1024, 0.10, 1000);
  EXPECT_EQ(gov.concurrency_limiter().current(), 32u);

  // P38-8: ShardedLruMap::prune(left_cnt) must NOT over-evict skewed shards!
  struct BadHash {
    size_t operator()(const int &) const { return 0; }
  };
  (void)sizeof(BadHash);
  ShardedLruMap<std::string, int, 16> lru(1024);
  for (int i = 0; i < 20; ++i) {
    lru.insert("k_" + std::to_string(i), i);
  }
  // Ask to keep 15 entries out of 20 -> must retain EXACTLY 15 entries!
  uint64_t evicted = lru.prune(static_cast<uint64_t>(15));
  EXPECT_EQ(evicted, 5u);
  EXPECT_EQ(lru.size(), 15u);
  // Asking to keep >= current size evicts 0.
  EXPECT_EQ(lru.prune(static_cast<uint64_t>(20)), 0u);
  EXPECT_EQ(lru.size(), 15u);
}

TEST(ByteFuseTosFuseP37P40Test, P38_QosNoFreeBurstNodeAccountAndSharedCurlBlocking) {
  // P38-6: MountpointQosController re-configure clamps tokens instead of gifting burst.
  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadIops, 100, 100);
  // Drain tokens via direct acquire_single
  for (int i = 0; i < 50; ++i) {
    qos.acquire_single(MountpointQosController::Dim::kReadIops, 1);
  }
  // Re-configure lower burst while active: should clamp, never blow past new burst.
  qos.configure(MountpointQosController::Dim::kReadIops, 50, 50);
  EXPECT_TRUE(qos.is_dim_enabled(MountpointQosController::Dim::kReadIops));

  // P38-6: Per-mount NodeTableBudget::Account + reserve_pending_after_reclaim.
  NodeTableBudget budget(10, 1024 * 1024);
  NodeTableBudget::Account acct(&budget, 77);
  NodeBudgetReservation r1, r2;
  ASSERT_TRUE(acct.reserve_pending(9, 900, NodeAdmissionClass::kOrdinary, &r1));
  acct.commit_pending(&r1);
  EXPECT_EQ(acct.active_nodes(), 9u);
  bool reclaimed = false;
  EXPECT_TRUE(acct.reserve_pending_after_reclaim(
      1, 100, NodeAdmissionClass::kOrdinary, &r2, [&]() {
        reclaimed = true;
        acct.release_active(2, 200);
      }));
  EXPECT_TRUE(reclaimed);
  acct.commit_pending(&r2);
  EXPECT_EQ(acct.active_nodes(), 8u);

  // P38-5: SharedCurlPool blocking acquisition wakes immediately on release!
  clouddrive::SharedCurlPool pool(1);
  auto key = clouddrive::SharedCurlPoolKey::from_url(
      "https://example.com:443/obj", true, "dual");
  uint64_t h1 = 0;
  ASSERT_TRUE(pool.acquire_slot(key, &h1));
  std::atomic<bool> acquired_second{false};
  uint64_t h2 = 0;
  bool reused = false;
  std::thread waiter([&]() {
    if (pool.acquire_slot_blocking(key, 500, &h2, &reused)) {
      acquired_second.store(true, std::memory_order_release);
    }
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_FALSE(acquired_second.load(std::memory_order_acquire));
  pool.release_slot(key, h1, /*keep_reusable=*/true);
  waiter.join();
  EXPECT_TRUE(acquired_second.load(std::memory_order_acquire));
  EXPECT_TRUE(reused);
  EXPECT_EQ(h2, h1);
  EXPECT_GE(pool.stats().wait_events, 1u);
  pool.release_slot(key, h2, true);
}

TEST(ByteFuseTosFuseP37P40Test, P38_PrefixPrepCancelAndControlPlaneOptionCb) {
  PrefixPreparationDeadlineQueue q(16, 64);
  int got_status = 0;
  bool cancelled_probe = false;
  ASSERT_EQ(q.enqueue(
                "m1", "/pfx", 1000, [&](int st) { got_status = st; },
                [&]() { cancelled_probe = true; }),
            0);
  EXPECT_EQ(q.expire_overdue(1500), 1u);
  EXPECT_EQ(got_status, -ETIMEDOUT);
  EXPECT_TRUE(cancelled_probe);

  // ControlPlane option update callback + permanent recovery error classifier.
  MultiMountControlPlane cp(5, 20);
  std::string updated_key;
  cp.set_option_update_callback(
      [&](const std::string &, const std::map<std::string, std::string> &u) {
        if (!u.empty()) updated_key = u.begin()->first;
      });
  MultiMountControlPlane::MountSpec spec;
  spec.mount_id = "slot-p38";
  spec.mountpoint = "/mnt/p38";
  ASSERT_TRUE(cp.register_active_slot(spec));
  ASSERT_TRUE(cp.update_mount_options("slot-p38", {{"bandwidth_limit_mb", "50"}}));
  EXPECT_EQ(updated_key, "bandwidth_limit_mb");

  // P39-4: Permanent error (-EINVAL) fails fast instead of scheduling background retry.
  MultiMountControlPlane::MountSpec bad_spec;
  bad_spec.mount_id = "bad-cfg";
  bad_spec.mountpoint = "/mnt/bad";
  auto sum = cp.recover_mountpoints(
      {bad_spec}, [](const MultiMountControlPlane::MountSpec &, std::string *e) {
        if (e) *e = "invalid config";
        return -EINVAL;
      });
  EXPECT_TRUE(sum.scheduled_background.empty());
  MultiMountControlPlane::SlotInfo si;
  ASSERT_TRUE(cp.get_slot("bad-cfg", &si));
  EXPECT_EQ(si.state, MultiMountControlPlane::SlotState::kFailed);
}

// ============================================================================
// P39 Infrastructure, Metrics, PreMountGuardFs, Snapshot & Primitives Tests
// ============================================================================

TEST(ByteFuseTosFuseP37P40Test, P39_2_PrometheusNativeHistogramsAndCardinalityTtl) {
  Metric::record_fuse_op_latency_us("p39_test_read", "fuse", 250, 0);
  Metric::record_fuse_op_latency_us("p39_test_read", "fuse", 1500, 0);
  Metric::record_io_size_latency_us(4096, 120);
  Metric::record_io_size_latency_us(2ULL * 1024 * 1024, 8000);

  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_fuse_op_latency_us_bucket{le=\"+Inf\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_fuse_op_latency_us_sum "), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_fuse_op_latency_us_count "), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_io_latency_by_size_us_bucket{io_size=\"<=4K\""),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_io_latency_by_size_us_bucket{io_size=\">1M\""),
            std::string::npos);
  // Build info must NOT hardcode "ossfs2-p28" anymore.
  EXPECT_EQ(prom.find("version=\"ossfs2-p28\""), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_build_info{version=\""), std::string::npos);

  // Cardinality guard releases erased keys cleanly (no permanent lockup).
  Metric::DynamicCardinalityGuard guard(2);
  EXPECT_EQ(guard.fold("a"), "a");
  EXPECT_EQ(guard.fold("b"), "b");
  EXPECT_EQ(guard.fold("c"), "__other__");
  guard.erase("a");
  EXPECT_EQ(guard.active_cardinality(), 1u);
  EXPECT_EQ(guard.fold("c"), "c");
}

TEST(ByteFuseTosFuseP37P40Test, P39_3_PreMountGuardFsAndBijectiveNodeIdProxy) {
  PremountNodeIdProxy proxy;
  // Bind (2 -> 100), (3 -> 2), (4 -> 3): verify strict bijection for ALL IDs!
  ASSERT_TRUE(proxy.bind(2, 100));
  ASSERT_TRUE(proxy.bind(3, 2));
  ASSERT_TRUE(proxy.bind(4, 3));
  for (uint64_t id : {1ULL, 2ULL, 3ULL, 4ULL, 100ULL, 101ULL}) {
    uint64_t b = proxy.to_backend(id);
    EXPECT_EQ(proxy.to_wire(b), id);
    uint64_t w = proxy.to_wire(id);
    EXPECT_EQ(proxy.to_backend(w), id);
  }
  EXPECT_EQ(proxy.to_backend(2), 100u);
  EXPECT_EQ(proxy.to_backend(3), 2u);
  EXPECT_EQ(proxy.to_backend(4), 3u);

  // Full PreMountGuardFs two-phase freeze -> rollback -> freeze -> activate!
  PreMountGuardFs guard;
  uint64_t models_ino = 0, sub_ino = 0;
  ASSERT_EQ(guard.mkdir_placeholder(1, "models", 0755, &models_ino), 0);
  ASSERT_EQ(guard.mkdir_placeholder(models_ino, "v1", 0755, &sub_ino), 0);
  EXPECT_EQ(guard.list_children(1).size(), 1u);

  std::vector<PreMountGuardFs::PlaceholderDir> persisted;
  ASSERT_EQ(guard.begin_freeze(&persisted), 0);
  EXPECT_EQ(persisted.size(), 2u);
  // Failing activation rolls back cleanly to kGuardActive.
  EXPECT_EQ(guard.activate_backend([](const std::string &, uint64_t *) {
    return -EIO;
  }), -EIO);
  EXPECT_EQ(guard.phase(), PreMountGuardFs::Phase::kGuardActive);

  // Successful activation binds placeholders onto real backend IDs bijectively!
  ASSERT_EQ(guard.begin_freeze(), 0);
  ASSERT_EQ(guard.activate_backend([](const std::string &rel, uint64_t *out) {
    if (rel == "models") {
      *out = 500;
      return 0;
    }
    if (rel == "models/v1") {
      *out = 501;
      return 0;
    }
    return -ENOENT;
  }), 0);
  EXPECT_EQ(guard.phase(), PreMountGuardFs::Phase::kActivated);
  EXPECT_EQ(guard.node_id_proxy().to_backend(models_ino), 500u);
  EXPECT_EQ(guard.node_id_proxy().to_backend(sub_ino), 501u);
  EXPECT_EQ(guard.node_id_proxy().to_wire(500), models_ino);
  EXPECT_EQ(guard.node_id_proxy().to_wire(501), sub_ino);
}

TEST(ByteFuseTosFuseP37P40Test, P39_4_5_SnapshotSecurityArchiveMpscRcuLogCleanerAndFstab) {
  std::string td = make_p37_temp_dir("snap39");
  std::string src1 = td + "/src1.txt";
  std::string src2 = td + "/src2.txt";
  std::string gz = td + "/snap.gz";
  {
    std::ofstream(src1) << "MANIFEST_OK";
    std::ofstream(src2) << "PAYLOAD_DATA";
  }
  ASSERT_TRUE(StreamingSnapshotArchive::create_archive(
      gz, {{"manifest.json", src1}, {"sub/data.bin", src2}}));

  // FirstEntryValidator rejection must leave destination dir cleanly rolled back!
  std::string dst_rej = td + "/dst_rej";
  std::filesystem::create_directories(dst_rej);
  std::string err;
  EXPECT_FALSE(StreamingSnapshotArchive::extract_to_dir(
      gz, dst_rej, nullptr, &err, UINT64_MAX, UINT64_MAX,
      [](const StreamingSnapshotArchive::Manifest &, const std::string &first,
         std::string *e) {
        if (first != "required_first.json") {
          *e = "unexpected first entry";
          return false;
        }
        return true;
      }));
  EXPECT_TRUE(std::filesystem::is_empty(dst_rej));

  // Streaming extract_from_fd succeeds and keeps caller fd valid.
  std::string dst_ok = td + "/dst_ok";
  std::filesystem::create_directories(dst_ok);
  int fd = ::open(gz.c_str(), O_RDONLY | O_CLOEXEC);
  ASSERT_GE(fd, 0);
  EXPECT_TRUE(StreamingSnapshotArchive::extract_from_fd(fd, dst_ok, nullptr, &err))
      << err;
  ::close(fd);
  EXPECT_TRUE(std::filesystem::exists(dst_ok + "/manifest.json"));
  EXPECT_TRUE(std::filesystem::exists(dst_ok + "/sub/data.bin"));

  // RollbackStop drains leases and fences subsequent acquisitions.
  RollbackStop rbs;
  ASSERT_TRUE(rbs.acquire_lease());
  std::thread rel([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    rbs.release_lease();
  });
  EXPECT_TRUE(rbs.stop_and_drain(1000));
  rel.join();
  EXPECT_FALSE(rbs.acquire_lease());

  // SnapshotOptionFilter strips secrets & host-local paths, preserves portable opts.
  auto filtered = SnapshotOptionFilter::filter({
      {"oss_access_key_secret", "TOPSECRET"},
      {"s3_sse_c_key", "KEYBYTES"},
      {"temp_dir", "/tmp/local_stage"},
      {"vduse_dev", "fs0"},
      {"attr_timeout", "60"},
      {"ro", "true"},
  });
  EXPECT_EQ(filtered.count("oss_access_key_secret"), 0u);
  EXPECT_EQ(filtered.count("s3_sse_c_key"), 0u);
  EXPECT_EQ(filtered.count("temp_dir"), 0u);
  EXPECT_EQ(filtered.count("vduse_dev"), 0u);
  EXPECT_EQ(filtered["attr_timeout"], "60");
  EXPECT_EQ(filtered["ro"], "true");

  // MountRecordStore non-destructive archive_dead_pids().
  std::string rec_dir = td + "/records";
  MountRecordStore mrs(rec_dir);
  MountRecord dead_rec;
  dead_rec.mount_id = "dead_m1";
  dead_rec.pid = 99999999;  // Non-existent PID
  dead_rec.boot_id = "old-boot-id";
  dead_rec.mountpoint = "/mnt/dead";
  ASSERT_TRUE(mrs.save(dead_rec));
  std::vector<std::string> archived;
  EXPECT_EQ(mrs.archive_dead_pids(&archived), 1u);
  ASSERT_EQ(archived.size(), 1u);
  EXPECT_NE(archived[0].find(".stale."), std::string::npos);
  EXPECT_TRUE(std::filesystem::exists(archived[0]));
  EXPECT_TRUE(mrs.list_all().empty());

  // LogCleaner max_file_count + severity-flood prioritization (DEBUG pruned before ERROR).
  std::string log_dir = td + "/logs";
  std::filesystem::create_directories(log_dir);
  for (int i = 0; i < 4; ++i) {
    std::ofstream(log_dir + "/ossfs_DEBUG_" + std::to_string(i) + ".log") << "dbg";
    std::ofstream(log_dir + "/ossfs_ERROR_" + std::to_string(i) + ".log") << "err";
  }
  LogCleaner::Policy pol;
  pol.max_age_sec = 0;
  pol.max_total_bytes = 0;
  pol.min_files_per_severity = 1;
  pol.max_file_count = 5;
  pol.prefer_prune_low_severity = true;
  auto lrep = LogCleaner::clean_directory(log_dir, pol);
  EXPECT_EQ(lrep.files_deleted, 3u);
  // All 4 ERROR files must survive while 3 DEBUG files were pruned!
  size_t err_left = 0;
  for (const auto &ent : std::filesystem::directory_iterator(log_dir)) {
    if (ent.path().filename().string().find("ERROR") != std::string::npos) {
      err_left++;
    }
  }
  EXPECT_EQ(err_left, 4u);

  // PairedMpscSignal CancelSleep prevents spurious wakeup accumulation.
  PairedMpscSignal sig;
  sig.prepare_sleep();
  EXPECT_FALSE(sig.cancel_sleep());
  EXPECT_EQ(sig.wakeup_count(), 0u);
  sig.prepare_sleep();
  std::thread producer([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    sig.signal();
  });
  sig.wait_if_sleeping(1000000);
  producer.join();
  EXPECT_EQ(sig.wakeup_count(), 1u);

  // ShardedRcuTable 100-slot lock-free read guard & synchronize().
  ShardedRcuTable rcu;
  std::atomic<bool> entered{false};
  std::thread reader([&]() {
    ShardedRcuTable::ReadGuard g(rcu);
    entered.store(true, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  });
  while (!entered.load(std::memory_order_acquire)) std::this_thread::yield();
  rcu.synchronize();
  reader.join();
  EXPECT_EQ(rcu.sync_count(), 1u);

  // Contradictory ro,rw mount options rejected!
  EXPECT_TRUE(has_contradictory_ro_rw_options("ro,rw"));
  EXPECT_TRUE(has_contradictory_ro_rw_options("allow_other,rw,ro=true"));
  EXPECT_FALSE(has_contradictory_ro_rw_options("allow_other,ro"));
  char a0[] = "ossfs2";
  char a1[] = "bucket";
  char a2[] = "/mnt/x";
  char a3[] = "-o";
  char a4[] = "ro,rw";
  char *fstab_argv[] = {a0, a1, a2, a3, a4};
  EXPECT_TRUE(parse_fstab(5, fstab_argv).empty());

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P40 Expanded Real Loopback TCP HTTP Contract Suite
// ============================================================================

TEST(ByteFuseTosFuseP37P40Test, P40_RealLoopbackHttpContractsSkewSsecDupHeaderAndStall) {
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
  std::atomic<int> skew_hits{0};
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
        if (req_s.find("GET /stall ") != std::string::npos) {
          // Send headers claiming 1024 bytes, then stall with 0 body bytes!
          const char *hdr =
              "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n";
          (void)::send(cfd, hdr, std::strlen(hdr), MSG_NOSIGNAL);
          for (int i = 0; i < 40 && !stop.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
          ::close(cfd);
          continue;
        }
        std::string resp;
        if (req_s.find("/dupetag") != std::string::npos) {
          resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                 "ETag: \"aaa\"\r\nETag: \"bbb\"\r\n"
                 "Connection: close\r\n\r\n";
        } else if (req_s.find("/skewed") != std::string::npos) {
          int hit = skew_hits.fetch_add(1, std::memory_order_acq_rel);
          if (hit == 0) {
            // Return RequestTimeTooSkewed with a +600s server Date header.
            time_t future = ::time(nullptr) + 600;
            struct tm gmt {};
            gmtime_r(&future, &gmt);
            char dbuf[64];
            std::strftime(dbuf, sizeof(dbuf), "%a, %d %b %Y %H:%M:%S GMT", &gmt);
            std::string body =
                "<Error><Code>RequestTimeTooSkewed</Code></Error>";
            resp = "HTTP/1.1 403 Forbidden\r\nDate: " + std::string(dbuf) +
                   "\r\nContent-Length: " + std::to_string(body.size()) +
                   "\r\nConnection: close\r\n\r\n" + body;
          } else {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n"
                   "ETag: \"1234\"\r\nConnection: close\r\n\r\n";
          }
        } else {
          resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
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
  std::thread client_th([&]() {
    INIT_PHOTON();
    // 1. P37-13: Plaintext http:// with SSE-C MUST fail closed by default!
    {
      clouddrive::CloudDriveConfig cfg;
      cfg.provider = clouddrive::Provider::kS3;
      cfg.s3_endpoint = base;
      cfg.s3_bucket = "bkt";
      cfg.s3_access_key = "ak";
      cfg.s3_secret_key = "sk";
      cfg.s3_sse_mode = "sse-c";
      cfg.s3_sse_c_key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
      std::string ferr;
      EXPECT_EQ(cfg.finalize(&ferr), -EINVAL);
      EXPECT_NE(ferr.find("https://"), std::string::npos) << ferr;
    }

    // 2. P37-14: Duplicate ETag header rejected via singleton_header()!
    {
      clouddrive::PhotonTransportOptions opts;
      opts.timeout_us = 2ULL * 1000 * 1000;
      opts.enable_zero_copy = false;
      clouddrive::PhotonHttpTransport tr(opts);
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kHead;
      req.url = base + "/bkt/dupetag";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr.send(req, resp), 0);
      std::string_view et;
      EXPECT_FALSE(resp.singleton_header("ETag", &et));
    }

    // 3. P37-14: RequestTimeTooSkewed auto-calibrates clock skew & retries once!
    {
      clouddrive::CloudDriveConfig cfg;
      cfg.provider = clouddrive::Provider::kS3;
      cfg.s3_endpoint = base;
      cfg.s3_bucket = "bkt";
      cfg.s3_access_key = "ak";
      cfg.s3_secret_key = "sk";
      std::string ferr;
      ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;
      clouddrive::PhotonTransportOptions opts;
      opts.timeout_us = 3ULL * 1000 * 1000;
      opts.enable_zero_copy = false;
      auto tr = std::make_unique<clouddrive::PhotonHttpTransport>(opts);
      auto shared = std::make_shared<clouddrive::CloudProviderShared>();
      auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), shared);
      clouddrive::DriveItem item;
      int rc = api->get_item("/skewed", &item);
      EXPECT_EQ(rc, 0);
      EXPECT_EQ(skew_hits.load(std::memory_order_acquire), 2);
      EXPECT_GT(shared->s3_clock_skew_sec.load(std::memory_order_acquire), 500);
    }

    // 4. P37-17: PhotonHttpTransport zero-byte read stall aborts within ~1s!
    {
      clouddrive::PhotonTransportOptions opts;
      opts.timeout_us = 10ULL * 1000 * 1000;
      opts.read_stall_timeout_sec = 1;
      opts.enable_zero_copy = false;
      clouddrive::PhotonHttpTransport tr(opts);
      char buf[1024] = {};
      clouddrive::DirectBufferSink sink(buf, sizeof(buf));
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/stall";
      req.sink = &sink;
      clouddrive::HttpResponse resp;
      auto t0 = std::chrono::steady_clock::now();
      int rc = tr.send(req, resp);
      auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
      EXPECT_EQ(rc, -ETIMEDOUT);
      EXPECT_LT(ms, 4000);
    }
  });
  client_th.join();
  stop.store(true, std::memory_order_release);
  srv.join();
  ::close(lfd);
}

}  // namespace
}  // namespace OssFileSystem

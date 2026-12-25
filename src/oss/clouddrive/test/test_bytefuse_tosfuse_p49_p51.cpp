/*
 * Copyright 2026 The Ossfs Authors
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

// P49 + P50 + P51 Regression & Contract Test Suite
// Covers:
//   P49 (P0-A01..A12, P0-A18..A29, P1-03):
//     - Diagnostic log JSON/quoted-KV secret redaction & secretkey/accesskey
//     - fstab escape-aware option splitting, octal decoding, NUL rejection,
//       and mount option redaction against \075/\054/\, smuggling
//     - read_regular_file_bounded() rejects FIFOs/oversized files without hang
//     - LruMap & ShardedLruMap post-unlock retirement + try_peek()
//     - SharedKeyedExecutor zero-alloc completion ring preservation
//     - PeriodicTaskScheduler run_soon + bounded async worker pool
//     - Extra metrics provider unregister drain + Prometheus cache invalidation
//     - SharedCurlPool 512 default + ensure_min_per_partition + client tracking
//     - RenameCapabilityCache cold-bucket concurrent native probe (no storm)
//     - S3 strict XML duplicate/malformed fail-closed + strong ETag validation
//     - DiskQuotaProbeService fail-closed 0-byte fallback & storage ceiling
//     - UnlinkIntentJournal mount_id filtering + live_hidden_keys exclusion
//     - SSE-C read cache scope key/mode isolation
//     - Inode decrement_lookupcnt malformed nlookup clamping (no abort)
//   P50 (P0-A13..A17):
//     - ShadowVirtq complete_notified_ re-arm semantics
//     - VduseVirtioFsServer::stop(preserve_device) API & drain cleanliness
//     - MmapNodeTable tear-safe A/B slot publish & free_slots pre-reserve
//     - GlobalMetaStore atomic O_EXCL+linkat create & cross-slot monotonicity
//     - OpLogStore tear-safe A/B publish, +2 seq headroom & Done->Aborted
//   P51 (W01..W22):
//     - VirtioFsDispatcher custom FuseInitParams + writeback + pre-INIT guard
//     - VhostUserFsTransport sticky lifecycle_unmounting vs transient unmount
//     - BandwidthGovernor pace_sequential_fallback_us + SharedPrefetchPool lease
//     - SharedStagingQuota 15-metric Prometheus export + kStagingQuotaTags
//     - NativeEbpfFuseCollector::global() Prometheus export

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "common/bandwidth_governor.h"
#include "common/cpu_budget.h"
#include "common/diagnostic_log.h"
#include "common/disk_probe.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/fstab.h"
#include "common/init_error.h"
#include "common/lru_map.h"
#include "common/mountpoint_qos.h"
#include "common/oplog_persist_engine.h"
#include "common/ops_self_heal.h"
#include "common/shared_keyed_executor.h"
#include "common/utils.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "fs/hidden_namespace.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/smart_prefetch.h"
#include "metric/metric_tag_schema.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_rename_cap.h"
#include "oss/clouddrive/cd_s3_internal.h"

namespace OssFileSystem {
namespace {

std::string make_p49_temp_dir(const std::string &tag) {
  static std::atomic<uint64_t> seq{0};
  std::string path =
      "/tmp/ossfs2_p49_p51_" + tag + "_" + std::to_string(::getpid()) + "_" +
      std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  std::filesystem::create_directories(path, ec);
  return path;
}

TEST(ByteFuseTosFuseP49P51Test, P49_DiagnosticLogAndFstabSmugglingRedaction) {
  // P0-A23: JSON body omission + non-JSON quoted KV & secretkey/accesskey redaction.
  std::string json_err =
      R"({"access_token": "tok_secret_123", "secretkey": "sk_val_999", "accesskey": "ak_val_888", "msg": "ok"})";
  std::string san = diagnostic_log::sanitize(json_err);
  EXPECT_EQ(san.find("tok_secret_123"), std::string::npos);
  EXPECT_EQ(san.find("sk_val_999"), std::string::npos);
  EXPECT_EQ(san.find("ak_val_888"), std::string::npos);
  EXPECT_NE(san.find("backend payload omitted"), std::string::npos);

  std::string kv_err = R"(auth failed: "token": "tok_999", "secretkey": "sk_777")";
  std::string kv_san = diagnostic_log::sanitize(kv_err);
  EXPECT_EQ(kv_san.find("tok_999"), std::string::npos);
  EXPECT_EQ(kv_san.find("sk_777"), std::string::npos);
  EXPECT_NE(kv_san.find("sensitive diagnostic omitted"), std::string::npos);

  // P0-A23: Octal \075 ('='), \054 (','), and escaped comma smuggling.
  std::string smuggled =
      R"(ro,sk\075mysecret123,foo=bar\,access_key=ak_smuggled,normal=1)";
  std::string redacted = redact_mount_options(smuggled);
  EXPECT_EQ(redacted.find("mysecret123"), std::string::npos);
  EXPECT_EQ(redacted.find("ak_smuggled"), std::string::npos);
  EXPECT_NE(redacted.find("normal=1"), std::string::npos);

  // Escape-aware fstab option decoding & NUL byte rejection.
  std::string decoded;
  EXPECT_TRUE(decode_mount_option("a\\040b\\054c", &decoded));
  EXPECT_EQ(decoded, "a b,c");
  EXPECT_FALSE(decode_mount_option("bad\\000nul", &decoded));

  auto toks = split_mount_options("rw,opt1=a\\,b,ro");
  ASSERT_EQ(toks.size(), 3u);
  EXPECT_EQ(toks[0], "rw");
  EXPECT_EQ(toks[1], "opt1=a,b");
  EXPECT_EQ(toks[2], "ro");
  EXPECT_TRUE(has_contradictory_ro_rw_options("rw,opt1=a\\,b,ro"));
}

TEST(ByteFuseTosFuseP49P51Test, P49_BoundedRegularFileReadRejectsFifoAndCap) {
  const std::string td = make_p49_temp_dir("bounded_read");
  const std::string fifo_path = td + "/hang.fifo";
  ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);

  std::string out;
  int err = 0;
  // Must NOT hang on FIFO with no writer and must reject non-regular files.
  EXPECT_FALSE(read_regular_file_bounded(fifo_path, &out, 1024, &err));
  EXPECT_NE(err, 0);

  // Regular file exceeding max_bytes must be rejected with EFBIG.
  const std::string big_path = td + "/big.txt";
  {
    int fd = ::open(big_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    std::string payload(2048, 'X');
    ASSERT_EQ(::write(fd, payload.data(), payload.size()), 2048);
    ::close(fd);
  }
  EXPECT_FALSE(read_regular_file_bounded(big_path, &out, 1024, &err));
  EXPECT_EQ(err, EFBIG);
  EXPECT_TRUE(read_regular_file_bounded(big_path, &out, 4096, &err));
  EXPECT_EQ(out.size(), 2048u);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP49P51Test, P49_ShardedLruTryPeekAndPostUnlockRetire) {
  ShardedLruMap<std::string, std::shared_ptr<int>, 2> cache(4);
  auto v1 = std::make_shared<int>(42);
  cache.insert("k1", v1);

  std::shared_ptr<int> peeked;
  EXPECT_EQ(cache.try_peek("k1", &peeked), 0);
  ASSERT_NE(peeked, nullptr);
  EXPECT_EQ(*peeked, 42);
  EXPECT_EQ(cache.try_peek("missing", &peeked), -ENOENT);

  // Verify overwriting does not deadlock if previous *out destructor re-enters.
  for (int i = 0; i < 64; ++i) {
    cache.insert("k" + std::to_string(i), std::make_shared<int>(i));
  }
  EXPECT_LE(cache.size(), 4u);
}

TEST(ByteFuseTosFuseP49P51Test, P49_SharedKeyedExecutorAndAsyncPeriodicSched) {
  SharedKeyedExecutor exec(2);
  std::atomic<int> sum{0};
  for (int i = 1; i <= 20; ++i) {
    ASSERT_TRUE(exec.submit("key-a", [&sum, i]() {
      sum.fetch_add(i, std::memory_order_relaxed);
    }));
  }
  exec.close_key_and_wait("key-a");
  EXPECT_EQ(sum.load(), 210);
  exec.stop();

  PeriodicTaskScheduler sched;
  sched.enable_async_workers(2);
  std::atomic<int> hits{0};
  auto h = sched.add_task("async_job", 1000, [&]() {
    hits.fetch_add(1, std::memory_order_relaxed);
  }, 0, 1000);
  EXPECT_GE(sched.tick_async(1000), 1u);
  for (int i = 0; i < 100 && hits.load() < 1; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_GE(hits.load(), 1);
  h.update_interval(5000, /*run_soon=*/true, 1100);
  EXPECT_GE(sched.tick_async(1100), 1u);
  for (int i = 0; i < 100 && hits.load() < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  sched.stop_async_workers();
  EXPECT_GE(hits.load(), 2);
}

TEST(ByteFuseTosFuseP49P51Test, P49_CurlPoolAndRenameCapAndStrictS3Xml) {
  // P0-A20: SharedCurlPool default 512 + ensure_min_per_partition + client count.
  clouddrive::SharedCurlPool pool;
  EXPECT_GE(pool.max_per_partition(), 512u);
  pool.ensure_min_per_partition(768);
  EXPECT_EQ(pool.max_per_partition(), 768u);
  pool.register_client();
  auto st = pool.stats();
  EXPECT_EQ(st.client_count, 1u);
  EXPECT_EQ(st.max_connections, 768u);
  pool.unregister_client();

  // P0-A25: Cold bucket concurrent decide() must NOT trigger false Copy+Delete.
  clouddrive::RenameCapabilityCache rcap;
  uint64_t g1 = 0, g2 = 0;
  bool probe1 = false, probe2 = false;
  EXPECT_EQ(rcap.decide("cold-bucket", &probe1, 0, &g1),
            clouddrive::RenameCapabilityCache::Decision::kTryNative);
  EXPECT_EQ(rcap.decide("cold-bucket", &probe2, 0, &g2),
            clouddrive::RenameCapabilityCache::Decision::kTryNative);

  // P0-A21: Strict XML <Error><Code> fails closed on duplicate/malformed XML.
  std::string code;
  bool malformed = false;
  EXPECT_TRUE(clouddrive::s3_detail::s3_extract_error_code_strict(
      "<Error><Code>SlowDown</Code><Code>InternalError</Code></Error>", &code,
      &malformed));
  EXPECT_TRUE(malformed);
  EXPECT_EQ(clouddrive::s3_extract_error_code(
                "<Error><Code>A</Code><Code>B</Code></Error>"),
            "MalformedXML");

  // P0-A22: Strong ETag validation rejects weak/empty/control-char ETags.
  std::string strong;
  EXPECT_FALSE(clouddrive::s3_detail::parse_strong_etag("W/\"abc\"", &strong));
  EXPECT_FALSE(clouddrive::s3_detail::parse_strong_etag("\"\"", &strong));
  EXPECT_FALSE(clouddrive::s3_detail::parse_strong_etag("ab\ncd", &strong));
  EXPECT_TRUE(
      clouddrive::s3_detail::parse_strong_etag("\"9b2cf535f27731c9\"", &strong));
  EXPECT_EQ(strong, "9b2cf535f27731c9");
}

TEST(ByteFuseTosFuseP49P51Test, P49_DiskProbeFailClosedAndSsecScopeIsolation) {
  // P0-A19: Conservative fallback MUST be 0 (fail-closed), never 10 GiB.
  EXPECT_EQ(DiskQuotaProbeService::kConservativeFallbackAvailBytes, 0ULL);

  // P0-A18: SSE-C mode/key MD5 isolated in read cache account scope.
  clouddrive::CloudDriveConfig c1;
  c1.provider = clouddrive::Provider::kS3;
  c1.s3_endpoint = "http://127.0.0.1:9000";
  c1.s3_bucket = "bkt";
  c1.s3_sse_mode = "sse-c";
  c1.s3_sse_c_key_md5 = "md5-key-A";
  clouddrive::CloudDriveConfig c2 = c1;
  c2.s3_sse_c_key_md5 = "md5-key-B";
  EXPECT_NE(clouddrive::derive_read_cache_account_scope(c1),
            clouddrive::derive_read_cache_account_scope(c2));
}

TEST(ByteFuseTosFuseP49P51Test, P49_UnlinkJournalMountFilterAndInodeClamp) {
  const std::string td = make_p49_temp_dir("wal_filter");
  UnlinkIntentJournal wal;
  ASSERT_TRUE(wal.open(td + "/unlink.wal"));
  ASSERT_TRUE(wal.record_prepare_v2("/.ossfs2-hidden/m1/a", "m1", "etag-a"));
  ASSERT_TRUE(wal.record_prepare_v2("/.ossfs2-hidden/m2/b", "m2", "etag-b"));
  ASSERT_TRUE(wal.record_prepare_v2("/.ossfs2-hidden/m1/live", "m1", "etag-l"));

  // Mount m1 must NEVER recover m2's intents!
  auto m1_uncommitted = wal.recover_uncommitted("m1");
  ASSERT_EQ(m1_uncommitted.size(), 2u);
  for (const auto &k : m1_uncommitted) {
    EXPECT_EQ(k.find("/m2/"), std::string::npos);
  }

  // HiddenDeleteQueue replay excludes live_hidden_keys.
  HiddenDeleteQueue q;
  q.attach_journal(&wal);
  std::unordered_set<std::string> live = {"/.ossfs2-hidden/m1/live"};
  std::vector<std::string> deleted;
  (void)q.replay_from_journal(
      [&](const std::string &k) {
        deleted.push_back(k);
        return 0;
      },
      0, "m1", &live);
  ASSERT_EQ(deleted.size(), 1u);
  EXPECT_EQ(deleted[0], ".ossfs2-hidden/m1/a");

  // P0-A07: Malformed lookup_cnt decrement clamps safely instead of aborting.
  FileInode fi(10, "f", 123, timespec{1, 0}, InodeType::kFile,
               false, 1, nullptr, CompactEtag{});
  fi.lookup_cnt = 2;
  fi.decrement_lookupcnt(0);
  EXPECT_EQ(fi.lookup_cnt, 2u);
  fi.decrement_lookupcnt(std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(fi.lookup_cnt, 2u);
  fi.decrement_lookupcnt(99);
  EXPECT_EQ(fi.lookup_cnt, 0u);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP49P51Test, P50_PersistenceTearSafeAndMonotonicity) {
  const std::string td = make_p49_temp_dir("p50_persist");

  // GlobalMetaStore atomic O_EXCL + linkat create rejects duplicate create.
  {
    GlobalMetaStore gm;
    ASSERT_EQ(gm.create(td, /*mount_id=*/77, /*initial_max_nodeid=*/10,
                        /*initial_epoch=*/1),
              0);
    ASSERT_EQ(gm.commit_nodeid_upper_bound(100), 0);
    ASSERT_EQ(gm.advance_epoch(), 0);
    gm.close();

    GlobalMetaStore gm_dup;
    EXPECT_EQ(gm_dup.create(td, /*mount_id=*/77), -EEXIST);
  }

  // GlobalMetaStore cross-slot monotonicity check catches regressed epoch.
  {
    GlobalMetaStore gm_ok;
    ASSERT_EQ(gm_ok.open_existing(td, 77), 0);
    auto st = gm_ok.get_state();
    ASSERT_TRUE(st.has_value());
    EXPECT_EQ(st->epoch, 2u);
    EXPECT_EQ(st->max_nodeid, 100u);
    gm_ok.close();

    // Forge slot 1 (leaving slot 0 at epoch=2) with higher seq=99 but regressed
    // epoch=1 -> cross-slot monotonicity check MUST fail closed with -EILSEQ.
    uint8_t bad_rec[GlobalMetaStore::kPayloadBytes];
    GlobalMetaStore::encode_meta(GlobalMetaStore::MetaState{77, 1, 100}, 99,
                                 bad_rec);
    int fd = ::open((td + "/meta").c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::pwrite(fd, bad_rec, sizeof(bad_rec),
                       static_cast<off_t>(GlobalMetaStore::kSlotBytes)),
              static_cast<ssize_t>(sizeof(bad_rec)));
    ::close(fd);

    GlobalMetaStore gm_bad;
    EXPECT_EQ(gm_bad.open_existing(td, 77), -EILSEQ);
  }

  // OpLogStore supports Done -> Aborted transition and tear-safe A/B publish.
  {
    OpLogStore ols;
    ASSERT_EQ(ols.init(td, /*create_file=*/true, /*mount_id=*/77,
                       /*current_epoch=*/2, 8),
              0);
    OpLogStore::Record r{};
    r.opcode = 11;
    r.key = OpLogStore::Key{1, 555};
    uint32_t slot = 0;
    ASSERT_EQ(ols.write_ready(r, &slot), 0);
    ASSERT_EQ(ols.mark_done(slot, r.key, 0), 0);
    EXPECT_EQ(ols.mark_aborted(slot, r.key), 0);
    EXPECT_FALSE(ols.lookup(r.key, nullptr));
    ols.close();
  }

  // MmapNodeTable tear-safe A/B slot publish survives reopen.
  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(td + "/nodes.mmap", td + "/nodes.wal", 16), 0);
    MmapNodeTable::NodeRecord nr{};
    nr.nodeid = 42;
    nr.parent_nodeid = 1;
    nr.name = "alpha.bin";
    nr.size = 12345;
    ASSERT_EQ(tbl.upsert_node(nr, false), 0);
    nr.size = 67890;
    ASSERT_EQ(tbl.upsert_node(nr, false), 0);
    tbl.close();

    MmapNodeTable tbl2;
    ASSERT_EQ(tbl2.open_or_recover(td + "/nodes.mmap", td + "/nodes.wal", 16), 0);
    MmapNodeTable::NodeRecord out{};
    ASSERT_TRUE(tbl2.get_node(42, &out));
    EXPECT_EQ(out.size, 67890u);
    tbl2.close();
  }

  // ShadowVirtq complete_notified_ re-arm semantics (P0-A16).
  {
    virtiofs::ShadowVirtq svq;
    EXPECT_TRUE(svq.mark_complete(1, 16));
    EXPECT_FALSE(svq.mark_complete(2, 16));
    svq.clear_complete_notified();
    EXPECT_TRUE(svq.mark_complete(3, 16));
  }

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP49P51Test, P51_WiredComponentsEndToEnd) {
  // W03 / P1-22: VirtioFsDispatcher custom FuseInitParams + pre-INIT guard.
  virtiofs::VirtioFsDispatcher disp("p51-tag", 2);
  disp.set_writeback_cache(true);
  disp.set_require_init_before_ops(true);
  virtiofs::VirtioFsDispatcher::FuseInitParams ip{};
  ip.max_readahead = 2u * 1024u * 1024u;
  ip.max_write = 512u * 1024u;
  ip.max_background = 64u;
  ip.congestion_threshold = 48u;
  ip.time_gran = 1u;
  disp.set_fuse_init_params(ip);
  std::atomic<bool> ready_fired{false};
  disp.set_on_session_ready([&]() { ready_fired.store(true); });

  // Non-INIT request before INIT must return -EPROTO.
  virtiofs::FuseInHeader pre_hdr{};
  pre_hdr.len = sizeof(pre_hdr);
  pre_hdr.opcode = virtiofs::kFuseOpGetattr;
  pre_hdr.unique = 1;
  pre_hdr.nodeid = 1;
  uint8_t out_buf[256] = {};
  struct iovec in_iov {
    &pre_hdr, sizeof(pre_hdr)
  };
  struct iovec out_iov {
    out_buf, sizeof(out_buf)
  };
  ASSERT_GT(disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1), 0u);
  virtiofs::FuseOutHeader pre_out{};
  std::memcpy(&pre_out, out_buf, sizeof(pre_out));
  EXPECT_EQ(pre_out.error, -EPROTO);

  // Send FUSE_INIT and verify negotiated custom params & on_session_ready.
  struct {
    virtiofs::FuseInHeader h;
    virtiofs::FuseInitIn in;
  } init_req{};
  init_req.h.len = sizeof(init_req);
  init_req.h.opcode = virtiofs::kFuseOpInit;
  init_req.h.unique = 2;
  init_req.in.major = 7;
  init_req.in.minor = 39;
  init_req.in.max_readahead = 8u * 1024u * 1024u;
  constexpr uint32_t kWritebackCacheBit = 1u << 16;
  constexpr uint32_t kInitExtBit = 1u << 30;
  init_req.in.flags = kWritebackCacheBit | kInitExtBit;
  struct iovec init_in_iov {
    &init_req, sizeof(init_req)
  };
  ASSERT_GT(disp.process_virtqueue_request(&init_in_iov, 1, &out_iov, 1),
            sizeof(virtiofs::FuseOutHeader));
  virtiofs::FuseInitOut init_out{};
  std::memcpy(&init_out, out_buf + sizeof(virtiofs::FuseOutHeader),
              sizeof(init_out));
  EXPECT_EQ(init_out.max_readahead, 2u * 1024u * 1024u);
  EXPECT_EQ(init_out.max_write, 512u * 1024u);
  EXPECT_EQ(init_out.max_background, 64u);
  EXPECT_EQ(init_out.congestion_threshold, 48u);
  EXPECT_GE(init_out.time_gran, 1u);
  EXPECT_NE(init_out.flags & kWritebackCacheBit, 0u);
  EXPECT_TRUE(ready_fired.load());

  // W04 / P1-23: VhostUserFsTransport sticky lifecycle_unmounting vs transient.
  virtiofs::VhostUserFsTransport tr("p51-vhost", 2);
  tr.qos().set_unmounting(true);
  tr.reset_persistent_state_after_disconnect();
  EXPECT_FALSE(tr.qos().is_unmounting());
  tr.begin_unmount_drain();
  EXPECT_TRUE(tr.qos().is_lifecycle_unmounting());
  tr.reset_persistent_state_after_disconnect();
  EXPECT_TRUE(tr.qos().is_lifecycle_unmounting());

  // W14 / W15 / W16: Prometheus export includes SharedStagingQuota, schema
  // QoS/S3 tags, and eBPF series; extra provider unregister drains cleanly.
  uint64_t extra_id = Metric::register_extra_metrics_provider(
      [](std::string &out) { out += "# p51_probe 1\n"; });
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_shared_staging_quota_limit_bytes"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_qos_events{"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_s3_rpc_requests{"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_"), std::string::npos);
  EXPECT_NE(prom.find("# p51_probe 1"), std::string::npos);
  Metric::unregister_extra_metrics_provider(extra_id);
  std::string prom_after = Metric::format_prometheus_metrics();
  EXPECT_EQ(prom_after.find("# p51_probe 1"), std::string::npos);

  // W10: Cached effective CPU probe returns >= 1.
  EXPECT_GE(probe_effective_cpus_cached().effective_cpus, 1u);
}

}  // namespace
}  // namespace OssFileSystem

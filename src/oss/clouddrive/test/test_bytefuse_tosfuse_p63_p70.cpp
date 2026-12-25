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

// Comprehensive regression test suite covering Waves P63 -> P70
// (G63-P0-01..34, G63-P1-01..30, G63-P2-01..13).

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "common/access_log.h"
#include "common/bandwidth_governor.h"
#include "common/cgroup_mem.h"
#include "common/control_error.h"
#include "common/cpu_budget.h"
#include "common/disk_probe.h"
#include "common/fsx_ioctl.h"
#include "common/init_error.h"
#include "common/logger.h"
#include "common/lru_map.h"
#include "common/mount_record_store.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/ops_self_heal.h"
#include "common/p53_scaling_helpers.h"
#include "common/posix_acl_inherit.h"
#include "common/resource_guard.h"
#include "common/sharded_doubly_buffered_data.h"
#include "common/sharded_histogram.h"
#include "common/shared_keyed_executor.h"
#include "common/staging_fs_guard.h"
#include "common/virtiofs_transport.h"
#include "fs/disk_cache.h"
#include "fs/mmap_node_table.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_crypt.h"
#include "oss/clouddrive/cd_part_update.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/clouddrive/cd_s3.h"
#include "oss/clouddrive/cd_s3_internal.h"
#include "test/testutil/log_checker.h"

namespace OssFileSystem {
namespace {

std::string make_p63_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_p63_p70_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  return dir;
}

TEST(ByteFuseTosFuseP63P70Test, P63_SharedLoopRegistryAndQosHardening) {
  // G63-P0-05: SharedLoopRegistry unregisters synchronously and wakes promptly.
  SharedLoopRegistry reg;
  std::atomic<int> ticks{0};
  auto id = reg.register_task("p63_fast", 5ULL, [&]() {
    ticks.fetch_add(1, std::memory_order_relaxed);
  });
  ASSERT_GT(id, 0ULL);
  for (int i = 0; i < 60 && ticks.load() < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_GE(ticks.load(), 1);
  reg.unregister_task(id);
  int after_unreg = ticks.load();
  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  EXPECT_EQ(ticks.load(), after_unreg);

  // G63-P0-04: MountpointQosController rejects negative/overflow values.
  MountpointQosController qos;
  std::string err;
  EXPECT_FALSE(qos.apply_spec("read_bw=-1", &err));
  EXPECT_FALSE(qos.apply_spec("read_bw=99999999999999999999999999", &err));
  EXPECT_TRUE(qos.apply_spec("read_bw=1048576", &err));
  EXPECT_EQ(qos.get_config(MountpointQosController::Dim::kReadBw).rate_per_sec,
            1048576ULL);
}

TEST(ByteFuseTosFuseP63P70Test, P64_P67_S3TosPartUpdateSigV4AndJsonErrors) {
  using namespace clouddrive;
  // G63-P0-19: PartUpdateProtocol HTTPS SSE-C allowed, HTTP SSE-C blocked,
  // and exact (HTTP, Code, EC) failure classification.
  EXPECT_TRUE(PartUpdateProtocol::is_allowed_for_ssec(true, /*is_https=*/true));
  EXPECT_FALSE(
      PartUpdateProtocol::is_allowed_for_ssec(true, /*is_https=*/false));
  EXPECT_TRUE(
      PartUpdateProtocol::is_allowed_for_ssec(false, /*is_https=*/false));

  // G71-P0-13: Corrected TOS FNS EC matrix (0005-00000217 = AppendOutcomeUnknown,
  // 0005-00000218 = 503 AppendNotCommitted transient retryable, 0005-00000005 = conflict,
  // 0005-00000028 = precondition fail).
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(500, "AppendOutcomeUnknown",
                                                    "0005-00000217"),
            PartUpdateFailureClass::kAmbiguousUnknown);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(503, "AppendNotCommitted",
                                                    "0005-00000218"),
            PartUpdateFailureClass::kTransient);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(409, "UpdateConflict",
                                                    "0005-00000005"),
            PartUpdateFailureClass::kConflict);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(412, "ConditionNotMet",
                                                    "0005-00000028"),
            PartUpdateFailureClass::kPreconditionFail);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(501, "NotImplemented", ""),
            PartUpdateFailureClass::kUnsupported);

  // G63-P1-01: s3_sign_v4 signs `x-tos-*` headers alongside `x-amz-*`.
  S3SigV4Input sin;
  sin.method = "PUT";
  sin.host_hdr = "tos-cn-beijing.volces.com";
  sin.canonical_uri = "/bucket/obj";
  sin.extra_headers.push_back(HttpHeader{"x-tos-symlink-target", "/dst"});
  sin.payload_sha256 = "UNSIGNED-PAYLOAD";
  sin.access_key = "AKTEST";
  sin.secret_key = "SKTEST";
  sin.region = "cn-beijing";
  sin.amz_date = "20261225T000000Z";
  S3SigV4Output sout;
  ASSERT_TRUE(s3_sign_v4(sin, &sout));
  EXPECT_NE(sout.authorization.find("x-tos-symlink-target"), std::string::npos);

  // G63-P1-02: JSON error code + EC extraction & strict parse_u64_sv.
  const std::string jerr =
      R"({"Code":"UpdateConflict","EC":"0005-00000217","RequestId":"r1"})";
  EXPECT_EQ(s3_extract_error_code(jerr), "UpdateConflict");
  EXPECT_EQ(s3_extract_error_ec(jerr), "0005-00000217");

  uint64_t uval = 0;
  EXPECT_TRUE(parse_u64_sv("12345", &uval));
  EXPECT_EQ(uval, 12345ULL);
  EXPECT_FALSE(parse_u64_sv(" 12345", &uval));
  EXPECT_FALSE(parse_u64_sv("12345 ", &uval));
  EXPECT_FALSE(parse_u64_sv("123abc", &uval));
}

TEST(ByteFuseTosFuseP63P70Test, P65_P69_VirtioFsProtocolHardening) {
  using namespace virtiofs;
  VirtioFsDispatcher disp("p69fs", 2);
  disp.set_require_init_before_ops(true);
  VirtioFsDispatcher::FuseInitParams ip;
  ip.max_write = 4U << 20;
  ip.max_readahead = 4U << 20;
  ip.max_background = 128;
  ip.congestion_threshold = 96;
  ip.time_gran = 1;
  disp.set_fuse_init_params(ip);

  // G63-P1-15: Truncated FUSE_INIT (< 16B) MUST return -EPROTO and NOT init.
  {
    FuseInHeader ih{};
    ih.len = sizeof(FuseInHeader) + 8;
    ih.opcode = kFuseOpInit;
    ih.unique = 1;
    uint8_t tiny[8] = {};
    FuseOutHeader oh{};
    uint8_t out_pl[128] = {};
    struct iovec in_v[2] = {{&ih, sizeof(ih)}, {tiny, sizeof(tiny)}};
    struct iovec out_v[2] = {{&oh, sizeof(oh)}, {out_pl, sizeof(out_pl)}};
    (void)disp.process_virtqueue_request(in_v, 2, out_v, 2);
    EXPECT_EQ(oh.error, -EPROTO);
    EXPECT_FALSE(disp.is_initialized());
  }

  // Valid FUSE_INIT negotiates max_pages > 256 (uncapped up to 4096).
  {
    FuseInHeader ih{};
    ih.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
    ih.opcode = kFuseOpInit;
    ih.unique = 2;
    FuseInitIn ii{};
    ii.major = 7;
    ii.minor = 39;
    ii.max_readahead = 4U << 20;
    ii.flags = (1u << 22) | (1u << 30);
    FuseOutHeader oh{};
    FuseInitOut io{};
    struct iovec in_v[2] = {{&ih, sizeof(ih)}, {&ii, sizeof(ii)}};
    struct iovec out_v[2] = {{&oh, sizeof(oh)}, {&io, sizeof(io)}};
    (void)disp.process_virtqueue_request(in_v, 2, out_v, 2);
    EXPECT_EQ(oh.error, 0);
    EXPECT_TRUE(disp.is_initialized());
    EXPECT_GT(io.max_pages, 256u);
  }

  // Out-of-range handler error codes (>0 or <-4095) are clamped to -EIO, and
  // total_extlen trailing bytes are stripped cleanly before handler invocation.
  size_t seen_len = 9999;
  disp.set_handler([&](const FuseInHeader &, const void *, size_t in_len,
                       void *, size_t, size_t *out_len) -> int {
    seen_len = in_len;
    *out_len = 0;
    return -99999;
  });
  {
    FuseInHeader ih{};
    ih.len = sizeof(FuseInHeader) + 16;
    ih.opcode = kFuseOpGetattr;
    ih.unique = 3;
    ih.nodeid = 1;
    ih.total_extlen = 1;  // 8 trailing extension bytes -> payload becomes 8B
    uint8_t pl[16] = {};
    FuseOutHeader oh{};
    struct iovec in_v[2] = {{&ih, sizeof(ih)}, {pl, sizeof(pl)}};
    struct iovec out_v[1] = {{&oh, sizeof(oh)}};
    (void)disp.process_virtqueue_request(in_v, 2, out_v, 1);
    EXPECT_EQ(seen_len, 8u);
    EXPECT_EQ(oh.error, -EIO);
  }
}

TEST(ByteFuseTosFuseP63P70Test, P67_P68_ExecutorQuotaAclPrefixAndMmapTable) {
  // G63-P1-19: SharedKeyedExecutor sharded (group, lane) affinity & try_schedule.
  {
    SharedKeyedExecutor exec(4, 32);
    std::atomic<int> done{0};
    std::vector<int> order;
    std::mutex om;
    for (int i = 0; i < 6; ++i) {
      auto r = exec.try_schedule(
          "mnt-a",
          [&, i]() {
            std::lock_guard<std::mutex> lk(om);
            order.push_back(i);
            done.fetch_add(1, std::memory_order_release);
          },
          /*lane=*/1);
      EXPECT_EQ(r, SharedKeyedExecutor::TryScheduleResult::kScheduled);
    }
    for (int i = 0; i < 100 && done.load() < 6; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_EQ(done.load(), 6);
    EXPECT_EQ(order, (std::vector<int>{0, 1, 2, 3, 4, 5}));
  }

  // G63-P1-06: StagingFsGuard conservative 10 GiB fallback (NEVER 0 unlimited!).
  uint64_t fb = StagingFsGuard::reconfigure_auto_quota_shares(
      "/nonexistent_p68_probe_path_xyz", /*active_mounts=*/2,
      /*part_size=*/8ULL << 20);
  EXPECT_GT(fb, 0ULL);
  EXPECT_LE(fb, (10ULL << 30));

  // G63-P1-13: PosixAclHelper::check_access() respects ACL_USER / ACL_MASK.
  // Construct minimal POSIX.1e access ACL xattr (version=2, entries: USER_OBJ=7,
  // USER uid=2000 perm=4, GROUP_OBJ=0, MASK=4, OTHER=0).
  std::string acl_blob(4 + 5 * 8, '\0');
  uint32_t ver = 2;
  std::memcpy(acl_blob.data(), &ver, 4);
  auto put_ent = [&](size_t idx, uint16_t tag, uint16_t perm, uint32_t id) {
    size_t off = 4 + idx * 8;
    std::memcpy(acl_blob.data() + off, &tag, 2);
    std::memcpy(acl_blob.data() + off + 2, &perm, 2);
    std::memcpy(acl_blob.data() + off + 4, &id, 4);
  };
  put_ent(0, 0x01, 7, 0xFFFFFFFFu);  // USER_OBJ
  put_ent(1, 0x02, 4, 2000u);        // USER 2000 = r--
  put_ent(2, 0x04, 0, 0xFFFFFFFFu);  // GROUP_OBJ
  put_ent(3, 0x10, 4, 0xFFFFFFFFu);  // MASK = r--
  put_ent(4, 0x20, 0, 0xFFFFFFFFu);  // OTHER = ---
  auto no_suppl = [](gid_t) -> bool { return false; };
  EXPECT_EQ(PosixAclHelper::check_access(acl_blob, 1000, 1000, 0100700, R_OK,
                                         2000, 2000, no_suppl),
            0);
  EXPECT_EQ(PosixAclHelper::check_access(acl_blob, 1000, 1000, 0100700, W_OK,
                                         2000, 2000, no_suppl),
            -EACCES);

  // G63-P1-29: PrefixMountOptionsCodec compressed v2 (`2.<12hex>.<b64url>` <= 512B)
  // and secret-key filtering.
  std::map<std::string, std::string> opts = {
      {"prefix", "data/train"},
      {"access_key_secret", "TOP_SECRET_MUST_NOT_APPEAR"},
      {"attr_timeout", "60"},
  };
  std::string enc = PrefixMountOptionsCodec::encode_v2_compressed(opts, true);
  EXPECT_EQ(enc.rfind("2.", 0), 0u);
  EXPECT_LE(enc.size(), 512u);
  EXPECT_EQ(enc.find("TOP_SECRET"), std::string::npos);
  std::map<std::string, std::string> dec;
  ASSERT_TRUE(PrefixMountOptionsCodec::decode_v2_compressed(enc, &dec));
  EXPECT_EQ(dec["prefix"], "data/train");
  EXPECT_EQ(dec["HasDirectoryAttrMetadata"], "1");
  EXPECT_EQ(dec.count("access_key_secret"), 0u);

  // G63-P1-18: MmapNodeTable defers recycling tombstone slots until checkpoint.
  const std::string td = make_p63_temp_dir("mmap_tomb");
  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(td + "/nodes.tbl", td + "/nodes.wal", 32), 0);
    MmapNodeTable::NodeRecord rec;
    rec.nodeid = 10;
    rec.parent_nodeid = 1;
    rec.name = "a";
    rec.mode = S_IFREG | 0644;
    ASSERT_EQ(tbl.upsert_node(rec), 0);
    ASSERT_EQ(tbl.remove_node(10), 0);
    EXPECT_TRUE(tbl.is_deleted_nodeid(10));
    ASSERT_EQ(tbl.checkpoint(), 0);
    tbl.close();
  }
  std::filesystem::remove_all(td);
}

TEST(ByteFuseTosFuseP63P70Test, P69_HistogramMetricsResourceGuardLruCrypt) {
  // G63-P1-20: ShardedLatencyHistogram min/max/p999/stddev + <32 visibility.
  ShardedLatencyHistogram h;
  h.record(10);
  h.record(20);
  h.record(100);
  auto snap = h.snapshot();
  EXPECT_EQ(snap.total_count, 3ULL);
  EXPECT_EQ(snap.min_us, 10ULL);
  EXPECT_EQ(snap.max_us, 100ULL);
  EXPECT_GE(snap.p999_us(), 10ULL);
  EXPECT_GT(snap.stddev_us(), 0.0);

  // G63-P1-20: Prometheus metrics include thread_pool_accounting_gap and
  // clamped local_part_capacity_usage_percent, and register_extra invalidates cache.
  std::string before = Metric::format_prometheus_metrics_cached(60000);
  EXPECT_NE(before.find("ossfs2_thread_pool_accounting_gap"), std::string::npos);
  uint64_t pid = Metric::register_extra_metrics_provider([](std::string &out) {
    out += "ossfs2_p69_probe_metric 42\n";
  });
  std::string after = Metric::format_prometheus_metrics_cached(60000);
  EXPECT_NE(after.find("ossfs2_p69_probe_metric 42"), std::string::npos);
  Metric::unregister_extra_metrics_provider(pid);

  // G63-P1-21: AutoResourceBudget::worker_threads = max(16, ceil(eff * 1.2)).
  auto b_small = AutoResourceBudget::from_effective_cpus(4.0);
  EXPECT_EQ(b_small.worker_threads, 16u);
  auto b_big = AutoResourceBudget::from_effective_cpus(32.0);
  EXPECT_EQ(b_big.worker_threads, 39u);

  // G63-P1-24: Permanent recovery errors include -EILSEQ & -EPROTONOSUPPORT,
  // and ResourceGuard::QuotaTable supports multi-tier JSON loading.
  EXPECT_TRUE(MultiMountControlPlane::is_permanent_recovery_error(-EILSEQ));
  EXPECT_TRUE(
      MultiMountControlPlane::is_permanent_recovery_error(-EPROTONOSUPPORT));
  ResourceGuard::QuotaTable qt;
  EXPECT_EQ(qt.pick_tag("s3", "faas"), "faas");
  EXPECT_TRUE(qt.load_tier_from_json(
      "custom", R"({"host_memory_budget_bytes":1073741824,"max_mounts":2})"));
  EXPECT_EQ(qt.admit_for_tag("custom", 2).status,
            ResourceGuard::AdmitStatus::kResourceLimited);

  // G63-P1-25: ShardedLruMap ref-pinning prevents eviction + ABA gen guard.
  ShardedLruMap<int, std::string, 1> lru(2);
  lru.insert(1, "pinned_val");
  ASSERT_TRUE(lru.pin(1));
  lru.insert(2, "v2");
  lru.insert(3, "v3");
  std::string got;
  EXPECT_TRUE(lru.get(1, &got));
  EXPECT_EQ(got, "pinned_val");
  lru.unpin(1);
  uint64_t g = lru.shard_generation(1);
  EXPECT_TRUE(lru.insert_if_gen(1, "updated", g));
  EXPECT_FALSE(lru.insert_if_gen(1, "stale_aba", g));

  // G63-P1-26: EnvelopeCryptManager + AccessPointAuth.
  clouddrive::EnvelopeCryptManager ecm;
  EXPECT_EQ(ecm.init_root_xattr_atomic("kms-key-1"), 0);
  EXPECT_EQ(ecm.init_root_xattr_atomic("kms-key-2"), -EEXIST);
  EXPECT_EQ(ecm.bind_or_verify_state(
                "/a", clouddrive::EnvelopeCryptManager::FileState::kEncrypted),
            0);
  EXPECT_EQ(ecm.bind_or_verify_state(
                "/a", clouddrive::EnvelopeCryptManager::FileState::kPlaintext),
            -EILSEQ);
  ecm.set_cleanup_only_mode(true);
  EXPECT_EQ(ecm.bind_or_verify_state(
                "/b", clouddrive::EnvelopeCryptManager::FileState::kEncrypted),
            -EKEYREVOKED);

  clouddrive::AccessPointAuth apa;
  clouddrive::AccessPointAuth::Policy pol;
  pol.allowed_cidrs = {"10.10.0.0/16", "2001:db8::/32"};
  pol.root_squash = true;
  pol.anon_uid = 65534;
  pol.anon_gid = 65534;
  apa.reload_policy(pol);
  auto id_ok = apa.authorize("10.10.1.5", 0, 0);
  EXPECT_TRUE(id_ok.allowed);
  EXPECT_EQ(id_ok.uid, 65534u);
  auto id_v6 = apa.authorize("2001:db8::1", 1000, 1000);
  EXPECT_TRUE(id_v6.allowed);
  EXPECT_EQ(id_v6.uid, 1000u);
  auto id_deny = apa.authorize("192.168.1.1", 1000, 1000);
  EXPECT_FALSE(id_deny.allowed);
}

TEST(ByteFuseTosFuseP63P70Test, P70_TlsDbdReaddirAccessLogUtf8FsxErrAndLogSink) {
  // G63-P2-01: ShardedDoublyBufferedData lock-free TLS read + safe destroy.
  {
    ShardedDoublyBufferedData<int> dbd(7);
    EXPECT_EQ(*dbd.read(), 7);
    dbd.modify([](int &v) { v = 42; });
    EXPECT_EQ(*dbd.read(), 42);
  }

  // G63-P2-02: ReadDirSessionLimiter global entry hysteresis budget.
  clouddrive::ReadDirSessionLimiter lim(4, /*high=*/3, /*low=*/1);
  EXPECT_TRUE(lim.try_reserve_entries(2));
  EXPECT_TRUE(lim.try_reserve_entries(1));
  EXPECT_FALSE(lim.try_reserve_entries(1));
  EXPECT_TRUE(lim.global_pressure_active());
  lim.release_entries(2);
  EXPECT_FALSE(lim.global_pressure_active());

  // G63-P2-03: FuseAccessLog extended v2 fields.
  FuseAccessLog::Record rec;
  rec.op = TrackedFuseOp::kRead;
  rec.ino = 42;
  rec.req_id = 9001;
  rec.pid = 1234;
  rec.uid = 1000;
  rec.fh = 77;
  rec.offset = 4096;
  rec.cache_hit_bytes = 4096;
  rec.http_status = 200;
  rec.request_id = "req-xyz";
  std::string js = FuseAccessLog::format_record_v2_json(rec);
  EXPECT_NE(js.find("\"req_id\":9001"), std::string::npos);
  EXPECT_NE(js.find("\"pid\":1234"), std::string::npos);
  EXPECT_NE(js.find("\"cache_hit_bytes\":4096"), std::string::npos);
  EXPECT_NE(js.find("\"request_id\":\"req-xyz\""), std::string::npos);

  // G63-P2-04: log_escaped preserves UTF-8 CJK paths while escaping controls/DEL.
  std::string utf8_path = "/data/\xe4\xb8\xad\xe6\x96\x87\n\x7f";
  std::string esc = log_escaped(utf8_path);
  EXPECT_NE(esc.find("\xe4\xb8\xad\xe6\x96\x87"), std::string::npos);
  EXPECT_NE(esc.find("\\n"), std::string::npos);
  EXPECT_NE(esc.find("\\x7f"), std::string::npos);

  // G63-P2-10 & G71-P0-13: FSXERR_V1 & corrected TosInnerCode classification.
  auto inner = classify_tos_inner_code(500, "AppendOutcomeUnknown",
                                       "0005-00000217");
  EXPECT_EQ(inner, TosInnerCode::kOutcomeUnknown);
  auto conflict_inner =
      classify_tos_inner_code(409, "UpdateConflict", "0005-00000005");
  EXPECT_EQ(conflict_inner, TosInnerCode::kConflict);
  std::string env =
      format_fsxerr_v1(InitErrorCode::kAuthDenied, EACCES, conflict_inner);
  EXPECT_NE(env.find("FSXERR_V1 code=OI1203"), std::string::npos);
  EXPECT_NE(env.find("inner=4090"), std::string::npos);

  // G63-P1-28: OfflineCacheInspector rejects raw payload substring match for ETag.
  const std::string td = make_p63_temp_dir("offline_reconcile");
  const std::string fpath = td + "/journal.jsonl";
  {
    std::ofstream ofs(fpath, std::ios::binary);
    ofs << "{\"entry_id\":\"e1\",\"note\":\"payload containing fake-etag-abc\"}\n";
  }
  OfflineCacheInspector::RunOptions ropts;
  ropts.expected_etag = "fake-etag-abc";
  auto rep = OfflineCacheInspector::run_mode(
      fpath, OfflineCacheInspector::Mode::kVerify, ropts);
  EXPECT_FALSE(rep.ok);
  {
    std::ofstream efs(fpath + ".etag");
    efs << "\"fake-etag-abc\"\n";
  }
  auto rep2 = OfflineCacheInspector::run_mode(
      fpath, OfflineCacheInspector::Mode::kVerify, ropts);
  EXPECT_NE(rep2.detail.find("etag_reconciled=fake-etag-abc"),
            std::string::npos);
  std::filesystem::remove_all(td);

  // G63-P2-13: ScopedLogCheckerSink intercepts live Photon log lines.
  testutil::LogChecker lc;
  {
    testutil::ScopedLogCheckerSink sink(&lc);
    sink.write(0, "p70_live_log_token", "p70_live_log_token" + 18);
  }
  EXPECT_TRUE(lc.contains("p70_live_log_token"));
}

}  // namespace
}  // namespace OssFileSystem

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
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "admin/http_server.h"
#include "common/cgroup_mem.h"
#include "common/control_admission.h"
#include "common/control_error.h"
#include "common/control_worker.h"
#include "common/daemon_monitor.h"
#include "common/fuse_client_proxy.h"
#include "common/live_config.h"
#include "common/mount_record_store.h"
#include "common/net_address.h"
#include "common/ops_self_heal.h"
#include "common/resource_guard.h"
#include "common/sharded_doubly_buffered_data.h"
#include "common/sharded_histogram.h"
#include "common/uds_path_util.h"
#include "fs/mmap_node_table.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_part_update.h"
#include "test/testutil/log_checker.h"
#include "test/testutil/mock_native_fuse.h"

namespace OssFileSystem {
namespace {

std::string make_p55_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{1};
  std::string dir = "/tmp/ossfs2_p55_p56_" + std::string(tag) + "_" +
                    std::to_string(static_cast<long long>(::getpid())) + "_" +
                    std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

TEST(ByteFuseTosFuseP55P56Test, P55_MetricsAliasPolicyWatchdogsAndCgroupSlice) {
  // P1-31: BoundedAliasTagPolicy integer slot reuse + TLS lock-free resolve +
  // static override.
  Metric::BoundedAliasTagPolicy pol(2);
  EXPECT_EQ(pol.acquire("mnt-a"), "0");
  EXPECT_EQ(pol.acquire("mnt-b"), "1");
  EXPECT_EQ(pol.acquire("mnt-c"), "__other__");
  EXPECT_EQ(pol.overflow_count(), 1u);
  EXPECT_EQ(pol.resolve("mnt-a"), "0");
  EXPECT_EQ(pol.resolve("mnt-b"), "1");
  pol.release("mnt-a");
  // Released slot "0" is immediately reused by mnt-c.
  EXPECT_EQ(pol.acquire("mnt-c"), "0");
  EXPECT_EQ(pol.resolve("mnt-c"), "0");
  pol.set_static_override("const-slot");
  EXPECT_EQ(pol.resolve("mnt-c"), "const-slot");
  pol.clear_static_override();

  // P3-04: 254B clamp, request_id redaction, URL query stripping.
  std::string long_err(300, 'x');
  EXPECT_EQ(Metric::sanitize_prom_label_value(long_err).size(), 254u);
  std::string red =
      Metric::sanitize_prom_label_value("err request_id=abc12345 failed");
  EXPECT_EQ(red.find("abc12345"), std::string::npos);
  EXPECT_NE(red.find("<redacted>"), std::string::npos);
  EXPECT_EQ(Metric::strip_url_query_params("https://s3.host/k?X-Amz-Sig=xyz"),
            "https://s3.host/k");

  // P1-32 / P1-33 / P3-02 / P3-03: QoS histograms + structured error counters
  // + MetricSeriesTtlRegistry swap-shrink.
  Metric::set_suppress_low_priority_histograms(false);
  Metric::set_detail_metrics_enabled(true);
  Metric::record_qos_queue_wait_us(150);
  Metric::record_qos_exec_latency_us(800);
  Metric::record_cd_api_error("GET", 503, "SlowDown", "mnt-p55");
  Metric::record_cred_refresh_fail("ram_role");
  Metric::record_pool_alert("damaged_record");
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_qos_queue_wait_us"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_qos_exec_latency_us"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_cd_api_errors_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_cred_refresh_fail_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_pool_alert_total"), std::string::npos);

  MetricSeriesTtlRegistry ttl(100);
  ttl.record("k1", 50, 1000);
  EXPECT_EQ(ttl.reclaim_idle(2000), 1u);
  EXPECT_EQ(ttl.active_series(), 0u);

  // P3-01: CgroupMemoryInfo optional fields & systemd slice aggregation.
  const std::string td = make_p55_temp_dir("obs");
  std::filesystem::create_directories(td + "/slice/slot0.service");
  std::filesystem::create_directories(td + "/slice/slot1.service");
  {
    std::ofstream(td + "/slice/memory.max") << "4294967296\n";
    std::ofstream(td + "/slice/slot0.service/memory.current") << "1000000\n";
    std::ofstream(td + "/slice/slot0.service/memory.events") << "oom_kill 1\n";
    std::ofstream(td + "/slice/slot1.service/memory.current") << "2500000\n";
    std::ofstream(td + "/slice/slot1.service/memory.events") << "oom_kill 2\n";
  }
  auto agg = aggregate_systemd_slice_memory(td + "/slice");
  EXPECT_EQ(agg.units_scanned, 2u);
  EXPECT_EQ(agg.total_current_bytes, 3500000u);
  EXPECT_EQ(agg.total_oom_kills, 3u);
  ASSERT_TRUE(agg.slice_limit_bytes.has_value());
  EXPECT_EQ(*agg.slice_limit_bytes, 4294967296ULL);

  // P3-02: MountRecordStore list_all_checked damaged count & dedup.
  MountRecordStore mrs(td + "/records");
  MountRecord r1;
  r1.mount_id = "m1";
  r1.mountpoint = "/mnt/m1";
  r1.updated_at_sec = 100;
  ASSERT_TRUE(mrs.save(r1));
  {
    std::ofstream(td + "/records/corrupt.json") << "NOT_JSON\n";
  }
  auto lr = mrs.list_all_checked();
  EXPECT_EQ(lr.records.size(), 1u);
  EXPECT_GE(lr.damaged, 1u);

  // P1-36: AsyncRestartEventCollector, KmodMonitor, RuntimeMonitor, HeartBeat.
  AsyncRestartEventCollector arec(4, "ossfs2");
  arec.start();
  EXPECT_TRUE(arec.enqueue_dmesg_sample(
      "[100.0] Out of memory: Killed process 4242 (ossfs2) total-vm:100kB\n"));
  for (int i = 0; i < 50 && arec.recent_events().empty(); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  arec.stop();
  ASSERT_FALSE(arec.recent_events().empty());
  EXPECT_EQ(arec.recent_events()[0].pid, 4242);

  std::filesystem::create_directories(td + "/vduse_dev");
  {
    std::ofstream(td + "/vduse_dev/control") << "";
    std::ofstream(td + "/vduse_dev/fsx0") << "";
    std::ofstream(td + "/vduse_dev/fsx1") << "";
    std::ofstream(td + "/kmod_ver") << "6.18.0-a\n";
  }
  auto km = KmodMonitor::sample(td + "/vduse_dev", td + "/kmod_ver", "6.18.0-b");
  EXPECT_EQ(km.remaining_vduse_num, 2u);
  EXPECT_TRUE(km.version_drift);

  auto rm = RuntimeMonitor::scan_log_dirs({td + "/slice"});
  EXPECT_GT(rm.total_log_bytes, 0u);
  HeartBeat::Payload hb;
  hb.hostname = "host-1";
  hb.version = "2.0";
  hb.active_mounts = 3;
  EXPECT_NE(HeartBeat::format_redacted_json(hb).find("\"active_mounts\":3"),
            std::string::npos);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP55P56Test, P55_ResourceGuardLiveConfigLongUdsAndHardening) {
  // P2-02: ResourceGuard predictive linear budget + deploy mode.
  ResourceGuard::BudgetConfig bcfg;
  bcfg.host_memory_budget_bytes = 2ULL << 30;  // 2 GiB
  bcfg.mem_shared_bytes = 512ULL << 20;
  bcfg.mem_exclusive_bytes = 512ULL << 20;
  bcfg.host_cpu_budget = 8.0;
  ResourceGuard rg(bcfg);
  EXPECT_EQ(rg.admit_mount(2).status, ResourceGuard::AdmitStatus::kOk);
  auto rej = rg.admit_mount(3);  // 512 + 4*512 = 2.5 GiB > 2 GiB
  EXPECT_EQ(rej.status, ResourceGuard::AdmitStatus::kResourceLimited);
  EXPECT_NE(rej.reason.find("RESOURCELIMITED"), std::string::npos);
  EXPECT_EQ(ResourceGuard::recommend_deploy_mode(64ULL << 30, 32, 2, true),
            ResourceGuard::DeployMode::kDedicatedVduse);

  // P2-04: Typed LiveConfigRegistry with bool/double/string, denylist & force.
  LiveConfigRegistry lcr;
  bool flag_b = false;
  double flag_d = 1.5;
  std::string flag_s = "init";
  lcr.register_bool("p55_b", [&]() { return flag_b; },
                    [&](bool v) { flag_b = v; });
  lcr.register_double("p55_d", 0.0, 10.0, [&]() { return flag_d; },
                      [&](double v) { flag_d = v; });
  lcr.register_string("p55_s", [&]() { return flag_s; },
                      [&](std::string_view v) { flag_s.assign(v); });
  lcr.register_readonly_denylist("p55_d");
  std::string err;
  EXPECT_TRUE(lcr.set_from_string("p55_b", "true", &err));
  EXPECT_TRUE(flag_b);
  // G71-P0-32: readonly_denylist is unconditional (even with force=true).
  EXPECT_FALSE(lcr.set_from_string("p55_d", "5.0", &err, /*force=*/false));
  EXPECT_FALSE(lcr.set_from_string("p55_d", "5.0", &err, /*force=*/true));
  EXPECT_DOUBLE_EQ(flag_d, 1.5);
  EXPECT_FALSE(lcr.set_from_string("p55_s", "next", &err, /*force=*/false));
  EXPECT_TRUE(lcr.set_from_string("p55_s", "next", &err, /*force=*/true));
  EXPECT_EQ(flag_s, "next");

  // P2-03: SlidingCacheBypass TTL override.
  clouddrive::SlidingCacheBypass cb;
  cb.force_override(clouddrive::SlidingCacheBypass::State::kAll, /*keep_sec=*/5,
                    /*now_override_ms=*/1000);
  EXPECT_TRUE(cb.should_bypass("key1", 2000));
  EXPECT_FALSE(cb.should_bypass("key1", 7000));  // TTL expired!

  // P2-09: Long UDS path (> 107 bytes) binds and connects via O_PATH + /proc/self/fd.
  const std::string td = make_p55_temp_dir("longuds");
  std::string deep = td + "/" + std::string(40, 'a') + "/" +
                     std::string(40, 'b') + "/" + std::string(40, 'c');
  std::filesystem::create_directories(deep);
  std::string long_sock = deep + "/srv.sock";
  ASSERT_GT(long_sock.size(), 108u);
  int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  ASSERT_EQ(bind_uds_socket_long_path(lfd, long_sock), 0);
  ASSERT_EQ(::listen(lfd, 4), 0);
  int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(cfd, 0);
  ASSERT_EQ(connect_uds_socket_long_path(cfd, long_sock), 0);
  ::close(cfd);
  ::close(lfd);

  // P3-05 / P3-06 / P3-10 / P3-11: Net address, ControlError, ShardedDBD, SealGate.
  (void)discover_routable_host_ip();
  EXPECT_EQ(clamp_posix_errno(99999), EIO);
  EXPECT_EQ(clamp_posix_errno(-ENOENT), ENOENT);
  EXPECT_FALSE(is_safe_sse_or_key_option_value("bad,val"));
  EXPECT_TRUE(is_safe_sse_or_key_option_value("/etc/ossfs2/sse.key"));
  std::map<std::string, std::string> caps;
  EXPECT_TRUE(parse_strict_capability_kv("schema=2\ncaps=0x1f\n", &caps));
  EXPECT_EQ(caps["schema"], "2");
  EXPECT_FALSE(parse_strict_capability_kv("dup=1\ndup=2\n", &caps));
  EXPECT_EQ(format_zero_payload_json_error("creds", 3, 128).find("secret"),
            std::string::npos);

  ShardedRollbackSealGate gate;
  gate.seal_for_ms(1000, 5000);
  EXPECT_TRUE(gate.is_sealed(42, 5500));
  EXPECT_FALSE(gate.is_sealed(42, 6500));

  ShardedDoublyBufferedData<int> dbd1(10);
  ShardedDoublyBufferedData<int> dbd2(20);
  EXPECT_EQ(dbd1.shared_pthread_key(), dbd2.shared_pthread_key());
  dbd1.modify([](int &v) { v = 99; });
  EXPECT_EQ(*dbd1.read(), 99);

  // P3-09: MmapNodeTable anti-resurrection tombstone.
  MmapNodeTable mnt;
  ASSERT_EQ(mnt.open_or_recover(td + "/nt.tbl", td + "/nt.wal", 32), 0);
  MmapNodeTable::NodeRecord nr;
  nr.nodeid = 500;
  nr.parent_nodeid = 1;
  nr.name = "ephemeral.txt";
  ASSERT_EQ(mnt.upsert_node(nr, false), 0);
  ASSERT_EQ(mnt.remove_node(500, false), 0);
  EXPECT_TRUE(mnt.is_deleted_nodeid(500));
  EXPECT_EQ(mnt.upsert_node(nr, false), -ESTALE);
  mnt.close();

  // P2-38: LogChecker & rootless MockNativeFuse wire protocol fixture.
  testutil::LogChecker lc;
  lc.record("mounted ok");
  EXPECT_TRUE(lc.contains("mounted ok"));
  testutil::MockNativeFuse mf;
  ASSERT_TRUE(mf.open());
  virtiofs::VirtioFsDispatcher disp("mock-fuse", 1);
  virtiofs::FuseInitIn init_in{};
  init_in.major = 7;
  init_in.minor = 38;
  ASSERT_TRUE(mf.send_fuse_request(virtiofs::kFuseOpInit, 1, 0, &init_in,
                                   sizeof(init_in)));
  ASSERT_TRUE(mf.dispatch_one_on(disp));
  virtiofs::FuseOutHeader out_hdr{};
  ASSERT_TRUE(mf.recv_fuse_reply(&out_hdr));
  EXPECT_EQ(out_hdr.unique, 1u);
  EXPECT_EQ(out_hdr.error, 0);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP55P56Test, P56_DaemonMonitorControllerWorkerProxyAndPartUpdate) {
  const std::string td = make_p55_temp_dir("p56");

  // P0-B01: DaemonMonitor leader flock + PlanResize + Prometheus merge.
  DaemonMonitor::Config mcfg;
  mcfg.lock_path = td + "/monitor.lock";
  mcfg.min_slots = 1;
  mcfg.max_slots = 4;
  mcfg.soft_mount_limit = 2;
  mcfg.pool_cfg.pool_size = 4;
  mcfg.pool_cfg.soft_mount_limit = 2;
  mcfg.pool_cfg.hard_mount_limit = 4;
  DaemonMonitor mon1(mcfg);
  DaemonMonitor mon2(mcfg);
  ASSERT_TRUE(mon1.try_acquire_leader_lock());
  EXPECT_FALSE(mon2.try_acquire_leader_lock());

  ASSERT_EQ(mon1.pool().spawn_slot(0, 1001), 0);
  ASSERT_EQ(mon1.pool().spawn_slot(1, 1002), 0);
  DaemonPool::Assignment a;
  ASSERT_EQ(mon1.pool().assign_mount("c1", "m1", &a), 0);
  ASSERT_EQ(mon1.pool().assign_mount("c2", "m2", &a), 0);
  ASSERT_EQ(mon1.pool().assign_mount("c3", "m3", &a), 0);
  ASSERT_EQ(mon1.pool().assign_mount("c4", "m4", &a), 0);
  ASSERT_EQ(mon1.pool().assign_mount("c5", "m5", &a), 0);
  auto plan = mon1.plan_resize();
  EXPECT_EQ(plan.desired_running, 3u);
  EXPECT_EQ(plan.slots_to_start.size(), 1u);

  std::string merged = DaemonMonitor::merge_prometheus_payloads({
      {"slot-0", "# HELP foo_total Foo\n# TYPE foo_total counter\nfoo_total 5\nbar{a=\"1\"} 2\n"},
      {"slot-1", "# HELP foo_total Foo\n# TYPE foo_total counter\nfoo_total 7\n"},
  });
  // `# TYPE foo_total counter` deduplicated to 1 occurrence.
  size_t first_t = merged.find("# TYPE foo_total counter");
  ASSERT_NE(first_t, std::string::npos);
  EXPECT_EQ(merged.find("# TYPE foo_total counter", first_t + 1),
            std::string::npos);
  EXPECT_NE(merged.find("foo_total{fsx_pool_slot=\"slot-0\"} 5"),
            std::string::npos);
  EXPECT_NE(merged.find("bar{a=\"1\",fsx_pool_slot=\"slot-0\"} 2"),
            std::string::npos);
  EXPECT_NE(merged.find("foo_total{fsx_pool_slot=\"slot-1\"} 7"),
            std::string::npos);
  mon1.release_leader_lock();

  // P0-B02 + P2-06: ControlAdmissionGate (409/429/503) + HTTP-over-UDS server.
  ControlAdmissionGate gate(/*max_inflight=*/2, /*window_ms=*/10000);
  {
    ControlAdmissionGate::Lease l1, l2, ldup, lover;
    EXPECT_EQ(gate.try_admit("/mnt/a", "/v1/mount", &l1),
              ControlAdmissionGate::Verdict::kAdmitted);
    EXPECT_EQ(gate.try_admit("/mnt/a", "/v1/mount", &ldup),
              ControlAdmissionGate::Verdict::kConflict);
    EXPECT_EQ(gate.try_admit("/mnt/b", "/v1/mount", &l2),
              ControlAdmissionGate::Verdict::kAdmitted);
    EXPECT_EQ(gate.try_admit("/mnt/c", "/v1/mount", &lover),
              ControlAdmissionGate::Verdict::kTooManyRequests);
  }
  EXPECT_TRUE(gate.fence_and_drain(1000));
  ControlAdmissionGate::Lease l503;
  EXPECT_EQ(gate.try_admit("/mnt/d", "/v1/mount", &l503),
            ControlAdmissionGate::Verdict::kShuttingDown);
  gate.unfence();

  std::atomic<bool> stop_http{false};
  const std::string ctrl_sock = td + "/controller.socket";
  std::thread srv([&]() {
    (void)Admin::start_http_uds_server(stop_http, ctrl_sock, &gate);
  });
  for (int i = 0; i < 100 && !std::filesystem::exists(ctrl_sock); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  Admin::HttpUdsResponse resp;
  ASSERT_EQ(Admin::send_http_uds_request(ctrl_sock, "GET", "/healthz", "",
                                         "rid-1", &resp),
            0);
  EXPECT_EQ(resp.status, 200);
  ASSERT_EQ(Admin::send_http_uds_request(
                ctrl_sock, "POST", "/v1/mount",
                "{\"mountpoint\":\"/mnt/x\"}", "rid-2", &resp),
            0);
  EXPECT_EQ(resp.status, 200);
  ASSERT_EQ(Admin::send_http_uds_request(
                ctrl_sock, "GET", "/v1/metrics?operation_stats", "", "rid-3",
                &resp),
            0);
  EXPECT_EQ(resp.status, 200);
  EXPECT_NE(resp.body.find("\"total_ops\":"), std::string::npos);
  stop_http.store(true, std::memory_order_release);
  srv.join();

  // P0-B05: ControlWorker persistent multi-thread UDS + PeerClosed detection.
  int sp[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp), 0);
  EXPECT_FALSE(ControlWorker::is_peer_closed(sp[0]));
  ::close(sp[1]);
  EXPECT_TRUE(ControlWorker::is_peer_closed(sp[0]));
  ::close(sp[0]);

  const std::string cw_sock = td + "/cw.sock";
  ControlWorker cw(cw_sock, 2,
                   [](const std::string &req,
                      const ControlWorker::CancelCheckFn &) {
                     return "ECHO:" + req;
                   });
  ASSERT_EQ(cw.start(), 0);
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(connect_uds_socket_long_path(fd, cw_sock), 0);
  const char msg[] = "hello\n";
  ASSERT_EQ(::write(fd, msg, sizeof(msg) - 1),
            static_cast<ssize_t>(sizeof(msg) - 1));
  char rbuf[64] = {};
  ssize_t rn = ::read(fd, rbuf, sizeof(rbuf) - 1);
  ASSERT_GT(rn, 0);
  EXPECT_EQ(std::string(rbuf, static_cast<size_t>(rn)), "ECHO:hello\n");
  ::close(fd);
  cw.stop();

  // P0-B06: FuseClientProxy permanent-error fail-fast & slot release invariant.
  DaemonPool p2(mcfg.pool_cfg);
  ASSERT_EQ(p2.spawn_slot(0, 2001), 0);
  FuseClientProxy proxy(&p2, /*max_retries=*/3);
  int auth_calls = 0;
  auto fail_res = proxy.mount(
      {"cli1", "/mnt/auth", ""},
      [&](const DaemonPool::Assignment &, const FuseClientProxy::MountRequest &) {
        auth_calls++;
        ControlError e;
        e.code = EACCES;
        e.static_mount_auth_failure = true;
        return e;
      });
  EXPECT_FALSE(fail_res.ok);
  EXPECT_TRUE(fail_res.failed_fast);
  EXPECT_EQ(auth_calls, 1);  // Failed fast without retrying!
  EXPECT_EQ(p2.snapshot_slots()[0].active_mounts, 0u);

  auto ok_res = proxy.mount(
      {"cli1", "/mnt/live", ""},
      [](const DaemonPool::Assignment &, const FuseClientProxy::MountRequest &) {
        return ControlError{};
      });
  ASSERT_TRUE(ok_res.ok);
  EXPECT_EQ(p2.snapshot_slots()[ok_res.slot_id].active_mounts, 1u);
  // Failed umount MUST NOT release slot!
  auto ufail = proxy.umount(ok_res.slot_id, "/mnt/live",
                            [](size_t, const std::string &) {
                              ControlError e;
                              e.code = EBUSY;
                              return e;
                            });
  EXPECT_FALSE(ufail.ok);
  EXPECT_FALSE(ufail.slot_released);
  EXPECT_EQ(p2.snapshot_slots()[ok_res.slot_id].active_mounts, 1u);
  // Confirmed umount releases slot!
  auto uok = proxy.umount(ok_res.slot_id, "/mnt/live",
                          [](size_t, const std::string &) {
                            return ControlError{};
                          });
  EXPECT_TRUE(uok.ok);
  EXPECT_TRUE(uok.slot_released);
  EXPECT_EQ(p2.snapshot_slots()[ok_res.slot_id].active_mounts, 0u);

  // P3-16 + P60 (N-P0-27): Real TOS FNS PartUpdate protocol helpers.
  clouddrive::PartUpdateSpec pus;
  pus.key = "dir/obj";
  pus.upload_id = "uid-9";
  pus.part_number = 3;
  pus.offset = 4096;
  pus.length = 8192;
  pus.if_match_etag = "abc123";
  pus.crc64_ecma = 999999ULL;
  EXPECT_TRUE(clouddrive::PartUpdateProtocol::is_valid_modify_spec(pus));
  EXPECT_FALSE(clouddrive::PartUpdateProtocol::is_valid_modify_spec(pus, /*ssec_enabled=*/true));
  EXPECT_EQ(clouddrive::PartUpdateProtocol::build_modify_query(pus),
            "modify=&offset=4096&partNumber=3&uploadId=uid-9");
  auto mhdrs = clouddrive::PartUpdateProtocol::build_modify_headers(pus);
  EXPECT_EQ(mhdrs[0].first, "X-Tos-Part-Update-Protocol");
  EXPECT_EQ(mhdrs[0].second, "v1");
  auto chdrs = clouddrive::PartUpdateProtocol::build_conditional_complete_headers("abc123");
  EXPECT_EQ(chdrs[0].first, "X-Tos-Conditional-Complete");
  EXPECT_EQ(chdrs[1].first, "If-Match");
  std::string cxml = clouddrive::PartUpdateProtocol::build_conditional_complete_xml(
      {{1, "e1"}, {2, "e2"}}, "abc123");
  EXPECT_NE(cxml.find("<PartNumber>1</PartNumber>"), std::string::npos);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

}  // namespace
}  // namespace OssFileSystem

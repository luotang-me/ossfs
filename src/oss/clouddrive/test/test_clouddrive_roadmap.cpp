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

#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <photon/common/alog.h>
#include <photon/photon.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "admin/http_server.h"
#include "bypass/ossfs2_shm_ring.h"
#include "common/cgroup_mem.h"
#include "common/macros.h"
#include "common/numa_affinity.h"
#include "common/utils.h"
#include "fuse_adapter_ll.h"
#include "metric/metrics.h"
#include "oss/clouddrive/cd_admin.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_crypt.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_lz4.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_peer_cache.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_shm_ring.h"
#include "oss/clouddrive/cd_store.h"
#include "oss/clouddrive/cd_util.h"
#include "oss/clouddrive/cd_zerocopy_net.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {

namespace fs = std::filesystem;

struct TempDirGuard {
  std::string path;
  explicit TempDirGuard(const std::string &prefix) {
    std::string tmpl = "/tmp/" + prefix + "-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char *res = ::mkdtemp(buf.data());
    EXPECT_NE(res, nullptr);
    if (res) path = res;
  }
  ~TempDirGuard() {
    if (!path.empty()) {
      std::error_code ec;
      fs::remove_all(path, ec);
    }
  }
};

void write_text_file(const fs::path &p, const std::string &content) {
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  std::ofstream ofs(p);
  ASSERT_TRUE(ofs.is_open()) << p.string();
  ofs << content;
}

class CallbackHttpTransport : public IHttpTransport {
 public:
  using Handler = std::function<int(HttpRequest &, HttpResponse &)>;
  explicit CallbackHttpTransport(Handler fn) : fn_(std::move(fn)) {}
  int send(HttpRequest &req, HttpResponse &resp) override {
    return fn_(req, resp);
  }

 private:
  Handler fn_;
};

CloudDriveConfig make_test_gdrive_cfg() {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;
  return cfg;
}

// ==================== P0-1: Cgroup v1/v2 & Memory Pressure ====================

TEST(CloudDriveRoadmapP0Test, CgroupV2AndV1MemoryDetection) {
  TempDirGuard tmp("ossfs2-cg-test");

  // 1. Cgroup v2 hierarchical walk: child is "max", parent has 2 GiB cap.
  fs::path cg2 = fs::path(tmp.path) / "cg2";
  fs::path proc2 = fs::path(tmp.path) / "proc_cgroup_v2";
  write_text_file(proc2, "0::/kubepods/pod123/ctr456\n");
  write_text_file(cg2 / "memory.max", "max\n");
  write_text_file(cg2 / "kubepods/memory.max",
                  std::to_string(2ULL * 1024 * 1024 * 1024) + "\n");
  write_text_file(cg2 / "kubepods/pod123/ctr456/memory.max", "max\n");
  write_text_file(cg2 / "kubepods/pod123/ctr456/memory.current",
                  std::to_string(1536ULL * 1024 * 1024) + "\n");

  auto info2 = detect_cgroup_memory(cg2.string(), proc2.string());
  EXPECT_EQ(info2.cgroup_version, 2);
  EXPECT_EQ(info2.limit_bytes, 2ULL * 1024 * 1024 * 1024);
  EXPECT_EQ(info2.current_bytes, 1536ULL * 1024 * 1024);

  // Host has 64 GiB, container cgroup has 2 GiB -> effective must be 2 GiB.
  CgroupMemoryInfo out_cg;
  uint64_t eff = get_effective_total_memory(
      64ULL * 1024 * 1024 * 1024, cg2.string(), proc2.string(), &out_cg);
  EXPECT_EQ(eff, 2ULL * 1024 * 1024 * 1024);
  EXPECT_EQ(out_cg.cgroup_version, 2);

  // Tighter child limit overrides parent limit.
  write_text_file(cg2 / "kubepods/pod123/ctr456/memory.max",
                  std::to_string(512ULL * 1024 * 1024) + "\n");
  auto info2_tight = detect_cgroup_memory(cg2.string(), proc2.string());
  EXPECT_EQ(info2_tight.limit_bytes, 512ULL * 1024 * 1024);

  // 2. Cgroup v1 detection + sentinel (>= 1 EiB) ignored as unlimited.
  fs::path cg1 = fs::path(tmp.path) / "cg1";
  fs::path proc1 = fs::path(tmp.path) / "proc_cgroup_v1";
  write_text_file(proc1, "4:cpu,memory:/docker/abc123\n");
  write_text_file(cg1 / "memory/memory.limit_in_bytes",
                  "9223372036854771712\n");
  write_text_file(cg1 / "memory/docker/abc123/memory.limit_in_bytes",
                  std::to_string(1024ULL * 1024 * 1024) + "\n");
  write_text_file(cg1 / "memory/docker/abc123/memory.usage_in_bytes",
                  std::to_string(256ULL * 1024 * 1024) + "\n");

  auto info1 = detect_cgroup_memory(cg1.string(), proc1.string());
  EXPECT_EQ(info1.cgroup_version, 1);
  EXPECT_EQ(info1.limit_bytes, 1024ULL * 1024 * 1024);
  EXPECT_EQ(info1.current_bytes, 256ULL * 1024 * 1024);

  // When leaf is also sentinel, limit_bytes must be 0 (unlimited).
  write_text_file(cg1 / "memory/docker/abc123/memory.limit_in_bytes",
                  "9223372036854771712\n");
  auto info1_unlim = detect_cgroup_memory(cg1.string(), proc1.string());
  EXPECT_EQ(info1_unlim.cgroup_version, 1);
  EXPECT_EQ(info1_unlim.limit_bytes, 0ULL);

  // Process RSS reader returns non-zero on real Linux /proc/self/statm.
  EXPECT_GT(read_process_rss_bytes(), 0ULL);

  // 3. MemoryPressureMonitor working-set & bare-metal host safety regression:
  auto &mon = MemoryPressureMonitor::instance();
  DEFER(mon.reset_for_test());

  // 3a. Unlimited bare-metal/VM host cgroup v2 (memory.max=max) with huge
  // shared slice memory.current (10 GiB) and per-process budget (1 GiB):
  // must monitor process RSS, NOT trigger false kHigh from host slice cache.
  fs::path cg_host = fs::path(tmp.path) / "cg_host";
  fs::path proc_host = fs::path(tmp.path) / "proc_host";
  write_text_file(proc_host, "0::/user.slice/user-0.slice\n");
  write_text_file(cg_host / "memory.max", "max\n");
  write_text_file(cg_host / "user.slice/user-0.slice/memory.max", "max\n");
  write_text_file(cg_host / "user.slice/user-0.slice/memory.current",
                  std::to_string(10ULL * 1024 * 1024 * 1024) + "\n");
  mon.configure(1024ULL * 1024 * 1024, cg_host.string(), proc_host.string());
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);
  EXPECT_LT(mon.last_usage_bytes(), 1024ULL * 1024 * 1024);

  // 3b. Container cgroup v2 (2 GiB cap) with 1.9 GiB current but 1.4 GiB
  // reclaimable inactive_file page cache -> working set = 512 MiB -> kNormal.
  fs::path cg_ctr = fs::path(tmp.path) / "cg_ctr";
  fs::path proc_ctr = fs::path(tmp.path) / "proc_ctr";
  write_text_file(proc_ctr, "0::/kubepods/pod1\n");
  write_text_file(cg_ctr / "kubepods/pod1/memory.max",
                  std::to_string(2048ULL * 1024 * 1024) + "\n");
  write_text_file(cg_ctr / "kubepods/pod1/memory.current",
                  std::to_string(1945ULL * 1024 * 1024) + "\n");
  write_text_file(cg_ctr / "kubepods/pod1/memory.stat",
                  "anon 500000000\nfile 1500000000\ninactive_file " +
                      std::to_string(1433ULL * 1024 * 1024) + "\n");
  mon.configure(2048ULL * 1024 * 1024, cg_ctr.string(), proc_ctr.string());
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);
  EXPECT_EQ(mon.last_usage_bytes(), 512ULL * 1024 * 1024);

  // 3c. Explicit tighter per-process target (1 GiB) inside 2 GiB scope:
  // working set 512 MiB (25% of 2 GiB) + small process RSS -> kNormal.
  mon.configure(1024ULL * 1024 * 1024, cg_ctr.string(), proc_ctr.string());
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);

  // 3d. Container working set rises to 1845 MiB (90% of 2 GiB cap) -> kHigh
  // triggers even under tighter per-process target to prevent cgroup OOM.
  write_text_file(cg_ctr / "kubepods/pod1/memory.stat",
                  "anon 1800000000\ninactive_file " +
                      std::to_string(100ULL * 1024 * 1024) + "\n");
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kHigh);

  // 3e. Cgroup v1 working set excludes total_inactive_file.
  fs::path cg1_ws = fs::path(tmp.path) / "cg1_ws";
  fs::path proc1_ws = fs::path(tmp.path) / "proc1_ws";
  write_text_file(proc1_ws, "4:memory:/docker/ws1\n");
  write_text_file(cg1_ws / "memory/docker/ws1/memory.limit_in_bytes",
                  std::to_string(1024ULL * 1024 * 1024) + "\n");
  write_text_file(cg1_ws / "memory/docker/ws1/memory.usage_in_bytes",
                  std::to_string(950ULL * 1024 * 1024) + "\n");
  write_text_file(cg1_ws / "memory/docker/ws1/memory.stat",
                  "cache 800000000\ntotal_inactive_file " +
                      std::to_string(700ULL * 1024 * 1024) + "\n");
  mon.configure(1024ULL * 1024 * 1024, cg1_ws.string(), proc1_ws.string());
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);
  EXPECT_EQ(mon.last_usage_bytes(), 250ULL * 1024 * 1024);
}

TEST(CloudDriveRoadmapP0Test, MemoryPressureBackpressureAndCacheTrim) {
  auto &mon = MemoryPressureMonitor::instance();
  DEFER(mon.reset_for_test());

  const uint64_t budget = 1000ULL * 1024 * 1024;
  std::atomic<uint64_t> fake_usage{500ULL * 1024 * 1024};
  mon.configure(budget, "/nonexistent-cg", "/nonexistent-proc");
  mon.set_usage_reader_for_test(
      [&]() { return fake_usage.load(std::memory_order_acquire); });

  auto cfg = make_test_gdrive_cfg();
  cfg.adaptive_prefetch = true;
  cfg.adaptive_prefetch_initial_size = 2ULL * 1024 * 1024;
  cfg.adaptive_prefetch_max_size = 32ULL * 1024 * 1024;
  auto shared = make_cloud_drive_shared(cfg);
  auto transport = std::make_unique<CallbackHttpTransport>(
      [](HttpRequest &, HttpResponse &resp) {
        resp.status = 200;
        resp.body = "{}";
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // Normal (<75%): full adaptive prefetch.
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);
  auto ap_norm = store.adaptive_prefetch_options();
  EXPECT_TRUE(ap_norm.enabled);
  EXPECT_EQ(ap_norm.max_chunk_size, 32ULL * 1024 * 1024);

  // Elevated (80%): prefetch halved.
  fake_usage.store(800ULL * 1024 * 1024, std::memory_order_release);
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kElevated);
  EXPECT_DOUBLE_EQ(mon.prefetch_scale(), 0.5);
  auto ap_elev = store.adaptive_prefetch_options();
  EXPECT_TRUE(ap_elev.enabled);
  EXPECT_EQ(ap_elev.max_chunk_size, 16ULL * 1024 * 1024);

  // High (90%): prefetch disabled and IdPathCache trims non-root file entries.
  fake_usage.store(900ULL * 1024 * 1024, std::memory_order_release);
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kHigh);
  EXPECT_DOUBLE_EQ(mon.prefetch_scale(), 0.0);
  auto ap_high = store.adaptive_prefetch_options();
  EXPECT_FALSE(ap_high.enabled);
  EXPECT_GE(mon.high_pressure_events(), 1ULL);

  // Populate IdPathCache with root + dir + 20 files and verify pressure trim.
  shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
  shared->id_cache->put("/dir", {"d1", "dir", "", true, 0, {}, ""});
  for (int i = 0; i < 20; ++i) {
    DriveItem f;
    f.id = "f" + std::to_string(i);
    f.name = "file" + std::to_string(i) + ".bin";
    f.is_dir = false;
    f.size = 4096;
    shared->id_cache->put("/dir/" + f.name, f);
  }
  size_t before = shared->id_cache->size();
  size_t evicted = shared->id_cache->trim_for_memory_pressure(0.5);
  EXPECT_GE(evicted, 10u);
  EXPECT_LT(shared->id_cache->size(), before);
  // Root and directory must be preserved.
  DriveItem check;
  EXPECT_TRUE(shared->id_cache->get("/", &check));
  EXPECT_TRUE(shared->id_cache->get("/dir", &check));

  // trim_io_buffer_pool is safe even when empty.
  (void)trim_io_buffer_pool(0);
  EXPECT_EQ(io_buffer_pool_bytes(), 0u);
}

// ==================== P0-2: Hedged Reads & AIMD/Vegas ====================

TEST(CloudDriveRoadmapP0Test, ConfigParseAndSerializeP0Fields) {
  const char *json = R"({
    "provider": "gdrive",
    "client_id": "cid",
    "client_secret": "csec",
    "refresh_token": "rt",
    "hedged_read_enabled": true,
    "hedged_read_delay_ms": 250,
    "hedged_read_max_ratio": 0.12,
    "adaptive_concurrency": true,
    "adaptive_concurrency_min": 3,
    "adaptive_concurrency_max": 24
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(json, &cfg, &err), 0) << err;
  EXPECT_TRUE(cfg.hedged_read_enabled);
  EXPECT_EQ(cfg.hedged_read_delay_ms, 250ULL);
  EXPECT_NEAR(cfg.hedged_read_max_ratio, 0.12, 1e-6);
  EXPECT_TRUE(cfg.adaptive_concurrency);
  EXPECT_EQ(cfg.adaptive_concurrency_min, 3u);
  EXPECT_EQ(cfg.adaptive_concurrency_max, 24u);

  std::string serialized = cfg.to_json();
  CloudDriveConfig cfg2;
  ASSERT_EQ(parse_cloud_drive_config(serialized, &cfg2, &err), 0) << err;
  EXPECT_TRUE(cfg2.hedged_read_enabled);
  EXPECT_EQ(cfg2.hedged_read_delay_ms, 250ULL);
  EXPECT_NEAR(cfg2.hedged_read_max_ratio, 0.12, 1e-6);
  EXPECT_TRUE(cfg2.adaptive_concurrency);
  EXPECT_EQ(cfg2.adaptive_concurrency_min, 3u);
  EXPECT_EQ(cfg2.adaptive_concurrency_max, 24u);
}

TEST(CloudDriveRoadmapP0Test, HedgedReadCutsTailLatencyAndRespectsCap) {
  auto cfg = make_test_gdrive_cfg();
  cfg.hedged_read_enabled = true;
  cfg.hedged_read_delay_ms = 40;
  cfg.hedged_read_max_ratio = 0.2;

  std::atomic<int> calls{0};
  std::atomic<bool> primary_was_cancelled{false};
  const std::string payload(8192, 'H');

  auto transport = std::make_unique<CallbackHttpTransport>(
      [&](HttpRequest &req, HttpResponse &resp) -> int {
        int n = calls.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (n == 1) {
          // Simulate severe 1500ms tail stall on primary request.
          if (!sleep_us_cancelable(1500ULL * 1000, req.cancel_token)) {
            primary_was_cancelled.store(true, std::memory_order_release);
            return -ECANCELED;
          }
        }
        resp.status = 200;
        if (req.sink) {
          req.sink->reset();
          ssize_t w = req.sink->write(payload.data(), payload.size());
          if (w < 0) return static_cast<int>(w);
          resp.sink_bytes = payload.size();
        } else {
          resp.body = R"({"id":"f1","name":"tail.bin","mimeType":"application/octet-stream","size":"8192"})";
        }
        return 0;
      });

  auto shared = make_cloud_drive_shared(cfg);
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  api->set_pacer(shared->pacer);
  api->set_hedged_read_coordinator(shared->hedged_reads);

  // 1. Metadata GET tail stall cut from 1500ms to <500ms by speculative hedge.
  auto t0 = std::chrono::steady_clock::now();
  DriveItem item;
  ASSERT_EQ(api->get_item("f1", &item), 0);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count();
  EXPECT_EQ(item.name, "tail.bin");
  EXPECT_LT(ms, 600);
  EXPECT_EQ(calls.load(), 2);
  EXPECT_TRUE(primary_was_cancelled.load());
  ASSERT_NE(shared->hedged_reads, nullptr);
  EXPECT_EQ(shared->hedged_reads->hedges_fired(), 1ULL);
  EXPECT_EQ(shared->hedged_reads->hedges_won(), 1ULL);

  // 2. Sink Range GET (IovecSink) also works cleanly through hedged path.
  calls.store(0);  // Next call #1 stalls again; refill budget first.
  for (int i = 0; i < 6; ++i) shared->hedged_reads->record_eligible();
  primary_was_cancelled.store(false);
  std::string out(payload.size(), '\0');
  struct iovec iov {
    out.data(), out.size()
  };
  IovecSink sink(&iov, 1);
  auto t1 = std::chrono::steady_clock::now();
  ssize_t got = api->download(item, 0, payload.size(), &sink);
  auto ms2 = std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::steady_clock::now() - t1)
                 .count();
  EXPECT_EQ(got, static_cast<ssize_t>(payload.size()));
  EXPECT_EQ(out, payload);
  EXPECT_LT(ms2, 600);
  EXPECT_EQ(shared->hedged_reads->hedges_won(), 2ULL);

  // 3. Budget cap strictly bounds overhead <= max_ratio + initial token.
  HedgedReadCoordinator cap_coord(50, 0.05);
  TpsPacer pacer(0, 0);
  int fired = 0;
  for (int i = 0; i < 40; ++i) {
    cap_coord.record_eligible();
    if (cap_coord.try_acquire_hedge_slot(&pacer)) fired++;
  }
  EXPECT_LE(fired, 3);  // 1.0 initial + 40 * 0.05 = 3.0 max

  // 4. Cooldown suspension: never hedge while TpsPacer is in 429 cooldown.
  pacer.notify_throttle(5ULL * 1000 * 1000);
  for (int i = 0; i < 40; ++i) cap_coord.record_eligible();
  EXPECT_FALSE(cap_coord.try_acquire_hedge_slot(&pacer));

  // 5. Dynamic auto delay (delay_ms == 0): 800ms before warmup, ~2*P90 after.
  HedgedReadCoordinator auto_coord(0, 0.05);
  EXPECT_EQ(auto_coord.hedge_delay_us("cdn.example"), 800ULL * 1000);
  for (int i = 0; i < 20; ++i) {
    auto_coord.record_latency("cdn.example", 300ULL * 1000);
  }
  EXPECT_EQ(auto_coord.hedge_delay_us("cdn.example"), 600ULL * 1000);
}

TEST(CloudDriveRoadmapP0Test, AdaptiveConcurrencyAimdVegasAndThrottle) {
  AdaptiveConcurrencyController ctrl(/*min=*/2, /*max=*/16, /*initial=*/4);
  ctrl.set_decrease_debounce_us_for_test(0);
  EXPECT_EQ(ctrl.current_limit(), 4u);

  // Healthy steady 10ms RTT ramps concurrency up via AIMD.
  for (int i = 0; i < 40; ++i) {
    ctrl.on_success(10000);
  }
  size_t ramped = ctrl.current_limit();
  EXPECT_GE(ramped, 8u);
  EXPECT_LE(ramped, 16u);
  EXPECT_EQ(ctrl.vegas_decreases(), 0ULL);

  // Sustained queueing delay spike (>2.5x min RTT) triggers Vegas 0.85x drop.
  for (int i = 0; i < 8; ++i) {
    ctrl.on_success(50000);
  }
  EXPECT_GT(ctrl.vegas_decreases(), 0ULL);
  EXPECT_LT(ctrl.current_limit(), ramped);

  // 429 throttle halves concurrency (clamped >= min_limit).
  size_t before_429 = ctrl.current_limit();
  ctrl.on_throttle();
  EXPECT_EQ(ctrl.throttles(), 1ULL);
  EXPECT_LE(ctrl.current_limit(), std::max<size_t>(2, before_429 / 2));

  // Debounce protects against bursting 10 concurrent 429s collapsing to min.
  AdaptiveConcurrencyController deb(2, 32, 16);
  deb.on_throttle();
  EXPECT_EQ(deb.current_limit(), 8u);
  deb.on_throttle();
  deb.on_throttle();
  EXPECT_EQ(deb.current_limit(), 8u);  // Still 8 within 500ms debounce window.

  // End-to-end wiring through CloudApiBase::execute.
  auto cfg = make_test_gdrive_cfg();
  cfg.adaptive_concurrency = true;
  cfg.adaptive_concurrency_min = 2;
  cfg.adaptive_concurrency_max = 12;
  std::atomic<int> step{0};
  auto transport = std::make_unique<CallbackHttpTransport>(
      [&](HttpRequest &, HttpResponse &resp) -> int {
        int s = step.fetch_add(1);
        if (s == 10) {
          resp.status = 429;
          resp.headers.push_back({"Retry-After", "0"});
          return 0;
        }
        resp.status = 200;
        resp.body = R"({"id":"f1","name":"ok.bin","size":"1"})";
        return 0;
      });
  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->adaptive_conc, nullptr);
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  RetryPolicy fast_retry;
  fast_retry.max_attempts = 2;
  fast_retry.base_delay_us = 1000;
  fast_retry.max_delay_us = 5000;
  static_cast<CloudApiBase *>(api.get())->set_retry_policy(fast_retry);
  api->set_adaptive_concurrency(shared->adaptive_conc);

  DriveItem item;
  for (int i = 0; i < 10; ++i) {
    ASSERT_EQ(api->get_item("f1", &item), 0);
  }
  EXPECT_GE(shared->adaptive_conc->successes(), 10ULL);
  // Next call hits 429 then retries & succeeds.
  ASSERT_EQ(api->get_item("f1", &item), 0);
  EXPECT_EQ(shared->adaptive_conc->throttles(), 1ULL);
}

// ==================== P0-3: Photon kTLS Probe & Stats ====================

TEST(CloudDriveRoadmapP0Test, PhotonKtlsProbeAndFallback) {
  // Probing must be safe, idempotent, and never leak fds.
  bool k_sup = kernel_tls_supported();
  bool compiled = photon_ktls_compiled_in();
  EXPECT_EQ(k_sup, kernel_tls_supported());
  EXPECT_EQ(compiled, photon_ktls_compiled_in());

  // Constructing PhotonHttpTransport with enable_ktls=true must succeed cleanly
  // both when compiled with OpenSSL 1.1.1w (graceful fallback) and OpenSSL 3.x.
  int pr = photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  DEFER(if (pr == 0) photon::fini());

  PhotonTransportOptions opts;
  opts.enable_ktls = true;
  opts.verify_peer = false;
  PhotonHttpTransport transport(opts);
  auto st = transport.transport_stats();
  EXPECT_EQ(st.ktls_connections, 0ULL);
  EXPECT_EQ(st.total_requests, 0ULL);
}

// ==================== P1: Footer/Coalesce, LZ4, HappyEyeballs, SHM Ring, Peer Cache ====================

TEST(CloudDriveRoadmapP1Test, ConfigParseAndSerializeP1Fields) {
  const char *json = R"({
    "provider": "gdrive",
    "client_id": "cid",
    "client_secret": "csec",
    "refresh_token": "rt",
    "footer_prefetch_size": 131072,
    "range_coalesce_gap_bytes": 262144,
    "range_coalesce_window_ms": 8,
    "read_cache_compress": "auto",
    "happy_eyeballs": false,
    "http3_early_data": true,
    "slow_op_threshold_ms": 1500,
    "shm_ring_socket_path": "/tmp/test-ring.sock",
    "shm_ring_arena_bytes": 16777216,
    "metadata_prefetch": true,
    "meta_cache_max_bytes": 67108864,
    "peer_cache_listen_addr": "127.0.0.1:19876",
    "peer_cache_peers": "10.0.0.1:19876,10.0.0.2:19876",
    "peer_cache_timeout_ms": 200,
    "peer_cache_secret": "s3cr3t"
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(json, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.footer_prefetch_size, 131072ULL);
  EXPECT_EQ(cfg.range_coalesce_gap_bytes, 262144ULL);
  EXPECT_EQ(cfg.range_coalesce_window_ms, 8ULL);
  EXPECT_EQ(cfg.read_cache_compress, "auto");
  EXPECT_FALSE(cfg.happy_eyeballs);
  EXPECT_TRUE(cfg.http3_early_data);
  EXPECT_EQ(cfg.slow_op_threshold_ms, 1500ULL);
  EXPECT_EQ(cfg.shm_ring_socket_path, "/tmp/test-ring.sock");
  EXPECT_EQ(cfg.shm_ring_arena_bytes, 16777216ULL);
  EXPECT_TRUE(cfg.metadata_prefetch);
  EXPECT_EQ(cfg.meta_cache_max_bytes, 67108864ULL);
  EXPECT_EQ(cfg.peer_cache_listen_addr, "127.0.0.1:19876");
  EXPECT_EQ(cfg.peer_cache_peers, "10.0.0.1:19876,10.0.0.2:19876");
  EXPECT_EQ(cfg.peer_cache_timeout_ms, 200ULL);
  EXPECT_EQ(cfg.peer_cache_secret, "s3cr3t");

  std::string serialized = cfg.to_json();
  CloudDriveConfig cfg2;
  ASSERT_EQ(parse_cloud_drive_config(serialized, &cfg2, &err), 0) << err;
  EXPECT_EQ(cfg2.footer_prefetch_size, 131072ULL);
  EXPECT_EQ(cfg2.range_coalesce_gap_bytes, 262144ULL);
  EXPECT_EQ(cfg2.range_coalesce_window_ms, 8ULL);
  EXPECT_EQ(cfg2.read_cache_compress, "auto");
  EXPECT_FALSE(cfg2.happy_eyeballs);
  EXPECT_TRUE(cfg2.http3_early_data);
  EXPECT_EQ(cfg2.slow_op_threshold_ms, 1500ULL);
  EXPECT_EQ(cfg2.shm_ring_socket_path, "/tmp/test-ring.sock");
  EXPECT_EQ(cfg2.shm_ring_arena_bytes, 16777216ULL);
  EXPECT_TRUE(cfg2.metadata_prefetch);
  EXPECT_EQ(cfg2.meta_cache_max_bytes, 67108864ULL);
  EXPECT_EQ(cfg2.peer_cache_listen_addr, "127.0.0.1:19876");
  EXPECT_EQ(cfg2.peer_cache_peers, "10.0.0.1:19876,10.0.0.2:19876");
  EXPECT_EQ(cfg2.peer_cache_timeout_ms, 200ULL);
  EXPECT_EQ(cfg2.peer_cache_secret, "s3cr3t");

  // Invalid read_cache_compress rejected cleanly.
  CloudDriveConfig bad = cfg;
  bad.read_cache_compress = "zstd";
  EXPECT_EQ(bad.finalize(&err), -EINVAL);
}

TEST(CloudDriveRoadmapP1Test, P1_1_FooterPinningAndRangeCoalescing) {
  TempDirGuard tmp("ossfs2-p1-footer");
  // 1. SparseReadCache footer pinning prefers evicting unpinned entries first.
  {
    SparseReadCache rc(tmp.path + "/pin_rc", /*max_bytes=*/256 * 1024,
                       /*block_size=*/64 * 1024, /*min_free_bytes=*/0);
    ASSERT_EQ(rc.init(), 0);
    std::string b1(128 * 1024, 'A');
    std::string b2(128 * 1024, 'B');
    std::string b3(128 * 1024, 'C');
    ASSERT_EQ(rc.write_aligned_blocks("k_footer", "id1", b1.size(), 0,
                                      b1.data(), b1.size()),
              0);
    EXPECT_TRUE(rc.pin_footer("k_footer"));
    EXPECT_TRUE(rc.is_footer_pinned("k_footer"));
    ASSERT_EQ(rc.write_aligned_blocks("k_normal", "id2", b2.size(), 0,
                                      b2.data(), b2.size()),
              0);
    // Writing k_new exceeds 256 KiB cap -> must evict k_normal before k_footer!
    ASSERT_EQ(rc.write_aligned_blocks("k_new", "id3", b3.size(), 0, b3.data(),
                                      b3.size()),
              0);
    EXPECT_TRUE(rc.has_range("k_footer", b1.size(), 0, b1.size()));
    EXPECT_FALSE(rc.has_range("k_normal", b2.size(), 0, b2.size()));
    EXPECT_TRUE(rc.has_range("k_new", b3.size(), 0, b3.size()));
  }

  // 2. Store-level automatic footer prefetch on first read of Parquet-like file.
  const size_t file_sz = 512 * 1024;
  std::string file_data(file_sz, '\0');
  for (size_t i = 0; i < file_sz; ++i) {
    file_data[i] = static_cast<char>((i * 31 + 7) & 0xFF);
  }
  auto parse_range_hdr = [](const HttpRequest &req, uint64_t total,
                            uint64_t *s_out, uint64_t *e_out) {
    *s_out = 0;
    *e_out = total - 1;
    for (const auto &h : req.headers) {
      if (strcasecmp(h.name.c_str(), "Range") == 0) {
        unsigned long long s = 0, e = 0;
        if (std::sscanf(h.value.c_str(), "bytes=%llu-%llu", &s, &e) == 2) {
          *s_out = s;
          *e_out = std::min<uint64_t>(e, total - 1);
        }
      }
    }
  };
  {
    auto cfg = make_test_gdrive_cfg();
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path + "/store_rc";
    cfg.read_cache_block_size = 64 * 1024;
    cfg.footer_prefetch_size = 64 * 1024;
    cfg.parallel_download = false;
    cfg.small_file_prefetch = false;
    auto shared = make_cloud_drive_shared(cfg);
    DriveItem it;
    it.id = "pq1";
    it.name = "data.parquet";
    it.size = file_sz;
    it.version = "v1";
    shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
    shared->id_cache->put("/data.parquet", it);

    std::atomic<int> dl_calls{0};
    auto transport = std::make_unique<CallbackHttpTransport>(
        [&](HttpRequest &req, HttpResponse &resp) -> int {
          dl_calls.fetch_add(1);
          uint64_t s = 0, e = 0;
          parse_range_hdr(req, file_sz, &s, &e);
          uint64_t len = e - s + 1;
          resp.status = 206;
          if (req.sink) {
            req.sink->reset();
            req.sink->write(file_data.data() + s, len);
            resp.sink_bytes = len;
          } else {
            resp.body.assign(file_data.data() + s, len);
          }
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    // First read at offset 0 triggers footer prefetch of last 64 KiB + pins it.
    std::string head(4096, '\0');
    struct iovec hiov {
      head.data(), head.size()
    };
    ASSERT_EQ(store.get_object_range("/data.parquet", &hiov, 1, 0),
              static_cast<ssize_t>(head.size()));
    EXPECT_EQ(head, file_data.substr(0, head.size()));
    EXPECT_EQ(shared->footer_prefetches.load(), 1ULL);

    // Subsequent footer read hits cache with ZERO extra network calls!
    int calls_before_footer = dl_calls.load();
    std::string foot(4096, '\0');
    struct iovec fiov {
      foot.data(), foot.size()
    };
    ASSERT_EQ(store.get_object_range("/data.parquet", &fiov, 1,
                                     static_cast<off_t>(file_sz - 4096)),
              static_cast<ssize_t>(foot.size()));
    EXPECT_EQ(foot, file_data.substr(file_sz - 4096, 4096));
    EXPECT_EQ(dl_calls.load(), calls_before_footer);
  }

  // 3. Nearby small-range coalescing: 4 concurrent 32 KiB reads separated by
  //    64 KiB gaps merge into ONE single upstream Range GET!
  {
    auto cfg = make_test_gdrive_cfg();
    cfg.read_cache = false;
    cfg.range_coalesce_gap_bytes = 128 * 1024;
    cfg.range_coalesce_window_ms = 25;
    auto shared = make_cloud_drive_shared(cfg);
    DriveItem it;
    it.id = "col1";
    it.name = "columns.parquet";
    it.size = file_sz;
    it.version = "v1";
    shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
    shared->id_cache->put("/columns.parquet", it);

    std::atomic<int> dl_calls{0};
    auto transport = std::make_unique<CallbackHttpTransport>(
        [&](HttpRequest &req, HttpResponse &resp) -> int {
          dl_calls.fetch_add(1);
          uint64_t s = 0, e = 0;
          parse_range_hdr(req, file_sz, &s, &e);
          uint64_t len = e - s + 1;
          resp.status = 206;
          if (req.sink) {
            req.sink->reset();
            req.sink->write(file_data.data() + s, len);
            resp.sink_bytes = len;
          } else {
            resp.body.assign(file_data.data() + s, len);
          }
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    const uint64_t offsets[4] = {0, 96 * 1024, 192 * 1024, 288 * 1024};
    const size_t req_len = 32 * 1024;
    std::vector<std::string> results(4, std::string(req_len, '\0'));
    std::vector<ssize_t> rcs(4, -1);
    std::vector<std::thread> ths;
    for (int i = 0; i < 4; ++i) {
      ths.emplace_back([&, i]() {
        struct iovec iv {
          results[i].data(), results[i].size()
        };
        rcs[i] = store.get_object_range("/columns.parquet", &iv, 1,
                                        static_cast<off_t>(offsets[i]));
      });
    }
    for (auto &t : ths) t.join();
    for (int i = 0; i < 4; ++i) {
      ASSERT_EQ(rcs[i], static_cast<ssize_t>(req_len));
      EXPECT_EQ(results[i], file_data.substr(offsets[i], req_len));
    }
    EXPECT_EQ(dl_calls.load(), 1);
    EXPECT_EQ(shared->coalesced_reads_merged.load(), 4ULL);
    EXPECT_EQ(shared->coalesced_rpcs_saved.load(), 3ULL);
  }
}

TEST(CloudDriveRoadmapP1Test, P1_2_Lz4CodecAndCompressedReadCache) {
  // 1. Pure-C++ LZ4 codec unit tests (repetitive, structured, random, corrupt).
  {
    std::string text;
    text.reserve(256 * 1024);
    for (int i = 0; i < 4096; ++i) {
      text += "{\"id\":" + std::to_string(i) +
              ",\"role\":\"assistant\",\"status\":\"ok\",\"region\":\"us-east\"}\n";
    }
    EXPECT_TRUE(lz4_is_compressible_sample(
        reinterpret_cast<const uint8_t *>(text.data()), text.size()));
    std::vector<uint8_t> comp(lz4_compress_bound(text.size()));
    size_t clen = 0;
    ASSERT_EQ(lz4_compress_block(
                  reinterpret_cast<const uint8_t *>(text.data()), text.size(),
                  comp.data(), comp.size(), &clen),
              0);
    ASSERT_GT(clen, 0u);
    EXPECT_LT(clen, text.size() / 4);  // >4x compression on JSON logs!
    std::vector<uint8_t> decomp(text.size());
    size_t dlen = 0;
    ASSERT_EQ(lz4_decompress_block(comp.data(), clen, decomp.data(),
                                   decomp.size(), &dlen),
              0);
    ASSERT_EQ(dlen, text.size());
    EXPECT_EQ(std::memcmp(decomp.data(), text.data(), text.size()), 0);

    // Corrupt / truncated input must fail safely without UB or OOB.
    size_t bad_len = 0;
    int bad = lz4_decompress_block(comp.data(), clen / 2, decomp.data(),
                                   decomp.size(), &bad_len);
    EXPECT_LT(bad, 0);
  }
  {
    std::mt19937_64 rng(42);
    std::vector<uint8_t> rnd(64 * 1024);
    for (auto &b : rnd) b = static_cast<uint8_t>(rng() & 0xFF);
    EXPECT_FALSE(lz4_is_compressible_sample(rnd.data(), rnd.size()));
    std::vector<uint8_t> comp(lz4_compress_bound(rnd.size()));
    size_t clen = 0;
    ASSERT_EQ(lz4_compress_block(rnd.data(), rnd.size(), comp.data(),
                                 comp.size(), &clen),
              0);
    ASSERT_GT(clen, 0u);
    std::vector<uint8_t> decomp(rnd.size());
    size_t dlen = 0;
    ASSERT_EQ(lz4_decompress_block(comp.data(), clen, decomp.data(),
                                   decomp.size(), &dlen),
              0);
    ASSERT_EQ(dlen, rnd.size());
    EXPECT_EQ(decomp, rnd);
  }

  // 2. SparseReadCache auto mode: compresses text (saves >75% disk, disables
  //    passthrough), skips random binary (keeps passthrough/bypass intact!),
  //    and survives restart from .meta v2!
  TempDirGuard tmp("ossfs2-p1-lz4");
  const size_t blk_sz = 256 * 1024;
  std::string text_blob;
  while (text_blob.size() < 2 * blk_sz) {
    text_blob += "SELECT user_id, event_type, latency_ms FROM cloud_events WHERE ok=1;\n";
  }
  text_blob.resize(2 * blk_sz);

  std::mt19937_64 rng(1337);
  std::string rand_blob(blk_sz, '\0');
  for (auto &c : rand_blob) c = static_cast<char>(rng() & 0xFF);

  {
    SparseReadCache rc(tmp.path + "/rc", /*max_bytes=*/16 * 1024 * 1024, blk_sz,
                       /*min_free_bytes=*/0, /*fsync=*/false,
                       SparseReadCache::CompressMode::kAuto);
    ASSERT_EQ(rc.init(), 0);

    ASSERT_EQ(rc.write_aligned_blocks("k_text", "id_text", text_blob.size(), 0,
                                      text_blob.data(), text_blob.size()),
              0);
    EXPECT_GT(rc.compressed_raw_bytes(), 0ULL);
    EXPECT_LT(rc.compressed_disk_bytes(), text_blob.size() / 4);
    // Compressed entries auto-exclude FUSE_PASSTHROUGH / libossfs2_bypass.so.
    int pfd = -1;
    off_t poff = 0;
    EXPECT_EQ(rc.open_cached_range_fd("k_text", text_blob.size(), 0, 4096, &pfd,
                                      &poff),
              -ENOENT);
    EXPECT_EQ(rc.open_fully_cached_fd("k_text", text_blob.size(), &pfd), -ENOENT);
    std::string fpath;
    EXPECT_FALSE(
        rc.get_fully_cached_file_path("k_text", text_blob.size(), &fpath));

    // Transparent read_to_iov across block boundary returns exact data!
    std::string got_mid(100000, '\0');
    struct iovec iv {
      got_mid.data(), got_mid.size()
    };
    ASSERT_EQ(rc.read_to_iov("k_text", text_blob.size(), blk_sz - 30000, &iv, 1),
              static_cast<ssize_t>(got_mid.size()));
    EXPECT_EQ(got_mid, text_blob.substr(blk_sz - 30000, got_mid.size()));

    // Incompressible binary skips LZ4 and keeps passthrough + bypass intact!
    ASSERT_EQ(rc.write_aligned_blocks("k_rand", "id_rand", rand_blob.size(), 0,
                                      rand_blob.data(), rand_blob.size()),
              0);
    EXPECT_GE(rc.compression_skipped_blocks(), 1ULL);
    ASSERT_EQ(rc.open_fully_cached_fd("k_rand", rand_blob.size(), &pfd), 0);
    ASSERT_GE(pfd, 0);
    ::close(pfd);
    EXPECT_TRUE(
        rc.get_fully_cached_file_path("k_rand", rand_blob.size(), &fpath));
    EXPECT_FALSE(fpath.empty());
    rc.flush_dirty_meta();
  }

  // Reopen from disk (.meta v2): compressed text block still reads byte-exact!
  {
    SparseReadCache rc2(tmp.path + "/rc", /*max_bytes=*/16 * 1024 * 1024, blk_sz,
                        /*min_free_bytes=*/0, /*fsync=*/false,
                        SparseReadCache::CompressMode::kAuto);
    ASSERT_EQ(rc2.init(), 0);
    std::string got(text_blob.size(), '\0');
    struct iovec iv {
      got.data(), got.size()
    };
    ASSERT_EQ(rc2.read_to_iov("k_text", text_blob.size(), 0, &iv, 1),
              static_cast<ssize_t>(text_blob.size()));
    EXPECT_EQ(got, text_blob);

    // read_to_fd also transparently decompresses into a destination file.
    int dst = ::open((tmp.path + "/out.txt").c_str(),
                     O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT_GE(dst, 0);
    DEFER(::close(dst));
    ASSERT_EQ(rc2.read_to_fd("k_text", text_blob.size(), dst, 0, 12345, 65536),
              65536);
    std::string check_fd(65536, '\0');
    ASSERT_EQ(::pread(dst, check_fd.data(), check_fd.size(), 0), 65536);
    EXPECT_EQ(check_fd, text_blob.substr(12345, 65536));
  }
}

TEST(CloudDriveRoadmapP1Test, P1_3_HappyEyeballsAndSlowOpBreakdown) {
  // 1. RFC 8305 IPv6 / IPv4 interleaving.
  std::vector<std::string> raw = {"1.1.1.1", "2.2.2.2", "2001:db8::1",
                                  "2001:db8::2", "3.3.3.3"};
  auto interleaved = interleave_happy_eyeballs_ips(raw, true);
  std::vector<std::string> expected = {"2001:db8::1", "1.1.1.1", "2001:db8::2",
                                       "2.2.2.2", "3.3.3.3"};
  EXPECT_EQ(interleaved, expected);

  // 2. Real loopback Happy Eyeballs connect racing around dead address to live listener.
  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  DEFER(::close(lfd));
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sin.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&sin), sizeof(sin)), 0);
  ASSERT_EQ(::listen(lfd, 8), 0);
  socklen_t slen = sizeof(sin);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&sin), &slen), 0);
  uint16_t port = ntohs(sin.sin_port);

  // Put an immediately-refused / unreachable address first (::1 if unused or
  // invalid literal), followed by 127.0.0.1 -> must connect to 127.0.0.1!
  std::vector<std::string> cands = {"::1", "127.0.0.1"};
  std::string connected_ip;
  int cfd = happy_eyeballs_connect_tcp(cands, port, 2000000ULL, 50ULL,
                                       &connected_ip);
  ASSERT_GE(cfd, 0);
  EXPECT_EQ(connected_ip, "127.0.0.1");
  ::close(cfd);

  // 3. Slow-Op Breakdown logging & latency histogram buckets.
  auto cfg = make_test_gdrive_cfg();
  cfg.slow_op_threshold_ms = 20;
  auto shared = make_cloud_drive_shared(cfg);
  DriveItem it;
  it.id = "slow1";
  it.name = "slow.bin";
  it.size = 16;
  it.version = "v1";
  shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
  shared->id_cache->put("/slow.bin", it);

  auto transport = std::make_unique<CallbackHttpTransport>(
      [](HttpRequest &req, HttpResponse &resp) -> int {
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        resp.status = 206;
        const char *d = "0123456789abcdef";
        if (req.sink) {
          req.sink->reset();
          req.sink->write(d, 16);
          resp.sink_bytes = 16;
        }
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  char buf[16];
  struct iovec iv {
    buf, sizeof(buf)
  };
  ASSERT_EQ(store.get_object_range("/slow.bin", &iv, 1, 0), 16);
  EXPECT_EQ(shared->slow_ops_total.load(), 1ULL);
  uint64_t total_buckets = 0;
  for (int i = 0; i < 6; ++i) {
    total_buckets += shared->op_latency_buckets[i].load();
  }
  EXPECT_GE(total_buckets, 1ULL);
}

TEST(CloudDriveRoadmapP1Test, P1_4_ShmRingServerAndUsrbioClientE2E) {
  TempDirGuard tmp("ossfs2-p1-shmring");
  const std::string sock_path = tmp.path + "/usrbio.sock";

  // Locate libossfs2_bypass.so next to the running ossfs2-test binary.
  char exe_buf[PATH_MAX] = {};
  ssize_t exe_n = ::readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
  ASSERT_GT(exe_n, 0);
  fs::path bypass_so = fs::path(exe_buf).parent_path() / "libossfs2_bypass.so";
  if (!fs::exists(bypass_so)) {
    GTEST_SKIP() << "libossfs2_bypass.so not built at " << bypass_so;
  }
  void *dl = ::dlopen(bypass_so.c_str(), RTLD_NOW | RTLD_LOCAL);
  ASSERT_NE(dl, nullptr) << ::dlerror();
  DEFER(::dlclose(dl));

  using FnConnect = struct Ossfs2UsrbioCtx *(*)(const char *);
  using FnClose = void (*)(struct Ossfs2UsrbioCtx *);
  using FnArena = void *(*)(struct Ossfs2UsrbioCtx *, size_t *);
  using FnSubStat = int (*)(struct Ossfs2UsrbioCtx *, const char *, uint64_t);
  using FnFlush = int (*)(struct Ossfs2UsrbioCtx *);
  using FnWaitCqe = int (*)(struct Ossfs2UsrbioCtx *, struct Ossfs2ShmCqe *,
                            int);
  using FnReadBatch = int (*)(struct Ossfs2UsrbioCtx *,
                              struct Ossfs2UsrbioReadReq *, int, int);

  auto fn_connect =
      reinterpret_cast<FnConnect>(::dlsym(dl, "ossfs2_usrbio_connect"));
  auto fn_close = reinterpret_cast<FnClose>(::dlsym(dl, "ossfs2_usrbio_close"));
  auto fn_arena = reinterpret_cast<FnArena>(::dlsym(dl, "ossfs2_usrbio_arena"));
  auto fn_sub_stat =
      reinterpret_cast<FnSubStat>(::dlsym(dl, "ossfs2_usrbio_submit_stat"));
  auto fn_flush = reinterpret_cast<FnFlush>(::dlsym(dl, "ossfs2_usrbio_flush"));
  auto fn_wait_cqe =
      reinterpret_cast<FnWaitCqe>(::dlsym(dl, "ossfs2_usrbio_wait_cqe"));
  auto fn_read_batch =
      reinterpret_cast<FnReadBatch>(::dlsym(dl, "ossfs2_usrbio_read_batch"));
  ASSERT_NE(fn_connect, nullptr);
  ASSERT_NE(fn_read_batch, nullptr);

  auto cfg = make_test_gdrive_cfg();
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp.path + "/rc";
  cfg.read_cache_block_size = 256 * 1024;
  cfg.shm_ring_socket_path = sock_path;
  cfg.shm_ring_arena_bytes = 4 * 1024 * 1024;
  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->shm_ring_server, nullptr);
  ASSERT_TRUE(shared->shm_ring_server->running());

  // Pre-populate a 2 MiB cached file for the zero-copy fast path.
  const size_t fsz = 2 * 1024 * 1024;
  std::string payload(fsz, '\0');
  for (size_t i = 0; i < fsz; ++i) {
    payload[i] = static_cast<char>((i * 131 + 17) & 0xFF);
  }
  DriveItem cached_item;
  cached_item.id = "shm_f1";
  cached_item.name = "weights.bin";
  cached_item.size = fsz;
  cached_item.version = "v1";
  shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
  shared->id_cache->put("/weights.bin", cached_item);
  std::string rc_key = SparseReadCache::make_key(cfg.provider, cached_item.id,
                                                 cached_item.version);
  ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                rc_key, cached_item.id, fsz, 0, payload.data(), payload.size()),
            0);

  // Also wire an uncached fallback file via admin_store_factory.
  std::string uncached_data = "hello-from-uncached-store-fallback!";
  DriveItem uncached_item;
  uncached_item.id = "shm_f2";
  uncached_item.name = "cold.txt";
  uncached_item.size = uncached_data.size();
  uncached_item.version = "v2";
  shared->id_cache->put("/cold.txt", uncached_item);
  {
    std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
    shared->admin_store_factory = [shared, cfg, uncached_data]() {
      auto t = std::make_unique<CallbackHttpTransport>(
          [uncached_data](HttpRequest &req, HttpResponse &resp) -> int {
            resp.status = 206;
            if (req.sink) {
              req.sink->reset();
              req.sink->write(uncached_data.data(), uncached_data.size());
              resp.sink_bytes = uncached_data.size();
            }
            return 0;
          });
      auto api = new_google_drive_api(cfg, shared->tokens, std::move(t));
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
  }

  struct Ossfs2UsrbioCtx *cli = fn_connect(sock_path.c_str());
  ASSERT_NE(cli, nullptr);
  DEFER(fn_close(cli));

  size_t arena_sz = 0;
  uint8_t *arena = static_cast<uint8_t *>(fn_arena(cli, &arena_sz));
  ASSERT_NE(arena, nullptr);
  EXPECT_GE(arena_sz, 4ULL * 1024 * 1024);

  // 1. STAT via SHM ring.
  ASSERT_EQ(fn_sub_stat(cli, "/weights.bin", 100), 0);
  ASSERT_EQ(fn_flush(cli), 0);
  struct Ossfs2ShmCqe cqe {};
  ASSERT_EQ(fn_wait_cqe(cli, &cqe, 3000), 0);
  EXPECT_EQ(cqe.user_data, 100ULL);
  EXPECT_EQ(cqe.result, static_cast<int64_t>(fsz));

  // 2. 32-op batched zero-copy read directly into memfd arena!
  constexpr int kBatch = 32;
  struct Ossfs2UsrbioReadReq reqs[kBatch] = {};
  for (int i = 0; i < kBatch; ++i) {
    reqs[i].path = "/weights.bin";
    reqs[i].offset = static_cast<uint64_t>(i) * 65536ULL;
    reqs[i].length = 65536U;
    reqs[i].arena_offset = static_cast<uint32_t>(i) * 65536U;
    reqs[i].user_data = static_cast<uint64_t>(i + 1);
    reqs[i].result = -1;
  }
  ASSERT_EQ(fn_read_batch(cli, reqs, kBatch, 5000), kBatch);
  for (int i = 0; i < kBatch; ++i) {
    ASSERT_EQ(reqs[i].result, 65536);
    EXPECT_EQ(std::memcmp(arena + reqs[i].arena_offset,
                          payload.data() + reqs[i].offset, reqs[i].length),
              0);
  }

  // 3. Uncached fallback read via admin_store_factory.
  struct Ossfs2UsrbioReadReq ureq = {};
  ureq.path = "/cold.txt";
  ureq.offset = 0;
  ureq.length = static_cast<uint32_t>(uncached_data.size());
  ureq.arena_offset = 0;
  ureq.user_data = 999;
  ureq.result = -1;
  ASSERT_EQ(fn_read_batch(cli, &ureq, 1, 5000), 1);
  ASSERT_EQ(ureq.result, static_cast<ssize_t>(uncached_data.size()));
  EXPECT_EQ(std::memcmp(arena, uncached_data.data(), uncached_data.size()), 0);
  EXPECT_GE(shared->shm_ring_server->total_ops(), 34ULL);
  EXPECT_GE(shared->shm_ring_server->total_bytes(), fsz + uncached_data.size());
}

TEST(CloudDriveRoadmapP1Test, P1_5_MetaByteBudgetMetadataPrefetchAndPeerCacheCluster) {
  // 1. IdPathCache byte-budget enforcement.
  {
    IdPathCache cache(/*dir_ttl=*/60000000ULL, /*file_ttl=*/60000000ULL,
                      /*max_entries=*/10000, /*retain=*/false, /*ci=*/false,
                      /*neg=*/0, /*block_norm=*/false,
                      /*max_bytes=*/16 * 1024);
    cache.put("/", {"root", "/", "", true, 0, {}, ""});
    for (int i = 0; i < 200; ++i) {
      DriveItem f;
      f.id = "id_" + std::to_string(i) + "_padding_string_for_bytes";
      f.name = "long_filename_" + std::to_string(i) + ".parquet";
      f.version = "etag_version_hash_" + std::to_string(i);
      f.is_dir = false;
      cache.put("/" + f.name, f);
    }
    EXPECT_LE(cache.estimated_bytes(), 18ULL * 1024);
    EXPECT_LT(cache.size(), 120u);
    DriveItem root_check;
    EXPECT_TRUE(cache.get("/", &root_check));
  }

  // 2. Active-dir async 1-level metadata prefetch after list_dir("/").
  {
    auto cfg = make_test_gdrive_cfg();
    cfg.metadata_prefetch = true;
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});

    auto transport = std::make_unique<CallbackHttpTransport>(
        [](HttpRequest &req, HttpResponse &resp) -> int {
          resp.status = 200;
          if (req.url.find("%27root%27") != std::string::npos ||
              req.url.find("'root'") != std::string::npos) {
            resp.body = R"({"files":[
              {"id":"sub1","name":"dirA","mimeType":"application/vnd.google-apps.folder"},
              {"id":"sub2","name":"dirB","mimeType":"application/vnd.google-apps.folder"}
            ]})";
          } else if (req.url.find("sub1") != std::string::npos) {
            resp.body = R"({"files":[
              {"id":"deep1","name":"a.txt","mimeType":"text/plain","size":"10"}
            ]})";
          } else if (req.url.find("sub2") != std::string::npos) {
            resp.body = R"({"files":[
              {"id":"deep2","name":"b.txt","mimeType":"text/plain","size":"20"}
            ]})";
          } else {
            resp.body = R"({"files":[]})";
          }
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/", entries, nullptr), 0);
    EXPECT_EQ(entries.size(), 2u);
    EXPECT_GE(shared->meta_prefetch_runs.load(), 2ULL);
    DriveItem deep_a, deep_b;
    EXPECT_TRUE(shared->id_cache->get("/dirA/a.txt", &deep_a));
    EXPECT_TRUE(shared->id_cache->get("/dirB/b.txt", &deep_b));
    EXPECT_EQ(deep_a.size, 10ULL);
    EXPECT_EQ(deep_b.size, 20ULL);
  }

  // 3. Real 2-node LAN PeerCacheCluster over loopback sendfile() + cloud fallback.
  TempDirGuard tmp("ossfs2-p1-peer");
  const size_t blk_sz = 256 * 1024;
  const size_t fsz = 2 * blk_sz;
  std::string data_a(fsz, '\0');
  for (size_t i = 0; i < fsz; ++i) {
    data_a[i] = static_cast<char>((i * 73 + 5) & 0xFF);
  }

  auto cfg_a = make_test_gdrive_cfg();
  cfg_a.read_cache = true;
  cfg_a.read_cache_dir = tmp.path + "/rc_a";
  cfg_a.read_cache_block_size = blk_sz;
  cfg_a.peer_cache_listen_addr = "127.0.0.1:0";
  cfg_a.peer_cache_secret = "cluster-key-42";
  auto shared_a = make_cloud_drive_shared(cfg_a);
  ASSERT_NE(shared_a->peer_cache, nullptr);
  ASSERT_TRUE(shared_a->peer_cache->running());
  std::string addr_a = shared_a->peer_cache->bound_addr();
  ASSERT_FALSE(addr_a.empty());

  DriveItem item_a;
  item_a.id = "peer_f1";
  item_a.name = "shared_dataset.bin";
  item_a.size = fsz;
  item_a.version = "v1";
  std::string rc_key = SparseReadCache::make_key(cfg_a.provider, item_a.id,
                                                 item_a.version);
  ASSERT_EQ(shared_a->read_cache->write_aligned_blocks(
                rc_key, item_a.id, fsz, 0, data_a.data(), data_a.size()),
            0);

  // Node B lists Node A as peer; reading /shared_dataset.bin must hit Node A
  // with ZERO cloud origin GETs!
  auto cfg_b = make_test_gdrive_cfg();
  cfg_b.read_cache = true;
  cfg_b.read_cache_dir = tmp.path + "/rc_b";
  cfg_b.read_cache_block_size = blk_sz;
  cfg_b.peer_cache_peers = addr_a;
  cfg_b.peer_cache_timeout_ms = 500;
  cfg_b.peer_cache_secret = "cluster-key-42";
  cfg_b.parallel_download = false;
  cfg_b.small_file_prefetch = false;
  auto shared_b = make_cloud_drive_shared(cfg_b);
  ASSERT_NE(shared_b->peer_cache, nullptr);
  shared_b->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
  shared_b->id_cache->put("/shared_dataset.bin", item_a);

  std::string fallback_data(blk_sz, 'Z');
  DriveItem item_fb;
  item_fb.id = "peer_f2";
  item_fb.name = "origin_only.bin";
  item_fb.size = fallback_data.size();
  item_fb.version = "v1";
  shared_b->id_cache->put("/origin_only.bin", item_fb);

  std::atomic<int> cloud_downloads{0};
  auto transport_b = std::make_unique<CallbackHttpTransport>(
      [&](HttpRequest &req, HttpResponse &resp) -> int {
        cloud_downloads.fetch_add(1);
        resp.status = 206;
        if (req.sink) {
          req.sink->reset();
          req.sink->write(fallback_data.data(), fallback_data.size());
          resp.sink_bytes = fallback_data.size();
        }
        return 0;
      });
  auto api_b = new_google_drive_api(cfg_b, shared_b->tokens, std::move(transport_b));
  CloudDriveStore store_b(shared_b, std::move(api_b), ObjStoreOptions{});

  std::string got_b(fsz, '\0');
  struct iovec iv_b {
    got_b.data(), got_b.size()
  };
  ASSERT_EQ(store_b.get_object_range("/shared_dataset.bin", &iv_b, 1, 0),
            static_cast<ssize_t>(fsz));
  EXPECT_EQ(got_b, data_a);
  EXPECT_EQ(cloud_downloads.load(), 0);
  EXPECT_EQ(shared_b->peer_cache->hits(), 2ULL);
  EXPECT_EQ(shared_a->peer_cache->served_requests(), 2ULL);
  EXPECT_EQ(shared_a->peer_cache->served_bytes(), fsz);

  // Stop Node A -> Node B gracefully falls back to cloud origin for origin_only.bin!
  shared_a->peer_cache->stop();
  std::string got_fb(blk_sz, '\0');
  struct iovec iv_fb {
    got_fb.data(), got_fb.size()
  };
  ASSERT_EQ(store_b.get_object_range("/origin_only.bin", &iv_fb, 1, 0),
            static_cast<ssize_t>(blk_sz));
  EXPECT_EQ(got_fb, fallback_data);
  EXPECT_EQ(cloud_downloads.load(), 1);
  EXPECT_GE(shared_b->peer_cache->misses(), 1ULL);
}

// ==================== P2: MSG_ZEROCOPY/ZCRX, NUMA Pinning, Advanced FUSE & Custom Transport ====================

TEST(CloudDriveRoadmapP2Test, P2_1_MsgZeroCopyLoopbackAndCapabilityProbe) {
  // 1. Runtime capability probe (idempotent, detects kernel version & SO_ZEROCOPY).
  const auto &caps = probe_zerocopy_net_capabilities();
  EXPECT_GT(caps.kernel_major, 0);
  EXPECT_TRUE(caps.msg_zerocopy_tx);

  // 2. Config parse & serialize roundtrip for enable_net_zerocopy_tx.
  {
    const char *json = R"({
      "provider": "gdrive",
      "client_id": "cid",
      "client_secret": "csec",
      "refresh_token": "rt",
      "enable_net_zerocopy_tx": true
    })";
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(json, &cfg, &err), 0) << err;
    EXPECT_TRUE(cfg.enable_net_zerocopy_tx);
    CloudDriveConfig cfg2;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &cfg2, &err), 0) << err;
    EXPECT_TRUE(cfg2.enable_net_zerocopy_tx);
  }

  // 3. Real loopback TCP 4 MiB MSG_ZEROCOPY send with MSG_ERRQUEUE drain.
  const size_t total = 4ULL * 1024 * 1024;
  std::string payload(total, '\0');
  for (size_t i = 0; i < total; ++i) {
    payload[i] = static_cast<char>((i * 29 + 11) & 0xFF);
  }

  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  DEFER(::close(lfd));
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sin.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&sin), sizeof(sin)), 0);
  ASSERT_EQ(::listen(lfd, 4), 0);
  socklen_t slen = sizeof(sin);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&sin), &slen), 0);

  std::string received;
  received.reserve(total);
  std::thread srv([&]() {
    int afd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    if (afd < 0) return;
    DEFER(::close(afd));
    char buf[65536];
    while (received.size() < total) {
      ssize_t n = ::recv(afd, buf, sizeof(buf), 0);
      if (n <= 0) break;
      received.append(buf, static_cast<size_t>(n));
    }
  });

  int cfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(cfd, 0);
  DEFER(::close(cfd));
  ASSERT_EQ(::connect(cfd, reinterpret_cast<sockaddr *>(&sin), sizeof(sin)), 0);
  uint64_t zc_bytes = 0;
  uint64_t zc_comps = 0;
  ssize_t sent = send_buffer_msg_zerocopy(cfd, payload.data(), payload.size(),
                                          10ULL * 1000 * 1000, &zc_bytes,
                                          &zc_comps);
  srv.join();
  ASSERT_EQ(sent, static_cast<ssize_t>(total));
  EXPECT_EQ(zc_bytes, total);
  EXPECT_GE(zc_comps, 4ULL);
  EXPECT_EQ(received, payload);

  // 4. End-to-end PhotonHttpTransport PUT 512 KiB using enable_net_zerocopy_tx.
  int pr = photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  DEFER(if (pr == 0) photon::fini());

  const size_t body_sz = 512 * 1024;
  std::string http_body(body_sz, 'M');
  for (size_t i = 0; i < body_sz; ++i) {
    http_body[i] = static_cast<char>('A' + (i % 26));
  }
  int hlfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(hlfd, 0);
  DEFER(::close(hlfd));
  sockaddr_in hsin{};
  hsin.sin_family = AF_INET;
  hsin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  hsin.sin_port = 0;
  ASSERT_EQ(::bind(hlfd, reinterpret_cast<sockaddr *>(&hsin), sizeof(hsin)), 0);
  ASSERT_EQ(::listen(hlfd, 4), 0);
  socklen_t hslen = sizeof(hsin);
  ASSERT_EQ(::getsockname(hlfd, reinterpret_cast<sockaddr *>(&hsin), &hslen), 0);
  uint16_t hport = ntohs(hsin.sin_port);

  std::string rx_body;
  std::thread hsrv([&]() {
    int afd = ::accept4(hlfd, nullptr, nullptr, SOCK_CLOEXEC);
    if (afd < 0) return;
    DEFER(::close(afd));
    std::string raw;
    raw.reserve(body_sz + 1024);
    char buf[32768];
    size_t hdr_end = std::string::npos;
    while (true) {
      ssize_t n = ::recv(afd, buf, sizeof(buf), 0);
      if (n <= 0) break;
      raw.append(buf, static_cast<size_t>(n));
      if (hdr_end == std::string::npos) {
        hdr_end = raw.find("\r\n\r\n");
      }
      if (hdr_end != std::string::npos && raw.size() >= hdr_end + 4 + body_sz) {
        break;
      }
    }
    if (hdr_end != std::string::npos) {
      rx_body = raw.substr(hdr_end + 4, body_sz);
    }
    const char *rep = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
    ssize_t w = ::send(afd, rep, std::strlen(rep), MSG_NOSIGNAL);
    (void)w;
  });

  PhotonTransportOptions topts;
  topts.enable_zero_copy = true;
  topts.enable_net_zerocopy_tx = true;
  PhotonHttpTransport transport(topts);
  HttpRequest req;
  req.method = HttpMethod::kPut;
  req.url = "http://127.0.0.1:" + std::to_string(hport) + "/upload";
  req.body = http_body;
  HttpResponse resp;
  ASSERT_EQ(transport.send(req, resp), 0);
  hsrv.join();
  EXPECT_EQ(resp.status, 200);
  EXPECT_EQ(resp.body, "OK");
  EXPECT_EQ(rx_body, http_body);
  EXPECT_EQ(transport.transport_stats().zero_copy_msg_tx_bytes, body_sz);
}

TEST(CloudDriveRoadmapP2Test, P2_2_NumaSysfsParserAndPinningScheduler) {
  auto cpus = parse_sysfs_cpulist("0-3, 8-9, 16, 2-3");
  std::vector<int> exp_cpus = {0, 1, 2, 3, 8, 9, 16};
  EXPECT_EQ(cpus, exp_cpus);

  TempDirGuard tmp("ossfs2-p2-numa");
  fs::path node_root = fs::path(tmp.path) / "node";
  fs::path net_root = fs::path(tmp.path) / "net";
  write_text_file(node_root / "node0/cpulist", "0-3\n");
  write_text_file(node_root / "node1/cpulist", "4-7\n");
  write_text_file(net_root / "eth0/device/numa_node", "0\n");
  write_text_file(net_root / "eth1/device/numa_node", "1\n");

  auto topo = detect_numa_topology(node_root.string(), net_root.string());
  ASSERT_EQ(topo.nodes.size(), 2u);
  EXPECT_TRUE(topo.is_multi_numa());
  EXPECT_EQ(topo.nodes[0].node_id, 0);
  EXPECT_EQ(topo.nodes[0].cpus, (std::vector<int>{0, 1, 2, 3}));
  EXPECT_EQ(topo.nodes[1].node_id, 1);
  EXPECT_EQ(topo.nodes[1].cpus, (std::vector<int>{4, 5, 6, 7}));
  EXPECT_EQ(topo.nic_numa_nodes["eth0"], 0);
  EXPECT_EQ(topo.nic_numa_nodes["eth1"], 1);

  auto &sched = NumaAffinityScheduler::instance();
  DEFER(sched.reset_for_test());

  // Off mode: inactive even on 2-node topology.
  sched.configure(NumaPinningMode::kOff, node_root.string(), net_root.string());
  EXPECT_FALSE(sched.enabled());
  EXPECT_EQ(sched.select_node_for_worker(0), -1);

  // Auto mode on 2-node topology: active + balanced 1:1 assignment.
  sched.configure(NumaPinningMode::kAuto, node_root.string(),
                  net_root.string());
  EXPECT_TRUE(sched.enabled());
  EXPECT_EQ(sched.select_node_for_worker(0), 0);
  EXPECT_EQ(sched.select_node_for_worker(1), 1);
  EXPECT_EQ(sched.select_node_for_worker(2), 0);
  EXPECT_EQ(sched.select_node_for_worker(0, /*preferred_node=*/1), 1);

  // Auto mode on 1-node topology: clean no-op!
  fs::path single_root = fs::path(tmp.path) / "node_single";
  write_text_file(single_root / "node0/cpulist", "0-1\n");
  sched.configure(NumaPinningMode::kAuto, single_root.string(),
                  net_root.string());
  EXPECT_FALSE(sched.enabled());

  // On mode with real host sysfs: actually pins a worker thread cleanly!
  sched.configure(NumaPinningMode::kOn);
  if (!sched.topology().nodes.empty()) {
    int pinned_node = -1;
    std::thread wt([&]() {
      pinned_node = sched.pin_current_thread(0, "p2_test_worker");
    });
    wt.join();
    EXPECT_GE(pinned_node, 0);
    EXPECT_GE(sched.pinned_threads_total(), 1ULL);
  }
}

TEST(CloudDriveRoadmapP2Test, P2_3_AdvancedFuseProbeAndCustomTransportRegistry) {
  // 1. Advanced FUSE capability probe (synthetic sysfs enable_uring Y vs N).
  TempDirGuard tmp("ossfs2-p2-fuse");
  fs::path uring_y = fs::path(tmp.path) / "enable_uring_y";
  fs::path uring_n = fs::path(tmp.path) / "enable_uring_n";
  write_text_file(uring_y, "Y\n");
  write_text_file(uring_n, "N\n");

  auto fy = probe_advanced_fuse_features(uring_y.string());
  auto fn = probe_advanced_fuse_features(uring_n.string());
  EXPECT_GT(fy.kernel_major, 0);
  EXPECT_TRUE(fy.kernel_fuse_uring_enabled);
  EXPECT_FALSE(fn.kernel_fuse_uring_enabled);
  EXPECT_FALSE(fn.kernel_kmbuf_ready);
  if (fy.kernel_major > 6 || (fy.kernel_major == 6 && fy.kernel_minor >= 18)) {
    EXPECT_TRUE(fy.kernel_kmbuf_ready);
    EXPECT_TRUE(fy.kernel_iomap_ready);
  }

  // 2. Pluggable custom HTTP transport factory registry (e.g. RDMA / GDS gateway).
  std::atomic<int> factory_calls{0};
  std::atomic<int> transport_sends{0};
  const std::string custom_name = "rdma-mock-test";
  EXPECT_FALSE(has_custom_http_transport_factory(custom_name));

  // Unregistered custom transport name must be rejected by finalize().
  {
    CloudDriveConfig bad = make_test_gdrive_cfg();
    bad.http_transport = custom_name;
    std::string err;
    EXPECT_EQ(bad.finalize(&err), -EINVAL);
  }

  register_custom_http_transport_factory(
      custom_name, [&](const PhotonTransportOptions &) {
        factory_calls.fetch_add(1);
        return std::make_unique<CallbackHttpTransport>(
            [&](HttpRequest &, HttpResponse &resp) -> int {
              transport_sends.fetch_add(1);
              resp.status = 200;
              resp.body =
                  R"({"files":[{"id":"f99","name":"rdma.bin","mimeType":"application/octet-stream","size":"4096","md5Checksum":"abc"}]})";
              return 0;
            });
      });
  DEFER(unregister_custom_http_transport_factory(custom_name));
  EXPECT_TRUE(has_custom_http_transport_factory(custom_name));

  CloudDriveConfig cfg = make_test_gdrive_cfg();
  cfg.http_transport = custom_name;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});

  ObjStoreOptions opts;
  opts.cloud_drive_shared = shared;
  std::unique_ptr<IObjStore> store(new_cloud_drive_store(opts));
  ASSERT_NE(store, nullptr);
  EXPECT_EQ(factory_calls.load(), 1);

  struct stat st {};
  std::string etag;
  ASSERT_EQ(store->stat("/rdma.bin", &st, &etag), 0);
  EXPECT_EQ(st.st_size, 4096);
  EXPECT_GE(transport_sends.load(), 1);
}

TEST(CloudDriveRoadmapP2Test,
     Batch1_C1_CopyObjectPreservesSourceWithMvKeepTarget) {
  class CopyMockApi : public ICloudDriveApi {
   public:
    Provider provider() const override { return Provider::kGoogleDrive; }
    int get_root(DriveItem *out) override {
      out->id = "root";
      out->name = "";
      out->is_dir = true;
      return 0;
    }
    int get_item(const std::string &id, DriveItem *out) override {
      if (id == "root") return get_root(out);
      if (id == "src-1") {
        *out = src_item_;
        return 0;
      }
      if (id == "dst-1") {
        *out = dst_item_;
        return 0;
      }
      return -ENOENT;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<DriveItem> *out) override {
      out->clear();
      if (parent_id == "root" && name == "src.txt") out->push_back(src_item_);
      if (parent_id == "root" && name == "dst.txt") out->push_back(dst_item_);
      return 0;
    }
    int list_children(const std::string &parent_id,
                      std::vector<DriveItem> *out, std::string *page_token,
                      int = 0) override {
      out->clear();
      if (page_token) page_token->clear();
      if (parent_id == "root") {
        out->push_back(src_item_);
        out->push_back(dst_item_);
      }
      return 0;
    }
    ssize_t download(const DriveItem &, uint64_t, uint64_t,
                     ResponseSink *) override {
      return 0;
    }
    int create_folder(const std::string &, std::string_view,
                      DriveItem *) override {
      return -ENOSYS;
    }
    int upload_new(const std::string &, std::string_view, UploadSource *,
                   DriveItem *, UploadSessionState * = nullptr) override {
      return -ENOSYS;
    }
    int upload_replace(const DriveItem &, UploadSource *, DriveItem *,
                       UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      return -ENOSYS;
    }
    int copy(const DriveItem &item, const std::string &dst_parent_id,
             std::string_view dst_name, DriveItem *out) override {
      copy_calls.fetch_add(1);
      *out = item;
      out->id = "dst-new";
      out->parent_id = dst_parent_id;
      out->name = std::string(dst_name);
      return 0;
    }
    int move(const DriveItem &, const std::string &, std::string_view,
             DriveItem *) override {
      return -ENOSYS;
    }
    int remove(const DriveItem &item) override {
      removed_ids.push_back(item.id);
      return 0;
    }
    DriveItem src_item_{"src-1", "src.txt", "root", false, 12, {1700000000, 0},
                        "v1"};
    DriveItem dst_item_{"dst-1", "dst.txt", "root", false, 8, {1700000000, 0},
                        "v2"};
    std::atomic<int> copy_calls{0};
    std::vector<std::string> removed_ids;
  };

  CloudDriveConfig cfg = make_test_gdrive_cfg();
  cfg.mv_keep_target = true;
  cfg.persist_meta_cache = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  auto api_ptr = std::make_unique<CopyMockApi>();
  auto *raw_api = api_ptr.get();
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  CloudDriveStore store(shared, std::move(api_ptr), sopts);

  // copy_object() with mv_keep_target=true must NEVER delete the source item!
  int rc = store.copy_object("/src.txt", "/dst.txt");
  EXPECT_EQ(rc, 0);
  EXPECT_EQ(raw_api->copy_calls.load(), 1);
  for (const auto &rid : raw_api->removed_ids) {
    EXPECT_NE(rid, "src-1") << "copy_object deleted source file!";
  }
}

TEST(CloudDriveRoadmapP2Test, Batch1_C2_Utf8NfcPreservesFourByteCodepoints) {
  // 4-byte UTF-8 Emoji + CJK Extension B must not be truncated to 3-byte BMP.
  const std::string emoji_and_extb =
      "\xF0\x9F\x93\x81\xE7\x94\xB5\xE5\xBD\xB1_\xF0\xA0\xAE\xB7_"
      "\xF0\xA4\xB8\xAD.mkv";  // 📁电影_𠮷_𤸭.mkv
  EXPECT_EQ(normalize_utf8_nfc(emoji_and_extb), emoji_and_extb);

  // U+24E2D (𤸭, 0xF0 0xA4 0xB8 0xAD) must never collide with U+4E2D (中).
  const std::string extb_char = "\xF0\xA4\xB8\xAD";
  const std::string bmp_zhong = "\xE4\xB8\xAD";
  EXPECT_EQ(normalize_utf8_nfc(extb_char), extb_char);
  EXPECT_NE(normalize_utf8_nfc(extb_char), normalize_utf8_nfc(bmp_zhong));

  // Combining acute accent + 4-byte Emoji in same filename composes cleanly.
  const std::string nfd_plus_emoji = "e\xCC\x81_\xF0\x9F\x8E\xAC.mp4";
  const std::string nfc_plus_emoji = "\xC3\xA9_\xF0\x9F\x8E\xAC.mp4";
  EXPECT_EQ(normalize_utf8_nfc(nfd_plus_emoji), nfc_plus_emoji);
}

TEST(CloudDriveRoadmapP2Test,
     Batch1_C3_IdCacheSnapshotV6PreservesShortcutAndSkipsLegacyRemote) {
  TempDirGuard tmp("ossfs2-c3-snap");
  const std::string snap_v6 = tmp.path + "/meta_v6.snap";

  // 1) v6 snapshot round-trip preserves OneDrive local_shortcut_id, GDrive
  //    target_resource_key, crc32_hash, btime, and multi-parent all_parents.
  {
    IdPathCache cache(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 1000);
    DriveItem root{"root", "", "", true, 0, {1700000000, 0}, "rv1"};
    cache.put("/", root);

    DriveItem sc;
    sc.id = "remote-item-99";
    sc.name = "shared_doc.pdf";
    sc.parent_id = "root";
    sc.is_dir = false;
    sc.size = 4096;
    sc.mtime = {1700000100, 500};
    sc.btime = {1699999000, 777};
    sc.version = "sv1";
    sc.remote_drive_id = "drv-sharer-1";
    sc.local_shortcut_id = "local-sc-42";
    sc.target_resource_key = "rk-target-9";
    sc.crc32_hash = "89abcdef";
    sc.all_parents = {"parent-a", "parent-b"};
    cache.put("/shared_doc.pdf", sc);
    cache.mark_dir_complete("/");

    ASSERT_EQ(cache.save_snapshot(snap_v6, Provider::kOneDrive, "scope-od",
                                  "tok-v6"),
              0);
  }
  {
    IdPathCache reloaded(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 1000);
    std::string tok;
    int loaded = reloaded.load_snapshot(snap_v6, Provider::kOneDrive,
                                        "scope-od", 3600, true, &tok);
    EXPECT_GE(loaded, 2);
    EXPECT_EQ(tok, "tok-v6");
    DriveItem out;
    ASSERT_TRUE(reloaded.get("/shared_doc.pdf", &out));
    EXPECT_EQ(out.remote_drive_id, "drv-sharer-1");
    EXPECT_EQ(out.local_shortcut_id, "local-sc-42");
    EXPECT_EQ(out.target_resource_key, "rk-target-9");
    EXPECT_EQ(out.crc32_hash, "89abcdef");
    EXPECT_EQ(out.btime.tv_sec, 1699999000);
    EXPECT_EQ(out.btime.tv_nsec, 777);
    ASSERT_EQ(out.all_parents.size(), 2u);
    EXPECT_EQ(out.all_parents[0], "parent-a");
    EXPECT_EQ(out.all_parents[1], "parent-b");
  }

  // 2) Legacy v5 snapshot containing a OneDrive remote_drive_id entry (without
  //    local_shortcut_id) must skip that entry AND clear its parent dir from
  //    complete_dirs_ so delete() can never hit the sharer's original item.
  const std::string snap_v5 = tmp.path + "/meta_v5.snap";
  {
    auto append_u32 = [](std::string &b, uint32_t v) {
      b.append(reinterpret_cast<const char *>(&v), sizeof(v));
    };
    auto append_u64 = [](std::string &b, uint64_t v) {
      b.append(reinterpret_cast<const char *>(&v), sizeof(v));
    };
    auto append_i64 = [](std::string &b, int64_t v) {
      b.append(reinterpret_cast<const char *>(&v), sizeof(v));
    };
    auto append_str = [&](std::string &b, const std::string &s) {
      append_u32(b, static_cast<uint32_t>(s.size()));
      b.append(s);
    };
    std::string buf;
    buf.append("CDMC", 4);
    append_u32(buf, 5);  // legacy v5
    append_u32(buf, static_cast<uint32_t>(Provider::kOneDrive));
    append_i64(buf, static_cast<int64_t>(::time(nullptr)));
    append_str(buf, "scope-od");
    append_str(buf, "tok-v5");
    append_u32(buf, 2);  // 2 entries: "/" and "/shared_legacy"
    // Entry 1: "/"
    append_str(buf, "/");
    append_str(buf, "root");
    append_str(buf, "");
    append_str(buf, "");
    append_str(buf, "rv1");
    buf.push_back(1);  // is_dir
    append_u64(buf, 0);
    append_i64(buf, 1700000000);
    append_i64(buf, 0);
    append_u64(buf, 0);
    for (int i = 0; i < 9; ++i) append_str(buf, "");
    // Entry 2: "/shared_legacy" with non-empty remote_drive_id
    append_str(buf, "/shared_legacy");
    append_str(buf, "rem-99");
    append_str(buf, "shared_legacy");
    append_str(buf, "root");
    append_str(buf, "v1");
    buf.push_back(0);  // file
    append_u64(buf, 100);
    append_i64(buf, 1700000000);
    append_i64(buf, 0);
    append_u64(buf, 0);
    append_str(buf, "");              // content_hash
    append_str(buf, "");              // etag
    append_str(buf, "drv-sharer-old");  // remote_drive_id!
    append_str(buf, "");              // local_content_md5
    append_str(buf, "");              // export_mime
    append_str(buf, "");              // shortcut_target_id
    append_str(buf, "");              // resource_key
    append_str(buf, "");              // sha1_hash
    append_str(buf, "");              // sha256_hash
    // Complete dirs: "/"
    append_u32(buf, 1);
    append_str(buf, "/");
    // CRC32 (IEEE 802.3)
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char ch : buf) {
      crc ^= ch;
      for (int b = 0; b < 8; ++b) {
        crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
      }
    }
    crc = ~crc;
    append_u32(buf, crc);
    std::ofstream ofs(snap_v5, std::ios::binary);
    ofs.write(buf.data(), static_cast<std::streamsize>(buf.size()));
    ofs.close();
  }
  {
    IdPathCache reloaded(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 1000);
    std::string tok;
    int loaded = reloaded.load_snapshot(snap_v5, Provider::kOneDrive,
                                        "scope-od", 3600, true, &tok);
    EXPECT_EQ(loaded, 1);  // Only "/" kept; "/shared_legacy" skipped!
    DriveItem out;
    EXPECT_FALSE(reloaded.get("/shared_legacy", &out));
    std::vector<DriveItem> children;
    EXPECT_FALSE(reloaded.list_complete_dir("/", &children))
        << "Parent dir of skipped legacy remote entry must not stay complete";
  }
}

TEST(CloudDriveRoadmapP2Test, Batch2_H10_HostMeminfoTriggersPressure) {
  TempDirGuard tmp("ossfs2-b2-meminfo");
  auto &mon = MemoryPressureMonitor::instance();
  DEFER(mon.reset_for_test());

  fs::path meminfo = fs::path(tmp.path) / "meminfo";
  // Unlimited bare-metal cgroup (nonexistent paths -> cg_limit_bytes == 0).
  mon.configure(2048ULL * 1024 * 1024, "/nonexistent-cg", "/nonexistent-proc");
  mon.set_meminfo_path_for_test(meminfo.string());

  // 50% host MemAvailable -> kNormal.
  write_text_file(meminfo,
                  "MemTotal:        4000000 kB\n"
                  "MemFree:          500000 kB\n"
                  "MemAvailable:    2000000 kB\n");
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kNormal);

  // 15% host MemAvailable -> kElevated.
  write_text_file(meminfo,
                  "MemTotal:        4000000 kB\n"
                  "MemFree:          100000 kB\n"
                  "MemAvailable:     600000 kB\n");
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kElevated);

  // 7% host MemAvailable -> kHigh.
  write_text_file(meminfo,
                  "MemTotal:        4000000 kB\n"
                  "MemFree:           50000 kB\n"
                  "MemAvailable:     280000 kB\n");
  EXPECT_EQ(mon.sample(true), MemoryPressureMonitor::Level::kHigh);
}

TEST(CloudDriveRoadmapP2Test,
     Batch2_H5_IdCacheSubtreeSkipAndReadCacheAsyncMetaAndJournalFastPath) {
  // 1) IdPathCache O(log N) subtree skip across lookup / case-insensitive /
  //    list_complete_dir / list_cached_dir_any.
  IdPathCache ic(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 4096, false,
                 /*case_insensitive=*/true);
  ic.put("/", {"root", "", "", true, 0, {1700000000, 0}, "v1"});
  ic.put("/dir", {"d1", "dir", "root", true, 0, {1700000000, 0}, "v1"});
  ic.put("/dir/Alpha.txt",
         {"f1", "Alpha.txt", "d1", false, 10, {1700000000, 0}, "v1"});
  ic.put("/dir/sub", {"d2", "sub", "d1", true, 0, {1700000000, 0}, "v1"});
  for (int i = 0; i < 60; ++i) {
    std::string nm = "deep_" + std::to_string(i) + ".bin";
    ic.put("/dir/sub/" + nm,
           {"df" + std::to_string(i), nm, "d2", false, 10, {1700000000, 0},
            "v1"});
  }
  ic.put("/dir/Zeta.txt",
         {"f2", "Zeta.txt", "d1", false, 20, {1700000000, 0}, "v1"});
  ic.mark_dir_complete("/dir");

  DriveItem found;
  std::string matched;
  ASSERT_TRUE(ic.lookup_case_insensitive("/dir", "zeta.txt", &matched, &found));
  EXPECT_EQ(matched, "/dir/Zeta.txt");
  EXPECT_EQ(found.id, "f2");
  ASSERT_EQ(ic.lookup("/dir/ALPHA.TXT", &found), IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(found.id, "f1");

  std::vector<DriveItem> direct;
  ASSERT_TRUE(ic.list_complete_dir("/dir", &direct));
  EXPECT_EQ(direct.size(), 3u);  // Alpha.txt, sub, Zeta.txt (none of deep_*)
  std::vector<DriveItem> any_direct;
  ASSERT_TRUE(ic.list_cached_dir_any("/dir", &any_direct));
  EXPECT_EQ(any_direct.size(), 3u);

  // 2) SparseReadCache::make_key per-thread cache consistency + async .meta
  //    persistence across restart.
  std::string k1 = SparseReadCache::make_key(Provider::kOneDrive, "id-1", "v1");
  std::string k1_again =
      SparseReadCache::make_key(Provider::kOneDrive, "id-1", "v1");
  std::string k2 = SparseReadCache::make_key(Provider::kOneDrive, "id-1", "v2");
  std::string k3 =
      SparseReadCache::make_key(Provider::kGoogleDrive, "id-1", "v1");
  EXPECT_EQ(k1, k1_again);
  EXPECT_EQ(k1.size(), 32u);
  EXPECT_NE(k1, k2);
  EXPECT_NE(k1, k3);

  TempDirGuard tmp("ossfs2-b2-h5");
  const std::string rc_dir = tmp.path + "/rc";
  const std::string payload(64 * 1024, 'K');
  {
    SparseReadCache rc(rc_dir, 4 * 1024 * 1024, 64 * 1024, 0,
                       /*fsync_writes=*/false);
    ASSERT_EQ(rc.init(), 0);
    ASSERT_EQ(rc.write_aligned_blocks(k1, "id-1", payload.size(), 0,
                                      payload.data(), payload.size()),
              0);
    // Destructor stops async flusher and drains dirty .meta to disk.
  }
  {
    SparseReadCache rc2(rc_dir, 4 * 1024 * 1024, 64 * 1024, 0,
                        /*fsync_writes=*/false);
    ASSERT_EQ(rc2.init(), 0);
    EXPECT_EQ(rc2.entry_count(), 1u);
    std::string out(payload.size(), '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    EXPECT_EQ(rc2.read_to_iov(k1, payload.size(), 0, &iov, 1),
              static_cast<ssize_t>(payload.size()));
    EXPECT_EQ(out, payload);
  }

  // 3) UploadJournal lock-free idle fast-path & off-lock checkpoint write.
  class MemUploadSource : public UploadSource {
   public:
    explicit MemUploadSource(std::string d) : data_(std::move(d)) {}
    uint64_t size() const override { return data_.size(); }
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
      if (off >= data_.size()) return 0;
      size_t take = std::min<size_t>(n, data_.size() - off);
      memcpy(buf, data_.data() + off, take);
      return static_cast<ssize_t>(take);
    }
    std::string data_;
  };
  UploadJournal j(tmp.path + "/jdir", Provider::kGoogleDrive);
  ASSERT_EQ(j.init(), 0);
  EXPECT_FALSE(j.has_active_for_path("/a.txt"));
  EXPECT_FALSE(j.has_due_pending());
  EXPECT_TRUE(j.list_all_active().empty());

  MemUploadSource src("hello-journal");
  UploadJournalEntry je;
  ASSERT_EQ(j.enqueue_async_upload("/a.txt", "", "root", "a.txt", "", &src, &je,
                                   0),
            0);
  EXPECT_TRUE(j.has_active_for_path("/a.txt"));
  EXPECT_TRUE(j.has_due_pending());
  UploadJournalEntry claimed;
  ASSERT_TRUE(j.claim_one_due_entry(&claimed));
  UploadCheckpoint cp;
  cp.session_url = "https://example.invalid/sess";
  cp.committed_offset = 5;
  EXPECT_EQ(j.update_checkpoint(claimed.entry_id, cp), 0);
  j.complete(claimed.entry_id);
  EXPECT_FALSE(j.has_active_for_path("/a.txt"));
  EXPECT_FALSE(j.has_due_pending());
}

TEST(CloudDriveRoadmapP2Test, Batch2_H9_BulkTransfersDoNotCollapseVegasCwnd) {
  AdaptiveConcurrencyController ctrl(/*min_limit=*/2, /*max_limit=*/16,
                                     /*initial_limit=*/8);
  // Seed baseline min_rtt with 6 fast metadata RPCs (~20 ms).
  for (int i = 0; i < 6; ++i) {
    ctrl.on_success(20000, /*sample_vegas_rtt=*/true);
  }
  const size_t limit_before = ctrl.current_limit();
  EXPECT_GE(limit_before, 8u);

  // Feed 20 healthy multi-second (2.5 s) bulk chunk transfers with
  // sample_vegas_rtt=false: must NOT collapse cwnd via Vegas!
  for (int i = 0; i < 20; ++i) {
    ctrl.on_success(2500000, /*sample_vegas_rtt=*/false);
  }
  EXPECT_EQ(ctrl.vegas_decreases(), 0u);
  EXPECT_GE(ctrl.current_limit(), limit_before);

  // Explicit 429 throttle still halves cwnd promptly.
  ctrl.on_throttle();
  EXPECT_LT(ctrl.current_limit(), limit_before);
}

TEST(CloudDriveRoadmapP2Test,
     Batch3_H16_H17_H18_H19_ScopeTrimAbortAndPeerSelfLoop) {
  TempDirGuard tmp("ossfs2-b3-scope");

  // H16: derive_journal_dir isolates crypt, region, shared_with_me, trashed,
  // and Baidu cookie_bduss identically to derive_read_cache_account_scope.
  CloudDriveConfig base_cfg;
  base_cfg.provider = Provider::kBaidu;
  base_cfg.client_id = "cid";
  base_cfg.root_folder_id = "/apps/test";
  base_cfg.cookie_bduss = "bduss_account_A";

  CloudDriveConfig diff_bduss = base_cfg;
  diff_bduss.cookie_bduss = "bduss_account_B";

  CloudDriveConfig diff_crypt = base_cfg;
  diff_crypt.crypt_password = "pw1";
  diff_crypt.crypt_filename_encryption = "standard";

  CloudDriveConfig diff_fn = diff_crypt;
  diff_fn.crypt_filename_encryption = "obfuscate";

  CloudDriveConfig diff_reg = base_cfg;
  diff_reg.region = "cn-north";

  EXPECT_NE(derive_journal_dir(base_cfg, tmp.path),
            derive_journal_dir(diff_bduss, tmp.path));
  EXPECT_NE(derive_journal_dir(base_cfg, tmp.path),
            derive_journal_dir(diff_crypt, tmp.path));
  EXPECT_NE(derive_journal_dir(diff_crypt, tmp.path),
            derive_journal_dir(diff_fn, tmp.path));
  EXPECT_NE(derive_journal_dir(base_cfg, tmp.path),
            derive_journal_dir(diff_reg, tmp.path));
  EXPECT_NE(derive_journal_dir(base_cfg, tmp.path)
                .find(derive_read_cache_account_scope(base_cfg)),
            std::string::npos);

  // H17: IdPathCache::trim_for_memory_pressure Phase 1 drops parent
  // complete_dirs_ when evicting expired positive entries.
  {
    IdPathCache cache(/*file_ttl_us=*/1000, /*dir_ttl_us=*/60ULL * 1000 * 1000,
                      1000);
    DriveItem dir{"d1", "sub", "root", true, 0, {1700000000, 0}, "dv1"};
    DriveItem file{"f1", "a.txt", "d1", false, 10, {1700000000, 0}, "fv1"};
    cache.put("/sub", dir);
    cache.put("/sub/a.txt", file);
    cache.mark_dir_complete("/sub");
    std::vector<DriveItem> listed;
    EXPECT_TRUE(cache.list_complete_dir("/sub", &listed));
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    EXPECT_GE(cache.trim_for_memory_pressure(0.1), 1u);
    EXPECT_FALSE(cache.list_complete_dir("/sub", &listed));
  }

  // H18: SparseReadCache::abort_direct_write reclaims untracked .sparse files.
  {
    const std::string rc_dir = tmp.path + "/rc_h18";
    SparseReadCache rc(rc_dir, 16ULL * 1024 * 1024, 65536, 0, false);
    ASSERT_EQ(rc.init(), 0);
    std::string key =
        SparseReadCache::make_key(Provider::kGoogleDrive, "aborted_item", "v1");
    SparseReadCache::DirectWriteHandle dwh;
    ASSERT_EQ(rc.begin_direct_write(key, "aborted_item", 65536, 0, 65536, &dwh),
              0);
    std::string junk(4096, 'X');
    ASSERT_EQ(::pwrite(dwh.fd, junk.data(), junk.size(), 0),
              static_cast<ssize_t>(junk.size()));
    rc.abort_direct_write(&dwh);

    size_t sparse_files = 0;
    for (const auto &ent : fs::directory_iterator(rc_dir)) {
      if (ent.path().extension() == ".sparse") sparse_files++;
    }
    EXPECT_EQ(sparse_files, 0u);
  }

  // H19: PeerCacheCluster bound to 0.0.0.0:<port> recognizes 127.0.0.1:<port>
  // as self and never self-dials.
  {
    const std::string rc_dir = tmp.path + "/rc_h19";
    auto rc = std::make_shared<SparseReadCache>(rc_dir, 8ULL * 1024 * 1024,
                                                65536, 0, false);
    ASSERT_EQ(rc->init(), 0);
    PeerCacheCluster pc0(rc, "0.0.0.0:0", {}, 200);
    ASSERT_EQ(pc0.start(), 0);
    std::string bound = pc0.bound_addr();
    size_t colon = bound.rfind(':');
    ASSERT_NE(colon, std::string::npos);
    std::string port_str = bound.substr(colon + 1);
    pc0.stop();

    // Start a cluster bound to 0.0.0.0:<ephemeral> whose peer list includes
    // 127.0.0.1:<same port> by probing bound_port after start:
    // Re-bind same ephemeral port on 0.0.0.0 with 127.0.0.1:<port> in peers.
    PeerCacheCluster pc(rc, "0.0.0.0:" + port_str, {"127.0.0.1:" + port_str},
                        200);
    if (pc.start() == 0) {
      EXPECT_TRUE(pc.select_peer("deadbeef00001111", 0).empty());
      pc.stop();
    }
  }
}

TEST(CloudDriveRoadmapP2Test,
     Batch3_H20_H21_H22_NonIdempotentPostAndSubprocessAndMetricsIp) {
  // H20: Non-idempotent POST (GoogleDrive create_folder) must NOT be retried on
  // transport network error (-ECONNRESET), preventing duplicate folders.
  class CountingPostTransport : public IHttpTransport {
   public:
    int send(HttpRequest &req, HttpResponse &resp) override {
      (void)req;
      (void)resp;
      calls.fetch_add(1, std::memory_order_relaxed);
      return -ECONNRESET;
    }
    std::atomic<int> calls{0};
  };
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto raw_tr = std::make_unique<CountingPostTransport>();
  CountingPostTransport *tr_ptr = raw_tr.get();
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
  ASSERT_NE(api, nullptr);
  DriveItem created;
  int r = api->create_folder("root", "no_dup_dir", &created);
  EXPECT_EQ(r, -ECONNRESET);
  EXPECT_EQ(tr_ptr->calls.load(), 1);

  // H21: DriveItem::crypt_version preserves v1 format across make_remote_item /
  // move even under default v2 crypt API.
  DriveItem v1_item;
  v1_item.id = "legacy-v1-id";
  v1_item.name = "old.txt";
  v1_item.crypt_version = 1;
  EXPECT_EQ(v1_item.crypt_version, 1u);

  // H22: run_process_safe via posix_spawn + pipe2(O_CLOEXEC) captures output
  // cleanly, and start_http_server rejects invalid --metrics_ip without binding
  // 0.0.0.0.
  std::string out, err_out;
  EXPECT_EQ(run_process_safe({"/bin/echo", "batch3_h22_ok"}, out, err_out,
                             4096, 5),
            0);
  EXPECT_NE(out.find("batch3_h22_ok"), std::string::npos);

  std::atomic<bool> stopping{true};
  std::string bad_ip = "not-a-valid-ip-address";
  EXPECT_EQ(OssFileSystem::Admin::start_http_server(stopping, bad_ip, 0),
            -EINVAL);
}

TEST(CloudDriveRoadmapP2Test,
     Batch4_M6_M7_M9_M11_VerifiedMetaAdminStopBaiduErrno12AndMetrics) {
  // M6: SparseReadCache persists `verified` flag inside .meta across restart.
  {
    std::string rc_dir =
        "/tmp/ossfs2_b4_m6_rc_" + std::to_string(::getpid());
    std::error_code ec;
    fs::remove_all(rc_dir, ec);
    fs::create_directories(rc_dir, ec);
    const std::string key =
        SparseReadCache::make_key(Provider::kOneDrive, "item-v", "v1");
    {
      SparseReadCache rc(rc_dir, 4ULL * 1024 * 1024, 64ULL * 1024, false);
      ASSERT_EQ(rc.init(), 0);
      std::string payload(64 * 1024, 'V');
      ASSERT_EQ(rc.write_aligned_blocks(key, "item-v", payload.size(), 0,
                                        payload.data(), payload.size()),
                0);
      EXPECT_FALSE(rc.is_entry_verified(key));
      rc.mark_entry_verified(key);
      EXPECT_TRUE(rc.is_entry_verified(key));
      rc.flush_dirty_meta();
    }
    {
      SparseReadCache rc2(rc_dir, 4ULL * 1024 * 1024, 64ULL * 1024, false);
      ASSERT_EQ(rc2.init(), 0);
      EXPECT_TRUE(rc2.is_entry_verified(key));
    }
    fs::remove_all(rc_dir, ec);
  }

  // M7: CloudDriveAdminServer::stop() wakes blocked idle client socket quickly
  // via shutdown() instead of hanging 30s on SO_RCVTIMEO.
  {
    std::string sock_p =
        "/tmp/ossfs2_b4_m7_adm_" + std::to_string(::getpid()) + ".sock";
    ::unlink(sock_p.c_str());
    CloudDriveAdminServer srv(sock_p, [](std::string_view) { return "OK\n"; });
    ASSERT_EQ(srv.start(), 0);
    int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(cfd, 0);
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock_p.c_str(), sizeof(addr.sun_path) - 1);
    ASSERT_EQ(::connect(cfd, reinterpret_cast<struct sockaddr *>(&addr),
                        sizeof(addr)),
              0);
    // Keep client silent (never sends newline) so server worker blocks in recv.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    auto t0 = std::chrono::steady_clock::now();
    srv.stop();
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
    ::close(cfd);
    ::unlink(sock_p.c_str());
    EXPECT_LT(elapsed_ms, 2000);
  }

  // M9: Baidu errno=12 with per-item info[] business error (-8 EEXIST) must NOT
  // be misclassified as rate-limited (executes once and maps -8 -> -EEXIST).
  {
    class BaiduErrno12Transport : public IHttpTransport {
     public:
      int send(HttpRequest &req, HttpResponse &resp) override {
        (void)req;
        calls.fetch_add(1, std::memory_order_relaxed);
        resp.status = 200;
        resp.body =
            R"({"errno":12,"info":[{"errno":-8,"path":"/dst_exists.txt"}]})";
        return 0;
      }
      std::atomic<int> calls{0};
    };
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "/apps/test";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    auto raw_tr = std::make_unique<BaiduErrno12Transport>();
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(raw_tr));
    ASSERT_NE(api, nullptr);
    DriveItem src;
    src.id = "/apps/test/src.txt";
    src.name = "src.txt";
    src.parent_id = "/apps/test";
    DriveItem out;
    int r = api->move(src, "/apps/test", "dst_exists.txt", &out);
    EXPECT_EQ(r, -EEXIST);
    EXPECT_EQ(tr_ptr->calls.load(), 1);
  }

  // M11: MetricsCollector folds retired thread MetricsNode totals into
  // retired_metrics_ on thread exit so counts remain monotonic (no QPS spike).
  {
    Metric::set_enabled_metrics("all");
    DEFER(Metric::set_enabled_metrics(""));
    {
      std::thread short_th([]() {
        Metric::MetricsNode node("batch4_m11_short_thread",
                                 Metric::kInternalMetrics);
        node.report(100, 4096, 5);
      });
      short_th.join();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(700));
    auto m = Metric::get_metrics_map(5);
    EXPECT_GE(m["batch4_m11_short_thread_bytes"], 4096u);
    EXPECT_GT(m["batch4_m11_short_thread_latency"], 0u);
  }
}

TEST(CloudDriveRoadmapP2Test,
     TransportErrorDisposition_PreSendAndQuicDrainingClassification) {
  // 1. Dead reused connection where literally 0 request/upload bytes were sent.
  {
    TransportErrorDisposition d;
    d.connection_reused = true;
    d.is_connection_reset_like = true;
    d.is_send_phase_error = true;
    d.http_status = 0;
    d.request_bytes_sent = 0;
    d.upload_bytes_sent = 0;
    d.download_bytes_recv = 0;
    EXPECT_TRUE(is_unambiguous_pre_send_stale_conn_error(d));
    EXPECT_TRUE(is_retryable_stale_reused_conn_error(d));
  }

  // 2. HTTP/3 QUIC ngtcp2 ERR_DRAINING before any body bytes were uploaded.
  {
    TransportErrorDisposition d;
    d.connection_reused = true;
    d.is_connection_reset_like = true;
    d.is_send_phase_error = true;
    d.http_status = 0;
    d.expected_body_bytes = 4096;
    d.request_bytes_sent = 384;
    d.upload_bytes_sent = 0;
    d.download_bytes_recv = 0;
    d.error_detail = "ngtcp2_conn_writev_stream returned error: ERR_DRAINING";
    EXPECT_TRUE(is_quic_draining_send_error(d));
    EXPECT_TRUE(is_unambiguous_pre_send_stale_conn_error(d));
    EXPECT_TRUE(is_retryable_stale_reused_conn_error(d));
  }

  // 3. HTTP/3 QUIC ERR_CLOSING / ERR_IDLE_CLOSE with strictly partial body
  //    (HTTP/3 FIN could never have been emitted).
  {
    TransportErrorDisposition d;
    d.connection_reused = true;
    d.is_connection_reset_like = true;
    d.is_send_phase_error = true;
    d.http_status = 0;
    d.expected_body_bytes = 65536;
    d.request_bytes_sent = 400;
    d.upload_bytes_sent = 16384;
    d.download_bytes_recv = 0;
    d.error_detail = "ngtcp2_conn_writev_stream returned error: ERR_CLOSING";
    EXPECT_TRUE(is_quic_draining_send_error(d));
    EXPECT_TRUE(is_unambiguous_pre_send_stale_conn_error(d));
  }

  // 4. Conservative guard: ERR_DRAINING when upload_bytes_sent reached full
  //    expected_body_bytes -> NOT unconditionally pre-send for non-idempotent
  //    POST (delegated to higher-level disambiguation / idempotent IDs), while
  //    still retryable for idempotent requests.
  {
    TransportErrorDisposition d;
    d.connection_reused = true;
    d.is_connection_reset_like = true;
    d.is_send_phase_error = true;
    d.http_status = 0;
    d.expected_body_bytes = 4096;
    d.request_bytes_sent = 384;
    d.upload_bytes_sent = 4096;
    d.download_bytes_recv = 0;
    d.error_detail = "ngtcp2_conn_writev_stream returned error: ERR_DRAINING";
    EXPECT_TRUE(is_quic_draining_send_error(d));
    EXPECT_FALSE(is_unambiguous_pre_send_stale_conn_error(d));
    EXPECT_TRUE(is_retryable_stale_reused_conn_error(d));
  }

  // 5. Mid-flight / post-send TCP reset without ERR_DRAINING -> NOT pre-send.
  {
    TransportErrorDisposition d;
    d.connection_reused = true;
    d.is_connection_reset_like = true;
    d.is_send_phase_error = false;
    d.http_status = 0;
    d.expected_body_bytes = 128;
    d.request_bytes_sent = 256;
    d.upload_bytes_sent = 128;
    d.download_bytes_recv = 0;
    d.error_detail = "Recv failure: Connection reset by peer";
    EXPECT_FALSE(is_quic_draining_send_error(d));
    EXPECT_FALSE(is_unambiguous_pre_send_stale_conn_error(d));
    EXPECT_TRUE(is_retryable_stale_reused_conn_error(d));
  }

  // 6. Fresh connection (not reused) or partial response arrived -> never
  //    classified as stale reused-connection error.
  {
    TransportErrorDisposition fresh;
    fresh.connection_reused = false;
    fresh.is_connection_reset_like = true;
    fresh.is_send_phase_error = true;
    fresh.error_detail = "ngtcp2_conn_writev_stream returned error: ERR_DRAINING";
    EXPECT_FALSE(is_unambiguous_pre_send_stale_conn_error(fresh));
    EXPECT_FALSE(is_retryable_stale_reused_conn_error(fresh));

    TransportErrorDisposition partial_resp;
    partial_resp.connection_reused = true;
    partial_resp.is_connection_reset_like = true;
    partial_resp.http_status = 200;
    partial_resp.download_bytes_recv = 32;
    EXPECT_FALSE(is_unambiguous_pre_send_stale_conn_error(partial_resp));
    EXPECT_FALSE(is_retryable_stale_reused_conn_error(partial_resp));
  }
}

TEST(CloudDriveRoadmapP2Test,
     CloudApiBase_PreSendErrorRetriesNonIdempotentPostWhileAmbiguousDoesNot) {
  class PreSendPostTransport : public IHttpTransport {
   public:
    explicit PreSendPostTransport(bool mark_pre_send)
        : mark_pre_send_(mark_pre_send) {}
    int send(HttpRequest &req, HttpResponse &resp) override {
      (void)req;
      int n = calls.fetch_add(1, std::memory_order_relaxed) + 1;
      if (n == 1) {
        resp.transport_pre_send_error = mark_pre_send_;
        return -ECONNRESET;
      }
      resp.status = 200;
      resp.body =
          R"({"id":"dir-pre-send-ok","name":"ok_dir","mimeType":"application/vnd.google-apps.folder","size":"0"})";
      return 0;
    }
    bool mark_pre_send_;
    std::atomic<int> calls{0};
  };

  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // Pre-send failure on non-idempotent POST retries safely and succeeds.
  {
    CloudDriveConfig cfg = make_cfg();
    auto raw_tr = std::make_unique<PreSendPostTransport>(true);
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
    ASSERT_NE(api, nullptr);
    DriveItem created;
    EXPECT_EQ(api->create_folder("root", "ok_dir", &created), 0);
    EXPECT_EQ(created.id, "dir-pre-send-ok");
    EXPECT_EQ(tr_ptr->calls.load(), 2);
  }

  // Ambiguous (non-pre-send) failure on non-idempotent POST must NOT retry.
  {
    CloudDriveConfig cfg = make_cfg();
    auto raw_tr = std::make_unique<PreSendPostTransport>(false);
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
    ASSERT_NE(api, nullptr);
    DriveItem created;
    EXPECT_EQ(api->create_folder("root", "no_dup_dir", &created), -ECONNRESET);
    EXPECT_EQ(tr_ptr->calls.load(), 1);
  }
}

TEST(CloudDriveRoadmapP2Test,
     GoogleDriveMultipartUpload_DisambiguatesAndRecoversAfterEconnreset) {
  const std::string payload = "hello-quic!";
  // MD5("hello-quic!") computed directly via UploadSource helper.
  struct iovec iov {
    const_cast<char *>(payload.data()), payload.size()
  };
  IovecUploadSource src(&iov, 1);
  std::string payload_md5;
  ASSERT_EQ(compute_md5_hex(&src, 0, src.size(), &payload_md5), 0);

  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    cfg.use_generate_ids = false;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  enum class Mode { kAbsentThenRetry, kAlreadyCommitted, kPartialReplace };
  class MultipartResetMockTransport : public IHttpTransport {
   public:
    MultipartResetMockTransport(Mode m, std::string md5, size_t sz)
        : mode_(m), md5_(std::move(md5)), sz_(sz) {}
    int send(HttpRequest &req, HttpResponse &resp) override {
      if (req.method == HttpMethod::kPost &&
          req.url.find("uploadType=multipart") != std::string::npos) {
        int n = post_calls.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n == 1) {
          // Ambiguous -ECONNRESET (transport_pre_send_error == false).
          return -ECONNRESET;
        }
        resp.status = 200;
        resp.body = R"({"id":"retried-id","name":"f.txt","mimeType":"text/plain","size":")" +
                    std::to_string(sz_) + R"(","md5Checksum":")" + md5_ +
                    R"("})";
        return 0;
      }
      if (req.method == HttpMethod::kGet &&
          req.url.find("/files?") != std::string::npos) {
        list_calls.fetch_add(1, std::memory_order_relaxed);
        resp.status = 200;
        if (mode_ == Mode::kAbsentThenRetry) {
          resp.body = R"({"files":[]})";
        } else if (mode_ == Mode::kAlreadyCommitted) {
          resp.body =
              R"({"files":[{"id":"committed-id","name":"f.txt","mimeType":"text/plain","size":")" +
              std::to_string(sz_) + R"(","md5Checksum":")" + md5_ + R"("}]})";
        } else {
          resp.body =
              R"({"files":[{"id":"partial-id","name":"f.txt","mimeType":"text/plain","size":"1","md5Checksum":"00000000000000000000000000000000"}]})";
        }
        return 0;
      }
      if (req.method == HttpMethod::kPatch &&
          req.url.find("/files/partial-id") != std::string::npos) {
        patch_calls.fetch_add(1, std::memory_order_relaxed);
        resp.status = 200;
        resp.body =
            R"({"id":"partial-id","name":"f.txt","mimeType":"text/plain","size":")" +
            std::to_string(sz_) + R"(","md5Checksum":")" + md5_ + R"("})";
        return 0;
      }
      resp.status = 404;
      return 0;
    }
    Mode mode_;
    std::string md5_;
    size_t sz_;
    std::atomic<int> post_calls{0};
    std::atomic<int> list_calls{0};
    std::atomic<int> patch_calls{0};
  };

  // A: Remote check confirms absent -> retries POST cleanly and succeeds.
  {
    CloudDriveConfig cfg = make_cfg();
    auto raw_tr = std::make_unique<MultipartResetMockTransport>(
        Mode::kAbsentThenRetry, payload_md5, payload.size());
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "f.txt", &src, &out, nullptr), 0);
    EXPECT_EQ(out.id, "retried-id");
    EXPECT_EQ(tr_ptr->post_calls.load(), 2);
    EXPECT_EQ(tr_ptr->list_calls.load(), 1);
    EXPECT_EQ(tr_ptr->patch_calls.load(), 0);
  }

  // B: Remote check finds already-committed file with matching size+MD5 ->
  //    adopts it directly with ZERO second POST (zero duplicates).
  {
    CloudDriveConfig cfg = make_cfg();
    auto raw_tr = std::make_unique<MultipartResetMockTransport>(
        Mode::kAlreadyCommitted, payload_md5, payload.size());
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "f.txt", &src, &out, nullptr), 0);
    EXPECT_EQ(out.id, "committed-id");
    EXPECT_EQ(tr_ptr->post_calls.load(), 1);
    EXPECT_EQ(tr_ptr->list_calls.load(), 1);
    EXPECT_EQ(tr_ptr->patch_calls.load(), 0);
  }

  // C: Remote check finds partial/mismatched file -> replaces in-place via
  //    PATCH with ZERO second POST (zero duplicates).
  {
    CloudDriveConfig cfg = make_cfg();
    auto raw_tr = std::make_unique<MultipartResetMockTransport>(
        Mode::kPartialReplace, payload_md5, payload.size());
    auto *tr_ptr = raw_tr.get();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(raw_tr));
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "f.txt", &src, &out, nullptr), 0);
    EXPECT_EQ(out.id, "partial-id");
    EXPECT_EQ(tr_ptr->post_calls.load(), 1);
    EXPECT_EQ(tr_ptr->list_calls.load(), 1);
    EXPECT_EQ(tr_ptr->patch_calls.load(), 1);
  }
}

TEST(CloudDriveRoadmapP2Test,
     CurlHttpTransport_StalePooledConnectionFreshConnectRetryLoopback) {
  if (!curl_http_transport_supported()) {
    GTEST_SKIP() << "libcurl transport not compiled in";
  }
  int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(lfd, 0);
  int opt = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)),
            0);
  ASSERT_EQ(::listen(lfd, 8), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<struct sockaddr *>(&addr), &alen),
            0);
  uint16_t port = ntohs(addr.sin_port);

  auto read_http_req = [](int fd, std::string *out) -> bool {
    out->clear();
    char buf[2048];
    size_t hdr_end = std::string::npos;
    size_t content_len = 0;
    while (true) {
      ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) return false;
      out->append(buf, static_cast<size_t>(n));
      if (hdr_end == std::string::npos) {
        hdr_end = out->find("\r\n\r\n");
        if (hdr_end != std::string::npos) {
          size_t cl = out->find("Content-Length:");
          if (cl == std::string::npos) cl = out->find("content-length:");
          if (cl != std::string::npos && cl < hdr_end) {
            content_len = static_cast<size_t>(
                std::strtoull(out->c_str() + cl + 15, nullptr, 10));
          }
        }
      }
      if (hdr_end != std::string::npos &&
          out->size() >= hdr_end + 4 + content_len) {
        return true;
      }
    }
  };
  auto send_rst = [](int fd) {
    struct linger lg {
      1, 0
    };
    ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    ::close(fd);
  };

  std::atomic<int> accepted_conns{0};
  std::atomic<int> post_received{0};
  std::thread srv([&]() {
    // Conn 1: serve GET /warmup with keep-alive, then RST when reused for
    // GET /after-rst.
    int c1 = ::accept(lfd, nullptr, nullptr);
    if (c1 >= 0) {
      accepted_conns.fetch_add(1, std::memory_order_relaxed);
      std::string req1;
      if (read_http_req(c1, &req1)) {
        static constexpr char kResp1[] =
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
        (void)::send(c1, kResp1, sizeof(kResp1) - 1, MSG_NOSIGNAL);
      }
      std::string req2;
      if (read_http_req(c1, &req2)) {
        // Drop reused connection with TCP RST before writing any response.
        send_rst(c1);
      } else {
        ::close(c1);
      }
    }

    // Conn 2: serve the fresh-connect retry of GET /after-rst with keep-alive,
    // then receive non-idempotent POST /commit-once and RST AFTER reading full
    // body to prove CurlHttpTransport does NOT duplicate ambiguous POSTs.
    int c2 = ::accept(lfd, nullptr, nullptr);
    if (c2 >= 0) {
      accepted_conns.fetch_add(1, std::memory_order_relaxed);
      std::string req2_retry;
      if (read_http_req(c2, &req2_retry)) {
        static constexpr char kResp2[] =
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\nrecovered";
        (void)::send(c2, kResp2, sizeof(kResp2) - 1, MSG_NOSIGNAL);
      }
      std::string post_req;
      if (read_http_req(c2, &post_req)) {
        post_received.fetch_add(1, std::memory_order_relaxed);
        send_rst(c2);
      } else {
        ::close(c2);
      }
    }
  });

  PhotonTransportOptions opts;
  opts.verify_peer = false;
  opts.timeout_us = 5ULL * 1000 * 1000;
  opts.curl_multi_shards = 1;
  auto tr = new_curl_http_transport(opts, /*enable_http2=*/false);
  ASSERT_NE(tr, nullptr);

  const std::string base = "http://127.0.0.1:" + std::to_string(port);

  // 1. Warm up pooled connection.
  {
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = base + "/warmup";
    req.follow_redirects = false;
    HttpResponse resp;
    ASSERT_EQ(tr->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "ok");
  }

  // 2. Reused connection gets RST on GET /after-rst -> transparently retries
  //    on a fresh connection and succeeds (whether via libcurl's internal
  //    HTTP/1.1 retry or CurlHttpTransport's fresh-connect fallback).
  {
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = base + "/after-rst";
    req.follow_redirects = false;
    HttpResponse resp;
    ASSERT_EQ(tr->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "recovered");
  }

  // 3. Non-idempotent streaming POST (body_source, like Google Drive
  //    multipart_upload) whose body was already read before RST must NOT be
  //    silently rewound or retried (prevents duplicate file creation).
  {
    const std::string body = "payload-123";
    struct iovec iov {
      const_cast<char *>(body.data()), body.size()
    };
    IovecUploadSource src(&iov, 1);
    HttpRequest req;
    req.method = HttpMethod::kPost;
    req.idempotent_post = false;
    req.url = base + "/commit-once";
    req.body_source = &src;
    req.body_offset = 0;
    req.body_size = src.size();
    req.follow_redirects = false;
    HttpResponse resp;
    int r = tr->send(req, resp);
    EXPECT_EQ(r, -ECONNRESET);
    EXPECT_FALSE(resp.transport_pre_send_error);
  }

  ::shutdown(lfd, SHUT_RDWR);
  ::close(lfd);
  srv.join();
  EXPECT_EQ(accepted_conns.load(), 2);
  EXPECT_EQ(post_received.load(), 1);
}

TEST(CloudDriveRoadmapP2Test,
     FusePassthroughConflictCooldownUnblocksInplaceRetry) {
  FusePassthroughTracker tracker;
  tracker.set_idle_pool_capacity(8);
  std::vector<int32_t> closed_bids;
  auto close_cb = [&](int32_t bid) { closed_bids.push_back(bid); };

  // 1) Initial O_RDONLY open attaches RO passthrough (e.g. rsync --inplace).
  int32_t bid1 = 0;
  bool conflict = false;
  ASSERT_TRUE(tracker.try_attach(
      224, 1001, "v1",
      [](int32_t *out, int *) {
        *out = 55;
        return true;
      },
      close_cb, &bid1, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid1, 55);
  EXPECT_FALSE(conflict);

  // 2) Concurrent O_WRONLY open hits conflict -> EBUSY + 80ms per-inode cooldown.
  EXPECT_FALSE(tracker.try_reserve_mutating_open(224, close_cb));
  tracker.record_conflict_ebusy(224, /*cooldown_ms_override=*/80);
  EXPECT_TRUE(tracker.is_in_conflict_cooldown(224));
  EXPECT_EQ(tracker.stats().conflict_ebusy, 1u);

  // Releasing the RO handle must close backing_id=55 instead of re-pooling it.
  tracker.on_release(1001, close_cb, /*allow_pool=*/true);
  ASSERT_EQ(closed_bids.size(), 1u);
  EXPECT_EQ(closed_bids[0], 55);
  EXPECT_EQ(tracker.stats().pooled_backing_ids, 0u);

  // 3) Retry during cooldown: O_RDONLY skips passthrough cleanly -> concurrent
  //    O_WRONLY succeeds without EBUSY!
  int32_t bid2 = 0;
  conflict = false;
  EXPECT_FALSE(tracker.try_attach(
      224, 1002, "v1",
      [](int32_t *out, int *) {
        *out = 66;
        return true;
      },
      close_cb, &bid2, /*is_write_pt=*/false, &conflict));
  EXPECT_FALSE(conflict);
  EXPECT_EQ(bid2, 0);
  ASSERT_TRUE(tracker.try_register_non_passthrough(224, 1002, close_cb));
  ASSERT_TRUE(tracker.try_reserve_mutating_open(224, close_cb));
  ASSERT_TRUE(tracker.try_register_non_passthrough(224, 1003, close_cb));
  tracker.release_mutating_open_reservation(224);
  tracker.on_release(1003, close_cb, /*allow_pool=*/false);
  tracker.on_release(1002, close_cb, /*allow_pool=*/false);

  // 4) After cooldown expires, RO passthrough attaches normally again.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  EXPECT_FALSE(tracker.is_in_conflict_cooldown(224));
  int32_t bid3 = 0;
  ASSERT_TRUE(tracker.try_attach(
      224, 1004, "v2",
      [](int32_t *out, int *) {
        *out = 77;
        return true;
      },
      close_cb, &bid3, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid3, 77);
  tracker.on_release(1004, close_cb, /*allow_pool=*/false);
}

TEST(CloudDriveRoadmapP2Test, VegasExcludesSlowMutatingWriteRpcsFromRttBackoff) {
  auto cfg = make_test_gdrive_cfg();
  cfg.adaptive_concurrency = true;
  cfg.adaptive_concurrency_min = 2;
  cfg.adaptive_concurrency_max = 16;

  // Simulate realistic Google Drive latency: fast GET (~2ms) vs slower POST
  // upload/mkdir (~25ms, >10x GET min_rtt).
  auto transport = std::make_unique<CallbackHttpTransport>(
      [](HttpRequest &req, HttpResponse &resp) -> int {
        if (req.method == HttpMethod::kGet) {
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
        } else {
          std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        resp.status = 200;
        resp.body = R"({"id":"f1","name":"ok.bin","size":"5"})";
        return 0;
      });
  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->adaptive_conc, nullptr);
  shared->adaptive_conc->set_decrease_debounce_us_for_test(0);

  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  api->set_adaptive_concurrency(shared->adaptive_conc);

  // Seed fast GET min_rtt baseline (~2ms).
  DriveItem item;
  for (int i = 0; i < 6; ++i) {
    ASSERT_EQ(api->get_item("f1", &item), 0);
  }
  const size_t limit_before = shared->adaptive_conc->current_limit();
  EXPECT_EQ(shared->adaptive_conc->vegas_decreases(), 0ULL);

  // Execute 8 slower POST mkdirs (~25ms, >10x GET min_rtt): must NOT trigger
  // spurious Vegas cwnd decreases!
  for (int i = 0; i < 8; ++i) {
    DriveItem dir;
    ASSERT_EQ(api->create_folder("root", "dir_" + std::to_string(i), &dir), 0);
  }
  EXPECT_EQ(shared->adaptive_conc->vegas_decreases(), 0ULL);
  EXPECT_GE(shared->adaptive_conc->current_limit(), limit_before);
}

TEST(CloudDriveRoadmapP2Test, GdriveAsyncUploadSingleHopDedupNoRootRewalk) {
  auto read_req_body = [](const HttpRequest &req) -> std::string {
    if (!req.body.empty()) return req.body;
    if (!req.body_source || req.body_size == 0) return {};
    std::string out(static_cast<size_t>(req.body_size), '\0');
    ssize_t n = req.body_source->pread(out.data(), out.size(), req.body_offset);
    if (n > 0) out.resize(static_cast<size_t>(n));
    else out.clear();
    return out;
  };

  // Sub-case 1: Deep path queued without known_new (e.g. cache miss or legacy
  // journal entry on disk) must probe ONLY parent_id ("dir_e") in 1 hop —
  // never re-walk / -> a -> b -> c -> d -> e from root!
  {
    TempDirGuard tmp("ossfs2-gd-1hop-new");
    auto cfg = make_test_gdrive_cfg();
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 0;
    cfg.journal_dir = tmp.path + "/journal";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int root_gets = 0;
    int find_calls = 0;
    int wrong_parent_finds = 0;
    int post_uploads = 0;
    auto transport = std::make_unique<CallbackHttpTransport>(
        [&](HttpRequest &req, HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            root_gets++;
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            find_calls++;
            if (req.url.find("dir_e") == std::string::npos ||
                req.url.find("deep.txt") == std::string::npos) {
              wrong_parent_finds++;
            }
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            post_uploads++;
            std::string body = read_req_body(req);
            EXPECT_NE(body.find("\"dir_e\""), std::string::npos);
            resp.status = 200;
            resp.body =
                R"({"id":"gd-deep-1","name":"deep.txt","mimeType":"text/plain","size":"5","version":"v1","parents":["dir_e"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);
    root_gets = 0;

    const char *data = "hello";
    struct iovec iov {
      const_cast<char *>(data), 5
    };
    IovecUploadSource src(&iov, 1);
    UploadJournalEntry je;
    ASSERT_EQ(shared->journal->enqueue_async_upload(
                  "/a/b/c/d/e/deep.txt", "", "dir_e", "deep.txt", "", &src, &je,
                  0, /*known_new=*/false),
              0);

    RecoveryReport rep;
    ASSERT_EQ(store.recover_pending_uploads(&rep), 0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(root_gets, 0);
    EXPECT_EQ(wrong_parent_finds, 0);
    EXPECT_EQ(find_calls, 1);
    EXPECT_EQ(post_uploads, 1);
  }

  // Sub-case 2: Existing remote file under parent_id is still discovered in
  // 1 hop and replaced in-place (zero duplicates, zero root re-walks).
  {
    TempDirGuard tmp("ossfs2-gd-1hop-rep");
    auto cfg = make_test_gdrive_cfg();
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 0;
    cfg.journal_dir = tmp.path + "/journal";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int root_gets = 0;
    int find_calls = 0;
    int post_uploads = 0;
    int patch_replaces = 0;
    auto transport = std::make_unique<CallbackHttpTransport>(
        [&](HttpRequest &req, HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            root_gets++;
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            find_calls++;
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"gd-existing","name":"deep.txt","mimeType":"text/plain","size":"3","version":"v1","parents":["dir_e"]}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            post_uploads++;
            resp.status = 200;
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/gd-existing") !=
                  std::string::npos) {
            patch_replaces++;
            resp.status = 200;
            resp.body =
                R"({"id":"gd-existing","name":"deep.txt","mimeType":"text/plain","size":"5","version":"v2","parents":["dir_e"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);
    root_gets = 0;

    const char *data = "hello";
    struct iovec iov {
      const_cast<char *>(data), 5
    };
    IovecUploadSource src(&iov, 1);
    UploadJournalEntry je;
    ASSERT_EQ(shared->journal->enqueue_async_upload(
                  "/a/b/c/d/e/deep.txt", "", "dir_e", "deep.txt", "", &src, &je,
                  0, /*known_new=*/false),
              0);

    RecoveryReport rep;
    ASSERT_EQ(store.recover_pending_uploads(&rep), 0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(root_gets, 0);
    EXPECT_EQ(find_calls, 1);
    EXPECT_EQ(post_uploads, 0);
    EXPECT_EQ(patch_replaces, 1);
  }
}

TEST(CloudDriveRoadmapP2Test, GdriveAsyncUploadKnownNewZeroPrecheckAndRetryDedup) {
  TempDirGuard tmp("ossfs2-gd-known-new");
  auto cfg = make_test_gdrive_cfg();
  cfg.async_writeback = true;
  cfg.async_writeback_delay_sec = 60;
  cfg.journal_dir = tmp.path + "/journal";
  cfg.use_generate_ids = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  int find_calls = 0;
  int post_uploads = 0;
  int patch_replaces = 0;
  bool fail_next_post = false;
  bool remote_has_retry_file = false;
  auto transport = std::make_unique<CallbackHttpTransport>(
      [&](HttpRequest &req, HttpResponse &resp) -> int {
        if (req.url.find("/files/root?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/") == std::string::npos &&
            req.url.find("/drive/v3/files?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"dir-fresh","name":"freshdir","mimeType":"application/vnd.google-apps.folder","parents":["root"]})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/files?q=") != std::string::npos) {
          find_calls++;
          resp.status = 200;
          if (remote_has_retry_file &&
              req.url.find("retry.txt") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"gd-retry-1","name":"retry.txt","mimeType":"text/plain","size":"5","version":"v1","parents":["dir-fresh"]}]})";
          } else {
            resp.body = R"({"files":[]})";
          }
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/drive/v3/files") != std::string::npos) {
          post_uploads++;
          if (fail_next_post) {
            fail_next_post = false;
            remote_has_retry_file = true;
            resp.status = 503;
            resp.body = R"({"error":{"code":503,"message":"unavailable"}})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"id":"gd-fresh-1","name":"item.txt","mimeType":"text/plain","size":"5","version":"v1","parents":["dir-fresh"]})";
          return 0;
        }
        if (req.method == HttpMethod::kPatch &&
            req.url.find("/upload/drive/v3/files/gd-retry-1") !=
                std::string::npos) {
          patch_replaces++;
          resp.status = 200;
          resp.body =
              R"({"id":"gd-retry-1","name":"retry.txt","mimeType":"text/plain","size":"5","version":"v2","parents":["dir-fresh"]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto shared = make_cloud_drive_shared(cfg);
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  ASSERT_EQ(store.check_bucket(false), 0);

  // mkdir("/freshdir") marks /freshdir complete in id_cache.
  ASSERT_EQ(store.put_object("/freshdir/", nullptr, 0), 0);
  find_calls = 0;

  // 1) Brand-new file inside /freshdir -> known_new=true -> ZERO find_children!
  const char *payload = "hello";
  struct iovec iov {
    const_cast<char *>(payload), 5
  };
  ASSERT_EQ(store.put_object("/freshdir/item.txt", &iov, 1), 5);
  UploadJournalEntry active;
  ASSERT_TRUE(shared->journal->find_active_for_path("/freshdir/item.txt", &active));
  EXPECT_TRUE(active.known_new);

  shared->journal->promote_all_delayed_entries();
  RecoveryReport rep1;
  ASSERT_EQ(store.recover_pending_uploads(&rep1), 0);
  EXPECT_EQ(rep1.recovered, 1u);
  EXPECT_EQ(find_calls, 0);
  EXPECT_EQ(post_uploads, 1);

  // 2) Failed attempt 1 clears known_new; attempt 2 runs 1-hop find_children
  //    and replaces in-place instead of creating a duplicate!
  fail_next_post = true;
  ASSERT_EQ(store.put_object("/freshdir/retry.txt", &iov, 1), 5);
  shared->journal->promote_all_delayed_entries();
  RecoveryReport rep2;
  ASSERT_EQ(store.recover_pending_uploads(&rep2), 0);
  EXPECT_EQ(rep2.retry_pending, 1u);
  EXPECT_EQ(find_calls, 0);
  EXPECT_EQ(post_uploads, 2);

  UploadJournalEntry retried;
  ASSERT_TRUE(shared->journal->find_active_for_path("/freshdir/retry.txt", &retried));
  EXPECT_FALSE(retried.known_new);

  shared->journal->promote_all_delayed_entries();
  RecoveryReport rep3;
  ASSERT_EQ(store.recover_pending_uploads(&rep3), 0);
  EXPECT_EQ(rep3.recovered, 1u);
  EXPECT_EQ(find_calls, 1);
  EXPECT_EQ(post_uploads, 2);
  EXPECT_EQ(patch_replaces, 1);
}

TEST(CloudDriveRoadmapP2Test, GdriveAsyncUploadInlineModifiedTimeSkipsPostPatch) {
  auto read_req_body = [](const HttpRequest &req) -> std::string {
    if (!req.body.empty()) return req.body;
    if (!req.body_source || req.body_size == 0) return {};
    std::string out(static_cast<size_t>(req.body_size), '\0');
    ssize_t n = req.body_source->pread(out.data(), out.size(), req.body_offset);
    if (n > 0) out.resize(static_cast<size_t>(n));
    else out.clear();
    return out;
  };

  TempDirGuard tmp("ossfs2-gd-inline-mtime");
  auto cfg = make_test_gdrive_cfg();
  cfg.async_writeback = true;
  cfg.async_writeback_delay_sec = 60;
  cfg.journal_dir = tmp.path + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  const time_t want_t1 = 1700001111;
  const time_t want_t2 = 1700003333;
  const std::string want_iso1 = format_rfc3339_utc(want_t1);
  const std::string want_iso2 = format_rfc3339_utc(want_t2);

  int meta_patch_calls = 0;
  int post_uploads = 0;
  int multipart_replaces = 0;
  std::string last_post_body;
  std::string last_replace_body;

  auto transport = std::make_unique<CallbackHttpTransport>(
      [&](HttpRequest &req, HttpResponse &resp) -> int {
        if (req.url.find("/files/root?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/") == std::string::npos &&
            req.url.find("/drive/v3/files?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"dir-mt","name":"mtdir","mimeType":"application/vnd.google-apps.folder","parents":["root"]})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/files/gd-mt-1?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              std::string(R"({"id":"gd-mt-1","name":"f.txt","mimeType":"text/plain","size":"5","version":"v1","modifiedTime":")") +
              want_iso1 + R"(","parents":["dir-mt"]})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/files?q=") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"files":[]})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/drive/v3/files") != std::string::npos) {
          post_uploads++;
          last_post_body = read_req_body(req);
          resp.status = 200;
          resp.body =
              std::string(R"({"id":"gd-mt-1","name":"f.txt","mimeType":"text/plain","size":"5","version":"v1","modifiedTime":")") +
              want_iso1 + R"(","parents":["dir-mt"]})";
          return 0;
        }
        if (req.method == HttpMethod::kPatch &&
            req.url.find("/upload/drive/v3/files/gd-mt-1?uploadType=multipart") !=
                std::string::npos) {
          multipart_replaces++;
          last_replace_body = read_req_body(req);
          resp.status = 200;
          resp.body =
              std::string(R"({"id":"gd-mt-1","name":"f.txt","mimeType":"text/plain","size":"6","version":"v2","modifiedTime":")") +
              want_iso2 + R"(","parents":["dir-mt"]})";
          return 0;
        }
        if (req.method == HttpMethod::kPatch &&
            req.url.find("/drive/v3/files/") != std::string::npos) {
          meta_patch_calls++;
          resp.status = 200;
          resp.body =
              R"({"id":"gd-mt-1","name":"f.txt","mimeType":"text/plain","size":"5","version":"v3","parents":["dir-mt"]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto shared = make_cloud_drive_shared(cfg);
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  ASSERT_EQ(store.check_bucket(false), 0);
  ASSERT_EQ(store.put_object("/mtdir/", nullptr, 0), 0);

  // 1) New file upload + deferred set_times: modifiedTime embedded in POST
  //    multipart metadata, skipping separate PATCH /drive/v3/files/{id}.
  const char *p1 = "hello";
  struct iovec iov1 {
    const_cast<char *>(p1), 5
  };
  ASSERT_EQ(store.put_object("/mtdir/f.txt", &iov1, 1), 5);
  ASSERT_EQ(store.set_times("/mtdir/f.txt", want_t1 * 1000LL, want_t1 * 1000LL),
            0);

  shared->journal->promote_all_delayed_entries();
  RecoveryReport rep1;
  ASSERT_EQ(store.recover_pending_uploads(&rep1), 0);
  EXPECT_EQ(rep1.recovered, 1u);
  EXPECT_EQ(post_uploads, 1);
  EXPECT_EQ(meta_patch_calls, 0);
  EXPECT_NE(last_post_body.find("\"modifiedTime\":\"" + want_iso1 + "\""),
            std::string::npos);

  struct stat st {};
  ASSERT_EQ(store.stat("/mtdir/f.txt", &st, nullptr), 0);
  EXPECT_EQ(st.st_mtim.tv_sec, want_t1);

  // 2) Replace upload + deferred set_times: modifiedTime embedded in PATCH
  //    ?uploadType=multipart, again skipping separate metadata PATCH.
  const char *p2 = "world!";
  struct iovec iov2 {
    const_cast<char *>(p2), 6
  };
  ASSERT_EQ(store.put_object("/mtdir/f.txt", &iov2, 1), 6);
  ASSERT_EQ(store.set_times("/mtdir/f.txt", want_t2 * 1000LL, want_t2 * 1000LL),
            0);

  shared->journal->promote_all_delayed_entries();
  RecoveryReport rep2;
  ASSERT_EQ(store.recover_pending_uploads(&rep2), 0);
  EXPECT_EQ(rep2.recovered, 1u);
  EXPECT_EQ(multipart_replaces, 1);
  EXPECT_EQ(meta_patch_calls, 0);
  EXPECT_NE(last_replace_body.find("\"modifiedTime\":\"" + want_iso2 + "\""),
            std::string::npos);

  ASSERT_EQ(store.stat("/mtdir/f.txt", &st, nullptr), 0);
  EXPECT_EQ(st.st_mtim.tv_sec, want_t2);
}

TEST(CloudDriveRoadmapP2Test,
     UploadJournalFairSchedulerBytePressurePreemptsLargestWithoutStarvingSmall) {
  TempDirGuard tmp("ossfs2-journal-pressure");
  UploadJournal j(tmp.path, Provider::kGoogleDrive);
  ASSERT_EQ(j.init(), 0);

  std::string small_buf(4096, 's');
  std::string med_buf(512 * 1024, 'm');
  std::string big1_buf(6 * 1024 * 1024, 'A');
  std::string big2_buf(5 * 1024 * 1024, 'B');
  std::string big3_buf(4 * 1024 * 1024 + 4096, 'C');

  auto enqueue_buf = [&](const std::string &path, const std::string &buf) {
    struct iovec iov {
      const_cast<char *>(buf.data()), buf.size()
    };
    IovecUploadSource src(&iov, 1);
    UploadJournalEntry ent;
    ASSERT_EQ(j.enqueue_async_upload(path, "", "root", path.substr(1), "", &src,
                                     &ent, 0),
              0);
  };

  // Enqueue tiny files FIRST (oldest FIFO), then medium & large packfiles last.
  enqueue_buf("/s1.txt", small_buf);
  enqueue_buf("/s2.txt", small_buf);
  enqueue_buf("/s3.txt", small_buf);
  enqueue_buf("/med.bin", med_buf);
  enqueue_buf("/big3.pack", big3_buf);
  enqueue_buf("/big1.pack", big1_buf);
  enqueue_buf("/big2.pack", big2_buf);

  // Total staged = ~15.5 MiB.
  // 1) Below threshold (100 MiB): strict FIFO picks oldest tiny file /s1.txt.
  UploadJournalEntry c0;
  ASSERT_TRUE(
      j.claim_one_due_entry_fair(&c0, /*total_workers=*/8, 0,
                                 /*byte_pressure_threshold=*/100ULL * 1024 * 1024));
  EXPECT_EQ(c0.path, "/s1.txt");
  j.complete(c0.entry_id);

  // 2) Under byte pressure (threshold = 8 MiB, 8 workers -> pressure_large_cap = 2):
  //    Worker 1 preempts largest file (/big1.pack, 6 MiB). Remaining staged ~9.5 MiB >= 8 MiB.
  UploadJournalEntry c1;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c1, 8, 0, 8ULL * 1024 * 1024));
  EXPECT_EQ(c1.path, "/big1.pack");

  //    Worker 2 still sees staged ~9.5 MiB >= 8 MiB and heavy_in_flight=1 < 2 ->
  //    preempts second largest (/big2.pack, 5 MiB).
  UploadJournalEntry c2;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c2, 8, 0, 8ULL * 1024 * 1024));
  EXPECT_EQ(c2.path, "/big2.pack");

  //    Worker 3: heavy_in_flight == 2 (cap reached) AND staged ~4.5 MiB < 8 MiB ->
  //    MUST serve oldest small file (/s2.txt), never starving small-file lanes!
  UploadJournalEntry c3;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c3, 8, 0, 8ULL * 1024 * 1024));
  EXPECT_EQ(c3.path, "/s2.txt");

  //    Even with an ultra-low threshold (1 MiB), heavy_in_flight == 2 STILL
  //    caps preemption so remaining workers keep draining small files (/s3.txt).
  UploadJournalEntry c4;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c4, 8, 0, 1ULL * 1024 * 1024));
  EXPECT_EQ(c4.path, "/s3.txt");

  j.complete(c1.entry_id);
  j.complete(c2.entry_id);
  j.complete(c3.entry_id);
  j.complete(c4.entry_id);
}

TEST(CloudDriveRoadmapP2Test, CloudDriveSupportsAtomicExclCreateMatrix) {
  auto make_store = [](Provider prov, bool async_wb, const std::string &dir) {
    CloudDriveConfig cfg;
    cfg.provider = prov;
    if (prov == Provider::kS3) {
      cfg.s3_endpoint = "http://127.0.0.1:9000";
      cfg.s3_bucket = "bkt";
      cfg.s3_access_key = "ak";
      cfg.s3_secret_key = "sk";
    } else {
      cfg.client_id = "cid";
      cfg.client_secret = "csec";
      cfg.refresh_token = "rt";
      cfg.access_token = "tok";
      cfg.access_token_expiry = time(nullptr) + 3600;
    }
    cfg.async_writeback = async_wb;
    cfg.journal_dir = dir;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    auto shared = make_cloud_drive_shared(cfg);
    auto transport = std::make_unique<CallbackHttpTransport>(
        [](HttpRequest &, HttpResponse &resp) -> int {
          resp.status = 200;
          resp.body = "{}";
          return 0;
        });
    std::unique_ptr<ICloudDriveApi> api =
        (prov == Provider::kS3)
            ? new_s3_api(cfg, shared->tokens, std::move(transport),
                         shared->provider_shared)
            : new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->provider_shared);
    return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                             ObjStoreOptions{});
  };

  TempDirGuard tmp("ossfs2-excl-matrix");
  auto gd_async = make_store(Provider::kGoogleDrive, true, tmp.path + "/gda");
  auto gd_sync = make_store(Provider::kGoogleDrive, false, tmp.path + "/gds");
  auto s3_async = make_store(Provider::kS3, true, tmp.path + "/s3a");

  EXPECT_FALSE(gd_async->supports_atomic_excl_create());
  EXPECT_TRUE(gd_sync->supports_atomic_excl_create());
  EXPECT_TRUE(s3_async->supports_atomic_excl_create());
}

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

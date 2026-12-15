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

#include "bypass/ossfs2_shm_ring.h"
#include "common/cgroup_mem.h"
#include "common/macros.h"
#include "common/numa_affinity.h"
#include "fuse_adapter_ll.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_lz4.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_peer_cache.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_shm_ring.h"
#include "oss/clouddrive/cd_store.h"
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

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

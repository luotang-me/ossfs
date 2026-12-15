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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <photon/common/alog.h>
#include <photon/photon.h>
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
#include <string>
#include <vector>

#include "common/cgroup_mem.h"
#include "common/macros.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_store.h"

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

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

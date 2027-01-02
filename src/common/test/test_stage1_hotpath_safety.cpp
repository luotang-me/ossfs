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

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "common/compute_offload.h"
#include "common/dma_safety.h"
#include "common/op_hang_monitor.h"
#include "fs/tiered_cache/p2p_protocol.h"

namespace OssFileSystem {
namespace {

TEST(Stage1HotpathSafetyTest, DeadlineBudgetAndBusyAdmission) {
  auto b = DeadlineBudget::from_timeout_ms(50, /*now_us=*/1000000);
  EXPECT_TRUE(b.active());
  EXPECT_FALSE(b.is_expired(1020000));
  EXPECT_EQ(b.remaining_ms(500, 1020000), 30u);
  EXPECT_EQ(b.remaining_ms(10, 1020000), 10u);
  EXPECT_TRUE(b.is_expired(1050000));
  EXPECT_EQ(b.remaining_ms(500, 1050000), 0u);

  auto tightened = b.tightened(15, 1010000);
  EXPECT_EQ(tightened.deadline_us, 1025000u);

  WorkThreadBusyAdmission::Config cfg;
  cfg.window_us = 10000;
  cfg.busy_budget_us = 5000;
  cfg.high_debt_limit_us = 2000;
  cfg.low_starvation_interval = 3;
  WorkThreadBusyAdmission adm(cfg);

  // Early expiration pruning before budget consumption.
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kHigh, 1000,
                          /*deadline_us=*/9000, /*now_override_us=*/10000),
            WorkThreadBusyAdmission::Verdict::kExpired);
  EXPECT_EQ(adm.stats().expired_pruned, 1u);

  // Normal budget consumption up to 5000 us.
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kNormal, 5000, 0,
                          10000),
            WorkThreadBusyAdmission::Verdict::kAdmitted);

  // Normal rejected once budget full; high borrows debt up to 2000 us.
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kNormal, 1000, 0,
                          10500),
            WorkThreadBusyAdmission::Verdict::kRejectedBusy);
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kHigh, 1500, 0,
                          10600),
            WorkThreadBusyAdmission::Verdict::kDebtAdmitted);
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kHigh, 1000, 0,
                          10700),
            WorkThreadBusyAdmission::Verdict::kRejectedBusy);

  // Low-priority starvation floor admits after 2 rejects on the 3rd attempt.
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kLow, 100, 0,
                          10800),
            WorkThreadBusyAdmission::Verdict::kRejectedBusy);
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kLow, 100, 0,
                          10900),
            WorkThreadBusyAdmission::Verdict::kRejectedBusy);
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kLow, 100, 0,
                          11000),
            WorkThreadBusyAdmission::Verdict::kFloorAdmitted);

  // Window advances -> budget recovers cleanly.
  EXPECT_EQ(adm.try_admit(WorkThreadBusyAdmission::Priority::kNormal, 3000, 0,
                          35000),
            WorkThreadBusyAdmission::Verdict::kAdmitted);
}

TEST(Stage1HotpathSafetyTest, ComputeOffloadPoolAndRevalidation) {
  ComputeOffloadPool::Options opts;
  opts.num_workers = 2;
  opts.max_queue_depth = 16;
  opts.min_offload_bytes = 4096;
  ComputeOffloadPool pool(opts);
  pool.start();

  // Small payload executes inline on caller thread.
  std::thread::id caller_tid = std::this_thread::get_id();
  std::thread::id exec_tid;
  EXPECT_EQ(pool.run_or_offload(
                1024, ComputeOffloadPool::Priority::kNormal, 0,
                [&]() { exec_tid = std::this_thread::get_id(); }),
            0);
  EXPECT_EQ(exec_tid, caller_tid);

  // Large payload offloads to dedicated compute OS worker thread.
  EXPECT_EQ(pool.run_or_offload(
                65536, ComputeOffloadPool::Priority::kHigh, 0,
                [&]() { exec_tid = std::this_thread::get_id(); }),
            0);
  EXPECT_NE(exec_tid, caller_tid);

  // Pre-enqueue expired deadline is pruned immediately without executing work.
  std::atomic<bool> ran{false};
  EXPECT_EQ(pool.submit_and_wait(
                ComputeOffloadPool::Priority::kNormal,
                steady_clock_now_us() - 1000, [&]() { ran.store(true); }),
            -ETIMEDOUT);
  EXPECT_FALSE(ran.load());

  // Post-yield state revalidation cancellation returns -ECANCELED.
  std::atomic<uint64_t> epoch{1};
  EXPECT_EQ(pool.submit_and_wait(
                ComputeOffloadPool::Priority::kNormal, 0,
                [&]() { epoch.store(2); },
                [&]() { return epoch.load() == 1; }),
            -ECANCELED);

  auto st = pool.stats();
  EXPECT_GE(st.inline_total, 1u);
  EXPECT_GE(st.offloaded_total, 2u);
  EXPECT_EQ(st.expired_before_run, 1u);
  EXPECT_EQ(st.revalidation_cancelled, 1u);
  EXPECT_NE(pool.stats_json().find("\"offloaded_total\""), std::string::npos);
  pool.stop();
}

TEST(Stage1HotpathSafetyTest, WorkerThreadHangWatchdogNativeStackDump) {
  WorkerThreadHangWatchdog wd;
  std::atomic<bool> registered{false};
  std::atomic<bool> release{false};
  std::shared_ptr<WorkerThreadHangWatchdog::WatchdogEntry> entry;

  std::thread stalled_worker([&]() {
    entry = wd.register_current_thread("test-photon-worker");
    // Simulate a heartbeat 5 seconds in the past.
    WorkerThreadHangWatchdog::update_heartbeat(entry, 1);
    registered.store(true, std::memory_order_release);
    while (!release.load(std::memory_order_acquire)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    wd.unregister_thread(entry);
  });

  while (!registered.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }

  uint64_t stalled_us = 0;
  std::string stack_dump;
  const uint64_t now_us = steady_clock_now_us();
  ASSERT_TRUE(wd.detect_hang(entry, now_us, 1000, &stalled_us, &stack_dump));
  EXPECT_GT(stalled_us, 1000u);
  EXPECT_FALSE(stack_dump.empty());
  EXPECT_GE(wd.total_hang_dumps(), 1u);
  const std::string json = wd.format_status_json(1000);
  EXPECT_NE(json.find("test-photon-worker"), std::string::npos);

  release.store(true, std::memory_order_release);
  stalled_worker.join();
}

TEST(Stage1HotpathSafetyTest, CompressInflightLimiterAndAutoBypass) {
  tiered_cache::CompressInflightLimiter::Config cfg;
  cfg.max_global_inflight = 2;
  cfg.max_thread_inflight = 1;
  cfg.slow_compress_us = 10000;
  cfg.consecutive_slow_to_trip = 2;
  cfg.silent_cooldown_ms = 5000;

  tiered_cache::CompressInflightLimiter limiter(cfg);
  {
    auto g1 = limiter.try_acquire(1000);
    EXPECT_TRUE(g1.admitted());
    // Second acquisition on the same thread bypasses via kThreadInflight.
    auto g2 = limiter.try_acquire(1000);
    EXPECT_TRUE(g2.bypassed());
    EXPECT_EQ(g2.bypass_reason(),
              tiered_cache::CompressInflightLimiter::BypassReason::kThreadInflight);
    g1.record_duration_us(15000);  // slow #1
  }
  {
    auto g3 = limiter.try_acquire(1010);
    EXPECT_TRUE(g3.admitted());
    g3.record_duration_us(20000);  // slow #2 -> trips silent breaker
  }
  EXPECT_TRUE(limiter.is_silent_mode_active());
  auto g4 = limiter.try_acquire();
  EXPECT_TRUE(g4.bypassed());
  EXPECT_EQ(g4.bypass_reason(),
            tiered_cache::CompressInflightLimiter::BypassReason::kSilentBreaker);

  // Verify adaptive wire compression respects global limiter cleanly.
  std::string compressible(32768, 'A');
  std::string wire;
  tiered_cache::CompressInflightLimiter::global().reset();
  auto used = tiered_cache::p2p_wire_compress_adaptive(
      compressible.data(), compressible.size(),
      tiered_cache::P2pWireCompress::kLz4, "lz4", &wire);
  EXPECT_EQ(used, tiered_cache::P2pWireCompress::kLz4);
  EXPECT_LT(wire.size(), compressible.size());
}

TEST(Stage1HotpathSafetyTest, RdmaReceiveFenceAndDmaQuarantine) {
  int resets = 0;
  RdmaReceiveFence fence([&]() { ++resets; });
  const uint64_t g0 = fence.generation();
  // First fence succeeds and advances generation BEFORE reset callback.
  EXPECT_TRUE(fence.fence(g0));
  EXPECT_EQ(resets, 1);
  EXPECT_EQ(fence.generation(), g0 + 1);
  // Overlapping sibling completion observing stale g0 is skipped!
  EXPECT_FALSE(fence.fence(g0));
  EXPECT_EQ(resets, 1);
  EXPECT_EQ(fence.fence_resets(), 1u);
  EXPECT_EQ(fence.fence_skips(), 1u);

  DmaTimeoutQuarantine::Config qcfg;
  qcfg.degrade_threshold = 2;
  qcfg.hard_grace_ttl_ms = 1000;
  DmaTimeoutQuarantine q(qcfg);

  std::atomic<bool> hw1_done{false};
  std::atomic<bool> hw2_done{false};
  auto buf1 = std::make_shared<std::vector<uint8_t>>(4096);
  auto buf2 = std::make_shared<std::vector<uint8_t>>(8192);
  std::weak_ptr<std::vector<uint8_t>> w1 = buf1;
  std::weak_ptr<std::vector<uint8_t>> w2 = buf2;

  q.quarantine(std::move(buf1), 4096, [&]() { return hw1_done.load(); }, 1000);
  EXPECT_FALSE(q.is_degraded());
  q.quarantine(std::move(buf2), 8192, [&]() { return hw2_done.load(); }, 1000);
  EXPECT_TRUE(q.is_degraded());
  EXPECT_EQ(q.stats().active_bytes, 12288u);

  // While hw incomplete, reap keeps both buffers alive (zero UAF!).
  EXPECT_EQ(q.reap(false, 1500), 0u);
  EXPECT_FALSE(w1.expired());
  EXPECT_FALSE(w2.expired());

  // Hardware 1 completes -> reclaimed, degraded clears!
  hw1_done.store(true);
  EXPECT_EQ(q.reap(false, 1600), 1u);
  EXPECT_TRUE(w1.expired());
  EXPECT_FALSE(w2.expired());
  EXPECT_FALSE(q.is_degraded());
  EXPECT_EQ(q.stats().active_bytes, 8192u);

  // Grace reclaim after hard_grace_ttl_ms frees buf2 when explicitly allowed.
  EXPECT_EQ(q.reap(true, 2500), 1u);
  EXPECT_TRUE(w2.expired());
  EXPECT_EQ(q.stats().total_grace_reclaimed, 1u);
}

}  // namespace
}  // namespace OssFileSystem

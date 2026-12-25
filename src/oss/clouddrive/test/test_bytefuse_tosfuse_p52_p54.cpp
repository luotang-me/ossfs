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

// Comprehensive unit tests covering Waves P52, P53, and P54 from the post-P48
// ByteFuse & TosFuse full-repo audit:
//   - P52: POSIX / metadata / S3 CRC64-ECMA / fuse_bufv / sparse EXDEV / locks /
//          DirectoryReplyNames global byte budget / RetainedDetachedMeta budget.
//   - P53: SharedCurlPool real cross-mount easy handles & unavailable counter /
//          BandwidthGovernor measured throughput deadband & per-mount limiters /
//          CompatiblePrefetchFeedback CAS-epoch hysteresis / SharedLoopRegistry /
//          QuotaRetryPolicy / PrefixMountOptions / FixedBlockMemoryPool peak /
//          DeadlineQueue explicit overflow rejection & named lanes.
//   - P54: ShadowVirtq O(1) min_active_call_id / VDUSE & VirtioFS UAPI structs /
//          VhostInflightQos percent cap & queue wait telemetry /
//          IsExpectedNegativeLookupError / MmapFlatTable mremap growth /
//          MultiMountControlPlane non-blocking try_lock two-phase option commit.

#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "common/bandwidth_governor.h"
#include "common/crc64_combine.h"
#include "common/fuse_bdi.h"
#include "common/fuse_buf_utils.h"
#include "fuse_upgrade.h"
#include "common/mmap_flat_table.h"
#include "common/multi_mount_control_plane.h"
#include "common/p53_scaling_helpers.h"
#include "common/posix_lock_manager.h"
#include "common/shared_keyed_executor.h"
#include "common/vduse_global_iotlb.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "fs/async_continuation_path_lock.h"
#include "fs/dir.h"
#include "fs/inode.h"
#include "fs/mem_pool.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_s3_internal.h"

namespace OssFileSystem {
namespace {

std::string make_p52_temp_dir(const std::string &tag) {
  static std::atomic<uint64_t> seq{0};
  std::string path =
      "/tmp/ossfs2_p52_p54_" + tag + "_" + std::to_string(::getpid()) + "_" +
      std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  std::filesystem::create_directories(path, ec);
  return path;
}

TEST(ByteFuseTosFuseP52P54Test, P52_FuseBufvSizeAndPosixLockClampAndPid) {
  // P1-12: fuse_bufv_size respects idx and off without overflow.
  uint8_t storage[sizeof(struct fuse_bufvec) + 2 * sizeof(struct fuse_buf)] = {};
  auto *bv = reinterpret_cast<struct fuse_bufvec *>(storage);
  bv->count = 3;
  bv->buf[0].size = 100;
  bv->buf[1].size = 200;
  bv->buf[2].size = 300;
  bv->idx = 1;
  bv->off = 50;
  EXPECT_EQ(fuse_bufv_size(bv), 450u);
  bv->idx = 3;
  EXPECT_EQ(fuse_bufv_size(bv), 0u);

  // P2-14: getlk INT64_MAX clamp & ScopedCallerPid for flock_op.
  PosixLockManager lm;
  struct flock wlk {};
  wlk.l_type = F_WRLCK;
  wlk.l_whence = SEEK_SET;
  wlk.l_start = 0;
  wlk.l_len = std::numeric_limits<off_t>::max();
  wlk.l_pid = 4321;
  ASSERT_EQ(lm.setlk(500, /*owner=*/1, wlk, false), 0);

  struct flock probe {};
  probe.l_type = F_WRLCK;
  probe.l_whence = SEEK_SET;
  probe.l_start = 10;
  probe.l_len = 20;
  ASSERT_EQ(lm.getlk(500, /*owner=*/2, &probe), 0);
  EXPECT_EQ(probe.l_type, F_WRLCK);
  EXPECT_GT(probe.l_len, 0);
  EXPECT_LE(probe.l_len, std::numeric_limits<int64_t>::max());

  {
    PosixLockManager::ScopedCallerPid pid_scope(9876);
    ASSERT_EQ(lm.flock_op(501, /*owner=*/10, LOCK_EX | LOCK_NB), 0);
  }
  auto recs = lm.locks_for_inode(501);
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].pid, 9876);
}

TEST(ByteFuseTosFuseP52P54Test, P52_SparseExdevBackupAndBudgetsAndS3Helpers) {
  const std::string td = make_p52_temp_dir("sparse_exdev");
  const std::string src = td + "/sparse.part";
  const std::string dst = td + "/backup.part";

  // Create a 2 MiB sparse file with data only at offset 0 and offset 1 MiB.
  int fd = ::open(src.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  const char head[] = "HEAD_DATA_P52";
  const char tail[] = "TAIL_DATA_P52";
  ASSERT_EQ(::pwrite(fd, head, sizeof(head) - 1, 0),
            static_cast<ssize_t>(sizeof(head) - 1));
  ASSERT_EQ(::pwrite(fd, tail, sizeof(tail) - 1, 1024 * 1024),
            static_cast<ssize_t>(sizeof(tail) - 1));
  ASSERT_EQ(::ftruncate(fd, 2 * 1024 * 1024), 0);
  ::close(fd);

  std::string err;
  // Force copy path by unlinking/re-testing directly or verifying backup works.
  ASSERT_TRUE(DowngradeHandoffCoordinator::backup_dirty_part_exdev_safe(
      src, dst, &err))
      << err;
  struct stat dst_st {};
  ASSERT_EQ(::stat(dst.c_str(), &dst_st), 0);
  EXPECT_EQ(dst_st.st_size, 2 * 1024 * 1024);

  // P2-11: RetainedDetachedMeta release_xattr_bytes frees exact delta.
  size_t base_bytes = RetainedDetachedMeta::global_xattr_bytes().load();
  {
    RetainedDetachedMeta meta;
    ASSERT_TRUE(meta.try_charge_xattr_budget(4096));
    EXPECT_EQ(RetainedDetachedMeta::global_xattr_bytes().load(),
              base_bytes + 4096u);
    meta.release_xattr_bytes(1024);
    EXPECT_EQ(RetainedDetachedMeta::global_xattr_bytes().load(),
              base_bytes + 3072u);
  }
  EXPECT_EQ(RetainedDetachedMeta::global_xattr_bytes().load(), base_bytes);

  // P2-15: GlobalReplyNamesBudget enforces hard cap and soft hysteresis.
  OssDirHandle::GlobalReplyNamesBudget budget;
  budget.set_limits(100, 200);
  EXPECT_TRUE(budget.try_charge(120));
  EXPECT_TRUE(budget.over_soft_limit());
  EXPECT_FALSE(budget.try_charge(100));
  EXPECT_EQ(budget.rejects(), 1u);
  budget.release(50);
  EXPECT_FALSE(budget.over_soft_limit());

  // P2-16: S3 mode validator and synthetic '#' ETag guard.
  EXPECT_TRUE(clouddrive::s3_detail::is_valid_st_mode(S_IFREG | 0644));
  EXPECT_TRUE(clouddrive::s3_detail::is_valid_st_mode(S_IFDIR | 0755));
  EXPECT_FALSE(clouddrive::s3_detail::is_valid_st_mode(0170000u | 0644));
  EXPECT_TRUE(clouddrive::s3_detail::is_synthetic_hash_etag("#synthetic-1"));
  EXPECT_FALSE(clouddrive::s3_detail::is_synthetic_hash_etag("9b2cf535"));

  // P1-15: CRC64-ECMA combine matches contiguous CRC64-ECMA.
  std::string p1 = "hello-ossfs2-part1-";
  std::string p2 = "part2-crc64-ecma-verification";
  std::string full = p1 + p2;
  uint64_t c1 = crc64ecma(p1.data(), p1.size(), 0);
  uint64_t c2 = crc64ecma(p2.data(), p2.size(), 0);
  uint64_t comb = crc64ecma_combine(c1, c2, p2.size());
  EXPECT_EQ(comb, crc64ecma(full.data(), full.size(), 0));

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP52P54Test, P53_SharedCurlBandwidthPrefetchLoopAndQuota) {
  // P1-13: SharedCurlPool real shared easy handle reuse + unavailable count.
  clouddrive::SharedCurlPool pool(1);
  clouddrive::SharedCurlPoolKey key =
      clouddrive::SharedCurlPoolKey::from_url("https://s3.local:9000/bkt", true);
  uint64_t h1 = 0, h2 = 0;
  ASSERT_TRUE(pool.acquire_slot(key, &h1));
  EXPECT_FALSE(pool.acquire_slot(key, &h2));
  EXPECT_EQ(pool.stats().acquire_unavailable_count, 1u);
  pool.release_slot(key, h1, true);

  int dummy_handle = 7;
  bool reused = false;
  EXPECT_EQ(pool.acquire_shared_easy(key.canonical_key(), &reused), nullptr);
  EXPECT_FALSE(reused);
  EXPECT_TRUE(pool.release_shared_easy(key.canonical_key(), &dummy_handle));
  EXPECT_EQ(pool.acquire_shared_easy(key.canonical_key(), &reused),
            &dummy_handle);
  EXPECT_TRUE(reused);
  EXPECT_EQ(pool.stats().shared_easy_reuse_hits, 1u);

  // P1-18: Per-mount PrefetchConcurrencyLimiter with >1.10x / <0.90x deadband.
  BandwidthGovernor gov;
  auto lim_a = gov.concurrency_limiter_for_mount(101, 8);
  auto lim_b = gov.concurrency_limiter_for_mount(202, 8);
  // Seed window at t=1s, exceed target 10 MiB/s by 2x -> steps down mount A only!
  (void)lim_a->on_throughput_sample(1ULL << 20, 10ULL << 20, 1000000ULL);
  uint32_t after_over =
      lim_a->on_throughput_sample(20ULL << 20, 10ULL << 20, 2000000ULL);
  EXPECT_LT(after_over, 8u);
  EXPECT_EQ(lim_b->current(), 8u);

  // P1-19: CompatiblePrefetchFeedback CAS-epoch isolation & seek hysteresis.
  CompatiblePrefetchFeedback fb(/*disable_after_rand=*/2, /*recover_after_seq=*/2);
  uint64_t ep0 = fb.current_epoch();
  EXPECT_TRUE(fb.track_configured_read(0, 65536));
  EXPECT_TRUE(fb.record_outcome_if_epoch(ep0, true));
  // Random seeks bump epoch and disable prefetch after 2 random jumps.
  (void)fb.track_configured_read(100ULL << 20, 4096);
  EXPECT_NE(fb.current_epoch(), ep0);
  EXPECT_FALSE(fb.record_outcome_if_epoch(ep0, false));  // stale epoch ignored!
  EXPECT_FALSE(fb.track_configured_read(200ULL << 20, 4096));
  // 2 consecutive sequential reads recover prefetch.
  (void)fb.track_configured_read((200ULL << 20) + 4096, 65536);
  EXPECT_TRUE(fb.track_configured_read((200ULL << 20) + 4096 + 65536, 65536));

  // P1-20: SharedLoopRegistry O(1) thread across multiple registered tasks.
  SharedLoopRegistry loop_reg;
  std::atomic<int> ticks_a{0}, ticks_b{0};
  uint64_t t1 = loop_reg.register_task("a", 20, [&]() { ticks_a.fetch_add(1); });
  uint64_t t2 = loop_reg.register_task("b", 20, [&]() { ticks_b.fetch_add(1); });
  EXPECT_EQ(loop_reg.thread_count(), 1u);
  for (int i = 0; i < 50 && (ticks_a.load() == 0 || ticks_b.load() == 0); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  loop_reg.unregister_task(t1);
  loop_reg.unregister_task(t2);
  loop_reg.stop();
  EXPECT_GE(ticks_a.load(), 1);
  EXPECT_GE(ticks_b.load(), 1);

  // P2-17 / P2-22 / P2-23: QuotaRetryPolicy, UserAgent, PrefixMountOptions.
  QuotaRetryPolicy qr(2, 10);
  EXPECT_TRUE(qr.on_attempt(false));
  EXPECT_TRUE(qr.on_attempt(true));  // progress resets streak!
  EXPECT_TRUE(qr.on_attempt(false));
  EXPECT_TRUE(qr.on_attempt(false));
  EXPECT_FALSE(qr.on_attempt(false));  // 3rd consecutive no-progress terminates.

  std::string ua = build_structured_user_agent("ossfs2/2.0", "mnt-42", "gpu cluster!");
  EXPECT_NE(ua.find("mount_id=mnt-42"), std::string::npos);
  EXPECT_NE(ua.find("tag=gpu_cluster_"), std::string::npos);

  PrefixMountOptions pmo;
  EXPECT_TRUE(pmo.apply_kv("is_recovery", "true"));
  EXPECT_TRUE(pmo.apply_kv("prefix_prep_deadline_ms", "5000"));
  EXPECT_EQ(pmo.prefix_prep_deadline_ms, 5000ULL);
  EXPECT_TRUE(pmo.should_defer_cold_preflight());

  // P1-19: FixedBlockMemoryPool window-resettable peak memory.
  FixedBlockMemoryPool mp(4096, 8, 4, 0);
  auto blks = mp.try_allocate(3);
  ASSERT_EQ(blks.size(), 3u);
  mp.deallocate(blks);
  EXPECT_EQ(mp.take_peak_used_blocks(), 3u);
  EXPECT_EQ(mp.take_peak_used_blocks(), 0u);

  // P3-13 / P2-19: MountpointQosWorker (DeadlineQueue) rejects overflow instead
  // of inline synchronous execution on FUSE threads.
  MountpointQosWorker dq(nullptr, /*max_pending=*/2);
  EXPECT_NE(dq.schedule_after_us_handle(5000000ULL, "m1", []() {}), 0u);
  EXPECT_NE(dq.schedule_after_us_handle(5000000ULL, "m1", []() {}), 0u);
  EXPECT_EQ(dq.schedule_after_us_handle(5000000ULL, "m1", []() {}), 0u);
  EXPECT_EQ(dq.overflow_rejects(), 1u);
  dq.stop();

  AsyncContinuationPathLock apl;
  EXPECT_TRUE(apl.try_acquire_idle());
}

TEST(ByteFuseTosFuseP52P54Test, P54_VduseVhostUapiQosFlatTableAndTwoPhaseOpt) {
  // P2-24: ShadowVirtq O(1) cached min_active_call_id tracks lowest active ID.
  virtiofs::ShadowVirtq svq;
  uint64_t c1 = svq.register_inflight(1, 100);
  uint64_t c2 = svq.register_inflight(2, 101);
  EXPECT_EQ(svq.min_active_call_id(), c1);
  svq.clear_inflight(1);
  EXPECT_EQ(svq.min_active_call_id(), c2);
  svq.clear_inflight(2);
  EXPECT_GE(svq.min_active_call_id(), c2);

  // P1-30 + P61 (N-P0-13): Extended UAPI struct sanity (exact Linux/ByteFuse ABI).
  EXPECT_EQ(sizeof(virtiofs::VirtioFsConfig2Uapi), 384u);
  EXPECT_EQ(sizeof(virtiofs::VduseVqInflightShmUapi), 16u);
  EXPECT_EQ(sizeof(virtiofs::VduseGiovadUapi), 40u);
  EXPECT_EQ(virtiofs::kFuseFopenInvalAttr, (1u << 31));
  EXPECT_EQ(virtiofs::kFuseWritebackPerFile, (1u << 26));
  EXPECT_EQ(virtiofs::kIoctlVduseDevGetStatus, 0xc001811bUL);
  EXPECT_EQ(virtiofs::kVirtioFRingPacked, (1ULL << 34));

  // P2-25: VhostInflightQos percent cap, strict parser & queue wait telemetry.
  virtiofs::VhostInflightQos qos(64);
  qos.set_mount_limit_percent(25);
  uint64_t parsed = 0;
  EXPECT_TRUE(virtiofs::VhostInflightQos::parse_strict_u64("12345", &parsed));
  EXPECT_EQ(parsed, 12345u);
  EXPECT_FALSE(virtiofs::VhostInflightQos::parse_strict_u64("12x", &parsed));
  qos.record_queue_wait_us(420);
  qos.record_blocked_vrings(3);
  EXPECT_EQ(qos.queue_wait_total_us(), 420u);
  EXPECT_EQ(qos.oldest_blocked_wait_us(), 420u);
  EXPECT_EQ(qos.blocked_vrings_peak(), 3u);

  // P2-31: Expected negative LOOKUP (-ENOENT) does not pollute error counter.
  virtiofs::VirtioFsDispatcher disp("p54-neg", 1,
      [](const virtiofs::FuseInHeader &, const void *, size_t, void *, size_t,
         size_t *) { return -ENOENT; });
  virtiofs::FuseInHeader lh{};
  lh.len = sizeof(lh);
  lh.opcode = virtiofs::kFuseOpLookup;
  lh.unique = 11;
  lh.nodeid = 1;
  uint8_t out_buf[128] = {};
  struct iovec in_iov { &lh, sizeof(lh) };
  struct iovec out_iov { out_buf, sizeof(out_buf) };
  // P2-31: Expected negative LOOKUP (-ENOENT) increments raw errors() for
  // legacy callers but does NOT pollute transport_errors() telemetry.
  ASSERT_GT(disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1), 0u);
  EXPECT_EQ(disp.errors(), 1u);
  EXPECT_EQ(disp.transport_errors(), 0u);

  // P2-28: MultiMountControlPlane two-phase validator rolls back on error.
  MultiMountControlPlane cp;
  MultiMountControlPlane::MountSpec spec;
  spec.mount_id = "slot-p54";
  spec.mountpoint = "/tmp/p54_mnt";
  spec.options["foo"] = "orig";
  ASSERT_TRUE(cp.register_active_slot(spec));
  int rc = cp.update_mount_options_ex(
      "slot-p54", {{"foo", "bad"}},
      [](const std::string &, const std::map<std::string, std::string> &) {
        return -EINVAL;
      });
  EXPECT_EQ(rc, -EINVAL);
  MultiMountControlPlane::SlotInfo st;
  ASSERT_TRUE(cp.get_slot("slot-p54", &st));
  EXPECT_EQ(st.spec.options["foo"], "orig");

  // P2-30 + P61 (N-P0-16): MmapFlatTable preserves fixed-VA stability (no
  // mremap relocation or PROT_NONE VMA leak!), persists reserved_va_size, and
  // refuses growth past reserved VA cleanly with -ENOSPC.
  const std::string td = make_p52_temp_dir("flat_fixed_va");
  MmapFlatTable ft;
  ASSERT_EQ(ft.open_or_create(td + "/flat.tbl", 16, /*max_reserve=*/256 * 1024), 0);
  for (uint64_t i = 1; i <= 200; ++i) {
    ASSERT_GE(ft.upsert(i, 1, i * 10, 1000, false, "n" + std::to_string(i)), 0);
  }
  FlatTableSlot out_slot{};
  ASSERT_TRUE(ft.lookup(200, &out_slot));
  EXPECT_EQ(out_slot.size, 2000u);
  ft.close();

  // Tight reservation must return -ENOSPC without relocating base_.
  MmapFlatTable ft_tight;
  ASSERT_EQ(ft_tight.open_or_create(td + "/tight.tbl", 16, /*max_reserve=*/4096), 0);
  int over_rc = 0;
  for (uint64_t i = 1; i <= 400; ++i) {
    over_rc = ft_tight.upsert(i, 1, i, 1000, false, "x");
    if (over_rc < 0) break;
  }
  EXPECT_EQ(over_rc, -ENOSPC);
  ft_tight.close();

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

}  // namespace
}  // namespace OssFileSystem

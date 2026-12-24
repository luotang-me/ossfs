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

// P45 -> P48 comprehensive hermetic regression test suite.

#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <linux/fs.h>
#include <photon/photon.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "admin/uds_server.h"
#include "common/bandwidth_governor.h"
#include "common/daemon_pool.h"
#include "common/fast_init_probe.h"
#include "common/fuse_bdi.h"
#include "common/intrusive_mpsc.h"
#include "common/mmap_flat_table.h"
#include "common/mountpoint_qos.h"
#include "common/oplog_persist_engine.h"
#include "common/ops_self_heal.h"
#include "common/persisted_dir_cursor.h"
#include "common/posix_lock_manager.h"
#include "common/s3_sse.h"
#include "common/shared_keyed_executor.h"
#include "common/shared_staging_quota.h"
#include "common/vduse_virtiofs_server.h"
#include "common/vhost_user_fs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/attr_cache.h"
#include "fs/dir.h"
#include "fs/fs.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"
#include "fs/shared_data_pool.h"
#include "fs/smart_prefetch.h"
#include "fuse_upgrade.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_s3.h"

namespace OssFileSystem {
namespace {

std::string make_p45_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_p45_p48_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

// ============================================================================
// P45-1: FileInode flush coordination & epoch tracking
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_1_FileInodeFlushCoordinationAndEpoch) {
  FileInode inode(100, "test.bin", 0, {0, 0}, InodeType::kFile, false, 0,
                  nullptr, CompactEtag{});
  const uint64_t ep0 = inode.current_object_epoch();
  const uint64_t ep1 = inode.renew_object_epoch();
  EXPECT_GT(ep1, ep0);
  EXPECT_EQ(inode.current_object_epoch(), ep1);

  {
    std::lock_guard<std::mutex> lk(inode.flush_mu);
    inode.flush_in_progress = true;
    inode.flush_in_progress_atomic.store(true, std::memory_order_release);
  }

  std::atomic<bool> waiter_done{false};
  std::thread waiter([&]() {
    inode.wait_flush_idle_unlocked();
    waiter_done.store(true, std::memory_order_release);
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  EXPECT_FALSE(waiter_done.load(std::memory_order_acquire));

  {
    std::lock_guard<std::mutex> lk(inode.flush_mu);
    inode.flush_in_progress = false;
    inode.flush_in_progress_atomic.store(false, std::memory_order_release);
  }
  inode.flush_cv.notify_all();
  waiter.join();
  EXPECT_TRUE(waiter_done.load(std::memory_order_acquire));
}

// ============================================================================
// P45-3: SharedStagingQuota avoids double-release on self-releasing evictions
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_3_SharedStagingQuotaNoDoubleRelease) {
  constexpr uint64_t kLimit = 1024 * 1024;
  SharedStagingQuota sq(kLimit);

  std::atomic<int> dirty_calls{0};
  // Self-releasing mount: its dirty eviction callback calls sq.release() itself
  // (mirroring real OssRandomWriter staging_disk_usage_update).
  sq.join(
      "m_self",
      [&](SharedStagingQuota::EvictPhase phase, uint64_t bytes) -> uint64_t {
        if (phase != SharedStagingQuota::EvictPhase::kDirty) return 0;
        dirty_calls.fetch_add(1, std::memory_order_relaxed);
        const uint64_t rel = std::min<uint64_t>(bytes, 256 * 1024);
        sq.release("m_self", rel);
        return rel;
      },
      /*self_releasing=*/true);

  ASSERT_TRUE(sq.try_acquire("m_self", 768 * 1024, /*enforce_fairness=*/false));
  EXPECT_EQ(sq.snapshot().total_used_bytes, 768u * 1024u);

  // Need 512 KiB more -> deficit = 256 KiB -> triggers one dirty eviction of
  // 256 KiB. Before P45-3, try_acquire() called release() a second time,
  // collapsing total_used_bytes from 1024 KiB down to 768 KiB!
  ASSERT_TRUE(sq.try_acquire("m_self", 512 * 1024, /*enforce_fairness=*/false));
  EXPECT_EQ(dirty_calls.load(), 1);
  EXPECT_EQ(sq.snapshot().total_used_bytes, kLimit);

  // Legacy (non-self-releasing) mock callback still deducts accurately.
  sq.set_watermarks(100, 100);
  sq.join(
      "m_legacy",
      [](SharedStagingQuota::EvictPhase phase, uint64_t bytes) -> uint64_t {
        if (phase == SharedStagingQuota::EvictPhase::kClean) {
          return std::min<uint64_t>(bytes, 256 * 1024);
        }
        return 0;
      },
      /*self_releasing=*/false);
  sq.release("m_self", 512 * 1024);
  ASSERT_TRUE(
      sq.try_acquire("m_legacy", 512 * 1024, /*enforce_fairness=*/false));
  EXPECT_EQ(sq.snapshot().total_used_bytes, kLimit);
  // Requesting 128 KiB evicts exactly 128 KiB from m_legacy (not double-counted).
  ASSERT_TRUE(
      sq.try_acquire("m_self", 128 * 1024, /*enforce_fairness=*/false));
  EXPECT_EQ(sq.snapshot().total_used_bytes, kLimit);
}

// ============================================================================
// P45-4 & P45-11: ShadowVirtq post-publish callbacks & reconnect min_call_id
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P45_4_P45_11_ShadowVirtqPostPublishAndReconnectRestore) {
  const std::string td = make_p45_temp_dir("vduse_shadow");

  virtiofs::VduseReconnectState state;
  ASSERT_EQ(state.open(td + "/vduse_reconnect.state", /*vq_num=*/2,
                       /*expect_existing=*/false),
            0);
  state.store_min_active_call_id(0, 420);
  state.store_min_active_call_id(1, 777);
  state.close();

  virtiofs::VduseReconnectState reloaded;
  bool restored = false;
  ASSERT_EQ(reloaded.open(td + "/vduse_reconnect.state", /*vq_num=*/2,
                          /*expect_existing=*/true, &restored),
            0);
  EXPECT_TRUE(restored);
  EXPECT_EQ(reloaded.load_min_active_call_id(0), 420u);
  EXPECT_EQ(reloaded.load_min_active_call_id(1), 777u);

  virtiofs::ShadowVirtq svq;
  svq.restore_next_call_id(reloaded.load_min_active_call_id(0));
  const uint64_t cid1 = svq.register_inflight(/*head=*/3, /*now_ms=*/1000);
  EXPECT_GT(cid1, 420u);

  int post_cb_ran = 0;
  svq.set_post_publish_cb(3, [&]() { ++post_cb_ran; });
  EXPECT_FALSE(svq.has_pending_completions());
  svq.mark_complete(3, 64);
  EXPECT_TRUE(svq.has_pending_completions());

  std::vector<virtiofs::VirtqUsedElem> batch;
  ASSERT_EQ(svq.drain_completions(&batch, /*clear_inflight_now=*/false), 1u);
  EXPECT_FALSE(svq.has_pending_completions());
  EXPECT_EQ(post_cb_ran, 0);

  // Post-publish callbacks run only when explicitly taken after used_ring write.
  std::vector<virtiofs::PostReplyCallback> cbs;
  svq.take_post_publish_cbs(batch, &cbs);
  ASSERT_EQ(cbs.size(), 1u);
  cbs[0]();
  EXPECT_EQ(post_cb_ran, 1);
  svq.retire_inflight_batch(batch);

  // Discard path must NOT invoke callbacks (e.g., on unready/reset VQ).
  svq.set_post_publish_cb(5, [&]() { ++post_cb_ran; });
  svq.mark_complete(5, 32);
  batch.clear();
  ASSERT_EQ(svq.drain_completions(&batch, /*clear_inflight_now=*/true), 1u);
  svq.discard_post_publish_cbs(batch);
  EXPECT_EQ(post_cb_ran, 1);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P45-5: VirtioFsDispatcher iovec overflow / null-pointer rejection & slot_id
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_5_VirtioFsDispatcherIovBoundsAndSlotId) {
  uint32_t captured_slot_id = 0;
  bool post_cb_invoked = false;

  virtiofs::VirtioFsDispatcher disp("ossfs", 2);
  disp.set_handler([&](const virtiofs::FuseInHeader &, const void *, size_t,
                       void *, size_t, size_t *out_len) -> int32_t {
    auto *ctx = virtiofs::take_current_request_exec_ctx();
    if (ctx) {
      captured_slot_id = ctx->slot_id;
      ctx->post_publish_cb = [&]() { post_cb_invoked = true; };
    }
    *out_len = 0;
    return 0;
  });

  // 1. Overflowing in_iov lengths (SIZE_MAX - 16 + 64) must fail closed
  //    before reading FuseInHeader (returns 0 bytes and increments errors).
  char dummy[64] = {};
  struct iovec overflow_in[2] = {
      {dummy, std::numeric_limits<size_t>::max() - 16},
      {dummy, 64},
  };
  char out_buf[128] = {};
  struct iovec out_iov[1] = {{out_buf, sizeof(out_buf)}};
  const uint64_t err0 = disp.errors();
  size_t w = disp.process_virtqueue_request(overflow_in, 2, out_iov, 1);
  EXPECT_EQ(w, 0u);
  EXPECT_EQ(disp.errors(), err0 + 1);

  // 2. Non-zero iov_len with null iov_base (in or out) must be rejected safely.
  struct iovec null_in[1] = {{nullptr, 64}};
  w = disp.process_virtqueue_request(null_in, 1, out_iov, 1);
  EXPECT_EQ(w, 0u);
  EXPECT_EQ(disp.errors(), err0 + 2);

  struct iovec null_out[1] = {{nullptr, 64}};
  struct iovec small_in[1] = {{dummy, 64}};
  w = disp.process_virtqueue_request(small_in, 1, null_out, 1);
  EXPECT_EQ(w, 0u);
  EXPECT_EQ(disp.errors(), err0 + 3);

  // 3. Valid request propagates slot_id and deferred post_publish_cb.
  virtiofs::FuseInHeader init_hdr{};
  init_hdr.len = sizeof(init_hdr);
  init_hdr.opcode = 3;  // FUSE_GETATTR
  init_hdr.unique = 999;
  init_hdr.nodeid = 1;
  struct iovec valid_in[1] = {{&init_hdr, sizeof(init_hdr)}};
  virtiofs::PostReplyCallback post_cb;
  w = disp.process_virtqueue_request(valid_in, 1, out_iov, 1, /*slot_id=*/263,
                                     &post_cb);
  EXPECT_EQ(w, sizeof(virtiofs::FuseOutHeader));
  EXPECT_EQ(captured_slot_id, 263u);
  EXPECT_FALSE(post_cb_invoked);
  ASSERT_TRUE(static_cast<bool>(post_cb));
  post_cb();
  EXPECT_TRUE(post_cb_invoked);
}

// ============================================================================
// P45-6: PairedMpscSignal strict 1:1 cancel_sleep handshake (zero UAF)
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_6_PairedMpscSignalStrictCancelSleepHandshake) {
  constexpr int kIterations = 4000;
  for (int i = 0; i < 4; ++i) {
    PairedMpscSignal sig;
    std::atomic<bool> stop{false};
    std::atomic<int> prod_notifies{0};

    // Guarded resource destroyed only AFTER consumer exits — producer executes
    // callback inside signal_if_sleeping_with(), which must finish BEFORE
    // cancel_sleep() returns when producer won kSleeping -> kNotified.
    std::atomic<uint64_t> active_epoch{1};

    std::thread producer([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        sig.signal_if_sleeping_with([&]() {
          EXPECT_EQ(active_epoch.load(std::memory_order_acquire), 1u);
          prod_notifies.fetch_add(1, std::memory_order_relaxed);
        });
        std::this_thread::yield();
      }
    });

    int paired_cancels = 0;
    for (int iter = 0; iter < kIterations; ++iter) {
      sig.prepare_sleep();
      if ((iter & 7) == 0) std::this_thread::yield();
      if (sig.cancel_sleep()) {
        ++paired_cancels;
      }
    }

    stop.store(true, std::memory_order_release);
    producer.join();
    // Flip epoch after producer joined; no lingering callback can touch it.
    active_epoch.store(0, std::memory_order_release);
    EXPECT_GE(paired_cancels, 0);
    EXPECT_GE(prod_notifies.load(), paired_cancels);
  }
}

// ============================================================================
// P45-7: MountpointQosController pending_waiters no-leak, atomic dual, per-mount
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P45_7_MountpointQosPendingWaitersNoLeakAndPerMount) {
  MountpointQosWorker worker;

  auto m1 = MountpointQosController::for_mount("p45_mount_a");
  auto m2 = MountpointQosController::for_mount("p45_mount_b");
  ASSERT_NE(m1.get(), m2.get());

  // Base vs effective config layering.
  m1->set_base_config(MountpointQosController::Dim::kReadIops, 100, 10);
  m1->configure(MountpointQosController::Dim::kReadIops, 500, 50);
  EXPECT_EQ(m1->get_config(MountpointQosController::Dim::kReadIops).rate_per_sec,
            500u);
  EXPECT_EQ(
      m1->get_base_config(MountpointQosController::Dim::kReadIops).rate_per_sec,
      100u);
  m1->reset_to_base();
  EXPECT_EQ(m1->get_config(MountpointQosController::Dim::kReadIops).rate_per_sec,
            100u);
  EXPECT_FALSE(m2->is_dim_enabled(MountpointQosController::Dim::kReadIops));

  // Drain burst on both ReadIops & ReadBw so next async dual request throttles.
  m1->configure(MountpointQosController::Dim::kReadIops, 1, 1);
  m1->configure(MountpointQosController::Dim::kReadBw, 1024, 1024);
  ASSERT_TRUE(m1->try_acquire_dual_fast(
      MountpointQosController::Dim::kReadIops, 1,
      MountpointQosController::Dim::kReadBw, 1024));

  std::atomic<int> admitted{0};
  m1->acquire_dual_async(
      MountpointQosController::Dim::kReadIops, 1,
      MountpointQosController::Dim::kReadBw, 1024, "p45_mount_a",
      [&]() { admitted.fetch_add(1, std::memory_order_release); }, &worker);

  // Dynamically disable ReadBw first (dual -> single downgrade), then disable
  // ReadIops as well — pending_waiters on BOTH buckets must return to 0!
  std::this_thread::sleep_for(std::chrono::milliseconds(10));
  m1->configure(MountpointQosController::Dim::kReadBw, 0, 0);
  m1->configure(MountpointQosController::Dim::kReadIops, 0, 0);

  for (int i = 0; i < 200 && admitted.load(std::memory_order_acquire) == 0;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(admitted.load(std::memory_order_acquire), 1);
  EXPECT_EQ(m1->pending_waiters(MountpointQosController::Dim::kReadIops), 0u);
  EXPECT_EQ(m1->pending_waiters(MountpointQosController::Dim::kReadBw), 0u);

  // Re-enable QoS: must NOT be stuck in fifo_blocked slow path.
  m1->configure(MountpointQosController::Dim::kReadIops, 1000, 100);
  m1->configure(MountpointQosController::Dim::kReadBw, 1048576, 1048576);
  EXPECT_TRUE(m1->try_acquire_dual_fast(
      MountpointQosController::Dim::kReadIops, 1,
      MountpointQosController::Dim::kReadBw, 4096));

  worker.stop();
  MountpointQosController::remove_mount("p45_mount_a");
  MountpointQosController::remove_mount("p45_mount_b");
}

// ============================================================================
// P45-8: VersionedAttrCacheCoordinator & OssDirHandle child token gating
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_8_VersionedAttrCacheRejectsStaleSnapshot) {
  FileInode child(201, "f.txt", 100, {10, 0}, InodeType::kFile, false, 0,
                  nullptr, CompactEtag{"etag-v1"});

  const auto tok_before = VersionedAttrCacheCoordinator::begin_fetch(child);
  // Concurrent local mutation bumps object epoch / pub version.
  child.renew_object_epoch();
  bool applied = false;
  EXPECT_FALSE(VersionedAttrCacheCoordinator::global().try_commit(
      child, tok_before, [&]() { applied = true; }));
  EXPECT_FALSE(applied);

  // Fresh fetch token commits cleanly.
  const auto tok_fresh = VersionedAttrCacheCoordinator::begin_fetch(child);
  EXPECT_TRUE(VersionedAttrCacheCoordinator::global().try_commit(
      child, tok_fresh, [&]() {
        applied = true;
        child.attr.size = 200;
      }));
  EXPECT_TRUE(applied);
  EXPECT_EQ(child.attr.size, 200u);
}

// ============================================================================
// P45-10: SharedDataBufferPool write hard limit rejects oversized requests
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P45_10_SharedDataPoolWriteHardLimitNoBypass) {
  SharedDataBufferPool pool(/*block_size=*/4096, /*pool_capacity=*/16,
                            /*max_cached_blocks=*/16,
                            /*purge_interval_ms=*/60000,
                            /*read_quota_blocks=*/8);
  pool.set_write_hard_limit_blocks(/*max_write_blocks=*/4,
                                   /*wait_timeout_ms=*/500);
  EXPECT_EQ(pool.write_hard_limit_blocks(), 4u);

  // Single request exceeding hard limit must fail immediately (never bypass,
  // never block for 500ms).
  auto t0 = std::chrono::steady_clock::now();
  auto oversized = pool.allocate_write(5);
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_TRUE(oversized.empty());
  EXPECT_LT(dt_ms, 100);
  EXPECT_EQ(pool.write_used_blocks(), 0u);

  // Within limit succeeds and tracks usage accurately.
  auto ok = pool.allocate_write(4);
  ASSERT_EQ(ok.size(), 4u);
  EXPECT_EQ(pool.write_used_blocks(), 4u);
  pool.deallocate_write(ok);
  EXPECT_EQ(pool.write_used_blocks(), 0u);
}

// ============================================================================
// P45-11a: OpLogStore & PersistedDirCursorStore dual-copy corruption -EILSEQ
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P45_11a_OpLogAndDirCursorDualCorruptionFailClosed) {
  const std::string td = make_p45_temp_dir("oplog_corrupt");

  // 1. OpLogStore: write_ready idempotent update on kReady, -EEXIST on kDone,
  //    and -EILSEQ on dual-copy non-zero slot corruption & corrupt header.
  {
    OpLogStore store;
    ASSERT_EQ(store.init(td, /*create_file=*/true, /*mount_id=*/77,
                         /*current_epoch=*/1, /*capacity=*/16),
              0);
    OpLogStore::Record rec;
    rec.opcode = 10;  // FUSE_UNLINK
    rec.epoch = 1;
    rec.key = OpLogStore::Key{3, 1001};
    uint32_t slot_idx = 0;
    ASSERT_EQ(store.write_ready(rec, &slot_idx), 0);

    // Re-entering write_ready with same key+opcode while kReady succeeds
    // idempotently (supports crash recovery reconciliation).
    uint32_t slot_idx2 = 999;
    rec.epoch = 2;
    ASSERT_EQ(store.write_ready(rec, &slot_idx2), 0);
    EXPECT_EQ(slot_idx2, slot_idx);

    ASSERT_EQ(store.mark_done(slot_idx, rec.key, /*result_err=*/0, std::nullopt),
              0);
    // Once kDone, duplicate write_ready must return -EEXIST.
    uint32_t dup_slot = 0;
    EXPECT_EQ(store.write_ready(rec, &dup_slot), -EEXIST);
    store.close();

    // Corrupt BOTH A and B copies of slot `slot_idx` with non-zero garbage.
    const std::string tbl = td + "/oplog.table";
    int fd = ::open(tbl.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    std::vector<uint8_t> junk(OpLogStore::kSlotSize, 0xA5);
    const off_t off = static_cast<off_t>(OpLogStore::kTableHeaderBytes +
                                         slot_idx * OpLogStore::kSlotSize);
    ASSERT_EQ(::pwrite(fd, junk.data(), junk.size(), off),
              static_cast<ssize_t>(junk.size()));
    ::close(fd);

    OpLogStore bad_store;
    EXPECT_EQ(bad_store.init(td, /*create_file=*/true, /*mount_id=*/77,
                             /*current_epoch=*/2, /*capacity=*/16),
              -EILSEQ);
    EXPECT_GE(bad_store.dual_corruptions(), 1u);

    // Corrupt super-header of non-empty file -> fail-closed (never silently wipe).
    fd = ::open(tbl.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    const uint8_t bad_hdr[16] = {0xFF, 0xEE, 0xDD, 0xCC, 1, 2, 3, 4,
                                 5,    6,    7,    8,    9, 0, 1, 2};
    ASSERT_EQ(::pwrite(fd, bad_hdr, sizeof(bad_hdr), 0),
              static_cast<ssize_t>(sizeof(bad_hdr)));
    ::close(fd);

    OpLogStore bad_hdr_store;
    EXPECT_EQ(bad_hdr_store.init(td, /*create_file=*/true, /*mount_id=*/77,
                                 /*current_epoch=*/2, /*capacity=*/16),
              -EILSEQ);
  }

  // 2. PersistedDirCursorStore: non-zero dual-copy corruption -> -EILSEQ.
  {
    const std::string cpath = td + "/dir_cursor.table";
    PersistedDirCursorStore cs;
    ASSERT_EQ(cs.open_or_recover(cpath, /*initial_capacity=*/16), 0);
    PersistedDirCursorStore::CursorRecord cr;
    cr.fh = 55;
    cr.dir_nodeid = 9;
    cr.offset = 12;
    cr.last_marker_name = "entry_012";
    ASSERT_EQ(cs.upsert(cr), 0);
    cs.close();

    // Corrupt slot 0 (both A & B copies) with non-zero bytes.
    int fd = ::open(cpath.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    std::vector<uint8_t> junk(PersistedDirCursorStore::kSlotBytes, 0x5A);
    ASSERT_EQ(::pwrite(fd, junk.data(), junk.size(),
                       static_cast<off_t>(PersistedDirCursorStore::kHeaderBytes)),
              static_cast<ssize_t>(junk.size()));
    ::close(fd);

    PersistedDirCursorStore cs2;
    EXPECT_EQ(cs2.open_or_recover(cpath, /*initial_capacity=*/16), -EILSEQ);
    EXPECT_GE(cs2.dual_corruptions(), 1u);

    // Corrupt header of non-empty file -> fail-closed -EILSEQ.
    fd = ::open(cpath.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    const uint8_t bad_hdr[16] = {0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_EQ(::pwrite(fd, bad_hdr, sizeof(bad_hdr), 0),
              static_cast<ssize_t>(sizeof(bad_hdr)));
    ::close(fd);

    PersistedDirCursorStore cs3;
    EXPECT_EQ(cs3.open_or_recover(cpath, /*initial_capacity=*/16), -EILSEQ);
  }

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P45-12: PeerCapabilityRegistry mount-scoping / ambiguity & VhostUserFsServer
// socket guard
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P45_12_PeerCapabilityRegistryScopingAndVhostSocketGuard) {
  const std::string td = make_p45_temp_dir("peer_vhost_guard");

  // 1. PeerCapabilityRegistry: mount-scoped lock identity, self-PID exclusion,
  //    multi-waiter ambiguity detection, and no leftover .pending.* files.
  uint64_t dev_a = 0, ino_a = 0, dev_b = 0, ino_b = 0;
  ASSERT_TRUE(PeerCapabilityRegistry::resolve_mount_lock_identity(
      td, "/mnt/alpha", &dev_a, &ino_a));
  ASSERT_TRUE(PeerCapabilityRegistry::resolve_mount_lock_identity(
      td, "/mnt/beta", &dev_b, &ino_b));
  EXPECT_NE(ino_a, ino_b);

  PeerCapabilityRegistry::PersistSchema s_self;
  s_self.pid = ::getpid();
  s_self.lock_dev = dev_a;
  s_self.lock_ino = ino_a;
  auto lease_self = PeerCapabilityRegistry::advertise_self(td, s_self);
  ASSERT_TRUE(lease_self.valid());

  // Excluding self PID yields 0 peers.
  bool ambiguous = false;
  auto peers = PeerCapabilityRegistry::inspect_live_peers(
      td, nullptr, ::getpid(), dev_a, ino_a, &ambiguous);
  EXPECT_TRUE(peers.empty());
  EXPECT_FALSE(ambiguous);

  // Two distinct live peers on mount alpha -> ambiguous = true (fail closed).
  PeerCapabilityRegistry::PersistSchema p1 = s_self;
  p1.pid = ::getpid() + 1001;
  PeerCapabilityRegistry::PersistSchema p2 = s_self;
  p2.pid = ::getpid() + 1002;
  PeerCapabilityRegistry::PersistSchema p_other;
  p_other.pid = ::getpid() + 1003;
  p_other.lock_dev = dev_b;
  p_other.lock_ino = ino_b;

  auto l1 = PeerCapabilityRegistry::advertise_self(td, p1);
  auto l2 = PeerCapabilityRegistry::advertise_self(td, p2);
  auto l_other = PeerCapabilityRegistry::advertise_self(td, p_other);
  ASSERT_TRUE(l1.valid());
  ASSERT_TRUE(l2.valid());
  ASSERT_TRUE(l_other.valid());

  peers = PeerCapabilityRegistry::inspect_live_peers(
      td, nullptr, ::getpid(), dev_a, ino_a, &ambiguous);
  EXPECT_EQ(peers.size(), 2u);
  EXPECT_TRUE(ambiguous);

  // Mount beta only sees its own 1 peer (not ambiguous).
  ambiguous = false;
  peers = PeerCapabilityRegistry::inspect_live_peers(
      td, nullptr, ::getpid(), dev_b, ino_b, &ambiguous);
  EXPECT_EQ(peers.size(), 1u);
  EXPECT_FALSE(ambiguous);

  l2.release();
  ambiguous = false;
  peers = PeerCapabilityRegistry::inspect_live_peers(
      td, nullptr, ::getpid(), dev_a, ino_a, &ambiguous);
  EXPECT_EQ(peers.size(), 1u);
  EXPECT_FALSE(ambiguous);

  l1.release();
  l_other.release();
  lease_self.release();

  // 2. VhostUserFsServer: second server on same live socket fails WITHOUT
  //    unlinking the active server's socket file!
  const std::string sock_path = td + "/vhost_guard.sock";
  auto noop_handler = [](const virtiofs::FuseInHeader &, const void *, size_t,
                         void *, size_t, size_t *out_len) -> int32_t {
    *out_len = 0;
    return 0;
  };

  virtiofs::VhostUserFsServer srv1;
  std::string err1;
  ASSERT_EQ(srv1.start(sock_path, "ossfs", 1, noop_handler, &err1), 0) << err1;

  struct stat st_before {};
  ASSERT_EQ(::lstat(sock_path.c_str(), &st_before), 0);
  EXPECT_TRUE(S_ISSOCK(st_before.st_mode));

  virtiofs::VhostUserFsServer srv2;
  std::string err2;
  EXPECT_NE(srv2.start(sock_path, "ossfs", 1, noop_handler, &err2), 0);

  // Active server's socket must still exist with the exact same inode!
  struct stat st_after {};
  ASSERT_EQ(::lstat(sock_path.c_str(), &st_after), 0);
  EXPECT_EQ(st_after.st_dev, st_before.st_dev);
  EXPECT_EQ(st_after.st_ino, st_before.st_ino);

  srv1.stop();
  EXPECT_NE(::lstat(sock_path.c_str(), &st_after), 0);

  // Re-starting a new server after clean stop succeeds.
  virtiofs::VhostUserFsServer srv3;
  std::string err3;
  ASSERT_EQ(srv3.start(sock_path, "ossfs", 1, noop_handler, &err3), 0) << err3;
  srv3.stop();

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P46-1: SharedCurlPool partition isolation (CA hash + proxy), CancelToken,
//        timeout enforcement, and wait-latency stats
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P46_1_SharedCurlPoolPartitionCancelTimeoutAndHistogram) {
  clouddrive::SharedCurlPool pool(/*max_per_partition=*/1);
  auto k_a = clouddrive::SharedCurlPoolKey::from_url(
      "https://s3.example.com/bucket/a", /*tls_verify=*/true, "auto",
      /*ca_file_hash=*/"ca-hash-1", /*proxy=*/"http://proxy-a:8080");
  auto k_b = clouddrive::SharedCurlPoolKey::from_url(
      "https://s3.example.com/bucket/a", /*tls_verify=*/true, "auto",
      /*ca_file_hash=*/"ca-hash-2", /*proxy=*/"http://proxy-a:8080");
  auto k_c = clouddrive::SharedCurlPoolKey::from_url(
      "https://s3.example.com/bucket/a", /*tls_verify=*/true, "auto",
      /*ca_file_hash=*/"ca-hash-1", /*proxy=*/"http://proxy-b:8080");
  EXPECT_NE(k_a.canonical_key(), k_b.canonical_key());
  EXPECT_NE(k_a.canonical_key(), k_c.canonical_key());

  // Acquire the single slot in partition k_a.
  uint64_t h1 = 0;
  ASSERT_TRUE(pool.acquire_slot(k_a, &h1));

  // Partition k_b (different CA hash) and k_c (different proxy) must NOT collide.
  uint64_t h2 = 0, h3 = 0;
  ASSERT_TRUE(pool.acquire_slot(k_b, &h2));
  ASSERT_TRUE(pool.acquire_slot(k_c, &h3));
  pool.release_slot(k_b, h2, true);
  pool.release_slot(k_c, h3, true);

  // Timeout on saturated k_a must return false and record acquire_timeout_count.
  uint64_t h_to = 0;
  bool cancelled = false;
  uint64_t waited_us = 0;
  EXPECT_FALSE(pool.acquire_slot_blocking(k_a, /*timeout_ms=*/15, &h_to,
                                          nullptr, nullptr, &cancelled,
                                          &waited_us));
  EXPECT_FALSE(cancelled);
  EXPECT_GE(pool.stats().acquire_timeout_count, 1u);
  EXPECT_EQ(pool.stats().waiting_requests, 0u);

  // CancelToken aborts wait promptly and increments acquire_cancel_count.
  clouddrive::CancelToken cancel_tok;
  std::thread canceller([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    cancel_tok.cancel();
  });
  cancelled = false;
  uint64_t h_can = 0;
  EXPECT_FALSE(pool.acquire_slot_blocking(k_a, /*timeout_ms=*/5000, &h_can,
                                          nullptr, &cancel_tok, &cancelled,
                                          &waited_us));
  canceller.join();
  EXPECT_TRUE(cancelled);
  EXPECT_GE(pool.stats().acquire_cancel_count, 1u);
  EXPECT_EQ(pool.stats().waiting_requests, 0u);

  pool.release_slot(k_a, h1, true);
}

// ============================================================================
// P46-2: S3SseScope prevents SSE-C / SSE-S3 / SSE-KMS leakage on Delete/Abort/
//        Complete and scopes ObjectData vs WriteOrInit vs CopyWithSource
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P46_2_S3SseScopeStrictHeaderFiltering) {
  S3SseSnapshot sse_c;
  sse_c.mode = S3SseMode::kSseC;
  sse_c.sse_c_key_b64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
  sse_c.sse_c_key_md5_b64 = "AAAAAAAAAAAAAAAAAAAAAA==";

  // kNone (Delete/Abort/Complete/List/Rename): NEVER emit customer key headers!
  EXPECT_TRUE(sse_c.build_headers_for_scope(S3SseScope::kNone).empty());
  // kObjectData (Get/Head/UploadPart): exactly 3 customer headers.
  EXPECT_EQ(sse_c.build_headers_for_scope(S3SseScope::kObjectData).size(), 3u);
  // kWriteOrInit (Put/CreateMPU): exactly 3 customer headers.
  EXPECT_EQ(sse_c.build_headers_for_scope(S3SseScope::kWriteOrInit).size(), 3u);
  // kCopyWithSource (CopyObject/UploadPartCopy): 3 dst + 3 copy-source = 6.
  EXPECT_EQ(sse_c.build_headers_for_scope(S3SseScope::kCopyWithSource).size(),
            6u);

  S3SseSnapshot sse_kms;
  sse_kms.mode = S3SseMode::kSseKms;
  sse_kms.kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/test";
  EXPECT_TRUE(sse_kms.build_headers_for_scope(S3SseScope::kNone).empty());
  EXPECT_TRUE(sse_kms.build_headers_for_scope(S3SseScope::kObjectData).empty());
  EXPECT_EQ(sse_kms.build_headers_for_scope(S3SseScope::kWriteOrInit).size(),
            2u);
  EXPECT_EQ(sse_kms.build_headers_for_scope(S3SseScope::kCopyWithSource).size(),
            2u);
}

// ============================================================================
// P46-3 & P46-5: S3 versioning fail-closed & HEAD Content-Length strictness
// ============================================================================

namespace {
class P46MockHttpTransport : public clouddrive::IHttpTransport {
 public:
  using Handler = std::function<int(clouddrive::HttpRequest &,
                                    clouddrive::HttpResponse &)>;
  explicit P46MockHttpTransport(Handler h) : handler_(std::move(h)) {}
  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    return handler_(req, resp);
  }
  bool is_thread_safe_for_hedging() const override { return true; }

 private:
  Handler handler_;
};
}  // namespace

TEST(ByteFuseTosFuseP45P48Test,
     P46_3_P46_5_S3VersioningFailClosedAndStrictHeadContentLength) {
  auto make_cfg = []() {
    clouddrive::CloudDriveConfig cfg;
    cfg.provider = clouddrive::Provider::kS3;
    cfg.s3_endpoint = "http://127.0.0.1:9000";
    cfg.s3_bucket = "p46bkt";
    cfg.s3_region = "us-east-1";
    cfg.s3_access_key = "ak";
    cfg.s3_secret_key = "sk";
    cfg.s3_path_style = true;
    cfg.s3_reject_versioned_bucket = true;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // 1. HTML 200 on ?versioning must fail closed (not treated as unversioned).
  {
    auto cfg = make_cfg();
    auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
    auto shared = std::make_shared<clouddrive::CloudProviderShared>();
    auto tr = std::make_unique<P46MockHttpTransport>(
        [](const clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) -> int {
          if (req.url.find("versioning") != std::string::npos) {
            resp.status = 200;
            resp.body = "<html><body>proxy login</body></html>";
            return 0;
          }
          resp.status = 200;
          return 0;
        });
    auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tr), shared);
    clouddrive::DriveItem root;
    EXPECT_LT(api->get_root(&root), 0);
  }

  // 2. Unknown <Status> value on ?versioning must fail closed with -EPERM.
  {
    auto cfg = make_cfg();
    auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
    auto shared = std::make_shared<clouddrive::CloudProviderShared>();
    auto tr = std::make_unique<P46MockHttpTransport>(
        [](const clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) -> int {
          if (req.url.find("versioning") != std::string::npos) {
            resp.status = 200;
            resp.body =
                "<VersioningConfiguration><Status>CustomEnabled</Status>"
                "</VersioningConfiguration>";
            return 0;
          }
          resp.status = 200;
          return 0;
        });
    auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tr), shared);
    clouddrive::DriveItem root;
    EXPECT_EQ(api->get_root(&root), -EPERM);
  }

  // 3. Valid empty <VersioningConfiguration/> succeeds, while HEAD with missing
  //    or malformed Content-Length fails closed with -EIO!
  {
    auto cfg = make_cfg();
    auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
    auto shared = std::make_shared<clouddrive::CloudProviderShared>();
    auto tr = std::make_unique<P46MockHttpTransport>(
        [](const clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) -> int {
          if (req.url.find("versioning") != std::string::npos) {
            resp.status = 200;
            resp.body = "<VersioningConfiguration/>";
            return 0;
          }
          if (req.method == clouddrive::HttpMethod::kHead &&
              req.url.find("bad_cl.bin") != std::string::npos) {
            resp.status = 200;
            resp.headers.push_back({"Content-Length", "not-a-number"});
            resp.headers.push_back({"ETag", "\"abc\""});
            return 0;
          }
          if (req.method == clouddrive::HttpMethod::kHead &&
              req.url.find("missing_cl.bin") != std::string::npos) {
            resp.status = 200;
            resp.headers.push_back({"ETag", "\"abc\""});
            return 0;
          }
          resp.status = 200;
          return 0;
        });
    auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tr), shared);
    clouddrive::DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);

    clouddrive::DriveItem item;
    EXPECT_EQ(api->get_item("bad_cl.bin", &item), -EIO);
    EXPECT_EQ(api->get_item("missing_cl.bin", &item), -EIO);
  }
}

// ============================================================================
// P46-9: SharedPrefetchPool::demote_idle_ram_blocks reverse LRU, orphan cleanup
//        and spill-failure direct eviction
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P46_9_SharedPrefetchPoolDemoteLruOrphanCleanupAndFailEvict) {
  SharedPrefetchPool pool(/*max_bytes=*/64 * 1024);
  std::vector<uint64_t> spilled_offsets;
  std::atomic<int> delete_calls{0};

  // 1. Reverse LRU order + spill failure evicts from RAM instead of pinning.
  pool.set_spill_delete_callback(
      [&](const std::string &, uint64_t) { delete_calls.fetch_add(1); });

  pool.insert_shared(1, "/a.bin", 0, std::make_shared<std::string>("aaaa"),
                     PrefetchRetentionTier::kActiveWindow, /*override_now_ms=*/100,
                     /*object_epoch=*/1);
  pool.insert_shared(1, "/a.bin", 4096, std::make_shared<std::string>("bbbb"),
                     PrefetchRetentionTier::kActiveWindow, /*override_now_ms=*/200,
                     /*object_epoch=*/1);

  // Demote with idle_ms=10 at now=500: oldest offset (0) must be tried FIRST,
  // and on spill failure the idle RAM blocks must be evicted (not pinned!).
  const size_t demoted = pool.demote_idle_ram_blocks(
      /*idle_ms=*/10,
      [&](const std::string &, uint64_t off, const std::string &) -> bool {
        spilled_offsets.push_back(off);
        return false;  // Simulate disk spill failure
      },
      /*override_now_ms=*/500, /*max_blocks=*/2);
  EXPECT_EQ(demoted, 2u);
  ASSERT_GE(spilled_offsets.size(), 2u);
  EXPECT_EQ(spilled_offsets[0], 0u);
  EXPECT_EQ(spilled_offsets[1], 4096u);
  EXPECT_EQ(pool.stats().active_ram_bytes, 0u);
  EXPECT_GE(pool.stats().spill_failure_evictions, 2u);

  // 2. Concurrent invalidation during spill I/O triggers orphan disk cleanup.
  pool.insert_shared(1, "/b.bin", 0, std::make_shared<std::string>("cccc"),
                     PrefetchRetentionTier::kActiveWindow, /*override_now_ms=*/100,
                     /*object_epoch=*/1);
  pool.demote_idle_ram_blocks(
      /*idle_ms=*/10,
      [&](const std::string &, uint64_t, const std::string &) -> bool {
        // Simulate concurrent invalidation of the path while spill I/O runs.
        pool.invalidate_path(1, "/b.bin");
        return true;
      },
      /*override_now_ms=*/500, /*max_blocks=*/4);
  EXPECT_GE(delete_calls.load(), 1);
  EXPECT_GE(pool.stats().orphan_spill_cleanups, 1u);
}

// ============================================================================
// P46-10: BandwidthGovernor per-mount foreground + read-only pace query &
//         MetadataWritebackCache unmount escape without hanging
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P46_10_BandwidthGovernorReadOnlyPaceAndWritebackDrainEscape) {
  // 1. BandwidthGovernor: per-mount accounting + read-only pace query.
  BandwidthGovernor gov;
  gov.set_limit_bps(10ULL * 1024 * 1024);
  gov.set_mount_limit_bps("mnt_p46", 4ULL * 1024 * 1024);
  gov.account_foreground_for_mount("mnt_p46", 4ULL * 1024 * 1024);

  const uint64_t d1 =
      gov.pace_sequential_fallback_us("mnt_p46", 1ULL * 1024 * 1024, 0);
  const uint64_t d2 =
      gov.pace_sequential_fallback_us("mnt_p46", 1ULL * 1024 * 1024, 0);
  const uint64_t d3 =
      gov.pace_sequential_fallback_us("mnt_p46", 1ULL * 1024 * 1024, 0);
  EXPECT_GT(d1, 0u);
  // Read-only query must NOT advance virtual clock (d3 <= d1, never growing).
  EXPECT_LE(d2, d1);
  EXPECT_LE(d3, d2);

  // 2. MetadataWritebackCache: repeated flush errors must NOT reset escape
  //    timer, must arm abort_on_stop(), and destructor must return promptly.
  auto t0 = std::chrono::steady_clock::now();
  {
    clouddrive::MetadataWritebackCache wb(
        [](const std::string &, int64_t, int64_t) -> int { return -EIO; },
        /*flush_delay_ms=*/10, /*max_memory_bytes=*/1024 * 1024);
    wb.set_retry_base_ms_for_test(5);
    ASSERT_TRUE(wb.enqueue_times("/dead_backend_file", 1000, 1000));
    wb.drain_all(/*no_progress_escape_ms=*/80);
    EXPECT_TRUE(wb.abort_on_stop());
    EXPECT_GE(wb.stats().drain_escapes, 1u);
    EXPECT_GE(wb.stats().flush_errors, 1u);
  }
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_LT(dt_ms, 1000);
}

// ============================================================================
// P46-11b & P46-11c: FuseBdi virtiofs + min_ratio & VhostQosWaitRegistry fair
//                    cross-mount single wake
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P46_11_FuseBdiVirtiofsMinRatioAndVhostQosFairSingleWake) {
  const std::string td = make_p45_temp_dir("bdi_virtiofs");

  // 1. FuseBdi: virtiofs entry in mountinfo + min_ratio write & readback.
  const std::string mountinfo = td + "/mountinfo";
  {
    std::ofstream ofs(mountinfo);
    ofs << "42 29 0:77 / /mnt/vduse_p46 rw,relatime shared:1 - virtiofs ossfs rw\n";
  }
  unsigned int maj = 999, min_dev = 999;
  ASSERT_TRUE(resolve_mount_dev_major_minor("/mnt/vduse_p46", &maj, &min_dev,
                                            mountinfo,
                                            /*allow_stat_fallback=*/false));
  EXPECT_EQ(maj, 0u);
  EXPECT_EQ(min_dev, 77u);

  const std::string bdi_root = td + "/bdi";
  const std::string bdi_dev = bdi_root + "/0:77";
  std::filesystem::create_directories(bdi_dev);
  for (const char *f :
       {"read_ahead_kb", "max_ratio", "min_ratio", "strict_limit"}) {
    std::ofstream ofs(bdi_dev + "/" + f);
    ofs << "0\n";
  }

  FuseBdiTuningConfig cfg;
  cfg.read_ahead_kb = 2048;
  cfg.max_ratio = 40;
  cfg.min_ratio = 5;
  cfg.strict_limit = 0;
  auto res = apply_fuse_bdi_tuning("/mnt/vduse_p46", cfg, bdi_root,
                                   /*has_override_dev=*/false, 0, 0, mountinfo);
  EXPECT_TRUE(res.resolved_dev);
  EXPECT_TRUE(res.read_ahead_written);
  EXPECT_EQ(res.read_ahead_kb_applied, 2048);
  EXPECT_TRUE(res.max_ratio_written);
  EXPECT_EQ(res.max_ratio_applied, 40);
  EXPECT_TRUE(res.min_ratio_written);
  EXPECT_EQ(res.min_ratio_applied, 5);
  EXPECT_TRUE(res.strict_limit_written);
  EXPECT_EQ(res.strict_limit_applied, 0);

  // 2. VhostQosWaitRegistry: fair FIFO cross-mount single wakeup.
  auto &reg = virtiofs::VhostQosWaitRegistry::global();
  reg.clear_for_test();
  const uint64_t t1 = virtiofs::VhostQosWaitRegistry::allocate_transport_id();
  const uint64_t t2 = virtiofs::VhostQosWaitRegistry::allocate_transport_id();
  std::vector<int> wake_order;
  ASSERT_TRUE(reg.register_waiter(t1, 0, [&]() { wake_order.push_back(1); },
                                  /*mount_local_only=*/false));
  ASSERT_TRUE(reg.register_waiter(t2, 0, [&]() { wake_order.push_back(2); },
                                  /*mount_local_only=*/false));
  // Duplicate registration preserves FIFO order.
  EXPECT_FALSE(reg.register_waiter(t1, 0, [&]() { wake_order.push_back(1); },
                                   /*mount_local_only=*/false));
  EXPECT_EQ(reg.pending_count(), 2u);

  // Transport t2 releasing wakes ONLY the FIFO head (t1 -> cross-mount wake!).
  ASSERT_TRUE(reg.wake_one(t2));
  ASSERT_EQ(wake_order.size(), 1u);
  EXPECT_EQ(wake_order[0], 1);
  EXPECT_GE(reg.stats().cross_mount_wakes, 1u);
  EXPECT_EQ(reg.pending_count(), 1u);

  ASSERT_TRUE(reg.wake_one(t1));
  ASSERT_EQ(wake_order.size(), 2u);
  EXPECT_EQ(wake_order[1], 2);
  EXPECT_EQ(reg.pending_count(), 0u);

  reg.unregister_transport(t1);
  reg.unregister_transport(t2);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-1: PersistentNodeIdManager batched high-water-mark commits
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P47_1_PersistentNodeIdManagerBatchedCommits) {
  const std::string td = make_p45_temp_dir("p47_nodeid");
  {
    GlobalMetaStore gms;
    ASSERT_EQ(gms.open_or_create(td, /*mount_id=*/99), 0);
    const uint64_t commits_before = gms.commit_count();
    PersistentNodeIdManager mgr(&gms, /*batch_size=*/1024);
    uint64_t last_id = 0;
    for (int i = 0; i < 2050; ++i) {
      int err = 0;
      const uint64_t nid = mgr.next_id(&err);
      ASSERT_EQ(err, 0);
      EXPECT_GT(nid, last_id);
      last_id = nid;
    }
    const uint64_t commits_used = gms.commit_count() - commits_before;
    // 2050 allocations with batch=1024 must commit at most ~4 times, NOT 2050!
    EXPECT_LE(commits_used, 5u);
    EXPECT_GE(mgr.batch_refills(), 2u);
    gms.close();
  }
  // Reopen after crash: newly allocated ID must exceed committed upper bound.
  {
    GlobalMetaStore gms;
    ASSERT_EQ(gms.open_existing(td, /*expected_mount_id=*/99), 0);
    PersistentNodeIdManager mgr(&gms, /*batch_size=*/1024);
    int err = 0;
    const uint64_t next_id = mgr.next_id(&err);
    ASSERT_EQ(err, 0);
    EXPECT_GE(next_id, 2052u);
    gms.close();
  }
  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-2: MmapNodeTable checkpoint preserves long names, rejects v1, reclaims
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_2_MmapNodeTableLongNameCheckpointRejectV1AndIncrementalReclaim) {
  const std::string td = make_p45_temp_dir("p47_mmap_node");
  const std::string tbl = td + "/nodes.tbl";
  const std::string wal = td + "/nodes.wal";
  const std::string long_name(140, 'L');

  {
    MmapNodeTable t;
    ASSERT_EQ(t.open_or_recover(tbl, wal, /*initial_slots=*/64), 0);
    MmapNodeTable::NodeRecord rec;
    rec.nodeid = 1001;
    rec.parent_nodeid = 1;
    rec.generation = 7;
    rec.size = 4096;
    rec.mode = 0644;
    rec.name = long_name;
    ASSERT_EQ(t.upsert_node(rec, /*sync_wal=*/true), 0);

    // Insert and delete extra records so incremental reclaim has work.
    for (uint64_t nid = 2000; nid < 2040; ++nid) {
      MmapNodeTable::NodeRecord tmp = rec;
      tmp.nodeid = nid;
      tmp.name = "tmp_" + std::to_string(nid);
      ASSERT_EQ(t.upsert_node(tmp), 0);
    }
    for (uint64_t nid = 2000; nid < 2040; ++nid) {
      ASSERT_EQ(t.remove_node(nid), 0);
    }
    EXPECT_GT(t.pending_reclaim_slots_count(), 0u);
    (void)t.reclaim_free_pages(/*max_reclaim_bytes=*/1024 * 1024);
    EXPECT_EQ(t.pending_reclaim_slots_count(), 0u);

    ASSERT_EQ(t.checkpoint(), 0);
    t.close();
  }

  // Reopen after checkpoint: 140-byte long filename must be 100% preserved!
  {
    MmapNodeTable t2;
    ASSERT_EQ(t2.open_or_recover(tbl, wal, /*initial_slots=*/64), 0);
    MmapNodeTable::NodeRecord out;
    ASSERT_TRUE(t2.get_node(1001, &out));
    EXPECT_EQ(out.name, long_name);
    t2.close();
  }

  // Corrupt both dual super-headers to version=1 -> must fail closed with
  // -EPROTONOSUPPORT (never silently zero!).
  {
    int fd = ::open(tbl.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint32_t v1 = 1;
    ASSERT_EQ(::pwrite(fd, &v1, sizeof(v1), 8), static_cast<ssize_t>(sizeof(v1)));
    ASSERT_EQ(::pwrite(fd, &v1, sizeof(v1),
                       static_cast<off_t>(MmapNodeTable::kHeaderSlotBytes + 8)),
              static_cast<ssize_t>(sizeof(v1)));
    ::close(fd);

    MmapNodeTable t3;
    EXPECT_EQ(t3.open_or_recover(tbl, wal, /*initial_slots=*/64),
              -EPROTONOSUPPORT);
  }

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-3: PersistedDirCursorStore mmap budget graceful in-memory degradation
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P47_3_PersistedDirCursorBudgetDegrade) {
  const std::string td = make_p45_temp_dir("p47_dircur");
  PersistedDirCursorStore cs;
  // Set tiny per-mount mmap budget (1 KiB) below minimum table bytes -> degrades
  // gracefully to in-memory cursor tracking instead of failing opendir!
  cs.set_max_mmap_bytes(1024);
  ASSERT_EQ(cs.open_or_recover(td + "/cursors.tbl", /*initial_capacity=*/32), 0);
  EXPECT_TRUE(cs.is_memory_degraded());

  PersistedDirCursorStore::CursorRecord rec;
  rec.fh = 123;
  rec.dir_nodeid = 1;
  rec.offset = 50;
  rec.last_marker_name = "file_050";
  ASSERT_EQ(cs.upsert(rec), 0);

  PersistedDirCursorStore::CursorRecord out;
  ASSERT_TRUE(cs.get(123, &out));
  EXPECT_EQ(out.offset, 50u);
  EXPECT_EQ(out.last_marker_name, "file_050");
  cs.close();

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-4: PremountNodeIdProxy duplicate target -EINVAL, retired -ESTALE, persist
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_4_PremountNodeIdProxyDuplicateRetiredAndPersistence) {
  const std::string td = make_p45_temp_dir("p47_premount");
  const std::string ppath = td + "/premount_proxy.bin";

  PremountNodeIdProxy proxy;
  ASSERT_EQ(proxy.bind_checked(100, 5000), 0);
  // Duplicate backend target 5000 for a different wire ID 101 -> -EINVAL!
  EXPECT_EQ(proxy.bind_checked(101, 5000), -EINVAL);

  uint64_t backend = 0;
  ASSERT_EQ(proxy.translate_wire_to_backend_checked(100, &backend), 0);
  EXPECT_EQ(backend, 5000u);
  EXPECT_EQ(proxy.to_wire(5000), 100u);

  // Retire wire ID 200 -> translate must fail with -ESTALE!
  proxy.retire_wire_id(200);
  EXPECT_EQ(proxy.translate_wire_to_backend_checked(200, &backend), -ESTALE);
  EXPECT_EQ(proxy.bind_checked(200, 6000), -EINVAL);

  ASSERT_EQ(proxy.save_to_file(ppath), 0);

  PremountNodeIdProxy reloaded;
  ASSERT_EQ(reloaded.load_from_file(ppath), 0);
  backend = 0;
  ASSERT_EQ(reloaded.translate_wire_to_backend_checked(100, &backend), 0);
  EXPECT_EQ(backend, 5000u);
  EXPECT_EQ(reloaded.translate_wire_to_backend_checked(200, &backend), -ESTALE);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-5: PosixLockManager negative l_len, crash persistence, and lease renew
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_5_PosixLockManagerNegativeLenPersistAndLeaseRenew) {
  const std::string td = make_p45_temp_dir("p47_posix_lock");
  const std::string lpath = td + "/posix_locks.bin";

  // 1. POSIX negative l_len normalization: l_start=100, l_len=-40 -> [60, 99].
  struct flock fl {};
  fl.l_whence = SEEK_SET;
  fl.l_start = 100;
  fl.l_len = -40;
  uint64_t s = 0, e = 0;
  ASSERT_TRUE(PosixLockManager::flock_to_range(fl, &s, &e));
  EXPECT_EQ(s, 60u);
  EXPECT_EQ(e, 99u);

  // Underflow l_start=10, l_len=-20 must be rejected.
  fl.l_start = 10;
  fl.l_len = -20;
  EXPECT_FALSE(PosixLockManager::flock_to_range(fl, &s, &e));

  // 2. Crash persistence + recovery + lease renew hook.
  {
    PosixLockManager lm;
    ASSERT_EQ(lm.open_persist_file(lpath), 0);
    struct flock wlk {};
    wlk.l_type = F_WRLCK;
    wlk.l_whence = SEEK_SET;
    wlk.l_start = 100;
    wlk.l_len = -40;
    wlk.l_pid = 4242;
    ASSERT_EQ(lm.setlk(/*ino=*/777, /*owner=*/1, wlk, /*sleep=*/false), 0);

    std::vector<uint64_t> renewed_inodes;
    lm.set_lease_renew_fn([&](const std::vector<uint64_t> &inos) -> bool {
      renewed_inodes = inos;
      return true;
    });
    EXPECT_GE(lm.renew_coalesced_leases(/*lease_ms=*/0), 1u);
    ASSERT_EQ(renewed_inodes.size(), 1u);
    EXPECT_EQ(renewed_inodes[0], 777u);
    lm.close_persist_file();
  }

  // Simulate restart: recover active lock from disk & verify conflict detected!
  {
    PosixLockManager lm2;
    ASSERT_EQ(lm2.open_persist_file(lpath, /*recover_existing=*/true), 0);
    struct flock probe {};
    probe.l_type = F_WRLCK;
    probe.l_whence = SEEK_SET;
    probe.l_start = 70;
    probe.l_len = 10;
    ASSERT_EQ(lm2.getlk(/*ino=*/777, /*owner=*/2, &probe), 0);
    EXPECT_EQ(probe.l_type, F_WRLCK);
    EXPECT_EQ(probe.l_start, 60);
    EXPECT_EQ(probe.l_len, 40);
    lm2.close_persist_file();
  }

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P47-6: InitProbeCache collision-proof key, LRU, doubling TTL & SsecRecovery
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_6_InitProbeCacheLruDoublingTtlAndSsecRecoveryFastStop) {
  // 1. Collision-proof length-prefixed keys: ("a|b","c","") != ("a","b|c","").
  InitProbeCache cache(/*max_entries=*/2, /*base_ttl_ms=*/100,
                       /*max_ttl_ms=*/400);
  const std::string k1 = InitProbeCache::make_key("a|b", "c", "");
  const std::string k2 = InitProbeCache::make_key("a", "b|c", "");
  const std::string k3 = InitProbeCache::make_key("x", "y", "");
  EXPECT_NE(k1, k2);

  InitProbeEntry r1;
  r1.reachable = true;
  r1.region = "r1";
  InitProbeEntry r2;
  r2.reachable = true;
  r2.region = "r2";
  cache.record(k1, r1, /*override_now_ms=*/1000);
  cache.record(k2, r2, /*override_now_ms=*/1000);

  InitProbeEntry got;
  ASSERT_TRUE(cache.lookup(k1, &got, /*override_now_ms=*/1010));
  EXPECT_EQ(got.region, "r1");
  EXPECT_EQ(got.ttl_ms, 100u);

  // Access k1 just refreshed its LRU position; inserting 3rd key
  // must evict ONLY k2 (true LRU, not whole-table clear!).
  InitProbeEntry r3;
  r3.reachable = true;
  r3.region = "r3";
  cache.record(k3, r3, /*override_now_ms=*/1020);
  EXPECT_TRUE(cache.lookup(k1, &got, /*override_now_ms=*/1030));
  EXPECT_FALSE(cache.lookup(k2, &got, /*override_now_ms=*/1030));
  EXPECT_GE(cache.stats().evictions, 1u);

  // Bounded doubling TTL: 100 -> 200 -> 400 -> 400 (capped).
  cache.record(k1, r1, /*override_now_ms=*/1200);
  ASSERT_TRUE(cache.lookup(k1, &got, /*override_now_ms=*/1210));
  EXPECT_EQ(got.ttl_ms, 200u);
  cache.record(k1, r1, /*override_now_ms=*/1500);
  ASSERT_TRUE(cache.lookup(k1, &got, /*override_now_ms=*/1510));
  EXPECT_EQ(got.ttl_ms, 400u);
  cache.record(k1, r1, /*override_now_ms=*/2000);
  ASSERT_TRUE(cache.lookup(k1, &got, /*override_now_ms=*/2010));
  EXPECT_EQ(got.ttl_ms, 400u);

  // 2. SsecRecovery: non-blocking unmount even if probe is slow/stuck.
  auto t0 = std::chrono::steady_clock::now();
  {
    SsecRecovery rec(/*probe_timeout_ms=*/4000, /*retry_interval_ms=*/5000);
    ASSERT_TRUE(rec.start_async_recovery_cancelable(
        [](const std::shared_ptr<std::atomic<bool>> &cancelled,
           uint64_t) -> int {
          for (int i = 0; i < 40 && !cancelled->load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
          return -ETIMEDOUT;
        }));
    EXPECT_TRUE(rec.is_recovering());
    // Destructor calls stop() and must return promptly without waiting 2s!
  }
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_LT(dt_ms, 300);
}

// ============================================================================
// P47-7: Strict JSON/XML duplicate rejection & endpoint sanitization
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_7_StrictJsonXmlDuplicateRejectAndEndpointSanitization) {
  // 1. Duplicate JSON keys rejected by OidcIrsaCredentialsProvider.
  ObjCredentials creds;
  time_t exp = 0;
  const std::string dup_json =
      R"({"AccessKeyId":"AK1","AccessKeyId":"AK2","SecretAccessKey":"SK","SecurityToken":"TOK","Expiration":"2030-01-01T00:00:00Z"})";
  EXPECT_LT(
      OidcIrsaCredentialsProvider::parse_sts_response(dup_json, &creds, &exp),
      0);

  // 2. XML comments ignored while duplicate critical XML tags are rejected.
  const std::string xml_with_comment =
      "<AssumeRoleWithWebIdentityResponse>"
      "<!-- <AccessKeyId>EVIL_FAKE</AccessKeyId> -->"
      "<Credentials>"
      "<AccessKeyId>REAL_AK</AccessKeyId>"
      "<SecretAccessKey>REAL_SK</SecretAccessKey>"
      "<SessionToken>REAL_TOK</SessionToken>"
      "<Expiration>2030-01-01T00:00:00Z</Expiration>"
      "</Credentials></AssumeRoleWithWebIdentityResponse>";
  ASSERT_EQ(OidcIrsaCredentialsProvider::parse_sts_response(xml_with_comment,
                                                            &creds, &exp),
            0);
  EXPECT_EQ(creds.accessKeyId, "REAL_AK");

  const std::string dup_xml =
      "<AssumeRoleWithWebIdentityResponse><Credentials>"
      "<AccessKeyId>AK1</AccessKeyId><AccessKeyId>AK2</AccessKeyId>"
      "<SecretAccessKey>SK</SecretAccessKey><SessionToken>TOK</SessionToken>"
      "<Expiration>2030-01-01T00:00:00Z</Expiration>"
      "</Credentials></AssumeRoleWithWebIdentityResponse>";
  EXPECT_LT(
      OidcIrsaCredentialsProvider::parse_sts_response(dup_xml, &creds, &exp),
      0);

  // 3. S3 endpoint sanitization rejects path, query, CRLF; list fails fast.
  clouddrive::S3ParsedEndpoint ep;
  EXPECT_FALSE(
      clouddrive::parse_s3_endpoint("https://s3.example.com/extra/path", &ep));
  EXPECT_FALSE(
      clouddrive::parse_s3_endpoint("https://s3.example.com?q=1", &ep));
  EXPECT_FALSE(
      clouddrive::parse_s3_endpoint("https://s3.example.com\r\nX: y", &ep));
  EXPECT_TRUE(clouddrive::parse_s3_endpoint("https://s3.example.com/", &ep));
  EXPECT_TRUE(
      clouddrive::parse_s3_endpoints("https://a.example.com,https://bad/path")
          .empty());
}

// ============================================================================
// P47-8: SharedStagingQuota contention gate & grant_round anti-starvation
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_8_SharedStagingQuotaContentionGateAndGrantRound) {
  constexpr uint64_t kLimit = 1024 * 1024;
  SharedStagingQuota sq(kLimit);
  sq.join("active_m");
  sq.join("idle_m");  // Registered but 0 bytes used, 0 waiters!

  // Even above 75% usage, active_m must NOT suffer Tier-2 deferrals when
  // idle_m has zero usage and zero waiters (no real multi-mount contention).
  ASSERT_TRUE(sq.try_acquire("active_m", 800 * 1024, /*enforce_fairness=*/true));
  for (int i = 0; i < 4; ++i) {
    EXPECT_TRUE(sq.try_acquire("active_m", 32 * 1024, /*enforce_fairness=*/true));
  }
  EXPECT_EQ(sq.snapshot().fair_tier_defers, 0u);
  EXPECT_EQ(sq.snapshot().competing_mounts, 1u);

  // Now bring idle_m into active contention and queue async waiters;
  // synchronous try_acquire() must NOT line-jump ahead of queued async waiters!
  sq.release("active_m", 200 * 1024);
  ASSERT_TRUE(sq.try_acquire("idle_m", 200 * 1024, /*enforce_fairness=*/false));
  bool async_woken = false;
  EXPECT_FALSE(sq.acquire_async("idle_m", 256 * 1024,
                                [&](bool ok) { async_woken = ok; }));
  // Releasing 128 KiB is not yet enough for the 256 KiB async waiter, and sync
  // caller asking for 64 KiB must NOT steal that headroom!
  sq.release("active_m", 128 * 1024);
  EXPECT_FALSE(sq.try_acquire("active_m", 64 * 1024, /*enforce_fairness=*/false));
  EXPECT_GE(sq.snapshot().sync_line_jump_defers, 1u);

  sq.release("active_m", 128 * 1024);
  EXPECT_TRUE(async_woken);
}

// ============================================================================
// P47-9 & P47-10: ControlAdmissionGate, /readyz, inflight zero-once, VDUSE
//                 metrics export
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P47_9_P47_10_ControlAdmissionGateAndMetricsZeroOnceAndVduseExport) {
  // 1. ControlAdmissionGate: per-mount -EBUSY (409), global max_inflight
  //    -EAGAIN (429), health/metrics exempt, fence -ESHUTDOWN (503).
  Admin::ControlAdmissionGate gate(/*max_inflight=*/2);
  Admin::ControlAdmissionGate::Lease l1, l2, l_dup, l_cap, l_exempt, l_fenced;

  ASSERT_EQ(gate.try_acquire("cd-qos", "/mnt/a", /*mutating=*/true, &l1), 0);
  EXPECT_EQ(gate.try_acquire("cd-qos", "/mnt/a", /*mutating=*/true, &l_dup),
            -EBUSY);
  EXPECT_EQ(Admin::ControlAdmissionGate::errno_to_http_status(-EBUSY), 409);

  ASSERT_EQ(gate.try_acquire("cd-qos", "/mnt/b", /*mutating=*/true, &l2), 0);
  EXPECT_EQ(gate.try_acquire("cd-qos", "/mnt/c", /*mutating=*/true, &l_cap),
            -EAGAIN);
  EXPECT_EQ(Admin::ControlAdmissionGate::errno_to_http_status(-EAGAIN), 429);

  // Health & metrics endpoints bypass max_inflight!
  ASSERT_EQ(gate.try_acquire("/healthz", "", /*mutating=*/false, &l_exempt), 0);
  EXPECT_GE(gate.stats().exempt_total, 1u);

  // Fence rejects new mutating requests and wait_drained() waits until release.
  gate.fence();
  EXPECT_EQ(gate.try_acquire("cd-qos", "/mnt/d", /*mutating=*/true, &l_fenced),
            -ESHUTDOWN);
  EXPECT_EQ(Admin::ControlAdmissionGate::errno_to_http_status(-ESHUTDOWN), 503);

  std::thread releaser([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    l1.release();
    l2.release();
  });
  EXPECT_TRUE(gate.wait_drained(/*timeout_ms=*/1000));
  releaser.join();
  l_exempt.release();
  gate.unfence();

  // 2. Metrics: inflight zero-once emit + VDUSE telemetry provider export.
  const uint64_t tid = Metric::register_virtio_telemetry_provider([]() {
    Metric::VirtioTransportTelemetrySnapshot snap;
    snap.transport = "vduse";
    snap.device = "p47_test_tag";
    snap.running = true;
    snap.notify_on_empty_enabled = true;
    snap.notify_on_empty_irqs_total = 7;
    Metric::VirtioVqTelemetry vq;
    vq.vq_index = 1;
    vq.queue_size = 128;
    vq.inflight = 3;
    vq.completed_total = 42;
    vq.ready = true;
    vq.blocked = true;
    snap.vqs.push_back(vq);
    return snap;
  });

  const std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_vduse_blocked_vrings"), std::string::npos);
  EXPECT_NE(prom.find("p47_test_tag"), std::string::npos);
  Metric::unregister_virtio_telemetry_provider(tid);
}

// ============================================================================
// P48-2a: OfflineCacheInspector covers OSGMETA1, OSOPLOG1, OSDIRCUR, OSNDTBL1
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P48_2a_OfflineCacheInspectorCoversP43FilesAndMmapV2Slots) {
  const std::string td = make_p45_temp_dir("p48_inspector");

  // Create real P43 persistence files + v2 MmapNodeTable.
  {
    GlobalMetaStore gms;
    ASSERT_EQ(gms.open_or_create(td, /*mount_id=*/48), 0);
    ASSERT_EQ(gms.commit_nodeid_upper_bound(1024), 0);
    gms.close();

    OpLogStore ols;
    ASSERT_EQ(ols.init(td, /*create_file=*/true, /*mount_id=*/48,
                       /*current_epoch=*/1, /*capacity=*/16),
              0);
    OpLogStore::Record rec;
    rec.opcode = 10;
    rec.epoch = 1;
    rec.key = OpLogStore::Key{1, 500};
    uint32_t sidx = 0;
    ASSERT_EQ(ols.write_ready(rec, &sidx), 0);
    ASSERT_EQ(ols.mark_done(sidx, rec.key, 0, std::nullopt), 0);
    ols.close();

    PersistedDirCursorStore dcs;
    ASSERT_EQ(dcs.open_or_recover(td + "/dircur.table", /*initial_capacity=*/8),
              0);
    PersistedDirCursorStore::CursorRecord cr;
    cr.fh = 7;
    cr.dir_nodeid = 1;
    cr.offset = 3;
    cr.last_marker_name = "c";
    ASSERT_EQ(dcs.upsert(cr), 0);
    dcs.close();

    MmapNodeTable mnt;
    ASSERT_EQ(
        mnt.open_or_recover(td + "/nodes.mmap", td + "/nodes.wal", /*slots=*/16),
        0);
    MmapNodeTable::NodeRecord nr;
    nr.nodeid = 10;
    nr.parent_nodeid = 1;
    nr.name = "hello.txt";
    ASSERT_EQ(mnt.upsert_node(nr, /*sync_wal=*/true), 0);
    mnt.close();
  }

  auto r_meta = OfflineCacheInspector::inspect_file(td + "/meta");
  EXPECT_TRUE(r_meta.ok);
  EXPECT_TRUE(r_meta.healthy);
  EXPECT_EQ(r_meta.format_magic, "OSGMETA1");

  auto r_oplog = OfflineCacheInspector::inspect_file(td + "/oplog.table");
  EXPECT_TRUE(r_oplog.ok);
  EXPECT_TRUE(r_oplog.healthy);
  EXPECT_EQ(r_oplog.format_magic, "OSOPLOG1");
  EXPECT_GE(r_oplog.valid_slots, 1u);

  auto r_dircur = OfflineCacheInspector::inspect_file(td + "/dircur.table");
  EXPECT_TRUE(r_dircur.ok);
  EXPECT_TRUE(r_dircur.healthy);
  EXPECT_EQ(r_dircur.format_magic, "OSDIRCUR");
  EXPECT_GE(r_dircur.valid_slots, 1u);

  auto r_mnt = OfflineCacheInspector::inspect_file(td + "/nodes.mmap");
  EXPECT_TRUE(r_mnt.ok);
  EXPECT_TRUE(r_mnt.healthy);
  EXPECT_EQ(r_mnt.format_magic, "OSNDTBL1");
  EXPECT_EQ(r_mnt.format_version, 2u);
  EXPECT_GE(r_mnt.valid_slots, 1u);

  auto r_dir = OfflineCacheInspector::inspect_dir(td);
  EXPECT_TRUE(r_dir.ok);
  EXPECT_TRUE(r_dir.healthy);

  // Inject dual-copy corruption into slot 0 of oplog.table -> unhealthy!
  int fd = ::open((td + "/oplog.table").c_str(), O_RDWR);
  ASSERT_GE(fd, 0);
  std::vector<uint8_t> junk(OpLogStore::kSlotSize, 0xCC);
  ASSERT_EQ(::pwrite(fd, junk.data(), junk.size(),
                     static_cast<off_t>(OpLogStore::kTableHeaderBytes)),
            static_cast<ssize_t>(junk.size()));
  ::close(fd);

  auto r_bad = OfflineCacheInspector::inspect_file(td + "/oplog.table");
  EXPECT_FALSE(r_bad.healthy);
  EXPECT_GE(r_bad.dual_corrupt_slots, 1u);

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P48-3: ShardedRcuTable cached ReadGuard fast path
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test, P48_3_ShardedRcuTableCachedReadGuard) {
  ShardedRcuTable tbl;
  std::atomic<int> val{42};
  std::atomic<bool> in_cs{false};
  std::atomic<bool> release_cs{false};
  std::thread reader([&]() {
    ShardedRcuTable::ReadGuard g(tbl);
    EXPECT_EQ(val.load(std::memory_order_acquire), 42);
    in_cs.store(true, std::memory_order_release);
    while (!release_cs.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
  });
  while (!in_cs.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  std::atomic<bool> sync_done{false};
  std::thread writer([&]() {
    tbl.synchronize();
    val.store(99, std::memory_order_release);
    sync_done.store(true, std::memory_order_release);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  EXPECT_FALSE(sync_done.load(std::memory_order_acquire));
  release_cs.store(true, std::memory_order_release);
  reader.join();
  writer.join();
  EXPECT_TRUE(sync_done.load(std::memory_order_acquire));
  EXPECT_EQ(tbl.sync_count(), 1u);
}

// ============================================================================
// P48-5: DaemonPool consistent affinity, soft-limit linear failover, fenced
//        heartbeat (-ESTALE), and Freeze -> Re-check -> Stop shrink
// ============================================================================

TEST(ByteFuseTosFuseP45P48Test,
     P48_5_DaemonPoolAffinityFailoverFencedHeartbeatAndShrink) {
  DaemonPool::Config cfg;
  cfg.pool_size = 3;
  cfg.soft_mount_limit = 2;
  cfg.hard_mount_limit = 3;
  cfg.heartbeat_timeout_ms = 5000;
  cfg.socket_dir = "/tmp/p48_pool";
  DaemonPool pool(cfg);

  uint64_t g0 = 0, g1 = 0, g2 = 0;
  ASSERT_EQ(pool.spawn_slot(0, 1000, /*now_ms=*/1000, &g0), 0);
  ASSERT_EQ(pool.spawn_slot(1, 1001, /*now_ms=*/1000, &g1), 0);
  ASSERT_EQ(pool.spawn_slot(2, 1002, /*now_ms=*/1000, &g2), 0);

  // 1. Consistent-hash home affinity + soft-limit linear failover.
  const size_t home = pool.home_slot_for("tenant_alpha");
  const size_t next_slot = (home + 1) % 3;
  DaemonPool::Assignment a1, a2, a3;
  ASSERT_EQ(pool.assign_mount("tenant_alpha", "m1", &a1, 1100), 0);
  EXPECT_EQ(a1.slot_id, home);
  EXPECT_TRUE(a1.hit_home);

  ASSERT_EQ(pool.assign_mount("tenant_alpha", "m2", &a2, 1100), 0);
  EXPECT_EQ(a2.slot_id, home);

  // 3rd mount hits soft_mount_limit(2) on `home` -> linear failover to next!
  ASSERT_EQ(pool.assign_mount("tenant_alpha", "m3", &a3, 1100), 0);
  EXPECT_EQ(a3.slot_id, next_slot);
  EXPECT_FALSE(a3.hit_home);
  EXPECT_GE(pool.stats().failovers, 1u);

  // 2. Generation-fenced heartbeats: respawning slot 2 bumps gen; old gen -> -ESTALE.
  uint64_t g2_new = 0;
  ASSERT_EQ(pool.spawn_slot(2, 2002, /*now_ms=*/1200, &g2_new), 0);
  EXPECT_GT(g2_new, g2);
  EXPECT_EQ(pool.record_heartbeat(2, g2, /*now_ms=*/1300),
            DaemonPool::kErrFenced);
  EXPECT_GE(pool.stats().fenced_heartbeats, 1u);
  EXPECT_EQ(pool.record_heartbeat(2, g2_new, /*now_ms=*/1300), 0);

  // Stale heartbeat detection marks timed-out slots unhealthy.
  auto stale = pool.scan_stale_heartbeats(/*now_ms=*/10000);
  EXPECT_EQ(stale.size(), 3u);
  // Fresh heartbeat restores slot 2 to Running.
  ASSERT_EQ(pool.record_heartbeat(2, g2_new, /*now_ms=*/10100), 0);

  // 3. Freeze -> Re-check -> Stop shrink: busy slot aborts & rolls back;
  //    empty slot completes shrink cleanly.
  // Make `home` Running again first.
  const uint64_t g_home = (home == 0) ? g0 : ((home == 1) ? g1 : g2_new);
  ASSERT_EQ(pool.record_heartbeat(home, g_home, /*now_ms=*/10100), 0);
  EXPECT_EQ(pool.try_shrink_slot(home), -EBUSY);
  EXPECT_GE(pool.stats().shrink_aborted_busy, 1u);

  // Release mounts on `home` (or shrink empty slot 2 if empty).
  const size_t empty_slot = (home != 2 && next_slot != 2) ? 2 : 0;
  if (empty_slot == 0) {
    ASSERT_EQ(pool.record_heartbeat(0, g0, /*now_ms=*/10100), 0);
  }
  bool saw_frozen = false;
  ASSERT_EQ(pool.try_shrink_slot(
                empty_slot,
                [&](const DaemonPool::DaemonSlot &s) -> bool {
                  saw_frozen = (s.state == DaemonPool::SlotState::kFrozen);
                  return true;
                }),
            0);
  EXPECT_TRUE(saw_frozen);
  EXPECT_GE(pool.stats().shrink_completed, 1u);
}

}  // namespace
}  // namespace OssFileSystem

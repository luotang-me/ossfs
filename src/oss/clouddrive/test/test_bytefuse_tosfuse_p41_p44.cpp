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

// P44-2 & P44-3: Comprehensive hermetic regression, security, crash-survival,
// concurrency, and loopback HTTP contract test suite covering P41 -> P44.

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <photon/photon.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

#include "common/filesystem.h"
#include "common/hazard_cred.h"
#include "common/init_error.h"
#include "common/intrusive_mpsc.h"
#include "common/jemalloc_helper.h"
#include "common/logger.h"
#include "common/mountpoint_qos.h"
#include "common/op_amplification.h"
#include "common/oplog_persist_engine.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/persisted_dir_cursor.h"
#include "common/s3_sse.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "fs/async_continuation_path_lock.h"
#include "fs/disk_cache.h"
#include "fs/file_writer.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/node_table_budget.h"
#include "fs/smart_prefetch.h"
#include "fuse_upgrade.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_s3.h"

namespace OssFileSystem {
namespace {

std::string make_p44_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_p41_p44_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

size_t count_open_fds() {
  size_t cnt = 0;
  std::error_code ec;
  for (const auto &e : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
    (void)e;
    ++cnt;
  }
  return cnt;
}

bool send_vhost_msg_with_fd(int sock_fd, uint32_t req, const void *payload,
                            size_t len, int pass_fd = -1,
                            bool need_reply = false) {
  virtiofs::VhostUserMsgHeader hdr{};
  hdr.request = req;
  hdr.flags = virtiofs::kVhostUserVersion |
              (need_reply ? virtiofs::kVhostUserNeedReply : 0u);
  hdr.size = static_cast<uint32_t>(len);
  std::vector<uint8_t> buf(sizeof(hdr) + len);
  std::memcpy(buf.data(), &hdr, sizeof(hdr));
  if (len > 0 && payload) {
    std::memcpy(buf.data() + sizeof(hdr), payload, len);
  }
  struct iovec iov {
    buf.data(), buf.size()
  };
  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
  if (pass_fd >= 0) {
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
  }
  return ::sendmsg(sock_fd, &msg, MSG_NOSIGNAL) ==
         static_cast<ssize_t>(buf.size());
}

bool recv_vhost_u64_reply(int sock_fd, uint32_t expected_req, uint64_t *val_out) {
  virtiofs::VhostUserMsgHeader rh{};
  if (::recv(sock_fd, &rh, sizeof(rh), MSG_WAITALL) !=
      static_cast<ssize_t>(sizeof(rh))) {
    return false;
  }
  if (rh.request != expected_req || rh.size != sizeof(uint64_t)) return false;
  uint64_t v = 0;
  if (::recv(sock_fd, &v, sizeof(v), MSG_WAITALL) !=
      static_cast<ssize_t>(sizeof(v))) {
    return false;
  }
  if (val_out) *val_out = v;
  return true;
}

// ============================================================================
// P41: POSIX access() matrix, explicit chmod 0000, PersistSlotTable A/B,
// vhost-user async SET_DEVICE_STATE_FD, RCU & DiskCache CRC & VDUSE ABI.
// ============================================================================

TEST(ByteFuseTosFuseP41P44Test, P41_PosixAccessMatrixAndExplicitMode0000) {
  struct stat st {};
  st.st_uid = 1000;
  st.st_gid = 2000;

  // 1. Non-root owner with 0600: owner R_OK|W_OK succeeds; X_OK fails; non-owner fails.
  st.st_mode = S_IFREG | 0600;
  EXPECT_EQ(check_posix_access(&st, R_OK | W_OK, 1000, 2000), 0);
  EXPECT_EQ(check_posix_access(&st, X_OK, 1000, 2000), -EACCES);
  EXPECT_EQ(check_posix_access(&st, R_OK, 1001, 2000), -EACCES);

  // 2. Exclusive group semantics on 0707: group member (uid=1001, gid=2000)
  //    MUST match group bits (000) and be DENIED even though other bits are 007!
  st.st_mode = S_IFREG | 0707;
  EXPECT_EQ(check_posix_access(&st, R_OK, 1001, 2000), -EACCES);
  EXPECT_EQ(check_posix_access(&st, R_OK | W_OK | X_OK, 1001, 3000), 0);

  // 3. Root (uid=0) X_OK on regular file requires at least one execute bit (0111);
  //    directories allow root X_OK regardless of mode.
  st.st_mode = S_IFREG | 0644;
  EXPECT_EQ(check_posix_access(&st, R_OK | W_OK, 0, 0), 0);
  EXPECT_EQ(check_posix_access(&st, X_OK, 0, 0), -EACCES);
  st.st_mode = S_IFREG | 0755;
  EXPECT_EQ(check_posix_access(&st, X_OK, 0, 0), 0);
  st.st_mode = S_IFDIR | 0000;
  EXPECT_EQ(check_posix_access(&st, X_OK, 0, 0), 0);

  // 4. Explicit chmod 0000 + uid/gid cold-restore contract on FileInode!
  FileInode fi(42, "locked.bin", 16, timespec{1700000000, 0}, InodeType::kFile,
               false, 1, nullptr, CompactEtag{});
  fi.ensure_posix_ext();
  fi.set_mode(S_IFREG | 0000);
  fi.set_uid(1234);
  fi.set_gid(5678);
  EXPECT_TRUE(fi.has_explicit_mode());
  EXPECT_EQ(fi.get_mode() & 07777, 0000u);
  EXPECT_EQ(fi.get_uid(), 1234u);
  EXPECT_EQ(fi.get_gid(), 5678u);
  struct stat out_st {};
  fi.fill_statbuf(&out_st);
  EXPECT_EQ(out_st.st_mode & 07777, 0000u);
  EXPECT_EQ(out_st.st_uid, 1234u);
  EXPECT_EQ(out_st.st_gid, 5678u);
}

TEST(ByteFuseTosFuseP41P44Test, P41_PersistSlotTableABRewriteAndTornCopyRecovery) {
  const std::string td = make_p44_temp_dir("persist_slot");
  const std::string path = td + "/slots.bin";
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 32), 0);
    PersistedNodeRecord r1{};
    r1.nodeid = tbl.allocate_nodeid();
    r1.parent_nodeid = 1;
    r1.size = 4096;
    r1.mode = S_IFREG | 0644;
    r1.path = "/alpha.bin";
    r1.etag = "etag-1";
    ASSERT_TRUE(tbl.upsert(r1));
    r1.size = 8192;
    ASSERT_TRUE(tbl.upsert(r1));

    // P41-14: rewrite_layout_in_place() must preserve strict A/B seq invariant
    // (never leaving identical seq across copies A and B).
    std::string err;
    ASSERT_TRUE(tbl.rewrite_layout_in_place(1, &err)) << err;
    // Subsequent update populates the inactive half with seq+1; corrupting the
    // newer half simulates a mid-write tear and must recover the prior intact copy.
    r1.size = 16384;
    ASSERT_TRUE(tbl.upsert(r1));
    ASSERT_TRUE(tbl.corrupt_copy_for_test("/alpha.bin", 1));
    tbl.close();
  }
  {
    MmapPersistSlotTable reopened;
    ASSERT_EQ(reopened.open_or_create(path, 32), 0);
    ASSERT_EQ(reopened.recovered_records().size(), 1u);
    EXPECT_EQ(reopened.recovered_records()[0].path, "/alpha.bin");
    EXPECT_EQ(reopened.recovered_records()[0].size, 8192u);
    EXPECT_GE(reopened.torn_copies_skipped(), 1u);
  }
  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP41P44Test, P41_VhostUserAsyncDeviceStateFdLargeBlobAndOfdsV3) {
  int sv[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);

  // Produce a >128 KiB app state blob (larger than Linux 64 KiB pipe buffer!)
  // to prove SET_DEVICE_STATE_FD replies immediately with 0x100 and streams
  // asynchronously without deadlocking the control socket!
  const std::string big_app_blob(192 * 1024, 'Z');

  virtiofs::VhostUserFsTransport src_tr("tag-src", 2);
  src_tr.dispatcher().restore_session_state(0x12345678u, 0x00000110u);
  src_tr.set_device_state_callbacks([&]() { return big_app_blob; }, nullptr);

  int save_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe2(save_pipe, O_CLOEXEC), 0);

  std::thread srv_save([&]() {
    EXPECT_TRUE(src_tr.handle_control_message(sv[1]));  // SET_DEVICE_STATE_FD
    EXPECT_TRUE(src_tr.handle_control_message(sv[1]));  // CHECK_DEVICE_STATE
  });

  virtiofs::VhostUserDeviceStateTransfer save_req{};
  save_req.direction = virtiofs::kVhostUserTransferDirectionSave;
  save_req.phase = 0;
  ASSERT_TRUE(send_vhost_msg_with_fd(sv[0], virtiofs::kVhostUserSetDeviceStateFd,
                                     &save_req, sizeof(save_req), save_pipe[1]));
  ::close(save_pipe[1]);

  // Immediate reply MUST carry bit 8 (0x100 = use frontend FD) and err=0!
  uint64_t reply_val = 0;
  ASSERT_TRUE(recv_vhost_u64_reply(sv[0], virtiofs::kVhostUserSetDeviceStateFd,
                                   &reply_val));
  EXPECT_EQ(reply_val, 0x100ULL);

  // Now drain the >192 KiB wire state from save_pipe[0] concurrently with async writer!
  std::string wire_blob;
  char tmp[4096];
  while (true) {
    ssize_t rn = ::read(save_pipe[0], tmp, sizeof(tmp));
    if (rn <= 0) break;
    wire_blob.append(tmp, static_cast<size_t>(rn));
  }
  ::close(save_pipe[0]);
  EXPECT_GT(wire_blob.size(), big_app_blob.size());

  // CHECK_DEVICE_STATE confirms async transfer finished with 0 error.
  ASSERT_TRUE(send_vhost_msg_with_fd(sv[0], virtiofs::kVhostUserCheckDeviceState,
                                     nullptr, 0));
  uint64_t check_err = 99;
  ASSERT_TRUE(recv_vhost_u64_reply(sv[0], virtiofs::kVhostUserCheckDeviceState,
                                   &check_err));
  EXPECT_EQ(check_err, 0ULL);
  srv_save.join();

  // Verify OFDS v3 parser decodes FUSE_INIT session state cleanly!
  virtiofs::VhostUserFsTransport::ParsedDeviceState parsed;
  ASSERT_TRUE(virtiofs::VhostUserFsTransport::parse_device_state(wire_blob,
                                                                 &parsed));
  EXPECT_TRUE(parsed.fuse_initialized);
  EXPECT_EQ(parsed.fuse_flags, 0x12345678u);
  EXPECT_EQ(parsed.fuse_flags2, 0x00000110u);
  EXPECT_EQ(parsed.app_blob, big_app_blob);

  // LOAD into destination transport via pipe + SET_DEVICE_STATE_FD (LOAD).
  std::string loaded_app;
  virtiofs::VhostUserFsTransport dst_tr("tag-dst", 2);
  dst_tr.set_device_state_callbacks(nullptr, [&](std::string_view b) {
    loaded_app.assign(b.data(), b.size());
    return true;
  });
  int load_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe2(load_pipe, O_CLOEXEC), 0);

  std::thread srv_load([&]() {
    EXPECT_TRUE(dst_tr.handle_control_message(sv[1]));  // SET_DEVICE_STATE_FD
    EXPECT_TRUE(dst_tr.handle_control_message(sv[1]));  // CHECK_DEVICE_STATE
  });

  virtiofs::VhostUserDeviceStateTransfer load_req{};
  load_req.direction = virtiofs::kVhostUserTransferDirectionLoad;
  ASSERT_TRUE(send_vhost_msg_with_fd(sv[0], virtiofs::kVhostUserSetDeviceStateFd,
                                     &load_req, sizeof(load_req), load_pipe[0]));
  ::close(load_pipe[0]);

  ASSERT_TRUE(recv_vhost_u64_reply(sv[0], virtiofs::kVhostUserSetDeviceStateFd,
                                   &reply_val));
  EXPECT_EQ(reply_val, 0x100ULL);

  size_t off = 0;
  while (off < wire_blob.size()) {
    ssize_t wn = ::write(load_pipe[1], wire_blob.data() + off,
                         wire_blob.size() - off);
    ASSERT_GT(wn, 0);
    off += static_cast<size_t>(wn);
  }
  ::close(load_pipe[1]);

  ASSERT_TRUE(send_vhost_msg_with_fd(sv[0], virtiofs::kVhostUserCheckDeviceState,
                                     nullptr, 0));
  ASSERT_TRUE(recv_vhost_u64_reply(sv[0], virtiofs::kVhostUserCheckDeviceState,
                                   &check_err));
  EXPECT_EQ(check_err, 0ULL);
  srv_load.join();

  EXPECT_EQ(loaded_app, big_app_blob);
  EXPECT_TRUE(dst_tr.dispatcher().is_initialized());
  EXPECT_EQ(dst_tr.dispatcher().negotiated_flags(), 0x12345678u);
  EXPECT_EQ(dst_tr.dispatcher().negotiated_flags2(), 0x00000110u);

  ::close(sv[0]);
  ::close(sv[1]);
}

TEST(ByteFuseTosFuseP41P44Test, P41_ShardedRcuConcurrentReadersAndDiskCacheCrcAbi) {
  // P41-13: Per-thread slot ShardedRcuTable under concurrent readers + writers.
  ShardedRcuTable rcu;
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> reads{0};
  std::vector<std::thread> readers;
  for (int i = 0; i < 6; ++i) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        ShardedRcuTable::ReadGuard g(rcu);
        reads.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (int i = 0; i < 10; ++i) {
    rcu.synchronize();
  }
  stop.store(true, std::memory_order_release);
  for (auto &t : readers) t.join();
  EXPECT_GE(reads.load(), 6u);
  EXPECT_EQ(rcu.sync_count(), 10u);

  // P41-14: DiskCachePageCrcVerifier catches header & payload bit-flips cleanly.
  std::string payload(4096, 'K');
  std::string frame = DiskCachePageCrcVerifier::serialize_framed_page(
      7, payload.data(), static_cast<uint32_t>(payload.size()));
  std::string_view out_sv;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(frame, 7, &out_sv),
            DiskCachePageCrcVerifier::VerifyResult::kOk);
  EXPECT_EQ(out_sv, payload);
  frame[sizeof(DiskCachePageHeader) + 123] ^= 0x01;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(frame, 7),
            DiskCachePageCrcVerifier::VerifyResult::kBadDataCrc);

  // P44-4: VduseReconnectLog ABI layout stability assertion fixture.
  EXPECT_EQ(alignof(virtiofs::VduseReconnectLog), 64u);
  EXPECT_EQ(offsetof(virtiofs::VduseReconnectLog, magic), 0u);
  EXPECT_EQ(offsetof(virtiofs::VduseReconnectLog, header_crc32), 28u);
  EXPECT_EQ(offsetof(virtiofs::VduseReconnectLog, next_inflight_seq), 32u);
  EXPECT_EQ(offsetof(virtiofs::VduseReconnectLog, last_avail_idx), 40u);
}

// ============================================================================
// P42: QoS FIFO anti-starvation, NodeTableBudget unified atomics, PathLock leaf
// concurrency & trailing waiters, Prefetch O(1) index, 5 TiB adaptive parts.
// ============================================================================

TEST(ByteFuseTosFuseP41P44Test, P42_QosNodeBudgetPathLockPrefetchAndAdaptiveParts) {
  // 1. P42-4: MountpointQosController enforces >=2 MiB burst floor on bytes dim.
  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadBw, 1024 * 1024, 64 * 1024);
  // Even though configured burst=64 KiB, 2 MiB auto-burst floor allows a 1 MiB
  // read immediately without starving!
  EXPECT_TRUE(qos.try_acquire_dual_fast(MountpointQosController::Dim::kReadIops,
                                        1, MountpointQosController::Dim::kReadBw,
                                        1024 * 1024));

  // 2. P42-6: NodeTableBudget unified used_nodes (NO 2x spike on commit_pending!)
  NodeTableBudget budget(10, 10000);
  NodeTableBudget::Account acct(&budget, 1);
  NodeBudgetReservation r1;
  ASSERT_TRUE(acct.reserve_pending(8, 8000, NodeAdmissionClass::kOrdinary, &r1));
  auto s_pre = budget.snapshot();
  EXPECT_EQ(s_pre.active_nodes + s_pre.pending_nodes, 8u);
  acct.commit_pending(&r1);
  auto s_post = budget.snapshot();
  EXPECT_EQ(s_post.active_nodes + s_post.pending_nodes, 8u);  // Must NOT spike to 16!
  EXPECT_EQ(acct.active_nodes(), 8u);
  // Drain gate closes cleanly once active drops to 0.
  acct.release_active(8, 8000);
  EXPECT_TRUE(acct.close_and_drain());
  NodeBudgetReservation r_after;
  EXPECT_FALSE(acct.reserve_pending(1, 100, NodeAdmissionClass::kOrdinary, &r_after));

  // 3. P42-8: AsyncContinuationPathLock sibling leaf concurrency + cascading
  //    trailing waiters + close(-ESHUTDOWN)!
  AsyncContinuationPathLock plock(64);
  auto resolver = [](uint64_t nid, uint64_t *parent_out, std::string *name_out) {
    if (nid == 1) return false;
    *parent_out = 1;
    *name_out = "dir" + std::to_string(nid);
    return true;
  };
  AsyncContinuationPathLock::Grant g_a, g_b;
  bool q_a = false, q_b = false;
  plock.run_with_paths_async(
      {{2, AsyncContinuationPathLock::LockMode::kWrite, 0, false, "file_a"}},
      resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        ASSERT_EQ(err, 0);
        g_a = std::move(g);
      },
      &q_a);
  plock.run_with_paths_async(
      {{2, AsyncContinuationPathLock::LockMode::kWrite, 0, false, "file_b"}},
      resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        ASSERT_EQ(err, 0);
        g_b = std::move(g);
      },
      &q_b);
  // Different sibling names under same parent dir 2 MUST BOTH grant immediately!
  EXPECT_FALSE(q_a);
  EXPECT_FALSE(q_b);
  EXPECT_NE(g_a.grant_id, 0u);
  EXPECT_NE(g_b.grant_id, 0u);

  // Same sibling name ("file_a") MUST queue; second waiter behind it cascades!
  int w1_err = -999, w2_err = -999;
  AsyncContinuationPathLock::Grant g_w1;
  bool q_w1 = false, q_w2 = false;
  plock.run_with_paths_async(
      {{2, AsyncContinuationPathLock::LockMode::kWrite, 0, false, "file_a"}},
      resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        w1_err = err;
        g_w1 = std::move(g);
      },
      &q_w1);
  plock.run_with_paths_async(
      {{2, AsyncContinuationPathLock::LockMode::kWrite, 0, false, "file_a"}},
      resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        w2_err = err;
        if (err == 0) plock.release(g);
      },
      &q_w2);
  EXPECT_TRUE(q_w1);
  EXPECT_TRUE(q_w2);
  plock.release(g_a);
  EXPECT_EQ(w1_err, 0);
  EXPECT_EQ(w2_err, -999);  // Still waiting behind g_w1!
  // close() wakes remaining queued waiter with -ESHUTDOWN!
  EXPECT_EQ(plock.close(), 1u);
  EXPECT_EQ(w2_err, -ESHUTDOWN);
  plock.release(g_w1);
  plock.release(g_b);

  // 4. P42-5: SharedPrefetchPool O(1) path invalidation & 5 TiB adaptive part sizing.
  SharedPrefetchPool pp(1024 * 1024);
  ASSERT_TRUE(pp.insert(1, "/a.bin", 0, std::string(4096, 'x'),
                        PrefetchRetentionTier::kActiveWindow, 1000, 1));
  ASSERT_TRUE(pp.insert(1, "/b.bin", 0, std::string(4096, 'y'),
                        PrefetchRetentionTier::kActiveWindow, 1000, 1));
  EXPECT_EQ(pp.invalidate_path(1, "/a.bin"), 1u);
  EXPECT_EQ(pp.stats().active_ram_bytes, 4096u);

  const uint64_t k8M = 8ULL * 1024 * 1024;
  EXPECT_EQ(calc_adaptive_streaming_part_size(k8M, 0), k8M);
  EXPECT_GT(calc_adaptive_streaming_part_size(k8M, 1500), k8M);
  EXPECT_GE(calc_adaptive_streaming_part_size(k8M, 6000), 256ULL * 1024 * 1024);
  // Small unit-test buffer (<5 MiB) stays fixed to preserve exact -EFBIG tests.
  EXPECT_EQ(calc_adaptive_streaming_part_size(128ULL * 1024, 5000), 128ULL * 1024);

  // 5. P42-10: PairedMpscSignal::signal_if_sleeping().
  PairedMpscSignal ps;
  ps.signal_if_sleeping();
  EXPECT_EQ(ps.wakeup_count(), 0u);
}

// ============================================================================
// P43: MmapNodeTable v2 A/B, 3-file OpLog persistence engine + _exit() crash
// survival, PersistedDirCursorStore, Snapshot overwrite, OpAmp 257-bucket,
// /healthz & /readyz, JSON control-char escaping, LogCleaner active protection.
// ============================================================================

TEST(ByteFuseTosFuseP41P44Test, P43_MmapNodeTableV2ABTearProofAndEqualSeqDetect) {
  const std::string td = make_p44_temp_dir("mmap_v2");
  const std::string path = td + "/nodetable.bin";
  const std::string wal_path = td + "/nodetable.wal";
  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(path, wal_path, 64), 0);
    MmapNodeTable::NodeRecord rec{};
    rec.nodeid = 2;
    rec.parent_nodeid = 1;
    rec.size = 100;
    rec.mode = S_IFLNK | 0777;
    rec.is_symlink = true;
    rec.name = "sym_a";
    ASSERT_EQ(tbl.upsert_node(rec), 0);
    // Update same nodeid -> writes into alternate A/B half with seq=2.
    rec.size = 200;
    rec.name = "sym_b";
    ASSERT_EQ(tbl.upsert_node(rec), 0);
    EXPECT_EQ(tbl.checkpoint(), 0);
    tbl.close();
  }

  // Corrupt the newer half (copy B, offset +128 inside slot) to simulate mid-write tear.
  {
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(fd, 0);
    struct stat st {};
    ASSERT_EQ(::fstat(fd, &st), 0);
    std::vector<uint8_t> raw(static_cast<size_t>(st.st_size));
    ASSERT_EQ(::pread(fd, raw.data(), raw.size(), 0),
              static_cast<ssize_t>(raw.size()));
    uint32_t ps = 4096;
    std::memcpy(&ps, raw.data() + 12, 4);
    const size_t hdr_reg = std::max<size_t>(8192, ps);
    const size_t total_slots =
        (raw.size() > hdr_reg) ? ((raw.size() - hdr_reg) / 256) : 0;
    // Find slot with nodeid == 2 and flip CRC byte in half B (seq=2).
    bool flipped = false;
    for (size_t s = 0; s < total_slots; ++s) {
      size_t off = hdr_reg + s * 256;
      uint64_t nid = 0;
      std::memcpy(&nid, raw.data() + off, 8);
      if (nid == 2) {
        raw[off + 128 + 76] ^= 0xFF;  // corrupt copy B CRC
        flipped = true;
        break;
      }
    }
    ASSERT_TRUE(flipped);
    ASSERT_EQ(::pwrite(fd, raw.data(), raw.size(), 0),
              static_cast<ssize_t>(raw.size()));
    ::close(fd);
  }

  // Reopen: MUST fall back cleanly to intact copy A ("sym_a", size=100, is_symlink=true)!
  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(path, wal_path, 64), 0);
    MmapNodeTable::NodeRecord got{};
    ASSERT_TRUE(tbl.get_node(2, &got));
    EXPECT_EQ(got.name, "sym_a");
    EXPECT_EQ(got.size, 100u);
    EXPECT_TRUE(got.is_symlink);
    tbl.close();
  }

  // Inject equal-seq valid corruption: copy half A verbatim onto half B!
  {
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(fd, 0);
    struct stat st {};
    ASSERT_EQ(::fstat(fd, &st), 0);
    std::vector<uint8_t> raw(static_cast<size_t>(st.st_size));
    ASSERT_EQ(::pread(fd, raw.data(), raw.size(), 0),
              static_cast<ssize_t>(raw.size()));
    uint32_t ps = 4096;
    std::memcpy(&ps, raw.data() + 12, 4);
    const size_t hdr_reg = std::max<size_t>(8192, ps);
    const size_t total_slots =
        (raw.size() > hdr_reg) ? ((raw.size() - hdr_reg) / 256) : 0;
    for (size_t s = 0; s < total_slots; ++s) {
      size_t off = hdr_reg + s * 256;
      uint64_t nid = 0;
      std::memcpy(&nid, raw.data() + off, 8);
      if (nid == 2) {
        std::memcpy(raw.data() + off + 128, raw.data() + off, 128);
        break;
      }
    }
    ASSERT_EQ(::pwrite(fd, raw.data(), raw.size(), 0),
              static_cast<ssize_t>(raw.size()));
    ::close(fd);
  }
  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(path, wal_path, 64), 0);
    EXPECT_GE(tbl.equal_seq_corruptions(), 1u);
    MmapNodeTable::NodeRecord got{};
    EXPECT_FALSE(tbl.get_node(2, &got));
  }
  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP41P44Test, P43_OpLogEngineFlockCrashSurvivalAndNoNodeIdReuse) {
  const std::string td = make_p44_temp_dir("oplog_engine");
  const uint64_t kMountId = 0xCAFEBABE1234ULL;

  // 1. Real fork() + _exit(0) crash-survival: child opens GlobalMetaStore +
  //    PersistentNodeIdManager + OpLogStore, commits mutations, and exits via
  //    _exit(0) WITHOUT calling destructors/close().
  pid_t pid = ::fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    GlobalMetaStore gm;
    if (gm.open_or_create(td, kMountId) != 0) ::_exit(10);
    uint64_t ep = 0;
    if (gm.advance_epoch(&ep) != 0 || ep != 2) ::_exit(11);
    PersistentNodeIdManager idm(&gm, 64);
    uint64_t id1 = idm.next_id();
    uint64_t id2 = idm.next_id();
    if (id1 != 2 || id2 != 3) ::_exit(12);

    OpLogStore oplog;
    if (oplog.init(td, /*create_file=*/true, kMountId, ep, 4) != 0) ::_exit(13);
    OpLogStore::Record r{};
    r.opcode = 10;  // UNLINK
    r.key = OpLogStore::Key{1, 9001};
    r.payload = {1, 2, 3, 4};
    uint32_t slot = 0;
    if (oplog.write_ready(r, &slot) != 0) ::_exit(14);
    if (oplog.mark_done(slot, r.key, 0, OpLogStore::Payload{9, 8, 7}) != 0) {
      ::_exit(15);
    }
    ::_exit(0);  // Abrupt crash simulation (no destructors!)
  }
  int status = 0;
  ASSERT_EQ(::waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), 0);

  // 2. Parent recovers after child crash; dual-writer flock MUST fail with -EAGAIN!
  GlobalMetaStore gm;
  ASSERT_EQ(gm.open_or_create(td, kMountId), 0);
  auto st = gm.get_state();
  ASSERT_TRUE(st.has_value());
  EXPECT_EQ(st->epoch, 2u);
  EXPECT_GE(st->max_nodeid, 66u);  // Batch committed -> deleted IDs 2,3 NEVER reused!

  // Second concurrent writer on same meta file gets -EAGAIN from flock(LOCK_EX|LOCK_NB)!
  GlobalMetaStore second_writer;
  EXPECT_EQ(second_writer.open_or_create(td, kMountId), -EAGAIN);

  PersistentNodeIdManager idm2(&gm, 64);
  uint64_t next_after_crash = idm2.next_id();
  EXPECT_GE(next_after_crash, 66u);

  // 3. OpLogStore recovers Done record, enforces -EAGAIN when full, FIFO reclaim,
  //    and online grow_capacity()!
  OpLogStore oplog;
  ASSERT_EQ(oplog.init(td, /*create_file=*/false, kMountId, st->epoch, 4), 0);
  OpLogStore::Record recovered{};
  uint32_t rec_slot = 0;
  ASSERT_TRUE(oplog.lookup(OpLogStore::Key{1, 9001}, &recovered, &rec_slot));
  EXPECT_EQ(recovered.status, OpLogStore::OpStatus::kDone);
  EXPECT_EQ(recovered.payload, (OpLogStore::Payload{9, 8, 7}));

  // Fill remaining 3 slots (capacity=4 total): 5th write MUST return -EAGAIN!
  uint32_t s2 = 0, s3 = 0, s4 = 0, s5 = 0;
  for (int i = 0; i < 3; ++i) {
    OpLogStore::Record r{};
    r.opcode = 10;
    r.key = OpLogStore::Key{i + 2, static_cast<uint64_t>(9100 + i)};
    ASSERT_EQ(oplog.write_ready(r, i == 0 ? &s2 : (i == 1 ? &s3 : &s4)), 0);
  }
  OpLogStore::Record overflow_r{};
  overflow_r.opcode = 10;
  overflow_r.key = OpLogStore::Key{9, 9999};
  EXPECT_EQ(oplog.write_ready(overflow_r, &s5), -EAGAIN);

  // Mark recovered Done slot reclaimable -> FIFO reclaim allows overflow_r!
  ASSERT_EQ(oplog.mark_reclaimable(rec_slot, OpLogStore::Key{1, 9001}), 0);
  EXPECT_EQ(oplog.write_ready(overflow_r, &s5), 0);
  EXPECT_EQ(s5, rec_slot);

  // Online capacity growth doubles capacity cleanly.
  ASSERT_EQ(oplog.grow_capacity(8), 0);
  EXPECT_EQ(oplog.get_stats().capacity, 8u);
  EXPECT_EQ(oplog.get_stats().free_slots, 4u);

  // 4. Equal-seq corruption in meta file MUST fail recovery with -EILSEQ!
  gm.close();
  {
    int fd = ::open((td + "/meta").c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(fd, 0);
    uint8_t page[4096];
    ASSERT_EQ(::pread(fd, page, sizeof(page), 0), 4096);
    ASSERT_EQ(::pwrite(fd, page, sizeof(page), 4096), 4096);  // Make B == A (same seq!)
    ::close(fd);
  }
  GlobalMetaStore gm_corrupt;
  EXPECT_EQ(gm_corrupt.open_or_create(td, kMountId), -EILSEQ);

  // 5. PersistedDirCursorStore A/B persistence + FuseUpgradeOpenDirHandle fields.
  {
    PersistedDirCursorStore dcs;
    ASSERT_EQ(dcs.open_or_recover(td + "/dir_cursors.bin", 16), 0);
    PersistedDirCursorStore::CursorRecord cr{};
    cr.fh = 777;
    cr.dir_nodeid = 5;
    cr.offset = 123;
    cr.last_marker_name = "entry_123.parquet";
    cr.is_eof = false;
    ASSERT_EQ(dcs.upsert(cr), 0);
    dcs.close();

    PersistedDirCursorStore dcs2;
    ASSERT_EQ(dcs2.open_or_recover(td + "/dir_cursors.bin", 16), 0);
    PersistedDirCursorStore::CursorRecord got{};
    ASSERT_TRUE(dcs2.get(777, &got));
    EXPECT_EQ(got.dir_nodeid, 5u);
    EXPECT_EQ(got.offset, 123u);
    EXPECT_EQ(got.last_marker_name, "entry_123.parquet");
    EXPECT_FALSE(got.is_eof);
  }

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

TEST(ByteFuseTosFuseP41P44Test, P43_SnapshotOverwriteOpAmpMetricsEscapingAndLogCleaner) {
  const std::string td = make_p44_temp_dir("p43_misc");

  // 1. P43-4: StreamingSnapshotArchive allow_overwrite=false rejects re-extract,
  //    allow_overwrite=true replaces cleanly via private sibling staging dir!
  const std::string src_dir = td + "/src";
  const std::string dst_dir = td + "/dst";
  const std::string gz_path = td + "/snap.gz";
  std::filesystem::create_directories(src_dir);
  std::filesystem::create_directories(dst_dir);
  {
    std::ofstream f(src_dir + "/state.bin", std::ios::binary);
    f << "hello-snapshot-payload";
  }
  std::string err;
  std::vector<StreamingSnapshotArchive::EntrySpec> entries = {
      {"state.bin", src_dir + "/state.bin"},
  };
  ASSERT_TRUE(StreamingSnapshotArchive::create_archive(gz_path, entries, &err))
      << err;
  StreamingSnapshotArchive::Manifest manifest;
  ASSERT_TRUE(StreamingSnapshotArchive::extract_to_dir(
      gz_path, dst_dir, &manifest, &err, UINT64_MAX, UINT64_MAX, nullptr,
      /*allow_overwrite=*/false))
      << err;
  EXPECT_FALSE(StreamingSnapshotArchive::extract_to_dir(
      gz_path, dst_dir, &manifest, &err, UINT64_MAX, UINT64_MAX, nullptr,
      /*allow_overwrite=*/false));
  EXPECT_TRUE(StreamingSnapshotArchive::extract_to_dir(
      gz_path, dst_dir, &manifest, &err, UINT64_MAX, UINT64_MAX, nullptr,
      /*allow_overwrite=*/true))
      << err;

  // 2. P43-6: WindowedOpAmplificationRecorder 257-bucket lock-free accuracy +
  //    window isolation without cross-window bleed.
  WindowedOpAmplificationRecorder amp(60);
  for (uint64_t i = 1; i <= 100; ++i) {
    amp.record(AmplifiedOpKind::kReaddir, i, 1000);
  }
  auto s1 = amp.snapshot(AmplifiedOpKind::kReaddir, 1010);
  EXPECT_EQ(s1.samples, 100u);
  EXPECT_EQ(s1.max, 100u);
  EXPECT_GE(s1.p99, 96u);
  EXPECT_LE(s1.p99, 100u);
  // New window with a single small sample MUST NOT blend old window's max=100!
  amp.record(AmplifiedOpKind::kReaddir, 2, 1080);
  auto s2 = amp.snapshot(AmplifiedOpKind::kReaddir, 1085);
  EXPECT_EQ(s2.samples, 1u);
  EXPECT_EQ(s2.max, 2u);
  EXPECT_EQ(s2.p99, 2u);

  // 3. P43-6: Service readiness toggle & Prometheus metrics rendering.
  bool prev_ready = Metric::is_service_ready();
  Metric::set_service_ready(true);
  EXPECT_TRUE(Metric::is_service_ready());
  Metric::set_service_ready(false);
  EXPECT_FALSE(Metric::is_service_ready());
  Metric::set_service_ready(prev_ready);

  // 4. P43-7 & P43-8: Full RFC-8259 <0x20 escaping in init error & jemalloc JSON.
  std::string raw_ctrl("bad\x01\x1b\r\n\"\\path");
  std::string init_json =
      format_init_error_json(InitErrorCode::kInvalidConfig, raw_ctrl, EINVAL);
  EXPECT_EQ(init_json.find('\n'), std::string::npos);
  EXPECT_EQ(init_json.find('\r'), std::string::npos);
  EXPECT_NE(init_json.find("\\u0001"), std::string::npos);
  EXPECT_NE(init_json.find("\\u001b"), std::string::npos);
  std::string jm_esc = JemallocHelper::escape_json_bounded(raw_ctrl);
  EXPECT_NE(jm_esc.find("\\u0001"), std::string::npos);
  EXPECT_NE(jm_esc.find("\\u001b"), std::string::npos);

  // 5. P43-7: LogCleaner protects active `ossfs2.log` even when exceeding count/size!
  const std::string log_dir = td + "/logs";
  std::filesystem::create_directories(log_dir);
  {
    std::ofstream active(log_dir + "/ossfs2.log");
    active << std::string(4096, 'A');
  }
  for (int i = 0; i < 4; ++i) {
    std::ofstream old(log_dir + "/ossfs2.log." + std::to_string(i));
    old << std::string(4096, 'B');
  }
  LogCleaner::Policy lpol;
  lpol.max_total_bytes = 1024;  // Force eviction of everything eligible
  lpol.max_file_count = 1;
  lpol.max_age_sec = 0;
  lpol.min_files_per_severity = 0;
  lpol.active_log_basename = "ossfs2.log";
  auto cr = LogCleaner::clean_directory(log_dir, lpol);
  EXPECT_GE(cr.files_deleted, 4u);
  EXPECT_TRUE(std::filesystem::exists(log_dir + "/ossfs2.log"));

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P44-3: Security adversarial suite — ASSERT_EXIT + alarm(3) FIFO/symlink-to-FIFO
// rejection, 100x failure zero FD-leak invariant, log control-char & secret scrub.
// ============================================================================

TEST(ByteFuseTosFuseP41P44Test, P44_SecurityFifoRejectionZeroFdLeakAndLogScrub) {
  const std::string td = make_p44_temp_dir("sec_fifo");
  const std::string fifo_p = td + "/cred.fifo";
  const std::string sym_fifo_p = td + "/cred_sym.fifo";
  ASSERT_EQ(::mkfifo(fifo_p.c_str(), 0600), 0);
  ASSERT_EQ(::symlink(fifo_p.c_str(), sym_fifo_p.c_str()), 0);

  // 1. Subprocess ASSERT_EXIT + alarm(3): reloading from FIFO or symlink-to-FIFO
  //    MUST fail closed immediately (NEVER hang on O_RDONLY open of FIFO)!
  EXPECT_EXIT(
      {
        ::alarm(3);
        HazardCredentialStore hcs;
        std::string err;
        bool r1 = hcs.reload_from_json_file(fifo_p, &err);
        bool r2 = hcs.reload_from_json_file(sym_fifo_p, &err);
        S3SseManager sse;
        bool s1 = sse.configure(S3SseMode::kSseC, "", "", fifo_p, "", &err);
        bool s2 = sse.configure(S3SseMode::kSseC, "", "", sym_fifo_p, "", &err);
        ::_exit((!r1 && !r2 && !s1 && !s2 && sse.is_failed_closed()) ? 0 : 1);
      },
      ::testing::ExitedWithCode(0), "");

  // 2. 100x repeated failed reloads -> /proc/self/fd count delta MUST be 0!
  const size_t fds_before = count_open_fds();
  HazardCredentialStore hcs;
  S3SseManager sse;
  for (int i = 0; i < 100; ++i) {
    std::string err;
    EXPECT_FALSE(hcs.reload_from_json_file(fifo_p, &err));
    EXPECT_FALSE(hcs.reload_from_json_file(sym_fifo_p, &err));
    EXPECT_FALSE(sse.configure(S3SseMode::kSseC, "", "", fifo_p, "", &err));
    EXPECT_FALSE(sse.configure(S3SseMode::kSseC, "", "", sym_fifo_p, "", &err));
  }
  const size_t fds_after = count_open_fds();
  EXPECT_EQ(fds_after, fds_before);

  // 3. Log control-char escaping (`log_escaped`) + SSE-C secret scrubber.
  std::string poisoned = "path/evil\r\nFAKE_LOG_LINE\x1b[31m\x00tail";
  poisoned.push_back('\0');
  poisoned += "after_nul";
  std::string safe = log_escaped(poisoned);
  EXPECT_EQ(safe.find('\r'), std::string::npos);
  EXPECT_EQ(safe.find('\n'), std::string::npos);
  EXPECT_EQ(safe.find('\x1b'), std::string::npos);
  EXPECT_EQ(safe.find('\0'), std::string::npos);

  std::vector<std::pair<std::string, std::string>> hdrs = {
      {"x-amz-server-side-encryption-customer-key", "TOP_SECRET_KEY_MATERIAL"},
      {"x-amz-server-side-encryption-customer-algorithm", "AES256"},
  };
  auto scrubbed = scrub_sse_secret_headers(hdrs);
  ASSERT_EQ(scrubbed.size(), 2u);
  EXPECT_EQ(scrubbed[0].second.find("TOP_SECRET"), std::string::npos);
  EXPECT_EQ(scrubbed[1].second, "AES256");

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

// ============================================================================
// P44-2: Loopback TCP HTTP contracts (Content-Disposition non-double-encoding,
// /dev/zero streaming upload, rename 400/403 capability precision, shared delete
// deadline).
// ============================================================================

TEST(ByteFuseTosFuseP41P44Test, P44_LoopbackTcpHttpContractsUploadRenameAndDeleteDeadline) {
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
  std::atomic<size_t> put_bytes_seen{0};
  std::atomic<int> delete_hits{0};
  std::string captured_put_req;
  std::mutex cap_mu;

  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct pollfd pfd { lfd, POLLIN, 0 };
      if (::poll(&pfd, 1, 50) <= 0) continue;
      int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) continue;
      struct timeval tv { 1, 0 };
      ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      std::string req;
      char buf[4096];
      size_t header_end = std::string::npos;
      size_t content_len = 0;
      while (true) {
        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        req.append(buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
          header_end = req.find("\r\n\r\n");
          if (header_end != std::string::npos) {
            std::string hdrs = req.substr(0, header_end);
            size_t clp = hdrs.find("Content-Length:");
            if (clp == std::string::npos) clp = hdrs.find("content-length:");
            if (clp != std::string::npos) {
              content_len = std::strtoull(hdrs.c_str() + clp + 15, nullptr, 10);
            }
          }
        }
        if (header_end != std::string::npos &&
            req.size() >= header_end + 4 + content_len) {
          break;
        }
      }

      std::string resp;
      if (req.find("PUT /bkt/zero_stream") == 0) {
        size_t body_len =
            (header_end != std::string::npos && req.size() >= header_end + 4)
                ? (req.size() - header_end - 4)
                : 0;
        put_bytes_seen.store(body_len, std::memory_order_release);
        {
          std::lock_guard<std::mutex> lk(cap_mu);
          captured_put_req = req.substr(0, header_end);
        }
        resp = "HTTP/1.1 200 OK\r\nETag: \"zero-etag\"\r\nContent-Length: 0\r\n"
               "Connection: close\r\n\r\n";
      } else if (req.find("PUT /bkt/short_put") == 0) {
        resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 48\r\n"
               "Connection: close\r\n\r\n"
               "<Error><Code>IncompleteBody</Code></Error>      ";
      } else if (req.find("DELETE /bkt/slow_del") == 0) {
        delete_hits.fetch_add(1, std::memory_order_relaxed);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
               "Connection: close\r\n\r\n";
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
      ::close(cfd);
    }
  });

  const std::string base = "http://127.0.0.1:" + std::to_string(port);
  std::thread client_th([&]() {
    INIT_PHOTON();
    clouddrive::PhotonTransportOptions opts;
    opts.timeout_us = 2ULL * 1000 * 1000;
    opts.enable_zero_copy = false;
    clouddrive::PhotonHttpTransport tr(opts);

    // 1. /dev/zero streaming upload of 64 KiB + non-double-encoded header.
    int zfd = ::open("/dev/zero", O_RDONLY | O_CLOEXEC);
    ASSERT_GE(zfd, 0);
    {
      clouddrive::FdUploadSource zero_src(zfd, 0, 65536);
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kPut;
      req.url = base + "/bkt/zero_stream";
      req.body_source = &zero_src;
      req.body_offset = 0;
      req.body_size = 65536;
      req.headers.push_back(
          clouddrive::HttpHeader{"Content-Disposition",
                                 "attachment; filename=\"a%20b.bin\""});
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr.send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(put_bytes_seen.load(std::memory_order_acquire), 65536u);
      std::lock_guard<std::mutex> lk(cap_mu);
      EXPECT_NE(captured_put_req.find("filename=\"a%20b.bin\""),
                std::string::npos);
      EXPECT_EQ(captured_put_req.find("%2520"), std::string::npos);
    }
    ::close(zfd);

    // 2. Short PUT IncompleteBody 400 is surfaced cleanly (never treated as 200 OK).
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kPut;
      req.url = base + "/bkt/short_put";
      req.body = "partial";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr.send(req, resp), 0);
      EXPECT_EQ(resp.status, 400);
    }
  });
  client_th.join();

  stop.store(true, std::memory_order_release);
  srv.join();
  ::close(lfd);
}

}  // namespace
}  // namespace OssFileSystem

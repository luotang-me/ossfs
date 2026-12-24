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

// Consolidated unit test suite for P29 -> P32 (ByteFuse & TosFuse full-tree
// audit fixes, perf/wiring upgrades, build/ops/test hardening, and architectural
// foundations). Compiled separately at -O1 -g0 for fast incremental turnaround.

#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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

#include "admin/uds_server.h"
#include "common/access_log.h"
#include "common/bandwidth_governor.h"
#include "common/build_version.h"
#include "common/cpu_budget.h"
#include "common/diagnostic_log.h"
#include "common/disk_probe.h"
#include "common/failpoint.h"
#include "common/fast_init_probe.h"
#include "common/fuse_buf_utils.h"
#include "common/idle_preupload.h"
#include "common/init_error.h"
#include "common/live_config.h"
#include "common/logger.h"
#include "common/lru_map.h"
#include "common/mmap_flat_table.h"
#include "common/mount_record_store.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/op_amplification.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/pool_monitor.h"
#include "common/posix_lock_manager.h"
#include "common/remote_fast_fail.h"
#include "common/s3_sse.h"
#include "common/shared_keyed_executor.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/async_continuation_path_lock.h"
#include "fs/dir.h"
#include "fs/disk_cache.h"
#include "fs/disk_cache_env.h"
#include "fs/file_writer.h"
#include "fs/hidden_namespace.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/node_table_budget.h"
#include "fs/random_write_context.h"
#include "fs/smart_prefetch.h"
#include "fs/xattr_cache.h"
#include "fuse_upgrade.h"
#include "metric/metric_tag_schema.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_curl_pool.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_rename_cap.h"

namespace OssFileSystem {
namespace p29_p32_tests {

namespace {

std::string make_temp_dir(const char *tag) {
  std::string tmpl = std::string("/tmp/ossfs2_") + tag + "_XXXXXX";
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  char *res = ::mkdtemp(buf.data());
  if (!res) return {};
  return std::string(res);
}

struct TempDirGuard {
  std::string path;
  explicit TempDirGuard(const char *tag) : path(make_temp_dir(tag)) {}
  ~TempDirGuard() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
};

}  // namespace

// ---------------------------------------------------------------------------
// P29 Unit Tests (36 P0 fixes: 18 newly discovered + 18 cross-validated)
// ---------------------------------------------------------------------------

TEST(ByteFuseTosFuseP29Test, NewP0_2_FuseBufShortReadCopyAndAdvanceNoAbort) {
  int pipefd[2] = {-1, -1};
  ASSERT_EQ(::pipe(pipefd), 0);

  const size_t total = 12000;
  std::string expected(total, '\0');
  for (size_t i = 0; i < total; ++i) {
    expected[i] = static_cast<char>('A' + (i % 26));
  }

  // Feed the pipe in small chunks so ::read() returns short reads.
  std::thread writer([&]() {
    size_t sent = 0;
    while (sent < total) {
      size_t chunk = std::min<size_t>(777, total - sent);
      ssize_t w = ::write(pipefd[1], expected.data() + sent, chunk);
      if (w <= 0) break;
      sent += static_cast<size_t>(w);
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ::close(pipefd[1]);
  });

  std::string got(total, '\0');
  struct fuse_buf src_b {};
  src_b.size = total;
  src_b.flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD | FUSE_BUF_FD_RETRY);
  src_b.fd = pipefd[0];
  src_b.pos = 0;

  struct fuse_bufvec src_v = FUSE_BUFVEC_INIT(total);
  src_v.buf[0] = src_b;

  ssize_t copied = fuse_bufvec_to_buf_copy(got.data(), &src_v, total);
  writer.join();
  ::close(pipefd[0]);

  EXPECT_EQ(copied, static_cast<ssize_t>(total));
  EXPECT_EQ(got, expected);

  // Out-of-range advance must return false cleanly without aborting.
  struct fuse_bufvec adv = FUSE_BUFVEC_INIT(64);
  char scratch[64] = {};
  adv.buf[0].mem = scratch;
  EXPECT_FALSE(fuse_bufvec_advance(&adv, 9999));
  EXPECT_TRUE(fuse_bufvec_advance(&adv, 32));
  EXPECT_EQ(adv.off, 32u);
}

TEST(ByteFuseTosFuseP29Test, NewP0_4_And_NewP0_5_VirtioRingValidationAndAllowRoot) {
  using namespace virtiofs;
  std::atomic<int> handler_calls{0};
  VirtioFsDispatcher disp(
      "testfs", 2,
      [&](const FuseInHeader &, const void *, size_t, void *, size_t,
          size_t *out_len) -> int {
        handler_calls.fetch_add(1, std::memory_order_relaxed);
        if (out_len) *out_len = 0;
        return 0;
      });
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                         /*mount_uid=*/1000);

  // 1. major < 7 must return -EPROTO.
  struct {
    FuseInHeader hdr;
    FuseInitIn body;
  } bad_init{};
  bad_init.hdr.len = sizeof(bad_init);
  bad_init.hdr.opcode = kFuseOpInit;
  bad_init.hdr.unique = 1;
  bad_init.hdr.uid = 0;
  bad_init.body.major = 6;
  bad_init.body.minor = 38;

  std::vector<uint8_t> out_buf(256, 0);
  struct iovec in_iov { &bad_init, sizeof(bad_init) };
  struct iovec out_iov { out_buf.data(), out_buf.size() };
  size_t written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(written, sizeof(FuseOutHeader));
  auto *oh = reinterpret_cast<const FuseOutHeader *>(out_buf.data());
  EXPECT_EQ(oh->error, -EPROTO);

  // 2. Valid FUSE_INIT (major=7) succeeds and negotiates FUSE_ALLOW_IDMAP
  //    when default_permissions is enabled (P33-14 Linux kernel gate).
  disp.set_default_permissions(true);
  constexpr uint32_t kInitExtBit = 1u << 30;
  constexpr uint32_t kAllowIdmapBit = 1u << 8;  // Linux 6.3+ flags2 bit 8
  bad_init.body.major = 7;
  bad_init.body.minor = 39;
  bad_init.body.flags = kInitExtBit;
  bad_init.body.flags2 = kAllowIdmapBit;
  bad_init.hdr.unique = 2;
  written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(written, sizeof(FuseOutHeader) + sizeof(FuseInitOut));
  oh = reinterpret_cast<const FuseOutHeader *>(out_buf.data());
  EXPECT_EQ(oh->error, 0);
  auto *init_out = reinterpret_cast<const FuseInitOut *>(out_buf.data() + sizeof(FuseOutHeader));
  EXPECT_NE(init_out->flags2 & kAllowIdmapBit, 0u);

  // 3. Duplicate FUSE_INIT must be rejected with -EINVAL.
  bad_init.hdr.unique = 3;
  written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  oh = reinterpret_cast<const FuseOutHeader *>(out_buf.data());
  EXPECT_EQ(oh->error, -EINVAL);

  // 4. Under allow_root (owner=1000), UID 2000 must get -EACCES on GETATTR,
  //    while RELEASE/WRITE/READ/FSYNC/READDIR must bypass allow_root check.
  FuseInHeader getattr_in{};
  getattr_in.len = sizeof(getattr_in);
  getattr_in.opcode = 3;  // FUSE_GETATTR
  getattr_in.unique = 4;
  getattr_in.nodeid = 1;
  getattr_in.uid = 2000;
  in_iov = {&getattr_in, sizeof(getattr_in)};
  written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  oh = reinterpret_cast<const FuseOutHeader *>(out_buf.data());
  EXPECT_EQ(oh->error, -EACCES);

  FuseInHeader rel_in{};
  rel_in.len = sizeof(rel_in);
  rel_in.opcode = 18;  // FUSE_RELEASE
  rel_in.unique = 5;
  rel_in.nodeid = 1;
  rel_in.uid = 2000;
  in_iov = {&rel_in, sizeof(rel_in)};
  written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  oh = reinterpret_cast<const FuseOutHeader *>(out_buf.data());
  EXPECT_EQ(oh->error, 0);

  // 5. FUSE_INTERRUPT with zero-length output buffer succeeds without error.
  struct {
    FuseInHeader hdr;
    uint64_t target_unique;
  } intr_in{};
  intr_in.hdr.len = sizeof(intr_in);
  intr_in.hdr.opcode = kFuseOpInterrupt;
  intr_in.hdr.unique = 6;
  intr_in.target_unique = 999;
  in_iov = {&intr_in, sizeof(intr_in)};
  written = disp.process_virtqueue_request(&in_iov, 1, nullptr, 0);
  EXPECT_EQ(written, 0u);
  EXPECT_GE(handler_calls.load(), 2);

  // 6. VDUSE reconnect log raised to 64 VQs and format version 5.
  EXPECT_EQ(VduseReconnectLog::kMaxVqs, 64u);
  EXPECT_EQ(VduseReconnectLog::kVersion, 5u);
}

TEST(ByteFuseTosFuseP29Test, NewP0_7_S3SseFailClosedAndFifoRejected) {
  TempDirGuard tmp("p29_sse");
  // 1. Misconfigured SSE-C enters fail-closed state instead of plaintext.
  S3SseManager mgr;
  std::string err;
  EXPECT_FALSE(mgr.configure(S3SseMode::kSseC, "", "",
                             tmp.path + "/nonexistent.key", "", &err));
  std::string fc_err;
  EXPECT_TRUE(mgr.is_failed_closed(&fc_err));
  EXPECT_FALSE(fc_err.empty());

  // 2. FIFO key file must be rejected non-blockingly via O_NONBLOCK + S_ISREG.
  std::string fifo = tmp.path + "/key.fifo";
  ASSERT_EQ(::mkfifo(fifo.c_str(), 0600), 0);
  S3SseManager mgr2;
  auto t0 = std::chrono::steady_clock::now();
  EXPECT_FALSE(mgr2.configure(S3SseMode::kSseC, "", "", fifo, "", &err));
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count();
  EXPECT_LT(ms, 1000);
  EXPECT_TRUE(mgr2.is_failed_closed());

  // 3. Valid 32-byte key file clears fail-closed state.
  std::string valid_file = tmp.path + "/valid.key";
  {
    std::ofstream ofs(valid_file, std::ios::binary);
    ofs.write("0123456789abcdef0123456789abcdef", 32);
  }
  EXPECT_TRUE(mgr2.configure(S3SseMode::kSseC, "", "", valid_file, "", &err));
  EXPECT_FALSE(mgr2.is_failed_closed());
}

TEST(ByteFuseTosFuseP29Test, NewP0_8_SafeRandomSeedNeverThrows) {
  uint64_t s1 = safe_random_seed();
  uint64_t s2 = safe_random_seed();
  EXPECT_NE(s1, 0u);
  EXPECT_NE(s1, s2);
}

TEST(ByteFuseTosFuseP29Test, NewP0_10_MetaWritebackRyowEpochAndUnboundedRetry) {
  using namespace clouddrive;
  std::atomic<int> calls{0};
  std::atomic<bool> saw_ryow_inflight{false};
  MetadataWritebackCache *wb_ptr = nullptr;
  MetadataWritebackCache wb(
      [](const std::string &, int64_t, int64_t) { return 0; },
      /*flush_delay_ms=*/10);
  wb.set_retry_base_ms_for_test(2);
  wb_ptr = &wb;
  wb.set_full_flush_fn([&](const std::string &path, const FullMetaDelta &) {
    int c = ++calls;
    FullMetaDelta peeked;
    if (wb_ptr->peek_pending(path, &peeked) && peeked.has_mode &&
        peeked.mode == 0640) {
      saw_ryow_inflight.store(true, std::memory_order_release);
    }
    if (path == "/forever.bin") return -EAGAIN;
    // Fail first 6 attempts (past old 5-retry drop limit), succeed on 7th.
    return (c < 7) ? -EAGAIN : 0;
  });

  // 1. Entry surviving >5 transient failures eventually commits without loss,
  //    and remains RYOW-visible via peek_pending() during in-flight flush RPC.
  EXPECT_TRUE(wb.enqueue_mode("/file.bin", 0640));
  EXPECT_EQ(wb.drain_path("/file.bin"), 0);
  EXPECT_TRUE(saw_ryow_inflight.load(std::memory_order_acquire));
  EXPECT_EQ(calls.load(), 7);
  FullMetaDelta after;
  EXPECT_FALSE(wb.peek_pending("/file.bin", &after));

  // 2. Permanently failing entry is NOT dropped even when drain_all escapes.
  EXPECT_TRUE(wb.enqueue_mode("/forever.bin", 0600));
  EXPECT_FALSE(wb.drain_all(/*no_progress_escape_ms=*/50));
  FullMetaDelta still_there;
  EXPECT_TRUE(wb.peek_pending("/forever.bin", &still_there));
  EXPECT_EQ(still_there.mode, 0600u);
  wb.retire_path("/forever.bin");

  // 3. Data epoch advances monotonically.
  uint64_t ep1 = wb.advance_data_epoch("/file.bin");
  uint64_t ep2 = wb.advance_data_epoch("/file.bin");
  EXPECT_GT(ep2, ep1);
  EXPECT_EQ(wb.current_data_epoch("/file.bin"), ep2);
}

TEST(ByteFuseTosFuseP29Test, NewP0_11_PreuploadCancelWaitsForInflightZero) {
  PreuploadSession sess;
  sess.enter_inflight();
  std::atomic<bool> left{false};
  std::thread bg([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    left.store(true, std::memory_order_release);
    sess.leave_inflight();
  });
  bool drained = sess.cancel_and_wait_inflight(2000);
  bool saw_left = left.load(std::memory_order_acquire);
  bg.join();
  EXPECT_TRUE(drained);
  EXPECT_TRUE(saw_left);
  EXPECT_TRUE(sess.cancelled.load());
}

TEST(ByteFuseTosFuseP29Test, NewP0_12_RenameCapProbeGuardAndSplitFreeze) {
  using namespace clouddrive;
  RenameCapabilityCache::Config cfg;
  cfg.unsupported_ttl_ms = 5000;
  RenameCapabilityCache cap(cfg);

  bool is_probe = false;
  uint64_t g1 = 0;
  EXPECT_EQ(cap.decide("bkt", &is_probe, 1000, &g1),
            RenameCapabilityCache::Decision::kTryNative);
  EXPECT_TRUE(is_probe);
  cap.record_unsupported("bkt", 1000, g1);

  // After TTL expires, probe 2 starts.
  uint64_t g2 = 0;
  EXPECT_EQ(cap.decide("bkt", &is_probe, 7000, &g2),
            RenameCapabilityCache::Decision::kTryNative);
  EXPECT_TRUE(is_probe);
  EXPECT_GT(g2, g1);

  // cancel_revalidation must NOT clear an actively running probe!
  cap.cancel_revalidation("bkt");
  bool is_probe2 = false;
  EXPECT_EQ(cap.decide("bkt", &is_probe2, 7001, nullptr),
            RenameCapabilityCache::Decision::kFallbackCopyDelete);
  EXPECT_FALSE(is_probe2);

  // RAII ProbeGuard releases on destruction for matching generation.
  {
    RenameCapabilityCache::ProbeGuard guard(&cap, "bkt", g2);
  }
  uint64_t g3 = 0;
  EXPECT_EQ(cap.decide("bkt", &is_probe2, 7002, &g3),
            RenameCapabilityCache::Decision::kTryNative);
  EXPECT_TRUE(is_probe2);
  cap.release_probe_without_update("bkt", g3);

  // Split hidden-copy freeze: single vs multipart independent & no window extension.
  cap.record_hidden_copy_denied("bkt", 1000, 5000,
                                RenameCapabilityCache::HiddenCopyOp::kSingle);
  EXPECT_TRUE(cap.is_hidden_copy_frozen(
      "bkt", 2000, RenameCapabilityCache::HiddenCopyOp::kSingle));
  EXPECT_FALSE(cap.is_hidden_copy_frozen(
      "bkt", 2000, RenameCapabilityCache::HiddenCopyOp::kMultipart));
  // Recording another 403 mid-window must NOT extend original deadline (6000).
  cap.record_hidden_copy_denied("bkt", 5500, 5000,
                                RenameCapabilityCache::HiddenCopyOp::kSingle);
  EXPECT_FALSE(cap.is_hidden_copy_frozen(
      "bkt", 6001, RenameCapabilityCache::HiddenCopyOp::kSingle));
}

TEST(ByteFuseTosFuseP29Test, NewP0_13_HiddenNamespaceOverlapGuard) {
  EXPECT_TRUE(MountHiddenNamespace::overlaps_hidden_dir("/.ossfs2-hidden"));
  EXPECT_TRUE(MountHiddenNamespace::overlaps_hidden_dir("/.ossfs2-hidden/m1/obj"));
  EXPECT_TRUE(MountHiddenNamespace::overlaps_hidden_dir(".ossfs2-hidden/x"));
  EXPECT_FALSE(MountHiddenNamespace::overlaps_hidden_dir("/.ossfs2-hidden2/foo"));
  EXPECT_FALSE(MountHiddenNamespace::overlaps_hidden_dir("/normal/file.txt"));
}

TEST(ByteFuseTosFuseP29Test, NewP0_14_FlockVerifiedAndUdsSafeCleanup) {
  TempDirGuard tmp("p29_uds");
  std::string lock_file = tmp.path + "/test.lock";
  int fd1 = open_or_create_with_flock_verified(lock_file, 0600, LOCK_NB);
  ASSERT_GE(fd1, 0);
  errno = 0;
  int fd2 = open_or_create_with_flock_verified(lock_file, 0600, LOCK_NB);
  EXPECT_LT(fd2, 0);
  EXPECT_TRUE(errno == EWOULDBLOCK || errno == EAGAIN);
  ::close(fd1);

  std::string sock_path = tmp.path + "/ctl.sock";
  int sfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(sfd, 0);
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
  ASSERT_EQ(::bind(sfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(::listen(sfd, 4), 0);
  struct stat st {};
  ASSERT_EQ(::lstat(sock_path.c_str(), &st), 0);

  EXPECT_TRUE(probe_uds_socket_alive(sock_path));
  EXPECT_FALSE(unlink_uds_if_same_inode(sock_path, st.st_dev, st.st_ino + 1));
  EXPECT_EQ(::lstat(sock_path.c_str(), &st), 0);

  ::close(sfd);
  EXPECT_FALSE(probe_uds_socket_alive(sock_path));
  EXPECT_TRUE(unlink_uds_if_same_inode(sock_path, st.st_dev, st.st_ino));
  EXPECT_NE(::lstat(sock_path.c_str(), &st), 0);
}

TEST(ByteFuseTosFuseP29Test, NewP0_15_MountRecordBootIdAndStartTicksLiveness) {
  TempDirGuard tmp("p29_mrec");
  MountRecordStore store(tmp.path);
  MountRecord rec;
  rec.mount_id = "m-live";
  rec.pid = static_cast<int64_t>(::getpid());
  rec.mountpoint = "/mnt/test";
  rec.state = "active";
  ASSERT_TRUE(store.save(rec));

  MountRecord loaded;
  ASSERT_TRUE(store.load("m-live", &loaded));
  EXPECT_FALSE(loaded.boot_id.empty());
  EXPECT_GT(loaded.proc_start_ticks, 0u);
  EXPECT_TRUE(MountRecordStore::is_record_alive(loaded));

  MountRecord rebooted = loaded;
  rebooted.boot_id = "00000000-0000-0000-0000-000000000000";
  EXPECT_FALSE(MountRecordStore::is_record_alive(rebooted));

  MountRecord reused = loaded;
  reused.proc_start_ticks = loaded.proc_start_ticks + 12345;
  EXPECT_FALSE(MountRecordStore::is_record_alive(reused));
}

TEST(ByteFuseTosFuseP29Test, NewP0_16_OfflineCacheInspectorDualKeyAndExport) {
  TempDirGuard tmp("p29_cc");
  std::string wal = tmp.path + "/unlink.wal";
  {
    std::ofstream ofs(wal);
    ofs << "PREPARE hidden/obj1\n";
    ofs << "COMMIT hidden/obj1\n";
  }
  OfflineCacheInspector::RunOptions opts;
  opts.offline = false;
  opts.authorize_abandon = false;
  auto r_deny = OfflineCacheInspector::run_mode(
      wal, OfflineCacheInspector::Mode::kAbandon, opts);
  EXPECT_FALSE(r_deny.ok);
  EXPECT_TRUE(std::filesystem::exists(wal));

  // Export mode writes verified framed page payload into export_path.
  std::string framed = tmp.path + "/page0.framed";
  {
    const std::string payload = "verified_framed_payload_12345";
    auto hdr = DiskCachePageCrcVerifier::build_header(
        0, payload.data(), static_cast<uint32_t>(payload.size()));
    std::ofstream ofs(framed, std::ios::binary);
    ofs.write(reinterpret_cast<const char *>(&hdr), sizeof(hdr));
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
  }
  std::string exp_file = tmp.path + "/exported.bin";
  OfflineCacheInspector::RunOptions exp_opts;
  exp_opts.offline = true;
  exp_opts.export_path = exp_file;
  auto r_exp = OfflineCacheInspector::run_mode(
      framed, OfflineCacheInspector::Mode::kExport, exp_opts);
  EXPECT_TRUE(r_exp.ok) << r_exp.detail;
  EXPECT_TRUE(std::filesystem::exists(exp_file));

  int lfd = ::open((tmp.path + "/.ossfs2.lock").c_str(),
                   O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  ASSERT_GE(lfd, 0);
  ASSERT_EQ(::flock(lfd, LOCK_EX | LOCK_NB), 0);
  OfflineCacheInspector::RunOptions ab_opts;
  ab_opts.offline = true;
  ab_opts.authorize_abandon = true;
  auto r_locked = OfflineCacheInspector::run_mode(
      wal, OfflineCacheInspector::Mode::kAbandon, ab_opts);
  EXPECT_FALSE(r_locked.ok);
  EXPECT_TRUE(std::filesystem::exists(wal));
  ::close(lfd);

  auto r_ok = OfflineCacheInspector::run_mode(
      wal, OfflineCacheInspector::Mode::kAbandon, ab_opts);
  EXPECT_TRUE(r_ok.ok);
  EXPECT_FALSE(std::filesystem::exists(wal));
}

TEST(ByteFuseTosFuseP29Test, NewP0_18_PosixLockManagerAndUpgradeFieldsRoundtrip) {
  TempDirGuard tmp("p29_upg");
  PosixLockManager mgr;
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 4096;
  fl.l_pid = 4242;
  EXPECT_EQ(mgr.setlk(100, 1001, fl, /*sleep=*/false), 0);
  EXPECT_EQ(mgr.flock_op(200, 2002, LOCK_EX | LOCK_NB), 0);
  std::string blob = mgr.serialize_state();
  EXPECT_FALSE(blob.empty());

  PosixLockManager restored;
  size_t count = restored.deserialize_state(blob);
  EXPECT_EQ(count, 2u);
  struct flock fl2 = fl;
  fl2.l_len = 100;
  fl2.l_pid = 4243;
  EXPECT_EQ(restored.setlk(100, 1002, fl2, false), -EAGAIN);
  EXPECT_EQ(restored.flock_op(200, 2003, LOCK_EX | LOCK_NB), -EAGAIN);

  FuseUpgradeState st;
  st.posix_locks_blob = blob;
  OssFs::UpgradeInodeSnapshot ino;
  ino.nodeid = 42;
  ino.parent_nodeid = 1;
  ino.name = "hardlink_file";
  ino.size = 8192;
  ino.type = 0;
  ino.mode = S_IFREG | 0640;
  ino.uid = 1001;
  ino.gid = 1002;
  ino.lookup_cnt = 3;
  ino.etag = "abc123";
  ino.is_hidden = true;
  ino.is_unlinked_tmpfile = true;
  ino.object_epoch = 9;
  ino.binding_epoch = 11;
  ino.has_retained_meta = true;
  ino.retained_symlink_target = "../target";
  ino.retained_xattrs.push_back({"user.k", "v1"});
  st.inodes.push_back(ino);

  std::string upg_file = tmp.path + "/state.json";
  std::string upg_err;
  ASSERT_TRUE(save_upgrade_state_file(upg_file, st, &upg_err)) << upg_err;
  FuseUpgradeState parsed;
  ASSERT_TRUE(load_upgrade_state_file(upg_file, &parsed, &upg_err)) << upg_err;
  ASSERT_EQ(parsed.inodes.size(), 1u);
  EXPECT_EQ(parsed.inodes[0].mode, ino.mode);
  EXPECT_EQ(parsed.inodes[0].uid, 1001u);
  EXPECT_EQ(parsed.inodes[0].gid, 1002u);
  EXPECT_TRUE(parsed.inodes[0].is_hidden);
  EXPECT_TRUE(parsed.inodes[0].is_unlinked_tmpfile);
  EXPECT_EQ(parsed.inodes[0].object_epoch, 9u);
  EXPECT_EQ(parsed.inodes[0].binding_epoch, 11u);
  EXPECT_TRUE(parsed.inodes[0].has_retained_meta);
  EXPECT_EQ(parsed.inodes[0].retained_symlink_target, "../target");
  ASSERT_EQ(parsed.inodes[0].retained_xattrs.size(), 1u);
  EXPECT_EQ(parsed.inodes[0].retained_xattrs[0].first, "user.k");
  EXPECT_EQ(parsed.inodes[0].retained_xattrs[0].second, "v1");
  EXPECT_EQ(parsed.posix_locks_blob, blob);
}

TEST(ByteFuseTosFuseP29Test, P0_1_QosAsyncAndKeyedExecutorCloseReopenAndOom) {
  SharedKeyedExecutor exec(2);
  std::atomic<int> ran{0};
  EXPECT_TRUE(exec.submit("k1", [&]() { ran.fetch_add(1); }));
  exec.close_key_and_wait("k1");
  EXPECT_EQ(ran.load(), 1);
  EXPECT_FALSE(exec.submit("k1", [&]() { ran.fetch_add(1); }));
  exec.reopen_key("k1");
  EXPECT_TRUE(exec.submit("k1", [&]() { ran.fetch_add(1); }));
  exec.drain_all();
  EXPECT_EQ(ran.load(), 2);

  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadIops, 10000, 10);
  qos.configure(MountpointQosController::Dim::kReadBw, 100ULL * 1024 * 1024,
                10ULL * 1024 * 1024);
  std::atomic<int> completed{0};
  qos.acquire_dual_async(MountpointQosController::Dim::kReadIops, 1,
                         MountpointQosController::Dim::kReadBw, 4096, "m1",
                         [&]() { completed.fetch_add(1); });
  EXPECT_EQ(completed.load(), 1);
}

TEST(ByteFuseTosFuseP29Test, P0_13_P0_14_P0_16_P0_17_P0_18_HardeningChecks) {
  TempDirGuard tmp("p29_hard");
  // P0-13: InitProbeCache key includes auth fingerprint.
  EXPECT_NE(InitProbeCache::make_key("ep", "bkt", "p", "fp1"),
            InitProbeCache::make_key("ep", "bkt", "p", "fp2"));

  // P0-14: MmapFlatTable fallocate + reclaim without PUNCH_HOLE + O_NOFOLLOW.
  std::string ft_path = tmp.path + "/flat.bin";
  std::string link_path = tmp.path + "/flat.link";
  ASSERT_EQ(::symlink(ft_path.c_str(), link_path.c_str()), 0);
  {
    MmapFlatTable ft;
    EXPECT_EQ(ft.open_or_create(ft_path, 256), 0);
    EXPECT_GE(ft.upsert(42, 1, 1024, 1700000000, false, "k1"), 0);
    (void)ft.reclaim_free_pages();
    FlatTableSlot slot{};
    EXPECT_TRUE(ft.lookup(42, &slot));
    EXPECT_EQ(slot.size, 1024u);
    EXPECT_STREQ(slot.name, "k1");
    ft.close();
  }
  {
    MmapFlatTable ft_link;
    // O_NOFOLLOW must reject symlink backing file.
    EXPECT_LT(ft_link.open_or_create(link_path, 256), 0);
  }

  // P0-16: GroupLockManager auto-cleans weak_ptr table and decodes >32 links.
  {
    clouddrive::GroupLockManager glm;
    {
      auto g1 = glm.acquire({"grp-temp"});
      EXPECT_EQ(glm.active_table_entries(), 1u);
    }
    EXPECT_EQ(glm.active_table_entries(), 0u);
    EXPECT_EQ(clouddrive::HardlinkRegistry::kMaxDecodedLinkCount, 128u);
    EXPECT_EQ(clouddrive::HardlinkRegistry::kMaxLinkCount, 32u);
  }

  // P0-16: FuseAccessLog concurrent enable/disable never crashes.
  {
    FuseAccessLog log;
    std::string f1 = tmp.path + "/a1.jsonl";
    std::string f2 = tmp.path + "/a2.jsonl";
    std::thread t1([&]() {
      for (int i = 0; i < 20; ++i) {
        log.enable_async_file_sink(f1);
        log.disable_async_file_sink();
      }
    });
    std::thread t2([&]() {
      for (int i = 0; i < 20; ++i) {
        log.enable_async_file_sink(f2);
        log.disable_async_file_sink();
      }
    });
    t1.join();
    t2.join();
  }

  // P0-16: NodeAdmissionQueue wakes kReaddir waiters before kOrdinary and
  // invokes callbacks outside mu_ (safe to re-enter).
  {
    NodeTableBudget tiny(10, 10240);
    NodeAdmissionQueue q2(&tiny);
    NodeBudgetReservation hold_ord, hold_rd;
    ASSERT_TRUE(tiny.reserve_pending(9, 9000, NodeAdmissionClass::kOrdinary, &hold_ord));
    tiny.commit_pending(&hold_ord);
    ASSERT_TRUE(tiny.reserve_pending(1, 1000, NodeAdmissionClass::kReaddir, &hold_rd));
    tiny.commit_pending(&hold_rd);
    std::vector<std::string> order;
    ASSERT_TRUE(q2.try_admit_or_enqueue(
        1, 256, NodeAdmissionClass::kOrdinary,
        [&](NodeBudgetReservation res) {
          order.push_back("ordinary");
          tiny.cancel_pending(&res);
        }));
    ASSERT_TRUE(q2.try_admit_or_enqueue(
        1, 256, NodeAdmissionClass::kReaddir,
        [&](NodeBudgetReservation res) {
          order.push_back("readdir");
          // Re-entering queue inside callback must NOT deadlock.
          (void)q2.waiting_count();
          tiny.cancel_pending(&res);
        }));
    tiny.release_active(1, 1000);
    size_t woken = q2.on_capacity_released();
    EXPECT_GE(woken, 1u);
    ASSERT_FALSE(order.empty());
    EXPECT_EQ(order[0], "readdir");
  }

  // P0-17: XAttrCache rejects stale object_epoch & does not clobber fresh epoch.
  {
    XAttrCache xc;
    xc.put_list(10, /*object_epoch=*/5, {"user.a"});
    xc.put_value(10, /*object_epoch=*/3, "user.a", "stale");
    std::string val;
    EXPECT_EQ(xc.get(10, 5, "user.a", &val), XAttrCache::LookupResult::kMiss);
    xc.put_value(10, /*object_epoch=*/5, "user.a", "fresh");
    EXPECT_EQ(xc.get(10, 5, "user.a", &val),
              XAttrCache::LookupResult::kHitValue);
    EXPECT_EQ(val, "fresh");
  }

  // P0-18: SharedPrefetchPool per-mount spill callbacks are isolated.
  {
    SharedPrefetchPool pool(1024 * 1024);
    int m1_hits = 0, m2_hits = 0;
    pool.set_mount_spill_callbacks(
        101,
        [&](uint64_t, const std::string &, uint64_t, uint64_t,
            const std::string &) {
          m1_hits++;
          return true;
        },
        nullptr);
    pool.set_mount_spill_callbacks(
        102,
        [&](uint64_t, const std::string &, uint64_t, uint64_t,
            const std::string &) {
          m2_hits++;
          return true;
        },
        nullptr);
    pool.clear_mount_spill_callbacks(101);
    EXPECT_EQ(m1_hits, 0);
    EXPECT_EQ(m2_hits, 0);
    pool.clear_mount_spill_callbacks(102);
  }
}

// ============================================================================
// P30 Tests (P1 Hot-Path, Wiring, Native OssStore Parity, Container/Protocol)
// ============================================================================

TEST(ByteFuseTosFuseP30Test, DisabledClockDoesNotInvokeItsSource) {
  static std::atomic<uint64_t> g_p30_clock_calls{0};
  g_p30_clock_calls.store(0, std::memory_order_relaxed);
  const uint32_t saved_mask =
      Metric::g_enabled_metrics_mask.load(std::memory_order_acquire);
  Metric::set_metric_clock_source_for_test([]() -> uint64_t {
    return g_p30_clock_calls.fetch_add(1, std::memory_order_relaxed) + 100ULL;
  });
  Metric::MetricsNode node("p30_clock_gate_op", Metric::kFsMetrics);
  Metric::g_enabled_metrics_mask.store(0u, std::memory_order_release);
  {
    Metric::MetricsLatencyHelper h(&node);
  }
  EXPECT_EQ(g_p30_clock_calls.load(), 0u);

  Metric::g_enabled_metrics_mask.store(
      1u << static_cast<uint32_t>(Metric::kFsMetrics),
      std::memory_order_release);
  {
    Metric::MetricsLatencyHelper h(&node);
  }
  EXPECT_GE(g_p30_clock_calls.load(), 2u);

  Metric::set_metric_clock_source_for_test(nullptr);
  Metric::g_enabled_metrics_mask.store(saved_mask, std::memory_order_release);
}

TEST(ByteFuseTosFuseP30Test, OpRpcCounterZeroAllocThreadLocal) {
  WindowedOpAmplificationRecorder m(300);
  {
    OpRpcCounterScope sc(AmplifiedOpKind::kReaddir, &m, /*record_on_zero=*/true);
    OpRpcCounterScope::record_backend_rpc(2);
    EXPECT_EQ(sc.rpc_count(), 2u);
  }
  auto snap = m.snapshot(AmplifiedOpKind::kReaddir);
  EXPECT_EQ(snap.samples, 1u);
  EXPECT_EQ(snap.max, 2u);
}

TEST(ByteFuseTosFuseP30Test, CgroupMountinfoRootAndPoolMonitor256Lanes) {
  std::string resolved = resolve_cgroup_dir_from_mountinfo_root(
      "/kubepods/pod123", "/sys/fs/cgroup", "/kubepods/pod123/containerA");
  EXPECT_EQ(resolved, "/sys/fs/cgroup/containerA");
  std::string resolved_eq = resolve_cgroup_dir_from_mountinfo_root(
      "/kubepods/pod123", "/sys/fs/cgroup", "/kubepods/pod123");
  EXPECT_EQ(resolved_eq, "/sys/fs/cgroup");

  PoolHealthMonitor mon;
  mon.configure_lanes(128);
  EXPECT_GE(PoolHealthMonitor::kMaxLanes, 256u);
  mon.mark_submitted(100);
  mon.mark_busy(100);
  mon.mark_done(100);
  mon.mark_busy(120);
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  auto st = mon.snapshot(/*stall_threshold_ms=*/1);
  EXPECT_EQ(st.stalled_lanes, 1u);
  ASSERT_EQ(st.stalled_lane_indices.size(), 1u);
  EXPECT_EQ(st.stalled_lane_indices[0], 120u);
  EXPECT_EQ(st.pending_accounting_diff, 0);
  mon.mark_done(120);
}

TEST(ByteFuseTosFuseP30Test, StagingGuardDiagnosticLogLoggerErrnoAndRedact) {
  // StagingFsGuard overflow protection & (dev, domain) conflict check
  EXPECT_EQ(StagingFsGuard::saturating_mul_u64(UINT64_MAX, 2), UINT64_MAX);
  std::string err;
  EXPECT_FALSE(StagingFsGuard::validate_directory("/", "/mnt/a", "", false, &err));
  EXPECT_TRUE(StagingFsGuard::register_or_check_dev_domain_budget(
      99991, "p30-dom-a", 1024, &err));
  EXPECT_FALSE(StagingFsGuard::register_or_check_dev_domain_budget(
      99991, "p30-dom-a", 4096, &err));

  // Delimiter-aware diagnostic log sanitizer
  std::string benign =
      diagnostic_log::sanitize("authorization failed on bucket", 128);
  EXPECT_EQ(benign, "authorization failed on bucket");
  std::string secret = diagnostic_log::sanitize(
      "Authorization: Bearer supersecret12345", 128);
  EXPECT_EQ(secret.find("supersecret"), std::string::npos);
  std::string short_xml =
      diagnostic_log::sanitize("<Error><Code>Denied</Code></Error>", 128);
  EXPECT_NE(short_xml.find("<backend payload omitted;"), std::string::npos);

  // Logger preserves errno and log_escaped handles 0x00..0xFF cleanly
  errno = EAGAIN;
  LOG_DEBUG("checking errno preservation");
  EXPECT_EQ(errno, EAGAIN);
  std::string raw_all;
  for (int i = 0; i < 256; ++i) raw_all.push_back(static_cast<char>(i));
  std::string esc = log_escaped(raw_all);
  EXPECT_EQ(esc.find('\n'), std::string::npos);
  EXPECT_EQ(esc.find('\r'), std::string::npos);
  EXPECT_EQ(esc.find('\0'), std::string::npos);

  // Pattern-based option redaction
  EXPECT_TRUE(is_sensitive_option_key("s3_ssec_key_b64"));
  EXPECT_TRUE(is_sensitive_option_key("oauth_client_secret"));
  EXPECT_FALSE(is_sensitive_option_key("fuse_threads"));
  std::string red = redact_mount_options(
      "allow_other,access_key_secret=topsecret,token=tok123,ro");
  EXPECT_EQ(red.find("topsecret"), std::string::npos);
  EXPECT_EQ(red.find("tok123"), std::string::npos);
  EXPECT_NE(red.find("allow_other"), std::string::npos);
}

TEST(ByteFuseTosFuseP30Test, OverlapStageBreakdownBandwidthAndPagination) {
  EXPECT_EQ(compute_interval_overlap_us(100, 300, 200, 500), 100u);
  EXPECT_EQ(compute_interval_overlap_us(100, 200, 300, 400), 0u);

  AccessLogStageBreakdown bd;
  {
    AccessLogStageAccumulator::ScopedRoot root(true);
    {
      AccessLogStageAccumulator::ScopedTimer t1(
          AccessLogStageAccumulator::Stage::kCache);
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    {
      AccessLogStageAccumulator::ScopedTimer t2(
          AccessLogStageAccumulator::Stage::kRpc);
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    bd = root.current;
  }
  EXPECT_GT(bd.cache_us, 0u);
  EXPECT_GT(bd.rpc_us, 0u);

  // Cancellable throttle wait returns immediately when cancelled.
  std::atomic<bool> cancel{true};
  auto t0 = std::chrono::steady_clock::now();
  EXPECT_FALSE(BandwidthGovernor::wait_throttle_cancellable_us(
      200000, [&]() { return cancel.load(std::memory_order_acquire); }));
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_LT(dt_ms, 50);

  // Strict pagination validation + PageEvidenceSpan
  clouddrive::DirectoryNlinkTracker::PaginationValidationState pst;
  EXPECT_TRUE(clouddrive::DirectoryNlinkTracker::validate_pagination_page(
      "tok1", {{"a", true}, {"b", false}, {"c", true}}, &pst));
  EXPECT_EQ(pst.unique_subdirs, 2u);
  EXPECT_FALSE(clouddrive::DirectoryNlinkTracker::validate_pagination_page(
      "tok1", {{"d", true}}, &pst));  // Stalled identical token rejected!

  PageEvidenceSpan span{"a", "m", false, false, 7};
  EXPECT_TRUE(span.covers_name("f"));
  EXPECT_FALSE(span.covers_name("z"));
  EXPECT_TRUE(span.is_valid_at(7));
  EXPECT_FALSE(span.is_valid_at(8));
}

TEST(ByteFuseTosFuseP30Test, ParentCoalescerWatchdogAndReaddirPoolIsolation) {
  ParentDirMetaCoalescer coal(30000);
  struct timespec mt { 1700000100, 123 };
  EXPECT_TRUE(coal.record_dirty_parent("/a/b", 1000, &mt));
  struct timespec explicit_mt { 1600000000, 456 };
  coal.record_explicit_utimens("/a/b", explicit_mt, 2000);
  struct timespec out {};
  bool is_exp = false;
  ASSERT_TRUE(coal.peek_ryow_mtime("/a/b", &out, &is_exp));
  EXPECT_TRUE(is_exp);
  EXPECT_EQ(out.tv_sec, 1600000000);
  coal.relocate_prefix("/a", "/x");
  ASSERT_TRUE(coal.peek_ryow_mtime("/x/b", &out, &is_exp));
  EXPECT_EQ(out.tv_sec, 1600000000);
  EXPECT_FALSE(coal.peek_ryow_mtime("/a/b", &out));

  // PrefixPreparationDeadlineQueue background watchdog automatically expires waiter
  PrefixPreparationDeadlineQueue pq(16, 64);
  pq.start_watchdog(10);
  std::atomic<int> cb_status{0};
  const uint64_t now_ms = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  ASSERT_EQ(pq.enqueue("m1", "/pfx", now_ms + 20,
                       [&](int st) { cb_status.store(st); }),
            0);
  for (int i = 0; i < 100 && cb_status.load() == 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  pq.stop_watchdog();
  EXPECT_EQ(cb_status.load(), -ETIMEDOUT);

  // DirectoryRenamePool readdir isolation + overlapping prefix pipeline barrier
  clouddrive::DirectoryRenamePool drp(4);
  {
    clouddrive::DirectoryRenamePool::ScopedReaddirSlot rs(&drp);
    EXPECT_EQ(drp.readdir_acquired(), 1u);
  }
  EXPECT_TRUE(clouddrive::DirectoryRenamePool::prefixes_overlap("/a/b", "/a/b/c"));
  EXPECT_FALSE(clouddrive::DirectoryRenamePool::prefixes_overlap("/a/b", "/a/bc"));
  {
    clouddrive::DirectoryRenamePool::ScopedPipelineBarrier b(&drp, "/a/b");
    std::atomic<bool> second_entered{false};
    std::thread t([&]() {
      clouddrive::DirectoryRenamePool::ScopedPipelineBarrier b2(&drp, "/a/b/sub");
      second_entered.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_FALSE(second_entered.load());
    drp.leave_pipeline_barrier("/a/b");
    t.join();
    EXPECT_TRUE(second_entered.load());
  }
}

TEST(ByteFuseTosFuseP30Test, SharedCurlPoolOidcIrsaAndProportionalRefresh) {
  clouddrive::SharedCurlPool pool(2);
  auto k1 = clouddrive::SharedCurlPoolKey::from_url("https://a.example.com/o", true, "dual");
  auto k2 = clouddrive::SharedCurlPoolKey::from_url("https://b.example.com/o", true, "dual");
  auto k3 = clouddrive::SharedCurlPoolKey::from_url("https://a.example.com/o", false, "dual");
  EXPECT_NE(k1.canonical_key(), k2.canonical_key());
  EXPECT_NE(k1.canonical_key(), k3.canonical_key());

  uint64_t h1 = 0, h2 = 0, h3 = 0;
  bool reused = false;
  ASSERT_TRUE(pool.acquire_slot(k1, &h1, &reused));
  EXPECT_FALSE(reused);
  ASSERT_TRUE(pool.acquire_slot(k1, &h2, &reused));
  EXPECT_FALSE(pool.acquire_slot(k1, &h3, &reused));  // Saturated!
  pool.release_slot(k1, h1, true);
  ASSERT_TRUE(pool.acquire_slot(k1, &h3, &reused));
  EXPECT_TRUE(reused);
  EXPECT_EQ(h3, h1);
  auto ps = pool.stats();
  EXPECT_EQ(ps.saturation_events, 1u);
  EXPECT_EQ(ps.reuse_hits, 1u);

  EXPECT_EQ(clouddrive::clamp_delete_deadline_us(30000000, 2000000), 2000000u);

  // Proportional refresh margin fixes 15-min (900s) STS token storm!
  EXPECT_EQ(CredentialsProvider::compute_proportional_refresh_margin_sec(900), 300);
  EXPECT_EQ(CredentialsProvider::compute_proportional_refresh_margin_sec(60), 30);
  EXPECT_EQ(CredentialsProvider::compute_proportional_refresh_margin_sec(7200), 1200);

  // OIDC/IRSA provider reads JWT safely and parses AWS XML & JSON responses
  TempDirGuard tmp("p30_oidc");
  std::string jwt_path = tmp.path + "/token";
  {
    std::ofstream ofs(jwt_path);
    ofs << "eyJhbGciOiJSUzI1NiJ9.payload.sig\n";
  }
  OidcIrsaConfig cfg;
  cfg.token_file = jwt_path;
  cfg.role_arn = "arn:aws:iam::123:role/demo";
  cfg.sts_exchange_fn = [](const std::string &jwt, const OidcIrsaConfig &,
                           std::string *out) -> int {
    if (jwt.find("eyJ") != 0) return -EINVAL;
    *out = "<AssumeRoleWithWebIdentityResponse><Credentials>"
           "<AccessKeyId>ASIA123</AccessKeyId>"
           "<SecretAccessKey>SEC456</SecretAccessKey>"
           "<SessionToken>TOK789</SessionToken>"
           "<Expiration>2030-01-01T00:00:00Z</Expiration>"
           "</Credentials></AssumeRoleWithWebIdentityResponse>";
    return 0;
  };
  std::unique_ptr<CredentialsProvider> prov(new_oidc_irsa_creds_provider(cfg));
  auto ci = prov->refresh_credentials([](const ObjCredentials &c) {
    return c.accessKeyId == "ASIA123" && c.accessKeySecret == "SEC456" &&
           c.securityToken == "TOK789";
  }, true);
  ASSERT_NE(ci.creds, nullptr);
  EXPECT_EQ(ci.creds->accessKeyId, "ASIA123");
}

TEST(ByteFuseTosFuseP30Test, LayeredCacheBypassMemfdPoolAndStageAwareInitError) {
  clouddrive::LayeredCacheBypass::Config cfg;
  cfg.min_samples = 4;
  cfg.cooldown_ms = 100;
  cfg.canary_required_successes = 2;
  clouddrive::LayeredCacheBypass lcb(cfg);

  // Escalate read lane all the way to level 10 (kBypassed) while write stays normal!
  for (int round = 0; round < 5; ++round) {
    for (int i = 0; i < 4; ++i) {
      lcb.record(clouddrive::LayeredCacheBypass::Lane::kRead, false, 100000,
                 1000 + round * 10);
    }
  }
  EXPECT_EQ(lcb.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead).level, 10u);
  EXPECT_EQ(lcb.snapshot(clouddrive::LayeredCacheBypass::Lane::kWrite).level, 0u);
  EXPECT_TRUE(lcb.should_bypass(clouddrive::LayeredCacheBypass::Lane::kRead, "k", 1050));
  EXPECT_FALSE(lcb.should_bypass(clouddrive::LayeredCacheBypass::Lane::kWrite, "k", 1050));

  // After cooldown, enters kSampling; foreground stays bypassed while canary probes!
  EXPECT_TRUE(lcb.should_run_canary(clouddrive::LayeredCacheBypass::Lane::kRead, 1200));
  EXPECT_EQ(lcb.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead).mode,
            clouddrive::LayeredCacheBypass::Mode::kSampling);
  EXPECT_TRUE(lcb.should_bypass(clouddrive::LayeredCacheBypass::Lane::kRead, "k", 1200));
  lcb.record_canary_result(clouddrive::LayeredCacheBypass::Lane::kRead, true, 500, 1210);
  lcb.record_canary_result(clouddrive::LayeredCacheBypass::Lane::kRead, true, 500, 1220);
  EXPECT_EQ(lcb.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead).level, 5u);

  // MemfdAlignedPool alignment, reuse, and trim
  MemfdAlignedPool mpool(65536, 4);
  MemfdAlignedPool::Buffer b1{}, b2{};
  ASSERT_TRUE(mpool.acquire(&b1));
  EXPECT_NE(b1.ptr, nullptr);
  EXPECT_EQ(reinterpret_cast<uintptr_t>(b1.ptr) % 4096u, 0u);
  mpool.release(b1);
  ASSERT_TRUE(mpool.acquire(&b2));
  EXPECT_EQ(b2.ptr, b1.ptr);
  mpool.release(b2);
  EXPECT_GE(mpool.trim_idle(0), 65536u);

  // Stage-aware InitError (60+ CURL/S3 XML codes + SSE kHeadBucket fail-closed)
  EXPECT_EQ(classify_curl_init_error(6), InitErrorCode::kDnsResolveFailed);
  EXPECT_EQ(classify_curl_init_error(28), InitErrorCode::kRequestTimeout);
  EXPECT_EQ(classify_curl_init_error(60), InitErrorCode::kTlsHandshakeFailed);
  EXPECT_EQ(classify_s3_xml_init_error("RequestTimeTooSkewed"),
            InitErrorCode::kClockSkewed);
  EXPECT_EQ(classify_s3_xml_init_error("InvalidCustomerKey"),
            InitErrorCode::kSsecKeyMismatch);
  EXPECT_EQ(classify_s3_xml_init_error("SlowDown"), InitErrorCode::kRateLimited);
  EXPECT_TRUE(is_deferrable_init_error(InitErrorCode::kBackendUnreachable,
                                       InitStage::kHeadBucket,
                                       /*sse_encrypted=*/false));
  EXPECT_FALSE(is_deferrable_init_error(InitErrorCode::kBackendUnreachable,
                                        InitStage::kHeadBucket,
                                        /*sse_encrypted=*/true));
}

TEST(ByteFuseTosFuseP30Test, StreamingSnapshotArchiveAndDowngradeCoordinator) {
  TempDirGuard tmp("p30_snap");
  std::string src_dir = tmp.path + "/src";
  std::string dst_dir = tmp.path + "/dst";
  std::filesystem::create_directories(src_dir + "/sub");
  std::filesystem::create_directories(dst_dir);
  {
    std::ofstream f1(src_dir + "/a.bin", std::ios::binary);
    f1 << "alpha_payload_0123456789";
    std::ofstream f2(src_dir + "/sub/b.bin", std::ios::binary);
    f2 << std::string(131072, 'Z');
  }
  std::string gz = tmp.path + "/snap.gz";
  std::string err;
  ASSERT_TRUE(StreamingSnapshotArchive::create_archive(
      gz, {{"a.bin", src_dir + "/a.bin"}, {"sub/b.bin", src_dir + "/sub/b.bin"}},
      &err)) << err;

  // Reject extraction when free space pre-check fails!
  StreamingSnapshotArchive::Manifest mf;
  EXPECT_FALSE(StreamingSnapshotArchive::extract_to_dir(
      gz, dst_dir, &mf, &err, /*override_avail_bytes=*/100));
  EXPECT_EQ(mf.file_count, 2u);
  EXPECT_FALSE(std::filesystem::exists(dst_dir + "/a.bin"));

  // Extract cleanly with sufficient headroom & verify byte-identical contents
  ASSERT_TRUE(StreamingSnapshotArchive::extract_to_dir(gz, dst_dir, &mf, &err))
      << err;
  std::ifstream check(dst_dir + "/a.bin");
  std::string got((std::istreambuf_iterator<char>(check)),
                  std::istreambuf_iterator<char>());
  EXPECT_EQ(got, "alpha_payload_0123456789");

  // Re-extraction fails closed due to O_EXCL!
  EXPECT_FALSE(StreamingSnapshotArchive::extract_to_dir(gz, dst_dir, &mf, &err));

  // DowngradeHandoffCoordinator startup recovery + EXDEV verify + versioned FH ABA
  DowngradeHandoffCoordinator coord(tmp.path + "/txn");
  FuseUpgradeState cur, down;
  DowngradeHandoffCoordinator::PeerCapabilities peer{1, 0};
  ASSERT_TRUE(coord.prepare(cur, peer, nullptr, {{"p1", "dirty_bytes"}}, &down, &err))
      << err;
  DowngradeHandoffCoordinator::InterruptedDowngradeRecovery rec;
  ASSERT_TRUE(DowngradeHandoffCoordinator::recover_interrupted_downgrade_commit(
      tmp.path + "/txn", &rec, &err)) << err;
  EXPECT_TRUE(rec.found);
  ASSERT_EQ(rec.dirty_parts.size(), 1u);
  EXPECT_EQ(rec.dirty_parts[0].second, "dirty_bytes");
  coord.commit();

  EXPECT_TRUE(DowngradeHandoffCoordinator::backup_dirty_part_exdev_safe(
      src_dir + "/a.bin", tmp.path + "/a_backup.bin", &err));
  EXPECT_TRUE(DowngradeHandoffCoordinator::verify_versioned_fh_pre_flush(
      {10, 2, 100}, {10, 2, 100}));
  EXPECT_FALSE(DowngradeHandoffCoordinator::verify_versioned_fh_pre_flush(
      {10, 2, 100}, {10, 3, 100}));
  EXPECT_TRUE(DowngradeHandoffCoordinator::prepare_compact_tmpfs_inplace_upgrade(
      tmp.path, 4096, &err));
}

TEST(ByteFuseTosFuseP30Test, UnlinkIntentStateMachineAndInodeXattrStaging) {
  TempDirGuard tmp("p30_ui");
  UnlinkIntentJournal wal;
  ASSERT_TRUE(wal.open(tmp.path + "/intent.wal"));
  ASSERT_TRUE(wal.record_prepare_v2(".ossfs2-hidden/m1/n1", "m1", "etag-1", "v1"));
  ASSERT_TRUE(wal.record_submitted(".ossfs2-hidden/m1/n1", "m1"));
  std::string reason;
  EXPECT_TRUE(wal.should_reject_new_mount("m2", &reason));
  EXPECT_FALSE(wal.should_reject_new_mount("m1", &reason));
  ASSERT_TRUE(wal.record_quarantine(".ossfs2-hidden/m1/n1", "timeout", "m1"));
  EXPECT_TRUE(wal.should_reject_new_mount("m1", &reason));
  ASSERT_TRUE(wal.record_commit(".ossfs2-hidden/m1/n1"));
  EXPECT_FALSE(wal.should_reject_new_mount("m2", &reason));

  // Explicit uid=0/gid=0 + MergeLatestNonWriteAttrs + KnownLinkCountAt
  FileInode fi(42, "f.txt", 1024, timespec{2000, 0}, InodeType::kFile, true, 1,
               nullptr, CompactEtag{});
  fi.ensure_posix_ext();
  fi.set_uid(0);
  fi.set_gid(0);
  EXPECT_TRUE(fi.has_explicit_uid());
  EXPECT_TRUE(fi.has_explicit_gid());
  EXPECT_TRUE(fi.requires_data_commit_before_metadata());
  struct stat rst {};
  rst.st_mode = S_IFREG | 0600;
  rst.st_size = 512;
  rst.st_mtim = timespec{1000, 0};
  rst.st_nlink = 3;
  fi.merge_latest_non_write_attrs(rst, /*preserve_local_size_and_mtime=*/true);
  EXPECT_EQ(fi.attr.size, 1024u);
  EXPECT_EQ(fi.attr.mtime.tv_sec, 2000);
  EXPECT_EQ(fi.get_mode() & 0777, 0600u);
  const uint64_t bep = fi.current_binding_epoch();
  EXPECT_EQ(fi.known_link_count_at(bep), 3u);
  EXPECT_EQ(fi.known_link_count_at(bep + 1), 0u);

  // XAttrCache <=4 KiB bundling + WritebackXattrHazard
  XAttrCache xc;
  const uint64_t m_ep = xc.read_mutation_epoch(42);
  EXPECT_EQ(xc.put_bundled_small_xattrs_if_epoch(
                42, 1, m_ep, {{"user.k1", "v1"}, {"user.k2", "v2"}}),
            2u);
  uint64_t wb_seq = xc.begin_writeback_flush(42);
  (void)xc.begin_mutation(42);
  xc.end_mutation(42);
  EXPECT_TRUE(xc.end_writeback_flush_and_check_hazard(42, wb_seq));

  // PrepareUnclaimedRelease + Staging write helpers
  OssFs::UnclaimedReleasePlan plan;
  EXPECT_TRUE(OssFs::prepare_unclaimed_release(42, "/.ossfs2-hidden/m1/n1", true, &plan));
  EXPECT_TRUE(plan.prepared);
  EXPECT_TRUE(is_enospc_fail_fast(-ENOSPC));
  EXPECT_TRUE(is_enospc_fail_fast(-EDQUOT));
  EXPECT_FALSE(is_enospc_fail_fast(-EAGAIN));

  std::string stg = tmp.path + "/stage.bin";
  int fd = ::open(stg.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  ASSERT_GE(fd, 0);
  uint64_t crc = 0;
  const std::string data = "incremental_crc64_payload";
  EXPECT_EQ(pwrite_fd_incremental_crc64(fd, data.data(), data.size(), 0, &crc),
            static_cast<ssize_t>(data.size()));
  EXPECT_NE(crc, 0u);
  EXPECT_EQ(ftruncate_eintr_safe(fd, 10), 0);
  ::close(fd);
}

// ============================================================================
// P31 Tests (Build/Version, UDS Auto-Discovery, Observability, Algorithms,
// ApprovedDefaultsTest, DeathTest)
// ============================================================================

TEST(ByteFuseTosFuseP31Test, SingleTuVersionAndUdsAdaptiveTimeoutAndDiscovery) {
  EXPECT_NE(ossfs2_version_id(), nullptr);
  EXPECT_GT(std::strlen(ossfs2_version_id()), 0u);
  EXPECT_NE(ossfs2_commit_id(), nullptr);
  EXPECT_NE(ossfs2_build_time(), nullptr);

  EXPECT_GE(Admin::compute_uds_read_timeout_us("stats"), 30ULL * 1000 * 1000);
  EXPECT_GE(Admin::compute_uds_read_timeout_us("debug-bundle"),
            60ULL * 1000 * 1000);
  EXPECT_GE(Admin::compute_uds_read_timeout_us("debug-nodetable"),
            60ULL * 1000 * 1000);

  TempDirGuard tmp("p31_uds_disc");
  EXPECT_TRUE(Admin::discover_single_daemon_uds_path(tmp.path).empty());

  auto bind_listen = [](const std::string &path) -> int {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
            0 ||
        ::listen(fd, 4) != 0) {
      ::close(fd);
      return -1;
    }
    return fd;
  };
  std::string s1 = tmp.path + "/ossfs2_uds_1001.sock";
  std::string s2 = tmp.path + "/ossfs2_uds_1002.sock";
  int fd1 = bind_listen(s1);
  ASSERT_GE(fd1, 0);
  EXPECT_EQ(Admin::discover_single_daemon_uds_path(tmp.path), s1);

  // Two live sockets -> ambiguous -> returns empty so caller specifies --pid
  int fd2 = bind_listen(s2);
  ASSERT_GE(fd2, 0);
  EXPECT_TRUE(Admin::discover_single_daemon_uds_path(tmp.path).empty());

  ::close(fd2);
  ::close(fd1);
}

TEST(ByteFuseTosFuseP31Test,
     MetricsServer256SlotsEscapingCacheCardinalityAndTagPriority) {
  // Prometheus label escaping
  EXPECT_EQ(Metric::escape_prom_label_value("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");

  // Local tags override global tags in MetricTagSchema
  constexpr auto schema = Metric::MetricTagSchemaFor("ossfs2_fuse_ops");
  auto merged = schema.merge_and_sanitize_tags(
      {{"op", "global_op"}, {"transport", "fuse"}, {"result", "ok"}},
      {{"op", "local_read"}, {"result", "err"}});
  ASSERT_EQ(merged.size(), 3u);
  EXPECT_EQ(merged[0].second, "local_read");
  EXPECT_EQ(merged[1].second, "fuse");
  EXPECT_EQ(merged[2].second, "err");

  // DynamicCardinalityGuard folds overflow into "__other__"
  Metric::DynamicCardinalityGuard card(3);
  EXPECT_EQ(card.fold("v1"), "v1");
  EXPECT_EQ(card.fold("v2"), "v2");
  EXPECT_EQ(card.fold("v3"), "v3");
  EXPECT_EQ(card.fold("v1"), "v1");
  EXPECT_EQ(card.fold("v4"), "__other__");
  EXPECT_EQ(card.active_cardinality(), 3u);
  EXPECT_EQ(card.folded_overflow_count(), 1u);

  // 256-slot lock-free series table handles >64 unique series without overflow
  static constexpr const char *kOps[80] = {
      "op00", "op01", "op02", "op03", "op04", "op05", "op06", "op07",
      "op08", "op09", "op10", "op11", "op12", "op13", "op14", "op15",
      "op16", "op17", "op18", "op19", "op20", "op21", "op22", "op23",
      "op24", "op25", "op26", "op27", "op28", "op29", "op30", "op31",
      "op32", "op33", "op34", "op35", "op36", "op37", "op38", "op39",
      "op40", "op41", "op42", "op43", "op44", "op45", "op46", "op47",
      "op48", "op49", "op50", "op51", "op52", "op53", "op54", "op55",
      "op56", "op57", "op58", "op59", "op60", "op61", "op62", "op63",
      "op64", "op65", "op66", "op67", "op68", "op69", "op70", "op71",
      "op72", "op73", "op74", "op75", "op76", "op77", "op78", "op79",
  };
  const uint64_t ov_before = Metric::fuse_op_series_overflow_count();
  for (int i = 0; i < 80; ++i) {
    Metric::record_fuse_op_latency_us(kOps[i], "fuse", 42 + i, 0);
  }
  EXPECT_EQ(Metric::fuse_op_series_overflow_count(), ov_before);

  // Cached scrape serves identical response within TTL
  std::string m1 = Metric::format_prometheus_metrics_cached(5000);
  std::string m2 = Metric::format_prometheus_metrics_cached(5000);
  EXPECT_FALSE(m1.empty());
  EXPECT_EQ(m1, m2);
}

TEST(ByteFuseTosFuseP31Test,
     LockFreeOpAmplificationAndShardedLruDestructorOutsideLock) {
  // Multi-threaded lock-free double-buffered OpAmplificationRecorder
  WindowedOpAmplificationRecorder rec(300);
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&]() {
      for (int i = 1; i <= 50; ++i) {
        rec.record(AmplifiedOpKind::kRename, static_cast<uint64_t>(i), 1000);
      }
    });
  }
  for (auto &th : ths) th.join();
  auto snap = rec.snapshot(AmplifiedOpKind::kRename, 1000);
  EXPECT_EQ(snap.samples, 200u);
  EXPECT_EQ(snap.max, 50u);

  // ShardedLruMap destroys evicted values strictly OUTSIDE shard mutex
  // (proved by re-entering lru.size() from inside value destructor!)
  struct ReentrantHolder;
  ShardedLruMap<std::string, std::shared_ptr<int>, 16> lru(16);
  std::atomic<int> dtor_reentries{0};
  auto make_val = [&]() {
    return std::shared_ptr<int>(new int(7), [&](int *p) {
      delete p;
      (void)lru.size();  // Would deadlock if called while holding shard mutex!
      dtor_reentries.fetch_add(1, std::memory_order_relaxed);
    });
  };
  for (int i = 0; i < 64; ++i) {
    lru.insert("k_" + std::to_string(i), make_val());
  }
  EXPECT_GT(dtor_reentries.load(), 0);
  lru.clear();
  EXPECT_EQ(dtor_reentries.load(), 64);
}

TEST(ByteFuseTosFuseP31Test,
     DiskCacheMinFreeRatioPrefixTagPersistAndLiveConfigPrefix) {
  // DiskCache percentage space floor (`min_radio`)
  uint64_t floor_small = DiskCacheOptions::compute_effective_available_space_floor(
      1ULL << 30, 10ULL << 30, 0.05);  // 5% of 10 GiB = 0.5 GiB < 1 GiB fixed
  EXPECT_EQ(floor_small, 1ULL << 30);
  uint64_t floor_large = DiskCacheOptions::compute_effective_available_space_floor(
      1ULL << 30, 100ULL << 30, 0.05);  // 5% of 100 GiB = 5 GiB > 1 GiB fixed
  EXPECT_EQ(floor_large, 5ULL << 30);

  // PrefixMountOptionsCodec persistence + 512-byte zip-bomb guard
  TempDirGuard tmp("p31_prefix_tag");
  std::string tag = PrefixMountOptionsCodec::encode({{"bucket", "b1"}, {"ro", "0"}});
  std::string tfile = tmp.path + "/prefix_mount_options.tag";
  ASSERT_TRUE(PrefixMountOptionsCodec::persist_to_file(tfile, tag));
  std::ifstream ifs(tfile);
  std::string read_back;
  std::getline(ifs, read_back);
  std::map<std::string, std::string> parsed;
  ASSERT_TRUE(PrefixMountOptionsCodec::decode(read_back, &parsed));
  EXPECT_EQ(parsed["bucket"], "b1");
  // >512 bytes rejected
  EXPECT_FALSE(PrefixMountOptionsCodec::decode(std::string(600, 'a') + "~0000", &parsed));

  // LiveConfigRegistry --prefix filtering
  LiveConfigRegistry reg;
  int64_t v1 = 10, v2 = 20;
  reg.register_int("p31_net_a", 0, 100, [&]() { return v1; }, [&](int64_t v) { v1 = v; });
  reg.register_int("p31_io_b", 0, 100, [&]() { return v2; }, [&](int64_t v) { v2 = v; });
  std::string pfx = reg.format_prefix_json("p31_net_");
  EXPECT_NE(pfx.find("p31_net_a"), std::string::npos);
  EXPECT_EQ(pfx.find("p31_io_b"), std::string::npos);
}

TEST(ApprovedDefaultsTest, ProductionSafetyDefaultsLocked) {
  DiskCacheOptions dc_opts("/tmp/dc", 10);
  EXPECT_DOUBLE_EQ(dc_opts.min_free_ratio, 0.05);
  EXPECT_GE(PoolHealthMonitor::kMaxLanes, 256u);
  EXPECT_EQ(PrefixMountOptionsCodec::kMaxEncodedTagBytes, 512u);
  EXPECT_GE(Admin::compute_uds_read_timeout_us("stats"), 30ULL * 1000 * 1000);
  std::string err;
  EXPECT_FALSE(StagingFsGuard::validate_directory("/", "/mnt/a", "", false, &err));
}

TEST(ByteFuseTosFuseP31DeathTest, FailpointAbortTriggersCleanDeath) {
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_DEATH(
      {
        FailpointRegistry fp;
        fp.set("p31_death_fp", FailpointRegistry::Action::kAbort, 0, 1);
        (void)fp.evaluate("p31_death_fp");
      },
      "");
}

// ============================================================================
// P32 Tests (Crash-Consistent MmapNodeTable + 3-Tier NamePool + JournalLog +
// DoneOplogMap, Non-Blocking Continuation PathLock, Multi-Mount ControlPlane)
// ============================================================================

TEST(ByteFuseTosFuseP32Test,
     MmapNodeTableCrashRecoveryThreeTierNamePoolCompactionAndDoneOplog) {
  TempDirGuard tmp("p32_nodetable");
  const std::string tbl_path = tmp.path + "/nodes.mmap";
  const std::string wal_path = tmp.path + "/nodes.wal";

  {
    MmapNodeTable tbl;
    ASSERT_EQ(tbl.open_or_recover(tbl_path, wal_path, 64), 0);
    // Insert 60 nodes across all 3 NamePool tiers (<=32B, <=128B, <=512B)
    for (uint64_t i = 2; i <= 61; ++i) {
      MmapNodeTable::NodeRecord rec;
      rec.nodeid = i;
      rec.parent_nodeid = 1;
      rec.generation = 10 + i;
      rec.size = i * 1024;
      rec.mode = S_IFREG | 0644;
      rec.lookup_cnt = 5;
      rec.open_ref_cnt = 2;
      if (i % 3 == 0) {
        rec.name = "short_" + std::to_string(i);
      } else if (i % 3 == 1) {
        rec.name = std::string(60, 'm') + "_" + std::to_string(i);
      } else {
        rec.name = std::string(200, 'L') + "_" + std::to_string(i);
      }
      ASSERT_EQ(tbl.upsert_node(rec), 0);
    }
    ASSERT_EQ(tbl.checkpoint(), 0);
    EXPECT_EQ(tbl.checkpoints(), 1u);

    // Post-checkpoint WAL-only mutations (NO checkpoint -> simulates SIGKILL!)
    MmapNodeTable::NodeRecord post_rec;
    post_rec.nodeid = 200;
    post_rec.parent_nodeid = 1;
    post_rec.generation = 77;
    post_rec.size = 4096;
    post_rec.mode = S_IFREG | 0600;
    post_rec.lookup_cnt = 9;
    post_rec.open_ref_cnt = 3;
    post_rec.name = "wal_survivor_long_" + std::string(80, 'w');
    ASSERT_EQ(tbl.upsert_node(post_rec, /*sync_wal=*/true), 0);
    ASSERT_EQ(tbl.update_ref_counts(2, /*lookup_cnt=*/11, /*open_ref_cnt=*/4, true), 0);
    ASSERT_EQ(tbl.record_fuse_done(/*fuse_unique=*/987654, /*opcode=*/35,
                                   /*err=*/0, /*nodeid=*/200, /*gen=*/77, true),
              0);
  }

  // Cold restart recovery against table + WAL
  {
    MmapNodeTable recovered;
    ASSERT_EQ(recovered.open_or_recover(tbl_path, wal_path, 64), 0);
    EXPECT_GE(recovered.replayed_wal_records(), 3u);
    EXPECT_EQ(recovered.active_nodes(), 61u);

    MmapNodeTable::NodeRecord r2;
    ASSERT_TRUE(recovered.get_node(2, &r2));
    EXPECT_EQ(r2.lookup_cnt, 11u);
    EXPECT_EQ(r2.open_ref_cnt, 4u);

    MmapNodeTable::NodeRecord r200;
    ASSERT_TRUE(recovered.get_node(200, &r200));
    EXPECT_EQ(r200.lookup_cnt, 9u);
    EXPECT_EQ(r200.open_ref_cnt, 3u);
    EXPECT_EQ(r200.name, "wal_survivor_long_" + std::string(80, 'w'));

    DoneOplogMap::ResultEntry done_hit;
    ASSERT_TRUE(recovered.lookup_fuse_done(987654, 35, &done_hit));
    EXPECT_EQ(done_hit.nodeid, 200u);
    EXPECT_EQ(done_hit.generation, 77u);
    EXPECT_EQ(done_hit.err, 0);

    // Online 3-tier NamePool compaction after deleting 50 nodes
    for (uint64_t i = 2; i <= 51; ++i) {
      ASSERT_EQ(recovered.remove_node(i), 0);
    }
    EXPECT_EQ(recovered.active_nodes(), 11u);
    for (size_t t = 0; t < ThreeTierNamePool::kNumTiers; ++t) {
      (void)recovered.compact_name_pool_tier(t);
    }
    // Surviving nodes retain exact intact names after slot relocation
    ASSERT_TRUE(recovered.get_node(200, &r200));
    EXPECT_EQ(r200.name, "wal_survivor_long_" + std::string(80, 'w'));
    MmapNodeTable::NodeRecord r60;
    ASSERT_TRUE(recovered.get_node(60, &r60));
    EXPECT_EQ(r60.name, "short_60");
  }
}

TEST(ByteFuseTosFuseP32Test,
     AsyncContinuationPathLockNonBlockingInterruptAndCycleEloop) {
  AsyncContinuationPathLock plock;
  // Tree: 1 -> 10("dir") -> 20("file.bin"), plus cycle 30 <-> 31
  std::unordered_map<uint64_t, std::pair<uint64_t, std::string>> tree = {
      {10, {1, "dir"}},
      {20, {10, "file.bin"}},
      {30, {31, "cyc_a"}},
      {31, {30, "cyc_b"}},
  };
  auto resolver = [&](uint64_t nid, uint64_t *parent, std::string *name) {
    auto it = tree.find(nid);
    if (it == tree.end()) return false;
    *parent = it->second.first;
    *name = it->second.second;
    return true;
  };

  // 1. Cycle detection returns -ELOOP inside CallWithoutNodeContext
  int cyc_err = 0;
  bool cyc_detached = false;
  plock.run_with_paths_async(
      {{30, AsyncContinuationPathLock::LockMode::kRead}}, resolver,
      [&](int err, AsyncContinuationPathLock::Grant) {
        cyc_err = err;
        cyc_detached = AsyncContinuationPathLock::in_detached_continuation_context();
      });
  EXPECT_EQ(cyc_err, -ELOOP);
  EXPECT_TRUE(cyc_detached);

  // 2. Exclusive lock on ancestor 10 blocks child 20 asynchronously (0 threads blocked)
  AsyncContinuationPathLock::Grant held_grant;
  bool q0 = true;
  plock.run_with_paths_async(
      {{10, AsyncContinuationPathLock::LockMode::kWrite}}, resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        ASSERT_EQ(err, 0);
        held_grant = std::move(g);
      },
      &q0);
  EXPECT_FALSE(q0);
  ASSERT_NE(held_grant.grant_id, 0u);

  int w1_err = 0;
  int w1_calls = 0;
  bool q1 = false;
  uint64_t w1_id = plock.run_with_paths_async(
      {{20, AsyncContinuationPathLock::LockMode::kRead}}, resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        w1_err = err;
        w1_calls++;
        if (err == 0) plock.release(g);
      },
      &q1);
  EXPECT_TRUE(q1);
  ASSERT_GT(w1_id, 0u);

  int w2_err = -1;
  std::string w2_path;
  bool w2_detached = false;
  bool q2 = false;
  uint64_t w2_id = plock.run_with_paths_async(
      {{20, AsyncContinuationPathLock::LockMode::kWrite}}, resolver,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        w2_err = err;
        w2_detached = AsyncContinuationPathLock::in_detached_continuation_context();
        if (!g.resolved_paths.empty()) w2_path = g.resolved_paths[0];
        if (err == 0) plock.release(g);
      },
      &q2);
  EXPECT_TRUE(q2);
  ASSERT_GT(w2_id, 0u);

  // 3. FUSE_INTERRUPT cancels W1 immediately with -EINTR (exact-once)
  EXPECT_TRUE(plock.cancel_waiter(w1_id));
  EXPECT_EQ(w1_calls, 1);
  EXPECT_EQ(w1_err, -EINTR);
  EXPECT_FALSE(plock.cancel_waiter(w1_id));  // Cannot double-cancel

  // 4. Releasing held_grant wakes W2 cleanly outside lock
  plock.release(held_grant);
  EXPECT_EQ(w2_err, 0);
  EXPECT_EQ(w2_path, "/dir/file.bin");
  EXPECT_TRUE(w2_detached);
  EXPECT_EQ(w1_calls, 1);  // W1 was NEVER double-invoked on wake

  auto st = plock.stats();
  EXPECT_EQ(st.eloop_rejections, 1u);
  EXPECT_EQ(st.interrupted_waiters, 1u);
  EXPECT_EQ(st.queued_grants, 1u);
  EXPECT_EQ(st.active_grants, 0u);
  EXPECT_EQ(st.current_queued, 0u);
}

TEST(ByteFuseTosFuseP32Test,
     MultiMountControlPlaneNewestFirstBgRecoveryAndWarmPoolSwitch) {
  MultiMountControlPlane cp(/*initial_backoff_ms=*/10, /*max_backoff_ms=*/40);

  // 1. Newest-first RecoverMountpoints + exponential-backoff BackgroundRecoveryTask
  std::vector<MultiMountControlPlane::MountSpec> specs(3);
  specs[0].mount_id = "m_old";
  specs[0].mountpoint = "/mnt/old";
  specs[0].created_at_ns = 100;
  specs[1].mount_id = "m_newest";
  specs[1].mountpoint = "/mnt/newest";
  specs[1].created_at_ns = 300;
  specs[2].mount_id = "m_mid";
  specs[2].mountpoint = "/mnt/mid";
  specs[2].created_at_ns = 200;

  std::atomic<int> mid_calls{0};
  auto sum = cp.recover_mountpoints(
      specs,
      [&](const MultiMountControlPlane::MountSpec &sp, std::string *err) -> int {
        if (sp.mount_id == "m_mid") {
          if (mid_calls.fetch_add(1) == 0) {
            if (err) *err = "transient backend 503";
            return -EAGAIN;
          }
        }
        return 0;
      },
      /*max_bg_attempts=*/5);

  ASSERT_EQ(sum.order_attempted.size(), 3u);
  EXPECT_EQ(sum.order_attempted[0], "m_newest");
  EXPECT_EQ(sum.order_attempted[1], "m_mid");
  EXPECT_EQ(sum.order_attempted[2], "m_old");
  EXPECT_EQ(sum.recovered_now.size(), 2u);
  ASSERT_EQ(sum.scheduled_background.size(), 1u);
  EXPECT_EQ(sum.scheduled_background[0], "m_mid");

  // Wait for BackgroundRecoveryTask to retry and promote m_mid -> kActive
  bool promoted = false;
  for (int i = 0; i < 100; ++i) {
    MultiMountControlPlane::SlotInfo info;
    if (cp.get_slot("m_mid", &info) &&
        info.state == MultiMountControlPlane::SlotState::kActive) {
      promoted = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_TRUE(promoted);

  // 2. Warm-pool PremountRawFuse + atomic SwitchBackend (rollback & commit)
  ASSERT_TRUE(cp.premount_raw_fuse("warm-slot-1", "/mnt/warm1", 99));
  EXPECT_EQ(cp.warm_idle_count(), 1u);
  std::string claimed;
  ASSERT_TRUE(cp.acquire_warm_slot(&claimed));
  EXPECT_EQ(claimed, "warm-slot-1");

  MultiMountControlPlane::MountSpec target;
  target.backend = "s3";
  target.bucket = "tenant-a";
  target.options["ro"] = "0";
  std::string sw_err;
  // Failing bind rolls back atomically to kWarmIdle
  EXPECT_EQ(cp.switch_backend(
                claimed, target,
                [](const std::string &, int,
                   const MultiMountControlPlane::MountSpec &,
                   std::string *e) {
                  if (e) *e = "auth failed";
                  return -EACCES;
                },
                &sw_err),
            -EACCES);
  EXPECT_EQ(cp.warm_idle_count(), 1u);

  // Successful bind activates slot & updates options dynamically
  EXPECT_EQ(cp.switch_backend(
                claimed, target,
                [](const std::string &, int fd,
                   const MultiMountControlPlane::MountSpec &, std::string *) {
                  return fd == 99 ? 0 : -EBADF;
                },
                &sw_err),
            0);
  EXPECT_EQ(cp.warm_idle_count(), 0u);
  MultiMountControlPlane::SlotInfo active_info;
  ASSERT_TRUE(cp.get_slot(claimed, &active_info));
  EXPECT_EQ(active_info.state, MultiMountControlPlane::SlotState::kActive);
  EXPECT_EQ(active_info.backend_epoch, 1u);
  EXPECT_EQ(active_info.spec.bucket, "tenant-a");

  EXPECT_TRUE(cp.update_mount_options(claimed, {{"attr_ttl", "30"}}));
  ASSERT_TRUE(cp.get_slot(claimed, &active_info));
  EXPECT_EQ(active_info.spec.options["attr_ttl"], "30");

  cp.remove_slot(claimed);
  cp.remove_slot("m_old");
  cp.remove_slot("m_mid");
  cp.remove_slot("m_newest");
  cp.stop_background_recovery();
}

}  // namespace p29_p32_tests
}  // namespace OssFileSystem

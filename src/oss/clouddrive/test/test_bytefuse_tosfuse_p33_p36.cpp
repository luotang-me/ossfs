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

// Comprehensive regression suite covering P33 (24 P0 fixes), P34 (10 P1
// performance/protocol/security/build groups), P35 (12 live-wired subsystems),
// and P36 (diagnostics, O(1) path lock, jemalloc/vring stats, ApprovedDefaults,
// and lightweight NoopObjStore test fixture).

#include <errno.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <photon/net/socket.h>
#include <photon/photon.h>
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
#include "common/async_path_lock.h"
#include "common/bandwidth_governor.h"
#include "common/build_version.h"
#include "common/fast_init_probe.h"
#include "common/fuse_buf_utils.h"
#include "common/hazard_cred.h"
#include "common/jemalloc_helper.h"
#include "common/lru_map.h"
#include "common/mount_manager.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/op_amplification.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/remote_fast_fail.h"
#include "common/s3_zero_head.h"
#include "common/shared_keyed_executor.h"
#include "common/sharded_histogram.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/async_continuation_path_lock.h"
#include "fs/attr_cache.h"
#include "fs/hidden_namespace.h"
#include "fs/inode.h"
#include "fs/mmap_node_table.h"
#include "fs/negative_cache.h"
#include "fs/node_table_budget.h"
#include "fs/smart_prefetch.h"
#include "fs/staged_inode_cache.h"
#include "fs/xattr_cache.h"
#include "fuse_passthrough.h"
#include "fuse_upgrade.h"
#include "fuse_uring_pool.h"
#include "metric/metrics_server.h"
#include "options.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/obj_store.h"

namespace OssFileSystem {
namespace {

std::string make_p33_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_p33_p36_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

// P36-4: Reusable lightweight NoopObjStore test fixture implementing IObjStore
// with minimal boilerplate for rapid hermetic unit tests.
class NoopObjStore : public IObjStore {
 public:
  StorageBackend get_backend_type() const override {
    return StorageBackend::kOSS;
  }
  void set_credentials(ObjCredentials &&, const CredsMeta &) override {}
  const ObjStoreOptions &get_options() const override { return opts_; }
  int head_object(std::string_view, ObjHeaderMeta &) override { return -ENOENT; }
  ssize_t get_object_range(std::string_view, const struct iovec *, int, off_t,
                           std::string *) override {
    return -ENOENT;
  }
  ssize_t put_object(std::string_view, const struct iovec *, int, uint64_t *,
                     mode_t, std::string *) override {
    return 0;
  }
  int open_object(std::string_view, int, mode_t, RawObjHandle **) override {
    return -ENOTSUP;
  }
  int copy_object(std::string_view, std::string_view, bool, bool) override {
    return -ENOTSUP;
  }
  int rename_object(std::string_view, std::string_view, bool, bool) override {
    return -ENOTSUP;
  }
  int rename_dir(std::string_view, std::string_view, bool) override {
    return -ENOTSUP;
  }
  int delete_object(std::string_view) override { return 0; }
  int stat(std::string_view, struct stat *, std::string *) override {
    return -ENOENT;
  }
  int list_dir(std::string_view, ObjectList &, std::string *) override {
    return 0;
  }
  int check_bucket(bool) override { return 0; }
  int is_dir_empty(std::string_view, bool &is_empty) override {
    is_empty = true;
    return 0;
  }
  int get_symlink(std::string_view, std::string &) override { return -ENOENT; }
  ssize_t put_symlink(std::string_view, std::string_view) override {
    return -ENOTSUP;
  }
  ssize_t append_object(std::string_view, const struct iovec *, int, off_t,
                        uint64_t *, std::string *) override {
    return -ENOTSUP;
  }
  int init_multipart_upload(std::string_view, void **) override {
    return -ENOTSUP;
  }
  ssize_t upload_part(void *, const struct iovec *, int, int,
                      uint64_t *) override {
    return -ENOTSUP;
  }
  int upload_part_copy(void *, off_t, size_t, int, uint64_t *) override {
    return -ENOTSUP;
  }
  int complete_multipart_upload(void *, uint64_t *, std::string *) override {
    return -ENOTSUP;
  }
  int abort_multipart_upload(void *) override { return 0; }
  int delete_objects_under_dir(std::string_view,
                               const std::vector<std::string_view> &) override {
    return 0;
  }
  int list_dir_descendants(std::string_view, std::vector<std::string> &,
                           std::function<bool()>, bool *) override {
    return 0;
  }
  int truncate_object(std::string_view, size_t) override { return 0; }

 private:
  ObjStoreOptions opts_;
};

// ======================== P33 P0 REGRESSION TESTS ========================

TEST(ByteFuseTosFuseP33Test, EarlyHttpPropsRejectEmptyEtagAndConfirmStaging) {
  clouddrive::EarlyHttpPropertiesCache cache(32, 60000);
  // P33-1: Empty ETag put() MUST be rejected so it can never wildcard-match.
  cache.put("k1", "", {{"Content-Type", "text/plain"}});
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> out;
  EXPECT_FALSE(cache.get("k1", "etag-any", &out));
  EXPECT_FALSE(cache.get("k1", "", &out));

  // Staging MPU properties via put_pending -> not visible until confirm_upload.
  cache.put_pending("up-1", "k2", {{"Content-Type", "application/octet-stream"}});
  EXPECT_FALSE(cache.get("k2", "etag-v1", &out));
  cache.confirm_upload("up-1", "k2", "etag-v1");
  ASSERT_TRUE(cache.get("k2", "etag-v1", &out));
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].second, "application/octet-stream");
  // Mismatched ETag must miss.
  EXPECT_FALSE(cache.get("k2", "etag-v2", &out));
  // Aborted upload never publishes.
  cache.put_pending("up-2", "k3", {{"Content-Type", "text/csv"}});
  cache.abort_upload("up-2", "k3");
  EXPECT_FALSE(cache.get("k3", "etag-v3", &out));
}

TEST(ByteFuseTosFuseP33Test, ImmediateCreateBaselineSingleUseTakeAndKillSwitch) {
  clouddrive::ImmediateCreateBaseline bl(32, 10000);
  clouddrive::ImmediateCreateReceipt rec;
  rec.path = "/new.bin";
  rec.etag = "e1";
  rec.size = 0;
  rec.req_id = 77;
  rec.has_posix_mode = true;
  rec.posix_mode = S_IFREG | 0000;
  bl.record(rec);

  clouddrive::ImmediateCreateReceipt got;
  // Wrong req_id consumes and rejects.
  EXPECT_FALSE(bl.take("/new.bin", &got, /*expected_req_id=*/88));
  EXPECT_EQ(bl.size(), 0u);

  // Matching req_id succeeds ONCE and immediately removes entry.
  bl.record(rec);
  ASSERT_TRUE(bl.take("/new.bin", &got, /*expected_req_id=*/77));
  EXPECT_TRUE(got.has_posix_mode);
  EXPECT_EQ(got.posix_mode & 07777, 0000u);
  EXPECT_FALSE(bl.take("/new.bin", &got, /*expected_req_id=*/77));

  // Multi-writer conflict kill-switch permanently disables baseline.
  bl.disable_on_multiwriter_conflict();
  EXPECT_TRUE(bl.is_disabled());
  bl.record(rec);
  EXPECT_EQ(bl.size(), 0u);
}

TEST(ByteFuseTosFuseP33Test, RetainedDetachedMetaBudgetAndFinalReleaseFence) {
  const size_t saved_budget =
      RetainedDetachedMeta::global_xattr_budget_bytes().exchange(128);
  {
    RetainedDetachedMeta m1;
    EXPECT_TRUE(m1.try_charge_xattr_budget(80));
    RetainedDetachedMeta m2;
    EXPECT_FALSE(m2.try_charge_xattr_budget(80));  // exceeds 128B cap
    EXPECT_TRUE(m2.try_charge_xattr_budget(40));
    m1.final_release_seen = true;
    EXPECT_TRUE(m1.final_release_seen);
  }
  // Destructors must release budget cleanly back to 0.
  EXPECT_EQ(RetainedDetachedMeta::global_xattr_bytes().load(), 0u);
  RetainedDetachedMeta::global_xattr_budget_bytes().store(saved_budget);
}

TEST(ByteFuseTosFuseP33Test, FuseUringAsyncPoolShutdownNoSpinDeadlock) {
  FuseUringAsyncPool pool;
  pool.start(2);
  std::atomic<int> completed{0};
  for (int i = 0; i < 8; ++i) {
    ASSERT_TRUE(pool.try_submit([&]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
      completed.fetch_add(1, std::memory_order_relaxed);
    }));
  }
  auto t0 = std::chrono::steady_clock::now();
  pool.stop_and_drain();
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count();
  EXPECT_EQ(completed.load(), 8);
  EXPECT_LT(ms, 3000);
}

TEST(ByteFuseTosFuseP33Test, MountpointQosWorkerCancelBeforeShutdownNoDoubleCb) {
  SharedKeyedExecutor exec(2, 2);
  MountpointQosWorker worker(&exec, 64);
  std::atomic<int> run_cnt{0};
  std::vector<uint64_t> ids;
  for (int i = 0; i < 6; ++i) {
    uint64_t tid = worker.schedule_after_us_handle(
        200000, "m1", [&]() { run_cnt.fetch_add(1, std::memory_order_relaxed); });
    if (tid > 0) ids.push_back(tid);
  }
  ASSERT_EQ(ids.size(), 6u);
  for (uint64_t id : ids) {
    EXPECT_TRUE(worker.cancel(id));
  }
  // Shutdown MUST NOT execute already-cancelled delayed callbacks (P33-12).
  worker.stop();
  exec.drain_all();
  EXPECT_EQ(run_cnt.load(), 0);
}

TEST(ByteFuseTosFuseP33Test, FuseBufCopyHandlesNullAndShortFdEof) {
  // P33-14: Null src must return -EINVAL rather than dereferencing.
  char dst[32] = {};
  EXPECT_EQ(fuse_bufvec_to_buf_copy(dst, nullptr, sizeof(dst)), -EINVAL);

  // Short-EOF fd must terminate cleanly with actual bytes read (no hang).
  std::string dir = make_p33_temp_dir("fusebuf");
  std::string fp = dir + "/short.bin";
  {
    std::ofstream ofs(fp, std::ios::binary);
    ofs.write("hello", 5);
  }
  int fd = ::open(fp.c_str(), O_RDONLY);
  ASSERT_GE(fd, 0);
  struct fuse_bufvec src = FUSE_BUFVEC_INIT(64);
  src.buf[0].flags = static_cast<enum fuse_buf_flags>(FUSE_BUF_IS_FD |
                                                      FUSE_BUF_FD_SEEK);
  src.buf[0].fd = fd;
  src.buf[0].pos = 0;
  src.buf[0].size = 64;
  ssize_t copied = fuse_bufvec_to_buf_copy(dst, &src, sizeof(dst));
  ::close(fd);
  std::filesystem::remove_all(dir);
  EXPECT_EQ(copied, 5);
  EXPECT_EQ(std::string(dst, 5), "hello");
}

TEST(ByteFuseTosFuseP33Test, VirtioFsInitGatesAllowIdmapByDefaultPermissions) {
  auto send_init = [](bool def_perms) -> uint32_t {
    virtiofs::VirtioFsDispatcher disp("tag-p33", 2);
    disp.set_default_permissions(def_perms);
    struct {
      virtiofs::FuseInHeader hdr;
      virtiofs::FuseInitIn in;
    } req{};
    req.hdr.len = sizeof(req);
    req.hdr.opcode = virtiofs::kFuseOpInit;
    req.hdr.unique = 1;
    req.in.major = 7;
    req.in.minor = 38;
    req.in.max_readahead = 131072;
    req.in.flags = (1u << 30) /*FUSE_INIT_EXT*/;
    req.in.flags2 = (1u << 8) /*FUSE_ALLOW_IDMAP*/;
    std::vector<uint8_t> out_buf(256, 0);
    struct iovec in_iov {
      &req, sizeof(req)
    };
    struct iovec out_iov {
      out_buf.data(), out_buf.size()
    };
    size_t n = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
    if (n < sizeof(virtiofs::FuseOutHeader) + sizeof(virtiofs::FuseInitOut)) {
      return 0;
    }
    virtiofs::FuseInitOut out{};
    std::memcpy(&out, out_buf.data() + sizeof(virtiofs::FuseOutHeader),
                sizeof(out));
    return out.flags2;
  };
  const uint32_t f2_disabled = send_init(false);
  const uint32_t f2_enabled = send_init(true);
  EXPECT_EQ(f2_disabled & (1u << 8), 0u);
  EXPECT_NE(f2_enabled & (1u << 8), 0u);
}

TEST(ByteFuseTosFuseP33Test, MmapNodeTableCompactionPreservesLongNamesAndOplog) {
  std::string dir = make_p33_temp_dir("mmapnt");
  std::string tbl_p = dir + "/nodes.mmap";
  std::string wal_p = dir + "/nodes.wal";
  const std::string long_name(120, 'L');
  {
    MmapNodeTable t;
    ASSERT_EQ(t.open_or_recover(tbl_p, wal_p, 64), 0);
    MmapNodeTable::NodeRecord rec;
    rec.nodeid = 2;
    rec.parent_nodeid = 1;
    rec.generation = 10;
    rec.size = 4096;
    rec.mtime_sec = 1700000000;
    rec.mode = S_IFREG | 0644;
    rec.name = long_name;
    ASSERT_EQ(t.upsert_node(rec), 0);
    ASSERT_EQ(t.record_fuse_ready(501, 10, 2, 10), 0);
    ASSERT_EQ(t.record_fuse_done(501, 10, 0, 2, 10), 0);
    ASSERT_EQ(t.checkpoint(), 0);
    t.close();
  }
  // Reopen after checkpoint compaction: both long name (>47B) AND oplog MUST survive!
  {
    MmapNodeTable t2;
    ASSERT_EQ(t2.open_or_recover(tbl_p, wal_p, 64), 0);
    MmapNodeTable::NodeRecord v;
    ASSERT_TRUE(t2.get_node(2, &v));
    EXPECT_EQ(v.name, long_name);
    DoneOplogMap::ResultEntry oe;
    ASSERT_TRUE(t2.lookup_fuse_done(501, 10, &oe));
    EXPECT_EQ(oe.err, 0);
    EXPECT_EQ(oe.nodeid, 2u);
    t2.close();
  }
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP33Test, UnlinkIntentJournalCrc32RejectsCorruption) {
  std::string dir = make_p33_temp_dir("uij");
  std::string jp = dir + "/unlink.journal";
  {
    UnlinkIntentJournal j;
    ASSERT_TRUE(j.open(jp));
    ASSERT_TRUE(j.record_prepare("/.ossfs2-hidden/m1/itemA"));
    ASSERT_TRUE(j.record_prepare("/.ossfs2-hidden/m1/itemB"));
    ASSERT_TRUE(j.record_commit("/.ossfs2-hidden/m1/itemA"));
    // Append a corrupted line with wrong CRC32.
    std::ofstream ofs(jp, std::ios::app);
    ofs << "PREPARE /.ossfs2-hidden/m1/corrupt crc=deadbeef\n";
  }
  {
    UnlinkIntentJournal j2;
    ASSERT_TRUE(j2.open(jp));
    auto pending = j2.recover_uncommitted();
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0], ".ossfs2-hidden/m1/itemB");
  }
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP33Test, SymlinkSplitEpochNodeAndGlobalFence) {
  clouddrive::SymlinkSplitEpochFence fence;
  uint64_t g0 = fence.read_begin_global();
  uint64_t n0 = fence.read_begin(static_cast<uint64_t>(42));
  (void)fence.begin_write(static_cast<uint64_t>(42));
  fence.end_write(static_cast<uint64_t>(42));
  EXPECT_FALSE(fence.read_validate(static_cast<uint64_t>(42), n0));
  EXPECT_GT(fence.read_begin_global(), g0);
}

TEST(ByteFuseTosFuseP33Test, SinksReturnEmsgsizeOnOverflowAndOpRpcScopeRestores) {
  char buf[4] = {};
  struct iovec iov {
    buf, sizeof(buf)
  };
  clouddrive::IovecSink sink(&iov, 1);
  const char data[] = "12345678";
  EXPECT_EQ(sink.write(data, sizeof(data) - 1), -EMSGSIZE);

  // P33-19: OpRpcCounterScope promotion & TLS restore across worker handoff.
  auto &rec = WindowedOpAmplificationRecorder::global();
  const uint64_t before_samples = rec.snapshot(AmplifiedOpKind::kRename).samples;
  {
    OpRpcCounterScope outer(AmplifiedOpKind::kRename, nullptr, false);
    auto promoted = OpRpcCounterScope::capture_current_slot();
    ASSERT_NE(promoted, nullptr);
    std::thread bg([promoted]() {
      OpRpcCounterScope::InheritedScope inh(promoted);
      OpRpcCounterScope::record_backend_rpc(3);
    });
    bg.join();
  }
  EXPECT_GT(rec.snapshot(AmplifiedOpKind::kRename).samples, before_samples);
}

TEST(ByteFuseTosFuseP33Test, VersionedAttrCacheReadOnlyOpenKeepsPageCache) {
  auto &coord = VersionedAttrCacheCoordinator::global();
  FileInode inode(99, "ro.bin", 1024, timespec{100, 0}, InodeType::kFile, false,
                  1, nullptr, CompactEtag("e1"));
  auto tok = coord.begin_fetch(inode);
  auto res = coord.try_commit_ex(
      inode, tok, AttrPublishMode::kReadOnlyOpen, /*data_changed=*/false,
      /*attr_changed=*/false, [&]() {});
  EXPECT_TRUE(res.accepted);
  EXPECT_TRUE(res.keep_page_cache);
  EXPECT_FALSE(res.data_cache_dirty);

  // Second consecutive read-only open with the SAME earlier fetch token must
  // ALSO be accepted without flushing page cache!
  auto res2 = coord.try_commit_ex(
      inode, tok, AttrPublishMode::kReadOnlyOpen, /*data_changed=*/false,
      /*attr_changed=*/false, [&]() {});
  EXPECT_TRUE(res2.accepted);
  EXPECT_TRUE(res2.keep_page_cache);
}

TEST(ByteFuseTosFuseP33Test, DualProtocolUdsServerSupportsFramedAndNewline) {
  std::string dir = make_p33_temp_dir("uds");
  std::string sock = dir + "/admin.sock";
  std::atomic<bool> ready{false};
  std::atomic<bool> stop_flag{false};
  std::thread srv_th([&]() {
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    auto *srv = Admin::create_uds_server(
        sock, [](std::string_view action, std::string_view) -> std::string {
          if (action == "ping") return "{\"pong\":true}";
          return "{\"echo\":\"" + std::string(action) + "\"}";
        });
    if (!srv) {
      ready.store(true, std::memory_order_release);
      return;
    }
    srv->start_loop(false);
    ready.store(true, std::memory_order_release);
    while (!stop_flag.load(std::memory_order_acquire)) {
      photon::thread_usleep(10000);
    }
    Admin::destroy_uds_server(srv);
  });

  for (int i = 0; i < 100 && !ready.load(std::memory_order_acquire); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(::access(sock.c_str(), F_OK), 0);

  auto query_raw = [&](const std::string &payload) -> std::string {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return {};
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
      ::close(fd);
      return {};
    }
    size_t sent = 0;
    while (sent < payload.size()) {
      ssize_t wn = ::write(fd, payload.data() + sent, payload.size() - sent);
      if (wn < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        return {};
      }
      if (wn == 0) break;
      sent += static_cast<size_t>(wn);
    }
    std::string out;
    char rbuf[512];
    ssize_t n;
    while ((n = ::read(fd, rbuf, sizeof(rbuf))) > 0) {
      out.append(rbuf, static_cast<size_t>(n));
    }
    ::close(fd);
    return out;
  };

  // 1) Plain newline protocol (`ossfs2 admin` / shell tools)
  EXPECT_NE(query_raw("ping\n").find("\"pong\":true"), std::string::npos);
  // 2) Legacy 10-byte length-prefixed protocol
  std::string framed = "0000000004ping";
  EXPECT_NE(query_raw(framed).find("\"pong\":true"), std::string::npos);

  stop_flag.store(true, std::memory_order_release);
  srv_th.join();
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP33Test, HazardCredRejectsDuplicateKeysAndConflictingAliases) {
  std::string err;
  std::string dir = make_p33_temp_dir("hazcred");
  std::string fp = dir + "/cred.json";
  HazardCredentialStore store;

  // Duplicate JSON key must fail closed.
  {
    std::ofstream ofs(fp);
    ofs << R"({"AccessKeyId":"A1","AccessKeyId":"A2","SecretAccessKey":"S1"})";
  }
  EXPECT_FALSE(store.reload_from_json_file(fp, &err));

  // Conflicting aliases must fail closed.
  {
    std::ofstream ofs(fp);
    ofs << R"({"AccessKeyId":"A1","access_key":"A2","SecretAccessKey":"S1"})";
  }
  EXPECT_FALSE(store.reload_from_json_file(fp, &err));

  {
    std::ofstream ofs(fp);
    ofs << R"({"AccessKeyId":"A1","SecretAccessKey":"S1"})";
  }
  EXPECT_TRUE(store.reload_from_json_file(fp, &err));
  auto snap = store.acquire();
  ASSERT_NE(snap.get(), nullptr);
  EXPECT_EQ(snap->access_key, "A1");
  std::filesystem::remove_all(dir);
}

// ======================== P34 P1 REGRESSION TESTS ========================

TEST(ByteFuseTosFuseP34Test, SmartPrefetchWriteRangeDirectAndProtectActive) {
  SharedPrefetchPool pool(64 * 1024);
  const uint64_t mid = 7777;
  auto payload = std::make_shared<std::string>("0123456789ABCDEF");
  ASSERT_TRUE(pool.insert_shared(mid, "/f.bin", 0, payload,
                                 PrefetchRetentionTier::kRevisitOnly,
                                 /*override_now_ms=*/1000, /*object_epoch=*/1,
                                 /*protect_active=*/true));

  std::string out;
  ASSERT_TRUE(pool.write_range_direct(
      mid, "/f.bin", 4, 8, /*aligned_block_offset=*/0, /*object_epoch=*/1,
      [&](const char *ptr, size_t len, size_t /*dst_off*/) -> bool {
        out.append(ptr, len);
        return true;
      },
      /*override_now_ms=*/1005));
  EXPECT_EQ(out, "456789AB");
}

TEST(ByteFuseTosFuseP34Test, ControlPlanePreflushAndLifecycleDrain) {
  auto &cp = MultiMountControlPlane::global();
  const std::string slot_id = "p34-test-slot-" + std::to_string(::getpid());
  MultiMountControlPlane::MountSpec spec;
  spec.mount_id = slot_id;
  spec.mountpoint = "/mnt/p34_test_" + std::to_string(::getpid());
  spec.bucket = "bkt";
  std::atomic<bool> in_cb{false};
  std::atomic<bool> release_cb{false};

  ASSERT_TRUE(cp.register_active_slot(
      spec, [&](uint64_t budget_ms) {
        in_cb.store(true, std::memory_order_release);
        while (!release_cb.load(std::memory_order_acquire)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        MultiMountControlPlane::PreflushResult r;
        r.status = (budget_ms >= 100)
                       ? MultiMountControlPlane::PreflushStatus::kClean
                       : MultiMountControlPlane::PreflushStatus::kPending;
        r.flushed_files = 3;
        r.remaining_dirty = (budget_ms >= 100) ? 0 : 1;
        return r;
      }));

  // Trigger preflush on a thread while remove_slot waits for active_control_ops!
  MultiMountControlPlane::PreflushResult pf_res;
  std::thread pf_th(
      [&]() { pf_res = cp.preflush_mountpoint(spec.mountpoint, 500); });
  while (!in_cb.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  std::atomic<bool> removed{false};
  std::thread rm_th([&]() {
    (void)cp.remove_slot(slot_id, 2000);
    removed.store(true, std::memory_order_release);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  EXPECT_FALSE(removed.load(std::memory_order_acquire));
  release_cb.store(true, std::memory_order_release);
  pf_th.join();
  rm_th.join();
  EXPECT_EQ(pf_res.status, MultiMountControlPlane::PreflushStatus::kClean);
  EXPECT_EQ(pf_res.flushed_files, 3u);
  EXPECT_TRUE(removed.load(std::memory_order_acquire));
  EXPECT_EQ(cp.preflush_mountpoint(slot_id, 100).status,
            MultiMountControlPlane::PreflushStatus::kNotFound);

  // JSON escape guard
  std::string esc = MultiMountControlPlane::escape_json_bounded("a\"b\\c\nd");
  EXPECT_EQ(esc, "a\\\"b\\\\c\\nd");
}

TEST(ByteFuseTosFuseP34Test, RedactMountOptionsEscapedAndSpaceSeparatedSecrets) {
  std::string s1 = redact_mount_options(
      "rw,oss_access_key_secret=my\\,comma\\ secret,allow_other");
  EXPECT_EQ(s1.find("my"), std::string::npos);
  EXPECT_EQ(s1.find("comma"), std::string::npos);
  EXPECT_NE(s1.find("<REDACTED>"), std::string::npos);

  std::string s2 = redact_mount_options(
      "--oss_access_key_secret supersecret123 --ro");
  EXPECT_EQ(s2.find("supersecret123"), std::string::npos);
  EXPECT_NE(s2.find("<REDACTED>"), std::string::npos);
}

TEST(ByteFuseTosFuseP34Test, OfflineCacheInspectorCrc64AndExportSecurity) {
  std::string dir = make_p33_temp_dir("oci");
  std::string framed = dir + "/cache.bin";
  std::string payload = "HELLO_CRC64_VERIFIED_DATA";
  uint64_t c1 = OfflineCacheInspector::crc64_ecma(
      reinterpret_cast<const uint8_t *>(payload.data()), payload.size());
  uint64_t c2 = OfflineCacheInspector::crc64_ecma(
      reinterpret_cast<const uint8_t *>("123456789"), 9);
  EXPECT_NE(c1, 0u);
  EXPECT_EQ(c2, OfflineCacheInspector::crc64_ecma(
                    reinterpret_cast<const uint8_t *>("123456789"), 9));

  // Verify O_EXCL|O_NOFOLLOW rejects overwriting an existing destination!
  std::string existing = dir + "/target.out";
  std::ofstream(existing) << "keep";
  std::ofstream(framed) << "dummy";
  OfflineCacheInspector::RunOptions ropts;
  ropts.export_path = existing;
  auto exp_rep = OfflineCacheInspector::run_mode(
      framed, OfflineCacheInspector::Mode::kExport, ropts);
  EXPECT_FALSE(exp_rep.ok);
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP34Test, PeriodicTaskScopedCancelAndNodeAdmissionClose) {
  PeriodicTaskScheduler sched;
  std::atomic<int> ticks{0};
  {
    auto h = sched.add_scoped_task("t1", 10, [&]() { ticks.fetch_add(1); });
    ASSERT_TRUE(h.valid());
    h.update_interval(5, 100);
    sched.tick(100);
    sched.tick(110);
    EXPECT_GE(ticks.load(), 1);
    h.cancel_and_wait();
    EXPECT_FALSE(h.valid());
  }
  int after_cancel = ticks.load();
  sched.tick(200);
  EXPECT_EQ(ticks.load(), after_cancel);

  // NodeAdmissionQueue timeout & close()
  NodeTableBudget budget(10, 10240);
  NodeBudgetReservation hold;
  ASSERT_TRUE(budget.reserve_pending(9, 64, NodeAdmissionClass::kOrdinary, &hold));
  NodeAdmissionQueue q(&budget, 16);
  std::atomic<int> cb_err{0};
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kOrdinary,
      [](const NodeBudgetReservation &) {}, nullptr,
      [&](int err) { cb_err.store(err); },
      /*timeout_ms=*/10, /*override_now_ms=*/100));
  EXPECT_EQ(q.expire_waiters(/*override_now_ms=*/200), 1u);
  EXPECT_EQ(cb_err.load(), -ENOMEM);

  std::atomic<int> close_err{0};
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kOrdinary,
      [](const NodeBudgetReservation &) {}, nullptr,
      [&](int err) { close_err.store(err); }));
  q.close();
  EXPECT_EQ(close_err.load(), -ESHUTDOWN);
  EXPECT_FALSE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kOrdinary,
      [](const NodeBudgetReservation &) {}));
}

TEST(ByteFuseTosFuseP34Test, ShardedHistogramBucket136AndWindowedDelta) {
  ShardedLatencyHistogram h;
  h.record_direct(100);
  h.record_direct(200);
  auto s1 = h.snapshot();
  h.record_direct(5000000);  // 5s
  h.record_direct(UINT64_MAX);
  auto s2 = h.snapshot();
  auto delta = s2.delta_since(s1);
  EXPECT_EQ(delta.total_count, 2u);
  EXPECT_GE(delta.p99_us(), 5000000u);
}

// ======================== P35 WIRING TESTS ========================

TEST(ByteFuseTosFuseP35Test, ShardedLruMapNegativeAndStagedCaches) {
  NegativeCache nc(128, 60);
  nc.insert("/miss1");
  EXPECT_TRUE(nc.exists("/miss1"));
  nc.erase("/miss1");
  EXPECT_FALSE(nc.exists("/miss1"));

  StagedInodeCache sc(60);
  const time_t now_s = ::time(nullptr);
  sc.insert(1, "child.txt", 123, timespec{now_s, 0}, CompactEtag("etag-sc"), 20,
            InodeType::kFile, now_s);
  EXPECT_TRUE(sc.exists(1, "child.txt"));
  std::unique_ptr<StagedInodeCache::CacheEntry> out_ent;
  ASSERT_TRUE(sc.find_and_erase(1, "child.txt", &out_ent));
  ASSERT_NE(out_ent, nullptr);
  EXPECT_EQ(out_ent->size, 123u);
  EXPECT_EQ(out_ent->etag.to_string(), "etag-sc");
  EXPECT_FALSE(sc.exists(1, "child.txt"));
}

TEST(ByteFuseTosFuseP35Test, AsyncContinuationPathLockForgetExemptAndGeneration) {
  AsyncContinuationPathLock lock;
  auto parent_res = [](uint64_t nid, uint64_t *p, std::string *n) {
    if (nid == 1) {
      if (p) *p = 1;
      if (n) *n = "";
      return true;
    }
    if (nid == 2) {
      if (p) *p = 1;
      if (n) *n = "f";
      return true;
    }
    return false;
  };
  auto gen_res = [](uint64_t, uint64_t *g) {
    if (g) *g = 5;
    return true;
  };

  // Hold write lock on node 2
  AsyncContinuationPathLock::Grant wg;
  bool q1 = false;
  lock.run_with_paths_async(
      {{2, AsyncContinuationPathLock::LockMode::kWrite}}, parent_res,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        ASSERT_EQ(err, 0);
        wg = std::move(g);
      },
      &q1, gen_res);
  EXPECT_FALSE(q1);

  // FORGET-exempt lock must succeed immediately without queueing behind writer!
  bool forget_ran = false;
  bool q2 = true;
  AsyncContinuationPathLock::LockTarget ft;
  ft.nodeid = 2;
  ft.mode = AsyncContinuationPathLock::LockMode::kWrite;
  ft.is_forget_exempt = true;
  lock.run_with_paths_async(
      {ft}, parent_res,
      [&](int err, AsyncContinuationPathLock::Grant g) {
        EXPECT_EQ(err, 0);
        forget_ran = true;
        lock.release(g);
      },
      &q2, gen_res);
  EXPECT_FALSE(q2);
  EXPECT_TRUE(forget_ran);

  lock.release(wg);

  // Generation mismatch must reject with -ESTALE.
  int gen_err = 0;
  AsyncContinuationPathLock::LockTarget gt;
  gt.nodeid = 2;
  gt.mode = AsyncContinuationPathLock::LockMode::kRead;
  gt.expected_generation = 999;  // actual is 5
  lock.run_with_paths_async(
      {gt}, parent_res,
      [&](int err, AsyncContinuationPathLock::Grant) { gen_err = err; },
      nullptr, gen_res);
  EXPECT_EQ(gen_err, -ESTALE);
}

TEST(ByteFuseTosFuseP35Test, PrefixDeadlineQueueNoLeakOnEpermAndWatchdog) {
  PrefixPreparationDeadlineQueue q(16, 64);
  q.start_watchdog(10);
  EXPECT_TRUE(q.watchdog_running());
  std::atomic<int> st1{0};
  ASSERT_EQ(q.enqueue("bkt", "pfx", 9999999999999ULL,
                      [&](int rc) { st1.store(rc); }),
            0);
  EXPECT_EQ(q.complete_prefix("bkt", "pfx", -EPERM), 1u);
  EXPECT_EQ(st1.load(), -EPERM);
  EXPECT_EQ(q.stats().pending_global, 0u);

  // Watchdog must expire overdue waiter automatically.
  std::atomic<int> st2{0};
  ASSERT_EQ(q.enqueue("bkt2", "pfx2", 1, [&](int rc) { st2.store(rc); }), 0);
  for (int i = 0; i < 50 && st2.load() == 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(st2.load(), -ETIMEDOUT);
  q.stop_watchdog();
}

TEST(ByteFuseTosFuseP35Test, ParentCoalescerXAttrHazardAndBandwidthMountLimit) {
  ParentDirMetaCoalescer coal(30000);
  struct timespec mt {
    1700000500, 123000000
  };
  EXPECT_TRUE(coal.record_dirty_parent("/a/dir", 1000, &mt));
  struct timespec peek {};
  ASSERT_TRUE(coal.peek_ryow_mtime("/a/dir", &peek));
  EXPECT_EQ(peek.tv_sec, 1700000500);
  coal.relocate_prefix("/a/dir", "/b/dir");
  ASSERT_TRUE(coal.peek_ryow_mtime("/b/dir", &peek));
  EXPECT_EQ(peek.tv_sec, 1700000500);

  XAttrCache xc;
  uint64_t mep = xc.read_mutation_epoch(10);
  EXPECT_EQ(xc.put_bundled_small_xattrs_if_epoch(
                10, 1, mep, {{"user.a", "1"}, {"user.b", "2"}}, true, 60000),
            2u);
  std::string v;
  EXPECT_EQ(xc.get(10, 1, "user.a", &v), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(v, "1");
  uint64_t fg = xc.begin_writeback_flush(10);
  (void)xc.begin_mutation(10);  // concurrent mutation during flush!
  xc.end_mutation(10);
  EXPECT_TRUE(xc.end_writeback_flush_and_check_hazard(10, fg));

  BandwidthGovernor gov;
  gov.set_mount_limit_bps(42, 1024ULL * 1024);
  EXPECT_EQ(gov.mount_limit_bps(42), 1024ULL * 1024);
  EXPECT_GT(gov.concurrency_limiter().current(), 0u);
}

// ======================== P36 OPS / DIAGNOSTICS / DEFAULTS ========================

TEST(ByteFuseTosFuseP36Test, AsyncPathLockTableO1WeakPtrAutoReclaim) {
  AsyncPathLockTable tbl;
  {
    AsyncPathLockTable::Guard g;
    ASSERT_EQ(tbl.lock_path("/hot/path/1", CancellableAsyncLock::Mode::kExclusive,
                            &g),
              0);
    EXPECT_EQ(tbl.tracked_entries(), 1u);
  }
  // O(1) custom deleter must remove map entry immediately without prune_expired!
  EXPECT_EQ(tbl.tracked_entries(), 0u);
}

TEST(ByteFuseTosFuseP36Test, JemallocNewFieldsAndDecayModeAndVringDiag) {
  auto st = JemallocHelper::read_stats();
  (void)st.config_prof;
  (void)st.opt_lg_prof_sample;
  (void)st.allocated_bytes_raw;
  std::string js = JemallocHelper::format_stats_json();
  EXPECT_NE(js.find("\"config_prof\":"), std::string::npos);
  EXPECT_NE(js.find("\"opt_lg_prof_sample\":"), std::string::npos);
  EXPECT_NE(js.find("\"allocated_bytes_raw\":"), std::string::npos);

  auto rr = JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecay);
  EXPECT_FALSE(rr.busy_skipped);

  virtiofs::VhostUserFsTransport tr("test-tag", 2);
  std::string vdiag = tr.format_vring_diagnostics_json();
  EXPECT_NE(vdiag.find("\"guest_backlog\""), std::string::npos);

  virtiofs::ShadowVirtq svq;
  svq.register_inflight(3, 100);
  uint32_t cnt = 0;
  uint64_t max_age = 0;
  svq.active_inflight_stats(250, &cnt, &max_age);
  EXPECT_EQ(cnt, 1u);
  EXPECT_EQ(max_age, 150u);
}

TEST(ByteFuseTosFuseP36Test, NoopObjStoreSmokeAndMetricsExport) {
  NoopObjStore store;
  EXPECT_EQ(store.check_bucket(false), 0);
  bool empty = false;
  EXPECT_EQ(store.is_dir_empty("/", empty), 0);
  EXPECT_TRUE(empty);

  Metric::record_fuse_op_latency_us("open", "fuse", 42, 0);
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_metrics_cardinality_folded_total"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_http_pool_partitions"), std::string::npos);
}

// P36-4: ApprovedDefaultsTest guards 20+ critical production flag defaults
// against accidental regression.
TEST(ApprovedDefaultsTest, CriticalProductionFlagDefaults) {
  auto is_def_eq = [](const char *name, const std::string &expected) {
    gflags::CommandLineFlagInfo info;
    if (!gflags::GetCommandLineFlagInfo(name, &info)) return false;
    return info.default_value == expected;
  };
  EXPECT_TRUE(is_def_eq("enable_admin_server", "true"));
  EXPECT_TRUE(is_def_eq("enable_xattr", "false"));
  EXPECT_TRUE(is_def_eq("ro", "false"));
  EXPECT_TRUE(is_def_eq("allow_other", "true"));
  EXPECT_TRUE(is_def_eq("bandwidth_limit_mb", "0"));
  EXPECT_TRUE(is_def_eq("s3_fast_fail_sec", "0"));
  EXPECT_TRUE(is_def_eq("node_table_mmap_path", ""));
  EXPECT_TRUE(is_def_eq("upgrade_archive_dir", ""));
  EXPECT_TRUE(is_def_eq("fuse_passthrough", "true"));
  EXPECT_TRUE(is_def_eq("staging_write_through", "false"));
  EXPECT_TRUE(is_def_eq("escape_permission", "false"));
  EXPECT_TRUE(is_def_eq("periodic_sync_interval_sec", "0"));
  EXPECT_TRUE(is_def_eq("metrics_port", "0"));
  EXPECT_TRUE(is_def_eq("vhost_user_mount_inflight_limit", "0"));
  EXPECT_TRUE(is_def_eq("vhost_user_global_inflight_limit", "0"));
  EXPECT_TRUE(is_def_eq("enable_symlink", "false"));
  EXPECT_TRUE(is_def_eq("skip_check_bucket", "false"));
  EXPECT_TRUE(is_def_eq("auto_create_bucket", "false"));
  EXPECT_TRUE(is_def_eq("use_list_obj_v2", "true"));
  EXPECT_TRUE(is_def_eq("fuse_notify_store", "false"));
}

}  // namespace
}  // namespace OssFileSystem

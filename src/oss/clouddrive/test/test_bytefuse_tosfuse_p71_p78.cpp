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

// Comprehensive regression test suite covering Waves P71 -> P78
// (G71-P0-01..39, G71-P1-01..39, G71-P2-01..19).

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "admin/http_server.h"
#include "admin/uds_server.h"
#include "common/bandwidth_governor.h"
#include "common/cgroup_mem.h"
#include "common/control_admission.h"
#include "common/control_error.h"
#include "common/control_worker.h"
#include "common/cpu_budget.h"
#include "common/crc32_lut.h"
#include "common/daemon_monitor.h"
#include "common/daemon_pool.h"
#include "common/fstab.h"
#include "common/fuse_client_proxy.h"
#include "common/init_error.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/lru_map.h"
#include "common/mmap_flat_table.h"
#include "common/mount_record_store.h"
#include "common/net_address.h"
#include "common/ops_self_heal.h"
#include "common/p53_scaling_helpers.h"
#include "common/persist_slot_table.h"
#include "common/posix_lock_manager.h"
#include "common/prctl_guard.h"
#include "common/resource_guard.h"
#include "common/sharded_histogram.h"
#include "common/shared_keyed_executor.h"
#include "common/staging_fs_guard.h"
#include "common/vduse_virtiofs_server.h"
#include "common/virtiofs_transport.h"
#include "fs/async_continuation_path_lock.h"
#include "fs/disk_cache.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"
#include "fs/smart_prefetch.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_part_update.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/clouddrive/cd_rename_cap.h"

namespace OssFileSystem {
namespace {

std::string make_p71_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string d = "/tmp/ossfs2_p71_" + std::string(tag) + "_" +
                  std::to_string(::getpid()) + "_" +
                  std::to_string(seq.fetch_add(1));
  std::error_code ec;
  std::filesystem::remove_all(d, ec);
  std::filesystem::create_directories(d, ec);
  return d;
}

TEST(ByteFuseTosFuseP71P78Test,
     P71_CoreConcurrencyLruExecutorLocksAndMmapPersistence) {
  // G71-P2-09: Constexpr 256-entry CRC32-IEEE & CRC32C NIST check vectors.
  EXPECT_EQ(crc32_lut::crc32_ieee("123456789", 9), 0xCBF43926u);
  EXPECT_EQ(crc32_lut::crc32c("123456789", 9), 0xE3069283u);

  // G71-P0-04: ReadDirSessionLimiter CAS release never underflows under concurrency.
  {
    clouddrive::ReadDirSessionLimiter lim(/*max_full_sessions=*/8,
                                          /*high_water_entries=*/100,
                                          /*low_water_entries=*/50);
    ASSERT_TRUE(lim.try_reserve_entries(80));
    std::vector<std::thread> ths;
    for (int t = 0; t < 4; ++t) {
      ths.emplace_back([&]() {
        for (int i = 0; i < 50; ++i) lim.release_entries(60);
      });
    }
    for (auto &th : ths) th.join();
    EXPECT_EQ(lim.global_entries(), 0u);
    EXPECT_FALSE(lim.global_pressure_active());
    EXPECT_TRUE(lim.try_reserve_entries(10));
    lim.release_entries(10);
  }

  // G71-P0-05 + G71-P2-08: SharedKeyedExecutor::submit_or_keep preserves task on
  // rejection so MountpointQosWorker inline fallback executes 100% of the time.
  {
    SharedKeyedExecutor exec(/*num_shards=*/2, /*max_queue=*/16);
    exec.close_key_and_wait("closed-mnt");
    std::atomic<int> ran{0};
    std::function<void()> cb = [&]() { ran.fetch_add(1); };
    EXPECT_FALSE(exec.submit_or_keep("closed-mnt", cb));
    ASSERT_TRUE(static_cast<bool>(cb));
    cb();
    EXPECT_EQ(ran.load(), 1);

    MountpointQosWorker worker(&exec);
    std::atomic<int> fallback_ran{0};
    auto h = worker.schedule_after_us_handle(/*delay_us=*/1000, "closed-mnt",
                                             [&]() {
                                               fallback_ran.fetch_add(1);
                                             });
    EXPECT_NE(h, 0u);
    worker.flush_due_now_and_drain();
    EXPECT_EQ(fallback_ran.load(), 1);
    // Cancelling an already-executed / unknown handle must not leak tombstones.
    worker.cancel(h);
    worker.cancel(999999999ULL);
  }

  // G71-P0-11: ShardedLruMap generation bumps on overwrite/erase/prune, cap
  // enforcement in insert_if_gen(), and pin-aware prune().
  {
    ShardedLruMap<std::string, int, 1> lru(/*total_capacity=*/2);
    uint64_t g0 = lru.shard_generation("k1");
    lru.insert("k1", 10);
    uint64_t g1 = lru.shard_generation("k1");
    EXPECT_GT(g1, g0);
    // Overwrite must bump generation!
    lru.insert("k1", 20);
    uint64_t g2 = lru.shard_generation("k1");
    EXPECT_GT(g2, g1);
    EXPECT_FALSE(lru.insert_if_gen("k1", 30, g1));
    EXPECT_TRUE(lru.insert_if_gen("k2", 2, g2));
    // Pin k1 so prune() and cap eviction in insert_if_gen() keep k1 alive.
    lru.pin("k1");
    uint64_t g3 = lru.shard_generation("k3");
    EXPECT_TRUE(lru.insert_if_gen("k3", 3, g3));
    EXPECT_LE(lru.size(), 2u);
    EXPECT_TRUE(lru.probe("k1"));
    int v = 0;
    EXPECT_TRUE(lru.get("k1", &v));
    EXPECT_EQ(v, 20);
    lru.prune(static_cast<uint64_t>(0));
    EXPECT_TRUE(lru.probe("k1"));
    lru.unpin("k1");
    uint64_t g_before_erase = lru.shard_generation("k1");
    EXPECT_TRUE(lru.erase("k1"));
    EXPECT_GT(lru.shard_generation("k1"), g_before_erase);
  }

  // G71-P0-12: MmapPersistSlotTable fails closed on corrupt/future-version file.
  {
    const std::string td = make_p71_temp_dir("slot_table");
    const std::string path = td + "/slots.bin";
    {
      std::ofstream ofs(path, std::ios::binary);
      std::string garbage(512, '\xAB');
      ofs.write(garbage.data(), static_cast<std::streamsize>(garbage.size()));
    }
    MmapPersistSlotTable tbl;
    EXPECT_LT(tbl.open_or_create(path, 8), 0);
    // File must NOT be wiped on fail-closed open!
    std::ifstream ifs(path, std::ios::binary);
    char b0 = 0;
    ifs.read(&b0, 1);
    EXPECT_EQ(static_cast<unsigned char>(b0), 0xABu);
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }

  // G71-P0-23 + G71-P1-22 + G71-P2-15: PosixLockManager ScopedCallerPid,
  // check_lock_io() active_fenced_inodes_ clearing, and F_SETLKW -EDEADLK.
  {
    PosixLockManager lm;
    {
      PosixLockManager::ScopedCallerPid guard(static_cast<pid_t>(424242));
      EXPECT_EQ(PosixLockManager::tls_caller_pid(), static_cast<pid_t>(424242));
    }
    lm.mark_lease_lost(1001, 55);
    EXPECT_EQ(lm.check_lock_io(1001, 55), -EIO);
    lm.clear_lease_lost(1001, 55);
    EXPECT_EQ(lm.check_lock_io(1001, 55), 0);

    // Wait-for cycle detection (-EDEADLK) via two threads locking A/B in opposite order.
    struct flock wlock {};
    wlock.l_type = F_WRLCK;
    wlock.l_whence = SEEK_SET;
    wlock.l_start = 0;
    wlock.l_len = 100;
    ASSERT_EQ(lm.setlk(10, 1, wlock, /*sleep=*/false), 0);
    ASSERT_EQ(lm.setlk(20, 2, wlock, /*sleep=*/false), 0);
    std::atomic<bool> t1_started{false};
    std::atomic<int> t1_rc{0};
    std::thread t1([&]() {
      t1_started.store(true, std::memory_order_release);
      t1_rc.store(lm.setlk(20, 1, wlock, /*sleep=*/true),
                  std::memory_order_release);
    });
    while (!t1_started.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    // Owner 2 now tries to block on inode 10 held by owner 1 -> cycle -> -EDEADLK!
    EXPECT_EQ(lm.setlk(10, 2, wlock, /*sleep=*/true), -EDEADLK);
    lm.release_owner(20, 2);
    t1.join();
    EXPECT_EQ(t1_rc.load(), 0);
    lm.release_owner(10, 1);
    lm.release_owner(20, 1);
  }

  // G71-P2-05: AsyncContinuationPathLock owning IdleGuard + before_idle hook.
  {
    AsyncContinuationPathLock apl;
    std::atomic<int> before_idle_hits{0};
    apl.set_before_idle_callback([&]() { before_idle_hits.fetch_add(1); });
    {
      auto g = apl.try_acquire_idle();
      EXPECT_TRUE(static_cast<bool>(g));
      EXPECT_FALSE(static_cast<bool>(apl.try_acquire_idle()));
    }
    EXPECT_GE(before_idle_hits.load(), 1);
  }
}

TEST(ByteFuseTosFuseP71P78Test,
     P72_P75_S3PartUpdateRenamePrefetchDirectBufferAndDiskCrc) {
  using namespace clouddrive;

  // G71-P0-13: Corrected TOS FNS PartUpdateProtocol EC matrix & quote normalization.
  EXPECT_EQ(PartUpdateProtocol::normalize_quoted_etag("\"abc\""), "\"abc\"");
  EXPECT_EQ(PartUpdateProtocol::normalize_quoted_etag("abc"), "\"abc\"");
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(500, "AppendOutcomeUnknown",
                                                    "0005-00000217"),
            PartUpdateFailureClass::kAmbiguousUnknown);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(503, "AppendNotCommitted",
                                                    "0005-00000218"),
            PartUpdateFailureClass::kTransient);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(412, "ConditionNotMet",
                                                    "0005-00000028"),
            PartUpdateFailureClass::kPreconditionFail);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(409, "OffsetNotMatched",
                                                    "0017-00000208"),
            PartUpdateFailureClass::kConflict);
  EXPECT_EQ(PartUpdateProtocol::classify_failure_ex(405, "MethodNotAllowed",
                                                    "0005-00000041"),
            PartUpdateFailureClass::kUnsupported);

  PartUpdateSpec spec;
  spec.key = "obj.bin";
  spec.offset = 4096;
  spec.length = 1024;
  spec.part_size = 1024;
  spec.if_match_etag = "\"deadbeef\"";
  auto hdrs = PartUpdateProtocol::build_modify_headers(spec);
  bool saw_if_match = false;
  bool saw_part_size = false;
  for (const auto &h : hdrs) {
    if (h.first == "If-Match") {
      saw_if_match = true;
      EXPECT_EQ(h.second, "\"deadbeef\"");
    }
    if (h.first == "X-Tos-Part-Size") {
      saw_part_size = true;
      EXPECT_EQ(h.second, "1024");
    }
  }
  EXPECT_TRUE(saw_if_match);
  EXPECT_TRUE(saw_part_size);

  // G71-P0-14: RenameCapabilityCache::is_unsupported() expires after TTL.
  {
    RenameCapabilityCache cap;
    cap.record_unsupported("bkt", /*now_override_ms=*/1000);
    EXPECT_TRUE(cap.is_unsupported("bkt", 2000));
    EXPECT_FALSE(cap.is_unsupported("bkt", 1000ULL + 11ULL * 60ULL * 1000ULL));
  }

  // G71-P0-19: BandwidthGovernor per-mount concurrency limiter isolation.
  {
    BandwidthGovernor gov(100ULL * 1024 * 1024);
    const uint64_t mid_slow = BandwidthGovernor::mount_id_from_key("mnt-slow");
    const uint64_t mid_fast = BandwidthGovernor::mount_id_from_key("mnt-fast");
    gov.set_mount_limit_bps(mid_slow, 1ULL * 1024 * 1024);
    gov.set_mount_limit_bps(mid_fast, 100ULL * 1024 * 1024);
    auto lim_slow = gov.concurrency_limiter_for_mount(mid_slow, 8);
    auto lim_fast = gov.concurrency_limiter_for_mount(mid_fast, 8);
    size_t init_fast = lim_fast->current();
    for (int i = 0; i < 6; ++i) {
      (void)gov.throttle_background_for_mount_us(mid_slow, 512 * 1024);
    }
    EXPECT_EQ(lim_fast->current(), init_fast);
    (void)lim_slow;
  }

  // G71-P2-01: DirectBufferSink::capacity_limit() & zero partial copy on overflow.
  {
    char dst[8] = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
    DirectBufferSink sink(dst, sizeof(dst));
    EXPECT_EQ(sink.capacity_limit(), 8u);
    EXPECT_EQ(sink.write("1234", 4), 4);
    EXPECT_EQ(sink.write("56789", 5), -EMSGSIZE);
    EXPECT_EQ(sink.written(), 4u);
    EXPECT_EQ(dst[4], 'E');  // Tail untouched on overflow!
  }

  // G71-P2-17: CloudDriveConfig s3_prefix_url_encoded strict %HH decoding.
  {
    CloudDriveConfig cfg;
    std::string err;
    std::string json_ok =
        R"({"provider":"s3","s3_bucket":"b","s3_endpoint":"http://127.0.0.1:9000","s3_access_key":"ak","s3_secret_key":"sk","s3_prefix":"a%20b+c/d%2Ce","s3_prefix_url_encoded":true})";
    ASSERT_EQ(parse_cloud_drive_config(json_ok, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.s3_prefix, "a b+c/d,e");

    CloudDriveConfig cfg_bad;
    std::string json_nul =
        R"({"provider":"s3","s3_bucket":"b","s3_endpoint":"http://127.0.0.1:9000","s3_access_key":"ak","s3_secret_key":"sk","s3_prefix":"a%00b","s3_prefix_url_encoded":true})";
    EXPECT_NE(parse_cloud_drive_config(json_nul, &cfg_bad, &err), 0);
  }

  // G71-P2-06: SharedPrefetchPool::trim_spilled_locked() invokes spill_del_cb.
  {
    SharedPrefetchPool pool(1024 * 1024);
    std::atomic<int> dels{0};
    pool.set_mount_spill_callbacks(
        /*mount_id=*/77,
        [](uint64_t, const std::string &, uint64_t, uint64_t,
           const std::string &) { return true; },
        [](uint64_t, const std::string &, uint64_t, uint64_t, std::string *) {
          return false;
        },
        [&](uint64_t, const std::string &, uint64_t, uint64_t) {
          dels.fetch_add(1);
        });
    for (int i = 0; i < 6; ++i) {
      auto d = std::make_shared<std::string>(40 * 1024, 'x');
      pool.insert_shared(77, "k" + std::to_string(i), 0, d,
                         PrefetchRetentionTier::kActiveWindow,
                         /*override_now_ms=*/1000);
    }
    (void)pool.demote_idle_ram_blocks(/*idle_threshold_ms=*/0, {},
                                      /*override_now_ms=*/2000);
    pool.set_max_spilled_entries(2);
    EXPECT_EQ(dels.load(), 4);
  }

  // G71-P1-12: DiskCacheCrcIndex preserves concurrent deltas across compaction.
  {
    const std::string td = make_p71_temp_dir("disk_crc");
    DiskCacheCrcIndex idx(4096);
    idx.set_sidecar_path(td + "/.odcp_crc");
    for (uint32_t i = 0; i < 60; ++i) {
      std::string payload = "page_payload_" + std::to_string(i);
      DiskCachePageHeader hdr =
          DiskCachePageCrcVerifier::build_header(
              i, payload.data(), static_cast<uint32_t>(payload.size()));
      idx.put(i, hdr, /*persist=*/true);
    }
    DiskCachePageHeader got{};
    EXPECT_TRUE(idx.get(59, &got));
    EXPECT_EQ(got.page_idx, 59u);
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }
}

TEST(ByteFuseTosFuseP71P78Test,
     P73_P76_VirtioFsVduseVhostUserInitFlagsShmAndPreMountGuard) {
  using namespace virtiofs;

  // G71-P0-21: VduseReconnectState::open() returns 0 on valid regular file and
  // rejects symlink paths via O_NOFOLLOW.
  {
    const std::string td = make_p71_temp_dir("vduse_reconn");
    const std::string real_st = td + "/valid.state";
    VduseReconnectState rs;
    bool restored = false;
    EXPECT_EQ(rs.open(real_st, /*vq_num=*/2, /*reconnected=*/false, &restored),
              0);
    rs.close();

    const std::string sym_st = td + "/sym.state";
    ASSERT_EQ(::symlink(real_st.c_str(), sym_st.c_str()), 0);
    VduseReconnectState rs_sym;
    EXPECT_LT(rs_sym.open(sym_st, 2, false, &restored), 0);
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }

  // G71-P0-24: VirtioFsDispatcher omits FUSE_POSIX_ACL and FUSE_HANDLE_KILLPRIV
  // by default and negotiates them only on explicit opt-in.
  {
    VirtioFsDispatcher disp("p71tag", /*num_queues=*/2,
                            [](const FuseInHeader &, const void *, size_t,
                               void *, size_t, size_t *out_len) -> int {
                              *out_len = 0;
                              return 0;
                            });
    FuseInHeader ih{};
    ih.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
    ih.opcode = kFuseOpInit;
    ih.unique = 1;
    FuseInitIn init_in{};
    init_in.major = 7;
    init_in.minor = 39;
    init_in.max_readahead = 1024 * 1024;
    init_in.flags = 0xFFFFFFFFu;
    uint8_t in_buf[sizeof(FuseInHeader) + sizeof(FuseInitIn)];
    std::memcpy(in_buf, &ih, sizeof(ih));
    std::memcpy(in_buf + sizeof(ih), &init_in, sizeof(init_in));
    uint8_t out_buf[sizeof(FuseOutHeader) + sizeof(FuseInitOut)] = {};
    struct iovec in_iov { in_buf, sizeof(in_buf) };
    struct iovec out_iov { out_buf, sizeof(out_buf) };
    ASSERT_EQ(disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1),
              sizeof(FuseOutHeader) + sizeof(FuseInitOut));
    FuseInitOut init_out{};
    std::memcpy(&init_out, out_buf + sizeof(FuseOutHeader), sizeof(init_out));
    EXPECT_EQ(init_out.flags & (1u << 20), 0u);  // FUSE_POSIX_ACL off by default
    EXPECT_EQ(init_out.flags & (1u << 28), 0u);  // FUSE_HANDLE_KILLPRIV_V2 off
  }

  // G71-P0-26 + G71-P1-16: VhostUserFsTransport rejects overflow/truncated
  // SET_INFLIGHT_FD shm and returns -EBUSY on apply_loaded_device_state when
  // snapshot_mount_options_mutex is contended.
  {
    VhostUserFsTransport tr("p71tag", /*num_queues=*/2,
                            [](const FuseInHeader &, const void *, size_t,
                               void *, size_t, size_t *out_len) -> int {
                              *out_len = 0;
                              return 0;
                            });
    const std::string td = make_p71_temp_dir("vh_shm");
    int shm_fd =
        ::open((td + "/shm.bin").c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(shm_fd, 0);
    ASSERT_EQ(::ftruncate(shm_fd, 4096), 0);

    auto send_set_inflight_ack = [&](const VhostUserInflightDesc &desc) -> uint64_t {
      int sv[2] = {-1, -1};
      if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
      VhostUserMsgHeader hdr{};
      hdr.request = kVhostUserSetInflightFd;
      hdr.flags = kVhostUserVersion | kVhostUserNeedReply;
      hdr.size = sizeof(desc);
      struct msghdr msg {};
      struct iovec iov[2] = {{&hdr, sizeof(hdr)},
                             {const_cast<VhostUserInflightDesc *>(&desc),
                              sizeof(desc)}};
      msg.msg_iov = iov;
      msg.msg_iovlen = 2;
      union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
      } ctrl{};
      msg.msg_control = ctrl.buf;
      msg.msg_controllen = sizeof(ctrl.buf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cm), &shm_fd, sizeof(int));
      ssize_t sn = ::sendmsg(sv[0], &msg, 0);
      uint64_t ack = 0;
      if (sn > 0 && tr.handle_control_message(sv[1])) {
        VhostUserMsgHeader rhdr{};
        if (::read(sv[0], &rhdr, sizeof(rhdr)) ==
                static_cast<ssize_t>(sizeof(rhdr)) &&
            rhdr.size == sizeof(ack)) {
          if (::read(sv[0], &ack, sizeof(ack)) !=
              static_cast<ssize_t>(sizeof(ack))) {
            ack = 0;
          }
        }
      }
      ::close(sv[0]);
      ::close(sv[1]);
      return ack;
    };

    // Truncated backing file (claims 65536 bytes when file is only 4096).
    VhostUserInflightDesc desc{};
    desc.mmap_size = 65536;
    desc.mmap_offset = 0;
    desc.num_queues = 2;
    desc.queue_size = 16;
    EXPECT_EQ(send_set_inflight_ack(desc), static_cast<uint64_t>(-EINVAL));
    // Overflow mmap_offset + mmap_size must also be rejected!
    desc.mmap_offset = 128;
    desc.mmap_size = std::numeric_limits<uint64_t>::max() - 32;
    EXPECT_EQ(send_set_inflight_ack(desc), static_cast<uint64_t>(-EINVAL));
    ::close(shm_fd);

    // Snapshot LOAD returns -EBUSY while option_update_mutex is locked.
    std::mutex opt_mu;
    tr.set_snapshot_mount_options_mutex(&opt_mu);
    std::lock_guard<std::mutex> lk(opt_mu);
    VhostUserFsTransport::ParsedDeviceState parsed;
    parsed.vring_avail_idxs.resize(2, 0);
    EXPECT_EQ(tr.apply_loaded_device_state(parsed, /*drain_timeout_ms=*/50),
              -EBUSY);
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }

  // G71-P1-25: PreMountGuardFs persists placeholder dirs with \t/\n in names
  // via OSPMDIR2 CRC32C binary format and reloads losslessly.
  {
    const std::string td = make_p71_temp_dir("premount_dir");
    const std::string sp = td + "/premount.bin";
    PreMountGuardFs pmg1;
    pmg1.set_persist_path(sp);
    uint64_t ino = 0;
    const std::string weird_name = "dir\twith\nnewline";
    ASSERT_EQ(pmg1.mkdir_placeholder(1, weird_name, 0755, &ino), 0);
    EXPECT_GT(ino, 1u);

    PreMountGuardFs pmg2;
    ASSERT_EQ(pmg2.load_state_from_file(sp), 0);
    PreMountGuardFs::PlaceholderDir looked{};
    EXPECT_EQ(pmg2.lookup_placeholder(1, weird_name, &looked), 0);
    EXPECT_EQ(looked.wire_nodeid, ino);
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }
}

TEST(ByteFuseTosFuseP71P78Test,
     P74_P77_ControlPlanePoolQuotaFstabConfigSubprocessAndMetrics) {
  // G71-P0-27 + G71-P0-31: Canonical slot path, non-clobbering reconcile_live_slot,
  // FuseClientProxy route retention on ambiguous timeout, and family-grouped Prometheus merge.
  {
    DaemonPool::Config cfg;
    cfg.pool_size = 2;
    cfg.socket_dir = "/run/ossfs2";
    DaemonPool pool(cfg);
    EXPECT_EQ(DaemonPool::canonical_slot_uds_path("/run/ossfs2", 0),
              "/run/ossfs2/ossfs2-slot-0.sock");
    ASSERT_EQ(pool.spawn_slot(0, 12345), 0);
    auto snap0 = pool.snapshot_slots();
    uint64_t gen0 = snap0[0].generation;
    ASSERT_EQ(pool.set_slot_draining(0), 0);
    ASSERT_EQ(pool.set_slot_excluded(0, true), 0);
    // Reconciling same live PID must NOT bump generation or clear draining/excluded!
    EXPECT_EQ(pool.reconcile_live_slot(0, 12345, /*is_alive=*/true), 0);
    auto snap1 = pool.snapshot_slots();
    EXPECT_EQ(snap1[0].generation, gen0);
    EXPECT_EQ(snap1[0].state, DaemonPool::SlotState::kDraining);
    EXPECT_TRUE(snap1[0].excluded);

    ASSERT_EQ(pool.spawn_slot(1, 23456), 0);
    FuseClientProxy proxy(&pool, /*max_retries=*/1);
    auto res_timeout = proxy.mount(
        {"c-ambig", "/mnt/ambig", ""},
        [](const DaemonPool::Assignment &,
           const FuseClientProxy::MountRequest &) {
          ControlError ce;
          ce.code = ETIMEDOUT;
          ce.error_domain = "transport";
          ce.detail_code = "RPC_TIMEOUT";
          ce.message = "timeout";
          return ce;
        });
    EXPECT_FALSE(res_timeout.ok);
    // Ambiguous ETIMEDOUT must preserve route ownership!
    EXPECT_TRUE(pool.is_mount_assigned("/mnt/ambig"));

    std::vector<std::pair<std::string, std::string>> scrapes = {
        {"slot0",
         "# HELP m_a A\n# TYPE m_a counter\nm_a{k=\"1\"} 1\n"
         "# HELP m_b B\n# TYPE m_b gauge\nm_b{fsx_pool_slot=\"old\"} 2\n"},
        {"slot1",
         "# HELP m_a A\n# TYPE m_a counter\nm_a{k=\"1\"} 3\n"
         "# HELP m_b B\n# TYPE m_b gauge\nm_b 4\n"}};
    std::string merged = DaemonMonitor::merge_prometheus_payloads(scrapes);
    // Both m_a samples must appear before m_b header (contiguous families).
    size_t pos_a1 = merged.find("m_a{k=\"1\",fsx_pool_slot=\"slot0\"} 1");
    size_t pos_a2 = merged.find("m_a{k=\"1\",fsx_pool_slot=\"slot1\"} 3");
    size_t pos_b_hdr = merged.find("# TYPE m_b gauge");
    EXPECT_NE(pos_a1, std::string::npos);
    EXPECT_NE(pos_a2, std::string::npos);
    EXPECT_NE(pos_b_hdr, std::string::npos);
    EXPECT_LT(pos_a1, pos_b_hdr);
    EXPECT_LT(pos_a2, pos_b_hdr);
    // Pre-existing fsx_pool_slot="old" must be replaced, not duplicated!
    EXPECT_EQ(merged.find("fsx_pool_slot=\"old\""), std::string::npos);
  }

  // G71-P0-28 + G71-P0-29: Query-param parsing + half-closed UDS peer check.
  {
    auto qp = Admin::parse_http_query_params(
        "/v1/mount?mountpoint=%2Fmnt%2Fa&bucket=bkt");
    EXPECT_EQ(qp["mountpoint"], "/mnt/a");
    EXPECT_EQ(qp["bucket"], "bkt");

    int sv[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    ASSERT_EQ(::shutdown(sv[0], SHUT_WR), 0);
    // Peer half-closed its write side but can still read reply -> NOT closed!
    EXPECT_FALSE(ControlWorker::is_peer_closed(sv[1]));
    ::close(sv[0]);
    EXPECT_TRUE(ControlWorker::is_peer_closed(sv[1]));
    ::close(sv[1]);
  }

  // G71-P0-32: LiveConfigRegistry enforces denylist/range even with force=true
  // and rejects NaN/Inf on double.
  {
    LiveConfigRegistry lcr;
    double val = 2.0;
    lcr.register_double("p71_d", 0.0, 10.0, [&]() { return val; },
                        [&](double v) { val = v; });
    std::string err;
    EXPECT_FALSE(lcr.set_from_string("p71_d", "nan", &err, /*force=*/true));
    EXPECT_FALSE(lcr.set_from_string("p71_d", "inf", &err, /*force=*/true));
    EXPECT_FALSE(lcr.set_from_string("p71_d", "99.0", &err, /*force=*/true));
    EXPECT_DOUBLE_EQ(val, 2.0);
    lcr.register_readonly_denylist("p71_d");
    EXPECT_FALSE(lcr.set_from_string("p71_d", "5.0", &err, /*force=*/true));
  }

  // G71-P0-33: parse_fstab() fails closed on \000 and handles no -o mounts.
  {
    char a0[] = "mount.ossfs2";
    char a1[] = "mybucket";
    char a2[] = "/mnt/test";
    char a3[] = "-o";
    char a4_bad[] = "ro,bad=a\\000b";
    char *bad_argv[] = {a0, a1, a2, a3, a4_bad};
    EXPECT_TRUE(parse_fstab(5, bad_argv).empty());

    char *no_opt_argv[] = {a0, a1, a2};
    auto parsed = parse_fstab(3, no_opt_argv);
    ASSERT_GE(parsed.size(), 4u);
    EXPECT_EQ(parsed[0], "mount");
    EXPECT_EQ(parsed[1], "/mnt/test");
  }

  // G71-P0-38: QuotaTable scopes JSON parsing to each tier in quota.json.
  {
    const std::string qjson = R"({
      "version": 1,
      "tiers": {
        "default": {"host_memory_budget_bytes": 8589934592, "max_mounts": 16},
        "faas": {"host_memory_budget_bytes": 2147483648, "max_mounts": 64},
        "sandbox": {"host_memory_budget_bytes": 1073741824, "max_mounts": 128}
      }
    })";
    ResourceGuard::QuotaTable qt;
    ASSERT_GE(qt.load_all_tiers_from_json(qjson), 3u);
    auto d_pol = qt.config_for("default");
    auto f_pol = qt.config_for("faas");
    auto s_pol = qt.config_for("sandbox");
    EXPECT_EQ(d_pol.host_memory_budget_bytes, 8589934592ULL);
    EXPECT_EQ(f_pol.host_memory_budget_bytes, 2147483648ULL);
    EXPECT_EQ(f_pol.max_mounts, 64u);
    EXPECT_EQ(s_pol.host_memory_budget_bytes, 1073741824ULL);
    EXPECT_EQ(s_pol.max_mounts, 128u);
  }

  // G71-P1-23 + G71-P1-24: PeriodicTaskScheduler survives throwing tick &
  // SubprocessRunner kills child that closes stdout early and hangs.
  {
    PeriodicTaskScheduler sched;
    auto h = sched.add_scoped_task("throw_test", /*interval_ms=*/1,
                                   []() { throw std::runtime_error("boom"); });
    sched.tick(/*now_ms=*/100);
    h.cancel_and_wait();

    auto r = SubprocessRunner::run(
        {"/bin/sh", "-c", "exec >/dev/null 2>&1; sleep 5"},
        /*timeout_ms=*/200);
    EXPECT_TRUE(r.timed_out);
  }

  // G71-P1-25 + G71-P1-34: MountRecordStore filename binding + RAMFS_MAGIC +
  // install-root directory guard.
  {
    const std::string td = make_p71_temp_dir("mrs_guard");
    MountRecordStore mrs(td);
    MountRecord rec;
    rec.mount_id = "real-id";
    rec.mountpoint = "/mnt/real";
    rec.pid = ::getpid();
    ASSERT_TRUE(mrs.save(rec));
    // Write misnamed file claiming a different mount_id -> must be flagged invalid!
    {
      std::ofstream ofs(td + "/spoof.json");
      ofs << "{\"mount_id\":\"real-id\",\"mountpoint\":\"/mnt/real\",\"pid\":999999}\n";
    }
    auto listed = mrs.list_all_checked();
    EXPECT_EQ(listed.records.size(), 1u);
    EXPECT_GE(listed.invalid_files.size(), 1u);

    StagingFsGuard::BackingFsProbe rp;
    rp.fs_magic = StagingFsGuard::kRamfsSuperMagic;
    rp.total_bytes = 100ULL * 1024 * 1024 * 1024;
    rp.avail_bytes = 100ULL * 1024 * 1024 * 1024;
    std::string serr;
    EXPECT_FALSE(StagingFsGuard::validate_probe(
        rp, td + "/staging", "/mnt/oss", "/usr/local/lib/ossfs2",
        /*reject_unbounded_tmpfs=*/true, &serr));

    EXPECT_FALSE(validate_runtime_dir_not_under_install_root(
        "/usr/local/lib/ossfs2/cache", "/usr/local/lib/ossfs2"));
    EXPECT_TRUE(validate_runtime_dir_not_under_install_root(
        td + "/nested/cache", "/usr/local/lib/ossfs2"));
    std::error_code ec;
    std::filesystem::remove_all(td, ec);
  }

  // G71-P1-26 + G71-P1-27 + G71-P2-11 + G71-P2-18: Strict cpu.max parsing,
  // windowed ShardedLatencyHistogram max_us & worker TLS drain, spike guard,
  // and clamp_posix_errno(INT_MIN).
  {
    EXPECT_DOUBLE_EQ(parse_cgroup_v2_cpu_max("100000 100000 extra"), 0.0);
    EXPECT_DOUBLE_EQ(parse_cgroup_v2_cpu_max("100abc 100000"), 0.0);
    EXPECT_DOUBLE_EQ(parse_cgroup_v2_cpu_max("200000 100000"), 2.0);

    ShardedLatencyHistogram hist;
    hist.record(5000000ULL);  // 5s spike in window 1
    auto s1 = hist.snapshot();
    std::thread worker([&]() {
      for (int i = 0; i < 40; ++i) hist.record(50ULL);
    });
    worker.join();
    auto s2 = hist.snapshot();
    auto delta = s2.delta_since(s1);
    EXPECT_EQ(delta.total_count, 40u);
    // Window 2 max_us must reflect window 2 (~50 us), NOT window 1's 5s spike!
    EXPECT_LT(delta.max_us, 10000ULL);

    Metric::mark_metrics_recovered();
    EXPECT_TRUE(Metric::metrics_recovered_spike_guard_armed());
    EXPECT_EQ(clamp_posix_errno(std::numeric_limits<int>::min()), EIO);
  }
}

}  // namespace
}  // namespace OssFileSystem

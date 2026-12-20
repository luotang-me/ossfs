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

#include <gflags/gflags.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "common/fuse_bdi.h"
#include "fs/id_manager.h"
#include "fuse_adapter_ll.h"
#include "fuse_passthrough.h"
#include "fuse_upgrade.h"
#include "fuse_uring_pool.h"
#include "options.h"
#include "workload_profile.h"

constexpr uint8_t kModeAll = OptionsRegistry::kModeAll;
constexpr uint8_t kModeHdfs = OptionsRegistry::kModeHdfs;
constexpr uint8_t kModeOss = OptionsRegistry::kModeOss;

namespace {

uint8_t find_mode(std::string_view name) {
  for (const auto &category : OptionsRegistry::get_all_options()) {
    for (const auto &option : category) {
      if (option.name == name) return option.modes;
    }
  }
  ADD_FAILURE() << "option not registered: " << name;
  return 0;
}

bool contains(const std::vector<std::string> &v, std::string_view name) {
  return std::find(v.begin(), v.end(), name) != v.end();
}

}  // namespace

TEST(OptionModes, RegisteredMetadata) {
  EXPECT_EQ(find_mode("enable_xattr"), kModeHdfs);
  EXPECT_EQ(find_mode("hdfs_set_owner_on_create"), kModeHdfs);
  EXPECT_EQ(find_mode("oss_hdfs_client_options"), kModeHdfs);

  EXPECT_EQ(find_mode("enable_crc64"), kModeOss);
  EXPECT_EQ(find_mode("oss_additional_headers"), kModeOss);
  EXPECT_EQ(find_mode("enable_ipv6"), kModeOss);
  EXPECT_EQ(find_mode("temp_dir"), kModeOss);
  EXPECT_EQ(find_mode("disk_data_cache_dir"), kModeOss);
  EXPECT_EQ(find_mode("http_proxy"), kModeOss);
  EXPECT_EQ(find_mode("ram_role"), kModeOss);
  EXPECT_EQ(find_mode("credential_process"), kModeOss);
  EXPECT_EQ(find_mode("upload_buffer_size"), kModeOss);

  EXPECT_EQ(find_mode("default_permissions"), kModeAll);
  EXPECT_EQ(find_mode("attr_timeout"), kModeAll);
  EXPECT_EQ(find_mode("oss_endpoint"), kModeAll);
  EXPECT_EQ(find_mode("inode_cache_eviction_threshold"), kModeAll);
  EXPECT_EQ(find_mode("max_inode_cache_count"), kModeAll);
  EXPECT_EQ(find_mode("skip_check_bucket"), kModeAll);
}

TEST(OptionModes, AdditionalHeaders) {
  EXPECT_EQ(OptionsRegistry::kSensitiveOptions.count("oss_additional_headers"),
            1ULL);
  gflags::FlagSaver flag_saver;
  const std::string value =
      "Host=ZXhhbXBsZS5jb20="
      ";x-myapp_id=dHJhaW5pbmc="
      ";x-oss-copy-source=c291cmNl"
      ";X-Myapp_Id=b3RoZXI="
      ";x-oss-job=YTti"
      ";x-oss-path=QzpcdG1w"
      ";x-myapp-text=5Lit5paHCXZhbHVl";
  EXPECT_FALSE(
      gflags::SetCommandLineOption("oss_additional_headers", value.c_str())
          .empty());
  EXPECT_TRUE(gflags::ReadFlagsFromString(
      "--oss_additional_headers=" + value + "\n", "", false));
  EXPECT_EQ(FLAGS_oss_additional_headers, value);
  for (const auto &input :
       {"bad name=dmFsdWU=", "=dmFsdWU=", "x=copper", "x=YQ", "x=YQBi"}) {
    EXPECT_TRUE(
        gflags::SetCommandLineOption("oss_additional_headers", input).empty());
    EXPECT_EQ(FLAGS_oss_additional_headers, value);
  }
}

TEST(OptionModes, NoResultWhenNothingExplicitlySet) {
  auto never_set = [](std::string_view) { return false; };
  EXPECT_TRUE(
      OptionsRegistry::get_inapplicable_options(false, never_set).empty());
  EXPECT_TRUE(
      OptionsRegistry::get_inapplicable_options(true, never_set).empty());
}

TEST(OptionModes, InapplicableOptionsByPredicate) {
  std::set<std::string, std::less<>> explicitly_set = {
      "enable_crc64", "enable_xattr", "attr_timeout"};
  auto is_set = [&](std::string_view name) {
    return explicitly_set.count(name) > 0;
  };

  auto oss_side = OptionsRegistry::get_inapplicable_options(false, is_set);
  EXPECT_TRUE(contains(oss_side, "enable_xattr"));
  EXPECT_FALSE(contains(oss_side, "enable_crc64"));
  EXPECT_FALSE(contains(oss_side, "attr_timeout"));
  EXPECT_FALSE(contains(oss_side, "default_permissions"));

  auto hdfs_side = OptionsRegistry::get_inapplicable_options(true, is_set);
  EXPECT_TRUE(contains(hdfs_side, "enable_crc64"));
  EXPECT_FALSE(contains(hdfs_side, "enable_xattr"));
  EXPECT_FALSE(contains(hdfs_side, "attr_timeout"));
}

TEST(OptionModes, AllExplicitlySetMatchesModeMetadata) {
  auto always_set = [](std::string_view) { return true; };

  auto oss_side = OptionsRegistry::get_inapplicable_options(false, always_set);
  EXPECT_TRUE(contains(oss_side, "enable_xattr"));
  EXPECT_FALSE(contains(oss_side, "enable_crc64"));
  EXPECT_FALSE(contains(oss_side, "attr_timeout"));
  EXPECT_FALSE(contains(oss_side, "default_permissions"));

  auto hdfs_side = OptionsRegistry::get_inapplicable_options(true, always_set);
  EXPECT_TRUE(contains(hdfs_side, "enable_crc64"));
  EXPECT_FALSE(contains(hdfs_side, "enable_xattr"));
  EXPECT_FALSE(contains(hdfs_side, "attr_timeout"));
  EXPECT_FALSE(contains(hdfs_side, "default_permissions"));

  for (const auto &name : hdfs_side) {
    EXPECT_EQ(find_mode(name) & kModeHdfs, 0) << name;
  }
  for (const auto &name : oss_side) {
    EXPECT_EQ(find_mode(name) & kModeOss, 0) << name;
  }
}

TEST(OptionModes, HigherKernelFuseOptionsAndValidators) {
  EXPECT_EQ(find_mode("fuse_passthrough"), kModeAll);
  EXPECT_EQ(find_mode("fuse_passthrough_write"), kModeAll);
  EXPECT_EQ(find_mode("fuse_no_open"), kModeAll);
  EXPECT_EQ(find_mode("fuse_no_opendir"), kModeAll);
  EXPECT_EQ(find_mode("fuse_io_uring"), kModeAll);
  EXPECT_EQ(find_mode("fuse_io_uring_q_depth"), kModeAll);
  EXPECT_EQ(find_mode("fuse_direct_io_allow_mmap"), kModeAll);

  std::string orig_uring = FLAGS_fuse_io_uring;
  uint32_t orig_qd = FLAGS_fuse_io_uring_q_depth;
  EXPECT_FALSE(gflags::SetCommandLineOption("fuse_io_uring", "on").empty());
  EXPECT_FALSE(gflags::SetCommandLineOption("fuse_io_uring", "off").empty());
  EXPECT_FALSE(gflags::SetCommandLineOption("fuse_io_uring", "auto").empty());
  EXPECT_TRUE(gflags::SetCommandLineOption("fuse_io_uring", "invalid").empty());

  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_q_depth", "32").empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("fuse_io_uring_q_depth", "0").empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("fuse_io_uring_q_depth", "2048").empty());

  const int32_t orig_async_workers = FLAGS_fuse_io_uring_async_workers;
  EXPECT_EQ(find_mode("fuse_io_uring_async_workers"), kModeAll);
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "-1")
          .empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "0").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "16")
          .empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "256")
          .empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "-2")
          .empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("fuse_io_uring_async_workers", "512")
          .empty());

  const std::string orig_bufpool = FLAGS_fuse_io_uring_bufpool;
  const bool orig_no_intr = FLAGS_fuse_no_interrupt;
  EXPECT_EQ(find_mode("fuse_io_uring_bufpool"), kModeAll);
  EXPECT_EQ(find_mode("fuse_no_interrupt"), kModeAll);
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_bufpool", "auto").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_bufpool", "on").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_io_uring_bufpool", "off").empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("fuse_io_uring_bufpool", "invalid").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("fuse_no_interrupt", "true").empty());

  gflags::SetCommandLineOption("fuse_io_uring", orig_uring.c_str());
  gflags::SetCommandLineOption("fuse_io_uring_q_depth",
                               std::to_string(orig_qd).c_str());
  gflags::SetCommandLineOption("fuse_io_uring_async_workers",
                               std::to_string(orig_async_workers).c_str());
  gflags::SetCommandLineOption("fuse_io_uring_bufpool", orig_bufpool.c_str());
  gflags::SetCommandLineOption("fuse_no_interrupt",
                               orig_no_intr ? "true" : "false");
}

TEST(OptionModes, FuseIoUringSysfsProbe) {
  EXPECT_TRUE(OssFileSystem::parse_fuse_uring_sysfs_value("1\n"));
  EXPECT_TRUE(OssFileSystem::parse_fuse_uring_sysfs_value("Y\n"));
  EXPECT_TRUE(OssFileSystem::parse_fuse_uring_sysfs_value("  y \r\n"));
  EXPECT_TRUE(OssFileSystem::parse_fuse_uring_sysfs_value("true"));
  EXPECT_FALSE(OssFileSystem::parse_fuse_uring_sysfs_value("0\n"));
  EXPECT_FALSE(OssFileSystem::parse_fuse_uring_sysfs_value("N\n"));
  EXPECT_FALSE(OssFileSystem::parse_fuse_uring_sysfs_value(""));
  EXPECT_FALSE(OssFileSystem::parse_fuse_uring_sysfs_value("   "));

  std::string path = "/tmp/ossfs2_test_enable_uring_probe";
  {
    std::ofstream out(path);
    out << "Y\n";
  }
  EXPECT_TRUE(OssFileSystem::is_kernel_fuse_uring_enabled(path.c_str()));
  {
    std::ofstream out(path);
    out << "N\n";
  }
  EXPECT_FALSE(OssFileSystem::is_kernel_fuse_uring_enabled(path.c_str()));
  std::remove(path.c_str());
  EXPECT_FALSE(OssFileSystem::is_kernel_fuse_uring_enabled(path.c_str()));
}

TEST(OptionModes, FusePassthroughTrackerLifecycleAndInvariants) {
  OssFileSystem::FusePassthroughTracker tracker;
  int open_calls = 0;
  std::vector<int32_t> closed_ids;
  auto make_open = [&](int32_t next_id, int err_code = 0) {
    return [&open_calls, next_id, err_code](int32_t *bid, int *err) -> bool {
      open_calls++;
      if (err_code != 0) {
        *bid = 0;
        *err = err_code;
        return false;
      }
      *bid = next_id;
      *err = 0;
      return true;
    };
  };
  auto close_fn = [&](int32_t bid) { closed_ids.push_back(bid); };

  // 1. First RO open attaches backing_id=101; second concurrent RO open with
  //    same content version reuses backing_id=101 without a second ioctl.
  int32_t bid1 = 0, bid2 = 0;
  ASSERT_TRUE(
      tracker.try_attach(10, 1001, "v1", make_open(101), close_fn, &bid1));
  EXPECT_EQ(bid1, 101);
  EXPECT_EQ(open_calls, 1);
  ASSERT_TRUE(
      tracker.try_attach(10, 1002, "v1", make_open(102), close_fn, &bid2));
  EXPECT_EQ(bid2, 101);
  EXPECT_EQ(open_calls, 1);
  EXPECT_EQ(tracker.stats().attach_hits, 2u);
  EXPECT_EQ(tracker.stats().attach_reuses, 1u);
  EXPECT_EQ(tracker.stats().active_backing_ids, 1u);

  // 2. Version mismatch on concurrent open refuses stale backing_id reuse.
  int32_t bid3 = 0;
  EXPECT_FALSE(
      tracker.try_attach(10, 1003, "v2", make_open(103), close_fn, &bid3));
  EXPECT_EQ(bid3, 0);
  EXPECT_EQ(open_calls, 1);

  // 3. Releasing handle 1001 keeps backing_id=101 alive; releasing 1002
  //    invokes close_fn(101) exactly once; 1003 was non-passthrough.
  tracker.on_release(1001, close_fn);
  EXPECT_TRUE(closed_ids.empty());
  tracker.on_release(1002, close_fn);
  ASSERT_EQ(closed_ids.size(), 1u);
  EXPECT_EQ(closed_ids[0], 101);
  EXPECT_EQ(tracker.stats().active_backing_ids, 0u);

  // 4. While non-passthrough handle 1003 is still open on ino 10, new opens
  //    cannot attach passthrough (prevents Linux 6.9+ -EBUSY mode conflict).
  int32_t bid4 = 0;
  EXPECT_FALSE(
      tracker.try_attach(10, 1004, "v2", make_open(104), close_fn, &bid4));
  tracker.on_release(1004, close_fn);
  tracker.on_release(1003, close_fn);

  // 5. After all non-passthrough handles close, v2 attaches cleanly.
  int32_t bid5 = 0;
  ASSERT_TRUE(
      tracker.try_attach(10, 1005, "v2", make_open(105), close_fn, &bid5));
  EXPECT_EQ(bid5, 105);

  // 6. invalidate_inode blocks reuse for new opens while keeping 1005 valid.
  tracker.invalidate_inode(10);
  int32_t bid6 = 0;
  EXPECT_FALSE(
      tracker.try_attach(10, 1006, "v2", make_open(106), close_fn, &bid6));
  tracker.on_release(1006, close_fn);
  tracker.on_release(1005, close_fn);
  ASSERT_EQ(closed_ids.size(), 2u);
  EXPECT_EQ(closed_ids[1], 105);

  // 7. EPERM auto-disables passthrough mount-wide so no more ioctls are tried.
  int32_t bid7 = 0;
  int calls_before = open_calls;
  EXPECT_FALSE(tracker.try_attach(20, 2001, "v1", make_open(0, EPERM), close_fn,
                                  &bid7));
  EXPECT_TRUE(tracker.is_disabled());
  EXPECT_EQ(open_calls, calls_before + 1);
  EXPECT_FALSE(
      tracker.try_attach(21, 2002, "v1", make_open(202), close_fn, &bid7));
  EXPECT_EQ(open_calls, calls_before + 1);
  tracker.on_release(2001, close_fn);
  tracker.on_release(2002, close_fn);
}

TEST(OptionModes, FuseUringAsyncPoolConcurrencyAndDrain) {
  OssFileSystem::FuseUringAsyncPool pool;
  EXPECT_FALSE(pool.is_active());
  EXPECT_FALSE(pool.try_submit([]() {}));
  EXPECT_EQ(pool.stats().inline_fallbacks, 1u);

  std::atomic<int> worker_starts{0};
  std::atomic<int> worker_exits{0};
  pool.start(
      8, [&]() { worker_starts.fetch_add(1, std::memory_order_relaxed); },
      [&]() { worker_exits.fetch_add(1, std::memory_order_relaxed); });
  EXPECT_TRUE(pool.is_active());
  EXPECT_EQ(pool.stats().workers, 8u);

  // Verify all 8 workers execute slow tasks concurrently (no HOL serialization).
  std::mutex bar_mu;
  std::condition_variable bar_cv;
  int arrived = 0;
  std::atomic<int> completed{0};
  for (int i = 0; i < 8; ++i) {
    ASSERT_TRUE(pool.try_submit([&]() {
      {
        std::unique_lock<std::mutex> lk(bar_mu);
        arrived++;
        if (arrived == 8) {
          bar_cv.notify_all();
        } else {
          bar_cv.wait_for(lk, std::chrono::seconds(5),
                          [&]() { return arrived == 8; });
        }
      }
      completed.fetch_add(1, std::memory_order_relaxed);
    }));
  }

  // Enqueue 4 delayed tasks and verify stop_and_drain() waits until every
  // queued and running task has completed before returning.
  std::atomic<int> delayed_done{0};
  for (int i = 0; i < 4; ++i) {
    ASSERT_TRUE(pool.try_submit([&]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(30));
      delayed_done.fetch_add(1, std::memory_order_relaxed);
      completed.fetch_add(1, std::memory_order_relaxed);
    }));
  }

  pool.stop_and_drain();
  EXPECT_FALSE(pool.is_active());
  EXPECT_EQ(arrived, 8);
  EXPECT_EQ(delayed_done.load(), 4);
  EXPECT_EQ(completed.load(), 12);
  EXPECT_EQ(worker_starts.load(), 8);
  EXPECT_EQ(worker_exits.load(), 8);

  auto st = pool.stats();
  EXPECT_EQ(st.offloaded, 12u);
  EXPECT_EQ(st.in_flight, 0u);
  EXPECT_EQ(st.workers, 0u);

  // Post-stop submissions must fall back cleanly, and repeated drains are safe.
  EXPECT_FALSE(pool.try_submit([]() {}));
  EXPECT_EQ(pool.stats().inline_fallbacks, 1u);
  pool.stop_and_drain();
}

TEST(OptionModes, WorkloadProfilePresetsAndPrecedence) {
  OssFileSystem::WorkloadProfile parsed = OssFileSystem::WorkloadProfile::kGeneral;
  EXPECT_TRUE(OssFileSystem::parse_workload_profile("general", &parsed));
  EXPECT_EQ(parsed, OssFileSystem::WorkloadProfile::kGeneral);
  EXPECT_TRUE(OssFileSystem::parse_workload_profile("ai-training", &parsed));
  EXPECT_EQ(parsed, OssFileSystem::WorkloadProfile::kAiTraining);
  EXPECT_TRUE(OssFileSystem::parse_workload_profile("checkpoint", &parsed));
  EXPECT_EQ(parsed, OssFileSystem::WorkloadProfile::kCheckpoint);
  EXPECT_TRUE(OssFileSystem::parse_workload_profile("streaming", &parsed));
  EXPECT_EQ(parsed, OssFileSystem::WorkloadProfile::kStreaming);
  EXPECT_TRUE(OssFileSystem::parse_workload_profile("low-mem", &parsed));
  EXPECT_EQ(parsed, OssFileSystem::WorkloadProfile::kLowMem);
  EXPECT_FALSE(OssFileSystem::parse_workload_profile("bogus", &parsed));

  // Verify gflags validators for --profile and --periodic_sync_interval_sec.
  const std::string orig_profile = FLAGS_profile;
  const uint64_t orig_psync = FLAGS_periodic_sync_interval_sec;
  EXPECT_EQ(find_mode("profile"), kModeAll);
  EXPECT_EQ(find_mode("periodic_sync_interval_sec"), kModeAll);
  EXPECT_FALSE(gflags::SetCommandLineOption("profile", "ai-training").empty());
  EXPECT_FALSE(gflags::SetCommandLineOption("profile", "checkpoint").empty());
  EXPECT_TRUE(gflags::SetCommandLineOption("profile", "unknown-prof").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("periodic_sync_interval_sec", "5").empty());
  EXPECT_FALSE(
      gflags::SetCommandLineOption("periodic_sync_interval_sec", "3600")
          .empty());
  EXPECT_TRUE(
      gflags::SetCommandLineOption("periodic_sync_interval_sec", "3601")
          .empty());
  gflags::SetCommandLineOption("profile", orig_profile.c_str());
  gflags::SetCommandLineOption("periodic_sync_interval_sec",
                               std::to_string(orig_psync).c_str());

  // Verify explicit user overrides always win over profile presets.
  std::map<std::string, std::string> applied_map;
  auto applied = OssFileSystem::apply_workload_profile(
      "checkpoint",
      [](std::string_view name) { return name == "writeback_cache"; },
      [&](const char *name, const char *val) {
        applied_map[name] = val;
        return true;
      });
  EXPECT_FALSE(applied.empty());
  EXPECT_EQ(applied_map.count("writeback_cache"), 0u);  // explicit override kept
  EXPECT_EQ(applied_map["fuse_passthrough"], "false");
  EXPECT_EQ(applied_map["periodic_sync_interval_sec"], "5");

  // Verify every preset flag across all profiles actually exists in gflags.
  for (auto p : {OssFileSystem::WorkloadProfile::kAiTraining,
                 OssFileSystem::WorkloadProfile::kCheckpoint,
                 OssFileSystem::WorkloadProfile::kStreaming,
                 OssFileSystem::WorkloadProfile::kLowMem}) {
    for (const auto &preset : OssFileSystem::get_workload_profile_presets(p)) {
      gflags::CommandLineFlagInfo info;
      EXPECT_TRUE(gflags::GetCommandLineFlagInfo(preset.flag_name, &info))
          << "Unknown profile flag: " << preset.flag_name;
    }
  }
}

TEST(OptionModes, SmoothUpgradeStateJsonAndScmRightsFdPassing) {
  // 1. State JSON round-trip with special characters, open handles & mode 0600.
  OssFileSystem::FuseUpgradeState st;
  st.proto_major = 7;
  st.proto_minor = 46;
  st.max_readahead = 67108864;
  st.max_write = 1048576;
  st.max_background = 256;
  st.congestion_threshold = 192;
  st.splice_read = true;
  st.splice_write = true;
  st.explicit_inval_data = true;
  st.direct_io_allow_mmap = true;
  st.passthrough = true;
  st.io_uring = true;
  st.io_uring_bufpool = true;
  st.io_uring_q_depth = 64;
  st.next_nodeid = 42;
  st.open_handles.push_back({0x12345678ULL, 11, O_RDONLY});
  st.open_handles.push_back({0x87654321ULL, 12, O_RDWR});
  st.open_dir_handles.push_back({0xABCDEF01ULL, 10});

  OssFileSystem::OssFs::UpgradeInodeSnapshot dir_snap;
  dir_snap.nodeid = 10;
  dir_snap.parent_nodeid = 1;
  dir_snap.name = "dir\"with\\quotes";
  dir_snap.type = 1;
  dir_snap.mode = S_IFDIR | 0755;
  dir_snap.lookup_cnt = 3;
  st.inodes.push_back(dir_snap);

  OssFileSystem::OssFs::UpgradeInodeSnapshot file_snap;
  file_snap.nodeid = 11;
  file_snap.parent_nodeid = 10;
  file_snap.name = "data_file.bin";
  file_snap.type = 0;
  file_snap.size = 1048576;
  file_snap.mtime_sec = 1700000000;
  file_snap.mtime_nsec = 123456;
  file_snap.mode = S_IFREG | 0644;
  file_snap.uid = 1000;
  file_snap.gid = 1000;
  file_snap.lookup_cnt = 2;
  file_snap.etag = "\"abc123def\"";
  st.inodes.push_back(file_snap);

  std::string path =
      "/tmp/ossfs2_test_upgrade_state_" + std::to_string(::getpid()) + ".json";
  std::string err;
  ASSERT_TRUE(OssFileSystem::save_upgrade_state_file(path, st, &err)) << err;

  struct stat sb {};
  ASSERT_EQ(::stat(path.c_str(), &sb), 0);
  EXPECT_EQ(sb.st_mode & 0777, 0600u);

  OssFileSystem::FuseUpgradeState loaded;
  ASSERT_TRUE(OssFileSystem::load_upgrade_state_file(path, &loaded, &err))
      << err;
  std::remove(path.c_str());

  EXPECT_EQ(loaded.proto_major, 7u);
  EXPECT_EQ(loaded.proto_minor, 46u);
  EXPECT_EQ(loaded.next_nodeid, 42u);
  EXPECT_TRUE(loaded.explicit_inval_data);
  EXPECT_TRUE(loaded.passthrough);
  EXPECT_TRUE(loaded.io_uring);
  EXPECT_TRUE(loaded.io_uring_bufpool);
  EXPECT_EQ(loaded.io_uring_q_depth, 64u);
  ASSERT_EQ(loaded.open_handles.size(), 2u);
  EXPECT_EQ(loaded.open_handles[0].old_fh, 0x12345678ULL);
  EXPECT_EQ(loaded.open_handles[0].nodeid, 11u);
  ASSERT_EQ(loaded.open_dir_handles.size(), 1u);
  EXPECT_EQ(loaded.open_dir_handles[0].old_fh, 0xABCDEF01ULL);
  EXPECT_EQ(loaded.open_dir_handles[0].nodeid, 10u);
  ASSERT_EQ(loaded.inodes.size(), 2u);
  EXPECT_EQ(loaded.inodes[0].name, "dir\"with\\quotes");
  EXPECT_EQ(loaded.inodes[0].lookup_cnt, 3u);
  EXPECT_EQ(loaded.inodes[1].size, 1048576u);
  EXPECT_EQ(loaded.inodes[1].etag, "\"abc123def\"");

  // 2. SCM_RIGHTS live FD passing & SO_PEERCRED UID verification.
  int sv[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
  EXPECT_TRUE(OssFileSystem::verify_uds_peer_uid(sv[0]));

  int pfd[2] = {-1, -1};
  ASSERT_EQ(::pipe2(pfd, O_CLOEXEC), 0);
  const char magic[] = "SCM_RIGHTS_OK";
  ASSERT_EQ(::write(pfd[1], magic, sizeof(magic) - 1),
            static_cast<ssize_t>(sizeof(magic) - 1));
  ASSERT_TRUE(
      OssFileSystem::send_fd_over_uds(sv[0], pfd[0], "OK /tmp/s.json\n", &err))
      << err;

  int recvd_fd = -1;
  std::string recvd_payload;
  ASSERT_TRUE(
      OssFileSystem::recv_fd_over_uds(sv[1], &recvd_fd, &recvd_payload, &err))
      << err;
  EXPECT_EQ(recvd_payload, "OK /tmp/s.json\n");
  ASSERT_GE(recvd_fd, 0);
  char read_buf[32] = {};
  ssize_t rn = ::read(recvd_fd, read_buf, sizeof(read_buf) - 1);
  ASSERT_EQ(rn, static_cast<ssize_t>(sizeof(magic) - 1));
  EXPECT_STREQ(read_buf, magic);

  ::close(recvd_fd);
  ::close(pfd[0]);
  ::close(pfd[1]);
  ::close(sv[0]);
  ::close(sv[1]);

  // 3. HeapIdManager advance_to() preserves restored nodeids monotonically.
  auto idm = OssFileSystem::create_heap_id_manager();
  EXPECT_EQ(idm->peek_next_id(), 2u);
  idm->advance_to(100);
  EXPECT_EQ(idm->peek_next_id(), 100u);
  idm->advance_to(50);  // never moves backwards
  EXPECT_EQ(idm->next_id(), 100u);
  EXPECT_EQ(idm->next_id(), 101u);
}

TEST(OptionModes, Batch3_H5_SmoothUpgradeDeadHandleTombstone) {
  clear_upgraded_fuse_handles();

  int live_obj = 42;
  int live_dir_obj = 99;
  const uint64_t kLiveOldFh = 0x1111222233334444ULL;
  const uint64_t kDeadOldFh = 0xDEADBEEF12345678ULL;
  const uint64_t kLiveOldDirFh = 0x5555666677778888ULL;
  const uint64_t kDeadOldDirFh = 0xDEADCAFE87654321ULL;

  std::unordered_map<uint64_t, void *> remapped{
      {kLiveOldFh, &live_obj},
      {kDeadOldFh, nullptr},  // reopen failed (e.g. unlinked file) -> tombstone
  };
  std::vector<FuseLiveHandleInfo> live_info{
      FuseLiveHandleInfo{kLiveOldFh, 10, O_RDONLY, false},
      FuseLiveHandleInfo{kDeadOldFh, 11, O_RDONLY, true},
  };
  install_upgraded_fuse_handles(remapped, live_info);

  std::unordered_map<uint64_t, void *> remapped_dirs{
      {kLiveOldDirFh, &live_dir_obj},
      {kDeadOldDirFh, nullptr},
  };
  std::vector<FuseLiveDirHandleInfo> live_dir_info{
      FuseLiveDirHandleInfo{kLiveOldDirFh, 20, false},
      FuseLiveDirHandleInfo{kDeadOldDirFh, 21, true},
  };
  install_upgraded_fuse_dir_handles(remapped_dirs, live_dir_info);

  // Dead file handle MUST return nullptr + is_dead=true (NEVER raw legacy ptr).
  bool is_dead = false;
  EXPECT_EQ(resolve_upgraded_fuse_fh_checked(kDeadOldFh, &is_dead), nullptr);
  EXPECT_TRUE(is_dead);

  // Live remapped handle resolves to the new pointer with is_dead=false.
  is_dead = true;
  EXPECT_EQ(resolve_upgraded_fuse_fh_checked(kLiveOldFh, &is_dead), &live_obj);
  EXPECT_FALSE(is_dead);

  // Stateless no_open fh == 0 resolves to nullptr with is_dead=false.
  is_dead = true;
  EXPECT_EQ(resolve_upgraded_fuse_fh_checked(0, &is_dead), nullptr);
  EXPECT_FALSE(is_dead);

  // Dead dir handle MUST return nullptr + is_dead=true.
  is_dead = false;
  EXPECT_EQ(resolve_upgraded_fuse_dir_fh_checked(kDeadOldDirFh, &is_dead),
            nullptr);
  EXPECT_TRUE(is_dead);
  EXPECT_EQ(resolve_upgraded_fuse_dir_fh_checked(kLiveOldDirFh, &is_dead),
            &live_dir_obj);
  EXPECT_FALSE(is_dead);

  // Snapshots preserve tombstones for chained smooth upgrades.
  auto snap_fhs = snapshot_fuse_live_handles();
  ASSERT_EQ(snap_fhs.size(), 2u);
  bool saw_dead_fh = false;
  for (const auto &h : snap_fhs) {
    if (h.fh == kDeadOldFh) saw_dead_fh = h.dead;
  }
  EXPECT_TRUE(saw_dead_fh);

  auto snap_dirs = snapshot_fuse_live_dir_handles();
  ASSERT_EQ(snap_dirs.size(), 2u);
  bool saw_dead_dir = false;
  for (const auto &d : snap_dirs) {
    if (d.fh == kDeadOldDirFh) saw_dead_dir = d.dead;
  }
  EXPECT_TRUE(saw_dead_dir);

  // Release (take) cleans up both live and tombstoned handles cleanly.
  EXPECT_EQ(take_upgraded_fuse_fh_checked(kDeadOldFh, &is_dead), nullptr);
  EXPECT_TRUE(is_dead);
  EXPECT_EQ(take_upgraded_fuse_fh_checked(kLiveOldFh, &is_dead), &live_obj);
  EXPECT_FALSE(is_dead);
  EXPECT_EQ(take_upgraded_fuse_dir_fh_checked(kDeadOldDirFh, &is_dead),
            nullptr);
  EXPECT_TRUE(is_dead);
  EXPECT_EQ(take_upgraded_fuse_dir_fh_checked(kLiveOldDirFh, &is_dead),
            &live_dir_obj);
  EXPECT_FALSE(is_dead);

  EXPECT_TRUE(snapshot_fuse_live_handles().empty());
  EXPECT_TRUE(snapshot_fuse_live_dir_handles().empty());
  clear_upgraded_fuse_handles();
}

TEST(OptionModes, Batch3_H6_SmoothUpgradeWritePtFreezeAndReadPtMigration) {
  // 1. JSON state round-trip preserves passthrough_backings, is_passthrough,
  //    and dead tombstones (both files & dirs).
  OssFileSystem::FuseUpgradeState st;
  st.passthrough = true;
  st.open_handles.push_back({0x1001ULL, 11, O_RDONLY, true, false});
  st.open_handles.push_back({0x1002ULL, 11, O_RDONLY, true, true});
  st.open_handles.push_back({0x1003ULL, 12, O_RDWR, false, false});
  st.open_dir_handles.push_back({0x2001ULL, 10, true});
  st.passthrough_backings.push_back({11, 77, "etag-v1", false});

  std::string path = "/tmp/ossfs2_test_h6_state_" +
                     std::to_string(::getpid()) + ".json";
  std::string err;
  ASSERT_TRUE(OssFileSystem::save_upgrade_state_file(path, st, &err)) << err;
  OssFileSystem::FuseUpgradeState loaded;
  ASSERT_TRUE(OssFileSystem::load_upgrade_state_file(path, &loaded, &err))
      << err;
  std::remove(path.c_str());

  ASSERT_EQ(loaded.open_handles.size(), 3u);
  EXPECT_TRUE(loaded.open_handles[0].is_passthrough);
  EXPECT_FALSE(loaded.open_handles[0].dead);
  EXPECT_TRUE(loaded.open_handles[1].is_passthrough);
  EXPECT_TRUE(loaded.open_handles[1].dead);
  EXPECT_FALSE(loaded.open_handles[2].is_passthrough);
  ASSERT_EQ(loaded.open_dir_handles.size(), 1u);
  EXPECT_TRUE(loaded.open_dir_handles[0].dead);
  ASSERT_EQ(loaded.passthrough_backings.size(), 1u);
  EXPECT_EQ(loaded.passthrough_backings[0].nodeid, 11u);
  EXPECT_EQ(loaded.passthrough_backings[0].backing_id, 77);
  EXPECT_EQ(loaded.passthrough_backings[0].version, "etag-v1");
  EXPECT_FALSE(loaded.passthrough_backings[0].invalidated);

  // 2. Write-passthrough freeze rejects handoff while any write-pt handle is
  //    active, and blocks new write-pt attaches once frozen.
  OssFileSystem::FusePassthroughTracker old_tracker;
  int open_calls = 0;
  std::vector<int32_t> closed_ids;
  auto make_open = [&](int32_t bid) {
    return [&open_calls, bid](int32_t *out, int *e) -> bool {
      open_calls++;
      *out = bid;
      *e = 0;
      return true;
    };
  };
  auto close_fn = [&](int32_t bid) { closed_ids.push_back(bid); };

  int32_t wbid = 0;
  bool conflict = false;
  ASSERT_TRUE(old_tracker.try_attach(30, 3001, "w1", make_open(90), close_fn,
                                     &wbid, /*is_write_pt=*/true, &conflict));
  EXPECT_EQ(wbid, 90);
  EXPECT_TRUE(old_tracker.has_active_write_passthrough());
  EXPECT_FALSE(old_tracker.try_begin_write_pt_freeze());

  // Close write-pt handle -> freeze now succeeds and blocks new write-pt.
  old_tracker.on_release(3001, close_fn);
  ASSERT_EQ(closed_ids.size(), 1u);
  EXPECT_EQ(closed_ids[0], 90);
  EXPECT_FALSE(old_tracker.has_active_write_passthrough());
  ASSERT_TRUE(old_tracker.try_begin_write_pt_freeze());

  int32_t blocked_bid = 0;
  EXPECT_FALSE(old_tracker.try_attach(31, 3002, "w2", make_open(91), close_fn,
                                      &blocked_bid, /*is_write_pt=*/true,
                                      &conflict));
  EXPECT_FALSE(conflict);
  EXPECT_EQ(blocked_bid, 0);

  // RO passthrough still works under write-pt freeze and snapshots cleanly.
  int32_t rbid1 = 0, rbid2 = 0;
  ASSERT_TRUE(old_tracker.try_attach(11, 0x1001ULL, "etag-v1", make_open(77),
                                     close_fn, &rbid1, false, &conflict));
  ASSERT_TRUE(old_tracker.try_attach(11, 0x1002ULL, "etag-v1", make_open(78),
                                     close_fn, &rbid2, false, &conflict));
  EXPECT_EQ(rbid1, 77);
  EXPECT_EQ(rbid2, 77);

  std::vector<OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
      snap_backings;
  std::vector<OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
      snap_handles;
  old_tracker.snapshot_for_upgrade(&snap_backings, &snap_handles);
  ASSERT_EQ(snap_backings.size(), 1u);
  EXPECT_EQ(snap_backings[0].backing_id, 77);
  EXPECT_EQ(snap_handles.size(), 2u);

  // 3. New process restores tracker after synthetic FUSE_INIT reset:
  //    - New RO open reuses migrated backing_id=77 with 0 ioctls!
  //    - Releasing all 3 handles invokes close_backing(77) EXACTLY ONCE!
  OssFileSystem::FusePassthroughTracker new_tracker;
  new_tracker.restore_from_upgrade(snap_backings, snap_handles);
  EXPECT_TRUE(new_tracker.has_active_passthrough(11));
  EXPECT_EQ(new_tracker.stats().active_backing_ids, 1u);

  int new_open_calls = 0;
  std::vector<int32_t> new_closed_ids;
  auto new_open = [&](int32_t *out, int *e) -> bool {
    new_open_calls++;
    *out = 555;
    *e = 0;
    return true;
  };
  auto new_close = [&](int32_t bid) { new_closed_ids.push_back(bid); };

  int32_t rbid3 = 0;
  ASSERT_TRUE(new_tracker.try_attach(11, 0x1009ULL, "etag-v1", new_open,
                                     new_close, &rbid3, false, &conflict));
  EXPECT_EQ(rbid3, 77);
  EXPECT_EQ(new_open_calls, 0);

  new_tracker.on_release(0x1001ULL, new_close);
  new_tracker.on_release(0x1002ULL, new_close);
  EXPECT_TRUE(new_closed_ids.empty());
  new_tracker.on_release(0x1009ULL, new_close);
  ASSERT_EQ(new_closed_ids.size(), 1u);
  EXPECT_EQ(new_closed_ids[0], 77);
  EXPECT_FALSE(new_tracker.has_active_passthrough(11));
}

TEST(OptionModes, Batch3_H7_PassthroughConflictDrainAndReuseOnCacheMiss) {
  OssFileSystem::FusePassthroughTracker tracker;
  std::vector<int32_t> closed_ids;
  auto open_fn = [](int32_t bid) {
    return [bid](int32_t *out, int *e) -> bool {
      *out = bid;
      *e = 0;
      return true;
    };
  };
  auto close_fn = [&](int32_t bid) { closed_ids.push_back(bid); };

  // Attach RO passthrough on ino=50.
  int32_t bid1 = 0;
  bool conflict = false;
  ASSERT_TRUE(tracker.try_attach(50, 5001, "v1", open_fn(201), close_fn, &bid1,
                                 /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid1, 201);
  EXPECT_FALSE(conflict);

  // Concurrent writable / non-passthrough open MUST detect conflict WITHOUT
  // mutating non_passthrough_opens or invalidating active RO readers.
  EXPECT_FALSE(tracker.try_register_non_passthrough(50, 5002));
  int32_t wbid = 0;
  EXPECT_FALSE(tracker.try_attach(50, 5002, "w1", open_fn(202), close_fn, &wbid,
                                  /*is_write_pt=*/true, &conflict));
  EXPECT_TRUE(conflict);
  EXPECT_EQ(wbid, 0);

  // Even if local disk cache evicted the backing file (try_open_passthrough
  // missed), a concurrent RO open reuses active backing_id=201 cleanly!
  int32_t reused_bid = 0;
  ASSERT_TRUE(tracker.try_reuse_active_ro(50, 5003, "", &reused_bid));
  EXPECT_EQ(reused_bid, 201);

  // Wait with 5ms timeout while RO handles stay open -> returns false (EBUSY).
  EXPECT_FALSE(tracker.wait_for_passthrough_drain(50, 5));

  // Async FUSE_RELEASE on another thread drains RO handles -> waiter wakes
  // immediately and writable non-passthrough open succeeds!
  std::thread releaser([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    tracker.on_release(5001, close_fn);
    tracker.on_release(5003, close_fn);
  });
  EXPECT_TRUE(tracker.wait_for_passthrough_drain(50, 500));
  releaser.join();

  ASSERT_EQ(closed_ids.size(), 1u);
  EXPECT_EQ(closed_ids[0], 201);
  ASSERT_TRUE(tracker.try_register_non_passthrough(50, 5002));
  tracker.on_release(5002, close_fn);
}

TEST(OptionModes, Batch3_H12_H13_PassthroughVersionAndUpgradeCapsRoundTrip) {
  // H12: Version-strict try_reuse_active_ro & idle-pool race eviction.
  OssFileSystem::FusePassthroughTracker tracker;
  std::vector<int32_t> closed_ids;
  auto open_fn = [](int32_t bid) {
    return [bid](int32_t *out, int *e) -> bool {
      *out = bid;
      *e = 0;
      return true;
    };
  };
  auto close_fn = [&](int32_t bid) { closed_ids.push_back(bid); };

  tracker.set_idle_pool_capacity(4, close_fn);
  int32_t bid1 = 0;
  bool conflict = false;
  ASSERT_TRUE(tracker.try_attach(70, 7001, "v1", open_fn(301), close_fn, &bid1,
                                 /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid1, 301);

  // Mismatched version "v2" must NOT reuse active "v1" backing_id.
  int32_t reused = 0;
  EXPECT_FALSE(tracker.try_reuse_active_ro(70, 7002, "v2", &reused));
  EXPECT_EQ(reused, 0);
  // Exact version "v1" reuses cleanly.
  EXPECT_TRUE(tracker.try_reuse_active_ro(70, 7002, "v1", &reused));
  EXPECT_EQ(reused, 301);

  // Release both -> backing 301 moves to idle pool; invalidate_inode evicts it.
  tracker.on_release(7001, close_fn);
  tracker.on_release(7002, close_fn);
  EXPECT_TRUE(closed_ids.empty());
  tracker.invalidate_inode(70, close_fn);
  ASSERT_EQ(closed_ids.size(), 1u);
  EXPECT_EQ(closed_ids[0], 301);

  // H13: FuseUpgradeState preserves all negotiated FUSE capability flags.
  OssFileSystem::FuseUpgradeState st;
  st.proto_major = 7;
  st.proto_minor = 43;
  st.atomic_o_trunc = false;
  st.expire_only = true;
  st.no_open = true;
  st.no_opendir = true;
  st.handle_killpriv = true;
  st.allow_idmap = true;
  st.dont_mask = true;
  st.io_uring = true;
  st.io_uring_bufpool = true;

  std::string path =
      "/tmp/ossfs2_b3_h13_state_" + std::to_string(::getpid()) + ".json";
  std::string err;
  ASSERT_TRUE(OssFileSystem::save_upgrade_state_file(path, st, &err)) << err;
  OssFileSystem::FuseUpgradeState loaded;
  ASSERT_TRUE(OssFileSystem::load_upgrade_state_file(path, &loaded, &err))
      << err;
  ::unlink(path.c_str());

  EXPECT_FALSE(loaded.atomic_o_trunc);
  EXPECT_TRUE(loaded.expire_only);
  EXPECT_TRUE(loaded.no_open);
  EXPECT_TRUE(loaded.no_opendir);
  EXPECT_TRUE(loaded.handle_killpriv);
  EXPECT_TRUE(loaded.allow_idmap);
  EXPECT_TRUE(loaded.dont_mask);
  EXPECT_TRUE(loaded.io_uring);
  EXPECT_TRUE(loaded.io_uring_bufpool);
}

TEST(OptionModes, Batch4_M1_M3_M4_M12_BdiGuardUringCancelTrackerAndLogLevel) {
  // M1: resolve_mount_dev_major_minor rejects non-FUSE / non-zero major mounts
  // so root daemon can never tune host block device BDI under /sys/class/bdi.
  std::string mi =
      "/tmp/ossfs2_b4_m1_mountinfo_" + std::to_string(::getpid());
  {
    std::ofstream ofs(mi);
    ofs << "10 1 8:0 / /mnt/host_ext4 rw - ext4 /dev/sda rw\n";
    ofs << "11 1 8:1 / /mnt/fake_fuse_maj rw - fuse.ossfs2 src rw\n";
    ofs << "12 1 0:88 / /mnt/real_fuse rw - fuse.ossfs2 src rw\n";
  }
  unsigned int maj = 99, min = 99;
  EXPECT_FALSE(OssFileSystem::resolve_mount_dev_major_minor(
      "/mnt/host_ext4", &maj, &min, mi, /*allow_stat_fallback=*/false));
  EXPECT_FALSE(OssFileSystem::resolve_mount_dev_major_minor(
      "/mnt/fake_fuse_maj", &maj, &min, mi, /*allow_stat_fallback=*/false));
  ASSERT_TRUE(OssFileSystem::resolve_mount_dev_major_minor(
      "/mnt/real_fuse", &maj, &min, mi, /*allow_stat_fallback=*/false));
  EXPECT_EQ(maj, 0u);
  EXPECT_EQ(min, 88u);
  ::unlink(mi.c_str());

  // M3: FuseUringAsyncPool fast-cancels queued cancellable tasks on stop and
  // honors stop_and_drain(timeout_ms) without hanging.
  {
    OssFileSystem::FuseUringAsyncPool pool;
    pool.start(1);
    std::mutex mu;
    std::condition_variable cv;
    bool started = false;
    bool release_blocker = false;
    std::atomic<int> cancelled{0};
    std::atomic<int> ran_slow{0};

    ASSERT_TRUE(pool.try_submit([&]() {
      std::unique_lock<std::mutex> lk(mu);
      started = true;
      cv.notify_all();
      cv.wait(lk, [&]() { return release_blocker; });
    }));
    {
      std::unique_lock<std::mutex> lk(mu);
      cv.wait(lk, [&]() { return started; });
    }
    for (int i = 0; i < 4; ++i) {
      ASSERT_TRUE(pool.try_submit(
          [&]() { ran_slow.fetch_add(1, std::memory_order_relaxed); },
          [&]() { cancelled.fetch_add(1, std::memory_order_relaxed); }));
    }
    // Bounded drain times out while blocker holds the single worker.
    EXPECT_FALSE(pool.stop_and_drain(/*timeout_ms=*/80));
    {
      std::lock_guard<std::mutex> lk(mu);
      release_blocker = true;
    }
    cv.notify_all();
    EXPECT_TRUE(pool.stop_and_drain(/*timeout_ms=*/5000));
    EXPECT_EQ(ran_slow.load(), 0);
    EXPECT_EQ(cancelled.load(), 4);
    EXPECT_EQ(pool.stats().cancelled_on_stop, 4u);
  }

  // M4: FusePassthroughTracker O(1) active_backing_ids_ counter invariants.
  {
    OssFileSystem::FusePassthroughTracker tracker;
    auto close_fn = [](int32_t) {};
    auto open_fn = [](int32_t bid) {
      return [bid](int32_t *out, int *e) {
        *out = bid;
        *e = 0;
        return true;
      };
    };
    tracker.set_idle_pool_capacity(4, close_fn);
    int32_t bid = 0;
    ASSERT_TRUE(tracker.try_attach(1, 101, "v1", open_fn(11), close_fn, &bid));
    ASSERT_TRUE(tracker.try_attach(2, 102, "v1", open_fn(12), close_fn, &bid));
    EXPECT_EQ(tracker.stats().active_backing_ids, 2u);
    tracker.on_release(101, close_fn);
    EXPECT_EQ(tracker.stats().active_backing_ids, 1u);
    EXPECT_EQ(tracker.stats().pooled_backing_ids, 1u);
    ASSERT_TRUE(tracker.try_attach(1, 103, "v1", open_fn(99), close_fn, &bid));
    EXPECT_EQ(bid, 11);
    EXPECT_EQ(tracker.stats().active_backing_ids, 2u);
    tracker.on_release(102, close_fn);
    tracker.on_release(103, close_fn);
    EXPECT_EQ(tracker.stats().active_backing_ids, 0u);
  }

  // M12: --log_level validator rejects invalid values and accepts warn/error,
  // and --metrics_filter defaults to "oss,internal".
  EXPECT_EQ(FLAGS_metrics_filter, "oss,internal");
  std::string orig_lvl = FLAGS_log_level;
  EXPECT_FALSE(gflags::SetCommandLineOption("log_level", "warn").empty());
  EXPECT_FALSE(gflags::SetCommandLineOption("log_level", "error").empty());
  EXPECT_TRUE(gflags::SetCommandLineOption("log_level", "bogus_level").empty());
  EXPECT_FALSE(gflags::SetCommandLineOption("log_level", orig_lvl.c_str()).empty());
}

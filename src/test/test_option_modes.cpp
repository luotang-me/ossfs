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
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "fuse_passthrough.h"
#include "fuse_uring_pool.h"
#include "options.h"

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

  gflags::SetCommandLineOption("fuse_io_uring", orig_uring.c_str());
  gflags::SetCommandLineOption("fuse_io_uring_q_depth",
                               std::to_string(orig_qd).c_str());
  gflags::SetCommandLineOption("fuse_io_uring_async_workers",
                               std::to_string(orig_async_workers).c_str());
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

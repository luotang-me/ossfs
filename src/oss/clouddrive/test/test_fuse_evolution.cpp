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
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "admin/uds_server.h"
#include "common/erofs_export.h"
#include "common/fuse.h"
#include "common/fuse_bdi.h"
#include "common/fuse_bpf_filter.h"
#include "common/fuse_iomap.h"
#include "common/fuse_sys_probe.h"
#include "common/io_priority.h"
#include "common/mount_manager.h"
#include "fs/fs.h"
#include "fuse_adapter_ll.h"
#include "fuse_upgrade.h"
#include "options.h"
#include "oss/clouddrive/cd_store.h"

namespace OssFileSystem {
namespace {

namespace fs = std::filesystem;

std::string make_temp_dir(const char *tag) {
  std::string tmpl = std::string("/tmp/ossfs2_fuse_evo_") + tag + "_XXXXXX";
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  char *res = ::mkdtemp(buf.data());
  if (!res) return {};
  return std::string(res);
}

// Minimal mock CloudDrive API for unit-testing OssFs FUSE evolution hooks.
class FuseEvoMockApi : public clouddrive::ICloudDriveApi {
 public:
  clouddrive::Provider provider() const override {
    return clouddrive::Provider::kGoogleDrive;
  }
  int get_root(clouddrive::DriveItem *out) override {
    out->id = "root";
    out->name = "";
    out->is_dir = true;
    return 0;
  }
  int get_item(const std::string &id, clouddrive::DriveItem *out) override {
    lookup_calls.fetch_add(1, std::memory_order_relaxed);
    if (id == "root") return get_root(out);
    if (id == file_item_.id) {
      *out = file_item_;
      return 0;
    }
    return -ENOENT;
  }
  int find_children(const std::string &parent_id, std::string_view name,
                    std::vector<clouddrive::DriveItem> *out) override {
    lookup_calls.fetch_add(1, std::memory_order_relaxed);
    out->clear();
    if (parent_id == "root" && name == file_item_.name) {
      out->push_back(file_item_);
    }
    return 0;
  }
  int list_children(const std::string &parent_id,
                    std::vector<clouddrive::DriveItem> *out,
                    std::string *page_token, int /*page_size*/ = 0) override {
    out->clear();
    if (page_token) page_token->clear();
    if (parent_id == "root") {
      out->push_back(file_item_);
    }
    return 0;
  }
  ssize_t download(const clouddrive::DriveItem &, uint64_t offset,
                   uint64_t size, clouddrive::ResponseSink *sink) override {
    if (offset >= file_data_.size()) return 0;
    size_t n = std::min<size_t>(size, file_data_.size() - offset);
    ssize_t w = sink->write(file_data_.data() + offset, n);
    return w;
  }
  int create_folder(const std::string &, std::string_view,
                    clouddrive::DriveItem *) override {
    return -ENOSYS;
  }
  int upload_new(const std::string &, std::string_view,
                 clouddrive::UploadSource *, clouddrive::DriveItem *,
                 clouddrive::UploadSessionState * = nullptr) override {
    return -ENOSYS;
  }
  int upload_replace(const clouddrive::DriveItem &, clouddrive::UploadSource *,
                     clouddrive::DriveItem *,
                     clouddrive::UploadSessionState * = nullptr,
                     const std::string * = nullptr) override {
    return -ENOSYS;
  }
  int move(const clouddrive::DriveItem &, const std::string &, std::string_view,
           clouddrive::DriveItem *) override {
    return -ENOSYS;
  }
  int remove(const clouddrive::DriveItem &) override { return -ENOSYS; }

  clouddrive::DriveItem file_item_;
  std::string file_data_;
  std::atomic<int> lookup_calls{0};
};

// P0-1: BDI auto-tuning defaults, mountinfo parsing, sysfs application, and
// cancellable post-init scheduler.
TEST(FuseEvolutionTest, P0_1_BdiAutoTuningDefaultsAndSysfs) {
  // 1) Auto default resolution.
  FuseBdiTuningConfig cfg;
  resolve_fuse_bdi_defaults(&cfg, 64U * 1024U * 1024U, /*writeback=*/false);
  EXPECT_EQ(cfg.read_ahead_kb, 4096);
  EXPECT_EQ(cfg.max_ratio, -1);

  FuseBdiTuningConfig cfg_wb;
  resolve_fuse_bdi_defaults(&cfg_wb, 2U * 1024U * 1024U, /*writeback=*/true);
  EXPECT_EQ(cfg_wb.read_ahead_kb, 2048);
  EXPECT_EQ(cfg_wb.max_ratio, 25);

  FuseBdiTuningConfig cfg_off;
  cfg_off.read_ahead_kb = 0;
  cfg_off.max_ratio = 10;
  resolve_fuse_bdi_defaults(&cfg_off, 64U * 1024U * 1024U, true);
  EXPECT_EQ(cfg_off.read_ahead_kb, 0);
  EXPECT_EQ(cfg_off.max_ratio, 10);

  // 2) mountinfo parser (escaped spaces + last overmounted entry wins) & sysfs
  // write/readback.
  std::string tmp = make_temp_dir("bdi");
  ASSERT_FALSE(tmp.empty());
  std::string mountinfo = tmp + "/mountinfo";
  {
    std::ofstream ofs(mountinfo);
    ofs << "100 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    ofs << "101 100 0:50 / /mnt/my\\040drive rw - fuse.ossfs2 src rw\n";
    ofs << "102 101 0:77 / /mnt/my\\040drive rw - fuse.ossfs2 src2 rw\n";
  }
  unsigned int maj = 999, min = 999;
  ASSERT_TRUE(resolve_mount_dev_major_minor("/mnt/my drive/", &maj, &min,
                                            mountinfo, false));
  EXPECT_EQ(maj, 0u);
  EXPECT_EQ(min, 77u);

  std::string bdi_root = tmp + "/sys_bdi";
  std::string dev_dir = bdi_root + "/0:77";
  fs::create_directories(dev_dir);
  {
    std::ofstream(dev_dir + "/read_ahead_kb") << "128\n";
    std::ofstream(dev_dir + "/max_ratio") << "1\n";
    std::ofstream(dev_dir + "/strict_limit") << "1\n";
  }

  FuseBdiTuningConfig apply_cfg;
  apply_cfg.read_ahead_kb = 4096;
  apply_cfg.max_ratio = 25;
  apply_cfg.strict_limit = 0;
  FuseBdiTuningResult r = apply_fuse_bdi_tuning(
      "/mnt/my drive", apply_cfg, bdi_root, false, 0, 0, mountinfo);
  EXPECT_TRUE(r.resolved_dev);
  EXPECT_EQ(r.dev_major, 0u);
  EXPECT_EQ(r.dev_minor, 77u);
  EXPECT_TRUE(r.read_ahead_written);
  EXPECT_EQ(r.read_ahead_kb_applied, 4096);
  EXPECT_TRUE(r.max_ratio_written);
  EXPECT_EQ(r.max_ratio_applied, 25);
  EXPECT_TRUE(r.strict_limit_written);
  EXPECT_EQ(r.strict_limit_applied, 0);

  // 3) Background scheduler cancellation safety (no leak / no hang).
  schedule_post_init_fuse_bdi_tuning("/nonexistent_bdi_test_mount", apply_cfg,
                                     4U * 1024U * 1024U, false, 5000);
  cancel_post_init_fuse_bdi_tuning();

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P0-2 & P0-3 & P0-5: FUSE_INIT capability negotiation matrix
// (ATOMIC_O_TRUNC, EXPIRE_ONLY, ALLOW_IDMAP, DONT_MASK, writeback exclusion).
TEST(FuseEvolutionTest, P0_2_3_5_FuseInitCapabilityNegotiation) {
  auto *ops = get_fuse_ll_oper();
  ASSERT_NE(ops, nullptr);
  ASSERT_NE(ops->init, nullptr);
  ASSERT_NE(ops->destroy, nullptr);

  FuseLLOptions opts;
  opts.mountpoint.clear();
  opts.atomic_o_trunc = true;
  opts.writeback_cache = false;
  opts.allow_idmap = true;
  opts.dont_mask = true;
  opts.skip_access = true;
  opts.io_uring = FuseIoUringMode::kOff;
  opts.passthrough = false;
  set_fuse_ll_options(opts);

  // libfuse 3.19's fuse_set_feature_flag() accesses private session fields
  // trailing struct fuse_conn_info via container_of(conn, fuse_session, conn).
  // Provide trailing zeroed storage when invoking init() directly in unit tests.
  struct PaddedConnInfo {
    struct fuse_conn_info conn {};
    uint8_t session_tail[4096] = {};
  };
  PaddedConnInfo padded;
  padded.conn.proto_major = 7;
  padded.conn.proto_minor = 42;
#ifdef FUSE_CAP_PASSTHROUGH
  padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
  padded.conn.capable = 0xFFFFFFFFU;
#endif
  ops->init(nullptr, &padded.conn);
  FuseNegotiatedCaps caps = get_fuse_negotiated_caps();
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
  EXPECT_TRUE(caps.atomic_o_trunc);
#endif
#ifdef FUSE_CAP_EXPIRE_ONLY
  EXPECT_TRUE(caps.expire_only);
#endif
#ifdef FUSE_CAP_ALLOW_IDMAP
  EXPECT_TRUE(caps.allow_idmap);
#endif
#ifdef FUSE_CAP_DONT_MASK
  EXPECT_TRUE(caps.dont_mask);
#endif
  EXPECT_TRUE(caps.skip_access);
  ops->destroy(nullptr);

  // Under writeback_cache=true, FUSE_CAP_ATOMIC_O_TRUNC must be cleared;
  // without default_permissions (allow_idmap=false), FUSE_CAP_ALLOW_IDMAP must
  // also be cleared (Linux kernel rejects FUSE_ALLOW_IDMAP without it).
  opts.writeback_cache = true;
  opts.allow_idmap = false;
  opts.dont_mask = false;
  set_fuse_ll_options(opts);
  padded = PaddedConnInfo{};
  padded.conn.proto_major = 7;
  padded.conn.proto_minor = 42;
#ifdef FUSE_CAP_PASSTHROUGH
  padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
  padded.conn.capable = 0xFFFFFFFFU;
#endif
  ops->init(nullptr, &padded.conn);
  caps = get_fuse_negotiated_caps();
  EXPECT_TRUE(caps.writeback_cache);
  EXPECT_FALSE(caps.atomic_o_trunc);
  EXPECT_FALSE(caps.allow_idmap);
  EXPECT_FALSE(caps.dont_mask);
  ops->destroy(nullptr);
}

// P0-3 & P0-4: OssFs getattr_statx (AT_STATX_DONT_SYNC 0-RPC + CloudDrive
// cached btime) and notify primitives without live session.
TEST(FuseEvolutionTest, P0_3_4_StatxDontSyncBtimeAndNotifyHelpers) {
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
  EXPECT_NE(get_fuse_ll_oper()->statx, nullptr);
#endif

  std::string tmp = make_temp_dir("statx");
  ASSERT_FALSE(tmp.empty());

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = false;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  cfg.dir_cache_ttl_sec = 30;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  auto api_uptr = std::make_unique<FuseEvoMockApi>();
  auto *api = api_uptr.get();
  api->file_data_ = "hello-statx-btime";
  api->file_item_.id = "file-1";
  api->file_item_.parent_id = "root";
  api->file_item_.name = "sample.bin";
  api->file_item_.is_dir = false;
  api->file_item_.size = api->file_data_.size();
  api->file_item_.mtime = {1700009999, 123000000};
  api->file_item_.btime = {1700001234, 456000000};
  api->file_item_.version = "v1";

  ObjStoreOptions store_opts;
  store_opts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_uptr), store_opts);

  auto *executor = new photon::Executor(photon::INIT_EVENT_DEFAULT,
                                        photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.attr_timeout = 1;
  fs_opts.temp_dir = tmp + "/staging";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // Lookup file to populate inode + CloudDrive id_cache (with btime).
    uint64_t nodeid = 0;
    struct stat st {};
    ASSERT_EQ(ossfs.lookup(1, "sample.bin", &nodeid, &st), 0);
    EXPECT_GT(nodeid, 1u);
    EXPECT_EQ(st.st_size, static_cast<off_t>(api->file_data_.size()));

    // Normal statx populates btime from cached CloudDrive DriveItem.
    struct stat stx_stat {};
    struct timespec btime {};
    bool has_btime = false;
    ASSERT_EQ(ossfs.getattr_statx(nodeid, &stx_stat, /*dont_sync=*/false,
                                  &btime, &has_btime),
              0);
    EXPECT_TRUE(has_btime);
    EXPECT_EQ(btime.tv_sec, 1700001234);
    EXPECT_EQ(btime.tv_nsec, 456000000);
    EXPECT_EQ(stx_stat.st_size, static_cast<off_t>(api->file_data_.size()));

    // Expire inode attr_timeout and verify dont_sync=true returns cached attrs
    // with ZERO remote lookup calls.
    int calls_before = api->lookup_calls.load();
    ossfs.invalidate_cloud_drive_paths({"/sample.bin"});
    struct stat ds_stat {};
    struct timespec ds_btime {};
    bool ds_has_btime = false;
    ASSERT_EQ(ossfs.getattr_statx(nodeid, &ds_stat, /*dont_sync=*/true,
                                  &ds_btime, &ds_has_btime),
              0);
    EXPECT_EQ(api->lookup_calls.load(), calls_before);
    EXPECT_EQ(ds_stat.st_size, static_cast<off_t>(api->file_data_.size()));
    EXPECT_TRUE(ds_has_btime);
    EXPECT_EQ(ds_btime.tv_sec, 1700001234);

    // Notify helpers behave cleanly without a mounted fuse_session.
    EXPECT_EQ(ossfs.notify_kernel_increment_epoch(), -ENOTCONN);
    EXPECT_EQ(ossfs.notify_kernel_delete(1, nodeid, "sample.bin"), -ENOTCONN);
    EXPECT_EQ(ossfs.prune_kernel_inodes(64), -ENOTCONN);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P0-5: disable_fuse_ll_access clears the FUSE_ACCESS callback.
TEST(FuseEvolutionTest, P0_5_DisableFuseAccessHook) {
  auto *ops = get_fuse_ll_oper();
  ASSERT_NE(ops, nullptr);
  auto saved_access = ops->access;
  ASSERT_NE(saved_access, nullptr);
  disable_fuse_ll_access();
  EXPECT_EQ(ops->access, nullptr);
  // Restore so subsequent tests in the same binary see default state.
  ops->access = saved_access;
}

// P1-1: Bounded RO FUSE_PASSTHROUGH backing_id LRU reuse pool.
TEST(FuseEvolutionTest, P1_1_PassthroughBackingIdLruReusePool) {
  FusePassthroughTracker tracker;
  tracker.set_idle_pool_capacity(2);

  int next_bid = 100;
  int open_calls = 0;
  std::vector<int32_t> closed_bids;
  auto open_fn = [&](int32_t *bid_out, int *err_out) {
    open_calls++;
    *bid_out = ++next_bid;
    *err_out = 0;
    return true;
  };
  auto close_fn = [&](int32_t bid) { closed_bids.push_back(bid); };

  // Open + release ino=10 -> retained in idle LRU pool (0 closes).
  int32_t bid1 = 0;
  bool conflict = false;
  ASSERT_TRUE(tracker.try_attach(10, 1001, "v1", open_fn, close_fn, &bid1,
                                 false, &conflict));
  EXPECT_EQ(open_calls, 1);
  tracker.on_release(1001, close_fn);
  EXPECT_TRUE(closed_bids.empty());
  EXPECT_EQ(tracker.stats().pooled_backing_ids, 1u);

  // Re-open ino=10 with same version -> served directly from LRU pool (0 open
  // ioctls!).
  int32_t bid1_reused = 0;
  ASSERT_TRUE(tracker.try_attach(10, 1002, "v1", open_fn, close_fn,
                                 &bid1_reused, false, &conflict));
  EXPECT_EQ(bid1_reused, bid1);
  EXPECT_EQ(open_calls, 1);
  EXPECT_EQ(tracker.stats().pool_reuses, 1u);
  tracker.on_release(1002, close_fn);

  // Fill pool beyond capacity=2 -> LRU (ino=10) gets evicted and closed.
  int32_t bid2 = 0, bid3 = 0;
  ASSERT_TRUE(tracker.try_attach(20, 2001, "v1", open_fn, close_fn, &bid2,
                                 false, &conflict));
  tracker.on_release(2001, close_fn);
  ASSERT_TRUE(tracker.try_attach(30, 3001, "v1", open_fn, close_fn, &bid3,
                                 false, &conflict));
  tracker.on_release(3001, close_fn);
  EXPECT_EQ(tracker.stats().pooled_backing_ids, 2u);
  ASSERT_EQ(closed_bids.size(), 1u);
  EXPECT_EQ(closed_bids[0], bid1);

  // Version mismatch on ino=20 evicts stale pooled bid2 and opens fresh bid.
  int32_t bid2_new = 0;
  ASSERT_TRUE(tracker.try_attach(20, 2002, "v2", open_fn, close_fn, &bid2_new,
                                 false, &conflict));
  EXPECT_NE(bid2_new, bid2);
  ASSERT_EQ(closed_bids.size(), 2u);
  EXPECT_EQ(closed_bids[1], bid2);
  tracker.on_release(2002, close_fn);

  // Writable attach on ino=30 evicts idle RO bid3, and releasing write-pt
  // closes immediately (never pooled).
  int32_t bid3_w = 0;
  ASSERT_TRUE(tracker.try_attach(30, 3002, "w1", open_fn, close_fn, &bid3_w,
                                 /*is_write_pt=*/true, &conflict));
  ASSERT_EQ(closed_bids.size(), 3u);
  EXPECT_EQ(closed_bids[2], bid3);
  tracker.on_release(3002, close_fn);
  ASSERT_EQ(closed_bids.size(), 4u);
  EXPECT_EQ(closed_bids[3], bid3_w);

  // Drain remaining pooled entry (ino=20 -> bid2_new).
  tracker.drain_idle_pool(close_fn);
  EXPECT_EQ(tracker.stats().pooled_backing_ids, 0u);
  ASSERT_EQ(closed_bids.size(), 5u);
  EXPECT_EQ(closed_bids[4], bid2_new);
}

// P1-2, P1-3, P1-4: Write-passthrough seeding for 100%-cached cloud files
// opened O_RDWR, notify_kernel_store guards, O_TMPFILE lifecycle, and lseek.
TEST(FuseEvolutionTest, P1_2_3_4_CachedRwPassthroughTmpfileAndLseek) {
  auto *ops = get_fuse_ll_oper();
  ASSERT_NE(ops->lseek, nullptr);
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 18)
  ASSERT_NE(ops->tmpfile, nullptr);
#endif

  std::string tmp = make_temp_dir("p1_rwpt");
  ASSERT_FALSE(tmp.empty());

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rcache";
  cfg.read_cache_max_bytes = 32ULL * 1024 * 1024;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  cfg.dir_cache_ttl_sec = 30;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  auto api_uptr = std::make_unique<FuseEvoMockApi>();
  auto *api = api_uptr.get();
  api->file_data_.assign(128 * 1024, 'A');
  for (size_t i = 0; i < api->file_data_.size(); ++i) {
    api->file_data_[i] = static_cast<char>('A' + (i % 26));
  }
  api->file_item_.id = "file-rwpt";
  api->file_item_.parent_id = "root";
  api->file_item_.name = "cached.dat";
  api->file_item_.is_dir = false;
  api->file_item_.size = api->file_data_.size();
  api->file_item_.mtime = {1700000000, 0};  // old mtime (>1s ago)
  api->file_item_.btime = {1699990000, 0};
  api->file_item_.version = "v_cached";

  // Pre-seed SparseReadCache with 100% of cached.dat.
  ASSERT_NE(shared->read_cache, nullptr);
  std::string rkey = clouddrive::SparseReadCache::make_key(
      clouddrive::Provider::kGoogleDrive, api->file_item_.id,
      api->file_item_.version);
  ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                rkey, api->file_item_.id, api->file_data_.size(), 0,
                api->file_data_.data(), api->file_data_.size()),
            0);

  ObjStoreOptions store_opts;
  store_opts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_uptr), store_opts);
  auto *executor = new photon::Executor(photon::INIT_EVENT_DEFAULT,
                                        photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.attr_timeout = 30;
  fs_opts.temp_dir = tmp + "/staging";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // 1) P1-2: Open existing 100%-cached cloud file O_RDWR (no O_TRUNC),
    // verify try_open_write_passthrough_backing_fd() clones full content into
    // staging_fd and returns a live R/W backing fd!
    uint64_t nodeid = 0;
    struct stat st {};
    ASSERT_EQ(ossfs.lookup(1, "cached.dat", &nodeid, &st), 0);

    void *fh = nullptr;
    bool keep_cache = false;
    ASSERT_EQ(ossfs.open(nodeid, O_RDWR, &fh, &keep_cache), 0);
    int bfd = -1;
    std::string pt_ver;
    ASSERT_EQ(ossfs.try_open_write_passthrough_backing_fd(nodeid, fh, O_RDWR,
                                                          &bfd, &pt_ver),
              0);
    ASSERT_GE(bfd, 0);
    EXPECT_FALSE(pt_ver.empty());

    std::string readback(api->file_data_.size(), '\0');
    ASSERT_EQ(::pread(bfd, readback.data(), readback.size(), 0),
              static_cast<ssize_t>(api->file_data_.size()));
    EXPECT_EQ(readback, api->file_data_);

    // Untouched O_RDWR handle has clean mtime & skips upload on release (mock
    // upload_replace returns -ENOSYS, so release() == 0 proves 0 upload!).
    ::close(bfd);
    ASSERT_EQ(ossfs.release(nodeid, fh), 0);

    // 2) P1-4: lseek SEEK_DATA / SEEK_HOLE on regular cloud file.
    EXPECT_EQ(ossfs.lseek(nodeid, nullptr, 0, SEEK_DATA), 0);
    EXPECT_EQ(ossfs.lseek(nodeid, nullptr, 4096, SEEK_DATA), 4096);
    EXPECT_EQ(ossfs.lseek(nodeid, nullptr, 0, SEEK_HOLE),
              static_cast<off_t>(api->file_data_.size()));
    EXPECT_EQ(ossfs.lseek(nodeid, nullptr,
                          static_cast<off_t>(api->file_data_.size()), SEEK_DATA),
              -ENXIO);
    EXPECT_EQ(ossfs.lseek(nodeid, nullptr, 0, SEEK_SET), -EINVAL);

    // 3) P1-4: O_TMPFILE creates unlinked (st_nlink == 0) staging file,
    // supports sparse write + SEEK_HOLE/SEEK_DATA, and discards cleanly on
    // release without attempting any remote upload.
    uint64_t tmp_ino = 0;
    struct stat tmp_st {};
    void *tmp_fh = nullptr;
    ASSERT_EQ(ossfs.tmpfile(1, O_RDWR | O_TMPFILE, 0600, 0, 0, 0022, &tmp_ino,
                            &tmp_st, &tmp_fh),
              0);
    EXPECT_GT(tmp_ino, 1u);
    EXPECT_EQ(tmp_st.st_nlink, 0u);
    ASSERT_NE(tmp_fh, nullptr);

    const char head[] = "HEAD";
    const char tail[] = "TAIL";
    ASSERT_EQ(ossfs.write(tmp_ino, tmp_fh, head, 4, 0), 4);
    ASSERT_EQ(ossfs.write(tmp_ino, tmp_fh, tail, 4, 256 * 1024), 4);

    off_t hole_off = ossfs.lseek(tmp_ino, tmp_fh, 0, SEEK_HOLE);
    EXPECT_GT(hole_off, 0);
    EXPECT_LT(hole_off, 256 * 1024);
    off_t next_data = ossfs.lseek(tmp_ino, tmp_fh, hole_off, SEEK_DATA);
    EXPECT_GE(next_data, hole_off);
    EXPECT_LE(next_data, 256 * 1024);

    // Linux FUSE invokes flush() on close(2) before release(); verify fsync()
    // and flush() on an unlinked O_TMPFILE stay local-only and never upload.
    ASSERT_EQ(ossfs.fsync(tmp_ino, tmp_fh, /*datasync=*/true), 0);
    ASSERT_EQ(ossfs.flush(tmp_ino, tmp_fh), 0);
    ASSERT_EQ(ossfs.release(tmp_ino, tmp_fh), 0);
    ASSERT_EQ(ossfs.forget(tmp_ino, 1), 0);

    // 4) P1-3: notify_kernel_store validation without live FUSE session.
    const char sample[] = "page";
    EXPECT_EQ(ossfs.notify_kernel_store(nodeid, 0, sample, sizeof(sample)),
              -ENOTCONN);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P1-5: 4 MiB max_write negotiation + CloudDrive streaming_upload_min_size.
TEST(FuseEvolutionTest, P1_5_MaxWrite4MiBAndStreamingUploadMinSize) {
  // Verify 4 MiB max_write (1024 pages) negotiates cleanly.
  auto *ops = get_fuse_ll_oper();
  FuseLLOptions opts;
  opts.mountpoint.clear();
  opts.max_write = 4U * 1024U * 1024U;
  opts.io_uring = FuseIoUringMode::kOff;
  opts.passthrough = false;
  opts.ignore_open_flags = true;
  opts.notify_store = true;
  set_fuse_ll_options(opts);

  struct PaddedConnInfo {
    struct fuse_conn_info conn {};
    uint8_t session_tail[4096] = {};
  };
  PaddedConnInfo padded;
  padded.conn.proto_major = 7;
  padded.conn.proto_minor = 42;
#ifdef FUSE_CAP_PASSTHROUGH
  padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
  padded.conn.capable = 0xFFFFFFFFU;
#endif
  ops->init(nullptr, &padded.conn);
  FuseNegotiatedCaps caps = get_fuse_negotiated_caps();
  EXPECT_EQ(caps.max_write, 4U * 1024U * 1024U);
  EXPECT_TRUE(caps.ignore_open_flags);
  EXPECT_TRUE(caps.notify_store);
  ops->destroy(nullptr);

  // Verify CloudDriveConfig JSON parse/serialize & threshold check for
  // streaming_upload_min_size.
  std::string tmp = make_temp_dir("p1_stream_min");
  ASSERT_FALSE(tmp.empty());
  std::string cfg_path = tmp + "/cfg.json";
  {
    std::ofstream ofs(cfg_path);
    ofs << R"({
      "provider": "gdrive",
      "client_id": "cid",
      "client_secret": "csec",
      "refresh_token": "rt",
      "access_token": "tok",
      "streaming_upload": true,
      "streaming_upload_min_size": 8388608
    })";
  }
  clouddrive::CloudDriveConfig parsed;
  std::string err;
  ASSERT_EQ(clouddrive::load_cloud_drive_config(cfg_path, &parsed, &err), 0)
      << err;
  EXPECT_TRUE(parsed.streaming_upload);
  EXPECT_EQ(parsed.streaming_upload_min_size, 8388608ULL);
  std::string serialized = parsed.to_json();
  EXPECT_NE(serialized.find("\"streaming_upload_min_size\": 8388608"),
            std::string::npos);

  class StreamingApi : public FuseEvoMockApi {
   public:
    bool supports_streaming_upload(uint64_t /*known_total*/) const override {
      return true;
    }
  };
  ASSERT_EQ(parsed.finalize(&err), 0) << err;
  auto shared = clouddrive::make_cloud_drive_shared(parsed, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  clouddrive::CloudDriveStore store(shared, std::make_unique<StreamingApi>(),
                                    sopts);
  EXPECT_TRUE(store.supports_cloud_streaming_upload(1));   // capability probe
  EXPECT_TRUE(store.supports_cloud_streaming_upload(0));   // unknown length
  EXPECT_FALSE(store.supports_cloud_streaming_upload(4ULL * 1024 * 1024));
  EXPECT_TRUE(store.supports_cloud_streaming_upload(8ULL * 1024 * 1024));
  void *sctx = nullptr;
  EXPECT_EQ(store.begin_cloud_streaming_upload("/small.bin", 1024 * 1024, &sctx),
            -EOPNOTSUPP);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P2-1: FIEMAP extent mapper & FUSE_IOMAP capability probe.
TEST(FuseEvolutionTest, P2_1_FuseIomapFiemapExtentsAndProbe) {
  auto rep = probe_fuse_iomap_capability("/nonexistent_iomap_sysfs");
  EXPECT_GT(rep.kernel_major, 0);
  EXPECT_FALSE(rep.kernel_iomap_sysfs_enabled);

  std::string tmp = make_temp_dir("p2_fiemap");
  ASSERT_FALSE(tmp.empty());
  std::string fpath = tmp + "/ext.bin";
  int fd = ::open(fpath.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  std::string blk(64 * 1024, 'Z');
  ASSERT_EQ(::pwrite(fd, blk.data(), blk.size(), 0),
            static_cast<ssize_t>(blk.size()));
  ASSERT_EQ(::pwrite(fd, blk.data(), blk.size(), 256 * 1024),
            static_cast<ssize_t>(blk.size()));
  ASSERT_EQ(::fsync(fd), 0);

  std::vector<FuseIomapExtent> extents;
  ASSERT_EQ(query_file_fiemap_extents(fd, 0, 0, &extents), 0);
  ASSERT_FALSE(extents.empty());
  uint64_t total_mapped = 0;
  for (const auto &e : extents) {
    EXPECT_GT(e.length, 0u);
    total_mapped += e.length;
  }
  EXPECT_GE(total_mapped, 128ULL * 1024);

  // Empty range past EOF returns 0 extents cleanly.
  EXPECT_EQ(query_file_fiemap_extents(fd, 1024 * 1024, 4096, &extents), 0);
  EXPECT_TRUE(extents.empty());

  ::close(fd);
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P2-2: FUSE_IO_URING kmbuf & bufpool capability negotiation.
TEST(FuseEvolutionTest, P2_2_IoUringKmbufNegotiation) {
  auto *ops = get_fuse_ll_oper();
  struct PaddedConnInfo {
    struct fuse_conn_info conn {};
    uint8_t session_tail[4096] = {};
  };

  FuseLLOptions opts;
  opts.mountpoint.clear();
  opts.io_uring = FuseIoUringMode::kOn;
  opts.io_uring_async_workers = 0;
  opts.io_uring_bufpool = FuseIoUringMode::kOn;
  opts.io_uring_kmbuf = FuseIoUringMode::kOn;
  opts.passthrough = false;
  set_fuse_ll_options(opts);

  PaddedConnInfo padded;
  padded.conn.proto_major = 7;
  padded.conn.proto_minor = 44;
#ifdef FUSE_CAP_PASSTHROUGH
  padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
  padded.conn.capable = 0xFFFFFFFFU;
#endif
  ops->init(nullptr, &padded.conn);
  FuseNegotiatedCaps caps = get_fuse_negotiated_caps();
#ifdef FUSE_CAP_IO_URING_BUFPOOL
  EXPECT_TRUE(caps.io_uring_bufpool);
  EXPECT_TRUE(caps.io_uring_kmbuf);
#endif
  ops->destroy(nullptr);

  opts.io_uring_bufpool = FuseIoUringMode::kOff;
  opts.io_uring_kmbuf = FuseIoUringMode::kOff;
  set_fuse_ll_options(opts);
  padded = PaddedConnInfo{};
  padded.conn.proto_major = 7;
  padded.conn.proto_minor = 44;
#ifdef FUSE_CAP_PASSTHROUGH
  padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
  padded.conn.capable = 0xFFFFFFFFU;
#endif
  ops->init(nullptr, &padded.conn);
  caps = get_fuse_negotiated_caps();
  EXPECT_FALSE(caps.io_uring_bufpool);
  EXPECT_FALSE(caps.io_uring_kmbuf);
  ops->destroy(nullptr);
}

// P2-3: FUSE-BPF runtime probe & pluggable metadata short-circuit filter.
TEST(FuseEvolutionTest, P2_3_FuseBpfProbeAndMetadataFilter) {
  auto bpf = probe_fuse_bpf_support();
  EXPECT_GT(bpf.kernel_major, 0);

  clear_fuse_metadata_filters();
  EXPECT_FALSE(has_fuse_metadata_filters());
  EXPECT_EQ(run_fuse_lookup_filters(1, ".DS_Store", 0, 0).action,
            FuseFilterAction::kPassThrough);

  register_fuse_metadata_filter(std::make_shared<NameDenyMetadataFilter>(
      std::vector<std::string>{".DS_Store", "Thumbs.db"},
      std::vector<std::string>{"._"}, ENOENT));
  EXPECT_TRUE(has_fuse_metadata_filters());

  auto d1 = run_fuse_lookup_filters(1, ".DS_Store", 1000, 1000);
  EXPECT_EQ(d1.action, FuseFilterAction::kDeny);
  EXPECT_EQ(d1.err, ENOENT);

  auto d2 = run_fuse_lookup_filters(1, "._metadata_fork", 1000, 1000);
  EXPECT_EQ(d2.action, FuseFilterAction::kDeny);
  EXPECT_EQ(d2.err, ENOENT);

  auto d3 = run_fuse_lookup_filters(1, "dataset.parquet", 1000, 1000);
  EXPECT_EQ(d3.action, FuseFilterAction::kPassThrough);

  clear_fuse_metadata_filters();
  EXPECT_FALSE(has_fuse_metadata_filters());
}

// P3-1: EROFS read-only dataset exporter (manifest + optional mkfs.erofs).
TEST(FuseEvolutionTest, P3_1_ErofsDatasetExporter) {
  std::string tmp = make_temp_dir("p3_erofs");
  ASSERT_FALSE(tmp.empty());
  std::string src = tmp + "/dataset";
  fs::create_directories(src + "/sub");
  {
    std::ofstream(src + "/a.txt") << "hello-erofs";
    std::ofstream(src + "/sub/b.bin") << std::string(4096, 'X');
  }
  ASSERT_EQ(::symlink("a.txt", (src + "/link_a").c_str()), 0);

  ErofsExportOptions eopts;
  eopts.source_dir = src;
  eopts.output_image = tmp + "/out.erofs";
  eopts.build_image = false;  // Deterministic manifest test regardless of PATH.
  eopts.fscache_mode = true;
  eopts.fsid = "test-ds-1";

  auto res = export_erofs_dataset(eopts);
  ASSERT_TRUE(res.ok) << res.error;
  EXPECT_EQ(res.dir_count, 1u);
  EXPECT_EQ(res.file_count, 2u);
  EXPECT_EQ(res.symlink_count, 1u);
  EXPECT_EQ(res.total_bytes, 11u + 4096u);
  EXPECT_NE(res.mount_command.find("fsid=test-ds-1"), std::string::npos);

  std::ifstream ifs(res.manifest_path);
  ASSERT_TRUE(ifs.is_open());
  std::string content((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("\"/a.txt\""), std::string::npos);
  EXPECT_NE(content.find("\"/sub/b.bin\""), std::string::npos);
  EXPECT_NE(content.find("\"type\": \"symlink\""), std::string::npos);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// P3-2: System capability probe & text/JSON formatting.
TEST(FuseEvolutionTest, P3_2_FuseSystemProbeTextAndJson) {
  auto rep = run_fuse_system_probe();
  EXPECT_GT(rep.kernel_major, 0);
  EXPECT_GE(rep.cpu_count, 1u);
  EXPECT_GE(rep.numa_nodes, 1u);
  EXPECT_FALSE(rep.recommended_mount_flags.empty());

  std::string txt = format_fuse_system_probe_text(rep);
  EXPECT_NE(txt.find("ossfs2 FUSE & Kernel Acceleration Stack Probe"),
            std::string::npos);
  EXPECT_NE(txt.find("FUSE_IO_URING"), std::string::npos);
  EXPECT_NE(txt.find("VDUSE / virtio-fs"), std::string::npos);

  std::string js = format_fuse_system_probe_json(rep);
  EXPECT_NE(js.find("\"kernel_release\":"), std::string::npos);
  EXPECT_NE(js.find("\"recommended_mount_flags\":"), std::string::npos);
}

// Ch 20.1/20.3/20.5: Read amplification, redirect/dlink/429, and FUSE
// io_uring / backing_id peak FD observability in cd-status JSON.
TEST(FuseEvolutionTest, Ch20_ObservabilityReadAmpAndFuseTelemetry) {
  std::string tmp = make_temp_dir("ossfs2_ch20_obs_");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rc";
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ASSERT_NE(shared->pacer, nullptr);
  ASSERT_NE(shared->download_urls, nullptr);

  // Simulate 64 KiB app read served by 1 MiB HTTP download (16.0x amp),
  // 2 redirects, 1 dlink miss + 1 refresh + 1 hit, and 250 ms rate-limit wait.
  shared->app_read_bytes.store(65536, std::memory_order_relaxed);
  shared->app_read_requests.store(1, std::memory_order_relaxed);
  shared->pacer->record_http_download(1048576);
  shared->pacer->record_http_meta_request();
  shared->pacer->record_redirects(2);
  shared->pacer->record_rate_limit_retry();
  shared->pacer->record_rate_limit_wait_us(250000);

  std::string u;
  EXPECT_FALSE(shared->download_urls->get("f1", "v1", &u));
  shared->download_urls->put("f1", "v1", "https://cdn.example/f1");
  EXPECT_TRUE(shared->download_urls->get("f1", "v1", &u));
  shared->download_urls->erase("f1");
  EXPECT_EQ(shared->download_urls->hits(), 1u);
  EXPECT_EQ(shared->download_urls->misses(), 1u);
  EXPECT_EQ(shared->download_urls->refreshes(), 1u);
  EXPECT_EQ(shared->download_urls->invalidations(), 1u);

  // Verify FusePassthroughTracker peak active backing_id & handle tracking.
  FusePassthroughTracker tracker;
  tracker.set_idle_pool_capacity(4);
  int next_bid = 500;
  auto open_fn = [&](int32_t *bid_out, int *err_out) {
    *bid_out = ++next_bid;
    *err_out = 0;
    return true;
  };
  auto close_fn = [](int32_t) {};
  int32_t b1 = 0, b2 = 0;
  bool conflict = false;
  ASSERT_TRUE(tracker.try_attach(1, 10, "v1", open_fn, close_fn, &b1, false,
                                 &conflict));
  ASSERT_TRUE(tracker.try_attach(2, 20, "v1", open_fn, close_fn, &b2, false,
                                 &conflict));
  ASSERT_TRUE(tracker.try_attach(2, 21, "v1", open_fn, close_fn, &b2, false,
                                 &conflict));
  tracker.on_release(10, close_fn);
  tracker.on_release(20, close_fn);
  tracker.on_release(21, close_fn);
  auto pst = tracker.stats();
  EXPECT_EQ(pst.peak_active_backing_ids, 2u);
  EXPECT_EQ(pst.peak_active_handles, 3u);
  EXPECT_EQ(pst.active_handles, 0u);
  EXPECT_EQ(pst.pooled_backing_ids, 2u);
  tracker.drain_idle_pool(close_fn);

  // Register mock FUSE runtime telemetry provider and inspect cd-status JSON.
  clouddrive::set_fuse_telemetry_provider([]() {
    clouddrive::FuseTelemetrySnapshot s;
    s.valid = true;
    s.uring_negotiated = true;
    s.uring_bufpool_negotiated = true;
    s.uring_kmbuf_negotiated = true;
    s.uring_ops = 900;
    s.dev_fuse_ops = 100;
    s.uring_async_offloaded = 450;
    s.uring_async_workers = 4;
    s.pt_attach_hits = 12;
    s.pt_pool_reuses = 9;
    s.pt_peak_active_backing_ids = 7;
    s.pt_peak_active_handles = 15;
    return s;
  });

  std::string status = shared->handle_admin_command("cd-status");
  clouddrive::set_fuse_telemetry_provider(nullptr);

  EXPECT_NE(status.find("\"app_read_bytes\":65536"), std::string::npos);
  EXPECT_NE(status.find("\"http_download_bytes\":1048576"), std::string::npos);
  EXPECT_NE(status.find("\"read_amplification\":16.000"), std::string::npos);
  EXPECT_NE(status.find("\"http_redirects\":2"), std::string::npos);
  EXPECT_NE(status.find("\"rate_limit_wait_ms\":250"), std::string::npos);
  EXPECT_NE(status.find("\"rate_limit_retries\":1"), std::string::npos);
  EXPECT_NE(status.find("\"dlink_refreshes\":1"), std::string::npos);
  EXPECT_NE(status.find("\"fuse_uring_ratio\":0.9000"), std::string::npos);
  EXPECT_NE(status.find("\"fuse_pt_peak_backing_ids\":7"), std::string::npos);
  EXPECT_NE(status.find("\"fuse_pt_peak_handles\":15"), std::string::npos);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// Ch 20.4.4 (ModelScope Hub pattern): verify full downloaded cache entries
// against remote checksum before publishing to FUSE_PASSTHROUGH / bypass.
TEST(FuseEvolutionTest, Ch20_DownloadIntegrityVerifyBeforePublish) {
  std::string tmp = make_temp_dir("ossfs2_ch20_verify_");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rc";
  cfg.read_cache_block_size = 65536;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  auto api_uptr = std::make_unique<FuseEvoMockApi>();
  auto *api = api_uptr.get();

  // Seed payload and compute its real MD5 via IovecUploadSource.
  api->file_data_.assign(65536, 'Z');
  for (size_t i = 0; i < api->file_data_.size(); ++i) {
    api->file_data_[i] = static_cast<char>('a' + (i % 26));
  }
  struct iovec siov {};
  siov.iov_base = api->file_data_.data();
  siov.iov_len = api->file_data_.size();
  clouddrive::IovecUploadSource src(&siov, 1);
  std::string good_md5;
  ASSERT_EQ(clouddrive::compute_md5_hex(&src, 0, src.size(), &good_md5), 0);

  api->file_item_.id = "verify-id-1";
  api->file_item_.parent_id = "root";
  api->file_item_.name = "good.bin";
  api->file_item_.is_dir = false;
  api->file_item_.size = api->file_data_.size();
  api->file_item_.version = "v_good";
  api->file_item_.content_hash = good_md5;

  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  clouddrive::CloudDriveStore store(shared, std::move(api_uptr), sopts);

  // 1) Matching MD5: read succeeds, verification passes once, passthrough fd
  //    publishes cleanly.
  std::string buf(65536, '\0');
  struct iovec riov {buf.data(), buf.size()};
  ASSERT_EQ(store.get_object_range("/good.bin", &riov, 1, 0), 65536);
  EXPECT_EQ(buf, api->file_data_);
  EXPECT_EQ(shared->download_verify_pass.load(), 1u);
  EXPECT_EQ(shared->download_verify_fail.load(), 0u);

  int pfd = -1;
  std::string pver;
  ASSERT_EQ(store.try_open_full_read_cache_fd("/good.bin", &pfd, &pver), 0);
  ASSERT_GE(pfd, 0);
  ::close(pfd);
  // Second open uses already-verified flag (no duplicate re-hash).
  EXPECT_EQ(shared->download_verify_pass.load(), 1u);

  // 2) Corrupted download (remote hash does not match bytes delivered):
  //    rejected with -EIO, cache entry evicted, passthrough refuses to publish!
  api->file_item_.id = "verify-id-2";
  api->file_item_.name = "corrupt.bin";
  api->file_item_.version = "v_bad";
  api->file_item_.content_hash = "00000000000000000000000000000000";
  shared->id_cache->put("/corrupt.bin", api->file_item_);

  EXPECT_EQ(store.get_object_range("/corrupt.bin", &riov, 1, 0), -EIO);
  EXPECT_EQ(shared->download_verify_fail.load(), 1u);
  std::string bad_key = clouddrive::SparseReadCache::make_key(
      clouddrive::Provider::kGoogleDrive, "verify-id-2", "v_bad");
  EXPECT_FALSE(shared->read_cache->is_fully_cached(bad_key, 65536));
  EXPECT_EQ(store.try_open_full_read_cache_fd("/corrupt.bin", &pfd, &pver),
            -ENOENT);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

// Ch 20.6.2 optimization: Baidu single-file cold read must NOT speculate or
// block on sibling dlink->302 warm-up; opening a 2nd distinct file in the same
// directory warms remaining siblings asynchronously without blocking foreground.
TEST(FuseEvolutionTest, Ch20_BaiduColdReadNonSpeculativeAndAsyncSiblingDlink) {
  std::string tmp = make_temp_dir("ossfs2_ch20_bd_async_");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kBaidu;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rc";
  cfg.read_cache_block_size = 65536;
  cfg.small_file_prefetch = false;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);

  class BaiduSiblingMockApi : public FuseEvoMockApi {
   public:
    explicit BaiduSiblingMockApi(
        std::shared_ptr<clouddrive::DownloadUrlCache> dl)
        : dl_(std::move(dl)) {}
    clouddrive::Provider provider() const override {
      return clouddrive::Provider::kBaidu;
    }
    bool has_cached_download_url(
        const clouddrive::DriveItem &item) const override {
      return dl_ && dl_->get(item.id, item.version, nullptr);
    }
    int prefetch_download_urls(
        const std::vector<clouddrive::DriveItem> &items,
        bool warmup_cdn_redirects = true) override {
      if (!warmup_cdn_redirects) {
        meta_calls.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
      cdn_warmup_calls.fetch_add(1, std::memory_order_relaxed);
      // Simulate slow 200 ms Baidu parallel 302 CDN redirect warmup.
      if (photon::CURRENT != nullptr) {
        photon::thread_usleep(200000);
      }
      for (const auto &it : items) {
        if (dl_) dl_->put(it.id, it.version, "https://cdn.pcs.baidu/" + it.name);
        warmed_count.fetch_add(1, std::memory_order_relaxed);
      }
      return 0;
    }
    ssize_t download(const clouddrive::DriveItem &item, uint64_t offset,
                     uint64_t len, clouddrive::ResponseSink *sink) override {
      if (dl_) {
        dl_->put(item.id, item.version, "https://cdn.pcs.baidu/" + item.name);
      }
      std::string data(static_cast<size_t>(len), 'B');
      (void)offset;
      return sink->write(data.data(), data.size());
    }
    std::shared_ptr<clouddrive::DownloadUrlCache> dl_;
    std::atomic<int> meta_calls{0};
    std::atomic<int> cdn_warmup_calls{0};
    std::atomic<int> warmed_count{0};
  };

  std::vector<clouddrive::DriveItem> children;
  for (int i = 0; i < 8; ++i) {
    clouddrive::DriveItem di;
    di.id = "/dir/f" + std::to_string(i) + ".bin";
    di.parent_id = "/dir";
    di.name = "f" + std::to_string(i) + ".bin";
    di.is_dir = false;
    di.size = 65536;
    di.fs_id = 9000 + static_cast<uint64_t>(i);
    di.version = "v1";
    children.push_back(di);
  }
  shared->id_cache->put("/dir", {"/dir", "dir", "", true, 0, {}, "1"});
  shared->id_cache->sync_dir_children("/dir", children);

  int meta_after_f0 = -1;
  int cdn_warmup_after_f0 = -1;
  int64_t f0_ms = -1;
  int64_t f1_ms = -1;
  int final_cdn_warmups = 0;
  int final_warmed = 0;

  std::thread th([&]() {
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());

    auto api_uptr = std::make_unique<BaiduSiblingMockApi>(shared->download_urls);
    auto *api = api_uptr.get();
    ObjStoreOptions sopts;
    sopts.cloud_drive_shared = shared;
    clouddrive::CloudDriveStore store(shared, std::move(api_uptr), sopts);

    std::string buf(65536, '\0');
    struct iovec iov {buf.data(), buf.size()};

    // 1) Isolated single file read (f0): executes fast 1-RPC batch filemetas
    //    (warmup_cdn_redirects=false) with ZERO sibling 302 CDN warmups (< 80 ms).
    auto t0 = std::chrono::steady_clock::now();
    ASSERT_EQ(store.get_object_range("/dir/f0.bin", &iov, 1, 0), 65536);
    f0_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count();
    photon::thread_usleep(20000);
    meta_after_f0 = api->meta_calls.load();
    cdn_warmup_after_f0 = api->cdn_warmup_calls.load();

    // 2) Second distinct file in same dir (f1): spawns async 200 ms sibling
    //    302 CDN warm-up in background WITHOUT blocking foreground read (< 80 ms).
    auto t1 = std::chrono::steady_clock::now();
    ASSERT_EQ(store.get_object_range("/dir/f1.bin", &iov, 1, 0), 65536);
    f1_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t1)
                .count();

    // Wait for background async coroutine to complete warming f2..f7.
    for (int i = 0; i < 40 && api->warmed_count.load() < 6; ++i) {
      photon::thread_usleep(20000);
    }
    final_cdn_warmups = api->cdn_warmup_calls.load();
    final_warmed = api->warmed_count.load();
  });
  th.join();

  EXPECT_EQ(meta_after_f0, 1);
  EXPECT_EQ(cdn_warmup_after_f0, 0);
  EXPECT_LT(f0_ms, 80);
  EXPECT_LT(f1_ms, 80);
  EXPECT_EQ(final_cdn_warmups, 1);
  EXPECT_EQ(final_warmed, 6);  // f2..f7 warmed asynchronously
  std::string warmed_url;
  EXPECT_TRUE(shared->download_urls->get("/dir/f7.bin", "v1", &warmed_url));

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_SweepStaleUpgradeSockets) {
  std::string tmp = make_temp_dir("sweep_uds");
  auto make_uds = [&](const std::string &path) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    ASSERT_LT(path.size(), sizeof(addr.sun_path));
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    ASSERT_EQ(::bind(fd, reinterpret_cast<struct sockaddr *>(&addr),
                     sizeof(addr)),
              0)
        << strerror(errno);
    ::close(fd);
  };

  // Pick a dead PID (verify ESRCH before testing).
  pid_t dead_pid = 4194300;
  while (dead_pid > 100000 && !(::kill(dead_pid, 0) < 0 && errno == ESRCH)) {
    --dead_pid;
  }
  ASSERT_TRUE(::kill(dead_pid, 0) < 0 && errno == ESRCH);

  const std::string stale_sock =
      tmp + "/ossfs2_upgrade_" + std::to_string(dead_pid) + ".sock";
  const std::string live_sock =
      tmp + "/ossfs2_upgrade_" + std::to_string(::getpid()) + ".sock";
  const std::string regular_file =
      tmp + "/ossfs2_upgrade_" + std::to_string(dead_pid - 1) + ".sock";
  const std::string symlink_file =
      tmp + "/ossfs2_upgrade_" + std::to_string(dead_pid - 2) + ".sock";
  const std::string unrelated_sock = tmp + "/other_app_12345.sock";

  make_uds(stale_sock);
  make_uds(live_sock);
  make_uds(unrelated_sock);
  {
    std::ofstream ofs(regular_file);
    ofs << "keep";
  }
  ASSERT_EQ(::symlink(regular_file.c_str(), symlink_file.c_str()), 0);

  EXPECT_EQ(OssFileSystem::sweep_stale_upgrade_sockets(tmp), 1u);
  EXPECT_FALSE(fs::exists(stale_sock));
  EXPECT_TRUE(fs::exists(live_sock));
  EXPECT_TRUE(fs::exists(regular_file));
  EXPECT_TRUE(fs::is_symlink(symlink_file));
  EXPECT_TRUE(fs::exists(unrelated_sock));

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_Batch1_StrictContentRangeAnd200Guard) {
  clouddrive::ContentRangeSpec spec;
  ASSERT_TRUE(clouddrive::parse_content_range("bytes 0-65535/1048576", &spec));
  EXPECT_EQ(spec.start, 0u);
  EXPECT_EQ(spec.end, 65535u);
  EXPECT_TRUE(spec.has_total);
  EXPECT_EQ(spec.total, 1048576u);

  ASSERT_TRUE(clouddrive::parse_content_range("BYTES 4096-8191/*", &spec));
  EXPECT_EQ(spec.start, 4096u);
  EXPECT_EQ(spec.end, 8191u);
  EXPECT_FALSE(spec.has_total);

  EXPECT_FALSE(clouddrive::parse_content_range("items 0-10/20", &spec));
  EXPECT_FALSE(clouddrive::parse_content_range("bytes abc-10/20", &spec));
  EXPECT_FALSE(clouddrive::parse_content_range("bytes 0-10/", &spec));

  // 1) Valid 206 matching offset/size/total.
  {
    clouddrive::HttpResponse resp;
    resp.status = 206;
    resp.headers.push_back({"Content-Range", "bytes 65536-131071/1048576"});
    resp.sink_bytes = 65536;
    uint64_t drift = 0;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 65536, 65536, 1048576,
                                                  &drift),
              0);
    EXPECT_EQ(drift, 0u);
  }
  // 2) 206 wrong start offset -> -EIO.
  {
    clouddrive::HttpResponse resp;
    resp.status = 206;
    resp.headers.push_back({"Content-Range", "bytes 0-65535/1048576"});
    resp.sink_bytes = 65536;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 65536, 65536, 1048576),
              -EIO);
  }
  // 3) 206 span exceeds requested size -> -EIO.
  {
    clouddrive::HttpResponse resp;
    resp.status = 206;
    resp.headers.push_back({"Content-Range", "bytes 0-131071/1048576"});
    resp.sink_bytes = 65536;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 0, 65536, 1048576),
              -EIO);
  }
  // 4) 206 end >= total -> -EIO.
  {
    clouddrive::HttpResponse resp;
    resp.status = 206;
    resp.headers.push_back({"Content-Range", "bytes 0-100/100"});
    resp.sink_bytes = 100;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 0, 128, 100), -EIO);
  }
  // 5) 206 remote total drifted -> 0 + drift reported.
  {
    clouddrive::HttpResponse resp;
    resp.status = 206;
    resp.headers.push_back({"Content-Range", "bytes 0-65535/2097152"});
    resp.sink_bytes = 65536;
    uint64_t drift = 0;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 0, 65536, 1048576,
                                                  &drift),
              0);
    EXPECT_EQ(drift, 2097152u);
  }
  // 6) HTTP 200 on offset > 0 -> -EIO.
  {
    clouddrive::HttpResponse resp;
    resp.status = 200;
    resp.sink_bytes = 65536;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 4096, 65536, 1048576),
              -EIO);
  }
  // 7) HTTP 200 on offset == 0 partial slice with Content-Length > size -> -EIO.
  {
    clouddrive::HttpResponse resp;
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "1048576"});
    resp.sink_bytes = 65536;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 0, 65536, 1048576),
              -EIO);
  }
  // 8) HTTP 200 for full small file (size >= expected_item_size) -> 0.
  {
    clouddrive::HttpResponse resp;
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "4096"});
    resp.sink_bytes = 4096;
    EXPECT_EQ(clouddrive::validate_range_response(resp, 0, 4096, 4096), 0);
  }
}

TEST(FuseEvolutionTest, Ch20_Batch1_AdaptiveRandomPreviewRefillUnit) {
  std::string tmp = make_temp_dir("adapt_refill");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rc";
  cfg.read_cache_max_bytes = 32ULL * 1024 * 1024;
  cfg.read_cache_block_size = 256ULL * 1024;  // 256 KiB sparse blocks
  cfg.read_cache_read_ahead = 0;
  cfg.parallel_download = false;
  cfg.footer_prefetch_size = 0;
  cfg.small_file_prefetch = false;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  constexpr uint64_t kFileSize = 16ULL * 1024 * 1024;

  std::atomic<uint64_t> dl_bytes{0};
  std::atomic<uint64_t> dl_calls{0};
  std::vector<uint64_t> req_sizes;
  std::mutex req_mu;

  class CountingMockApi : public FuseEvoMockApi {
   public:
    CountingMockApi(std::atomic<uint64_t> *b, std::atomic<uint64_t> *c,
                    std::vector<uint64_t> *sz, std::mutex *mu)
        : bytes_(b), calls_(c), sizes_(sz), mu_(mu) {}
    ssize_t download(const clouddrive::DriveItem & /*item*/, uint64_t offset,
                     uint64_t len, clouddrive::ResponseSink *sink) override {
      bytes_->fetch_add(len, std::memory_order_relaxed);
      calls_->fetch_add(1, std::memory_order_relaxed);
      {
        std::lock_guard<std::mutex> lk(*mu_);
        sizes_->push_back(len);
      }
      std::string data(static_cast<size_t>(len),
                       static_cast<char>('A' + ((offset >> 18) % 26)));
      return sink->write(data.data(), data.size());
    }
    std::atomic<uint64_t> *bytes_;
    std::atomic<uint64_t> *calls_;
    std::vector<uint64_t> *sizes_;
    std::mutex *mu_;
  };

  auto api_uptr = std::make_unique<CountingMockApi>(&dl_bytes, &dl_calls,
                                                    &req_sizes, &req_mu);
  api_uptr->file_item_.id = "prev-id";
  api_uptr->file_item_.parent_id = "root";
  api_uptr->file_item_.name = "preview.bin";
  api_uptr->file_item_.is_dir = false;
  api_uptr->file_item_.size = kFileSize;
  api_uptr->file_item_.mtime = {1700000000, 0};
  api_uptr->file_item_.version = "v1";

  ObjStoreOptions store_opts;
  store_opts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_uptr), store_opts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.attr_timeout = 30;
  fs_opts.cache_block_size = 1024 * 1024;
  fs_opts.cache_refill_unit = 1024 * 1024;  // 1 MiB RAM block, 256 KiB random
  fs_opts.prefetch_chunk_size = 8 * 1024 * 1024;
  fs_opts.prefetch_concurrency = 2;
  fs_opts.prefetch_chunks = 8;
  fs_opts.enable_appendable_object = false;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(ossfs.lookup(1, "preview.bin", &nid, &st), 0);
    void *fh = nullptr;
    bool keep_cache = false;
    ASSERT_EQ(ossfs.open(nid, O_RDONLY, &fh, &keep_cache), 0);

    std::string buf(65536, '\0');
    auto do_read = [&](off_t off) {
      ssize_t got = ossfs.read_into(nid, fh, buf.data(), buf.size(), off);
      ASSERT_EQ(got, static_cast<ssize_t>(buf.size()));
    };

    // Exp A preview pattern: head -> tail -> adjacent -> mid (4 x 64 KiB).
    do_read(0);
    do_read(static_cast<off_t>(kFileSize - 65536));
    do_read(65536);  // hits cached [0, 256 KiB)
    do_read(static_cast<off_t>(8ULL * 1024 * 1024));

    EXPECT_EQ(dl_calls.load(), 3u);
    // 3 x 256 KiB = 786,432 B (NOT 3 x 1 MiB = 3,145,728 B)!
    EXPECT_EQ(dl_bytes.load(), 3ULL * 256 * 1024);

    ASSERT_EQ(ossfs.release(nid, fh), 0);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_Batch1_ForegroundPriorityAndScopedBackgroundIo) {
  // 1) Coroutine isolation of ScopedBackgroundIo under Photon.
  bool coro_a_bg = false;
  bool coro_b_bg = true;
  std::thread th([&]() {
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::semaphore done(0);
    photon::thread_create11([&]() {
      DEFER(done.signal(1));
      ScopedBackgroundIo bg;
      photon::thread_usleep(10000);
      coro_a_bg = is_current_background_io();
    });
    photon::thread_create11([&]() {
      DEFER(done.signal(1));
      photon::thread_usleep(5000);
      coro_b_bg = is_current_background_io();
    });
    done.wait(2);
  });
  th.join();
  EXPECT_TRUE(coro_a_bg);
  EXPECT_FALSE(coro_b_bg);
  EXPECT_FALSE(is_current_background_io());

  // 2) AdaptiveConcurrencyController reserves foreground slots + express meta.
  clouddrive::AdaptiveConcurrencyController ctrl(2, 4, 4);
  clouddrive::AdaptiveConcurrencyController::Guard bg1, bg2;
  ASSERT_TRUE(ctrl.acquire(nullptr, &bg1, /*is_background=*/true));
  ASSERT_TRUE(ctrl.acquire(nullptr, &bg2, /*is_background=*/true));

  // Background cap is 4 - 2 = 2, so a 3rd background acquire MUST block while
  // foreground acquires succeed immediately!
  auto cancel_bg3 = std::make_shared<clouddrive::CancelToken>();
  std::atomic<bool> bg3_got{false};
  std::thread bg3_th([&]() {
    clouddrive::AdaptiveConcurrencyController::Guard g;
    if (ctrl.acquire(cancel_bg3, &g, /*is_background=*/true)) {
      bg3_got.store(true);
    }
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  EXPECT_FALSE(bg3_got.load());

  // Foreground bulk slots 3 & 4 succeed immediately!
  clouddrive::AdaptiveConcurrencyController::Guard fg3, fg4;
  ASSERT_TRUE(ctrl.acquire(nullptr, &fg3, /*is_background=*/false,
                           /*is_meta=*/false));
  ASSERT_TRUE(ctrl.acquire(nullptr, &fg4, /*is_background=*/false,
                           /*is_meta=*/false));

  // Even at in_flight == 4 (full data window), foreground metadata express
  // slot (lim + 2 = 6) acquires immediately without waiting!
  clouddrive::AdaptiveConcurrencyController::Guard meta5;
  ASSERT_TRUE(ctrl.acquire(nullptr, &meta5, /*is_background=*/false,
                           /*is_meta=*/true));

  cancel_bg3->cancel();
  bg3_th.join();
  EXPECT_FALSE(bg3_got.load());

  // 3) HttpConcurrencyLimiter matches foreground reserve + meta headroom.
  clouddrive::HttpConcurrencyLimiter lim(4, 4);
  clouddrive::HttpConcurrencyLimiter::Guard hbg1, hbg2, hfg3, hfg4, hmeta5;
  ASSERT_TRUE(lim.acquire("api.example", nullptr, &hbg1, true, false));
  ASSERT_TRUE(lim.acquire("api.example", nullptr, &hbg2, true, false));
  ASSERT_TRUE(lim.acquire("api.example", nullptr, &hfg3, false, false));
  ASSERT_TRUE(lim.acquire("api.example", nullptr, &hfg4, false, false));
  ASSERT_TRUE(lim.acquire("api.example", nullptr, &hmeta5, false, true));
}

TEST(FuseEvolutionTest, Ch20_Batch2_WarmupCancelAndStageObservability) {
  std::string tmp = make_temp_dir("b2_warmup");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp + "/rc";
  cfg.read_cache_max_bytes = 32ULL * 1024 * 1024;
  cfg.read_cache_block_size = 64ULL * 1024;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  shared->id_cache->put("/", {"root", "", "", true, 0, {}, "1"});
  shared->id_cache->put("/docs", {"dir-docs", "docs", "root", true, 0, {}, "1"});
  std::vector<clouddrive::DriveItem> docs_children;
  for (int i = 0; i < 3; ++i) {
    clouddrive::DriveItem it;
    it.id = "doc-" + std::to_string(i);
    it.parent_id = "dir-docs";
    it.name = "f" + std::to_string(i) + ".bin";
    it.is_dir = false;
    it.size = 65536;
    it.version = "v1";
    docs_children.push_back(it);
  }
  shared->id_cache->sync_dir_children("/docs", docs_children);

  std::atomic<int> bg_seen{0};
  class WarmupMockApi : public FuseEvoMockApi {
   public:
    WarmupMockApi(std::atomic<int> *bg,
                  std::vector<clouddrive::DriveItem> children)
        : bg_(bg), children_(std::move(children)) {}
    int list_children(const std::string &parent_id,
                      std::vector<clouddrive::DriveItem> *out,
                      std::string *page_token, int /*page_size*/) override {
      if (page_token) page_token->clear();
      if (parent_id == "dir-docs") *out = children_;
      return 0;
    }
    ssize_t download(const clouddrive::DriveItem & /*item*/, uint64_t /*off*/,
                     uint64_t len, clouddrive::ResponseSink *sink) override {
      if (is_current_background_io()) {
        bg_->fetch_add(1, std::memory_order_relaxed);
      }
      std::string data(static_cast<size_t>(len), 'W');
      return sink->write(data.data(), data.size());
    }
    std::atomic<int> *bg_;
    std::vector<clouddrive::DriveItem> children_;
  };

  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  clouddrive::CloudDriveStore store(
      shared, std::make_unique<WarmupMockApi>(&bg_seen, docs_children), sopts);

  // 1) Warm up /docs -> all 3 files cached under ScopedBackgroundIo.
  uint64_t total = 0, done = 0, skipped = 0, failed = 0, bytes = 0;
  auto tok = std::make_shared<clouddrive::CancelToken>();
  ASSERT_EQ(store.warmup_path("/docs", 1024 * 1024, tok, &total, &done,
                              &skipped, &failed, &bytes),
            0);
  EXPECT_EQ(total, 3u);
  EXPECT_EQ(done, 3u);
  EXPECT_EQ(skipped, 0u);
  EXPECT_EQ(failed, 0u);
  EXPECT_EQ(bytes, 3ULL * 65536);
  EXPECT_EQ(bg_seen.load(), 3);

  // 2) Second warmup skips all 3 already-cached files.
  ASSERT_EQ(store.warmup_path("/docs", 1024 * 1024, tok, &total, &done,
                              &skipped, &failed, &bytes),
            0);
  EXPECT_EQ(done, 0u);
  EXPECT_EQ(skipped, 3u);
  EXPECT_EQ(bytes, 0u);

  // 3) Pre-cancelled token immediately returns -ECANCELED.
  tok->cancel();
  EXPECT_EQ(store.warmup_path("/docs", 1024 * 1024, tok, &total, &done,
                              &skipped, &failed, &bytes),
            -ECANCELED);

  // 4) Per-stage timing, error reason buckets & warmup status in cd-status.
  shared->pacer->record_dlink_meta_us(250000);
  shared->pacer->record_dlink_redirect_us(120000);
  shared->pacer->record_http_transfer_us(480000);
  shared->pacer->record_range_size_drift();
  shared->pacer->record_err_rate_limit_403();
  shared->pacer->record_err_download_quota_403();
  shared->pacer->record_err_auth_perm_403();
  shared->pacer->record_err_native_export();
  shared->pacer->record_err_http_429();
  shared->pacer->record_err_http_5xx();

  std::string status = shared->handle_admin_command("cd-status");
  EXPECT_NE(status.find("\"dlink_meta_ms\":250"), std::string::npos);
  EXPECT_NE(status.find("\"dlink_redirect_ms\":120"), std::string::npos);
  EXPECT_NE(status.find("\"http_transfer_ms\":480"), std::string::npos);
  EXPECT_NE(status.find("\"range_size_drifts\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_rate_limit_403\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_download_quota_403\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_auth_perm_403\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_native_export\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_http_429\":1"), std::string::npos);
  EXPECT_NE(status.find("\"err_http_5xx\":1"), std::string::npos);

  std::string wstat = shared->handle_admin_command("cd-warmup status");
  EXPECT_NE(wstat.find("\"running\":false"), std::string::npos);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_Batch2_NotifyStoreReuseAndBackoff) {
  std::string tmp = make_temp_dir("b2_nstore");
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store = new clouddrive::CloudDriveStore(
      shared, std::make_unique<FuseEvoMockApi>(), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.fuse_notify_store = true;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);
    EXPECT_FALSE(ossfs.should_skip_notify_store_for_backoff());

    // Normal read resets unused streak and increments reused_ops.
    ossfs.record_notify_store_release(/*had_read=*/true, /*dur_us=*/500);
    EXPECT_EQ(ossfs.get_notify_store_stats().reused_ops, 1u);
    EXPECT_FALSE(ossfs.should_skip_notify_store_for_backoff());

    // 4 consecutive fast (<10 ms) open-without-read closes trigger 30s backoff!
    for (int i = 0; i < 4; ++i) {
      ossfs.record_notify_store_release(/*had_read=*/false, /*dur_us=*/2000);
    }
    EXPECT_TRUE(ossfs.should_skip_notify_store_for_backoff());
    auto st = ossfs.get_notify_store_stats();
    EXPECT_EQ(st.unused_fast_closes, 4u);
    EXPECT_EQ(st.skipped_backoff, 1u);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_MultiAccountReadCacheIsolationAndScopeMetrics) {
  std::string tmp = make_temp_dir("b3_rc_iso");
  std::string shared_dir = tmp + "/shared_rc";
  constexpr uint64_t kBs = 64ULL * 1024;
  constexpr uint64_t kFileSize = kBs;
  std::string key = clouddrive::SparseReadCache::make_key(
      clouddrive::Provider::kBaidu, "/shared/report.bin", "v1");

  std::string data_a(kFileSize, 'A');
  std::string data_b(kFileSize, 'B');
  std::string buf(kFileSize, '\0');

  {
    clouddrive::SparseReadCache rc_a(shared_dir, 16ULL * 1024 * 1024, kBs, 0,
                                     false,
                                     clouddrive::SparseReadCache::CompressMode::kOff,
                                     "baidu-acct-alpha");
    clouddrive::SparseReadCache rc_b(shared_dir, 16ULL * 1024 * 1024, kBs, 0,
                                     false,
                                     clouddrive::SparseReadCache::CompressMode::kOff,
                                     "baidu-acct-beta");
    ASSERT_EQ(rc_a.init(), 0);
    ASSERT_EQ(rc_b.init(), 0);
    EXPECT_NE(rc_a.account_scope(), rc_b.account_scope());
    EXPECT_EQ(rc_a.account_scope().size(), 16u);

    // Account A populates the shared directory under identical raw key.
    ASSERT_EQ(rc_a.write_aligned_blocks(key, "/shared/report.bin", kFileSize, 0,
                                        data_a.data(), data_a.size()),
              0);
    EXPECT_TRUE(rc_a.has_range(key, kFileSize, 0, kFileSize));
    // Account B MUST miss (zero cross-account leak).
    EXPECT_FALSE(rc_b.has_range(key, kFileSize, 0, kFileSize));
    struct iovec iv {
      buf.data(), buf.size()
    };
    EXPECT_EQ(rc_b.read_to_iov(key, kFileSize, 0, &iv, 1), -ENOENT);

    // Account B populates its own version under the exact same raw key.
    ASSERT_EQ(rc_b.write_aligned_blocks(key, "/shared/report.bin", kFileSize, 0,
                                        data_b.data(), data_b.size()),
              0);
    EXPECT_EQ(rc_a.read_to_iov(key, kFileSize, 0, &iv, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(buf, data_a);
    EXPECT_EQ(rc_b.read_to_iov(key, kFileSize, 0, &iv, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(buf, data_b);
  }

  // Reopen both accounts from the same shared directory: neither clobbers the
  // other, and clearing Account A preserves Account B's persisted blocks.
  {
    clouddrive::SparseReadCache rc_a2(
        shared_dir, 16ULL * 1024 * 1024, kBs, 0, false,
        clouddrive::SparseReadCache::CompressMode::kOff, "baidu-acct-alpha");
    clouddrive::SparseReadCache rc_b2(
        shared_dir, 16ULL * 1024 * 1024, kBs, 0, false,
        clouddrive::SparseReadCache::CompressMode::kOff, "baidu-acct-beta");
    ASSERT_EQ(rc_a2.init(), 0);
    ASSERT_EQ(rc_b2.init(), 0);
    struct iovec iv {
      buf.data(), buf.size()
    };
    EXPECT_EQ(rc_a2.read_to_iov(key, kFileSize, 0, &iv, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(buf, data_a);
    EXPECT_EQ(rc_b2.read_to_iov(key, kFileSize, 0, &iv, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(buf, data_b);

    rc_a2.clear();
    EXPECT_FALSE(rc_a2.has_range(key, kFileSize, 0, kFileSize));
    EXPECT_EQ(rc_b2.read_to_iov(key, kFileSize, 0, &iv, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(buf, data_b);
  }

  // Verify derive_read_cache_account_scope separates Baidu accounts by
  // user_id / cookie_bduss and cd-status reports explicit scope clarity fields.
  clouddrive::CloudDriveConfig c1;
  c1.provider = clouddrive::Provider::kBaidu;
  c1.client_id = "same-cid";
  c1.client_secret = "same-sec";
  c1.refresh_token = "rt1";
  c1.access_token = "tok1";
  c1.access_token_expiry = time(nullptr) + 3600;
  c1.root_folder_id = "/";
  c1.user_id = "uid-1";
  c1.read_cache = true;
  c1.read_cache_dir = tmp + "/cfg_rc";
  c1.read_cache_block_size = kBs;
  c1.fast_list = false;
  c1.change_poll_interval_sec = 0;
  c1.persist_meta_cache = false;
  c1.async_writeback = false;
  std::string err;
  ASSERT_EQ(c1.finalize(&err), 0) << err;

  clouddrive::CloudDriveConfig c2 = c1;
  c2.user_id = "uid-2";
  ASSERT_EQ(c2.finalize(&err), 0) << err;
  EXPECT_NE(clouddrive::derive_read_cache_account_scope(c1),
            clouddrive::derive_read_cache_account_scope(c2));

  auto shared = clouddrive::make_cloud_drive_shared(c1, {}, tmp);
  ASSERT_NE(shared->read_cache, nullptr);
  ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                key, "/shared/report.bin", kFileSize, 0, data_a.data(),
                data_a.size()),
            0);
  struct iovec iv {
    buf.data(), buf.size()
  };
  EXPECT_EQ(shared->read_cache->read_to_iov(key, kFileSize, 0, &iv, 1),
            static_cast<ssize_t>(kFileSize));
  EXPECT_EQ(shared->read_cache->read_to_iov("missing-key", kFileSize, 0, &iv, 1),
            -ENOENT);

  std::string status = shared->handle_admin_command("cd-status");
  EXPECT_NE(status.find("\"read_cache_hits\":1"), std::string::npos);
  EXPECT_NE(status.find("\"read_cache_misses\":1"), std::string::npos);
  EXPECT_NE(status.find("\"userspace_cache_hit_ratio\":0.5000"),
            std::string::npos);
  EXPECT_NE(status.find("\"read_amplification_scope\":\"userspace_fuse_only\""),
            std::string::npos);
  EXPECT_NE(status.find("\"read_cache_account_scope\":\"" +
                        shared->read_cache->account_scope() + "\""),
            std::string::npos);
  EXPECT_NE(status.find("\"fuse_pt_bypass_active\":false"), std::string::npos);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_OneDriveDynamicPrefetchStreamConvergence) {
  class ProviderMockApi : public FuseEvoMockApi {
   public:
    explicit ProviderMockApi(clouddrive::Provider p) : p_(p) {}
    clouddrive::Provider provider() const override { return p_; }
    clouddrive::Provider p_;
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.adaptive_concurrency = true;
  cfg.adaptive_concurrency_min = 4;
  cfg.adaptive_concurrency_max = 16;
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->adaptive_conc, nullptr);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;

  clouddrive::CloudDriveStore od_store(
      shared, std::make_unique<ProviderMockApi>(clouddrive::Provider::kOneDrive),
      sopts);
  clouddrive::CloudDriveStore gd_store(
      shared,
      std::make_unique<ProviderMockApi>(clouddrive::Provider::kGoogleDrive),
      sopts);
  clouddrive::CloudDriveStore bd_store(
      shared, std::make_unique<ProviderMockApi>(clouddrive::Provider::kBaidu),
      sopts);

  // Single-file read: full 4 streams on OneDrive; 2 on GDrive; 1 on Baidu.
  shared->active_fg_downloads.store(0, std::memory_order_relaxed);
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 4u);
  EXPECT_EQ(gd_store.preferred_small_file_prefetch_streams(), 2u);
  EXPECT_EQ(bd_store.preferred_small_file_prefetch_streams(), 1u);

  shared->active_fg_downloads.store(1, std::memory_order_relaxed);
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 4u);

  // 2 concurrent foreground downloads -> converge to 2 streams/file.
  shared->active_fg_downloads.store(2, std::memory_order_relaxed);
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 2u);

  // 3+ concurrent foreground downloads -> converge to 1 stream/file.
  shared->active_fg_downloads.store(3, std::memory_order_relaxed);
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 1u);

  // Also converges via AdaptiveConcurrencyController in-flight pressure even
  // before active_fg_downloads reaches 2.
  shared->active_fg_downloads.store(0, std::memory_order_relaxed);
  std::vector<clouddrive::AdaptiveConcurrencyController::Guard> guards(6);
  for (int i = 0; i < 3; ++i) {
    ASSERT_TRUE(shared->adaptive_conc->acquire(nullptr, &guards[i], false, true));
  }
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 2u);
  for (int i = 3; i < 6; ++i) {
    ASSERT_TRUE(shared->adaptive_conc->acquire(nullptr, &guards[i], false, true));
  }
  EXPECT_EQ(od_store.preferred_small_file_prefetch_streams(), 1u);
}

TEST(FuseEvolutionTest, Ch20_P0_2_OTruncEmptyFailAndOverwriteAbort) {
  std::string tmp = make_temp_dir("p0_2_otrunc");

  class WritableEvoMockApi : public FuseEvoMockApi {
   public:
    int get_item(const std::string &id, clouddrive::DriveItem *out) override {
      if (id == "root") return get_root(out);
      std::lock_guard<std::mutex> lk(mu_);
      auto it = items_.find(id);
      if (it == items_.end()) return -ENOENT;
      *out = it->second;
      return 0;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      out->clear();
      if (parent_id != "root") return 0;
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto &[id, item] : items_) {
        if (item.name == name) out->push_back(item);
      }
      return 0;
    }
    int list_children(const std::string &parent_id,
                      std::vector<clouddrive::DriveItem> *out,
                      std::string *page_token, int /*page_size*/ = 0) override {
      out->clear();
      if (page_token) page_token->clear();
      if (parent_id != "root") return 0;
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto &[id, item] : items_) out->push_back(item);
      return 0;
    }
    ssize_t download(const clouddrive::DriveItem &item, uint64_t offset,
                     uint64_t size, clouddrive::ResponseSink *sink) override {
      std::string copy;
      {
        std::lock_guard<std::mutex> lk(mu_);
        copy = blobs_[item.id];
      }
      if (offset >= copy.size()) return 0;
      size_t n = std::min<size_t>(size, copy.size() - offset);
      return sink->write(copy.data() + offset, n);
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      if (fail_uploads.load(std::memory_order_acquire)) return -EIO;
      std::string buf(src->size(), '\0');
      if (src->size() > 0) {
        ssize_t got = src->pread(buf.data(), buf.size(), 0);
        if (got < 0) return static_cast<int>(got);
        buf.resize(static_cast<size_t>(got));
      }
      std::lock_guard<std::mutex> lk(mu_);
      std::string id = "new-" + std::to_string(++next_id_);
      clouddrive::DriveItem it;
      it.id = id;
      it.parent_id = parent_id;
      it.name = std::string(name);
      it.is_dir = false;
      it.size = buf.size();
      it.mtime = {1700000100, 0};
      it.version = "v" + std::to_string(next_id_);
      items_[id] = it;
      blobs_[id] = std::move(buf);
      *out = it;
      return 0;
    }
    int upload_replace(const clouddrive::DriveItem &existing,
                       clouddrive::UploadSource *src,
                       clouddrive::DriveItem *out,
                       clouddrive::UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      if (fail_uploads.load(std::memory_order_acquire)) return -EIO;
      std::string buf(src->size(), '\0');
      if (src->size() > 0) {
        ssize_t got = src->pread(buf.data(), buf.size(), 0);
        if (got < 0) return static_cast<int>(got);
        buf.resize(static_cast<size_t>(got));
      }
      std::lock_guard<std::mutex> lk(mu_);
      auto it = items_.find(existing.id);
      if (it == items_.end()) return -ENOENT;
      it->second.size = buf.size();
      it->second.version = "v" + std::to_string(++next_id_);
      blobs_[existing.id] = std::move(buf);
      *out = it->second;
      return 0;
    }

    std::mutex mu_;
    std::unordered_map<std::string, clouddrive::DriveItem> items_;
    std::unordered_map<std::string, std::string> blobs_;
    std::atomic<bool> fail_uploads{false};
    uint64_t next_id_ = 10;
  };

  auto run_scenario = [&](bool readonly, bool inject_fail) {
    clouddrive::CloudDriveConfig cfg;
    cfg.provider = clouddrive::Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    cfg.fast_list = false;
    cfg.change_poll_interval_sec = 0;
    cfg.persist_meta_cache = false;
    cfg.async_writeback = false;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
    auto api_uptr = std::make_unique<WritableEvoMockApi>();
    auto *api = api_uptr.get();
    clouddrive::DriveItem empty_it{"id-empty", "empty.txt", "root", false, 0,
                                   {1700000000, 0}, "v1"};
    clouddrive::DriveItem full_it{"id-full", "full.txt", "root", false, 16,
                                  {1700000000, 0}, "v1"};
    api->items_[empty_it.id] = empty_it;
    api->blobs_[empty_it.id] = "";
    api->items_[full_it.id] = full_it;
    api->blobs_[full_it.id] = "0123456789ABCDEF";
    api->fail_uploads.store(inject_fail, std::memory_order_release);

    ObjStoreOptions sopts;
    sopts.cloud_drive_shared = shared;
    auto *cd_store =
        new clouddrive::CloudDriveStore(shared, std::move(api_uptr), sopts);
    auto *executor =
        new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    BackgroundVCpuEnv bg_env;
    bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
    bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.readonly = readonly;
    fs_opts.temp_dir = tmp + (readonly ? "/stg_ro" : (inject_fail ? "/stg_fail" : "/stg_rw"));
    fs::create_directories(fs_opts.temp_dir);
    fs_opts.temp_dir_free_bytes = 0;
    fs_opts.enable_admin_server = false;

    {
      OssFs ossfs(fs_opts, bg_env);
      ASSERT_EQ(ossfs.init(), 0);

      uint64_t nid_full = 0;
      struct stat st {};
      ASSERT_EQ(ossfs.lookup(1, "full.txt", &nid_full, &st), 0);
      EXPECT_EQ(st.st_size, 16);

      if (readonly) {
        // 1) Read-only mount rejects O_TRUNC with -EROFS and preserves data.
        void *fh = nullptr;
        bool kc = false;
        EXPECT_EQ(ossfs.open(nid_full, O_WRONLY | O_TRUNC, &fh, &kc), -EROFS);
        EXPECT_EQ(fh, nullptr);
        EXPECT_EQ(api->blobs_["id-full"], "0123456789ABCDEF");
      } else if (!inject_fail) {
        // 2) O_TRUNC on an existing 0-byte empty file succeeds cleanly.
        uint64_t nid_empty = 0;
        ASSERT_EQ(ossfs.lookup(1, "empty.txt", &nid_empty, &st), 0);
        EXPECT_EQ(st.st_size, 0);
        void *fh = nullptr;
        bool kc = false;
        ASSERT_EQ(ossfs.open(nid_empty, O_WRONLY | O_TRUNC, &fh, &kc), 0);
        ASSERT_NE(fh, nullptr);
        EXPECT_EQ(ossfs.flush(nid_empty, fh), 0);
        EXPECT_EQ(ossfs.release(nid_empty, fh), 0);
        ASSERT_EQ(ossfs.getattr(nid_empty, &st), 0);
        EXPECT_EQ(st.st_size, 0);
      } else {
        // 3) O_TRUNC + overwrite upload failure aborts cleanly without
        //    corrupting the remote object.
        void *fh = nullptr;
        bool kc = false;
        int or_rc = ossfs.open(nid_full, O_WRONLY | O_TRUNC, &fh, &kc);
        if (or_rc == 0) {
          ASSERT_NE(fh, nullptr);
          const char *msg = "NEWDATA";
          ssize_t wr = ossfs.write(nid_full, fh, msg, 7, 0);
          int fl = ossfs.flush(nid_full, fh);
          int rel = ossfs.release(nid_full, fh);
          EXPECT_TRUE(wr < 0 || fl < 0 || rel < 0);
        } else {
          EXPECT_LT(or_rc, 0);
        }
        EXPECT_EQ(api->blobs_["id-full"], "0123456789ABCDEF");
      }
    }

    delete bg_env.bg_obj_store_env;
  };

  run_scenario(/*readonly=*/true, /*inject_fail=*/false);
  run_scenario(/*readonly=*/false, /*inject_fail=*/false);
  run_scenario(/*readonly=*/false, /*inject_fail=*/true);

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Ch20_P0_5_AccessUmaskAndIdmapPermissions) {
  // 1) Capability negotiation: FUSE_CAP_ALLOW_IDMAP is strictly gated on
  //    allow_idmap (default_permissions), and FUSE_CAP_DONT_MASK on dont_mask.
  {
    auto *ops = get_fuse_ll_oper();
    ASSERT_NE(ops, nullptr);
    struct PaddedConnInfo {
      struct fuse_conn_info conn {};
      uint8_t session_tail[4096] = {};
    };
    FuseLLOptions opts;
    opts.mountpoint.clear();
    opts.atomic_o_trunc = true;
    opts.writeback_cache = false;
    opts.allow_idmap = true;
    opts.dont_mask = true;
    opts.skip_access = true;
    opts.io_uring = FuseIoUringMode::kOff;
    opts.passthrough = false;
    set_fuse_ll_options(opts);
    PaddedConnInfo padded;
    padded.conn.proto_major = 7;
    padded.conn.proto_minor = 42;
#ifdef FUSE_CAP_PASSTHROUGH
    padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
    padded.conn.capable = 0xFFFFFFFFU;
#endif
    ops->init(nullptr, &padded.conn);
    auto caps_on = get_fuse_negotiated_caps();
#ifdef FUSE_CAP_ALLOW_IDMAP
    EXPECT_TRUE(caps_on.allow_idmap);
#endif
#ifdef FUSE_CAP_DONT_MASK
    EXPECT_TRUE(caps_on.dont_mask);
#endif
    EXPECT_TRUE(caps_on.skip_access);
    ops->destroy(nullptr);

    opts.allow_idmap = false;
    opts.dont_mask = false;
    set_fuse_ll_options(opts);
    padded = PaddedConnInfo{};
    padded.conn.proto_major = 7;
    padded.conn.proto_minor = 42;
#ifdef FUSE_CAP_PASSTHROUGH
    padded.conn.capable_ext = 0xFFFFFFFFFFFFFFFFULL;
#else
    padded.conn.capable = 0xFFFFFFFFU;
#endif
    ops->init(nullptr, &padded.conn);
    auto caps_off = get_fuse_negotiated_caps();
    EXPECT_FALSE(caps_off.allow_idmap);
    EXPECT_FALSE(caps_off.dont_mask);
    EXPECT_TRUE(caps_off.skip_access);
    ops->destroy(nullptr);
  }

  // 2) OssFs with explicit umask=0077 (matching FUSE_CAP_DONT_MASK) masks
  //    file/dir creation modes accurately regardless of caller umask, and
  //    readonly enforcement holds under skip_access=true.
  std::string tmp = make_temp_dir("p0_5_perm");
  class PermMockApi : public FuseEvoMockApi {
   public:
    int create_folder(const std::string &parent_id, std::string_view name,
                      clouddrive::DriveItem *out) override {
      out->id = "dir-1";
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = true;
      out->mtime = {1700000000, 0};
      out->version = "dv1";
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      out->id = "file-1";
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = false;
      out->size = src ? src->size() : 0;
      out->mtime = {1700000000, 0};
      out->version = "fv1";
      return 0;
    }
  };

  auto make_fs = [&](bool readonly, bool has_umask, mode_t umask_val) {
    clouddrive::CloudDriveConfig cfg;
    cfg.provider = clouddrive::Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    cfg.fast_list = false;
    cfg.change_poll_interval_sec = 0;
    cfg.persist_meta_cache = false;
    cfg.async_writeback = false;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
    ObjStoreOptions sopts;
    sopts.cloud_drive_shared = shared;
    auto *cd_store = new clouddrive::CloudDriveStore(
        shared, std::make_unique<PermMockApi>(), sopts);
    auto *executor =
        new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    BackgroundVCpuEnv bg_env;
    bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
    bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.readonly = readonly;
    fs_opts.has_umask = has_umask;
    fs_opts.umask = umask_val;
    fs_opts.temp_dir = tmp + (readonly ? "/stg_ro" : "/stg_umask");
    fs::create_directories(fs_opts.temp_dir);
    fs_opts.temp_dir_free_bytes = 0;
    fs_opts.enable_admin_server = false;
    return std::make_pair(fs_opts, bg_env);
  };

  {
    auto [fs_opts, bg_env] = make_fs(/*readonly=*/false, /*has_umask=*/true,
                                     /*umask_val=*/0077);
    {
      OssFs ossfs(fs_opts, bg_env);
      ASSERT_EQ(ossfs.init(), 0);

      uint64_t fnid = 0;
      struct stat fst {};
      void *fh = nullptr;
      ASSERT_EQ(ossfs.creat(1, "secret.txt", O_RDWR | O_CREAT, 0666, 0, 0,
                            /*caller_umask=*/0022, &fnid, &fst, &fh),
                0);
      EXPECT_EQ(fst.st_mode & 0777, 0600u);
      ASSERT_EQ(ossfs.flush(fnid, fh), 0);
      ASSERT_EQ(ossfs.release(fnid, fh), 0);

      uint64_t dnid = 0;
      struct stat dst {};
      ASSERT_EQ(ossfs.mkdir(1, "privdir", 0777, 0, 0, /*caller_umask=*/0022,
                            &dnid, &dst),
                0);
      EXPECT_EQ(dst.st_mode & 0777, 0700u);
    }
    delete bg_env.bg_obj_store_env;
  }

  {
    auto [fs_opts, bg_env] = make_fs(/*readonly=*/true, /*has_umask=*/false, 0);
    {
      OssFs ossfs(fs_opts, bg_env);
      ASSERT_EQ(ossfs.init(), 0);

      uint64_t fnid = 0;
      struct stat fst {};
      void *fh = nullptr;
      EXPECT_EQ(ossfs.creat(1, "blocked.txt", O_RDWR | O_CREAT, 0644, 0, 0,
                            0022, &fnid, &fst, &fh),
                -EROFS);
      uint64_t dnid = 0;
      struct stat dst {};
      EXPECT_EQ(ossfs.mkdir(1, "blocked_dir", 0755, 0, 0, 0022, &dnid, &dst),
                -EROFS);
      EXPECT_EQ(ossfs.unlink(1, "blocked.txt"), -EROFS);
    }
    delete bg_env.bg_obj_store_env;
  }

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, Batch1_C6_MutatingOpenReservationBlocksRoPassthrough) {
  FusePassthroughTracker tracker;
  std::vector<int32_t> closed_bids;
  auto close_cb = [&](int32_t bid) { closed_bids.push_back(bid); };
  tracker.set_idle_pool_capacity(8, close_cb);

  // 1) Attach RO passthrough, then release into idle pool.
  int32_t bid1 = 0;
  ASSERT_TRUE(tracker.try_attach(
      42, 1001, "v1",
      [](int32_t *out, int *) {
        *out = 77;
        return true;
      },
      close_cb, &bid1, /*is_write_pt=*/false));
  EXPECT_EQ(bid1, 77);
  tracker.on_release(1001, close_cb, /*allow_pool=*/true);
  EXPECT_EQ(tracker.stats().pooled_backing_ids, 1u);

  // 2) Mutating open reservation evicts idle pooled RO backing_id and blocks
  //    concurrent RO passthrough attach & reuse.
  ASSERT_TRUE(tracker.try_reserve_mutating_open(42, close_cb));
  ASSERT_EQ(closed_bids.size(), 1u);
  EXPECT_EQ(closed_bids[0], 77);

  int32_t ro_bid = 0;
  bool conflict = false;
  EXPECT_FALSE(tracker.try_attach(
      42, 1002, "v1",
      [](int32_t *out, int *) {
        *out = 88;
        return true;
      },
      close_cb, &ro_bid, /*is_write_pt=*/false, &conflict));
  EXPECT_FALSE(conflict);
  EXPECT_EQ(ro_bid, 0);
  EXPECT_FALSE(tracker.try_reuse_active_ro(42, 1002, "v1", &ro_bid));

  // 3) Single mutating reservation allows write-passthrough; a second
  //    concurrent mutating reservation suppresses write-passthrough so both
  //    mutating opens can share non-passthrough safely without EBUSY.
  ASSERT_TRUE(tracker.try_reserve_mutating_open(42, close_cb));
  int32_t w_bid = 0;
  EXPECT_FALSE(tracker.try_attach(
      42, 1003, "wv1",
      [](int32_t *out, int *) {
        *out = 99;
        return true;
      },
      close_cb, &w_bid, /*is_write_pt=*/true, &conflict));
  EXPECT_FALSE(conflict);
  ASSERT_TRUE(tracker.try_register_non_passthrough(42, 1003, close_cb));
  tracker.release_mutating_open_reservation(42);
  tracker.release_mutating_open_reservation(42);
  tracker.on_release(1003, close_cb, /*allow_pool=*/false);

  // 4) Active RO passthrough rejects try_reserve_mutating_open until released.
  int32_t bid2 = 0;
  ASSERT_TRUE(tracker.try_attach(
      42, 1004, "v2",
      [](int32_t *out, int *) {
        *out = 105;
        return true;
      },
      close_cb, &bid2, /*is_write_pt=*/false));
  EXPECT_FALSE(tracker.try_reserve_mutating_open(42, close_cb));
  tracker.on_release(1004, close_cb, /*allow_pool=*/false);
  ASSERT_TRUE(tracker.try_reserve_mutating_open(42, close_cb));
  tracker.release_mutating_open_reservation(42);
}

TEST(FuseEvolutionTest, Batch1_C5_C8_C9_C11_C12_VfsCriticalRegressions) {
  std::string tmp = make_temp_dir("batch1_vfs");
  ASSERT_FALSE(tmp.empty());
  DEFER({
    std::error_code ec;
    fs::remove_all(tmp, ec);
  });

  class VfsBatch1MockApi : public FuseEvoMockApi {
   public:
    int get_item(const std::string &id, clouddrive::DriveItem *out) override {
      std::lock_guard<std::mutex> lk(mu);
      if (id == "root") return get_root(out);
      auto it = items_by_id.find(id);
      if (it != items_by_id.end()) {
        *out = it->second;
        return 0;
      }
      return -ENOENT;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      std::lock_guard<std::mutex> lk(mu);
      out->clear();
      for (const auto &kv : items_by_id) {
        if (kv.second.parent_id == parent_id && kv.second.name == name) {
          out->push_back(kv.second);
        }
      }
      return 0;
    }
    int list_children(const std::string &parent_id,
                      std::vector<clouddrive::DriveItem> *out,
                      std::string *page_token, int = 0) override {
      std::lock_guard<std::mutex> lk(mu);
      out->clear();
      if (page_token) page_token->clear();
      for (const auto &kv : items_by_id) {
        if (kv.second.parent_id == parent_id) out->push_back(kv.second);
      }
      return 0;
    }
    int create_folder(const std::string &parent_id, std::string_view name,
                      clouddrive::DriveItem *out) override {
      std::lock_guard<std::mutex> lk(mu);
      std::string id = "dir-" + std::to_string(++seq);
      clouddrive::DriveItem it{id, std::string(name), parent_id, true, 0,
                               {1700000000, 0}, "dv" + std::to_string(seq)};
      items_by_id[id] = it;
      *out = it;
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      std::string body;
      if (src && src->size() > 0 && src->size() <= 1024 * 1024) {
        body.resize(static_cast<size_t>(src->size()));
        ssize_t n = src->pread(body.data(), body.size(), 0);
        if (n >= 0) body.resize(static_cast<size_t>(n));
      }
      std::lock_guard<std::mutex> lk(mu);
      std::string id = "file-" + std::to_string(++seq);
      clouddrive::DriveItem it{id,
                               std::string(name),
                               parent_id,
                               false,
                               src ? src->size() : 0,
                               {1700000000, 0},
                               "fv" + std::to_string(seq)};
      items_by_id[id] = it;
      uploaded_names.push_back(std::string(name));
      uploaded_bodies[std::string(name)] = body;
      *out = it;
      return 0;
    }
    int upload_replace(const clouddrive::DriveItem &item,
                       clouddrive::UploadSource *src,
                       clouddrive::DriveItem *out,
                       clouddrive::UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      std::string body;
      if (src && src->size() > 0 && src->size() <= 1024 * 1024) {
        body.resize(static_cast<size_t>(src->size()));
        ssize_t n = src->pread(body.data(), body.size(), 0);
        if (n >= 0) body.resize(static_cast<size_t>(n));
      }
      std::lock_guard<std::mutex> lk(mu);
      clouddrive::DriveItem upd = item;
      upd.size = src ? src->size() : 0;
      upd.version = "fv" + std::to_string(++seq);
      items_by_id[upd.id] = upd;
      uploaded_names.push_back(upd.name);
      uploaded_bodies[upd.name] = body;
      *out = upd;
      return 0;
    }
    int move(const clouddrive::DriveItem &item,
             const std::string &new_parent_id, std::string_view new_name,
             clouddrive::DriveItem *out) override {
      std::lock_guard<std::mutex> lk(mu);
      clouddrive::DriveItem upd = item;
      upd.parent_id = new_parent_id;
      upd.name = std::string(new_name);
      items_by_id[upd.id] = upd;
      *out = upd;
      return 0;
    }
    int remove(const clouddrive::DriveItem &item) override {
      std::lock_guard<std::mutex> lk(mu);
      items_by_id.erase(item.id);
      return 0;
    }
    std::mutex mu;
    int seq = 0;
    std::unordered_map<std::string, clouddrive::DriveItem> items_by_id;
    std::vector<std::string> uploaded_names;
    std::unordered_map<std::string, std::string> uploaded_bodies;
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  auto api_ptr = std::make_unique<VfsBatch1MockApi>();
  auto *raw_api = api_ptr.get();
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_ptr), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // C11: O_TMPFILE anchored to immortal mp_inode_ survives rmdir(parent) +
    // forget(parent) cleanly without dangling parent pointer or handle drift.
    uint64_t sub_nid = 0;
    struct stat sub_st {};
    ASSERT_EQ(ossfs.mkdir(1, "tmp_parent", 0755, 0, 0, 0, &sub_nid, &sub_st),
              0);
    uint64_t tmp_nid = 0;
    struct stat tmp_st {};
    void *tmp_fh = nullptr;
    ASSERT_EQ(ossfs.tmpfile(sub_nid, O_RDWR, 0600, 0, 0, 0, &tmp_nid, &tmp_st,
                            &tmp_fh),
              0);
    ASSERT_EQ(ossfs.rmdir(1, "tmp_parent"), 0);
    ASSERT_EQ(ossfs.forget(sub_nid, 1), 0);
    const char *msg = "hello-tmpfile";
    ASSERT_EQ(ossfs.write(tmp_nid, tmp_fh, msg, strlen(msg), 0),
              static_cast<ssize_t>(strlen(msg)));
    ASSERT_EQ(ossfs.release(tmp_nid, tmp_fh), 0);
    ASSERT_EQ(ossfs.forget(tmp_nid, 1), 0);

    // C8 + C9: Write-passthrough copy_file_range returns -EOPNOTSUPP, and
    // renaming a write-passthrough file before flush uploads to the NEW path.
    uint64_t src_nid = 0, pt_nid = 0;
    struct stat st1 {}, st2 {};
    void *src_fh = nullptr, *pt_fh = nullptr;
    ASSERT_EQ(ossfs.creat(1, "src_cfr.bin", O_RDWR | O_CREAT, 0644, 0, 0, 0,
                          &src_nid, &st1, &src_fh),
              0);
    ASSERT_EQ(ossfs.write(src_nid, src_fh, "abcd", 4, 0), 4);
    ASSERT_EQ(ossfs.flush(src_nid, src_fh), 0);

    ASSERT_EQ(ossfs.creat(1, "old_pt.bin", O_RDWR | O_CREAT, 0644, 0, 0, 0,
                          &pt_nid, &st2, &pt_fh),
              0);
    int bfd = -1;
    std::string bver;
    ASSERT_EQ(ossfs.try_open_write_passthrough_backing_fd(
                  pt_nid, pt_fh, O_RDWR | O_CREAT, &bfd, &bver),
              0);
    ASSERT_GE(bfd, 0);

    // C8: Server-side copy_file_range must decline when dst has write-pt.
    EXPECT_EQ(ossfs.copy_file_range(src_nid, 0, src_fh, pt_nid, 0, pt_fh, 4, 0),
              -EOPNOTSUPP);

    // C9: Rename while write-passthrough is active, write directly to backing
    // fd (bypassing FUSE pwrite), then flush_all_dirty_inodes() -> must upload
    // to "new_pt.bin", NOT "old_pt.bin".
    ASSERT_EQ(ossfs.rename(1, "old_pt.bin", 1, "new_pt.bin", 0), 0);
    const char *pt_data = "passthrough-after-rename!";
    ASSERT_EQ(::pwrite(bfd, pt_data, strlen(pt_data), 0),
              static_cast<ssize_t>(strlen(pt_data)));
    ::close(bfd);
    ASSERT_EQ(ossfs.flush_all_dirty_inodes(), 0);
    {
      std::lock_guard<std::mutex> lk(raw_api->mu);
      EXPECT_EQ(raw_api->uploaded_bodies["new_pt.bin"], pt_data);
    }

    ASSERT_EQ(ossfs.release(pt_nid, pt_fh), 0);
    ASSERT_EQ(ossfs.release(src_nid, src_fh), 0);

    // C12: Sparse ftruncate > 8 MiB on a newly created file flushes cleanly via
    // sparse staging without allocating stream_buf to full size.
    uint64_t sp_nid = 0;
    struct stat sp_st {};
    void *sp_fh = nullptr;
    ASSERT_EQ(ossfs.creat(1, "sparse_big.bin", O_RDWR | O_CREAT, 0644, 0, 0, 0,
                          &sp_nid, &sp_st, &sp_fh),
              0);
    struct stat trunc_st {};
    trunc_st.st_size = 16LL * 1024 * 1024;
    ASSERT_EQ(ossfs.setattr(sp_nid, &trunc_st, FUSE_SET_ATTR_SIZE, nullptr), 0);
    ASSERT_EQ(ossfs.flush(sp_nid, sp_fh), 0);
    ASSERT_EQ(ossfs.release(sp_nid, sp_fh), 0);

    // C5: Idempotent detach_fuse_session() before destruction.
    ossfs.detach_fuse_session();
    ossfs.detach_fuse_session();
  }
  delete bg_env.bg_obj_store_env;
}

TEST(FuseEvolutionTest,
     Batch1_C13_UdsServerRejectsMalformedAndOversizedFrames) {
  std::string tmp = make_temp_dir("batch1_uds");
  ASSERT_FALSE(tmp.empty());
  DEFER({
    std::error_code ec;
    fs::remove_all(tmp, ec);
  });
  const std::string sock_path = tmp + "/admin.sock";

  std::atomic<bool> ready{false};
  std::atomic<bool> stop{false};
  std::atomic<int> valid_calls{0};

  std::thread srv_th([&]() {
    photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    auto *srv = Admin::create_uds_server(
        sock_path, [&](std::string_view action, std::string_view param) {
          valid_calls.fetch_add(1);
          return std::string(action) + ":" + std::string(param);
        });
    ASSERT_NE(srv, nullptr);
    ASSERT_EQ(srv->start_loop(), 0);
    ready.store(true, std::memory_order_release);
    while (!stop.load(std::memory_order_acquire)) {
      photon::thread_usleep(10 * 1000);
    }
    Admin::destroy_uds_server(srv);
    ::unlink(sock_path.c_str());
  });

  for (int i = 0; i < 200 && !ready.load(std::memory_order_acquire); ++i) {
    ::usleep(10 * 1000);
  }
  ASSERT_TRUE(ready.load(std::memory_order_acquire));

  // Verify socket permissions are restricted to owner (0600).
  struct stat st {};
  ASSERT_EQ(::stat(sock_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);

  auto send_raw = [&](const char *bytes, size_t len) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
    ASSERT_EQ(::connect(fd, reinterpret_cast<struct sockaddr *>(&addr),
                        sizeof(addr)),
              0);
    if (len > 0) {
      size_t off = 0;
      while (off < len) {
        ssize_t wn = ::write(fd, bytes + off, len - off);
        if (wn < 0) {
          if (errno == EINTR) continue;
          EXPECT_TRUE(errno == EPIPE || errno == ECONNRESET) << errno;
          break;
        }
        if (wn == 0) break;
        off += static_cast<size_t>(wn);
      }
    }
    ::close(fd);
  };

  // Send immediate EOF, malformed header, negative length, and >64 KiB header.
  send_raw(nullptr, 0);
  const char bad_alpha[10] = {'a', 'b', 'c', 0, 0, 0, 0, 0, 0, 0};
  send_raw(bad_alpha, sizeof(bad_alpha));
  const char bad_neg[10] = {'-', '5', 0, 0, 0, 0, 0, 0, 0, 0};
  send_raw(bad_neg, sizeof(bad_neg));
  const char bad_huge[10] = {'9', '9', '9', '9', '9', '9', '9', '9', '9', 0};
  send_raw(bad_huge, sizeof(bad_huge));

  // Valid client request must still succeed cleanly after hostile probes.
  std::string reply;
  std::thread cli_th([&]() {
    photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    Admin::send_uds_request(sock_path, "ping", "ok", reply);
  });
  cli_th.join();
  EXPECT_EQ(reply, "ping:ok");
  EXPECT_EQ(valid_calls.load(), 1);

  stop.store(true, std::memory_order_release);
  srv_th.join();
}

TEST(FuseEvolutionTest,
     Batch2_H2_ApplyMemLimitPreservesUploadConcurrencyForRandomWrite) {
  // 1) Bounded prefetch_chunks (8 * 8 MiB = 64 MiB) on a 2 GiB random-write
  //    mount must NOT crush upload_concurrency from 8 down to 1.
  OssFsOptions opts;
  opts.temp_dir = "/tmp/ossfs2_b2_stg";
  opts.prefetch_chunks = 8;
  opts.prefetch_concurrency = 256;
  opts.upload_concurrency = 8;
  opts.upload_buffer_size = 8ULL << 20;
  ASSERT_EQ(OssFsOptions::apply_mem_limit(&opts, 2ULL << 30, 0.6), 0);
  EXPECT_EQ(opts.upload_concurrency, 8U);

  // 2) Even with auto prefetch_chunks=0 on a tight 1 GiB random-write mount,
  //    disk-staged random write keeps the floor of 8 concurrent uploads.
  OssFsOptions tight;
  tight.temp_dir = "/tmp/ossfs2_b2_stg";
  tight.prefetch_chunks = 0;
  tight.prefetch_concurrency = 256;
  tight.upload_concurrency = 8;
  tight.upload_buffer_size = 8ULL << 20;
  ASSERT_EQ(OssFsOptions::apply_mem_limit(&tight, 1ULL << 30, 0.6), 0);
  EXPECT_EQ(tight.upload_concurrency, 8U);
}

TEST(FuseEvolutionTest, Batch2_H4_H6_H7_LockFreeReadAndDeepPathStackOverflow) {
  std::string tmp = make_temp_dir("batch2_vfs");
  ASSERT_FALSE(tmp.empty());
  DEFER({
    std::error_code ec;
    fs::remove_all(tmp, ec);
  });

  class DeepReadMockApi : public FuseEvoMockApi {
   public:
    int get_item(const std::string &id, clouddrive::DriveItem *out) override {
      if (id == "root") return get_root(out);
      auto it = items.find(id);
      if (it == items.end()) return -ENOENT;
      *out = it->second;
      return 0;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      out->clear();
      for (const auto &kv : items) {
        if (kv.second.parent_id == parent_id && kv.second.name == name) {
          out->push_back(kv.second);
        }
      }
      return 0;
    }
    int create_folder(const std::string &parent_id, std::string_view name,
                      clouddrive::DriveItem *out) override {
      std::string id = "d" + std::to_string(++seq);
      clouddrive::DriveItem d{id, std::string(name), parent_id, true, 0,
                              {1700000000, 0}, "dv" + std::to_string(seq)};
      items[id] = d;
      *out = d;
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      std::string body(src ? src->size() : 0, '\0');
      if (src && !body.empty()) src->pread(body.data(), body.size(), 0);
      std::string id = "f" + std::to_string(++seq);
      clouddrive::DriveItem f{id, std::string(name), parent_id, false,
                              body.size(), {1700000000, 0},
                              "fv" + std::to_string(seq)};
      items[id] = f;
      bodies[id] = body;
      *out = f;
      return 0;
    }
    ssize_t download(const clouddrive::DriveItem &item, uint64_t offset,
                     uint64_t size, clouddrive::ResponseSink *sink) override {
      auto it = bodies.find(item.id);
      if (it == bodies.end() || offset >= it->second.size()) return 0;
      size_t n = std::min<size_t>(size, it->second.size() - offset);
      return sink->write(it->second.data() + offset, n);
    }
    int seq = 0;
    std::unordered_map<std::string, clouddrive::DriveItem> items;
    std::unordered_map<std::string, std::string> bodies;
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.fast_list = false;
  cfg.change_poll_interval_sec = 0;
  cfg.persist_meta_cache = false;
  cfg.async_writeback = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store = new clouddrive::CloudDriveStore(
      shared, std::make_unique<DeepReadMockApi>(), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // Build a 36-level deep directory chain (> kStackDepth=32) to exercise
    // both the stack path fast-path and overflow_nodes path in inode_ref.cpp.
    uint64_t cur = 1;
    for (int d = 0; d < 36; ++d) {
      uint64_t next_id = 0;
      struct stat dst {};
      std::string dname = "l" + std::to_string(d);
      ASSERT_EQ(ossfs.mkdir(cur, dname, 0755, 0, 0, 0, &next_id, &dst), 0);
      cur = next_id;
    }

    // Create, flush, reopen RO, and read via unlocked OssRandWriterCachedReader
    // path (H4) + deferred initial cache block allocation (H7).
    uint64_t fnid = 0;
    struct stat fst {};
    void *wfh = nullptr;
    ASSERT_EQ(ossfs.creat(cur, "deep_leaf.bin", O_RDWR | O_CREAT, 0644, 0, 0, 0,
                          &fnid, &fst, &wfh),
              0);
    const std::string data = "Batch2_H4_H6_H7_deep_leaf_payload_ok!";
    ASSERT_EQ(ossfs.write(fnid, wfh, data.data(), data.size(), 0),
              static_cast<ssize_t>(data.size()));
    ASSERT_EQ(ossfs.flush(fnid, wfh), 0);
    ASSERT_EQ(ossfs.release(fnid, wfh), 0);

    void *rfh = nullptr;
    bool keep_cache = false;
    ASSERT_EQ(ossfs.open(fnid, O_RDONLY, &rfh, &keep_cache), 0);
    std::string out(data.size(), '\0');
    ASSERT_EQ(ossfs.read_into(fnid, rfh, out.data(), out.size(), 0),
              static_cast<ssize_t>(data.size()));
    EXPECT_EQ(out, data);
    ASSERT_EQ(ossfs.release(fnid, rfh), 0);
  }
  delete bg_env.bg_obj_store_env;
}

TEST(FuseEvolutionTest,
     VirtioNotifyQueueWiredToOssFsRemoteInvalidationAndDelete) {
  namespace fs = std::filesystem;
  std::string tmp = make_temp_dir("virtio_notify_wiring");

  class RecordingNotifyTransport : public IFuseTransport {
   public:
    FuseTransportKind transport_kind() const override {
      return FuseTransportKind::kVhostUser;
    }
    std::string transport_endpoint() const override { return "/tmp/mock.sock"; }
    bool running() const override { return true; }
    void stop() override {}
    FuseTransportStats transport_stats() const override { return {}; }
    bool notification_queue_enabled() const override { return enabled; }
    bool notify_inval_inode(uint64_t nodeid, int64_t off,
                            int64_t len) override {
      std::lock_guard<std::mutex> lk(mu);
      inval_inodes.push_back({nodeid, off, len});
      return true;
    }
    bool notify_inval_entry(uint64_t parent, std::string_view name) override {
      std::lock_guard<std::mutex> lk(mu);
      inval_entries.push_back({parent, std::string(name)});
      return true;
    }
    bool notify_delete(uint64_t parent, uint64_t child,
                       std::string_view name) override {
      std::lock_guard<std::mutex> lk(mu);
      deleted_entries.push_back({parent, child, std::string(name)});
      return true;
    }

    bool enabled = true;
    std::mutex mu;
    std::vector<std::tuple<uint64_t, int64_t, int64_t>> inval_inodes;
    std::vector<std::pair<uint64_t, std::string>> inval_entries;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> deleted_entries;
  };

  auto api = std::make_unique<FuseEvoMockApi>();
  api->file_item_.id = "item-report";
  api->file_item_.name = "report.txt";
  api->file_item_.is_dir = false;
  api->file_item_.size = 11;
  api->file_item_.etag = "v1";
  api->file_data_ = "hello-world";

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.journal_dir = tmp + "/jrn";
  cfg.read_cache_dir = tmp + "/rc";
  cfg.meta_cache_path = tmp + "/meta.bin";
  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  RecordingNotifyTransport tr;
  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);
    EXPECT_FALSE(ossfs.has_virtio_notify_transport());

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(ossfs.lookup(1, "report.txt", &nid, &st), 0);
    ASSERT_GT(nid, 1u);

    // Without fuse_se_ or Virtio transport, notify_kernel_delete -> -ENOTCONN.
    EXPECT_EQ(ossfs.notify_kernel_delete(1, nid, "report.txt"), -ENOTCONN);

    // Attach IFuseTransport with Notification Queue active (fuse_se_ == nullptr).
    ossfs.set_fuse_transport(&tr);
    EXPECT_TRUE(ossfs.has_virtio_notify_transport());

    // 1. Remote modification triggers INVAL_INODE (file + root dir) & INVAL_ENTRY.
    ossfs.invalidate_cloud_drive_paths({"report.txt"});
    {
      std::lock_guard<std::mutex> lk(tr.mu);
      bool saw_file_inval = false;
      bool saw_root_inval = false;
      for (const auto &tup : tr.inval_inodes) {
        if (std::get<0>(tup) == nid) saw_file_inval = true;
        if (std::get<0>(tup) == 1u) saw_root_inval = true;
      }
      EXPECT_TRUE(saw_file_inval);
      EXPECT_TRUE(saw_root_inval);
      bool saw_entry_inval = false;
      for (const auto &pr : tr.inval_entries) {
        if (pr.first == 1u && pr.second == "report.txt") saw_entry_inval = true;
      }
      EXPECT_TRUE(saw_entry_inval);
    }

    // 2. Direct delete notification routes through FUSE_NOTIFY_DELETE.
    EXPECT_EQ(ossfs.notify_kernel_delete(1, nid, "report.txt"), 0);
    {
      std::lock_guard<std::mutex> lk(tr.mu);
      ASSERT_EQ(tr.deleted_entries.size(), 1u);
      EXPECT_EQ(std::get<0>(tr.deleted_entries[0]), 1u);
      EXPECT_EQ(std::get<1>(tr.deleted_entries[0]), nid);
      EXPECT_EQ(std::get<2>(tr.deleted_entries[0]), "report.txt");
    }

    // 3. Detaching transport cleanly disables notification dispatch.
    ossfs.detach_fuse_transport();
    EXPECT_FALSE(ossfs.has_virtio_notify_transport());
    EXPECT_EQ(ossfs.notify_kernel_delete(1, nid, "report.txt"), -ENOTCONN);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest,
     GoogleDriveRemoteChangeEvictionUsesInvalEntryNotNotifyDeleteAndKeepsMode) {
  namespace fs = std::filesystem;
  std::string tmp = make_temp_dir("gd_sdead_mode");

  class RecordingNotifyTransport : public IFuseTransport {
   public:
    FuseTransportKind transport_kind() const override {
      return FuseTransportKind::kVhostUser;
    }
    std::string transport_endpoint() const override { return "/tmp/mock.sock"; }
    bool running() const override { return true; }
    void stop() override {}
    FuseTransportStats transport_stats() const override { return {}; }
    bool notification_queue_enabled() const override { return true; }
    bool notify_inval_inode(uint64_t nodeid, int64_t off,
                            int64_t len) override {
      std::lock_guard<std::mutex> lk(mu);
      inval_inodes.push_back({nodeid, off, len});
      return true;
    }
    bool notify_inval_entry(uint64_t parent, std::string_view name) override {
      std::lock_guard<std::mutex> lk(mu);
      inval_entries.push_back({parent, std::string(name)});
      return true;
    }
    bool notify_delete(uint64_t parent, uint64_t child,
                       std::string_view name) override {
      std::lock_guard<std::mutex> lk(mu);
      deleted_entries.push_back({parent, child, std::string(name)});
      return true;
    }
    std::mutex mu;
    std::vector<std::tuple<uint64_t, int64_t, int64_t>> inval_inodes;
    std::vector<std::pair<uint64_t, std::string>> inval_entries;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> deleted_entries;
  };

  auto api = std::make_unique<FuseEvoMockApi>();
  api->file_item_.id = "dir-luotang";
  api->file_item_.name = "luotang.me";
  api->file_item_.is_dir = true;
  api->file_item_.size = 0;
  api->file_item_.etag = "v1";

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.journal_dir = tmp + "/jrn";
  cfg.read_cache_dir = tmp + "/rc";
  cfg.meta_cache_path = tmp + "/meta.bin";
  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.has_umask = true;
  fs_opts.umask = 0077;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  RecordingNotifyTransport tr;
  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);
    ossfs.set_fuse_transport(&tr);

    // 1. Lookup populates dir inode; then run READDIRPLUS twice (the second
    // pass updates the existing child_inode from ObjDirent whose mode()==0)
    // and verify permissions are never clobbered to 0000 (`d---------`).
    uint64_t dir_nid = 0;
    struct stat st {};
    ASSERT_EQ(ossfs.lookup(1, "luotang.me", &dir_nid, &st), 0);
    ASSERT_GT(dir_nid, 1u);
    ASSERT_NE(st.st_mode & 07777, 0u);

    for (int pass = 0; pass < 2; ++pass) {
      struct fuse_file_info fi {};
      ASSERT_EQ(ossfs.opendir(1, &fi), 0);
      void *dh = reinterpret_cast<void *>(fi.fh);
      struct FillState {
        bool saw_dir = false;
        mode_t mode = 0;
      } fstate;
      auto filler = [](void *ctx, uint64_t /*ino*/, const char *name,
                       const struct stat *stbuf, off_t /*off*/) -> int {
        auto *fs = static_cast<FillState *>(ctx);
        if (std::string_view(name) == "luotang.me") {
          fs->saw_dir = true;
          fs->mode = stbuf->st_mode;
        }
        return 0;
      };
      auto never_interrupted = [](void *) -> int { return 0; };
      ASSERT_EQ(ossfs.readdir(1, 0, dh, filler, &fstate, never_interrupted,
                              true, nullptr),
                0);
      ASSERT_EQ(ossfs.releasedir(1, dh), 0);
      ASSERT_TRUE(fstate.saw_dir);
      EXPECT_TRUE(S_ISDIR(fstate.mode));
      EXPECT_NE(fstate.mode & 07777, 0u);
    }

    // 2. Simulate Google Drive change-feed eviction (`provider_allows_dups`
    // evicts the cached entry so try_is_cached_present("/luotang.me") == 0).
    // invalidate_cloud_drive_paths MUST emit INVAL_ENTRY (never NOTIFY_DELETE,
    // which would mark kernel inode S_DEAD while dir_nid stays live).
    clouddrive::DriveChange ch;
    ch.item_id = "dir-luotang";
    ch.parent_id = "root";
    ch.deleted = false;
    ch.has_item = true;
    ch.item.id = "dir-luotang";
    ch.item.name = "luotang.me";
    ch.item.is_dir = true;
    std::vector<std::string> changed;
    shared->id_cache->apply_remote_change(ch, /*provider_allows_dups=*/true,
                                          &changed);
    ASSERT_EQ(cd_store->try_is_cached_present("/luotang.me"), 0);

    ossfs.invalidate_cloud_drive_paths(changed.empty()
                                           ? std::vector<std::string>{"/luotang.me"}
                                           : changed);
    {
      std::lock_guard<std::mutex> lk(tr.mu);
      EXPECT_TRUE(tr.deleted_entries.empty())
          << "must not send FUSE_NOTIFY_DELETE for a live inode evicted from "
             "IdPathCache (would poison kernel inode with S_DEAD)";
      bool saw_inval_entry = false;
      for (const auto &pr : tr.inval_entries) {
        if (pr.first == 1u && pr.second == "luotang.me") {
          saw_inval_entry = true;
        }
      }
      EXPECT_TRUE(saw_inval_entry);
    }

    // 3. Regression test: remote invalidation of an uncached/deleted child
    // under `/luotang.me` MUST only refresh `/luotang.me`'s inode/readdir
    // cache and MUST NOT emit `notify_inval_entry(1, "luotang.me")` (which
    // calls `d_drop()` on live parent directories and breaks `getcwd()` with
    // `-ENOENT` for shells sitting inside `/luotang.me`).
    {
      std::lock_guard<std::mutex> lk(tr.mu);
      tr.inval_entries.clear();
      tr.inval_inodes.clear();
      tr.deleted_entries.clear();
    }
    ossfs.invalidate_cloud_drive_paths({"/luotang.me/deleted-repo"});
    {
      std::lock_guard<std::mutex> lk(tr.mu);
      EXPECT_TRUE(tr.deleted_entries.empty());
      for (const auto &pr : tr.inval_entries) {
        EXPECT_FALSE(pr.first == 1u && pr.second == "luotang.me")
            << "child-only remote change must not unhash live parent directory";
      }
      EXPECT_FALSE(tr.inval_inodes.empty())
          << "parent directory must still refresh inode/readdir cache";
    }
    ossfs.detach_fuse_transport();
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest,
     PosixCreateUtimensatOmitPreservesMtimeAndUmaskCombinesWithMountFloor) {
  namespace fs = std::filesystem;
  std::string tmp = make_temp_dir("posix_utimens_umask");

  class CreateTrackingApi : public FuseEvoMockApi {
   public:
    clouddrive::Provider provider() const override {
      return clouddrive::Provider::kOneDrive;
    }
    int find_children(const std::string & /*parent_id*/, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      out->clear();
      std::lock_guard<std::mutex> lk(mu_);
      auto it = items_.find(std::string(name));
      if (it != items_.end()) out->push_back(it->second);
      return 0;
    }
    int create_folder(const std::string &parent_id, std::string_view name,
                      clouddrive::DriveItem *out) override {
      out->id = "dir-" + std::string(name);
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = true;
      out->mtime = {::time(nullptr), 0};
      out->version = "dv1";
      std::lock_guard<std::mutex> lk(mu_);
      items_[out->name] = *out;
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      upload_new_calls.fetch_add(1, std::memory_order_relaxed);
      out->id = "file-" + std::string(name);
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = false;
      out->size = src ? src->size() : 0;
      out->mtime = {::time(nullptr), 0};
      out->version = "v1";
      std::lock_guard<std::mutex> lk(mu_);
      items_[out->name] = *out;
      return 0;
    }
    int upload_replace(const clouddrive::DriveItem &existing,
                       clouddrive::UploadSource *src,
                       clouddrive::DriveItem *out,
                       clouddrive::UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      upload_replace_calls.fetch_add(1, std::memory_order_relaxed);
      *out = existing;
      out->size = src ? src->size() : 0;
      out->version = "v2";
      return 0;
    }
    std::mutex mu_;
    std::unordered_map<std::string, clouddrive::DriveItem> items_;
    std::atomic<int> upload_new_calls{0};
    std::atomic<int> upload_replace_calls{0};
  };

  auto api_owned = std::make_unique<CreateTrackingApi>();
  auto *api_raw = api_owned.get();

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.fast_list = false;
  cfg.read_cache = false;
  cfg.async_writeback = false;
  cfg.journal_dir = tmp + "/jrn";
  cfg.meta_cache_path = tmp + "/meta.bin";
  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_owned), sopts);
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.has_umask = true;
  fs_opts.umask = 0077;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // 1. O_CREAT|O_EXCL|O_RDONLY immediately materializes the empty object;
    //    flush/release must NOT re-dirty or drift st_mtime, so utimensat with
    //    UTIME_OMIT on mtime keeps the exact creation mtime (pjdfstest utimensat/02.t).
    uint64_t nid1 = 0;
    struct stat st1 {};
    void *fh1 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "excl_empty.txt", O_CREAT | O_EXCL | O_RDONLY,
                          0644, 0, 0, /*caller_umask=*/0022, &nid1, &st1, &fh1),
              0);
    const struct timespec orig_mtime = st1.st_mtim;
    EXPECT_EQ(api_raw->upload_new_calls.load(), 1);
    ::usleep(50 * 1000);
    ASSERT_EQ(ossfs.flush(nid1, fh1), 0);
    ASSERT_EQ(ossfs.release(nid1, fh1), 0);
    EXPECT_EQ(api_raw->upload_replace_calls.load(), 0)
        << "immediate O_CREAT|O_EXCL must not re-dirty/re-upload on close";

    struct stat set_st {};
    set_st.st_atim = timespec{1900000000, 0};
    set_st.st_mtim = timespec{0, UTIME_OMIT};
    ASSERT_EQ(ossfs.setattr(nid1, &set_st, FUSE_SET_ATTR_ATIME, nullptr, 0, 0),
              0);
    EXPECT_EQ(set_st.st_atim.tv_sec, 1900000000);
    EXPECT_EQ(set_st.st_mtim.tv_sec, orig_mtime.tv_sec);
    EXPECT_EQ(set_st.st_mtim.tv_nsec, orig_mtime.tv_nsec);

    // 2. Deferred O_CREAT|O_WRONLY closed without writes also preserves exact
    //    creation mtime rather than drifting to upload-completion wall clock.
    uint64_t nid2 = 0;
    struct stat st2 {};
    void *fh2 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "deferred_empty.txt", O_CREAT | O_WRONLY, 0644, 0,
                          0, /*caller_umask=*/0022, &nid2, &st2, &fh2),
              0);
    const struct timespec orig_mtime2 = st2.st_mtim;
    ::usleep(50 * 1000);
    ASSERT_EQ(ossfs.flush(nid2, fh2), 0);
    ASSERT_EQ(ossfs.release(nid2, fh2), 0);
    struct stat set_st2 {};
    set_st2.st_atim = timespec{1900000000, 0};
    ASSERT_EQ(ossfs.setattr(nid2, &set_st2, FUSE_SET_ATTR_ATIME, nullptr, 0, 0),
              0);
    EXPECT_EQ(set_st2.st_mtim.tv_sec, orig_mtime2.tv_sec);
    EXPECT_EQ(set_st2.st_mtim.tv_nsec, orig_mtime2.tv_nsec);

    // 3. Mount --umask=0077 combines with stricter caller umask (0501):
    //    0345 & ~(0077 | 0501) = 0200 (never weakens caller umask to 0300).
    uint64_t dnid = 0;
    struct stat dst {};
    ASSERT_EQ(ossfs.mkdir(1, "strict_umask_dir", 0345, 0, 0,
                          /*caller_umask=*/0501, &dnid, &dst),
              0);
    EXPECT_EQ(dst.st_mode & 0777, 0200u);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest,
     CloudDriveSyncUploadSeedsReadCacheJournalPassthroughAndHiddenRenameNo404) {
  namespace fs = std::filesystem;
  std::string tmp = make_temp_dir("cd_perf_fixes");

  class PerfMockApi : public FuseEvoMockApi {
   public:
    clouddrive::Provider provider() const override {
      return clouddrive::Provider::kOneDrive;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      find_children_calls.fetch_add(1, std::memory_order_relaxed);
      {
        std::lock_guard<std::mutex> lk(mu_);
        queried_names.push_back(parent_id + "/" + std::string(name));
      }
      out->clear();
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      out->id = "od-item-1";
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = false;
      out->size = src ? src->size() : 0;
      out->mtime = {1700000000, 0};
      out->version = "etag-v1";
      return 0;
    }
    int upload_replace(const clouddrive::DriveItem &existing,
                       clouddrive::UploadSource *src,
                       clouddrive::DriveItem *out,
                       clouddrive::UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      *out = existing;
      out->size = src ? src->size() : 0;
      out->version = "etag-v2";
      return 0;
    }
    int move(const clouddrive::DriveItem &item, const std::string &new_parent,
             std::string_view new_name, clouddrive::DriveItem *out) override {
      *out = item;
      out->parent_id = new_parent;
      out->name = std::string(new_name);
      return 0;
    }
    ssize_t download(const clouddrive::DriveItem &, uint64_t, uint64_t,
                     clouddrive::ResponseSink *) override {
      download_calls.fetch_add(1, std::memory_order_relaxed);
      return -EIO;
    }
    std::mutex mu_;
    std::vector<std::string> queried_names;
    std::atomic<int> find_children_calls{0};
    std::atomic<int> download_calls{0};
  };

  // Part A: Sync upload seeds SparseReadCache & mount-hidden rename skips 404 probe.
  {
    auto api_owned = std::make_unique<PerfMockApi>();
    auto *api_raw = api_owned.get();

    clouddrive::CloudDriveConfig cfg;
    cfg.provider = clouddrive::Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    cfg.fast_list = false;
    cfg.async_writeback = false;
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp + "/rc_sync";
    cfg.read_cache_max_bytes = 64ULL * 1024 * 1024;
    cfg.read_cache_block_size = 64ULL * 1024;
    cfg.journal_dir = tmp + "/jrn_sync";
    cfg.meta_cache_path = tmp + "/meta_sync.bin";
    auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp + "/s1");
    ObjStoreOptions sopts;
    sopts.cloud_drive_shared = shared;
    clouddrive::CloudDriveStore store(shared, std::move(api_owned), sopts);

    std::string payload(200 * 1024, 'A');
    for (size_t i = 0; i < payload.size(); ++i) {
      payload[i] = static_cast<char>('A' + (i % 26));
    }
    struct iovec iov {
      payload.data(), payload.size()
    };
    std::string etag;
    ASSERT_EQ(store.put_object("/seeded.bin", &iov, 1, nullptr, 0600, &etag),
              static_cast<ssize_t>(payload.size()));
    EXPECT_EQ(etag, "etag-v1");

    // Immediately eligible for FUSE_PASSTHROUGH with ZERO remote downloads!
    int pt_fd = -1;
    std::string pt_ver;
    ASSERT_EQ(store.try_open_full_read_cache_fd("/seeded.bin", &pt_fd, &pt_ver),
              0);
    ASSERT_GE(pt_fd, 0);
    EXPECT_EQ(pt_ver, "etag-v1");
    std::string readback(payload.size(), '\0');
    ASSERT_EQ(::pread(pt_fd, readback.data(), readback.size(), 0),
              static_cast<ssize_t>(payload.size()));
    ::close(pt_fd);
    EXPECT_EQ(readback, payload);
    EXPECT_EQ(api_raw->download_calls.load(), 0);

    // Seed hidden parent dirs in IdPathCache (NOT complete_dirs_ -> expired TTL),
    // then rename to /.ossfs2-hidden/mnt-1/n0001-0001 with dst_exists=false.
    clouddrive::DriveItem hroot;
    hroot.id = "od-hroot";
    hroot.parent_id = "root";
    hroot.name = ".ossfs2-hidden";
    hroot.is_dir = true;
    shared->id_cache->put("/.ossfs2-hidden", hroot);
    clouddrive::DriveItem hmnt;
    hmnt.id = "od-hmnt";
    hmnt.parent_id = "od-hroot";
    hmnt.name = "mnt-1";
    hmnt.is_dir = true;
    shared->id_cache->put("/.ossfs2-hidden/mnt-1", hmnt);

    const int before_fc = api_raw->find_children_calls.load();
    ASSERT_EQ(store.rename_object("/seeded.bin",
                                  "/.ossfs2-hidden/mnt-1/n0001-0001", false,
                                  /*dst_exists=*/false),
              0);
    EXPECT_EQ(api_raw->find_children_calls.load(), before_fc)
        << "mount-scoped hidden leaf rename must skip redundant 404 probe";
  }

  // Part B: Active async_writeback journal exposes immutable local backing FD
  // directly to FUSE_PASSTHROUGH and splice before background upload finishes.
  {
    auto api_owned = std::make_unique<PerfMockApi>();
    clouddrive::CloudDriveConfig cfg;
    cfg.provider = clouddrive::Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "root";
    cfg.fast_list = false;
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 60;  // keep active in journal
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp + "/rc_async";
    cfg.read_cache_max_bytes = 64ULL * 1024 * 1024;
    cfg.journal_dir = tmp + "/jrn_async";
    cfg.meta_cache_path = tmp + "/meta_async.bin";
    auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp + "/s2");
    ObjStoreOptions sopts;
    sopts.cloud_drive_shared = shared;
    clouddrive::CloudDriveStore store(shared, std::move(api_owned), sopts);

    std::string payload(131072, 'Z');
    payload[0] = 'H';
    payload.back() = 'T';
    struct iovec iov {
      payload.data(), payload.size()
    };
    std::string etag;
    ASSERT_EQ(store.put_object("/async_hot.bin", &iov, 1, nullptr, 0600, &etag),
              static_cast<ssize_t>(payload.size()));
    ASSERT_FALSE(etag.empty());

    int pt_fd = -1;
    std::string pt_ver;
    ASSERT_EQ(
        store.try_open_full_read_cache_fd("/async_hot.bin", &pt_fd, &pt_ver),
        0);
    ASSERT_GE(pt_fd, 0);
    EXPECT_EQ(pt_ver, etag);
    std::string got(payload.size(), '\0');
    ASSERT_EQ(::pread(pt_fd, got.data(), got.size(), 0),
              static_cast<ssize_t>(payload.size()));
    ::close(pt_fd);
    EXPECT_EQ(got, payload);

    int sp_fd = -1;
    off_t sp_off = -1;
    ASSERT_EQ(store.try_get_cached_read_fd("/async_hot.bin", 4096, 8192,
                                           &sp_fd, &sp_off),
              8192);
    ASSERT_GE(sp_fd, 0);
    EXPECT_EQ(sp_off, 4096);
    ::close(sp_fd);
  }

  std::error_code ec;
  fs::remove_all(tmp, ec);
}

TEST(FuseEvolutionTest, AsyncCloudDriveWritableOExclZeroRttCreateRenameUnlink) {
  namespace fs = std::filesystem;
  std::string tmp = make_temp_dir("async_oexcl_zero_rtt");

  class GitFlowMockApi : public FuseEvoMockApi {
   public:
    clouddrive::Provider provider() const override {
      return clouddrive::Provider::kGoogleDrive;
    }
    int create_folder(const std::string &parent_id, std::string_view name,
                      clouddrive::DriveItem *out) override {
      out->id = "dir-" + std::string(name);
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = true;
      out->size = 0;
      out->mtime = {::time(nullptr), 0};
      out->version = "v1";
      std::lock_guard<std::mutex> lk(mu_);
      items_[parent_id + "/" + out->name] = *out;
      return 0;
    }
    int find_children(const std::string &parent_id, std::string_view name,
                      std::vector<clouddrive::DriveItem> *out) override {
      out->clear();
      std::lock_guard<std::mutex> lk(mu_);
      auto it = items_.find(parent_id + "/" + std::string(name));
      if (it != items_.end()) out->push_back(it->second);
      return 0;
    }
    int upload_new(const std::string &parent_id, std::string_view name,
                   clouddrive::UploadSource *src, clouddrive::DriveItem *out,
                   clouddrive::UploadSessionState * = nullptr) override {
      upload_new_calls.fetch_add(1, std::memory_order_relaxed);
      out->id = "file-" + std::string(name);
      out->parent_id = parent_id;
      out->name = std::string(name);
      out->is_dir = false;
      out->size = src ? src->size() : 0;
      out->mtime = {::time(nullptr), 0};
      out->version = "v1";
      std::lock_guard<std::mutex> lk(mu_);
      last_uploaded_name = std::string(name);
      items_[parent_id + "/" + out->name] = *out;
      return 0;
    }
    int upload_replace(const clouddrive::DriveItem &existing,
                       clouddrive::UploadSource *src,
                       clouddrive::DriveItem *out,
                       clouddrive::UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      upload_replace_calls.fetch_add(1, std::memory_order_relaxed);
      *out = existing;
      out->size = src ? src->size() : 0;
      out->version = "v2";
      return 0;
    }
    int move(const clouddrive::DriveItem &item,
             const std::string &new_parent_id,
             std::string_view new_name,
             clouddrive::DriveItem *out) override {
      rename_calls.fetch_add(1, std::memory_order_relaxed);
      *out = item;
      out->parent_id = new_parent_id;
      out->name = std::string(new_name);
      return 0;
    }
    int remove(const clouddrive::DriveItem &item) override {
      remove_calls.fetch_add(1, std::memory_order_relaxed);
      std::lock_guard<std::mutex> lk(mu_);
      items_.erase(item.parent_id + "/" + item.name);
      return 0;
    }
    int set_mtime(const clouddrive::DriveItem &item, struct timespec mtime,
                  clouddrive::DriveItem *out) override {
      set_mtime_calls.fetch_add(1, std::memory_order_relaxed);
      *out = item;
      out->mtime = mtime;
      std::lock_guard<std::mutex> lk(mu_);
      items_[item.parent_id + "/" + item.name] = *out;
      return 0;
    }
    std::mutex mu_;
    std::unordered_map<std::string, clouddrive::DriveItem> items_;
    std::string last_uploaded_name;
    std::atomic<int> upload_new_calls{0};
    std::atomic<int> upload_replace_calls{0};
    std::atomic<int> rename_calls{0};
    std::atomic<int> remove_calls{0};
    std::atomic<int> set_mtime_calls{0};
  };

  auto api_owned = std::make_unique<GitFlowMockApi>();
  auto *api_raw = api_owned.get();

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.root_folder_id = "root";
  cfg.fast_list = false;
  cfg.read_cache = false;
  cfg.async_writeback = true;
  cfg.async_writeback_delay_sec = 60;  // keep queued for 0-RTT rekey/discard
  cfg.journal_dir = tmp + "/jrn";
  cfg.meta_cache_path = tmp + "/meta.bin";
  auto shared = clouddrive::make_cloud_drive_shared(cfg, {}, tmp);
  ObjStoreOptions sopts;
  sopts.cloud_drive_shared = shared;
  auto *cd_store =
      new clouddrive::CloudDriveStore(shared, std::move(api_owned), sopts);
  EXPECT_FALSE(cd_store->supports_atomic_excl_create());
  auto *executor =
      new photon::Executor(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
  BackgroundVCpuEnv bg_env;
  bg_env.bg_obj_store_env = new BGVCpuObjStoreEnv();
  bg_env.bg_obj_store_env->add_obj_store_env(executor, cd_store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = tmp + "/stg";
  fs::create_directories(fs_opts.temp_dir);
  fs_opts.temp_dir_free_bytes = 0;
  fs_opts.enable_admin_server = false;

  {
    OssFs ossfs(fs_opts, bg_env);
    ASSERT_EQ(ossfs.init(), 0);

    // 1. git lockfile flow: O_CREAT|O_EXCL|O_RDWR -> duplicate returns -EEXIST
    //    -> write -> flush/release -> rename("index.lock" -> "index") in 0 RTT!
    uint64_t nid1 = 0;
    struct stat st1 {};
    void *fh1 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "index.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &nid1, &st1, &fh1),
              0);
    EXPECT_EQ(api_raw->upload_new_calls.load(), 0)
        << "writable O_CREAT|O_EXCL on async Google Drive must not upload 0-byte stub";

    uint64_t dup_nid = 0;
    struct stat dup_st {};
    void *dup_fh = nullptr;
    EXPECT_EQ(ossfs.creat(1, "index.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &dup_nid, &dup_st, &dup_fh),
              -EEXIST);

    const char *data = "git-index-bytes";
    ASSERT_EQ(ossfs.write(nid1, fh1, data, strlen(data), 0),
              static_cast<ssize_t>(strlen(data)));
    ASSERT_EQ(ossfs.flush(nid1, fh1), 0);
    ASSERT_EQ(ossfs.release(nid1, fh1), 0);
    ASSERT_EQ(ossfs.rename(1, "index.lock", 1, "index", 0), 0);
    EXPECT_EQ(api_raw->upload_new_calls.load(), 0);
    EXPECT_EQ(api_raw->upload_replace_calls.load(), 0);
    EXPECT_EQ(api_raw->rename_calls.load(), 0);
    EXPECT_EQ(api_raw->remove_calls.load(), 0);

    // Flushing journal commits ONLY "/index" once (zero remote traffic for ".lock").
    shared->journal->promote_all_delayed_entries();
    clouddrive::RecoveryReport rep;
    ASSERT_EQ(cd_store->recover_pending_uploads(&rep), 0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(api_raw->upload_new_calls.load(), 1);
    EXPECT_EQ(api_raw->last_uploaded_name, "index");

    // 2. Short-lived lockfile created with O_CREAT|O_EXCL and unlinked after close
    //    is discarded locally in 0 RTT (zero remote upload, zero remote trash).
    uint64_t nid2 = 0;
    struct stat st2 {};
    void *fh2 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "temp.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0, 0,
                          0022, &nid2, &st2, &fh2),
              0);
    ASSERT_EQ(ossfs.write(nid2, fh2, "tmp", 3, 0), 3);
    ASSERT_EQ(ossfs.flush(nid2, fh2), 0);
    ASSERT_EQ(ossfs.release(nid2, fh2), 0);
    ASSERT_EQ(ossfs.unlink(1, "temp.lock"), 0);
    EXPECT_EQ(api_raw->upload_new_calls.load(), 1);
    EXPECT_EQ(api_raw->remove_calls.load(), 0);
    EXPECT_FALSE(shared->journal->has_active_for_path("/temp.lock"));

    // 3. Open-then-unlink temp file (git tmp_pack_*) uses zero-RPC detached
    //    pending_create path (0 remote uploads, 0 remote deletes).
    uint64_t nid3 = 0;
    struct stat st3 {};
    void *fh3 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "tmp_pack_abc", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &nid3, &st3, &fh3),
              0);
    ASSERT_EQ(ossfs.unlink(1, "tmp_pack_abc"), 0);
    ASSERT_EQ(ossfs.write(nid3, fh3, "pack", 4, 0), 4);
    ASSERT_EQ(ossfs.flush(nid3, fh3), 0);
    ASSERT_EQ(ossfs.release(nid3, fh3), 0);
    EXPECT_EQ(api_raw->upload_new_calls.load(), 1);
    EXPECT_EQ(api_raw->remove_calls.load(), 0);

    // 4. Writable O_CREAT|O_EXCL closed empty still persists 0-byte file via journal.
    uint64_t nid4 = 0;
    struct stat st4 {};
    void *fh4 = nullptr;
    ASSERT_EQ(ossfs.creat(1, "empty_excl.txt", O_CREAT | O_EXCL | O_RDWR, 0644,
                          0, 0, 0022, &nid4, &st4, &fh4),
              0);
    ASSERT_EQ(ossfs.flush(nid4, fh4), 0);
    ASSERT_EQ(ossfs.release(nid4, fh4), 0);
    EXPECT_TRUE(shared->journal->has_active_for_path("/empty_excl.txt"));

    // 5. Same-second create -> rename -> create -> unlink -> create inside a
    //    subdirectory must NOT falsely trigger synchronous remote set_mtime()
    //    due to sub-second tv_nsec mismatch between rename/unlink and create.
    uint64_t sub_nid = 0;
    struct stat sub_st {};
    ASSERT_EQ(ossfs.mkdir(1, "sub", 0755, 0, 0, 0022, &sub_nid, &sub_st), 0);

    uint64_t sn1 = 0, sn2 = 0, sn3 = 0, sn4 = 0;
    struct stat sst {};
    void *sfh1 = nullptr, *sfh2 = nullptr, *sfh3 = nullptr, *sfh4 = nullptr;
    ASSERT_EQ(ossfs.creat(sub_nid, "a.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &sn1, &sst, &sfh1),
              0);
    ASSERT_EQ(ossfs.write(sn1, sfh1, "aaa", 3, 0), 3);
    ASSERT_EQ(ossfs.flush(sn1, sfh1), 0);
    ASSERT_EQ(ossfs.release(sn1, sfh1), 0);
    ASSERT_EQ(ossfs.rename(sub_nid, "a.lock", sub_nid, "a", 0), 0);

    ASSERT_EQ(ossfs.creat(sub_nid, "b.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &sn2, &sst, &sfh2),
              0);
    ASSERT_EQ(ossfs.write(sn2, sfh2, "bbb", 3, 0), 3);
    ASSERT_EQ(ossfs.flush(sn2, sfh2), 0);
    ASSERT_EQ(ossfs.release(sn2, sfh2), 0);
    ASSERT_EQ(ossfs.unlink(sub_nid, "b.lock"), 0);

    ASSERT_EQ(ossfs.creat(sub_nid, "c.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &sn3, &sst, &sfh3),
              0);
    ASSERT_EQ(ossfs.unlink(sub_nid, "c.lock"), 0);
    ASSERT_EQ(ossfs.write(sn3, sfh3, "ccc", 3, 0), 3);
    ASSERT_EQ(ossfs.flush(sn3, sfh3), 0);
    ASSERT_EQ(ossfs.release(sn3, sfh3), 0);

    ASSERT_EQ(ossfs.creat(sub_nid, "d.lock", O_CREAT | O_EXCL | O_RDWR, 0644, 0,
                          0, 0022, &sn4, &sst, &sfh4),
              0);
    ASSERT_EQ(ossfs.flush(sn4, sfh4), 0);
    ASSERT_EQ(ossfs.release(sn4, sfh4), 0);

    EXPECT_EQ(api_raw->set_mtime_calls.load(), 0)
        << "same-second create after rename/unlink must not fire spurious "
           "remote set_times() on parent directory";

    // Explicit future parent mtime (+1 day) MUST still trigger remote set_times
    // reset when a subsequent child is created.
    const time_t future_sec = ::time(nullptr) + 86400;
    struct stat future_st {};
    future_st.st_mtim = timespec{future_sec, 0};
    ASSERT_EQ(ossfs.setattr(sub_nid, &future_st, FUSE_SET_ATTR_MTIME, nullptr,
                            0, 0),
              0);
    const int calls_after_setattr = api_raw->set_mtime_calls.load();
    EXPECT_EQ(calls_after_setattr, 1);

    uint64_t sn5 = 0;
    void *sfh5 = nullptr;
    ASSERT_EQ(ossfs.creat(sub_nid, "after_future.lock",
                          O_CREAT | O_EXCL | O_RDWR, 0644, 0, 0, 0022, &sn5,
                          &sst, &sfh5),
              0);
    ASSERT_EQ(ossfs.flush(sn5, sfh5), 0);
    ASSERT_EQ(ossfs.release(sn5, sfh5), 0);
    EXPECT_EQ(api_raw->set_mtime_calls.load(), calls_after_setattr + 1);
    struct stat sub_after {};
    ASSERT_EQ(ossfs.getattr(sub_nid, &sub_after), 0);
    EXPECT_LT(sub_after.st_mtim.tv_sec, future_sec - 1000);
  }

  delete bg_env.bg_obj_store_env;
  std::error_code ec;
  fs::remove_all(tmp, ec);
}

}  // namespace
}  // namespace OssFileSystem

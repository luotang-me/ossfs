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
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "common/fuse.h"
#include "common/fuse_bdi.h"
#include "fs/fs.h"
#include "fuse_adapter_ll.h"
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

  // Under writeback_cache=true, FUSE_CAP_ATOMIC_O_TRUNC must be cleared.
  opts.writeback_cache = true;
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

}  // namespace
}  // namespace OssFileSystem

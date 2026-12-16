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

}  // namespace
}  // namespace OssFileSystem

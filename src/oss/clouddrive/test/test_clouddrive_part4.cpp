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

#include "test_clouddrive_harness.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {
using namespace test_harness;

TEST(CloudDriveApiTest,
     BaiduDynamicUploadFlagSliceTimeoutAnd48GiB1536SliceUpload) {
  // 1. use_dynamic_upload_api=false skips locateupload, and upload_slice_timeout_sec
  //    sets HttpRequest::timeout_us on superfile2 requests (upload_new & streaming).
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_base_url = "https://direct.pcs.baidu.com";
    cfg.use_dynamic_upload_api = false;
    cfg.upload_slice_timeout_sec = 45;
    cfg.upload_concurrency = 1;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int locate_calls = 0;
    int superfile_calls = 0;
    uint64_t seen_timeout_us = 0;
    std::string seen_superfile_url;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=locateupload") != std::string::npos) {
            locate_calls++;
            resp.status = 500;
            return 0;
          }
          if (req.url.find("method=precreate") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"return_type":1,"uploadid":"up-direct","block_list":[0]})";
            return 0;
          }
          if (req.url.find("method=upload") != std::string::npos) {
            superfile_calls++;
            seen_timeout_us = req.timeout_us;
            seen_superfile_url = req.url;
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":777,"path":"/direct.bin","size":10,"md5":"0123456789abcdef0123456789abcdef"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));

    std::string data = "0123456789";
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    ASSERT_EQ(api->upload_new("/", "direct.bin", &src, &out), 0);
    EXPECT_EQ(locate_calls, 0);
    EXPECT_EQ(superfile_calls, 1);
    EXPECT_EQ(seen_timeout_us, 45ULL * 1000000ULL);
    EXPECT_EQ(seen_superfile_url.compare(0, 28, "https://direct.pcs.baidu.com"),
              0);

    // Streaming upload also skips locateupload and sets slice timeout_us.
    seen_timeout_us = 0;
    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("/", "stream.bin", nullptr, 0,
                                          4ULL * 1024 * 1024, &sh),
              0);
    ASSERT_EQ(sh->write_chunk(data.data(), data.size(), true, &out), 0);
    EXPECT_EQ(locate_calls, 0);
    EXPECT_EQ(seen_timeout_us, 45ULL * 1000000ULL);
  }

  // 2. >1024 slices (1536 slices) end-to-end upload + SVIP 48 GiB streaming precreate
  //    (32 MiB * 1536 = 48 GiB) succeeds while >2048 slices returns -EFBIG.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.use_dynamic_upload_api = false;
    cfg.upload_chunk_size = 1024;
    cfg.upload_chunk_size_explicit = true;
    cfg.upload_concurrency = 1;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int uploaded_slices = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=precreate") != std::string::npos) {
            std::string bl = "[";
            for (int i = 0; i < 1536; i++) {
              if (i > 0) bl += ',';
              bl += std::to_string(i);
            }
            bl += "]";
            resp.status = 200;
            resp.body =
                R"({"errno":0,"return_type":1,"uploadid":"up-1536","block_list":)" +
                bl + "}";
            return 0;
          }
          if (req.url.find("method=upload") != std::string::npos) {
            uploaded_slices++;
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":1536,"path":"/s1536.bin","size":1572864})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));

    VirtualZeroUploadSource src_1536(1536ULL * 1024);
    DriveItem out;
    ASSERT_EQ(api->upload_new("/", "s1536.bin", &src_1536, &out), 0);
    EXPECT_EQ(uploaded_slices, 1536);

    // 2049 slices must fail upfront with -EFBIG.
    VirtualZeroUploadSource src_2049(2049ULL * 1024);
    EXPECT_EQ(api->upload_new("/", "s2049.bin", &src_2049, &out), -EFBIG);
  }

  // 3. SVIP 48 GiB (1536 x 32 MiB) streaming precreate succeeds; 65 GiB (>2048) -> -EFBIG.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.use_dynamic_upload_api = false;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=uinfo") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":0,"vip_type":2})";
            return 0;
          }
          if (req.url.find("method=precreate") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"return_type":1,"uploadid":"up-48g","block_list":[0]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));

    std::unique_ptr<StreamingUploadHandle> sh;
    constexpr uint64_t k48GiB = 48ULL * 1024 * 1024 * 1024;
    ASSERT_EQ(api->begin_streaming_upload("/", "big48g.bin", nullptr, k48GiB, 0,
                                          &sh),
              0);
    EXPECT_EQ(sh->chunk_size(), 32ULL * 1024 * 1024);
    sh->abort();

    std::unique_ptr<StreamingUploadHandle> sh_too_big;
    constexpr uint64_t k65GiB = 65ULL * 1024 * 1024 * 1024;
    EXPECT_EQ(api->begin_streaming_upload("/", "big65g.bin", nullptr, k65GiB, 0,
                                          &sh_too_big),
              -EFBIG);
  }
}

TEST(CloudDriveStoreTest, ListDirDescendantsNestedLexOrderEnoentAndCancel) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  uint16_t port = server.start();
  ASSERT_GT(port, 0);

  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  cfg.api_base_url =
      "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
  cfg.upload_base_url =
      "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
  cfg.tls_verify = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  ObjStoreOptions opts;
  opts.cloud_drive_shared = shared;
  std::unique_ptr<IObjStore> store(new_cloud_drive_store(opts));

  auto put_str = [&](const char *path, const std::string &s) {
    struct iovec iov {
      const_cast<char *>(s.data()), s.size()
    };
    return store->put_object(path, &iov, 1);
  };
  auto mkdir_p = [&](const char *path) {
    struct iovec iov {
      nullptr, 0
    };
    return store->put_object(path, &iov, 1);
  };

  ASSERT_EQ(mkdir_p("/tree/"), 0);
  ASSERT_EQ(mkdir_p("/tree/sub2/"), 0);
  ASSERT_EQ(mkdir_p("/tree/sub1/"), 0);
  ASSERT_EQ(mkdir_p("/tree/sub1/deep/"), 0);
  ASSERT_EQ(mkdir_p("/tree/empty_sub/"), 0);
  ASSERT_GE(put_str("/tree/b.txt", "b"), 0);
  ASSERT_GE(put_str("/tree/a.txt", "a"), 0);
  ASSERT_GE(put_str("/tree/sub2/z.txt", "z"), 0);
  ASSERT_GE(put_str("/tree/sub1/deep/c.txt", "c"), 0);

  std::vector<std::string> results;
  bool is_dirobj = false;
  ASSERT_EQ(store->list_dir_descendants("/tree", results, nullptr, &is_dirobj),
            0);
  EXPECT_TRUE(is_dirobj);
  std::vector<std::string> expected = {
      "a.txt",     "b.txt",           "empty_sub/",
      "sub1/",     "sub1/deep/",      "sub1/deep/c.txt",
      "sub2/",     "sub2/z.txt",
  };
  EXPECT_EQ(results, expected);

  // Missing directory -> returns 0, empty results, is_dirobj=false.
  results.clear();
  is_dirobj = true;
  ASSERT_EQ(
      store->list_dir_descendants("/no_such_dir", results, nullptr, &is_dirobj),
      0);
  EXPECT_FALSE(is_dirobj);
  EXPECT_TRUE(results.empty());

  // Regular file -> returns 0, empty results, is_dirobj=false.
  results.clear();
  is_dirobj = true;
  ASSERT_EQ(store->list_dir_descendants("/tree/a.txt", results, nullptr,
                                        &is_dirobj),
            0);
  EXPECT_FALSE(is_dirobj);
  EXPECT_TRUE(results.empty());

  // checker() returning false stops early and returns 0.
  results.clear();
  ASSERT_EQ(store->list_dir_descendants(
                "/tree", results, [&]() { return results.size() < 3; },
                &is_dirobj),
            0);
  EXPECT_TRUE(is_dirobj);
  EXPECT_LE(results.size(), 3u);
  EXPECT_GE(results.size(), 1u);
}

TEST(CloudDriveMockServerTest,
     PerRequestTimeoutAndConcurrentSoakTokenRotationRss) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  uint16_t port = server.start();
  ASSERT_GT(port, 0);

  // 1. Verify per-request HttpRequest::timeout_us works on BOTH PhotonHttpTransport
  //    and CurlHttpTransport (times out promptly against a 2s slow endpoint even
  //    when transport default timeout is 30s).
  {
    PhotonTransportOptions topts;
    topts.timeout_us = 30ULL * 1000 * 1000;
    topts.verify_peer = false;
    std::string slow_url =
        "http://127.0.0.1:" + std::to_string(port) + "/mock_slow?ms=1500";

    // Run client calls on a helper OS thread so MockCloudHttpServer on the main
    // Photon vCPU keeps pumping smoothly.
    auto check_timeout = [&](bool use_curl) {
      int err_out = 0;
      int64_t elapsed_ms = 0;
      std::atomic<bool> done{false};
      std::thread cli([&]() {
        DEFER(done.store(true, std::memory_order_release));
        photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        std::unique_ptr<IHttpTransport> tr =
            use_curl ? new_curl_http_transport(topts, false)
                     : std::unique_ptr<IHttpTransport>(
                           new PhotonHttpTransport(topts));
        if (!tr) return;
        HttpRequest req;
        req.url = slow_url;
        req.authenticated = false;
        req.timeout_us = 180ULL * 1000;  // 180 ms per-request override
        HttpResponse resp;
        auto t0 = std::chrono::steady_clock::now();
        err_out = tr->send(req, resp);
        elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - t0)
                         .count();
      });
      while (!done.load(std::memory_order_acquire)) {
        photon::thread_usleep(2000);
      }
      cli.join();
      EXPECT_LT(err_out, 0) << (use_curl ? "curl" : "photon");
      EXPECT_LT(elapsed_ms, 1200) << (use_curl ? "curl" : "photon");
    };
    check_timeout(false);
    check_timeout(true);
  }

  // 2. Accelerated multi-thread soak/stress test: 4 concurrent OS worker threads
  //    (each with its own Photon vCPU + CloudDriveStore sharing CloudDriveShared)
  //    running 600+ mixed create/read/overwrite/stat/list/rename/delete ops
  //    while the server rotates OAuth tokens every 60 authenticated requests.
  {
    server.set_rotate_token_every(60);

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    cfg.api_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
    cfg.upload_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    cfg.tls_verify = false;
    cfg.dir_cache_ttl_sec = 2;
    cfg.file_cache_ttl_sec = 1;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    auto read_rss_bytes = []() -> uint64_t {
      long pages = 0, rss = 0;
      std::ifstream f("/proc/self/statm");
      if (!(f >> pages >> rss)) return 0;
      return static_cast<uint64_t>(rss) *
             static_cast<uint64_t>(::sysconf(_SC_PAGESIZE));
    };

    constexpr int kWorkers = 4;
    constexpr int kItersPerWorker = 30;  // 30 * 6 ops * 4 workers = 720 ops
    std::atomic<int> failures{0};
    std::atomic<int> completed_ops{0};
    std::atomic<int> workers_done{0};
    uint64_t rss_start = read_rss_bytes();

    std::vector<std::thread> workers;
    for (int w = 0; w < kWorkers; w++) {
      workers.emplace_back([&, w]() {
        DEFER(workers_done.fetch_add(1, std::memory_order_release));
        photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        ObjStoreOptions opts;
        opts.cloud_drive_shared = shared;
        std::unique_ptr<IObjStore> st(new_cloud_drive_store(opts));

        std::string dir = "/w" + std::to_string(w);
        struct iovec empty_iov {
          nullptr, 0
        };
        int mr = st->put_object(dir + "/", &empty_iov, 1);
        if (mr != 0 && mr != -EEXIST) {
          failures.fetch_add(1);
          return;
        }

        for (int it = 0; it < kItersPerWorker; it++) {
          std::string p1 = dir + "/f_" + std::to_string(it) + ".dat";
          std::string p2 = dir + "/r_" + std::to_string(it) + ".dat";
          std::string body1(4096, static_cast<char>('a' + ((w + it) % 26)));
          body1 += "_" + std::to_string(w) + "_" + std::to_string(it);

          struct iovec iov1 {
            body1.data(), body1.size()
          };
          if (st->put_object(p1, &iov1, 1) < 0) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);

          // Read back & verify byte-for-byte.
          std::string got1(body1.size(), '\0');
          struct iovec riov1 {
            got1.data(), got1.size()
          };
          ssize_t rr = st->get_object_range(p1, &riov1, 1, 0);
          if (rr != static_cast<ssize_t>(body1.size()) || got1 != body1) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);

          // Overwrite.
          std::string body2(2048, static_cast<char>('A' + ((w + it) % 26)));
          struct iovec iov2 {
            body2.data(), body2.size()
          };
          if (st->put_object(p1, &iov2, 1) < 0) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);

          // Stat.
          struct stat sb {};
          if (st->stat(p1, &sb, nullptr) != 0 ||
              static_cast<size_t>(sb.st_size) != body2.size()) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);

          // Rename.
          if (st->rename_object(p1, p2) != 0) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);

          // Verify renamed content & delete.
          std::string got2(body2.size(), '\0');
          struct iovec riov2 {
            got2.data(), got2.size()
          };
          if (st->get_object_range(p2, &riov2, 1, 0) !=
                  static_cast<ssize_t>(body2.size()) ||
              got2 != body2) {
            failures.fetch_add(1);
            continue;
          }
          if (st->delete_object(p2) != 0) {
            failures.fetch_add(1);
            continue;
          }
          completed_ops.fetch_add(1);
        }
      });
    }
    while (workers_done.load(std::memory_order_acquire) < kWorkers) {
      photon::thread_usleep(2000);
    }
    for (auto &th : workers) th.join();

    uint64_t rss_end = read_rss_bytes();
    uint64_t rss_delta = rss_end > rss_start ? (rss_end - rss_start) : 0;
    EXPECT_EQ(failures.load(), 0);
    EXPECT_EQ(completed_ops.load(), kWorkers * kItersPerWorker * 6);
    EXPECT_GE(server.token_refresh_count(), 5);
#if defined(__SANITIZE_ADDRESS__)
    // ASan intentionally holds freed allocations in a quarantine buffer (up to
    // 256 MiB by default) to catch use-after-free; LeakSanitizer independently
    // verifies zero leaks at process exit.
    constexpr uint64_t kMaxSoakRssDelta = 256ULL * 1024 * 1024;
#else
    constexpr uint64_t kMaxSoakRssDelta = 64ULL * 1024 * 1024;
#endif
    EXPECT_LT(rss_delta, kMaxSoakRssDelta)
        << "RSS grew unexpectedly by " << rss_delta << " bytes";
  }
}

TEST(CloudDriveStoreTest,
     P0VfsDeltaDirtyProtectionRenameDrainAndReadCacheDurability) {
  // 1. Delta polling (incremental + reset) protects active dirty UploadJournal
  //    entries; rename_dir drains delayed/debounced descendants before move.
  {
    TempDirGuard tmp("cd_p0_vfs");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "drv-p0";
    cfg.change_poll_interval_sec = 10;
    cfg.journal_dir = tmp.path() + "/journal";
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 60;  // 60s debounce: stays queued until drained
    cfg.upload_chunk_size = 320 * 1024;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg, {}, tmp.path());
    ASSERT_NE(shared->journal, nullptr);
    shared->id_cache->put("/", {"root-id", "/", "", true});
    shared->id_cache->put("/dir", {"dir-id", "dir", "root-id", true});
    shared->id_cache->put("/dir/dirty.txt",
                          {"file-dirty", "dirty.txt", "dir-id", false, 5, {}, "v1"});
    shared->id_cache->put("/clean.txt",
                          {"file-clean", "clean.txt", "root-id", false, 3, {}, "v1"});

    // Enqueue a delayed write for /dir/dirty.txt (stays pending for 60s).
    std::string payload = "local-edit-123";
    struct iovec wiov {
      payload.data(), payload.size()
    };
    IovecUploadSource wsrc(&wiov, 1);
    UploadJournalEntry je;
    ASSERT_EQ(shared->journal->enqueue_async_upload("/dir/dirty.txt",
                                                    "file-dirty", "dir-id",
                                                    "dirty.txt", "v1", &wsrc,
                                                    &je, 60),
              0);
    // Persist upload_base checkpoint and verify round-trip.
    UploadCheckpoint cp;
    cp.session_url = "sess-1";
    cp.committed_offset = 4096;
    cp.uploaded_parts = {0};
    cp.upload_base = "https://c2.pcs.baidu.com";
    ASSERT_EQ(shared->journal->update_checkpoint(je.entry_id, cp), 0);
    UploadJournalEntry loaded;
    ASSERT_TRUE(shared->journal->find_active_for_path("/dir/dirty.txt", &loaded));
    EXPECT_EQ(loaded.upload_base, "https://c2.pcs.baidu.com");

    int delta_step = 0;
    bool uploaded_before_rename = false;
    bool saw_dir_move = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/delta?token=latest") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-p0/root/delta?token=t1"})";
            return 0;
          }
          if (req.url.find("token=t1") != std::string::npos) {
            delta_step++;
            if (delta_step == 1) {
              // Incremental delta tries to delete both /dir/dirty.txt and /clean.txt.
              resp.status = 200;
              resp.body =
                  R"({"value":[
                    {"id":"file-dirty","name":"dirty.txt","deleted":{"state":"deleted"},"parentReference":{"id":"dir-id"}},
                    {"id":"file-clean","name":"clean.txt","deleted":{"state":"deleted"},"parentReference":{"id":"root-id"}}
                  ],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-p0/root/delta?token=t2"})";
              return 0;
            }
          }
          if (req.url.find("token=t2") != std::string::npos) {
            // Delta reset (410 resyncRequired).
            resp.status = 410;
            resp.body = R"({"error":{"code":"resyncRequired"}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/items/file-dirty") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"file-dirty","name":"dirty.txt","size":5,"cTag":"v1","file":{},"parentReference":{"id":"dir-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url.find("/items/file-dirty/content") != std::string::npos) {
            EXPECT_FALSE(saw_dir_move);
            uploaded_before_rename = true;
            resp.status = 200;
            resp.body =
                R"({"id":"file-dirty","name":"dirty.txt","size":14,"cTag":"v2","file":{},"parentReference":{"id":"dir-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/items/dir-id") != std::string::npos) {
            saw_dir_move = true;
            resp.status = 200;
            resp.body =
                R"({"id":"dir-id","name":"dir2","folder":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/items/root-id:/dir:") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"dir-id","name":"dir","folder":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.url.find("/items/root-id") != std::string::npos &&
              req.url.find("/children") == std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"root-id","name":"root","folder":{}})";
            return 0;
          }
          if (req.url.find("/children") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"value":[]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls, shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    std::vector<std::string> inval;
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);  // init token=t1
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);  // incremental delta

    // /clean.txt was evicted, but /dir/dirty.txt is protected by UploadJournal!
    DriveItem check;
    EXPECT_FALSE(shared->id_cache->get("/clean.txt", &check));
    EXPECT_TRUE(shared->id_cache->get("/dir/dirty.txt", &check));

    // Delta reset (410) must ALSO preserve /dir/dirty.txt!
    inval.clear();
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
    EXPECT_TRUE(shared->id_cache->get("/dir/dirty.txt", &check));

    // rename_dir("/dir", "/dir2") must drain the 60s-debounced /dir/dirty.txt
    // BEFORE moving /dir!
    ASSERT_EQ(store.rename_dir("/dir", "/dir2"), 0);
    EXPECT_TRUE(uploaded_before_rename);
    EXPECT_TRUE(saw_dir_move);
    EXPECT_FALSE(shared->journal->has_active_for_path("/dir/dirty.txt"));
  }

  // 2. SparseReadCache cross-process fcntl lock rejects second process with -EBUSY
  //    and honors min_free_bytes watermark + durable meta persistence.
  {
    TempDirGuard tmp("cd_p0_rc_lock");
    std::string rc_dir = tmp.path() + "/rc";
    SparseReadCache rc(rc_dir, 4ULL * 1024 * 1024, 64 * 1024, 1024);
    ASSERT_EQ(rc.init(), 0);

    std::string key = SparseReadCache::make_key(Provider::kOneDrive, "id-1", "v1");
    std::string block(4096, 'K');
    ASSERT_EQ(rc.write_aligned_blocks(key, "id-1", 4096, 0, block.data(),
                                      block.size()),
              0);
    char out[4096] = {};
    struct iovec riov {
      out, sizeof(out)
    };
    ASSERT_EQ(rc.read_to_iov(key, 4096, 0, &riov, 1), 4096);
    EXPECT_EQ(std::string(out, 4096), block);

    pid_t pid = ::fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
      SparseReadCache child_rc(rc_dir, 4ULL * 1024 * 1024, 64 * 1024, 1024);
      int cr = child_rc.init();
      ::_exit(cr == -EBUSY ? 0 : 1);
    }
    int status = 0;
    ASSERT_EQ(::waitpid(pid, &status, 0), pid);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
  }

  // 3. OAuthTokenManager: no default scope= injected on refresh_token; Google
  //    shorthand scope expansion; cross-process flock disk reload skips HTTP.
  {
    TempDirGuard tmp("cd_p0_oauth");
    std::string cfg_path = tmp.path() + "/gd.json";
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt-1";
    cfg.access_token = "old-at";
    cfg.access_token_expiry = time(nullptr) - 10;
    cfg.scope = "drive.readonly, drive.metadata.readonly";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    EXPECT_NE(cfg.scope.find("https://www.googleapis.com/auth/drive.readonly"),
              std::string::npos);
    EXPECT_NE(
        cfg.scope.find("https://www.googleapis.com/auth/drive.metadata.readonly"),
        std::string::npos);

    // Default scope (not explicitly set) must NOT inject scope= on refresh.
    CloudDriveConfig od_cfg;
    od_cfg.provider = Provider::kOneDrive;
    od_cfg.client_id = "cid";
    od_cfg.refresh_token = "rt-1";
    od_cfg.access_token = "old-at";
    od_cfg.access_token_expiry = time(nullptr) - 10;
    ASSERT_EQ(od_cfg.finalize(&err), 0) << err;
    EXPECT_FALSE(od_cfg.scope_explicit);

    std::string refresh_body;
    int http_calls = 0;
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          http_calls++;
          refresh_body = req.body;
          resp.status = 200;
          resp.body =
              R"({"access_token":"new-at-1","refresh_token":"rt-2","expires_in":3600})";
          return 0;
        });

    OAuthTokenManager mgr(od_cfg, cfg_path);
    // Write a fresher token to disk (simulating sibling process rotation).
    CloudDriveConfig disk_cfg = od_cfg;
    disk_cfg.access_token = "sibling-fresh-at";
    disk_cfg.refresh_token = "rt-sibling";
    disk_cfg.access_token_expiry = time(nullptr) + 3600;
    {
      std::ofstream ofs(cfg_path);
      ofs << disk_cfg.to_json();
    }
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen), 0);
    EXPECT_EQ(tok, "sibling-fresh-at");
    EXPECT_EQ(http_calls, 0);

    // Force refresh -> hits token endpoint WITHOUT default scope=.
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen, true, gen), 0);
    EXPECT_EQ(tok, "new-at-1");
    EXPECT_EQ(http_calls, 1);
    EXPECT_EQ(refresh_body.find("scope="), std::string::npos);
  }
}

TEST(CloudDriveApiTest,
     P0OneDriveRemoteWrapperFinal404CnCaseRenameBatchAndCrossDriveCopy) {
  // 1. Filename encoding round-trip for SharePoint reserved names/control chars.
  for (const std::string &orig :
       std::vector<std::string>{"_vti_cnf", ".lock", "CLOCK$", "forms",
                                std::string("a\x01\x1f\x7f" "b", 5)}) {
    bool is_root = (orig == "forms");
    std::string enc = encode_onedrive_name(orig, is_root);
    EXPECT_NE(enc, orig);
    EXPECT_EQ(decode_onedrive_name(enc), orig);
  }

  // 2. remoteItem distinct wrapper delete/move + final-chunk 404 probe +
  //    case-only 2-step rename + $batch inner 429 throttle + cross-drive copy +
  //    delta HTTP 400 resyncRequired.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "drv-1";
    cfg.expose_remote_items = true;
    cfg.upload_cutoff = 1;  // force upload session
    cfg.upload_chunk_size = 320 * 1024;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    bool deleted_local_wrapper = false;
    bool deleted_remote_source = false;
    std::vector<std::string> patch_names;
    bool saw_404_probe_get = false;
    bool queried_dst_drive_after_copy = false;
    int batch_calls = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          // Delete of remoteItem shortcut must hit local wrapper in drv-1!
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/drives/drv-1/items/local-wrap-1") !=
                  std::string::npos) {
            deleted_local_wrapper = true;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/drives/drv-remote/") != std::string::npos) {
            deleted_remote_source = true;
            resp.status = 204;
            return 0;
          }
          // List returns distinct local wrapper for remoteItem.
          if (req.method == HttpMethod::kGet &&
              req.url.find("/drives/drv-1/items/root-id/children") !=
                  std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"local-wrap-1","name":"SharedFolder","parentReference":{"id":"root-id","driveId":"drv-1"},"remoteItem":{"id":"remote-tgt-1","name":"SharedFolder","folder":{},"parentReference":{"driveId":"drv-remote"}}}]})";
            return 0;
          }
          // Case-only 2-step PATCH rename.
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/drives/drv-1/items/f-case") != std::string::npos) {
            auto doc = parse_json(req.body);
            std::string nm = json_str(doc["name"]);
            patch_names.push_back(nm);
            resp.status = 200;
            resp.body = "{\"id\":\"f-case\",\"name\":\"" + json_escape(nm) +
                        "\",\"size\":4,\"file\":{},\"parentReference\":{\"id\":\"root-id\"}}";
            return 0;
          }
          // Upload session -> final chunk returns 404 -> probe succeeds!
          if (req.method == HttpMethod::kPost &&
              req.url.find("createUploadSession") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"uploadUrl":"https://up.example/sess-404","expirationDateTime":"2099-01-01T00:00:00Z"})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://up.example/sess-404") {
            resp.status = 404;
            resp.body = R"({"error":{"code":"itemNotFound"}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/items/root-id:/race.bin:") != std::string::npos) {
            saw_404_probe_get = true;
            resp.status = 200;
            resp.body =
                R"({"id":"id-race","name":"race.bin","size":5,"file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          // Cross-drive copy: src in drv-remote -> dst in drv-1.
          if (req.method == HttpMethod::kPost &&
              req.url.find("/drives/drv-remote/items/r-src/copy") !=
                  std::string::npos) {
            resp.status = 202;
            resp.headers.push_back({"Location", "https://mon.example/job-xdrv"});
            return 0;
          }
          if (req.url == "https://mon.example/job-xdrv") {
            resp.status = 200;
            resp.body = R"({"status":"completed","resourceId":"dst-id-1"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/drives/drv-1/items/dst-id-1") !=
                  std::string::npos) {
            queried_dst_drive_after_copy = true;
            resp.status = 200;
            resp.body =
                R"({"id":"dst-id-1","name":"copied.bin","size":4,"file":{},"parentReference":{"id":"root-id","driveId":"drv-1"}})";
            return 0;
          }
          // $batch inner 429 with Retry-After header.
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            batch_calls++;
            resp.status = 200;
            resp.body =
                R"({"responses":[
                  {"id":"0","status":429,"headers":{"Retry-After":"1"},"body":{"error":{"code":"activityLimitReached"}}},
                  {"id":"1","status":304}
                ]})";
            return 0;
          }
          // Delta HTTP 400 resyncRequired.
          if (req.url.find("token=bad400") != std::string::npos) {
            resp.status = 400;
            resp.body = R"({"error":{"code":"resyncRequired"}})";
            return 0;
          }
          if (req.url.find("/delta?token=latest") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=fresh"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls, shared->provider_shared);
    auto pacer = std::make_shared<TpsPacer>(100);
    api->set_pacer(pacer);

    // 2a. remoteItem distinct local wrapper delete hits drv-1 wrapper only.
    std::vector<DriveItem> listed;
    std::string ptok;
    ASSERT_EQ(api->list_children("root-id", &listed, &ptok, 10), 0);
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed[0].local_shortcut_id, "local-wrap-1");
    EXPECT_EQ(listed[0].id, "remote-tgt-1");
    ASSERT_EQ(api->remove(listed[0]), 0);
    EXPECT_TRUE(deleted_local_wrapper);
    EXPECT_FALSE(deleted_remote_source);

    // 2b. Case-only rename executes 2-step temp PATCH.
    DriveItem case_item{"f-case", "foo.txt", "root-id", false, 4};
    DriveItem renamed;
    ASSERT_EQ(api->move(case_item, "root-id", "FOO.txt", &renamed), 0);
    ASSERT_EQ(patch_names.size(), 2u);
    EXPECT_NE(patch_names[0].find(".ossfs2_case_"), std::string::npos);
    EXPECT_EQ(patch_names[1], "FOO.txt");

    // 2c. Final-chunk 404 probe recovers committed item.
    std::string up = "hello";
    struct iovec iov {
      up.data(), up.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem up_out;
    ASSERT_EQ(api->upload_new("root-id", "race.bin", &src, &up_out), 0);
    EXPECT_TRUE(saw_404_probe_get);
    EXPECT_EQ(up_out.id, "id-race");

    // 2d. Cross-drive copy queries dst_drive (drv-1) for resourceId.
    DriveItem rsrc{"r-src", "src.bin", "r-dir", false, 4};
    rsrc.remote_drive_id = "drv-remote";
    DriveItem copied;
    ASSERT_EQ(api->copy(rsrc, "root-id", "copied.bin", &copied), 0);
    EXPECT_TRUE(queried_dst_drive_after_copy);
    EXPECT_EQ(copied.id, "dst-id-1");

    // 2e. $batch inner 429 notifies pacer and returns -EAGAIN for that slot.
    std::vector<DriveItem> ritems = {
        {"id-a", "a.txt", "root-id", false, 1},
        {"id-b", "b.txt", "root-id", false, 1},
    };
    std::vector<RevalidateResult> rres;
    ASSERT_EQ(api->revalidate_batch(ritems, &rres), 0);
    EXPECT_EQ(batch_calls, 1);
    EXPECT_EQ(rres[0].err, -EAGAIN);
    EXPECT_EQ(rres[1].err, 0);

    // 2f. HTTP 400 resyncRequired resets delta feed cleanly.
    ChangeFeedResult feed;
    ASSERT_EQ(
        api->poll_changes(
            "https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=bad400",
            &feed),
        0);
    EXPECT_TRUE(feed.reset);
  }

  // 3. China 21Vianet (region="cn") disables /delta and uses OData children('...').
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.region = "cn";
    cfg.drive_id = "drv-cn";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_odata_children = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/children('") != std::string::npos) {
            saw_odata_children = true;
            resp.status = 200;
            resp.body =
                R"({"id":"cn-1","name":"a'b.txt","size":2,"file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls, shared->provider_shared);
    EXPECT_FALSE(api->supports_change_polling());
    std::vector<DriveItem> matches;
    ASSERT_EQ(api->find_children("root-id", "a'b.txt", &matches), 0);
    EXPECT_TRUE(saw_odata_children);
    ASSERT_EQ(matches.size(), 1u);
  }
}

TEST(CloudDriveApiTest,
     P0GoogleDriveShortcuts308Stall404RestartLimitsAndFilters) {
  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // 1. Folder shortcut writes use parent.effective_id(); replacing file
  //    shortcut deletes shortcut + creates regular file; multi-parent delete
  //    unlinks only current parent; restricted root 404 falls back to "root".
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.expose_shortcuts = true;
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "/", "", true});
    DriveItem sc_dir{"sc-dir", "linkdir", "root-id", true};
    sc_dir.shortcut_target_id = "real-dir";
    shared->id_cache->put("/linkdir", sc_dir);
    DriveItem sc_file{"sc-file", "link.txt", "root-id", false, 3};
    sc_file.shortcut_target_id = "real-file";
    shared->id_cache->put("/link.txt", sc_file);

    bool upload_used_real_dir = false;
    bool deleted_file_shortcut = false;
    bool created_regular_replacement = false;
    bool unlinked_multiparent_only = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files?uploadType=multipart") !=
                  std::string::npos) {
            if (req.body.find("\"parents\":[\"real-dir\"]") !=
                std::string::npos) {
              upload_used_real_dir = true;
              resp.status = 200;
              resp.body =
                  R"({"id":"new-in-dir","name":"a.txt","mimeType":"text/plain","size":"2","parents":["real-dir"]})";
              return 0;
            }
            if (req.body.find("\"name\":\"link.txt\"") != std::string::npos &&
                req.body.find("\"parents\":[\"root-id\"]") !=
                    std::string::npos) {
              created_regular_replacement = true;
              resp.status = 200;
              resp.body =
                  R"({"id":"new-regular","name":"link.txt","mimeType":"text/plain","size":"2","parents":["root-id"]})";
              return 0;
            }
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/sc-file?") != std::string::npos &&
              req.body.find("\"trashed\":true") != std::string::npos) {
            deleted_file_shortcut = true;
            resp.status = 200;
            resp.body = R"({"id":"sc-file"})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/mp-1?") != std::string::npos &&
              req.url.find("removeParents=p1") != std::string::npos) {
            unlinked_multiparent_only = true;
            resp.status = 200;
            resp.body = R"({"id":"mp-1"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/root?") != std::string::npos) {
            resp.status = 404;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    // Restricted root 404 falls back cleanly to synthetic "root".
    DriveItem root_out;
    ASSERT_EQ(api->get_root(&root_out), 0);
    EXPECT_EQ(root_out.id, "root");
    EXPECT_TRUE(root_out.is_dir);

    // Multi-parent delete unlinks only current parent_id.
    DriveItem mp{"mp-1", "shared.txt", "p1", false, 5};
    mp.all_parents = {"p1", "p2"};
    ASSERT_EQ(api->remove(mp), 0);
    EXPECT_TRUE(unlinked_multiparent_only);

    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    std::string data = "hi";
    struct iovec iov {
      data.data(), data.size()
    };
    ASSERT_EQ(store.put_object("/linkdir/a.txt", &iov, 1), 2);
    EXPECT_TRUE(upload_used_real_dir);

    ASSERT_EQ(store.put_object("/link.txt", &iov, 1), 2);
    EXPECT_TRUE(deleted_file_shortcut);
    EXPECT_TRUE(created_regular_replacement);
  }

  // 2. Non-advancing 308 terminates with -EIO (no infinite loop); mid-upload
  //    404/410 restarts session cleanly (never leaks -ENOENT); stop_on_upload_limit
  //    retries transient 100s QPS and aborts 750G/day on /copy + sharing ban.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.upload_cutoff = 1;
    cfg.upload_chunk_size = 256 * 1024;
    cfg.stop_on_upload_limit = true;
    auto shared = make_cloud_drive_shared(cfg);

    int stall_puts = 0;
    int session_starts = 0;
    int qps_copy_attempts = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("uploadType=resumable") != std::string::npos) {
            session_starts++;
            if (req.body.find("stall.bin") != std::string::npos) {
              resp.status = 200;
              resp.headers.push_back({"Location", "https://up.example/stall"});
              return 0;
            }
            resp.status = 200;
            resp.headers.push_back(
                {"Location", "https://up.example/s-" + std::to_string(session_starts)});
            return 0;
          }
          if (req.url == "https://up.example/stall") {
            stall_puts++;
            resp.status = 308;  // No Range header -> stalled!
            return 0;
          }
          if (req.url == "https://up.example/s-2") {
            // First session expires mid-upload with 410.
            resp.status = 410;
            return 0;
          }
          if (req.url == "https://up.example/s-3") {
            // Restarted session succeeds!
            resp.status = 200;
            resp.body =
                R"({"id":"gd-restarted","name":"restart.bin","mimeType":"application/octet-stream","size":"5"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          if (req.url.find("/files/qps-src/copy") != std::string::npos) {
            qps_copy_attempts++;
            if (qps_copy_attempts == 1) {
              resp.status = 403;
              resp.body =
                  R"({"error":{"errors":[{"reason":"userRateLimitExceeded"}],"message":"Rate of requests for user exceed configured project quota."}})";
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"qps-dst","name":"c.bin","mimeType":"application/octet-stream","size":"5"})";
            return 0;
          }
          if (req.url.find("/files/cap-src/copy") != std::string::npos) {
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"userRateLimitExceeded"}],"message":"User rate limit exceeded."}})";
            return 0;
          }
          if (req.url.find("/files/ban-src/permissions") != std::string::npos) {
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"sharingRateLimitExceeded"}],"message":"Sharing quota exceeded"}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1, 5});

    std::string payload = "hello";
    struct iovec iov {
      payload.data(), payload.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    EXPECT_EQ(api->upload_new("root-id", "stall.bin", &src, &out), -EIO);
    EXPECT_LE(stall_puts, 12);

    // Mid-upload 410 restarts fresh session and succeeds!
    UploadSessionState st;
    ASSERT_EQ(api->upload_new("root-id", "restart.bin", &src, &out, &st), 0);
    EXPECT_EQ(out.id, "gd-restarted");

    // Transient 100s QPS on /copy retries and succeeds; 750G/day aborts -ENOSPC.
    DriveItem qsrc{"qps-src", "c.bin", "root-id", false, 5};
    ASSERT_EQ(api->copy(qsrc, "root-id", "c.bin", &out), 0);
    EXPECT_EQ(qps_copy_attempts, 2);

    DriveItem csrc{"cap-src", "c.bin", "root-id", false, 5};
    EXPECT_EQ(api->copy(csrc, "root-id", "c.bin", &out), -ENOSPC);

    // sharingRateLimitExceeded aborts immediately with -EDQUOT.
    DriveItem bsrc{"ban-src", "b.bin", "root-id", false, 5};
    std::string url_out;
    EXPECT_EQ(api->create_public_link(bsrc, &url_out), -EDQUOT);
  }

  // 3. starred_only root vs subfolder + trashed_only poll_changes inversion.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.starred_only = true;
    auto shared = make_cloud_drive_shared(cfg);
    std::string root_q, sub_q;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"real-root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos) {
            std::string dec = url_decode(req.url);
            if (root_q.empty()) root_q = dec;
            else sub_q = dec;
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
    std::vector<DriveItem> items;
    std::string ptok;
    ASSERT_EQ(api->list_children(root.id, &items, &ptok, 10), 0);
    ASSERT_EQ(api->list_children("sub-folder", &items, &ptok, 10), 0);
    EXPECT_NE(root_q.find("starred = true"), std::string::npos);
    EXPECT_EQ(root_q.find("in parents"), std::string::npos);
    EXPECT_NE(sub_q.find("'sub-folder' in parents"), std::string::npos);
    EXPECT_EQ(sub_q.find("starred = true"), std::string::npos);
  }

  {
    CloudDriveConfig cfg = make_cfg();
    cfg.trashed_only = true;
    auto shared = make_cloud_drive_shared(cfg);
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/changes?pageToken=t1") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"newStartPageToken":"t2","changes":[
                  {"fileId":"f-trashed","removed":false,"file":{"id":"f-trashed","name":"in_bin.txt","mimeType":"text/plain","size":"4","trashed":true,"parents":["root"]}},
                  {"fileId":"f-restored","removed":false,"file":{"id":"f-restored","name":"live.txt","mimeType":"text/plain","size":"4","trashed":false,"parents":["root"]}}
                ]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    ChangeFeedResult feed;
    ASSERT_EQ(api->poll_changes("t1", &feed), 0);
    ASSERT_EQ(feed.changes.size(), 2u);
    EXPECT_FALSE(feed.changes[0].deleted);
    EXPECT_TRUE(feed.changes[0].has_item);
    EXPECT_TRUE(feed.changes[1].deleted);
  }
}

TEST(CloudDriveApiTest,
     P0BaiduHostAffinityErrnosVipClampZeroByteAndPrefixEvict) {
  // 1. Per-uploadid locateupload host affinity + 31363 restart + -10/-EFBIG
  //    errnos + taskquery failure returns -EIO + folder delete prefix eviction.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_chunk_size = 1024;
    cfg.upload_chunk_size_explicit = true;
    cfg.upload_concurrency = 1;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int locate_calls = 0;
    int precreate_calls = 0;
    int create_calls = 0;
    bool hit_host2_on_uid1 = false;
    std::string host_for_uid2;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=precreate") != std::string::npos) {
            if (req.body.find("full.bin") != std::string::npos) {
              resp.status = 200;
              resp.body = R"({"errno":-10,"errmsg":"capacity full"})";
              return 0;
            }
            if (req.body.find("huge.bin") != std::string::npos) {
              resp.status = 200;
              resp.body = R"({"errno":31365,"errmsg":"file too large"})";
              return 0;
            }
            precreate_calls++;
            resp.status = 200;
            resp.body = "{\"errno\":0,\"return_type\":1,\"uploadid\":\"uid-" +
                        std::to_string(precreate_calls) + "\"}";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            locate_calls++;
            resp.status = 200;
            if (req.url.find("uploadid=uid-1") != std::string::npos) {
              resp.body =
                  R"({"servers":[{"server":"https://h1.pcs.baidu.com"},{"server":"https://h2.pcs.baidu.com"}]})";
            } else {
              resp.body =
                  R"({"servers":[{"server":"https://h3.pcs.baidu.com"}]})";
            }
            return 0;
          }
          if (req.url.find("/pcs/superfile2") != std::string::npos) {
            if (req.url.find("uploadid=uid-1") != std::string::npos &&
                req.url.rfind("https://h2.pcs.baidu.com", 0) == 0) {
              hit_host2_on_uid1 = true;
            }
            if (req.url.find("uploadid=uid-2") != std::string::npos) {
              host_for_uid2 = req.url;
            }
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            create_calls++;
            if (create_calls == 1) {
              // Simulate 31363 block miss in superfile2 -> must restart!
              resp.status = 200;
              resp.body =
                  R"({"errno":31363,"errmsg":"block miss in superfile2"})";
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":777,"path":"/aff.bin","size":2048,"mtime":1700000000,"isdir":0,"md5":"ok"})";
            return 0;
          }
          if (req.url.find("method=filemanager") != std::string::npos) {
            if (req.body.find("bad_async") != std::string::npos) {
              resp.status = 200;
              resp.body = R"({"errno":0,"taskid":555})";
              return 0;
            }
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("taskquery") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":2,"errmsg":"param error"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls, shared->provider_shared);
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({2, 1, 5});

    std::string data(2048, 'B');
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    UploadSessionState st;
    ASSERT_EQ(api->upload_new("/", "aff.bin", &src, &out, &st), 0);
    EXPECT_EQ(precreate_calls, 2);
    EXPECT_EQ(locate_calls, 2);  // Fresh locateupload per uploadid!
    EXPECT_FALSE(hit_host2_on_uid1);
    EXPECT_EQ(host_for_uid2.rfind("https://h3.pcs.baidu.com", 0), 0u);
    EXPECT_EQ(st.upload_base, "https://h3.pcs.baidu.com");

    // -10 -> -ENOSPC, 31365 -> -EFBIG.
    EXPECT_EQ(api->upload_new("/", "full.bin", &src, &out), -ENOSPC);
    EXPECT_EQ(api->upload_new("/", "huge.bin", &src, &out), -EFBIG);

    // taskquery returning errno=2 on both endpoints must NOT silently return 0!
    DriveItem bad_dir{"/bad_async", "bad_async", "/", true};
    EXPECT_EQ(api->remove(bad_dir), -EIO);

    // Folder remove purges descendant cached CDN and raw dlinks via erase_prefix.
    shared->download_urls->put("/sub/a.bin", "v1", "https://cdn/a");
    shared->download_urls->put("raw:/sub/a.bin", "v1", "https://d/a");
    shared->download_urls->put("/other/b.bin", "v1", "https://cdn/b");
    DriveItem sub_dir{"/sub", "sub", "/", true};
    ASSERT_EQ(api->remove(sub_dir), 0);
    EXPECT_FALSE(shared->download_urls->get("/sub/a.bin", "v1", nullptr));
    EXPECT_FALSE(shared->download_urls->get("raw:/sub/a.bin", "v1", nullptr));
    EXPECT_TRUE(shared->download_urls->get("/other/b.bin", "v1", nullptr));
  }

  // 2. VIP tier slice clamp (Free account clamped to 4 MiB) + 0-byte streaming
  //    upload skips superfile2 completely.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_chunk_size = 32ULL * 1024 * 1024;
    cfg.upload_chunk_size_explicit = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int uinfo_calls = 0;
    int superfile_calls = 0;
    bool saw_empty_md5_create = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=uinfo") != std::string::npos) {
            uinfo_calls++;
            EXPECT_NE(req.url.find("vip_version=v2"), std::string::npos);
            resp.status = 200;
            resp.body = R"({"errno":0,"vip_type":0})";  // Free account!
            return 0;
          }
          if (req.url.find("method=precreate") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":0,"return_type":1,"uploadid":"zero-uid"})";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"servers":[{"server":"https://d.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("/pcs/superfile2") != std::string::npos) {
            superfile_calls++;
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            saw_empty_md5_create =
                req.body.find("d41d8cd98f00b204e9800998ecf8427e") !=
                    std::string::npos &&
                req.body.find("local_ctime=") != std::string::npos;
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":101,"path":"/empty.txt","size":0,"mtime":1700000000,"isdir":0})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls, shared->provider_shared);
    EXPECT_EQ(api->streaming_chunk_size(32ULL * 1024 * 1024),
              4ULL * 1024 * 1024);
    // Shared across process -> second call hits cache, uinfo_calls stays 1.
    EXPECT_EQ(api->streaming_chunk_size(16ULL * 1024 * 1024),
              4ULL * 1024 * 1024);
    EXPECT_EQ(uinfo_calls, 1);

    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("/", "empty.txt", nullptr, 0,
                                          4ULL * 1024 * 1024, &sh),
              0);
    DriveItem out;
    ASSERT_EQ(sh->write_chunk(nullptr, 0, true, &out), 0);
    EXPECT_EQ(superfile_calls, 0);  // 0-byte skipped superfile2!
    EXPECT_TRUE(saw_empty_md5_create);
    EXPECT_EQ(out.size, 0u);
  }
}

TEST(CloudDriveStoreTest,
     P1BaiduDynamicCdnTtlShowEmptyZeroRttDiscoveredMd5AndLeanSlots) {
  // 1. Dynamic &expires= CDN TTL, showempty=1 -> 0-RTT is_dir_empty(),
  //    passive Content-MD5 discovery, and lean baidu_stream_precreate_slots.
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "ak";
  cfg.client_secret = "sk";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.root_folder_id = "/";
  cfg.list_chunk = 500;
  cfg.baidu_prefetch_streams = 2;
  cfg.baidu_stream_precreate_slots = 16;
  cfg.upload_chunk_size = 4ULL * 1024 * 1024;
  cfg.upload_chunk_size_explicit = true;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);

  int list_calls = 0;
  int empty_dir_list_calls = 0;
  bool saw_showempty_and_limit = false;
  size_t precreate_md5_count = 0;
  const int64_t future_exp = static_cast<int64_t>(::time(nullptr)) + 1800;
  const std::string cdn_url =
      "https://cdn.baidu.test/file?expires=" + std::to_string(future_exp);

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("method=list") != std::string::npos &&
            req.url.find("dir=%2Ffiles_only_sub") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[{"fs_id":14,"path":"/files_only_sub/leaf.txt","server_filename":"leaf.txt","isdir":0,"size":5,"server_mtime":1700000003}]})";
          return 0;
        }
        if (req.url.find("method=list") != std::string::npos) {
          list_calls++;
          if (req.url.find("dir=%2Fempty_sub") != std::string::npos) {
            empty_dir_list_calls++;
          }
          if (req.url.find("showempty=1") != std::string::npos &&
              req.url.find("limit=500") != std::string::npos) {
            saw_showempty_and_limit = true;
          }
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[)"
              R"({"fs_id":11,"path":"/empty_sub","server_filename":"empty_sub","isdir":1,"dir_empty":1,"empty":1,"size":0,"server_mtime":1700000001},)"
              R"({"fs_id":13,"path":"/files_only_sub","server_filename":"files_only_sub","isdir":1,"dir_empty":1,"empty":0,"size":0,"server_mtime":1700000001},)"
              R"({"fs_id":12,"path":"/data.bin","server_filename":"data.bin","isdir":0,"size":11,"server_mtime":1700000002,"md5":"obfuscated_multi"})"
              R"(]})";
          return 0;
        }
        if (req.url.find("method=filemetas") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[{"fs_id":12,"dlink":"https://d.pcs.baidu.com/dl/12"}]})";
          return 0;
        }
        if (req.url.find("https://d.pcs.baidu.com/dl/12") != std::string::npos) {
          resp.status = 302;
          resp.headers.push_back({"Location", cdn_url});
          return 0;
        }
        if (req.url.find("https://cdn.baidu.test/file") != std::string::npos) {
          resp.status = 206;
          resp.headers.push_back(
              {"X-Bs-Meta-Md5", "5eb63bbbe01eeed093cb22bb8f5acdc3"});
          resp.body = "hello world";
          return 0;
        }
        if (req.url.find("method=precreate") != std::string::npos) {
          // Count placeholder MD5 slots inside block_list.
          size_t pos = 0;
          while ((pos = req.body.find("5910a591dd8fc18c32a8f3df4fdc1761",
                                      pos)) != std::string::npos) {
            precreate_md5_count++;
            pos += 32;
          }
          resp.status = 200;
          resp.body = R"({"errno":0,"return_type":1,"uploadid":"lean-uid"})";
          return 0;
        }
        if (req.url.find("method=locateupload") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"servers":[{"server":"https://d.pcs.baidu.com"}]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls, shared->provider_shared);
  auto *raw_api = api.get();
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  ASSERT_EQ(store.check_bucket(false), 0);

  ObjectList ents;
  ASSERT_EQ(store.list_dir("/", ents, nullptr), 0);
  EXPECT_TRUE(saw_showempty_and_limit);
  // check_bucket() does 1 root probe + list_dir("/") does 1 listing.
  EXPECT_EQ(list_calls, 2);

  // /empty_sub had empty=1 so is_dir_empty() must take 0 remote RTTs!
  bool empty = false;
  ASSERT_EQ(store.is_dir_empty("/empty_sub", empty), 0);
  EXPECT_TRUE(empty);
  EXPECT_EQ(empty_dir_list_calls, 0);

  // /files_only_sub had dir_empty=1 (no subdirs) but empty=0 (has files), so a
  // direct stat on /files_only_sub/leaf.txt must NOT short-circuit to -ENOENT!
  struct stat leaf_st {};
  ASSERT_EQ(store.stat("/files_only_sub/leaf.txt", &leaf_st, nullptr), 0);
  EXPECT_EQ(leaf_st.st_size, 5);

  // Download triggers dynamic &expires= CDN caching and passive MD5 discovery.
  char buf[16] = {};
  struct iovec iov {
    buf, 11
  };
  ASSERT_EQ(store.get_object_range("/data.bin", &iov, 1, 0), 11);
  EXPECT_EQ(std::string(buf, 11), "hello world");

  DriveItem cached;
  ASSERT_TRUE(shared->id_cache->get("/data.bin", &cached));
  EXPECT_EQ(cached.local_content_md5, "5eb63bbbe01eeed093cb22bb8f5acdc3");

  // Unknown-size streaming upload uses lean baidu_stream_precreate_slots=16.
  std::unique_ptr<StreamingUploadHandle> sh;
  ASSERT_EQ(raw_api->begin_streaming_upload("/", "stream.bin", nullptr, 0,
                                            4ULL * 1024 * 1024, &sh),
            0);
  EXPECT_EQ(precreate_md5_count, 16u);
  sh->abort();
}

TEST(CloudDriveStoreTest,
     P1GoogleDriveBatchShortcutsCombinedDocsFindDeltaFieldsFastListAndZeroByte) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "sec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.export_google_docs = true;
  cfg.expose_shortcuts = true;
  cfg.export_formats = "document:docx";
  cfg.fast_list = true;
  cfg.change_poll_interval_sec = 60;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);

  int batch_calls = 0;
  int find_doc_calls = 0;
  int media_download_calls = 0;
  bool saw_restrict_my_drive = false;
  bool saw_start_page_before_list = false;
  bool got_start_page_token = false;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/changes/startPageToken") != std::string::npos) {
          got_start_page_token = true;
          resp.status = 200;
          resp.body = R"({"startPageToken":"tok-before-bfs"})";
          return 0;
        }
        if (req.url.find("/drive/v3/changes?") != std::string::npos) {
          saw_restrict_my_drive =
              req.url.find("restrictToMyDrive=true") != std::string::npos;
          resp.status = 200;
          resp.body = R"({"newStartPageToken":"tok-next","changes":[]})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/batch/drive/v3") != std::string::npos) {
          batch_calls++;
          resp.status = 200;
          resp.headers.push_back(
              {"Content-Type", "multipart/mixed; boundary=batch_resp"});
          resp.body =
              "--batch_resp\r\n"
              "Content-Type: application/http\r\n"
              "Content-ID: <response-sc0>\r\n\r\n"
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: application/json\r\n\r\n"
              R"({"id":"t1","name":"t1.bin","mimeType":"application/octet-stream","size":"123","version":"v1","md5Checksum":"0123456789abcdef0123456789abcdef"})"
              "\r\n--batch_resp\r\n"
              "Content-Type: application/http\r\n"
              "Content-ID: <response-sc1>\r\n\r\n"
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: application/json\r\n\r\n"
              R"({"id":"t2","name":"t2.bin","mimeType":"application/octet-stream","size":"456","version":"v2","md5Checksum":"fedcba9876543210fedcba9876543210"})"
              "\r\n--batch_resp--\r\n";
          return 0;
        }
        if (req.url.find("alt=media") != std::string::npos) {
          media_download_calls++;
          resp.status = 200;
          return 0;
        }
        if (req.url.find("/drive/v3/files/root?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder","version":"1"})";
          return 0;
        }
        if (req.url.find("/drive/v3/files?") != std::string::npos) {
          if (req.url.find("Report.docx") != std::string::npos &&
              req.url.find("Report") != std::string::npos) {
            find_doc_calls++;
            // Must be combined in a single query with " or "!
            EXPECT_NE(url_decode(req.url).find(" or "), std::string::npos);
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"doc1","name":"Report","mimeType":"application/vnd.google-apps.document","version":"7"}]})";
            return 0;
          }
          if (got_start_page_token) saw_start_page_before_list = true;
          resp.status = 200;
          resp.body =
              R"({"files":[)"
              R"({"id":"sc1","name":"link1","mimeType":"application/vnd.google-apps.shortcut","parents":["root"],"shortcutDetails":{"targetId":"t1","targetMimeType":"application/octet-stream"}},)"
              R"({"id":"sc2","name":"link2","mimeType":"application/vnd.google-apps.shortcut","parents":["root"],"shortcutDetails":{"targetId":"t2","targetMimeType":"application/octet-stream"}},)"
              R"({"id":"z1","name":"zero.bin","mimeType":"application/octet-stream","parents":["root"],"size":"0","version":"1"})"
              R"(]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                  shared->provider_shared);
  auto *raw_api = api.get();

  // 1. Streaming chunk size allows up to 256 MiB.
  EXPECT_EQ(raw_api->streaming_chunk_size(256ULL * 1024 * 1024),
            256ULL * 1024 * 1024);

  // 2. fast_list_tree captures startPageToken BEFORE BFS and batch-hydrates
  //    both shortcuts in a single /batch/drive/v3 call.
  DriveItem root_item;
  ASSERT_EQ(raw_api->get_root(&root_item), 0);
  shared->id_cache->put("/", root_item);
  std::string change_tok;
  ASSERT_EQ(raw_api->fast_list_tree(root_item, shared->id_cache.get(),
                                    &change_tok),
            0);
  EXPECT_TRUE(saw_start_page_before_list);
  EXPECT_EQ(change_tok, "tok-before-bfs");
  EXPECT_EQ(batch_calls, 1);

  DriveItem l1, l2;
  ASSERT_TRUE(shared->id_cache->get("/link1", &l1));
  ASSERT_TRUE(shared->id_cache->get("/link2", &l2));
  EXPECT_EQ(l1.size, 123u);
  EXPECT_EQ(l2.size, 456u);

  // 3. Single-RTT combined find_children for exported Google Doc.
  std::vector<DriveItem> matches;
  ASSERT_EQ(raw_api->find_children("root", "Report.docx", &matches), 0);
  EXPECT_EQ(find_doc_calls, 1);
  ASSERT_EQ(matches.size(), 1u);
  EXPECT_EQ(matches[0].name, "Report.docx");

  // 4. changes.list includes restrictToMyDrive=true for My Drive.
  ChangeFeedResult feed;
  ASSERT_EQ(raw_api->poll_changes("tok-before-bfs", &feed), 0);
  EXPECT_TRUE(saw_restrict_my_drive);

  // 5. 0-byte download short-circuits with 0 HTTP requests.
  DriveItem zero_item;
  zero_item.id = "z1";
  zero_item.size = 0;
  char zbuf[16] = {};
  struct iovec ziov {
    zbuf, sizeof(zbuf)
  };
  IovecSink sink(&ziov, 1);
  EXPECT_EQ(raw_api->download(zero_item, 0, 1024, &sink), 0);
  EXPECT_EQ(media_download_calls, 0);
}

TEST(CloudDriveStoreTest,
     P1OneDriveRateLimitProactiveQuickXorSinglePassDirectPathBatchMtimeAndSocketIo) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.upload_cutoff = 100ULL * 1024 * 1024;
  cfg.upload_chunk_size = 128ULL * 1024 * 1024;
  cfg.use_socketio_changes = true;
  cfg.tps_limit = 50;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);

  bool saw_direct_path = false;
  bool saw_batch_mtime = false;
  bool saw_socketio_req = false;
  int simple_put_calls = 0;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/subscriptions/socketIo") != std::string::npos) {
          saw_socketio_req = true;
          resp.status = 200;
          resp.body =
              R"({"notificationUrl":"https://notify.onedrive.test/sio","expirationDateTime":"2030-01-01T00:00:00Z"})";
          return 0;
        }
        if (req.url.find("/root/delta") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0/me/drive/root/delta?token=d2","value":[]})";
          return 0;
        }
        if (req.url.find("/items/root:/a/b/c.txt:") != std::string::npos) {
          saw_direct_path = true;
          resp.status = 200;
          // Also exercise SharePoint 2xx proactive RateLimit-* headers (<10% left).
          resp.headers.push_back({"RateLimit-Limit", "100"});
          resp.headers.push_back({"RateLimit-Remaining", "5"});
          resp.headers.push_back({"RateLimit-Reset", "1"});
          resp.body =
              R"({"id":"deep1","name":"c.txt","size":99,"eTag":"e1","file":{"mimeType":"text/plain"}})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/v1.0/$batch") != std::string::npos) {
          saw_batch_mtime = req.body.find("lastModifiedDateTime") !=
                            std::string::npos;
          resp.status = 200;
          resp.body =
              R"({"responses":[{"id":"0","status":200},{"id":"1","status":200}]})";
          return 0;
        }
        if (req.method == HttpMethod::kPut &&
            req.url.find(":/singlepass.bin:/content") != std::string::npos) {
          simple_put_calls++;
          std::string expected_qxh;
          struct iovec qiov {
            const_cast<char *>(req.body.data()), req.body.size()
          };
          IovecUploadSource check_src(&qiov, 1);
          compute_quick_xor_hash(&check_src, &expected_qxh);
          resp.status = 201;
          resp.body =
              std::string(R"({"id":"sp1","name":"singlepass.bin","size":)") +
              std::to_string(req.body.size()) +
              R"(,"eTag":"e2","file":{"hashes":{"quickXorHash":")" +
              expected_qxh + R"("}}})";
          return 0;
        }
        if (req.url.find("/root?") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"id":"root","name":"root","folder":{"childCount":1}})";
          return 0;
        }
        if (req.url.find("/me/drive") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"id":"drive-1","driveType":"personal"})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls, shared->provider_shared);
  api->set_pacer(shared->pacer);

  // 1. Single-RTT direct path resolution + proactive SharePoint 2xx RateLimit.
  DriveItem root_item;
  root_item.id = "root";
  root_item.is_dir = true;
  DriveItem deep;
  ASSERT_EQ(api->resolve_path_direct(root_item, "a/b/c.txt", &deep), 0);
  EXPECT_TRUE(saw_direct_path);
  EXPECT_EQ(deep.id, "deep1");
  EXPECT_GE(shared->pacer->cooldown_events(), 1u);

  // 2. Single-pass QuickXorUploadSource hashes incrementally without a 2nd read!
  class CountingUploadSource : public UploadSource {
   public:
    explicit CountingUploadSource(std::string data) : data_(std::move(data)) {}
    uint64_t size() const override { return data_.size(); }
    ssize_t pread(void *buf, size_t len, uint64_t off) override {
      if (off >= data_.size()) return 0;
      size_t n = std::min(len, data_.size() - static_cast<size_t>(off));
      memcpy(buf, data_.data() + off, n);
      bytes_read += n;
      return static_cast<ssize_t>(n);
    }
    size_t bytes_read = 0;
   private:
    std::string data_;
  };
  std::string payload(8192, 'Q');
  CountingUploadSource csrc(payload);
  DriveItem uploaded;
  ASSERT_EQ(api->upload_new("root", "singlepass.bin", &csrc, &uploaded), 0);
  EXPECT_EQ(simple_put_calls, 1);
  EXPECT_EQ(csrc.bytes_read, payload.size());  // Exactly 1 pass over source!

  // 3. Batch mtime via /$batch.
  DriveItem i1, i2;
  i1.id = "id1";
  i2.id = "id2";
  std::vector<std::pair<DriveItem, struct timespec>> batch = {
      {i1, timespec{1700000100, 0}}, {i2, timespec{1700000200, 0}}};
  std::vector<DriveItem> batch_out;
  ASSERT_EQ(api->set_mtime_batch(batch, &batch_out), 0);
  EXPECT_TRUE(saw_batch_mtime);

  // 4. Socket.IO subscription discovery integrated into poll_changes.
  ChangeFeedResult feed;
  ASSERT_EQ(api->poll_changes("https://graph.microsoft.com/v1.0/me/drive/root/delta?token=d1",
                              &feed),
            0);
  EXPECT_TRUE(saw_socketio_req);
}

TEST(CloudDriveStoreTest,
     P1VfsReadCacheDirectFdIntervalClippingParallelStreamsRekeySwrAndLimiter) {
  TempDirGuard tmp("cd_p1_vfs_test");

  // 1. SparseReadCache: find_missing_ranges partial hit clipping, direct-to-FD,
  //    open-FD pool, and debounced .meta flush.
  {
    SparseReadCache rc(tmp.path() + "/rc", 16 * 1024 * 1024, 4096);
    ASSERT_EQ(rc.init(), 0);
    std::string b1(4096, 'B');
    ASSERT_EQ(rc.write_aligned_blocks("k1", "item1", 12288, 4096, b1.data(),
                                      b1.size()),
              0);
    // Range [0, 12288) already has [4096, 8192) cached -> 2 missing spans only!
    auto missing = rc.find_missing_ranges("k1", 12288, 0, 12288);
    ASSERT_EQ(missing.size(), 2u);
    EXPECT_EQ(missing[0].first, 0u);
    EXPECT_EQ(missing[0].second, 4096u);
    EXPECT_EQ(missing[1].first, 8192u);
    EXPECT_EQ(missing[1].second, 4096u);

    // Direct-to-FD write for block 0 and block 2.
    for (auto &[off, len] : missing) {
      SparseReadCache::DirectWriteHandle dwh;
      ASSERT_EQ(rc.begin_direct_write("k1", "item1", 12288, off, len, &dwh), 0);
      std::string fill(len, off == 0 ? 'A' : 'C');
      ASSERT_EQ(::pwrite(dwh.fd, fill.data(), fill.size(),
                         static_cast<off_t>(off)),
                static_cast<ssize_t>(fill.size()));
      ASSERT_EQ(rc.commit_direct_write(&dwh, len), 0);
    }
    rc.flush_dirty_meta();

    // Verify all 3 blocks read cleanly via open-FD pool and survive reopen.
    SparseReadCache rc2(tmp.path() + "/rc", 16 * 1024 * 1024, 4096);
    ASSERT_EQ(rc2.init(), 0);
    std::string out(12288, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    ASSERT_EQ(rc2.read_to_iov("k1", 12288, 0, &iov, 1), 12288);
    EXPECT_EQ(out.substr(0, 4096), std::string(4096, 'A'));
    EXPECT_EQ(out.substr(4096, 4096), std::string(4096, 'B'));
    EXPECT_EQ(out.substr(8192, 4096), std::string(4096, 'C'));
  }

  // 2. HttpConcurrencyLimiter + TpsPacer foreground priority.
  {
    HttpConcurrencyLimiter lim(2, 1);
    HttpConcurrencyLimiter::Guard g1, g2;
    ASSERT_TRUE(lim.acquire("a.example.com", nullptr, &g1));
    EXPECT_EQ(lim.in_flight_global(), 1u);
    ASSERT_TRUE(lim.acquire("b.example.com", nullptr, &g2));
    EXPECT_EQ(lim.in_flight_global(), 2u);
    EXPECT_EQ(lim.peak_global(), 2u);
    g1.release();
    EXPECT_EQ(lim.in_flight_global(), 1u);
    g2.release();
    EXPECT_EQ(lim.in_flight_global(), 0u);

    TpsPacer pacer(100, 10);
    EXPECT_TRUE(pacer.acquire(nullptr, false));
    EXPECT_TRUE(pacer.acquire(nullptr, true));
  }

  // 3. Store-level P1: parallel read_cache_download_streams, zero-RTT atomic
  //    save rename rekey (0 remote uploads/renames!), and stale_while_revalidate.
  //    Run inside a Photon vCPU thread to exercise real parallel coroutines!
  {
    std::thread vcpu([&]() {
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.journal_dir = tmp.path() + "/journal";
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 60;  // keep queued so rename rekeys in 0 RTT
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/store_rc";
    cfg.read_cache_block_size = 64ULL * 1024;
    cfg.read_cache_download_streams = 2;
    cfg.dir_cache_ttl_sec = 1;
    cfg.file_cache_ttl_sec = 1;
    cfg.stale_while_revalidate = true;
    cfg.max_http_inflight = 8;
    cfg.max_host_inflight = 4;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);

    std::atomic<int> list_calls{0};
    std::atomic<int> upload_calls{0};
    std::atomic<int> patch_calls{0};
    std::atomic<int> dl_calls{0};
    constexpr size_t kTwoBlocks = 128ULL * 1024;
    std::string full_file(kTwoBlocks, 'X');
    for (size_t i = 0; i < 64ULL * 1024; i++) full_file[i] = '1';
    for (size_t i = 64ULL * 1024; i < kTwoBlocks; i++) full_file[i] = '2';

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPut) {
            upload_calls++;
            resp.status = 201;
            resp.body = R"({"id":"up1","name":"final.txt","size":5,"eTag":"e9"})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch) {
            patch_calls++;
            resp.status = 200;
            resp.body = R"({"id":"up1","name":"final.txt","size":5,"eTag":"e9"})";
            return 0;
          }
          if (req.url.find("/root?") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"root","name":"root","folder":{"childCount":1}})";
            return 0;
          }
          if (req.url.find("/me/drive") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"drive-1","driveType":"personal"})";
            return 0;
          }
          if (req.url.find("/items/root/children") != std::string::npos) {
            int n = ++list_calls;
            resp.status = 200;
            if (n == 1) {
              resp.body =
                  R"({"value":[{"id":"f1","name":"big.bin","size":131072,"eTag":"v1","@microsoft.graph.downloadUrl":"https://cdn.od.test/f1","file":{}}]})";
            } else {
              resp.body =
                  R"({"value":[{"id":"f1","name":"big.bin","size":131072,"eTag":"v1","@microsoft.graph.downloadUrl":"https://cdn.od.test/f1","file":{}},{"id":"f2","name":"new_after_swr.txt","size":10,"eTag":"v2","file":{}}]})";
            }
            return 0;
          }
          if (req.url.find("https://cdn.od.test/f1") != std::string::npos) {
            dl_calls++;
            uint64_t s = 0, e = full_file.size() - 1;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "range")) {
                sscanf(h.value.c_str(), "bytes=%lu-%lu", &s, &e);
              }
            }
            resp.status = 206;
            resp.body = full_file.substr(s, e - s + 1);
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls, shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);

    // Populate root listing.
    ObjectList ents;
    ASSERT_EQ(store.list_dir("/", ents, nullptr), 0);
    EXPECT_EQ(ents.size(), 1u);

    // Parallel 2-stream read into SparseReadCache for 2 blocks (128 KiB).
    std::string rbuf(kTwoBlocks, '\0');
    struct iovec riov {
      rbuf.data(), rbuf.size()
    };
    ASSERT_EQ(store.get_object_range("/big.bin", &riov, 1, 0),
              static_cast<ssize_t>(kTwoBlocks));
    EXPECT_EQ(rbuf, full_file);
    EXPECT_EQ(dl_calls.load(), 2);

    // Editor atomic save: write .doc.tmp then rename to final.txt -> 0 remote calls!
    const std::string content = "hello";
    struct iovec wiov {
      const_cast<char *>(content.data()), content.size()
    };
    ASSERT_EQ(store.put_object("/.doc.tmp", &wiov, 1), 5);
    ASSERT_EQ(store.rename_object("/.doc.tmp", "/final.txt"), 0);
    EXPECT_EQ(upload_calls.load(), 0);
    EXPECT_EQ(patch_calls.load(), 0);
    struct stat st {};
    ASSERT_EQ(store.stat("/final.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 5);
    EXPECT_EQ(store.stat("/.doc.tmp", &st, nullptr), -ENOENT);

    // Stale-while-revalidate: let dir_cache_ttl_sec (1s) expire, then list_dir
    // serves stale immediately and refreshes in background!
    ::sleep(2);
    ObjectList swr_ents;
    ASSERT_EQ(store.list_dir("/", swr_ents, nullptr), 0);
    // Wait briefly for background SWR refresh coroutine to finish.
    for (int i = 0; i < 100 && list_calls.load() < 2; i++) {
      photon::thread_usleep(10 * 1000);
    }
    EXPECT_GE(list_calls.load(), 2);
    ObjectList fresh_ents;
    ASSERT_EQ(store.list_dir("/", fresh_ents, nullptr), 0);
    bool found_new = false;
    for (const auto &e : fresh_ents) {
      if (e.name() == "new_after_swr.txt") found_new = true;
    }
    EXPECT_TRUE(found_new);
    });
    vcpu.join();
  }
}

TEST(CloudDriveApiTest,
     P2OneDriveFileSystemInfoMalwareBetaStreamShareUrlDeferCommitVersionsAndCertJwt) {
  TempDirGuard tmp("cd_p2_od_test");

  // 1. Pure helpers: share token encoding & direct download conversion.
  {
    std::string tok = encode_onedrive_share_token(
        "https://1drv.ms/u/s!AbCdEfGhIjKl?e=xyz");
    EXPECT_EQ(tok.rfind("u!", 0), 0u);
    EXPECT_EQ(tok.find('='), std::string::npos);

    std::string dl1 = convert_onedrive_direct_download_url(
        "https://contoso.sharepoint.com/:u:/g/personal/alice/Eabc?e=123");
    EXPECT_NE(dl1.find("download=1"), std::string::npos);
    std::string dl2 = convert_onedrive_direct_download_url(
        "https://onedrive.live.com/redir?resid=123&authkey=abc");
    EXPECT_NE(dl2.find("/shares/u!"), std::string::npos);
    EXPECT_NE(dl2.find("/root/content"), std::string::npos);
  }

  // 2. Azure AD X.509 certificate JWT client_assertion.
  {
    EVP_PKEY *pkey = nullptr;
    std::string key_pem = generate_test_rsa_pem(&pkey);
    ASSERT_NE(pkey, nullptr);
    X509 *cert = X509_new();
    ASSERT_NE(cert, nullptr);
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 86400);
    X509_set_pubkey(cert, pkey);
    X509_NAME *subj = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>("ossfs2-test"),
                               -1, -1, 0);
    X509_set_issuer_name(cert, subj);
    ASSERT_GT(X509_sign(cert, pkey, EVP_sha256()), 0);
    BIO *cbio = BIO_new(BIO_s_mem());
    ASSERT_EQ(PEM_write_bio_X509(cbio, cert), 1);
    BUF_MEM *bptr = nullptr;
    BIO_get_mem_ptr(cbio, &bptr);
    std::string cert_pem(bptr->data, bptr->length);
    BIO_free(cbio);
    X509_free(cert);
    EVP_PKEY_free(pkey);

    std::string cert_path = tmp.path() + "/azure.crt";
    std::string key_path = tmp.path() + "/azure.key";
    {
      std::ofstream cf(cert_path);
      cf << cert_pem;
      std::ofstream kf(key_path);
      kf << key_pem;
    }

    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.auth_mode = "client_credentials";
    cfg.tenant_id = "tenant-cert-1";
    cfg.drive_id = "drv-cert-1";
    cfg.client_id = "app-cert-1";
    cfg.client_cert_file = cert_path;
    cfg.client_cert_key_file = key_path;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::string captured_body;
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          captured_body = req.body;
          resp.status = 200;
          resp.body = R"({"access_token":"cert-tok-1","expires_in":3600})";
          return 0;
        });
    OAuthTokenManager mgr(cfg, "");
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen), 0);
    EXPECT_EQ(tok, "cert-tok-1");
    EXPECT_NE(captured_body.find("client_assertion_type="), std::string::npos);
    EXPECT_NE(captured_body.find("jwt-bearer"), std::string::npos);
    EXPECT_NE(captured_body.find("client_assertion="), std::string::npos);
  }

  // 3. OneDrive P2 API: fileSystemInfo, malware -> /beta/contentStream?AVOverride=1,
  //    OneNote expose, share_url mounting, deferCommit, crc32 hash verify,
  //    delta Prefer: deltashowremovedasdeleted, link/revoke/invite/versions/restore.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-p2-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.share_url = "https://1drv.ms/f/s!SharedFolder123";
    cfg.expose_onenote_files = true;
    cfg.av_override = true;
    cfg.od_defer_commit = true;
    cfg.upload_cutoff = 0;  // exercise resumable deferCommit
    cfg.hash_type = "crc32";
    cfg.metadata_owner = true;
    cfg.metadata_permissions = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_shares_root = false;
    bool saw_beta_av_stream = false;
    bool saw_defer_commit_req = false;
    bool saw_defer_commit_post = false;
    bool saw_delta_prefer = false;
    bool saw_create_link_exp = false;
    bool saw_revoke = false;
    bool saw_invite = false;
    bool saw_restore = false;

    std::string upload_payload = "defer-commit-body";
    struct iovec uiov {
      upload_payload.data(), upload_payload.size()
    };
    IovecUploadSource usrc(&uiov, 1);
    std::string expected_crc32;
    ASSERT_EQ(compute_crc32_hex(&usrc, 0, usrc.size(), &expected_crc32), 0);

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/shares/u!") != std::string::npos &&
              req.url.find("/driveItem") != std::string::npos) {
            saw_shares_root = true;
            resp.status = 200;
            resp.body =
                R"({"id":"shared-root-1","name":"SharedRoot","folder":{"childCount":2},"parentReference":{"driveId":"drv-shared-1"}})";
            return 0;
          }
          if (req.url.find("/items/shared-root-1/children") !=
              std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[
                  {"id":"inf-1","name":"virus.bin","size":4,"eTag":"e1","cTag":"c1",
                   "file":{"hashes":{"crc32Hash":")" +
                expected_crc32 +
                R"("}},"malware":{"description":"EICAR"},
                   "fileSystemInfo":{"createdDateTime":"2024-01-02T03:04:05Z","lastModifiedDateTime":"2024-06-07T08:09:10Z"},
                   "publication":{"level":"checkout"},"retentionLabel":{"retentionSettings":{"isRecordLocked":true}},
                   "createdBy":{"user":{"email":"owner@corp.test"}}},
                  {"id":"on-1","name":"Notes","size":0,"package":{"type":"oneNote"},"folder":{"childCount":1}}
                ]})";
            return 0;
          }
          if (req.url.find("/beta/drives/drv-shared-1/items/inf-1/contentStream?AVOverride=1") !=
              std::string::npos) {
            saw_beta_av_stream = true;
            resp.status = 200;
            resp.body = "SAFE";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/createUploadSession") != std::string::npos) {
            if (req.body.find("\"deferCommit\":true") != std::string::npos) {
              saw_defer_commit_req = true;
            }
            resp.status = 200;
            resp.body =
                R"({"uploadUrl":"https://upload.od.test/defer-sess-1"})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://upload.od.test/defer-sess-1") {
            // deferCommit returns 202 on final chunk until POST commits.
            resp.status = 202;
            resp.body = R"({"nextExpectedRanges":[]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url == "https://upload.od.test/defer-sess-1") {
            saw_defer_commit_post = true;
            resp.status = 201;
            resp.body =
                R"({"id":"up-dc-1","name":"dc.bin","size":17,"eTag":"edc1","file":{"hashes":{"crc32Hash":")" +
                expected_crc32 + R"("}}})";
            return 0;
          }
          if (req.url.find("/root/delta") != std::string::npos) {
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "prefer") &&
                  h.value.find("deltashowremovedasdeleted") !=
                      std::string::npos) {
                saw_delta_prefer = true;
              }
            }
            resp.status = 200;
            resp.body =
                R"({"value":[],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-shared-1/root/delta?token=t2"})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/createLink") != std::string::npos) {
            if (req.body.find("2027-01-01T00:00:00Z") != std::string::npos) {
              saw_create_link_exp = true;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"perm-od-1","link":{"webUrl":"https://contoso.sharepoint.com/:u:/g/personal/a/E1?e=abc"}})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/permissions/perm-od-1") != std::string::npos) {
            saw_revoke = true;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/invite") != std::string::npos) {
            saw_invite = true;
            resp.status = 200;
            resp.body = R"({"value":[{"id":"inv-1"}]})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/versions") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"v2.0","size":100,"lastModifiedDateTime":"2026-01-01T00:00:00Z"},{"id":"v1.0","size":50,"lastModifiedDateTime":"2025-01-01T00:00:00Z"}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/versions/v1.0/restoreVersion") !=
                  std::string::npos) {
            saw_restore = true;
            resp.status = 204;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_onedrive_api(cfg, tokens, std::move(transport));

    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
    EXPECT_TRUE(saw_shares_root);
    EXPECT_EQ(root.id, "shared-root-1");

    std::vector<DriveItem> children;
    std::string ptok;
    ASSERT_EQ(api->list_children(root.id, &children, &ptok, 50), 0);
    ASSERT_EQ(children.size(), 2u);
    EXPECT_TRUE(children[0].has_malware);
    EXPECT_EQ(children[0].malware_desc, "EICAR");
    EXPECT_TRUE(children[0].read_only);
    EXPECT_EQ(children[0].owner, "owner@corp.test");
    EXPECT_GT(children[0].btime.tv_sec, 0);
    EXPECT_EQ(children[0].crc32_hash, expected_crc32);
    EXPECT_EQ(children[1].name, "Notes");
    EXPECT_TRUE(children[1].read_only);  // OneNote exposed read-only

    // Malware item download hits /beta/.../contentStream?AVOverride=1.
    char buf[4] = {};
    struct iovec riov {
      buf, 4
    };
    IovecSink sink(&riov, 1);
    ASSERT_EQ(api->download(children[0], 0, 4, &sink), 4);
    EXPECT_TRUE(saw_beta_av_stream);
    EXPECT_EQ(std::string(buf, 4), "SAFE");

    // deferCommit upload + CRC32 verification.
    DriveItem up_out;
    ASSERT_EQ(api->upload_new(root.id, "dc.bin", &usrc, &up_out), 0);
    EXPECT_TRUE(saw_defer_commit_req);
    EXPECT_TRUE(saw_defer_commit_post);
    EXPECT_EQ(up_out.id, "up-dc-1");

    // Delta Prefer: deltashowremovedasdeleted.
    std::string dtok;
    ASSERT_EQ(api->init_change_token(&dtok), 0);
    EXPECT_TRUE(saw_delta_prefer);

    // Link with expire + direct, revoke, invite, versions, restore.
    ShareLinkOptions lopts;
    lopts.expiration_iso = "2027-01-01T00:00:00Z";
    lopts.direct_download = true;
    std::string link_url, perm_id;
    ASSERT_EQ(api->create_public_link(up_out, lopts, &link_url, &perm_id), 0);
    EXPECT_TRUE(saw_create_link_exp);
    EXPECT_NE(link_url.find("download=1"), std::string::npos);
    EXPECT_EQ(perm_id, "perm-od-1");
    ASSERT_EQ(api->revoke_permission(up_out, perm_id), 0);
    EXPECT_TRUE(saw_revoke);
    std::string inv_id;
    ASSERT_EQ(api->invite_permission(up_out, "bob@corp.test", "read", false,
                                     &inv_id),
              0);
    EXPECT_TRUE(saw_invite);
    EXPECT_EQ(inv_id, "inv-1");
    std::vector<DriveFileVersion> vers;
    ASSERT_EQ(api->list_versions(up_out, &vers), 0);
    ASSERT_EQ(vers.size(), 2u);
    ASSERT_EQ(api->restore_version(up_out, "v1.0"), 0);
    EXPECT_TRUE(saw_restore);
  }
}

TEST(CloudDriveApiTest,
     P2GoogleDriveSharedDrivesAppDataLabelsPermissionsLroLinksShowAllImportUpdateGenerateIdsMetadataOrphansAndAdcSaPool) {
  TempDirGuard tmp("cd_p2_gd_test");

  // 1. Multi-SA pool rotation + GCP Metadata Server ADC.
  {
    std::string sa_dir = tmp.path() + "/sa_pool";
    ASSERT_EQ(::mkdir(sa_dir.c_str(), 0700), 0);
    for (int i = 1; i <= 2; i++) {
      EVP_PKEY *pub = nullptr;
      std::string pem = generate_test_rsa_pem(&pub);
      EVP_PKEY_free(pub);
      std::ofstream f(sa_dir + "/sa" + std::to_string(i) + ".json");
      f << "{\"type\":\"service_account\",\"client_email\":\"sa" << i
        << "@proj.iam.gserviceaccount.com\",\"private_key\":\""
        << json_escape(pem)
        << "\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}";
    }

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.service_account_dir = sa_dir;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int token_calls = 0;
    int file_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("oauth2.googleapis.com/token") !=
              std::string::npos) {
            token_calls++;
            resp.status = 200;
            resp.body = "{\"access_token\":\"sa-tok-" +
                        std::to_string(token_calls) +
                        "\",\"expires_in\":3600}";
            return 0;
          }
          if (req.url.find("/files/f-rot") != std::string::npos) {
            file_calls++;
            if (file_calls == 1) {
              resp.status = 403;
              resp.body =
                  R"({"error":{"errors":[{"reason":"userRateLimitExceeded"}]}})";
              return 0;
            }
            resp.status = 200;
            resp.body = R"({"id":"f-rot","name":"ok.bin","size":"3","mimeType":"application/octet-stream"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    DriveItem item;
    ASSERT_EQ(api->get_item("f-rot", &item), 0);
    EXPECT_EQ(item.id, "f-rot");
    EXPECT_GE(token_calls, 2);  // Rotated to second SA on 403 rate limit!
  }

  // GCP Metadata Server env_auth fallback.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.env_auth = true;
    cfg.gcp_metadata_url = "http://127.0.0.1:9/computeMetadata/v1/instance/service-accounts/default/token";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_flavor_hdr = false;
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          for (const auto &h : req.headers) {
            if (ascii_equals_ignore_case(h.name, "Metadata-Flavor") &&
                h.value == "Google") {
              saw_flavor_hdr = true;
            }
          }
          resp.status = 200;
          resp.body = R"({"access_token":"gce-tok","expires_in":1800})";
          return 0;
        });
    OAuthTokenManager mgr(cfg, "");
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen), 0);
    EXPECT_EQ(tok, "gce-tok");
    EXPECT_TRUE(saw_flavor_hdr);
  }

  // 2. Google Drive P2 APIs: appDataFolder, includeLabels + /listLabels,
  //    Shared Drive permissions (inherited filtered), LRO async export,
  //    Apps Script + link-file exports + show_all_gdocs, generateIds + MIME
  //    inference + SHA-256 verify, update_metadata, revisions, empty_trash,
  //    untrash, list_orphans, list_shared_drives.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-p2-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.use_app_data_folder = true;
    cfg.use_domain_admin_access = true;
    cfg.include_labels = "lbl-1";
    cfg.metadata_labels = true;
    cfg.metadata_permissions = true;
    cfg.export_google_docs = true;
    cfg.export_formats = "document:url,script:json";
    cfg.show_all_gdocs = true;
    cfg.use_generate_ids = true;
    cfg.hash_type = "sha256";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_appdata_space = false;
    bool saw_list_labels = false;
    bool saw_lro_start = false;
    bool saw_lro_poll = false;
    bool saw_gen_ids = false;
    bool saw_png_mime = false;
    bool saw_meta_patch = false;
    bool saw_empty_trash = false;
    bool saw_untrash = false;
    bool saw_orphans_q = false;
    bool saw_domain_admin = false;

    std::string img_data = "PNGDATA";
    struct iovec uiov {
      img_data.data(), img_data.size()
    };
    IovecUploadSource usrc(&uiov, 1);
    std::string expected_sha256;
    ASSERT_EQ(compute_sha256_hex(&usrc, 0, usrc.size(), &expected_sha256), 0);

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/about?") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"exportFormats":{},"importFormats":{}})";
            return 0;
          }
          if (req.url.find("/files/appDataFolder?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"app-root","name":"appDataFolder","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?") != std::string::npos) {
            if (req.url.find("spaces=appDataFolder") != std::string::npos) {
              saw_appdata_space = true;
            }
            if (req.url.find("owners") != std::string::npos) {
              saw_orphans_q = true;
              resp.status = 200;
              resp.body =
                  R"({"files":[{"id":"orp-1","name":"orphan.txt","size":"9","mimeType":"text/plain"},{"id":"par-1","name":"has_parent.txt","size":"1","mimeType":"text/plain","parents":["app-root"]}]})";
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"files":[
                  {"id":"doc-1","name":"Spec","mimeType":"application/vnd.google-apps.document","webViewLink":"https://docs.google.com/d/1"},
                  {"id":"scr-1","name":"Macro","mimeType":"application/vnd.google-apps.script"},
                  {"id":"frm-1","name":"Survey","mimeType":"application/vnd.google-apps.form","webViewLink":"https://docs.google.com/forms/d/1"}
                ]})";
            return 0;
          }
          if (req.url.find("/files/scr-1/export") != std::string::npos) {
            // Simulate 403 exportSizeLimitExceeded -> trigger LRO download!
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"exportSizeLimitExceeded"}]}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/scr-1/download") != std::string::npos) {
            saw_lro_start = true;
            resp.status = 200;
            resp.body = R"({"name":"operations/op-1","done":false})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/operations/op-1") != std::string::npos) {
            saw_lro_poll = true;
            resp.status = 200;
            resp.body =
                R"({"name":"operations/op-1","done":true,"response":{"downloadUri":"https://doc-00-00-docs.googleusercontent.com/lro-script.json"}})";
            return 0;
          }
          if (req.url ==
              "https://doc-00-00-docs.googleusercontent.com/lro-script.json") {
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          if (req.url.find("/files/lbl-item/listLabels") != std::string::npos) {
            saw_list_labels = true;
            resp.status = 200;
            resp.body = R"({"labels":[{"id":"lbl-1","revisionId":"2"}]})";
            return 0;
          }
          if (req.url.find("/files/lbl-item/permissions") !=
              std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"permissions":[
                  {"id":"p-inh","type":"user","role":"reader","permissionDetails":[{"inherited":true}]},
                  {"id":"p-dir","type":"user","role":"writer","emailAddress":"alice@x.io","permissionDetails":[{"inherited":false}]}
                ]})";
            return 0;
          }
          if (req.url.find("/files/lbl-item?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"lbl-item","name":"x.txt","size":"5","mimeType":"text/plain","hasAugmentedPermissions":true})";
            return 0;
          }
          if (req.url.find("/files/generateIds") != std::string::npos) {
            saw_gen_ids = true;
            resp.status = 200;
            resp.body = R"({"ids":["prealloc-id-1"]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("uploadType=multipart") != std::string::npos) {
            if (req.body.find("image/png") != std::string::npos) {
              saw_png_mime = true;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"prealloc-id-1","name":"photo.png","size":"7","mimeType":"image/png","sha256Checksum":")" +
                expected_sha256 + R"("})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/prealloc-id-1?") != std::string::npos) {
            if (req.body.find("\"starred\":true") != std::string::npos &&
                req.body.find("\"description\":\"hero\"") != std::string::npos) {
              saw_meta_patch = true;
            }
            if (req.body.find("\"trashed\":false") != std::string::npos) {
              saw_untrash = true;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"prealloc-id-1","name":"photo.png","size":"7","mimeType":"image/png","starred":true,"description":"hero","folderColorRgb":"#ff0000"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/prealloc-id-1/revisions") !=
                  std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"revisions":[{"id":"rev-1","size":"7","keepForever":true,"mimeType":"image/png","modifiedTime":"2026-01-01T00:00:00Z"}]})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/files/trash") != std::string::npos) {
            saw_empty_trash = true;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/drives?") != std::string::npos) {
            if (req.url.find("useDomainAdminAccess=true") !=
                std::string::npos) {
              saw_domain_admin = true;
            }
            resp.status = 200;
            resp.body =
                R"({"drives":[{"id":"td-1","name":"Engineering"}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(transport));

    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
    EXPECT_EQ(root.id, "app-root");

    std::vector<DriveItem> children;
    std::string ptok;
    ASSERT_EQ(api->list_children(root.id, &children, &ptok, 50), 0);
    EXPECT_TRUE(saw_appdata_space);
    ASSERT_EQ(children.size(), 3u);
    EXPECT_EQ(children[0].name, "Spec.url");
    EXPECT_EQ(children[1].name, "Macro.json");
    EXPECT_EQ(children[2].name, "Survey.link.html");

    // Link-file download (.url) generates INI content without remote call.
    std::string url_buf(256, '\0');
    struct iovec liov {
      url_buf.data(), url_buf.size()
    };
    IovecSink lsink(&liov, 1);
    ssize_t ln = api->download(children[0], 0, url_buf.size(), &lsink);
    ASSERT_GT(ln, 0);
    EXPECT_NE(url_buf.substr(0, static_cast<size_t>(ln)).find(
                  "[InternetShortcut]"),
              std::string::npos);

    // LRO async large-doc export for Apps Script on exportSizeLimitExceeded.
    std::string sc_buf(64, '\0');
    struct iovec siov {
      sc_buf.data(), sc_buf.size()
    };
    IovecSink ssink(&siov, 1);
    ssize_t sn = api->download(children[1], 0, sc_buf.size(), &ssink);
    ASSERT_EQ(sn, 12);
    EXPECT_TRUE(saw_lro_start);
    EXPECT_TRUE(saw_lro_poll);
    EXPECT_EQ(sc_buf.substr(0, 12), R"({"files":[]})");

    // Lazy /listLabels + Shared Drive non-inherited permissions.
    DriveItem lbl_item;
    ASSERT_EQ(api->get_item("lbl-item", &lbl_item), 0);
    EXPECT_TRUE(saw_list_labels);
    EXPECT_EQ(lbl_item.labels, "lbl-1@2");
    std::string perms;
    ASSERT_EQ(api->get_item_permissions(lbl_item, &perms), 0);
    EXPECT_EQ(perms.find("p-inh"), std::string::npos);
    EXPECT_NE(perms.find("p-dir:user:writer:alice@x.io"), std::string::npos);

    // generateIds + MIME inference + SHA-256 verification.
    DriveItem up_out;
    ASSERT_EQ(api->upload_new(root.id, "photo.png", &usrc, &up_out), 0);
    EXPECT_TRUE(saw_gen_ids);
    EXPECT_TRUE(saw_png_mime);
    EXPECT_EQ(up_out.id, "prealloc-id-1");

    // update_metadata, list_versions, untrash, empty_trash, list_orphans, list_shared_drives.
    DriveMetadataPatch patch;
    patch.has_description = true;
    patch.description = "hero";
    patch.has_starred = true;
    patch.starred = true;
    patch.has_folder_color = true;
    patch.folder_color_rgb = "#ff0000";
    DriveItem patched;
    ASSERT_EQ(api->update_metadata(up_out, patch, &patched), 0);
    EXPECT_TRUE(saw_meta_patch);
    EXPECT_TRUE(patched.starred);
    EXPECT_EQ(patched.description, "hero");

    std::vector<DriveFileVersion> revs;
    ASSERT_EQ(api->list_versions(up_out, &revs), 0);
    ASSERT_EQ(revs.size(), 1u);
    EXPECT_TRUE(revs[0].keep_forever);

    ASSERT_EQ(api->untrash_item(up_out.id), 0);
    EXPECT_TRUE(saw_untrash);
    ASSERT_EQ(api->empty_trash(), 0);
    EXPECT_TRUE(saw_empty_trash);

    std::vector<DriveItem> orphans;
    ASSERT_EQ(api->list_orphans(&orphans), 0);
    EXPECT_TRUE(saw_orphans_q);
    ASSERT_EQ(orphans.size(), 1u);
    EXPECT_EQ(orphans[0].name, "orphan.txt");

    std::vector<std::pair<std::string, std::string>> sds;
    ASSERT_EQ(api->list_shared_drives(&sds), 0);
    EXPECT_TRUE(saw_domain_admin);
    ASSERT_EQ(sds.size(), 1u);
    EXPECT_EQ(sds[0].second, "Engineering");
  }
}

TEST(CloudDriveApiTest,
     P2BaiduCrackDownloadEncodeValidateDiffSmallUploadSearchOnlineApiAndDiscover) {
  // 1. Filename validation & reversible encoding.
  EXPECT_EQ(validate_baidu_filename("good_file.txt"), 0);
  EXPECT_EQ(validate_baidu_filename("bad:file.txt"), -EINVAL);
  EXPECT_EQ(validate_baidu_filename(std::string(256, 'a')), -ENAMETOOLONG);
  std::string enc = encode_baidu_name("a:b*c?.txt");
  EXPECT_EQ(enc.find(':'), std::string::npos);
  EXPECT_EQ(decode_baidu_name(enc), "a:b*c?.txt");

  // 2. access_token-only mode + use_online_api external refresh proxy.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.access_token = "direct-only-tok";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    OAuthTokenManager mgr(cfg, "");
    FakeHttpTransport tr([](const FakeHttpTransport::RecordedRequest &,
                            HttpResponse &) -> int { return -EIO; });
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&tr, &tok, &gen), 0);
    EXPECT_EQ(tok, "direct-only-tok");
  }
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.refresh_token = "bd-rt";
    cfg.use_online_api = true;
    cfg.api_url_address = "https://oauth-proxy.test/baidu/refresh";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    bool saw_proxy = false;
    FakeHttpTransport tr(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("https://oauth-proxy.test/baidu/refresh") !=
              std::string::npos) {
            saw_proxy = true;
            resp.status = 200;
            resp.body =
                R"({"access_token":"proxied-tok","refresh_token":"bd-rt2","expires_in":3600})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    OAuthTokenManager mgr(cfg, "");
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&tr, &tok, &gen), 0);
    EXPECT_TRUE(saw_proxy);
    EXPECT_EQ(tok, "proxied-tok");
  }

  // 3. Baidu P2 APIs: crack_video + custom_crack_ua, encode_filenames,
  //    pcs/file?method=diff under /apps/ossfs, single-RTT pcs/file?method=upload,
  //    baidu_search_lookup, and discover_baidu_account_info.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.access_token = "bd-p2-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "/apps/ossfs";
    cfg.download_api = "crack_video";
    cfg.custom_crack_ua = "CustomCrackUA/1.0";
    cfg.encode_filenames = true;
    cfg.baidu_search_lookup = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_crack_locate = false;
    bool saw_crack_ua = false;
    bool saw_single_rtt = false;
    bool saw_search = false;
    bool saw_diff_init = false;
    bool saw_diff_poll = false;
    std::string encoded_remote_name = encode_baidu_name("col:on.txt");
    std::string upload_body = "single-rtt-hello";
    struct iovec uiov {
      upload_body.data(), upload_body.size()
    };
    IovecUploadSource usrc(&uiov, 1);
    std::string expected_md5;
    ASSERT_EQ(compute_md5_hex(&usrc, 0, usrc.size(), &expected_md5), 0);

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=locatedownload") != std::string::npos) {
            saw_crack_locate =
                req.url.find("type=M3U8_AUTO_1080") != std::string::npos;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "user-agent") &&
                  h.value == "CustomCrackUA/1.0") {
                saw_crack_ua = true;
              }
            }
            resp.status = 200;
            resp.body =
                R"({"urls":[{"url":"https://crack-cdn.bd.test/f1?expires=4000000000"}]})";
            return 0;
          }
          if (req.url.find("https://crack-cdn.bd.test/f1") !=
              std::string::npos) {
            resp.status = 206;
            resp.body = "CRACK";
            return 0;
          }
          if (req.url.find("pcs/file?method=upload") != std::string::npos) {
            saw_single_rtt = true;
            resp.status = 200;
            resp.body = R"({"fs_id":777,"path":"/apps/ossfs/)" +
                        json_escape(encoded_remote_name) +
                        R"(","size":16,"md5":")" + expected_md5 + R"("})";
            return 0;
          }
          if (req.url.find("xpan/file?method=search") != std::string::npos) {
            saw_search = true;
            resp.status = 200;
            resp.body = R"({"errno":0,"list":[{"fs_id":777,"path":"/apps/ossfs/)" +
                        json_escape(encoded_remote_name) +
                        R"(","server_filename":")" +
                        json_escape(encoded_remote_name) +
                        R"(","isdir":0,"size":16,"server_mtime":1700000000,"md5":")" +
                        expected_md5 + R"("}]})";
            return 0;
          }
          if (req.url.find("pcs/file?method=diff") != std::string::npos) {
            if (req.url.find("cursor=null") != std::string::npos) {
              saw_diff_init = true;
              resp.status = 200;
              resp.body = R"({"has_more":false,"cursor":"cur-1","entries":[]})";
              return 0;
            }
            saw_diff_poll = true;
            resp.status = 200;
            resp.body =
                R"({"has_more":false,"cursor":"cur-2","reset":false,"entries":[
                  {"path":"/apps/ossfs/new.txt","server_filename":"new.txt","fs_id":888,"isdir":0,"size":4,"server_mtime":1700000001,"isdelete":0,"md5":"0123456789abcdef0123456789abcdef"},
                  {"path":"/apps/ossfs/old.txt","isdelete":1}
                ]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));

    // Single-RTT upload with encoded filename.
    DriveItem up_out;
    ASSERT_EQ(api->upload_new("/apps/ossfs", "col:on.txt", &usrc, &up_out), 0);
    EXPECT_TRUE(saw_single_rtt);
    EXPECT_EQ(up_out.name, "col:on.txt");
    EXPECT_EQ(up_out.id, "/apps/ossfs/" + encoded_remote_name);

    // Search-assisted lookup hits in 1 RTT and decodes name.
    std::vector<DriveItem> found;
    ASSERT_EQ(api->find_children("/apps/ossfs", "col:on.txt", &found), 0);
    EXPECT_TRUE(saw_search);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].name, "col:on.txt");

    // Crack video download with custom UA.
    char buf[5] = {};
    struct iovec riov {
      buf, 5
    };
    IovecSink sink(&riov, 1);
    ASSERT_EQ(api->download(up_out, 0, 5, &sink), 5);
    EXPECT_TRUE(saw_crack_locate);
    EXPECT_TRUE(saw_crack_ua);
    EXPECT_EQ(std::string(buf, 5), "CRACK");

    // Incremental pcs/file?method=diff under /apps/ossfs.
    EXPECT_TRUE(api->supports_change_polling());
    std::string dtok;
    ASSERT_EQ(api->init_change_token(&dtok), 0);
    EXPECT_TRUE(saw_diff_init);
    EXPECT_EQ(dtok, "cur-1");
    ChangeFeedResult feed;
    ASSERT_EQ(api->poll_changes(dtok, &feed), 0);
    EXPECT_TRUE(saw_diff_poll);
    EXPECT_EQ(feed.next_token, "cur-2");
    ASSERT_EQ(feed.changes.size(), 2u);
    EXPECT_FALSE(feed.changes[0].deleted);
    EXPECT_TRUE(feed.changes[1].deleted);
  }
}

TEST(CloudDriveStoreTest,
     P2VfsAdminUdsOfflineFallbackDeferredFutimensBwLimitNfcCaseInsensitiveLargeFileRoIgnorePatternsDiskSpaceAndNoModtime) {
  TempDirGuard tmp("cd_p2_vfs_test");
  std::string sock_path = tmp.path() + "/cd_admin.sock";

  // 1. Live UDS admin server, SIGHUP forget, offline_fallback, deferred futimens,
  //    bwlimit, NFC normalize, case_insensitive, large_file_read_only,
  //    ignore_patterns, disk_space_total_size, expose_lost_and_found, set_xattr.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.journal_dir = tmp.path() + "/journal";
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/rc";
    cfg.read_cache_block_size = 64ULL * 1024;
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 60;
    cfg.admin_socket_path = sock_path;
    cfg.offline_fallback = true;
    cfg.bwlimit_up = 10ULL * 1024 * 1024;
    cfg.bwlimit_down = 10ULL * 1024 * 1024;
    cfg.normalize_unicode_nfc = true;
    cfg.case_insensitive = true;
    cfg.large_file_read_only = 100;
    cfg.ignore_patterns = "*.tmp,.DS_Store";
    cfg.disk_space_total_size = 100ULL * 1024 * 1024 * 1024;
    cfg.expose_lost_and_found = true;
    cfg.dir_cache_ttl_sec = 60;
    cfg.file_cache_ttl_sec = 60;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    ASSERT_NE(shared->admin_server, nullptr);
    ASSERT_TRUE(shared->admin_server->running());

    std::atomic<bool> network_down{false};
    std::string last_patched_mtime;
    std::string last_patched_desc;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (network_down.load()) return -EHOSTUNREACH;
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/about?") != std::string::npos) {
            resp.status = 500;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?") != std::string::npos) {
            if (req.url.find("owners") != std::string::npos) {
              resp.status = 200;
              resp.body =
                  R"({"files":[{"id":"orp-1","name":"stray.txt","size":"4","mimeType":"text/plain"},{"id":"par-1","name":"normal.txt","size":"1","mimeType":"text/plain","parents":["root"]}]})";
              return 0;
            }
            if (req.url.find("name+%3D") != std::string::npos ||
                req.url.find("name%20%3D") != std::string::npos) {
              if (req.url.find("caf%C3%A9.txt") != std::string::npos) {
                resp.status = 200;
                resp.body =
                    R"({"files":[{"id":"f-nfc","name":"caf\u00e9.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592"}]})";
                return 0;
              }
              if (req.url.find("big.bin") != std::string::npos) {
                resp.status = 200;
                resp.body =
                    R"({"files":[{"id":"f-big","name":"big.bin","size":"200","mimeType":"application/octet-stream","md5Checksum":"0123456789abcdef0123456789abcdef"}]})";
                return 0;
              }
              resp.status = 200;
              resp.body = R"({"files":[]})";
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"files":[
                  {"id":"f-rd","name":"readme.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592"},
                  {"id":"f-nfc","name":"caf\u00e9.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592"},
                  {"id":"f-big","name":"big.bin","size":"200","mimeType":"application/octet-stream","md5Checksum":"0123456789abcdef0123456789abcdef"},
                  {"id":"f-ign","name":"scratch.tmp","size":"3","mimeType":"text/plain"},
                  {"id":"f-ds","name":".DS_Store","size":"3","mimeType":"application/octet-stream"}
                ]})";
            return 0;
          }
          if (req.url.find("/files/f-rd?alt=media") != std::string::npos) {
            resp.status = 200;
            resp.body = "hello";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("uploadType=multipart") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"up-def-1","name":"deferred.txt","size":"4","mimeType":"text/plain","md5Checksum":"098f6bcd4621d373cade4e832627b4f6"})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/up-def-1") != std::string::npos) {
            auto doc = parse_json(req.body);
            if (doc) last_patched_mtime = json_str(doc["modifiedTime"]);
            resp.status = 200;
            resp.body =
                R"({"id":"up-def-1","name":"deferred.txt","size":"4","mimeType":"text/plain","modifiedTime":")" +
                last_patched_mtime + R"("})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/f-rd") != std::string::npos) {
            auto doc = parse_json(req.body);
            if (doc) last_patched_desc = json_str(doc["description"]);
            resp.status = 200;
            resp.body =
                R"({"id":"f-rd","name":"readme.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592","description":")" +
                last_patched_desc + R"(","starred":true})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({2, 1000, 2000});
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);

    // ignore_patterns filters scratch.tmp & .DS_Store from list_dir & stat,
    // and expose_lost_and_found appends virtual /lost+found!
    ObjectList ents;
    ASSERT_EQ(store.list_dir("/", ents, nullptr), 0);
    bool saw_readme = false, saw_lost = false, saw_ignored = false;
    for (const auto &e : ents) {
      if (e.name() == "readme.txt") saw_readme = true;
      if (e.name() == "lost+found") saw_lost = true;
      if (e.name() == "scratch.tmp" || e.name() == ".DS_Store") {
        saw_ignored = true;
      }
    }
    EXPECT_TRUE(saw_readme);
    EXPECT_TRUE(saw_lost);
    EXPECT_FALSE(saw_ignored);

    struct stat st {};
    EXPECT_EQ(store.stat("/scratch.tmp", &st, nullptr), -ENOENT);
    const char *ign_data = "x";
    struct iovec ign_iov {
      const_cast<char *>(ign_data), 1
    };
    EXPECT_EQ(store.put_object("/foo.tmp", &ign_iov, 1), -EACCES);

    // /lost+found lists orphans.
    ObjectList orps;
    ASSERT_EQ(store.list_dir("/lost+found", orps, nullptr), 0);
    ASSERT_EQ(orps.size(), 1u);
    EXPECT_EQ(orps[0].name(), "stray.txt");

    // case_insensitive resolves /README.TXT to readme.txt.
    ASSERT_EQ(store.stat("/README.TXT", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 5);

    // normalize_unicode_nfc resolves NFD "cafe\xcc\x81.txt" -> NFC "caf\xc3\xa9.txt".
    ASSERT_EQ(store.stat("/cafe\xcc\x81.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 5);

    // large_file_read_only (> 100 bytes) marks /big.bin 0444 and rejects overwrite/truncate.
    ASSERT_EQ(store.stat("/big.bin", &st, nullptr), 0);
    EXPECT_EQ(st.st_mode & 0777, 0444u);
    EXPECT_EQ(store.put_object("/big.bin", &ign_iov, 1), -EROFS);
    EXPECT_EQ(store.truncate_object("/big.bin", 10), -EROFS);

    // disk_space_total_size synthetic fallback when get_quota fails.
    struct statvfs vfs {};
    ASSERT_EQ(store.statfs(&vfs), 0);
    EXPECT_EQ(vfs.f_blocks * vfs.f_bsize, cfg.disk_space_total_size);

    // Writable set_xattr updates Google Drive metadata.
    const char *desc = "important-readme";
    ASSERT_EQ(store.set_xattr("/readme.txt", "user.clouddrive.description",
                              desc, std::strlen(desc), 0),
              0);
    EXPECT_EQ(last_patched_desc, "important-readme");
    char xbuf[128] = {};
    int xn = store.get_xattr("/readme.txt", "user.clouddrive.description", xbuf,
                             sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, static_cast<size_t>(xn)), "important-readme");

    // Read /readme.txt to populate SparseReadCache & exercise BandwidthLimiter.
    char rbuf[5] = {};
    struct iovec riov {
      rbuf, 5
    };
    ASSERT_EQ(store.get_object_range("/readme.txt", &riov, 1, 0), 5);
    EXPECT_EQ(std::string(rbuf, 5), "hello");
    EXPECT_GT(shared->bw_limiter->total_down_bytes(), 0u);

    // Deferred futimens on queued async writeback entry.
    const char *ddata = "test";
    struct iovec diov {
      const_cast<char *>(ddata), 4
    };
    ASSERT_EQ(store.put_object("/deferred.txt", &diov, 1), 4);
    ASSERT_EQ(store.set_times("/deferred.txt", 1700001234000LL, 0), 0);
    shared->journal->promote_all_delayed_entries();
    RecoveryReport rep;
    ASSERT_EQ(store.recover_pending_uploads(&rep), 0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(last_patched_mtime, format_rfc3339_utc(1700001234));

    // Live UDS admin commands.
    std::string resp;
    ASSERT_EQ(send_admin_command(sock_path, "cd-status", &resp), 0);
    EXPECT_NE(resp.find("\"provider\":\"gdrive\""), std::string::npos);
    ASSERT_EQ(send_admin_command(sock_path, "cd-queue", &resp), 0);
    EXPECT_NE(resp.find("\"enabled\":true"), std::string::npos);
    ASSERT_EQ(send_admin_command(sock_path, "cd-poll-now", &resp), 0);
    EXPECT_NE(resp.find("OK"), std::string::npos);
    EXPECT_TRUE(shared->force_poll_requested.load());

    // Offline fallback: simulate network outage -> check_bucket, stat, list_dir,
    // and cached read still succeed; mutations return -EROFS!
    network_down.store(true);
    ASSERT_EQ(store.check_bucket(false), 0);
    EXPECT_TRUE(shared->offline_mode.load());
    ASSERT_EQ(store.stat("/readme.txt", &st, nullptr), 0);
    ObjectList off_ents;
    ASSERT_EQ(store.list_dir("/", off_ents, nullptr), 0);
    EXPECT_FALSE(off_ents.empty());
    std::memset(rbuf, 0, sizeof(rbuf));
    ASSERT_EQ(store.get_object_range("/readme.txt", &riov, 1, 0), 5);
    EXPECT_EQ(std::string(rbuf, 5), "hello");
    EXPECT_EQ(store.put_object("/offline_write.txt", &diov, 1), -EROFS);
    EXPECT_EQ(store.delete_object("/readme.txt"), -EROFS);
    EXPECT_EQ(store.set_times("/readme.txt", 1700000000000LL, 0), -EROFS);

    // Network recovers -> check_bucket auto-clears offline_mode.
    network_down.store(false);
    ASSERT_EQ(store.check_bucket(false), 0);
    EXPECT_FALSE(shared->offline_mode.load());

    // Admin cd-forget & cd-read-cache-purge + SIGHUP cache forget.
    ASSERT_EQ(send_admin_command(sock_path, "cd-read-cache-purge", &resp), 0);
    EXPECT_EQ(shared->read_cache->entry_count(), 0u);
    ASSERT_EQ(send_admin_command(sock_path, "cd-forget", &resp), 0);
    EXPECT_LE(shared->id_cache->size(), 1u);

    shared->id_cache->put("/temp_hup", DriveItem{"id-hup", "temp_hup", "root",
                                                 false, 1, {}, "v1"});
    EXPECT_GT(shared->id_cache->size(), 1u);
    signal_clouddrive_cache_forget();
    shared->check_sighup_forget();
    EXPECT_LE(shared->id_cache->size(), 1u);
  }

  // 2. no_modtime=true updates local cache without remote PATCH.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.no_modtime = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/a.txt",
                          DriveItem{"id-a", "a.txt", "root", false, 3, {}, "v1"});
    int patch_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPatch) patch_calls++;
          resp.status = 500;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.set_times("/a.txt", 1700009999000LL, 0), 0);
    EXPECT_EQ(patch_calls, 0);
    struct stat st {};
    ASSERT_EQ(store.stat("/a.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_mtim.tv_sec, 1700009999);
  }
}

TEST(CloudDriveStoreTest, Category1VersionsTrashAndAdminCommands) {
  // 1. OneDrive list_versions + restore_version via store & UDS admin plane.
  {
    TempDirGuard dir("cd_cat1_od_ver");
    std::string sock_path = dir.path() + "/admin.sock";
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.drive_id = "drv-1";
    cfg.admin_socket_path = sock_path;
    cfg.read_cache = true;
    cfg.read_cache_dir = dir.path() + "/rc";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", DriveItem{"root", "", "", true, 0, {}, "rv"});
    shared->id_cache->put("/doc.txt",
                          DriveItem{"item-1", "doc.txt", "root", false, 5, {}, "v2"});
    shared->download_urls->put("item-1", "v2", "https://cdn.example/old");

    int restore_calls = 0;
    auto make_store = [&]() -> std::unique_ptr<CloudDriveStore> {
      auto transport = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            if (req.method == HttpMethod::kGet &&
                req.url.find("/items/item-1/versions") != std::string::npos) {
              resp.status = 200;
              resp.body =
                  R"({"value":[{"id":"2.0","size":10,"lastModifiedDateTime":"2026-01-02T00:00:00Z"},{"id":"1.0","size":5,"lastModifiedDateTime":"2026-01-01T00:00:00Z"}]})";
              return 0;
            }
            if (req.method == HttpMethod::kPost &&
                req.url.find("/items/item-1/versions/1.0/restoreVersion") !=
                    std::string::npos) {
              restore_calls++;
              resp.status = 204;
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                  shared->download_urls, shared->provider_shared);
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = make_store;
    }

    std::string resp;
    ASSERT_EQ(send_admin_command(sock_path, "help", &resp), 0);
    EXPECT_NE(resp.find("cd-versions"), std::string::npos);
    EXPECT_NE(resp.find("cd-restore-version"), std::string::npos);
    EXPECT_NE(resp.find("cd-empty-trash"), std::string::npos);
    EXPECT_NE(resp.find("cd-untrash"), std::string::npos);

    ASSERT_EQ(send_admin_command(sock_path, "cd-versions /doc.txt", &resp), 0);
    EXPECT_NE(resp.find("\"id\":\"2.0\""), std::string::npos);
    EXPECT_NE(resp.find("\"id\":\"1.0\""), std::string::npos);

    ASSERT_EQ(
        send_admin_command(sock_path, "cd-restore-version /doc.txt 1.0", &resp),
        0);
    EXPECT_NE(resp.find("OK restored version 1.0"), std::string::npos);
    EXPECT_EQ(restore_calls, 1);
    std::string dummy_url;
    EXPECT_FALSE(shared->download_urls->get("item-1", "v2", &dummy_url));
    DriveItem cached;
    EXPECT_EQ(shared->id_cache->lookup("/doc.txt", &cached),
              IdPathCache::LookupStatus::kMiss);
  }

  // 2. Google Drive empty_trash + untrash_item via UDS admin plane.
  {
    TempDirGuard dir("cd_cat1_gd_trash");
    std::string sock_path = dir.path() + "/admin.sock";
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.admin_socket_path = sock_path;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int empty_calls = 0;
    int untrash_calls = 0;
    auto make_store = [&]() -> std::unique_ptr<CloudDriveStore> {
      auto transport = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            if (req.method == HttpMethod::kDelete &&
                req.url.find("/files/trash") != std::string::npos) {
              empty_calls++;
              resp.status = 204;
              return 0;
            }
            if (req.method == HttpMethod::kPatch &&
                req.url.find("/files/tr-99?") != std::string::npos &&
                req.body.find("\"trashed\":false") != std::string::npos) {
              untrash_calls++;
              resp.status = 200;
              resp.body =
                  R"({"id":"tr-99","name":"recovered.bin","mimeType":"application/octet-stream","size":"12","modifiedTime":"2026-01-01T00:00:00Z","parents":["root"]})";
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                      shared->provider_shared);
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = make_store;
    }

    std::string resp;
    ASSERT_EQ(send_admin_command(sock_path, "cd-untrash tr-99", &resp), 0);
    EXPECT_NE(resp.find("OK untrashed tr-99 (name=recovered.bin)"),
              std::string::npos);
    EXPECT_EQ(untrash_calls, 1);

    ASSERT_EQ(send_admin_command(sock_path, "cd-empty-trash", &resp), 0);
    EXPECT_NE(resp.find("OK trash emptied"), std::string::npos);
    EXPECT_EQ(empty_calls, 1);
  }
}

TEST(CloudDriveTransportTest, Category1OneDriveSocketIoWebSocketPushClient) {
  // RFC 6455 §1.3 official Sec-WebSocket-Accept vector + URL builder check.
  EXPECT_EQ(compute_websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
  EXPECT_EQ(build_socketio_ws_url("https://push.svc.ms/socket.io/?token=abc"),
            "wss://push.svc.ms/socket.io/?token=abc&EIO=4&transport=websocket");
  EXPECT_EQ(
      build_socketio_ws_url("http://127.0.0.1:9999/socket.io/?EIO=4&transport=websocket"),
      "ws://127.0.0.1:9999/socket.io/?EIO=4&transport=websocket");

  // Local loopback mock RFC 6455 + Engine.IO v4 / Socket.IO v4 server.
  int srv = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(srv, 0);
  int opt = 1;
  ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(srv, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)),
            0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(srv, reinterpret_cast<struct sockaddr *>(&addr), &alen),
            0);
  uint16_t port = ntohs(addr.sin_port);
  ASSERT_EQ(::listen(srv, 4), 0);

  std::atomic<bool> saw_sio_connect{false};
  std::atomic<bool> saw_eio_pong{false};
  std::atomic<bool> saw_ws_pong{false};
  std::atomic<bool> server_done{false};

  auto send_server_frame = [](int fd, uint8_t opcode, std::string_view payload) {
    std::string frame;
    frame.push_back(static_cast<char>(0x80 | (opcode & 0x0F)));
    frame.push_back(static_cast<char>(payload.size()));
    frame.append(payload.data(), payload.size());
    (void)::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL);
  };
  auto read_client_frame = [](int fd, uint8_t *op_out,
                              std::string *payload_out) -> bool {
    auto read_n = [fd](uint8_t *p, size_t n) -> bool {
      size_t got = 0;
      while (got < n) {
        ssize_t r = ::recv(fd, p + got, n - got, 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
      }
      return true;
    };
    uint8_t h[2];
    if (!read_n(h, 2)) return false;
    *op_out = h[0] & 0x0F;
    bool masked = (h[1] & 0x80) != 0;
    size_t len = h[1] & 0x7F;
    if (!masked || len >= 126) return false;
    uint8_t mask[4];
    if (!read_n(mask, 4)) return false;
    payload_out->assign(len, '\0');
    if (len > 0 && !read_n(reinterpret_cast<uint8_t *>(payload_out->data()), len)) {
      return false;
    }
    for (size_t i = 0; i < len; i++) {
      (*payload_out)[i] =
          static_cast<char>(static_cast<uint8_t>((*payload_out)[i]) ^ mask[i & 3]);
    }
    return true;
  };

  std::thread server_thread([&]() {
    int cfd = ::accept(srv, nullptr, nullptr);
    if (cfd < 0) {
      server_done.store(true);
      return;
    }
    DEFER(::close(cfd));
    std::string hs;
    char tmp[1024];
    while (hs.find("\r\n\r\n") == std::string::npos) {
      ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
      if (n <= 0) break;
      hs.append(tmp, static_cast<size_t>(n));
    }
    std::string ws_key;
    size_t kp = hs.find("Sec-WebSocket-Key:");
    if (kp != std::string::npos) {
      size_t vs = kp + 18;
      while (vs < hs.size() && hs[vs] == ' ') vs++;
      size_t ve = hs.find("\r\n", vs);
      ws_key = hs.substr(vs, ve - vs);
    }
    std::string accept = compute_websocket_accept_key(ws_key);
    std::string resp = "HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: websocket\r\n"
                       "Connection: Upgrade\r\n"
                       "Sec-WebSocket-Accept: " +
                       accept + "\r\n\r\n";
    (void)::send(cfd, resp.data(), resp.size(), MSG_NOSIGNAL);

    // 1. Engine.IO OPEN -> expect client "40"
    send_server_frame(cfd, 0x1,
                      R"(0{"sid":"s1","pingInterval":5000,"pingTimeout":5000})");
    uint8_t op = 0;
    std::string pl;
    if (read_client_frame(cfd, &op, &pl) && op == 0x1 && pl == "40") {
      saw_sio_connect.store(true);
    }
    // 2. Socket.IO CONNECT ACK + Engine.IO PING -> expect "3"
    send_server_frame(cfd, 0x1, R"(40{"sid":"ns1"})");
    send_server_frame(cfd, 0x1, "2");
    if (read_client_frame(cfd, &op, &pl) && op == 0x1 && pl == "3") {
      saw_eio_pong.store(true);
    }
    // 3. RFC 6455 Ping -> expect Pong (0xA)
    send_server_frame(cfd, 0x9, "hb");
    if (read_client_frame(cfd, &op, &pl) && op == 0xA && pl == "hb") {
      saw_ws_pong.store(true);
    }
    // 4. Push notification event!
    send_server_frame(cfd, 0x1, R"(42["notification","drive-changed"])");
    // Keep socket open briefly until client stops.
    char drain[64];
    (void)::recv(cfd, drain, sizeof(drain), 0);
    server_done.store(true);
  });

  TempDirGuard dir("cd_cat1_sio");
  std::string sock_path = dir.path() + "/admin.sock";
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "od-tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.drive_id = "drv-1";
  cfg.use_socketio_changes = true;
  cfg.tls_verify = false;
  cfg.admin_socket_path = sock_path;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  std::string notif_url =
      "http://127.0.0.1:" + std::to_string(port) + "/socket.io/?token=t1";
  {
    std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
    shared->admin_store_factory = [&]() -> std::unique_ptr<CloudDriveStore> {
      auto transport = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            if (req.url.find("/subscriptions/socketIo") != std::string::npos) {
              resp.status = 200;
              resp.body = "{\"notificationUrl\":\"" + notif_url + "\"}";
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                  shared->download_urls, shared->provider_shared);
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
  }

  shared->start_socketio_if_needed();
  for (int i = 0; i < 100 && !shared->force_poll_requested.load(); i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  EXPECT_TRUE(saw_sio_connect.load());
  EXPECT_TRUE(saw_eio_pong.load());
  EXPECT_TRUE(saw_ws_pong.load());
  EXPECT_TRUE(shared->force_poll_requested.load());

  std::string status_resp;
  ASSERT_EQ(send_admin_command(sock_path, "cd-status", &status_resp), 0);
  EXPECT_NE(status_resp.find("\"socketio_connected\":true"), std::string::npos);
  EXPECT_NE(status_resp.find("\"socketio_notifications\":1"), std::string::npos);

  shared->stop_socketio();
  ::close(srv);
  server_thread.join();
}

TEST(CloudDriveStoreTest, GdriveAsyncWritebackSetTimesWithAtimeAndRace) {
  // 1. Reproduce rsync -t: stat(ENOENT) -> put_object (async_writeback) ->
  //    utimensat setting BOTH mtime and atime -> upload + deferred set_mtime.
  {
    TempDirGuard dir("cd_gd_rsync_mtime");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 2;
    cfg.journal_dir = dir.path() + "/journal";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int bad_empty_id_patches = 0;
    int good_mtime_patches = 0;
    std::string patched_mtime_body;
    bool uploaded = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            resp.status = 200;
            resp.body = uploaded
                            ? R"({"files":[{"id":"gd-file-1","name":"new_rsync.txt","mimeType":"text/plain","size":"5","version":"v1","parents":["root"]}]})"
                            : R"({"files":[]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            uploaded = true;
            resp.status = 200;
            resp.body =
                R"({"id":"gd-file-1","name":"new_rsync.txt","mimeType":"text/plain","size":"5","version":"v1","parents":["root"]})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/?") != std::string::npos) {
            bad_empty_id_patches++;
            resp.status = 404;
            resp.body = "<!DOCTYPE html><html>404</html>";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/gd-file-1?") != std::string::npos) {
            good_mtime_patches++;
            patched_mtime_body = req.body;
            auto doc = parse_json(req.body);
            std::string mt = doc ? json_str(doc["modifiedTime"]) : "";
            resp.status = 200;
            resp.body =
                std::string(R"({"id":"gd-file-1","name":"new_rsync.txt","mimeType":"text/plain","size":"5","version":"v2","modifiedTime":")") +
                mt + R"(","parents":["root"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);

    // Negative stat before create (what rsync does first).
    struct stat st {};
    EXPECT_EQ(store.stat("/new_rsync.txt", &st, nullptr), -ENOENT);

    // Write new file under async_writeback -> queued in journal with empty id.
    const char *payload = "hello";
    struct iovec wiov {
      const_cast<char *>(payload), 5
    };
    ASSERT_EQ(store.put_object("/new_rsync.txt", &wiov, 1), 5);
    EXPECT_TRUE(shared->journal->has_active_for_path("/new_rsync.txt"));

    // Call set_times with BOTH mtime AND atime (exact POSIX utimensat from rsync -t).
    ASSERT_EQ(
        store.set_times("/new_rsync.txt", 1700001111000LL, 1700002222000LL), 0);
    EXPECT_EQ(bad_empty_id_patches, 0);

    // Both stat() and list_dir() must reflect desired mtime before flush.
    ASSERT_EQ(store.stat("/new_rsync.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_mtim.tv_sec, 1700001111);
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/", entries), 0);
    bool found_entry = false;
    for (const auto &e : entries) {
      if (e.name() == "new_rsync.txt") {
        found_entry = true;
        EXPECT_EQ(e.mtime().tv_sec, 1700001111);
      }
    }
    EXPECT_TRUE(found_entry);

    // Flush queued upload -> uploads file and applies deferred modifiedTime.
    shared->journal->promote_all_delayed_entries();
    RecoveryReport rep;
    ASSERT_EQ(store.recover_pending_uploads(&rep), 0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(bad_empty_id_patches, 0);
    EXPECT_EQ(good_mtime_patches, 1);
    EXPECT_NE(patched_mtime_body.find(format_rfc3339_utc(1700001111)),
              std::string::npos);

    // Subsequent synchronous set_times with both mtime & atime succeeds too.
    ASSERT_EQ(
        store.set_times("/new_rsync.txt", 1700003333000LL, 1700004444000LL), 0);
    EXPECT_EQ(good_mtime_patches, 2);
    EXPECT_NE(patched_mtime_body.find(format_rfc3339_utc(1700003333)),
              std::string::npos);
  }

  // 2. UploadJournal::complete_or_take_newer_mtime closes in-flight race.
  {
    TempDirGuard dir("cd_gd_mtime_race");
    UploadJournal j(dir.path(), Provider::kGoogleDrive);
    ASSERT_EQ(j.init(), 0);
    const char *d = "abc";
    struct iovec iov {
      const_cast<char *>(d), 3
    };
    IovecUploadSource src(&iov, 1);
    UploadJournalEntry ent;
    ASSERT_EQ(j.enqueue_async_upload("/race.txt", "", "root", "race.txt", "",
                                     &src, &ent, 0),
              0);
    auto claimed = j.claim_due_entries();
    ASSERT_EQ(claimed.size(), 1u);
    // Simulate utimensat arriving while upload is in-flight after initial check.
    ASSERT_TRUE(j.set_desired_mtime_for_path("/race.txt", 1700005555));
    time_t newer = 0;
    EXPECT_FALSE(j.complete_or_take_newer_mtime(claimed[0].entry_id, 0, &newer));
    EXPECT_EQ(newer, 1700005555);
    EXPECT_TRUE(j.has_active_for_path("/race.txt"));
    // Once applied_mtime matches desired_mtime_sec, completion succeeds.
    EXPECT_TRUE(
        j.complete_or_take_newer_mtime(claimed[0].entry_id, 1700005555, &newer));
    EXPECT_FALSE(j.has_active_for_path("/race.txt"));
  }

  // 3. no_modtime=true with atime_ms > 0 on Google Drive skips remote PATCH,
  //    and GoogleDriveApi::set_mtime rejects empty item ID with -ESTALE.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.no_modtime = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put(
        "/nm.txt", DriveItem{"id-nm", "nm.txt", "root", false, 3, {}, "v1"});
    int patch_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPatch) patch_calls++;
          resp.status = 500;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    DriveItem empty_item;
    DriveItem dummy_out;
    EXPECT_EQ(api->set_mtime(empty_item, timespec{1700001234, 0}, &dummy_out),
              -ESTALE);
    EXPECT_EQ(patch_calls, 0);

    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.set_times("/nm.txt", 1700009999000LL, 1700008888000LL), 0);
    EXPECT_EQ(patch_calls, 0);
  }
}

TEST(CloudDriveStoreTest, GdrivePosixSymlinksAutoPosixAndLongTargets) {
  // 1. Config JSON round-trip for gdrive_symlink_mode.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.expose_shortcuts = true;
    cfg.gdrive_symlink_mode = "posix";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    CloudDriveConfig reloaded;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0)
        << err;
    EXPECT_EQ(reloaded.gdrive_symlink_mode, "posix");
  }

  // Shared mock Google Drive server storing shortcuts & multipart symlink files.
  struct MockGdriveFile {
    std::string id;
    std::string name;
    std::string mime;
    std::string parent_id;
    std::string body;
    std::string target_id;
    std::map<std::string, std::string> props;
    std::string modified_time = "2025-01-01T00:00:00Z";
  };

  auto build_file_json = [](const MockGdriveFile &f) {
    std::string j = "{\"id\":\"" + f.id + "\",\"name\":\"" +
                    json_escape(f.name) + "\",\"mimeType\":\"" +
                    json_escape(f.mime) + "\",\"size\":\"" +
                    std::to_string(f.body.size()) + "\",\"version\":\"v1\"" +
                    ",\"modifiedTime\":\"" + f.modified_time +
                    "\",\"parents\":[\"" + f.parent_id + "\"]";
    if (!f.target_id.empty()) {
      j += ",\"shortcutDetails\":{\"targetId\":\"" + f.target_id +
           "\",\"targetMimeType\":\"text/plain\"}";
    }
    if (!f.props.empty()) {
      j += ",\"properties\":{";
      bool first = true;
      for (const auto &[k, v] : f.props) {
        if (!first) j += ',';
        first = false;
        j += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
      }
      j += "}";
    }
    j += "}";
    return j;
  };

  auto run_scenario = [&](const std::string &mode) {
    std::vector<MockGdriveFile> files = {
        {"f-real", "real.txt", "text/plain", "root", "hello", "", {}},
    };
    int next_id = 1;
    int shortcut_creates = 0;
    int posix_symlink_creates = 0;
    int media_downloads = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/") == std::string::npos &&
              req.url.find("/drive/v3/files?") != std::string::npos) {
            auto doc = parse_json(req.body);
            MockGdriveFile f;
            f.id = "sc-" + std::to_string(next_id++);
            f.name = json_str(doc["name"]);
            f.mime = json_str(doc["mimeType"]);
            f.parent_id = json_str(doc["parents"][(size_t)0]);
            f.target_id = json_str(doc["shortcutDetails"]["targetId"]);
            shortcut_creates++;
            files.push_back(f);
            resp.status = 200;
            resp.body = build_file_json(f);
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files?uploadType=multipart") !=
                  std::string::npos) {
            // Parse multipart/related parts: metadata JSON + raw media body.
            std::string ct;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "Content-Type")) ct = h.value;
            }
            size_t bpos = ct.find("boundary=");
            EXPECT_NE(bpos, std::string::npos);
            std::string delim = "--" + ct.substr(bpos + 9);
            size_t p1 = req.body.find(delim);
            size_t jstart = req.body.find("\r\n\r\n", p1) + 4;
            size_t p2 = req.body.find("\r\n" + delim, jstart);
            std::string meta_json = req.body.substr(jstart, p2 - jstart);
            size_t mstart = req.body.find("\r\n\r\n", p2 + 2) + 4;
            size_t pend = req.body.find("\r\n" + delim + "--", mstart);
            std::string media_body = req.body.substr(mstart, pend - mstart);

            auto doc = parse_json(meta_json);
            EXPECT_TRUE(static_cast<bool>(doc));
            MockGdriveFile f;
            f.id = "sym-" + std::to_string(next_id++);
            f.name = json_str(doc["name"]);
            f.mime = json_str(doc["mimeType"]);
            f.parent_id = json_str(doc["parents"][(size_t)0]);
            f.body = media_body;
            auto props = doc["properties"];
            for (size_t i = 0; props && i < props.num_children(); ++i) {
              auto ch = props[i];
              std::string k(ch.key().data(), ch.key().size());
              std::string v = json_str(ch);
              // Enforce Google Drive's real 124-byte property limit!
              EXPECT_LE(k.size() + v.size(), 124u);
              f.props[k] = v;
            }
            posix_symlink_creates++;
            files.push_back(f);
            resp.status = 200;
            resp.body = build_file_json(f);
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("alt=media") != std::string::npos) {
            media_downloads++;
            for (const auto &f : files) {
              if (req.url.find("/files/" + f.id + "?") != std::string::npos) {
                resp.status = 200;
                resp.body = f.body;
                return 0;
              }
            }
            resp.status = 404;
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/drive/v3/files/") != std::string::npos) {
            auto doc = parse_json(req.body);
            std::string mt = doc ? json_str(doc["modifiedTime"]) : "";
            for (auto &f : files) {
              if (req.url.find("/files/" + f.id + "?") != std::string::npos) {
                if (!mt.empty()) f.modified_time = mt;
                resp.status = 200;
                resp.body = build_file_json(f);
                return 0;
              }
            }
            resp.status = 404;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            std::string qdec = url_decode(req.url);
            resp.status = 200;
            std::string out = "{\"files\":[";
            bool first = true;
            for (const auto &f : files) {
              if (qdec.find("name = '") != std::string::npos) {
                std::string needle = "name = '" + f.name + "'";
                if (qdec.find(needle) == std::string::npos) continue;
              }
              if (!first) out += ',';
              first = false;
              out += build_file_json(f);
            }
            out += "]}";
            resp.body = std::move(out);
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.expose_shortcuts = true;
    cfg.gdrive_symlink_mode = mode;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);

    // A. Target that already exists ("real.txt")
    ASSERT_EQ(store.put_symlink("/to_real", "real.txt"), 8);
    if (mode == "auto") {
      EXPECT_EQ(shortcut_creates, 1);
      EXPECT_EQ(posix_symlink_creates, 0);
    } else {
      EXPECT_EQ(shortcut_creates, 0);
      EXPECT_EQ(posix_symlink_creates, 1);
    }

    // B. Dangling relative target
    ASSERT_EQ(store.put_symlink("/dangling", "not_yet/file.txt"), 16);
    // C. External absolute target
    ASSERT_EQ(store.put_symlink("/abs_ext", "/usr/bin/python3"), 16);
    // D. Mount-escaping relative target
    ASSERT_EQ(store.put_symlink("/escape", "../../etc/hosts"), 15);
    // E. Special chars (spaces, +, %20, UTF-8)
    const std::string special_target = "dir/a b+c%20测试.txt";
    ASSERT_EQ(store.put_symlink("/special", special_target),
              static_cast<ssize_t>(special_target.size()));
    // F. Long target (> 124 bytes, exceeds Google Drive property limit)
    std::string long_target = "../" + std::string(200, 'x') + "/leaf.bin";
    ASSERT_EQ(store.put_symlink("/long_link", long_target),
              static_cast<ssize_t>(long_target.size()));

    // Clear id_cache to verify cold remote reload from Drive files.list!
    shared->id_cache->clear_keeping_root();
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/", entries), 0);

    auto find_dtype = [&](std::string_view name) -> int {
      for (const auto &e : entries) {
        if (e.name() == name) return e.type();
      }
      return -1;
    };
    EXPECT_EQ(find_dtype("dangling"), DT_LNK);
    EXPECT_EQ(find_dtype("abs_ext"), DT_LNK);
    EXPECT_EQ(find_dtype("escape"), DT_LNK);
    EXPECT_EQ(find_dtype("special"), DT_LNK);
    EXPECT_EQ(find_dtype("long_link"), DT_LNK);
    if (mode == "posix") {
      EXPECT_EQ(find_dtype("to_real"), DT_LNK);
    }

    struct stat st {};
    std::string got;
    ASSERT_EQ(store.stat("/dangling", &st, nullptr), 0);
    EXPECT_TRUE(S_ISLNK(st.st_mode));
    EXPECT_EQ(st.st_size, 16);
    ASSERT_EQ(store.get_symlink("/dangling", got), 0);
    EXPECT_EQ(got, "not_yet/file.txt");

    ASSERT_EQ(store.get_symlink("/abs_ext", got), 0);
    EXPECT_EQ(got, "/usr/bin/python3");

    ASSERT_EQ(store.get_symlink("/escape", got), 0);
    EXPECT_EQ(got, "../../etc/hosts");

    ASSERT_EQ(store.get_symlink("/special", got), 0);
    EXPECT_EQ(got, special_target);
    // Short symlinks resolve from properties with ZERO media downloads!
    EXPECT_EQ(media_downloads, 0);

    // Long symlink downloads body once, caches target in id_cache, 0 RTT after.
    ASSERT_EQ(store.stat("/long_link", &st, nullptr), 0);
    EXPECT_TRUE(S_ISLNK(st.st_mode));
    EXPECT_EQ(static_cast<size_t>(st.st_size), long_target.size());
    ASSERT_EQ(store.get_symlink("/long_link", got), 0);
    EXPECT_EQ(got, long_target);
    EXPECT_EQ(media_downloads, 1);
    ASSERT_EQ(store.get_symlink("/long_link", got), 0);
    EXPECT_EQ(got, long_target);
    EXPECT_EQ(media_downloads, 1);

    // set_times on a long POSIX symlink preserves S_IFLNK and cached target!
    ASSERT_EQ(store.set_times("/long_link", 1700007777000LL, 1700008888000LL),
              0);
    ASSERT_EQ(store.stat("/long_link", &st, nullptr), 0);
    EXPECT_TRUE(S_ISLNK(st.st_mode));
    EXPECT_EQ(st.st_mtim.tv_sec, 1700007777);
    ASSERT_EQ(store.get_symlink("/long_link", got), 0);
    EXPECT_EQ(got, long_target);
    EXPECT_EQ(media_downloads, 1);

    // Verify IdPathCache v7 snapshot persists is_symlink + symlink_target!
    TempDirGuard snap_dir("cd_gd_sym_snap");
    std::string snap_path = snap_dir.path() + "/meta.bin";
    ASSERT_EQ(shared->id_cache->save_snapshot(snap_path, Provider::kGoogleDrive,
                                              "scope-sym", "tok-1"),
              0);
    IdPathCache reloaded(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 1000);
    std::string tok;
    ASSERT_GT(reloaded.load_snapshot(snap_path, Provider::kGoogleDrive,
                                     "scope-sym", 3600, true, &tok),
              0);
    DriveItem snap_sym;
    ASSERT_TRUE(reloaded.get("/special", &snap_sym));
    EXPECT_TRUE(snap_sym.is_symlink);
    EXPECT_EQ(snap_sym.symlink_target, special_target);
  };

  run_scenario("auto");
  run_scenario("posix");
}

TEST(CloudDriveStoreTest, AsyncWritebackRecoverPendingDelegatesToWorkers) {
  TempDirGuard dir("cd_async_recover_delegate");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "gd-tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.async_writeback = true;
  cfg.async_writeback_concurrency = 4;
  cfg.async_writeback_delay_sec = 0;
  cfg.journal_dir = dir.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  int upload_calls = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/files/root?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/files?q=") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"files":[]})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/drive/v3/files") != std::string::npos) {
          upload_calls++;
          resp.status = 200;
          resp.body = "{\"id\":\"gd-" + std::to_string(upload_calls) +
                      "\",\"name\":\"f.bin\",\"mimeType\":\"application/octet-stream\","
                      "\"size\":\"4\",\"version\":\"v1\",\"parents\":[\"root\"]}";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto shared = make_cloud_drive_shared(cfg);
  // Configure async worker opts and mark workers started (without spawning real
  // threads) so we deterministically verify that recover_pending_uploads(nullptr)
  // delegates to the worker pool instead of claiming entries single-threaded.
  shared->set_async_worker_opts(ObjStoreOptions{});
  {
    std::lock_guard<std::mutex> lk(shared->async_mu);
    shared->async_started = true;
  }

  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  ASSERT_EQ(store.check_bucket(false), 0);

  const char *data = "abcd";
  struct iovec iov {
    const_cast<char *>(data), 4
  };
  ASSERT_EQ(store.put_object("/f1.bin", &iov, 1), 4);
  ASSERT_EQ(store.put_object("/f2.bin", &iov, 1), 4);
  ASSERT_EQ(store.put_object("/f3.bin", &iov, 1), 4);
  ASSERT_EQ(shared->journal->active_count(), 3u);

  // 1. Periodic maintenance call (report == nullptr) MUST NOT claim entries
  //    onto the single caller thread when async workers are configured & active.
  ASSERT_EQ(store.recover_pending_uploads(nullptr), 0);
  EXPECT_EQ(upload_calls, 0);
  EXPECT_EQ(shared->journal->active_count(), 3u);
  auto entries = shared->journal->list_entries();
  ASSERT_EQ(entries.size(), 3u);
  for (const auto &e : entries) {
    EXPECT_EQ(e.state, JournalState::kRetryPending);
  }

  // 2. Explicit report != nullptr still runs synchronous recovery for tests.
  RecoveryReport rep;
  ASSERT_EQ(store.recover_pending_uploads(&rep), 0);
  EXPECT_EQ(rep.recovered, 3u);
  EXPECT_EQ(upload_calls, 3);
  EXPECT_EQ(shared->journal->active_count(), 0u);

  // 3. Unmount fallback (shutting_down == true) with report == nullptr still
  //    drains synchronously so unmount never spawns new workers or drops data.
  ASSERT_EQ(store.put_object("/f4.bin", &iov, 1), 4);
  ASSERT_EQ(shared->journal->active_count(), 1u);
  shared->shutting_down.store(true, std::memory_order_release);
  ASSERT_EQ(store.recover_pending_uploads(nullptr), 0);
  EXPECT_EQ(upload_calls, 4);
  EXPECT_EQ(shared->journal->active_count(), 0u);

  // 4. Stopping workers (async_stopping == true, shutting_down == false) also
  //    falls back to synchronous recovery.
  shared->shutting_down.store(false, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lk(shared->async_mu);
    shared->async_stopping = true;
  }
  ASSERT_EQ(store.put_object("/f5.bin", &iov, 1), 4);
  ASSERT_EQ(shared->journal->active_count(), 1u);
  ASSERT_EQ(store.recover_pending_uploads(nullptr), 0);
  EXPECT_EQ(upload_calls, 5);
  EXPECT_EQ(shared->journal->active_count(), 0u);
}

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

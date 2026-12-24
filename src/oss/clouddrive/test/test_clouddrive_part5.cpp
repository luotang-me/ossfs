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

TEST(CloudDriveProviderTest, Category1GoogleDocsInPlaceImportAndBatchOps) {
  // 1. Google Docs in-place import update (preserves file ID & clears export cache)
  //    + Google Drive /batch/drive/v3 create_folder_batch, set_mtime_batch,
  //    get_permissions_batch.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.export_google_docs = true;
    cfg.import_formats = "docx";
    cfg.allow_import_name_change = true;
    cfg.metadata_permissions = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int patch_import_calls = 0;
    int batch_calls = 0;
    std::string last_patch_url;
    std::string last_patch_body;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos &&
              req.url.find("Design") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"doc-keep-id","name":"Design","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-01T00:00:00Z","parents":["root"],"capabilities":{"canEdit":true}}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/doc-keep-id?uploadType=multipart") !=
                  std::string::npos) {
            patch_import_calls++;
            last_patch_url = req.url;
            last_patch_body = req.body;
            resp.status = 200;
            resp.body =
                R"({"id":"doc-keep-id","name":"Design","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-02T00:00:00Z","parents":["root"],"capabilities":{"canEdit":true}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/batch/drive/v3") != std::string::npos) {
            batch_calls++;
            resp.status = 200;
            resp.headers.push_back(
                {"Content-Type", "multipart/mixed; boundary=b_out"});
            if (req.body.find("POST /drive/v3/files?") != std::string::npos) {
              resp.body =
                  "--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-0>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"id":"d-0","name":"sub0","mimeType":"application/vnd.google-apps.folder","parents":["root"]})"
                  "\r\n--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-1>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"id":"d-1","name":"sub1","mimeType":"application/vnd.google-apps.folder","parents":["root"]})"
                  "\r\n--b_out--\r\n";
              return 0;
            }
            if (req.body.find("PATCH /drive/v3/files/") != std::string::npos) {
              resp.body =
                  "--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-0>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"id":"f-0","name":"a.txt","mimeType":"text/plain","size":"3","modifiedTime":"2026-02-01T00:00:00Z","parents":["root"]})"
                  "\r\n--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-1>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"id":"f-1","name":"b.txt","mimeType":"text/plain","size":"3","modifiedTime":"2026-02-02T00:00:00Z","parents":["root"]})"
                  "\r\n--b_out--\r\n";
              return 0;
            }
            if (req.body.find("/permissions?") != std::string::npos) {
              resp.body =
                  "--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-0>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"permissions":[{"id":"p0","type":"anyone","role":"reader"}]})"
                  "\r\n--b_out\r\nContent-Type: application/http\r\nContent-ID: <response-1>\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  R"({"permissions":[{"id":"p1","type":"user","role":"writer","emailAddress":"a@b.com"}]})"
                  "\r\n--b_out--\r\n";
              return 0;
            }
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(false), 0);

    // Existing Google Doc is writable because import_formats="docx" matches!
    struct stat st {};
    ASSERT_EQ(store.stat("/Design.docx", &st, nullptr), 0);
    EXPECT_EQ(st.st_mode & 0777, 0755u);

    // Put overwrites in-place via PATCH preserving doc-keep-id.
    std::string docx_bytes = "PK\x03\x04updated-docx";
    struct iovec iov {
      docx_bytes.data(), docx_bytes.size()
    };
    ASSERT_EQ(store.put_object("/Design.docx", &iov, 1),
              static_cast<ssize_t>(docx_bytes.size()));
    EXPECT_EQ(patch_import_calls, 1);
    EXPECT_NE(last_patch_body.find("application/vnd.google-apps.document"),
              std::string::npos);

    // Batch mkdir, batch set_times, batch get_permissions -> 3 batch RPCs total.
    ASSERT_EQ(store.create_folders_batch("/", {"sub0", "sub1"}), 0);
    shared->id_cache->put(
        "/a.txt", DriveItem{"f-0", "a.txt", "root", false, 3, {}, "v1"});
    shared->id_cache->put(
        "/b.txt", DriveItem{"f-1", "b.txt", "root", false, 3, {}, "v1"});
    ASSERT_EQ(
        store.set_times_batch({{"/a.txt", 1769904000000LL},
                               {"/b.txt", 1769990400000LL}}),
        0);
    ASSERT_EQ(store.prefetch_permissions_batch({"/a.txt", "/b.txt"}), 0);
    EXPECT_EQ(batch_calls, 3);

    char xbuf[256] = {};
    ssize_t xn = store.get_xattr("/a.txt", "user.clouddrive.permissions", xbuf,
                                 sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, static_cast<size_t>(xn)), "p0:anyone:reader");
    xn = store.get_xattr("/b.txt", "user.clouddrive.permissions", xbuf,
                         sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, static_cast<size_t>(xn)),
              "p1:user:writer:a@b.com");
  }

  // 2. OneDrive /$batch create_folder_batch + get_permissions_batch.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.drive_id = "drv-1";
    cfg.metadata_permissions = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", DriveItem{"root", "", "", true, 0, {}, "rv"});
    shared->id_cache->put("/f1.txt",
                          DriveItem{"id-1", "f1.txt", "root", false, 2, {}, "v1"});
    shared->id_cache->put("/f2.txt",
                          DriveItem{"id-2", "f2.txt", "root", false, 2, {}, "v1"});
    int od_batch_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            od_batch_calls++;
            resp.status = 200;
            if (req.body.find("/children") != std::string::npos) {
              resp.body =
                  R"({"responses":[{"id":"0","status":201,"body":{"id":"od-d0","name":"dirA","folder":{},"parentReference":{"id":"root"}}},{"id":"1","status":201,"body":{"id":"od-d1","name":"dirB","folder":{},"parentReference":{"id":"root"}}}]})";
              return 0;
            }
            if (req.body.find("/permissions") != std::string::npos) {
              resp.body =
                  R"({"responses":[{"id":"0","status":200,"body":{"value":[{"id":"op0","roles":["read"],"link":{"scope":"anonymous"}}]}},{"id":"1","status":200,"body":{"value":[{"id":"op1","roles":["write"],"grantedToV2":{"user":{"email":"u@contoso.com"}}}]}}]})";
              return 0;
            }
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls, shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.create_folders_batch("/", {"dirA", "dirB"}), 0);
    ASSERT_EQ(store.prefetch_permissions_batch({"/f1.txt", "/f2.txt"}), 0);
    EXPECT_EQ(od_batch_calls, 2);

    char xbuf[256] = {};
    ssize_t xn = store.get_xattr("/f1.txt", "user.clouddrive.permissions", xbuf,
                                 sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, static_cast<size_t>(xn)), "op0:read:anonymous");
    xn = store.get_xattr("/f2.txt", "user.clouddrive.permissions", xbuf,
                         sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, static_cast<size_t>(xn)),
              "op1:write:u@contoso.com");
  }
}

TEST(CloudDriveUtilTest, Category1FullUnicodeNfcAndBaiduCrackApis) {
  // 1. Full UAX #15 Unicode NFC: ASCII, Japanese Dakuten/Handakuten, Korean
  //    Hangul Jamo L+V+T, Vietnamese stacked accents (CCC reorder), Cyrillic.
  EXPECT_EQ(normalize_utf8_nfc("plain_ascii.txt"), "plain_ascii.txt");
  // Japanese Hiragana: か (U+304B) + combining dakuten (U+3099) -> が (U+304C)
  EXPECT_EQ(normalize_utf8_nfc("\xE3\x81\x8B\xE3\x82\x99"), "\xE3\x81\x8C");
  // Japanese Hiragana: は (U+306F) + combining handakuten (U+309A) -> ぱ (U+3071)
  EXPECT_EQ(normalize_utf8_nfc("\xE3\x81\xAF\xE3\x82\x9A"), "\xE3\x81\xB1");
  // Japanese Katakana: ウ (U+30A6) + combining dakuten (U+3099) -> ヴ (U+30F4)
  EXPECT_EQ(normalize_utf8_nfc("\xE3\x82\xA6\xE3\x82\x99"), "\xE3\x83\xB4");
  // Korean Hangul Jamo: ᄒ (U+1112) + ᅡ (U+1161) + ᆫ (U+11AB) -> 한 (U+D55C)
  EXPECT_EQ(normalize_utf8_nfc("\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB"),
            "\xED\x95\x9C");
  // Vietnamese CCC reorder: e + U+0323 (ccc=220) + U+0302 (ccc=230) and
  // e + U+0302 + U+0323 both normalize to ệ (U+1EC7).
  EXPECT_EQ(normalize_utf8_nfc("e\xCC\xA3\xCC\x82"), "\xE1\xBB\x87");
  EXPECT_EQ(normalize_utf8_nfc("e\xCC\x82\xCC\xA3"), "\xE1\xBB\x87");
  EXPECT_TRUE(utf8_names_equivalent_nfc(
      "\xE3\x81\x8B\xE3\x82\x99_\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB.txt",
      "\xE3\x81\x8C_\xED\x95\x9C.txt"));
  // Invalid UTF-8 bytes pass through untouched.
  EXPECT_EQ(normalize_utf8_nfc(std::string("a\xFF" "b", 3)),
            std::string("a\xFF" "b", 3));

  // 2. Baidu crack (origin=dlna) and crack_video (api/mediainfo) primary paths.
  for (const std::string mode : {"crack", "crack_video"}) {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.download_api = mode;
    cfg.custom_crack_ua = "OpenListUA/2.0";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    bool hit_primary = false;
    bool hit_ua = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (mode == "crack" &&
              req.url.find("/api/filemetas?dlink=1&web=5&origin=dlna") !=
                  std::string::npos) {
            hit_primary = true;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "user-agent") &&
                  h.value == "OpenListUA/2.0") {
                hit_ua = true;
              }
            }
            resp.status = 200;
            resp.body =
                R"({"errno":0,"info":[{"dlink":"https://dlna-cdn.bd.test/f1?expires=4000000000"}]})";
            return 0;
          }
          if (mode == "crack_video" &&
              req.url.find("/api/mediainfo?") != std::string::npos &&
              req.url.find("type=M3U8_AUTO_1080") != std::string::npos) {
            hit_primary = true;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "user-agent") &&
                  h.value == "OpenListUA/2.0") {
                hit_ua = true;
              }
            }
            resp.status = 200;
            resp.body =
                R"({"errno":0,"info":{"dlink":"https://media-cdn.bd.test/v1?expires=4000000000"}})";
            return 0;
          }
          if (req.url.find("dlna-cdn.bd.test") != std::string::npos ||
              req.url.find("media-cdn.bd.test") != std::string::npos) {
            resp.status = 206;
            resp.body = "crack-ok!";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls, shared->provider_shared);
    DriveItem item{"/apps/demo/clip.mp4", "clip.mp4", "/apps/demo", false, 9, {},
                   "v1"};
    std::string out(9, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    IovecSink sink(&iov, 1);
    ASSERT_EQ(api->download(item, 0, 9, &sink), 9);
    EXPECT_EQ(out, "crack-ok!");
    EXPECT_TRUE(hit_primary) << "mode=" << mode;
    EXPECT_TRUE(hit_ua) << "mode=" << mode;
  }
}

TEST(CloudDriveMockServerTest,
     Category1DirectReadWaitAndOutOfOrderStreamingWriteWait) {
  INIT_PHOTON();

  // 1. Non-read_cache read_wait_ms coordinates out-of-order concurrent reads.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.read_cache = false;
    cfg.read_wait_ms = 500;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", DriveItem{"root", "", "", true, 0, {}, "rv"});
    shared->id_cache->put(
        "/seq.bin", DriveItem{"f-seq", "seq.bin", "root", false, 16, {}, "v1"});

    std::atomic<bool> first_entered{false};
    std::atomic<bool> first_finished{false};
    std::atomic<bool> second_saw_first_done{false};

    auto make_store = [&]() {
      auto transport = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            std::string range;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "range")) range = h.value;
            }
            resp.status = 206;
            if (range == "bytes=0-7") {
              first_entered.store(true);
              std::this_thread::sleep_for(std::chrono::milliseconds(60));
              resp.body = "01234567";
              first_finished.store(true);
              return 0;
            }
            if (range == "bytes=8-15") {
              second_saw_first_done.store(first_finished.load());
              resp.body = "89abcdef";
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

    auto s1 = make_store();
    auto s2 = make_store();
    std::string b1(8, '\0'), b2(8, '\0');
    ssize_t r1 = -1, r2 = -1;
    std::thread t1([&]() {
      struct iovec iov {
        b1.data(), b1.size()
      };
      r1 = s1->get_object_range("/seq.bin", &iov, 1, 0);
    });
    while (!first_entered.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::thread t2([&]() {
      struct iovec iov {
        b2.data(), b2.size()
      };
      r2 = s2->get_object_range("/seq.bin", &iov, 1, 8);
    });
    t1.join();
    t2.join();
    EXPECT_EQ(r1, 8);
    EXPECT_EQ(r2, 8);
    EXPECT_EQ(b1, "01234567");
    EXPECT_EQ(b2, "89abcdef");
    EXPECT_TRUE(second_saw_first_done.load());
  }

  // 2. Out-of-order concurrent pwrite with streaming_upload=true + write_wait_ms
  //    on real OssFs + OssRandomWriter preserves zero-disk streaming without -ESPIPE.
  {
    TempDirGuard staging("cd_cat1_write_wait");
    MockCloudHttpServer server(Provider::kGoogleDrive);
    uint16_t port = server.start();
    ASSERT_NE(port, 0);

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "test-cid";
    cfg.client_secret = "test-sec";
    cfg.refresh_token = "test-rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
    cfg.upload_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    cfg.tls_verify = false;
    cfg.streaming_upload = true;
    cfg.streaming_upload_chunk_size = 256 * 1024;
    cfg.write_wait_ms = 1000;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    ObjStoreOptions store_opts;
    store_opts.request_timeout_us = 10ULL * 1000 * 1000;
    store_opts.cloud_drive_shared = make_cloud_drive_shared(cfg);

    auto bg_env = std::make_unique<BGVCpuObjStoreEnv>();
    auto *executor = new photon::Executor(
        OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION);
    IObjStore *store = executor->perform(
        [&]() { return new_obj_store("", "", store_opts); });
    bg_env->add_obj_store_env(executor, store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.temp_dir = staging.path();
    fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
    fs_opts.attr_timeout = 60;
    fs_opts.enable_admin_server = false;

    BackgroundVCpuEnv bg{};
    bg.bg_obj_store_env = bg_env.get();
    auto fs = std::make_unique<OssFs>(fs_opts, bg);
    ASSERT_EQ(fs->init(), 0);

    const size_t kHalf = 256 * 1024;
    std::string part0(kHalf, 'A');
    std::string part1(kHalf, 'B');
    std::string part2(64 * 1024, 'C');

    uint64_t nid = 0;
    void *fh = nullptr;
    struct stat st {};
    ASSERT_EQ(fs->creat(kMountPointNodeId, "ooo_stream.bin",
                        O_CREAT | O_RDWR | O_TRUNC, 0644, 0, 0, 0, &nid, &st,
                        &fh),
              0);
    // Write chunk 0 first (triggers streaming session when chunk 1 arrives).
    ASSERT_EQ(fs->write(nid, fh, part0.data(), part0.size(), 0),
              static_cast<ssize_t>(part0.size()));

    // Now launch chunk 2 (offset 512K) BEFORE chunk 1 (offset 256K) on a
    // concurrent thread: write_wait_ms must hold chunk 2 until chunk 1 lands!
    // Use photon::thread_usleep while waiting so MockCloudHttpServer on this
    // Photon vCPU keeps serving HTTP requests!
    ssize_t w2_res = -1;
    std::atomic<bool> ahead_done{false};
    std::thread t_ahead([&]() {
      w2_res = fs->write(nid, fh, part2.data(), part2.size(),
                         static_cast<off_t>(kHalf * 2));
      ahead_done.store(true, std::memory_order_release);
    });
    photon::thread_usleep(30000);
    ASSERT_EQ(fs->write(nid, fh, part1.data(), part1.size(),
                        static_cast<off_t>(kHalf)),
              static_cast<ssize_t>(part1.size()));
    while (!ahead_done.load(std::memory_order_acquire)) {
      photon::thread_usleep(2000);
    }
    t_ahead.join();
    EXPECT_EQ(w2_res, static_cast<ssize_t>(part2.size()));
    ASSERT_EQ(fs->fsync(nid, fh, 0), 0);
    ASSERT_EQ(fs->release(nid, fh), 0);

    // Verify full 576 KiB content arrived intact on mock server.
    void *rfh = nullptr;
    bool unused_keep = false;
    ASSERT_EQ(fs->open(nid, O_RDONLY, &rfh, &unused_keep), 0);
    std::string got = read_fs_range_open(fs.get(), nid, rfh, 0,
                                         kHalf * 2 + part2.size());
    ASSERT_EQ(fs->release(nid, rfh), 0);
    EXPECT_EQ(got, part0 + part1 + part2);
    EXPECT_EQ(server.session_creates(), 1);

    fs.reset();
    bg_env.reset();
  }
}

TEST(CloudDriveMockServerTest,
     Round2P0CurlCancellationFallbackAndSparseCacheFixes) {
  INIT_PHOTON();

  // 1. CurlHttpTransport: concurrent cancellation/timeouts on Photon runner +
  //    concurrent non-Photon fallback threads (no stack UAF, pooled fallback).
  {
    MockCloudHttpServer server(Provider::kGoogleDrive);
    uint16_t port = server.start();
    ASSERT_GT(port, 0);

    PhotonTransportOptions topts;
    topts.timeout_us = 10ULL * 1000 * 1000;
    topts.verify_peer = false;
    std::string slow_url =
        "http://127.0.0.1:" + std::to_string(port) + "/mock_slow?ms=400";

    std::atomic<bool> done{false};
    std::atomic<int> cancelled_count{0};
    std::atomic<int> fallback_ok{0};
    std::thread runner_thread([&]() {
      DEFER(done.store(true, std::memory_order_release));
      photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      auto tr = new_curl_http_transport(topts, false);
      ASSERT_NE(tr, nullptr);

      // Launch 4 concurrent cancelled requests on the Photon runner.
      std::vector<photon::join_handle *> jhs;
      for (int i = 0; i < 4; i++) {
        jhs.push_back(photon::thread_enable_join(photon::thread_create11([&, i]() {
          auto ct = std::make_shared<CancelToken>();
          auto cancel_jh = photon::thread_enable_join(
              photon::thread_create11([ct, i]() {
                photon::thread_usleep(30000 + i * 10000);
                ct->cancel();
              }));
          HttpRequest req;
          req.url = slow_url;
          req.authenticated = false;
          req.cancel_token = ct;
          HttpResponse resp;
          int r = tr->send(req, resp);
          photon::thread_join(cancel_jh);
          if (r < 0) cancelled_count.fetch_add(1);
        })));
      }
      for (auto *jh : jhs) photon::thread_join(jh);

      // Concurrent non-Photon fallback threads sharing the same CurlHttpTransport.
      std::vector<std::thread> workers;
      for (int i = 0; i < 3; i++) {
        workers.emplace_back([&]() {
          HttpRequest req;
          req.url = "http://127.0.0.1:" + std::to_string(port) + "/mock_slow?ms=20";
          req.authenticated = false;
          req.timeout_us = 3ULL * 1000 * 1000;
          HttpResponse resp;
          if (tr->send(req, resp) == 0 && resp.ok()) {
            fallback_ok.fetch_add(1);
          }
        });
      }
      for (auto &t : workers) t.join();
    });
    while (!done.load(std::memory_order_acquire)) {
      photon::thread_usleep(2000);
    }
    runner_thread.join();
    EXPECT_EQ(cancelled_count.load(), 4);
    EXPECT_EQ(fallback_ok.load(), 3);
  }

  // 2. SparseReadCache P0 fixes:
  //    (a) evict_expired clears persisted_gen_ so re-written same key persists.
  //    (b) clear() cancels in-flight first-block DirectWriteHandle.
  //    (c) cancelled stale writer does NOT unlink a newer writer's files.
  {
    TempDirGuard tmp("cd_r2_p0_rc");
    const uint64_t kBs = 4096;
    const std::string kItem = "item-r2";
    const std::string kKey =
        SparseReadCache::make_key(Provider::kOneDrive, kItem, "v1");
    std::string data_a(kBs, 'A');
    std::string data_b(kBs, 'B');

    {
      SparseReadCache rc(tmp.path() + "/cache", 1024 * 1024, kBs, 0);
      ASSERT_EQ(rc.init(), 0);
      ASSERT_EQ(rc.write_aligned_blocks(kKey, kItem, kBs, 0, data_a.data(),
                                        data_a.size()),
                0);
      rc.flush_dirty_meta();

      // Expire entry (future timestamp), then re-write same key -> must persist.
      EXPECT_EQ(rc.evict_expired(1, static_cast<uint64_t>(::time(nullptr)) + 10),
                1u);
      ASSERT_EQ(rc.write_aligned_blocks(kKey, kItem, kBs, 0, data_b.data(),
                                        data_b.size()),
                0);
      rc.flush_dirty_meta();
    }
    // Reopen: must reload data_b (proving persisted_gen_ was cleared on expire).
    {
      SparseReadCache rc2(tmp.path() + "/cache", 1024 * 1024, kBs, 0);
      ASSERT_EQ(rc2.init(), 0);
      EXPECT_TRUE(rc2.has_range(kKey, kBs, 0, kBs));
      std::string out(kBs, '\0');
      struct iovec iov {
        out.data(), out.size()
      };
      ASSERT_EQ(rc2.read_to_iov(kKey, kBs, 0, &iov, 1),
                static_cast<ssize_t>(kBs));
      EXPECT_EQ(out, data_b);

      // (b) clear() during in-flight first-block write cancels commit.
      const std::string kKey2 =
          SparseReadCache::make_key(Provider::kOneDrive, "item-clr", "v1");
      SparseReadCache::DirectWriteHandle dwh;
      ASSERT_EQ(rc2.begin_direct_write(kKey2, "item-clr", kBs, 0, kBs, &dwh), 0);
      ASSERT_EQ(::pwrite(dwh.fd, data_a.data(), kBs, 0),
                static_cast<ssize_t>(kBs));
      rc2.clear();
      EXPECT_EQ(rc2.commit_direct_write(&dwh, kBs), 0);
      EXPECT_FALSE(rc2.has_range(kKey2, kBs, 0, kBs));

      // (c) Stale writer cancelled by invalidate_item must NOT delete newer
      //     writer's files when newer writer has already committed same key.
      SparseReadCache::DirectWriteHandle stale_h;
      ASSERT_EQ(rc2.begin_direct_write(kKey, kItem, kBs, 0, kBs, &stale_h), 0);
      ASSERT_EQ(::pwrite(stale_h.fd, data_a.data(), kBs, 0),
                static_cast<ssize_t>(kBs));
      rc2.invalidate_item(kItem);
      // Newer writer commits fresh data_b for the same key.
      ASSERT_EQ(rc2.write_aligned_blocks(kKey, kItem, kBs, 0, data_b.data(),
                                         data_b.size()),
                0);
      // Now stale writer finishes and detects cancellation.
      EXPECT_EQ(rc2.commit_direct_write(&stale_h, kBs), 0);
      // Newer writer's files & data must remain completely intact!
      EXPECT_TRUE(rc2.has_range(kKey, kBs, 0, kBs));
      std::string out2(kBs, '\0');
      struct iovec iov2 {
        out2.data(), out2.size()
      };
      ASSERT_EQ(rc2.read_to_iov(kKey, kBs, 0, &iov2, 1),
                static_cast<ssize_t>(kBs));
      EXPECT_EQ(out2, data_b);
    }
  }
}

TEST(CloudDriveStoreTest, Round2P0MultiVcpuReadAheadSyncAndAdminSpaces) {
  TempDirGuard tmp("cd_r2_p0_store");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "od-tok";
  cfg.access_token_expiry = ::time(nullptr) + 3600;
  cfg.drive_id = "drv-1";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp.path() + "/rc";
  cfg.read_cache_max_bytes = 4ULL * 1024 * 1024;
  cfg.read_cache_block_size = 4096;
  cfg.read_cache_read_ahead = 8192;
  cfg.admin_socket_path = tmp.path() + "/admin.sock";
  cfg.change_poll_interval_sec = 60;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", DriveItem{"root", "", "", true, 0, {}, "rv"});
  shared->id_cache->put(
      "/my dir", DriveItem{"dir-sp", "my dir", "root", true, 0, {}, "dv1"});
  shared->id_cache->put(
      "/my dir/file name.txt",
      DriveItem{"item-sp", "file name.txt", "dir-sp", false, 8, {}, "v1"});
  shared->id_cache->put(
      "/paged", DriveItem{"dir-pg", "paged", "root", true, 0, {}, "pv1"});
  shared->id_cache->put(
      "/paged/stale.txt",
      DriveItem{"old-id", "stale.txt", "dir-pg", false, 1, {}, "sv1"});

  std::atomic<int> versions_hits{0};
  std::atomic<int> restore_hits{0};
  auto make_store = [&]() {
    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/items/dir-pg/children") != std::string::npos) {
            resp.status = 200;
            if (req.url.find("page=2") == std::string::npos) {
              resp.body =
                  R"({"value":[{"id":"p1","name":"a.txt","size":1,"file":{},"parentReference":{"id":"dir-pg"}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/drives/drv-1/items/dir-pg/children?page=2"})";
            } else {
              resp.body =
                  R"({"value":[{"id":"p2","name":"b.txt","size":2,"file":{},"parentReference":{"id":"dir-pg"}}]})";
            }
            return 0;
          }
          if (req.url.find("/items/item-sp/versions/v0/restoreVersion") !=
              std::string::npos) {
            restore_hits.fetch_add(1);
            resp.status = 204;
            return 0;
          }
          if (req.url.find("/items/item-sp/versions") != std::string::npos) {
            versions_hits.fetch_add(1);
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"v0","size":8,"lastModifiedDateTime":"2026-01-01T00:00:00Z"}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                shared->download_urls, shared->provider_shared);
    return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                             ObjStoreOptions{});
  };

  auto store_a = make_store();
  auto store_b = make_store();

  // 1. Multi-vCPU split list_dir pagination: page 1 on store_a, page 2 on store_b.
  //    Must call sync_dir_children() and evict "/paged/stale.txt"!
  ObjectList list1;
  std::string marker;
  ASSERT_EQ(store_a->list_dir("/paged/", list1, &marker), 0);
  ASSERT_FALSE(marker.empty());
  ObjectList list2;
  ASSERT_EQ(store_b->list_dir("/paged/", list2, &marker), 0);
  EXPECT_TRUE(marker.empty());
  DriveItem check_item;
  EXPECT_FALSE(shared->id_cache->get("/paged/stale.txt", &check_item));
  EXPECT_TRUE(shared->id_cache->get("/paged/a.txt", &check_item));
  EXPECT_TRUE(shared->id_cache->get("/paged/b.txt", &check_item));

  // 2. Admin UDS commands preserve spaces in paths (unquoted & quoted).
  {
    std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
    shared->admin_store_factory = make_store;
  }
  std::string out;
  ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                               "cd-versions /my dir/file name.txt", &out),
            0);
  EXPECT_NE(out.find("\"id\":\"v0\""), std::string::npos);
  EXPECT_EQ(versions_hits.load(), 1);

  ASSERT_EQ(
      send_admin_command(cfg.admin_socket_path,
                         "cd-restore-version \"/my dir/file name.txt\" v0",
                         &out),
      0);
  EXPECT_NE(out.find("OK restored version v0"), std::string::npos);
  EXPECT_EQ(restore_hits.load(), 1);

  shared->id_cache->put(
      "/my dir/file name.txt",
      DriveItem{"item-sp", "file name.txt", "dir-sp", false, 8, {}, "v1"});
  ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                               "cd-forget /my dir/file name.txt", &out),
            0);
  EXPECT_FALSE(shared->id_cache->get("/my dir/file name.txt", &check_item));

  // 3. flush_background_work(false) must NOT clear force_poll_requested.
  shared->force_poll_requested.store(true, std::memory_order_release);
  store_a->flush_background_work(false);
  EXPECT_TRUE(shared->force_poll_requested.load(std::memory_order_acquire));
}

TEST(CloudDriveProviderTest, Round2P0GoogleDriveFixes) {
  // 1. Multi-SA rotation cap + stop_on_upload_limit (no infinite loop) +
  //    sticky SA on resumable upload chunk PUTs.
  {
    TempDirGuard tmp("cd_r2_p0_gd_sa");
    // Write 2 dummy service account files (valid PKCS8 RSA test key not needed
    // if access_token is pre-seeded? Let's test via real RSA key generated once).
    // Instead, generate a tiny 1024-bit RSA key via OpenSSL for two SA files.
    auto make_sa_json = [](const std::string &email, const std::string &pem) {
      std::string esc;
      for (char c : pem) {
        if (c == '\n') esc += "\\n";
        else esc += c;
      }
      return "{\"type\":\"service_account\",\"client_email\":\"" + email +
             "\",\"private_key\":\"" + esc +
             "\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}";
    };
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    ASSERT_NE(kctx, nullptr);
    ASSERT_EQ(EVP_PKEY_keygen_init(kctx), 1);
    ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 1024), 1);
    EVP_PKEY *pkey = nullptr;
    ASSERT_EQ(EVP_PKEY_keygen(kctx, &pkey), 1);
    EVP_PKEY_CTX_free(kctx);
    BIO *bio = BIO_new(BIO_s_mem());
    ASSERT_EQ(PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr,
                                       nullptr),
              1);
    char *pem_ptr = nullptr;
    long pem_len = BIO_get_mem_data(bio, &pem_ptr);
    std::string pem(pem_ptr, static_cast<size_t>(pem_len));
    BIO_free(bio);
    EVP_PKEY_free(pkey);

    auto write_file_str = [](const std::string &p, const std::string &s) {
      int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
      ASSERT_GE(fd, 0);
      ASSERT_EQ(::write(fd, s.data(), s.size()), static_cast<ssize_t>(s.size()));
      ::close(fd);
    };
    write_file_str(tmp.path() + "/sa0.json",
                   make_sa_json("sa0@proj.iam.gserviceaccount.com", pem));
    write_file_str(tmp.path() + "/sa1.json",
                   make_sa_json("sa1@proj.iam.gserviceaccount.com", pem));
    // Also place a corrupt first file to verify finalize() scans all .json files!
    write_file_str(tmp.path() + "/00_invalid.json", "{not-a-sa}");

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.service_account_dir = tmp.path();
    cfg.stop_on_upload_limit = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int tok_reqs = 0;
    int api_reqs = 0;
    auto api_tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("oauth2.googleapis.com/token") !=
              std::string::npos) {
            tok_reqs++;
            resp.status = 200;
            resp.body = R"({"access_token":"sa-tok-)" +
                        std::to_string(tok_reqs) + R"(","expires_in":3600})";
            return 0;
          }
          api_reqs++;
          resp.status = 403;
          resp.body =
              R"({"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}})";
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(api_tr),
                                    shared->provider_shared);
    DriveItem out;
    // Must rotate SA once and then abort immediately via stop_on_upload_limit
    // (never infinite-loop!).
    std::string payload = "hello";
    struct iovec uiov {
      payload.data(), payload.size()
    };
    IovecUploadSource usrc(&uiov, 1);
    int r = api->upload_new("root", "test.bin", &usrc, &out);
    EXPECT_EQ(r, -ENOSPC);
    EXPECT_LE(api_reqs, 3);
    EXPECT_LE(tok_reqs, 3);
  }

  // 2. GDrive in-place import update + multipart source MIME + use_generate_ids
  //    409 recovery + media_upload inferred MIME + .link.html lookup +
  //    LRO redirect Bearer stripping + poll_changes root_folder_id + safe batch.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "shared-folder-id";
    cfg.export_google_docs = true;
    cfg.import_formats = "docx";
    cfg.allow_import_name_change = true;
    cfg.show_all_gdocs = true;
    cfg.use_generate_ids = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    std::string multipart_body;
    std::string media_ct;
    std::string poll_url;
    bool lro_redirect_leaked_auth = false;
    bool update_dir_sent_copy_restrict = false;
    int gen_post_attempts = 0;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/generateIds") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"ids":["gen-id-1","gen-id-2"]})";
            return 0;
          }
          // find_children for Report (import in-place check) -> returns native Doc
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos &&
              req.url.find("Report") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"existing-doc","name":"Report","mimeType":"application/vnd.google-apps.document","parents":["shared-folder-id"],"version":"1"}]})";
            return 0;
          }
          // find_children for Form.link.html -> returns native Google Form
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos &&
              req.url.find("Survey") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"form-1","name":"Survey","mimeType":"application/vnd.google-apps.form","parents":["shared-folder-id"],"webViewLink":"https://docs.google.com/forms/d/form-1","version":"1"}]})";
            return 0;
          }
          // In-place PATCH multipart import of existing-doc
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/existing-doc") !=
                  std::string::npos) {
            multipart_body = req.body;
            resp.status = 200;
            resp.body =
                R"({"id":"existing-doc","name":"Report","mimeType":"application/vnd.google-apps.document","parents":["shared-folder-id"],"version":"2"})";
            return 0;
          }
          // use_generate_ids 409 Conflict -> GET /files/gen-id-1 recovers!
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files?uploadType=multipart") !=
                  std::string::npos) {
            gen_post_attempts++;
            resp.status = 409;
            resp.body = R"({"error":{"code":409,"message":"Duplicate ID"}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/gen-id-1?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"gen-id-1","name":"newfile.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592","parents":["shared-folder-id"],"version":"1"})";
            return 0;
          }
          // media_upload replace checks inferred Content-Type
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/plain-1?uploadType=media") !=
                  std::string::npos) {
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "content-type")) {
                media_ct = h.value;
              }
            }
            resp.status = 200;
            resp.body =
                R"({"id":"plain-1","name":"note.txt","size":"5","mimeType":"text/plain","md5Checksum":"5d41402abc4b2a76b9719d911017c592","parents":["shared-folder-id"],"version":"2"})";
            return 0;
          }
          // Export -> 403 exportSizeLimitExceeded -> LRO -> 302 redirect to
          // googleusercontent.com (must NOT leak Authorization!)
          if (req.url.find("/files/big-doc/export?") != std::string::npos) {
            resp.status = 403;
            resp.body =
                R"({"error":{"code":403,"errors":[{"reason":"exportSizeLimitExceeded"}]}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/big-doc/download?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"done":true,"response":{"downloadUri":"https://www.googleapis.com/download/lro-1"}})";
            return 0;
          }
          if (req.url == "https://www.googleapis.com/download/lro-1") {
            resp.status = 302;
            resp.headers.push_back(
                {"Location", "https://doc-00-aa.googleusercontent.com/blob"});
            return 0;
          }
          if (req.url == "https://doc-00-aa.googleusercontent.com/blob") {
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "authorization")) {
                lro_redirect_leaked_auth = true;
              }
            }
            resp.status = 200;
            resp.body = "LRO-BYTES";
            return 0;
          }
          // poll_changes
          if (req.url.find("/changes?pageToken=tok1") != std::string::npos) {
            poll_url = req.url;
            resp.status = 200;
            resp.body =
                R"({"newStartPageToken":"tok2","changes":[{"fileId":"mp-1","file":{"id":"mp-1","name":"shared.txt","size":"3","parents":["pA","pB"],"version":"2"}}]})";
            return 0;
          }
          // Batch revalidate with mixed-case Content-Id & huge numeric overflow
          if (req.url.find("/batch/drive/v3") != std::string::npos) {
            resp.status = 200;
            resp.headers.push_back(
                {"Content-Type", "multipart/mixed; boundary=batch_b"});
            resp.body =
                "--batch_b\r\n"
                "Content-Type: application/http\r\n"
                "Content-Id: <response-999999999999999999999999999>\r\n\r\n"
                "HTTP/1.1 404 Not Found\r\n\r\n{}\r\n"
                "--batch_b\r\n"
                "Content-Type: application/http\r\n"
                "Content-Id: <response-0>\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n"
                "{\"id\":\"f0\",\"name\":\"a.txt\",\"size\":\"4\",\"version\":\"2\"}\r\n"
                "--batch_b--\r\n";
            return 0;
          }
          // update_metadata on dir
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/dir-meta") != std::string::npos) {
            if (req.body.find("copyRequiresWriterPermission") !=
                std::string::npos) {
              update_dir_sent_copy_restrict = true;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"dir-meta","name":"d","mimeType":"application/vnd.google-apps.folder","version":"2"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);

    // (a) In-place import update finds existing Doc & sends docx MIME (not octet-stream)
    std::string docx = "PK\x03\x04hello";
    struct iovec iov1 {
      docx.data(), docx.size()
    };
    IovecUploadSource src1(&iov1, 1);
    DriveItem imp_out;
    ASSERT_EQ(api->upload_new("shared-folder-id", "Report.docx", &src1, &imp_out),
              0);
    EXPECT_EQ(imp_out.id, "existing-doc");
    EXPECT_NE(multipart_body.find(
                  "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
              std::string::npos);

    // (b) use_generate_ids 409 Conflict idempotent recovery
    std::string hello = "hello";
    struct iovec iov2 {
      hello.data(), hello.size()
    };
    IovecUploadSource src2(&iov2, 1);
    DriveItem gen_out;
    ASSERT_EQ(api->upload_new("shared-folder-id", "newfile.txt", &src2, &gen_out),
              0);
    EXPECT_EQ(gen_out.id, "gen-id-1");
    EXPECT_EQ(gen_post_attempts, 1);

    // (c) media_upload sends text/plain (not application/octet-stream)
    DriveItem plain_item{"plain-1", "note.txt", "shared-folder-id", false, 5, {},
                         "1"};
    IovecUploadSource src3(&iov2, 1);
    DriveItem rep_out;
    ASSERT_EQ(api->upload_replace(plain_item, &src3, &rep_out), 0);
    EXPECT_EQ(media_ct, "text/plain");

    // (d) .link.html cold lookup via find_children
    std::vector<DriveItem> found_forms;
    ASSERT_EQ(api->find_children("shared-folder-id", "Survey.link.html",
                                 &found_forms),
              0);
    ASSERT_EQ(found_forms.size(), 1u);
    EXPECT_EQ(found_forms[0].name, "Survey.link.html");

    // (e) LRO download strips Authorization on googleusercontent.com redirect
    DriveItem big_doc{"big-doc", "Big.docx", "shared-folder-id", false, 0, {},
                      "1"};
    big_doc.export_mime =
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    char lro_buf[16] = {};
    struct iovec liov {
      lro_buf, 9
    };
    IovecSink lsink(&liov, 1);
    ASSERT_EQ(api->download(big_doc, 0, 9, &lsink), 9);
    EXPECT_EQ(std::string(lro_buf, 9), "LRO-BYTES");
    EXPECT_FALSE(lro_redirect_leaked_auth);

    // (f) poll_changes with root_folder_id omits restrictToMyDrive & emits
    //     both parent invalidation events
    ChangeFeedResult feed;
    ASSERT_EQ(api->poll_changes("tok1", &feed), 0);
    EXPECT_EQ(poll_url.find("restrictToMyDrive"), std::string::npos);
    EXPECT_NE(poll_url.find("includeCorpusRemovals=true"), std::string::npos);
    EXPECT_GE(feed.changes.size(), 2u);

    // (g) Safe Content-ID parsing (overflow doesn't throw, mixed-case matches)
    std::vector<DriveItem> batch_in = {
        DriveItem{"f0", "a.txt", "shared-folder-id", false, 4, {}, "1"},
        DriveItem{"f1", "b.txt", "shared-folder-id", false, 4, {}, "1"}};
    std::vector<RevalidateResult> batch_res;
    ASSERT_EQ(api->revalidate_batch(batch_in, &batch_res), 0);
    ASSERT_EQ(batch_res.size(), 2u);
    EXPECT_EQ(batch_res[0].err, 0);
    EXPECT_FALSE(batch_res[0].not_modified);

    // (h) update_metadata on folder omits copyRequiresWriterPermission
    DriveItem dir_item{"dir-meta", "d", "shared-folder-id", true, 0, {}, "1"};
    DriveMetadataPatch upd;
    upd.has_copy_requires_writer = true;
    upd.copy_requires_writer = true;
    upd.has_description = true;
    upd.description = "folder desc";
    DriveItem dir_out;
    ASSERT_EQ(api->update_metadata(dir_item, upd, &dir_out), 0);
    EXPECT_FALSE(update_dir_sent_copy_restrict);
  }
}

TEST(CloudDriveProviderTest, Round2P0OneDriveAndSocketIoFixes) {
  // 1. Socket.IO /notifications namespace rewrite & OneDrive direct URL helpers
  EXPECT_EQ(
      extract_socketio_namespace(
          "https://eastus1-pushnp.svc.ms/notifications?token=abc&applicationId=1"),
      "/notifications");
  EXPECT_EQ(
      build_socketio_ws_url(
          "https://eastus1-pushnp.svc.ms/notifications?token=abc&applicationId=1"),
      "wss://eastus1-pushnp.svc.ms/socket.io/?token=abc&applicationId=1&EIO=4&transport=websocket");
  EXPECT_EQ(extract_socketio_namespace("https://push.svc.ms/socket.io/?token=a"),
            "");
  EXPECT_NE(convert_onedrive_direct_download_url(
                "https://contoso.sharepoint.de/:b:/g/abc")
                .find("download=1"),
            std::string::npos);
  EXPECT_NE(convert_onedrive_direct_download_url(
                "https://contoso.sharepoint-mil.us/:b:/g/abc")
                .find("download=1"),
            std::string::npos);
  EXPECT_NE(convert_onedrive_direct_download_url("https://1drv.ms/u/s!AbcDef")
                .find("https://graph.microsoft.com/v1.0/shares/u!"),
            std::string::npos);

  // 2. OneDrive If-Match eTag (not cTag), remoteItem shortcut delete in delta,
  //    select_param metadata_owner on list_children, set_mtime_batch safe ID &
  //    btime & non-retryable 404, od_defer_commit 400 fallback no trailing POST.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.drive_id = "drv-1";
    cfg.expose_remote_items = true;
    cfg.metadata_owner = true;
    cfg.od_defer_commit = true;
    cfg.upload_cutoff = 1;  // force upload session for od_defer_commit test
    cfg.upload_chunk_size = 327680;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    std::string observed_if_match;
    std::string observed_list_url;
    std::string observed_batch_mtime_body;
    int single_patch_calls = 0;
    int session_create_calls = 0;
    int trailing_empty_posts = 0;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/children") != std::string::npos) {
            observed_list_url = req.url;
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"local-wrap-1","name":"SharedDir","remoteItem":{"id":"remote-dir-9","folder":{},"parentReference":{"driveId":"drv-remote"}},"parentReference":{"id":"root"}}]})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("delta?token=t1") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"local-wrap-1","deleted":{"state":"deleted"}}],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t2"})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/items/f-etag/createUploadSession") !=
                  std::string::npos) {
            session_create_calls++;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "if-match")) {
                observed_if_match = h.value;
              }
            }
            if (session_create_calls == 1) {
              // Reject deferCommit payload with 400 to trigger minimal fallback.
              resp.status = 400;
              resp.body = R"({"error":{"code":"invalidRequest"}})";
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"uploadUrl":"https://upload.example/session-1"})";
            return 0;
          }
          if (req.url == "https://upload.example/session-1") {
            if (req.method == HttpMethod::kPost) {
              trailing_empty_posts++;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"f-etag","name":"a.bin","size":4,"file":{},"cTag":"c:v2","eTag":"\"e-new\"","parentReference":{"id":"root"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            observed_batch_mtime_body = req.body;
            resp.status = 200;
            // Include non-numeric id:"bad" + permanent 404 on id:"1"
            resp.body =
                R"({"responses":[{"id":"bad","status":200,"body":{}},{"id":"0","status":200,"body":{"id":"m0","name":"a","size":1,"file":{}}},{"id":"1","status":404,"body":{"error":{"code":"itemNotFound"}}}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/items/m1") != std::string::npos) {
            single_patch_calls++;
            resp.status = 404;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                shared->download_urls, shared->provider_shared);

    // (a) list_children uses select_param() with metadata_owner & records
    //     local-wrap-1 -> remote-dir-9 mapping
    std::vector<DriveItem> children;
    std::string page_tok;
    ASSERT_EQ(api->list_children("root", &children, &page_tok, 100), 0);
    EXPECT_NE(observed_list_url.find("createdBy,lastModifiedBy"),
              std::string::npos);
    ASSERT_EQ(children.size(), 1u);
    EXPECT_EQ(children[0].id, "remote-dir-9");

    // (b) /delta delete of local-wrap-1 emits delete for mapped remote-dir-9!
    ChangeFeedResult feed;
    ASSERT_EQ(api->poll_changes(
                  "https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t1",
                  &feed),
              0);
    bool saw_remote_del = false;
    for (const auto &ch : feed.changes) {
      if (ch.deleted && ch.item_id == "remote-dir-9") saw_remote_del = true;
    }
    EXPECT_TRUE(saw_remote_del);

    // (c) upload_replace sends eTag (NOT cTag) in If-Match, and 400 fallback
    //     without deferCommit does NOT send trailing empty POST!
    DriveItem existing;
    existing.id = "f-etag";
    existing.name = "a.bin";
    existing.parent_id = "root";
    existing.version = "c:v1";
    existing.etag = "\"e-old\"";
    std::string data = "1234";
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem uploaded;
    std::string exp_ver = "c:v1";
    ASSERT_EQ(api->upload_replace(existing, &src, &uploaded, nullptr, &exp_ver),
              0);
    EXPECT_EQ(observed_if_match, "\"e-old\"");
    EXPECT_EQ(trailing_empty_posts, 0);

    // (d) set_mtime_batch: non-numeric id:"bad" doesn't crash, includes btime,
    //     permanent 404 is NOT retried via single PATCH!
    DriveItem m0{"m0", "a", "root", false, 1, {}, "v1"};
    m0.btime.tv_sec = 1700000000;
    DriveItem m1{"m1", "b", "root", false, 1, {}, "v1"};
    struct timespec ts {};
    ts.tv_sec = 1769904000;
    std::vector<std::pair<DriveItem, struct timespec>> batch_m = {{m0, ts},
                                                                  {m1, ts}};
    std::vector<DriveItem> batch_out;
    EXPECT_LT(api->set_mtime_batch(batch_m, &batch_out), 0);
    ASSERT_EQ(batch_out.size(), 2u);
    EXPECT_EQ(batch_out[0].id, "m0");
    EXPECT_TRUE(batch_out[1].id.empty());
    EXPECT_EQ(single_patch_calls, 0);
    EXPECT_NE(observed_batch_mtime_body.find("createdDateTime"),
              std::string::npos);
  }

  // 3. SharePoint REST v2.0 (tenant_url): uses /_api/v2.0/drive & skips /$batch.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.auth_mode = "client_credentials";
    cfg.tenant_id = "contoso.onmicrosoft.com";
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.tenant_url = "https://contoso.sharepoint.com/sites/eng";
    cfg.access_token = "sp-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    EXPECT_EQ(cfg.scope, "https://contoso.sharepoint.com/.default");

    auto shared = make_cloud_drive_shared(cfg);
    bool hit_me_drive = false;
    bool hit_dollar_batch = false;
    bool hit_sp_drive = false;
    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/me/drive") != std::string::npos) hit_me_drive = true;
          if (req.url.find("/$batch") != std::string::npos) hit_dollar_batch = true;
          if (req.url.find("/_api/v2.0/drive?") != std::string::npos) {
            hit_sp_drive = true;
            resp.status = 200;
            resp.body = R"({"id":"sp-drv-1","driveType":"documentLibrary"})";
            return 0;
          }
          if (req.url.find("/drives/sp-drv-1/root?") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"sp-root","name":"root","folder":{}})";
            return 0;
          }
          resp.status = 200;
          resp.body = R"({"id":"d0","name":"sub","folder":{}})";
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                shared->download_urls, shared->provider_shared);
    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
    EXPECT_TRUE(hit_sp_drive);
    EXPECT_FALSE(hit_me_drive);
    std::vector<DriveItem> created;
    ASSERT_EQ(api->create_folder_batch("sp-root", {"sub"}, &created), 0);
    EXPECT_FALSE(hit_dollar_batch);
  }
}

TEST(CloudDriveProviderTest, Round2P0BaiduFixes) {
  // 1. decode_baidu_name preserves U+FF0F ('／') so Chinese filenames don't vanish.
  EXPECT_EQ(decode_baidu_name("\xE7\xAC\xAC\xE4\xB8\x80\xEF\xBC\x8F\xE7\xAC\xAC\xE4\xBA\x8C.txt"),
            "\xE7\xAC\xAC\xE4\xB8\x80\xEF\xBC\x8F\xE7\xAC\xAC\xE4\xBA\x8C.txt");

  // 2. download_api="crack" not bypassed by prefetch_download_urls; errno=-6 on
  //    crack endpoint does NOT trigger OAuth refresh; crack_video rejects M3U8;
  //    fast_list_tree decodes segments when encode_filenames=true;
  //    baidu_search_lookup wired into resolve_child; run_filemanager retries
  //    inner info[].errno == 31034.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "/apps/test";
    cfg.download_api = "crack_video";
    cfg.encode_filenames = true;
    cfg.baidu_search_lookup = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int oauth_refresh_calls = 0;
    int official_filemetas_calls = 0;
    int mediainfo_calls = 0;
    int search_calls = 0;
    int fm_calls = 0;
    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("openapi.baidu.com/oauth/2.0/token") !=
              std::string::npos) {
            oauth_refresh_calls++;
            resp.status = 200;
            resp.body = R"({"access_token":"rotated","expires_in":3600})";
            return 0;
          }
          // crack_video returns an M3U8 URL -> must reject & fall back to official
          if (req.url.find("/api/mediainfo?") != std::string::npos) {
            mediainfo_calls++;
            resp.status = 200;
            if (mediainfo_calls == 1) {
              resp.body = R"({"errno":-6})";  // cookie-only errno=-6 -> NO OAuth refresh!
            } else {
              resp.body =
                  R"({"errno":0,"info":{"dlink":"https://media.bd.test/stream.m3u8?ts=1"}})";
            }
            return 0;
          }
          if (req.url.find("/api/filemetas?dlink=1&web=5&origin=dlna") !=
              std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":-6})";  // must NOT trigger OAuth refresh
            return 0;
          }
          if (req.url.find("xpan/multimedia?method=filemetas") !=
              std::string::npos) {
            official_filemetas_calls++;
            resp.status = 200;
            resp.body =
                R"({"errno":0,"list":[{"fs_id":101,"dlink":"https://d.pcs.baidu.com/official/101"}]})";
            return 0;
          }
          if (req.url.find("d.pcs.baidu.com/official/101") != std::string::npos) {
            resp.status = 206;
            resp.body = "RAWMP4";
            return 0;
          }
          if (req.url.find("method=listall") != std::string::npos) {
            resp.status = 200;
            // Remote path has encoded colon U+FF1A ('：') in directory name!
            resp.body =
                "{\"errno\":0,\"has_more\":0,\"cursor\":0,\"list\":["
                "{\"fs_id\":10,\"path\":\"/apps/test/dir\xEF\xBC\x9A" "1\",\"server_filename\":\"dir\xEF\xBC\x9A" "1\",\"isdir\":1,\"size\":0,\"server_mtime\":1700000000},"
                "{\"fs_id\":11,\"path\":\"/apps/test/dir\xEF\xBC\x9A" "1/a.txt\",\"server_filename\":\"a.txt\",\"isdir\":0,\"size\":4,\"server_mtime\":1700000000,\"md5\":\"aaaa\"}"
                "]}";
            return 0;
          }
          if (req.url.find("xpan/file?method=search") != std::string::npos) {
            search_calls++;
            resp.status = 200;
            resp.body =
                R"({"errno":0,"list":[{"fs_id":202,"path":"/apps/test/needle.bin","server_filename":"needle.bin","isdir":0,"size":10,"server_mtime":1700000000}]})";
            return 0;
          }
          if (req.url.find("xpan/file?method=filemanager") != std::string::npos) {
            fm_calls++;
            resp.status = 200;
            if (fm_calls == 1) {
              // Inner info[].errno == 31034 must retry!
              resp.body = R"({"errno":0,"info":[{"errno":31034,"path":"/apps/test/x"}]})";
            } else {
              resp.body = R"({"errno":0,"info":[{"errno":0,"path":"/apps/test/x"}]})";
            }
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                   shared->download_urls, shared->provider_shared);

    // (a) prefetch_download_urls must skip when download_api != "official"
    DriveItem vid{"/apps/test/v.mp4", "v.mp4", "/apps/test", false, 6, {}, "1"};
    vid.fs_id = 101;
    api->prefetch_download_urls({vid});
    EXPECT_EQ(official_filemetas_calls, 0);

    // (b) crack_video gets errno=-6 -> NO OAuth refresh, falls back to official
    std::string out(6, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    IovecSink sink(&iov, 1);
    ASSERT_EQ(api->download(vid, 0, 6, &sink), 6);
    EXPECT_EQ(out, "RAWMP4");
    EXPECT_EQ(oauth_refresh_calls, 0);

    // Second call (after erasing official cache) hits M3U8 URL -> rejected & falls back!
    shared->download_urls->clear();
    ASSERT_EQ(api->download(vid, 0, 6, &sink), 6);
    EXPECT_EQ(out, "RAWMP4");
    EXPECT_EQ(oauth_refresh_calls, 0);

    // (c) fast_list_tree decodes encoded directory segments into IdPathCache!
    DriveItem root{"/apps/test", "", "", true, 0, {}, "r"};
    ASSERT_EQ(api->fast_list_tree(root, shared->id_cache.get(), nullptr), 0);
    DriveItem decoded_file;
    EXPECT_TRUE(shared->id_cache->get("/dir:1/a.txt", &decoded_file));

    // (d) run_filemanager retries inner info[].errno == 31034
    DriveItem rm_item{"/apps/test/x", "x", "/apps/test", false, 1, {}, "1"};
    ASSERT_EQ(api->remove(rm_item), 0);
    EXPECT_EQ(fm_calls, 2);

    // (e) baidu_search_lookup wired into CloudDriveStore::resolve_child!
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    shared->id_cache->clear();
    shared->id_cache->put("/", root);
    struct stat st {};
    ASSERT_EQ(store.stat("/needle.bin", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 10);
    EXPECT_EQ(search_calls, 1);
  }
}

TEST(CloudDriveStoreTest,
     Round2P1VfsInvalidationRecursiveRefreshMetricsNormDupesAndCache) {
  TempDirGuard tmp("cd_r2_p1_vfs");

  // 1. IdPathCache: vfs_block_norm_dupes blocks NFC duplicate collision,
  //    custom negative_cache_ttl_sec, and concurrent shared_mutex readers.
  {
    IdPathCache cache(60ULL * 1000000ULL, 60ULL * 1000000ULL, 1024, false,
                      false, 10ULL * 1000000ULL, true);
    std::vector<DriveItem> children = {
        DriveItem{"id-nfc", "caf\xC3\xA9.txt", "root", false, 5, {}, "v1"},
        DriveItem{"id-nfd", "cafe\xCC\x81.txt", "root", false, 9, {}, "v2"},
        DriveItem{"id-ok", "other.txt", "root", false, 3, {}, "v3"},
    };
    cache.sync_dir_children("/", children);
    DriveItem got;
    ASSERT_TRUE(cache.get("/caf\xC3\xA9.txt", &got));
    EXPECT_EQ(got.id, "id-nfc");
    // Colliding NFD duplicate was blocked instead of silently overwriting/coexisting!
    EXPECT_FALSE(cache.get("/cafe\xCC\x81.txt", &got));
    ASSERT_TRUE(cache.get("/other.txt", &got));

    // Concurrent readers under std::shared_mutex.
    std::atomic<int> hits{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; t++) {
      readers.emplace_back([&]() {
        for (int i = 0; i < 100; i++) {
          DriveItem tmp_it;
          if (cache.get("/other.txt", &tmp_it) && tmp_it.id == "id-ok") {
            hits.fetch_add(1);
          }
        }
      });
    }
    for (auto &th : readers) th.join();
    EXPECT_EQ(hits.load(), 400);
  }

  // 2. SparseReadCache: O(1) LRU eviction order + copy_file_range read_to_fd
  //    + opt-in fsync_writes=false.
  {
    const uint64_t kBs = 4096;
    SparseReadCache rc(tmp.path() + "/rc_lru", 2 * kBs, kBs, 0, false);
    ASSERT_EQ(rc.init(), 0);
    std::string d0(kBs, '0'), d1(kBs, '1'), d2(kBs, '2');
    const std::string k0 = SparseReadCache::make_key(Provider::kOneDrive, "i0", "v1");
    const std::string k1 = SparseReadCache::make_key(Provider::kOneDrive, "i1", "v1");
    const std::string k2 = SparseReadCache::make_key(Provider::kOneDrive, "i2", "v1");

    ASSERT_EQ(rc.write_aligned_blocks(k0, "i0", kBs, 0, d0.data(), kBs), 0);
    ASSERT_EQ(rc.write_aligned_blocks(k1, "i1", kBs, 0, d1.data(), kBs), 0);
    // Touch k0 via read_to_fd (copy_file_range) so k0 becomes MRU and k1 is LRU!
    std::string dst_path = tmp.path() + "/copy_out.bin";
    int dst_fd = ::open(dst_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(dst_fd, 0);
    ASSERT_EQ(rc.read_to_fd(k0, kBs, dst_fd, 0, 0, kBs),
              static_cast<ssize_t>(kBs));
    std::string verify(kBs, '\0');
    ASSERT_EQ(::pread(dst_fd, verify.data(), kBs, 0), static_cast<ssize_t>(kBs));
    ::close(dst_fd);
    EXPECT_EQ(verify, d0);

    // Writing k2 must evict k1 (LRU) while preserving k0 (MRU)!
    ASSERT_EQ(rc.write_aligned_blocks(k2, "i2", kBs, 0, d2.data(), kBs), 0);
    EXPECT_TRUE(rc.has_range(k0, kBs, 0, kBs));
    EXPECT_FALSE(rc.has_range(k1, kBs, 0, kBs));
    EXPECT_TRUE(rc.has_range(k2, kBs, 0, kBs));
  }

  // 3. Control-plane invalidation propagation (cd-forget / SIGHUP) + real
  //    recursive cd-refresh warm-up + Prometheus CloudDrive /metrics export.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.drive_id = "drv-1";
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/rc_prom";
    cfg.read_cache_max_bytes = 2 * 1024 * 1024;
    cfg.read_cache_block_size = 4096;
    cfg.admin_socket_path = tmp.path() + "/admin.sock";
    cfg.vfs_block_norm_dupes = true;
    cfg.negative_cache_ttl_sec = 10;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", DriveItem{"root", "", "", true, 0, {}, "rv"});

    auto make_store = [&]() {
      auto tr = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            resp.status = 200;
            if (req.url.find("/drives/drv-1/root") != std::string::npos &&
                req.url.find("/items/") == std::string::npos) {
              resp.body =
                  R"({"id":"root","name":"root","folder":{}})";
              return 0;
            }
            if (req.url.find("/items/root:/sub:") != std::string::npos) {
              resp.body =
                  R"({"id":"d-sub","name":"sub","folder":{},"parentReference":{"id":"root"}})";
              return 0;
            }
            if (req.url.find("/items/d-sub/children") != std::string::npos) {
              resp.body =
                  R"({"value":[{"id":"d-deep","name":"deep","folder":{},"parentReference":{"id":"d-sub"}},{"id":"f-top","name":"top.txt","size":3,"file":{},"parentReference":{"id":"d-sub"}}]})";
              return 0;
            }
            if (req.url.find("/items/d-deep/children") != std::string::npos) {
              resp.body =
                  R"({"value":[{"id":"f-leaf","name":"leaf.txt","size":7,"file":{},"parentReference":{"id":"d-deep"}}]})";
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                  shared->download_urls, shared->provider_shared);
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = make_store;
    }

    auto store = make_store();
    // cd-forget queues pending invalidation drained by OssFs::run_health_check
    std::string resp;
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path, "cd-forget /sub", &resp),
              0);
    std::vector<std::string> inval;
    EXPECT_TRUE(store->drain_pending_invalidations(&inval));
    ASSERT_EQ(inval.size(), 1u);
    EXPECT_EQ(inval[0], "/sub");
    EXPECT_FALSE(store->drain_pending_invalidations(&inval));

    // cd-refresh performs real recursive warm-up of /sub and /sub/deep!
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path, "cd-refresh /sub", &resp),
              0);
    EXPECT_NE(resp.find("OK refreshed /sub (dirs=2)"), std::string::npos);
    DriveItem leaf;
    ASSERT_TRUE(shared->id_cache->get("/sub/deep/leaf.txt", &leaf));
    EXPECT_EQ(leaf.id, "f-leaf");

    // Prometheus /metrics exports CloudDrive runtime gauges & standard Linux
    // process_* metrics!
    std::string prom = Metric::format_prometheus_metrics();
    EXPECT_NE(prom.find("ossfs2_cd_offline_mode 0"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_id_cache_entries"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_read_cache_bytes"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_read_cache_max_bytes"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_socketio_connected"), std::string::npos);
    EXPECT_NE(prom.find("# TYPE process_cpu_seconds_total counter"),
              std::string::npos);
    EXPECT_NE(prom.find("process_cpu_user_seconds_total "), std::string::npos);
    EXPECT_NE(prom.find("process_cpu_system_seconds_total "),
              std::string::npos);
    EXPECT_NE(prom.find("process_resident_memory_bytes "), std::string::npos);
    EXPECT_NE(prom.find("process_virtual_memory_bytes "), std::string::npos);
    EXPECT_NE(prom.find("process_max_rss_bytes "), std::string::npos);
    EXPECT_NE(prom.find("process_swap_bytes "), std::string::npos);
    EXPECT_NE(prom.find("process_threads "), std::string::npos);
    EXPECT_NE(prom.find("process_open_fds "), std::string::npos);
    EXPECT_NE(prom.find("process_max_fds "), std::string::npos);
    EXPECT_NE(prom.find("process_start_time_seconds "), std::string::npos);
    EXPECT_NE(prom.find("process_io_read_bytes_total "), std::string::npos);
    EXPECT_NE(prom.find("process_io_write_bytes_total "), std::string::npos);
    EXPECT_NE(prom.find("process_io_rchar_bytes_total "), std::string::npos);
    EXPECT_NE(prom.find("process_io_wchar_bytes_total "), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_active_fg_downloads "), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_oauth_token_has_expiry "),
              std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_oauth_token_expires_in_seconds "),
              std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_oauth_last_error "), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_has_change_token "), std::string::npos);
    auto extract_metric = [&](const std::string &name) -> double {
      const std::string key = "\n" + name + " ";
      const size_t pos = prom.find(key);
      if (pos == std::string::npos) return -1.0;
      return std::stod(prom.substr(pos + key.size()));
    };
    EXPECT_GT(extract_metric("process_resident_memory_bytes"), 0.0);
    EXPECT_GE(extract_metric("process_max_rss_bytes"),
              extract_metric("process_resident_memory_bytes"));
    EXPECT_GT(extract_metric("process_virtual_memory_bytes"), 0.0);
    EXPECT_GE(extract_metric("process_swap_bytes"), 0.0);
    EXPECT_GE(extract_metric("process_threads"), 1.0);
    EXPECT_GT(extract_metric("process_open_fds"), 0.0);
    EXPECT_GT(extract_metric("process_max_fds"), 0.0);
    EXPECT_GT(extract_metric("process_start_time_seconds"), 1700000000.0);
    EXPECT_GE(extract_metric("process_cpu_seconds_total"), 0.0);
  }
}

TEST(CloudDriveProviderTest, Round2P1GoogleDriveAndOneDriveSpeedups) {
  // 1. Google Drive: flat single-query fast_list + generateIds count=1000 +
  //    list_orphans 30s cache + batch gzip & TpsPacer proportional cost +
  //    per-SA token cache with rolling_sa.
  {
    TempDirGuard tmp("cd_r2_p1_gd");
    // Generate 1024-bit RSA key for 2-SA rolling_sa token cache test.
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    ASSERT_NE(kctx, nullptr);
    ASSERT_EQ(EVP_PKEY_keygen_init(kctx), 1);
    ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 1024), 1);
    EVP_PKEY *pkey = nullptr;
    ASSERT_EQ(EVP_PKEY_keygen(kctx, &pkey), 1);
    EVP_PKEY_CTX_free(kctx);
    BIO *bio = BIO_new(BIO_s_mem());
    ASSERT_EQ(PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr,
                                       nullptr),
              1);
    char *pem_ptr = nullptr;
    long pem_len = BIO_get_mem_data(bio, &pem_ptr);
    std::string pem(pem_ptr, static_cast<size_t>(pem_len));
    BIO_free(bio);
    EVP_PKEY_free(pkey);
    std::string esc_pem;
    for (char c : pem) {
      if (c == '\n') esc_pem += "\\n";
      else esc_pem += c;
    }
    auto write_sa = [&](const std::string &fn, const std::string &email) {
      std::string j = "{\"type\":\"service_account\",\"client_email\":\"" +
                      email + "\",\"private_key\":\"" + esc_pem +
                      "\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}";
      int fd = ::open((tmp.path() + "/" + fn).c_str(),
                      O_WRONLY | O_CREAT | O_TRUNC, 0600);
      ASSERT_GE(fd, 0);
      ASSERT_EQ(::write(fd, j.data(), j.size()), static_cast<ssize_t>(j.size()));
      ::close(fd);
    };
    write_sa("sa0.json", "sa0@p.iam.gserviceaccount.com");
    write_sa("sa1.json", "sa1@p.iam.gserviceaccount.com");

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.service_account_dir = tmp.path();
    cfg.rolling_sa = true;
    cfg.random_pick_sa = true;
    cfg.fast_list = true;
    cfg.fast_list_flat = true;
    cfg.use_generate_ids = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int tok_fetches = 0;
    int flat_queries = 0;
    int gen_ids_1000 = 0;
    int orphan_queries = 0;
    bool batch_used_gzip = false;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("oauth2.googleapis.com/token") !=
              std::string::npos) {
            tok_fetches++;
            resp.status = 200;
            resp.body = R"({"access_token":"sa-cached-)" +
                        std::to_string(tok_fetches) + R"(","expires_in":3600})";
            return 0;
          }
          if (req.url.find("/files/generateIds?count=1000") !=
              std::string::npos) {
            gen_ids_1000++;
            resp.status = 200;
            resp.body = R"({"ids":["g1000-1","g1000-2"]})";
            return 0;
          }
          if (req.url.find("/batch/drive/v3") != std::string::npos) {
            batch_used_gzip = req.accept_gzip;
            resp.status = 200;
            resp.headers.push_back(
                {"Content-Type", "multipart/mixed; boundary=b1"});
            resp.body =
                "--b1\r\nContent-Type: application/http\r\nContent-ID: <response-0>\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n{\"id\":\"d0\",\"name\":\"n0\",\"mimeType\":\"application/vnd.google-apps.folder\"}\r\n"
                "--b1\r\nContent-Type: application/http\r\nContent-ID: <response-1>\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n{\"id\":\"d1\",\"name\":\"n1\",\"mimeType\":\"application/vnd.google-apps.folder\"}\r\n"
                "--b1--\r\n";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos) {
            std::string dec = url_decode(req.url);
            if (dec.find("'me' in owners") != std::string::npos) {
              orphan_queries++;
              resp.status = 200;
              resp.body =
                  R"({"files":[{"id":"orp-1","name":"orphan.txt","mimeType":"text/plain","size":"4","version":"1"}]})";
              return 0;
            }
            if (dec.find("trashed = false") != std::string::npos &&
                dec.find("in parents") == std::string::npos) {
              flat_queries++;
              resp.status = 200;
              resp.body =
                  R"({"files":[)"
                  R"({"id":"dirA","name":"A","mimeType":"application/vnd.google-apps.folder","parents":["root"]},)"
                  R"({"id":"dirB","name":"B","mimeType":"application/vnd.google-apps.folder","parents":["dirA"]},)"
                  R"({"id":"fDeep","name":"deep.txt","mimeType":"text/plain","size":"42","parents":["dirB"],"version":"1"})"
                  R"(]})";
              return 0;
            }
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"g1000-1","name":"u.txt","mimeType":"text/plain","size":"2","md5Checksum":"4124bc0a9335c27f086f24ba207a4912","parents":["root"],"version":"1"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
    // Flat single-query fast_list hydrates 3-level tree in 1 query!
    DriveItem root{"root", "/", "", true, 0, {}, "r"};
    ASSERT_EQ(api->fast_list_tree(root, shared->id_cache.get(), nullptr), 0);
    EXPECT_EQ(flat_queries, 1);
    DriveItem deep;
    ASSERT_TRUE(shared->id_cache->get("/A/B/deep.txt", &deep));
    EXPECT_EQ(deep.size, 42u);

    // generateIds uses count=1000.
    std::string data = "aa";
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem up_out;
    ASSERT_EQ(api->upload_new("root", "u.txt", &src, &up_out), 0);
    EXPECT_EQ(gen_ids_1000, 1);

    // create_folder_batch uses accept_gzip=true.
    std::vector<DriveItem> dirs_out;
    ASSERT_EQ(api->create_folder_batch("root", {"n0", "n1"}, &dirs_out), 0);
    EXPECT_TRUE(batch_used_gzip);

    // list_orphans caches for 30s (second call hits cache -> 1 HTTP query total).
    std::vector<DriveItem> orp1, orp2;
    ASSERT_EQ(api->list_orphans(&orp1), 0);
    ASSERT_EQ(api->list_orphans(&orp2), 0);
    EXPECT_EQ(orphan_queries, 1);
    ASSERT_EQ(orp2.size(), 1u);

    // Across all 4+ API calls with rolling_sa=true over 2 SAs, each SA fetched
    // its token AT MOST ONCE (total <= 2 token RPCs thanks to per-SA caching!).
    EXPECT_LE(tok_fetches, 2);
  }

  // 2. OneDrive: Personal Vault filtering + sharedWithMe allowExternal &
  //    Search API fallback + no_versions skips Personal / prunes only 1 on Biz
  //    + outbound client-request-id & Retry-Attempt + non-2xx RateLimit-Reset
  //    + batched SharePoint site discovery.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.drive_id = "drv-biz";
    cfg.drive_type = "business";
    cfg.no_versions = true;
    cfg.shared_with_me = true;
    cfg.use_socketio_changes = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->provider_shared->od_socketio_managed_by_client.store(true);
    bool saw_client_req_id = false;
    bool saw_retry_attempt = false;
    bool saw_allow_external = false;
    bool saw_search_fallback = false;
    int version_deletes = 0;
    int child_attempts = 0;
    int socketio_calls = 0;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          for (const auto &h : req.headers) {
            if (ascii_equals_ignore_case(h.name, "client-request-id") &&
                h.value.size() == 36) {
              saw_client_req_id = true;
            }
            if (ascii_equals_ignore_case(h.name, "retry-attempt") &&
                h.value == "1") {
              saw_retry_attempt = true;
            }
          }
          if (req.url.find("/subscriptions/socketIo") != std::string::npos) {
            socketio_calls++;
            resp.status = 404;
            return 0;
          }
          if (req.url.find("/me/drive/sharedWithMe") != std::string::npos) {
            saw_allow_external =
                req.url.find("allowExternal=true") != std::string::npos;
            resp.status = 410;  // retired -> must fall back to /search/query!
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/search/query") != std::string::npos) {
            saw_search_fallback = true;
            resp.status = 200;
            resp.body =
                R"({"value":[{"hitsContainers":[{"hits":[{"resource":{"id":"sh-1","name":"SharedDoc.pdf","size":100,"file":{},"parentReference":{"driveId":"drv-other","id":"p1"}}}]}]}]})";
            return 0;
          }
          if (req.url.find("/items/root/children") != std::string::npos) {
            child_attempts++;
            if (child_attempts == 1) {
              resp.status = 429;
              resp.headers.push_back({"RateLimit-Reset", "1"});
              resp.headers.push_back({"Retry-After", "0"});
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"value":[)"
                R"({"id":"vault-1","name":"Personal Vault","folder":{},"specialFolder":{"name":"vault"}},)"
                R"({"id":"doc-1","name":"Docs","folder":{}})"
                R"(]})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url.find("/items/f-ver/content") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"f-ver","name":"x.txt","size":2,"file":{},"cTag":"c2"})";
            return 0;
          }
          if (req.url.find("/items/f-ver/versions") != std::string::npos &&
              req.method == HttpMethod::kGet) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"3.0"},{"id":"2.0"},{"id":"1.0"}]})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/items/f-ver/versions/") != std::string::npos) {
            version_deletes++;
            resp.status = 204;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                shared->download_urls, shared->provider_shared);
    api->set_pacer(shared->pacer);
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({3, 1000, 5000});

    // sharedWithMe sends allowExternal=true and falls back to Search API on 410
    DriveItem swm_root;
    ASSERT_EQ(api->get_root(&swm_root), 0);
    std::vector<DriveItem> swm_items;
    std::string ptok;
    ASSERT_EQ(api->list_children(swm_root.id, &swm_items, &ptok, 50), 0);
    EXPECT_TRUE(saw_allow_external);
    EXPECT_TRUE(saw_search_fallback);
    ASSERT_EQ(swm_items.size(), 1u);
    EXPECT_EQ(swm_items[0].name, "SharedDoc.pdf");

    // Personal Vault filtered out, 429 triggers RateLimit-Reset + Retry-Attempt
    std::vector<DriveItem> root_children;
    ptok.clear();
    ASSERT_EQ(api->list_children("root", &root_children, &ptok, 50), 0);
    ASSERT_EQ(root_children.size(), 1u);
    EXPECT_EQ(root_children[0].name, "Docs");
    EXPECT_TRUE(saw_client_req_id);
    EXPECT_TRUE(saw_retry_attempt);
    EXPECT_GE(shared->pacer->cooldown_events(), 1u);

    // no_versions on Business prunes ONLY immediately preceding version (2.0),
    // not all older versions (1.0)!
    DriveItem fv{"f-ver", "x.txt", "root", false, 2, {}, "c1"};
    std::string body = "hi";
    struct iovec viov {
      body.data(), body.size()
    };
    IovecUploadSource vsrc(&viov, 1);
    DriveItem fv_out;
    ASSERT_EQ(api->upload_replace(fv, &vsrc, &fv_out), 0);
    EXPECT_EQ(version_deletes, 1);
    EXPECT_EQ(socketio_calls, 0);

    // Batched SharePoint site discovery via POST /$batch for >= 2 sites!
    int batch_disc_calls = 0;
    FakeHttpTransport dtr(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          resp.status = 200;
          if (req.url.find("/me/drives") != std::string::npos) {
            resp.body = R"({"value":[]})";
            return 0;
          }
          if (req.url.find("/sites?search=") != std::string::npos) {
            resp.body =
                R"({"value":[{"id":"s1","name":"eng","displayName":"Eng"},{"id":"s2","name":"ops","displayName":"Ops"}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            batch_disc_calls++;
            resp.body =
                R"({"responses":[{"id":"0","status":200,"body":{"value":[{"id":"d-eng","name":"Docs","driveType":"documentLibrary"}]}},{"id":"1","status":200,"body":{"value":[{"id":"d-ops","name":"Runbooks","driveType":"documentLibrary"}]}}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    std::vector<DiscoveredOneDrive> discovered;
    std::string warn;
    ASSERT_EQ(discover_all_onedrive_targets(&dtr, "https://graph.microsoft.com/v1.0",
                                            "tok", true, "*", &discovered,
                                            &warn),
              0);
    EXPECT_EQ(batch_disc_calls, 1);
    EXPECT_EQ(discovered.size(), 2u);
  }
}

TEST(CloudDriveMockServerTest,
     Round2P1BaiduMultiCdnEwmaCustomHostOpenListAndPipelinedStream) {
  INIT_PHOTON();

  // 1. Baidu multi-CDN EWMA failover + custom_host rewrite + OpenList GET proxy
  //    + pipelined concurrent BaiduStreamingUpload under Photon.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt-openlist";
    cfg.access_token = "bd-tok";
    cfg.access_token_expiry = ::time(nullptr) + 3600;
    cfg.root_folder_id = "/apps/test";
    cfg.download_api = "crack";
    cfg.custom_host = "proxy.mycdn.test";
    cfg.upload_concurrency = 4;
    cfg.use_online_api = true;
    cfg.api_url_address = "https://api.oplist.org/baiduyun/renewapi";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    int bad_node_hits = 0;
    int good_node_hits = 0;
    bool saw_openlist_get = false;
    std::mutex up_mu;
    std::vector<int> seen_partseqs;
    std::string final_block_list;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("api.oplist.org/baiduyun/renewapi") !=
              std::string::npos) {
            if (req.method == HttpMethod::kGet &&
                req.url.find("refresh_token=rt-openlist") != std::string::npos) {
              saw_openlist_get = true;
            }
            resp.status = 200;
            resp.body =
                R"({"access_token":"ol-new-tok","expires_in":3600,"refresh_token":"rt-next"})";
            return 0;
          }
          if (req.url.find("/api/filemetas?dlink=1&web=5&origin=dlna") !=
              std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":-6})";  // fall through to locatedownload
            return 0;
          }
          if (req.url.find("method=locatedownload") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"urls":[{"url":"https://bad-cdn.baidupcs.com/file/bad?expires=4000000000"},{"url":"https://good-cdn.baidupcs.com/file/good?expires=4000000000"}]})";
            return 0;
          }
          // Notice custom_host rewrote both hosts to proxy.mycdn.test!
          if (req.url.find("proxy.mycdn.test/file/bad") != std::string::npos) {
            bad_node_hits++;
            resp.status = 503;
            return 0;
          }
          if (req.url.find("proxy.mycdn.test/file/good") != std::string::npos) {
            good_node_hits++;
            resp.status = 206;
            resp.body = "ABCD";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"servers":[{"server":"https://c.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("method=precreate") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":0,"uploadid":"up-pipe-1","return_type":1})";
            return 0;
          }
          if (req.url.find("pcs/superfile2") != std::string::npos) {
            size_t p = req.url.find("partseq=");
            int seq = (p != std::string::npos)
                          ? std::atoi(req.url.c_str() + p + 8)
                          : -1;
            {
              std::lock_guard<std::mutex> lk(up_mu);
              seen_partseqs.push_back(seq);
            }
            // Extract slice bytes from multipart body to return accurate MD5
            size_t hdr_end = req.body.find("\r\n\r\n");
            size_t tail = req.body.rfind("\r\n--");
            std::string slice =
                (hdr_end != std::string::npos && tail != std::string::npos &&
                 tail > hdr_end + 4)
                    ? req.body.substr(hdr_end + 4, tail - (hdr_end + 4))
                    : std::string();
            StreamingMd5Hasher h;
            h.update(slice.data(), slice.size());
            resp.status = 200;
            resp.body = "{\"md5\":\"" + h.final_hex() + "\"}";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            final_block_list = url_decode(req.body);
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":555,"path":"/apps/test/pipe.bin","size":16,"md5":"deadbeef"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                   shared->download_urls, shared->provider_shared);
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({1, 1000, 2000});

    // (a) Multi-CDN failover + custom_host rewrite
    DriveItem item{"/apps/test/m.bin", "m.bin", "/apps/test", false, 4, {}, "v1"};
    std::string out(4, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    IovecSink sink(&iov, 1);
    ASSERT_EQ(api->download(item, 0, 4, &sink), 4);
    EXPECT_EQ(out, "ABCD");
    EXPECT_EQ(bad_node_hits, 1);
    EXPECT_EQ(good_node_hits, 1);

    // (b) Pipelined concurrent BaiduStreamingUpload (4 chunks -> partseq 0..3)
    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("/apps/test", "pipe.bin", nullptr, 16,
                                          4, &sh),
              0);
    DriveItem committed;
    ASSERT_EQ(sh->write_chunk("AAAA", 4, false, &committed), 0);
    ASSERT_EQ(sh->write_chunk("BBBB", 4, false, &committed), 0);
    ASSERT_EQ(sh->write_chunk("CCCC", 4, false, &committed), 0);
    ASSERT_EQ(sh->write_chunk("DDDD", 4, true, &committed), 0);
    EXPECT_EQ(committed.fs_id, 555u);
    EXPECT_EQ(seen_partseqs.size(), 4u);
    EXPECT_NE(final_block_list.find("block_list=["), std::string::npos);

    // (c) OpenList GET/query refresh proxy format
    std::string new_tok;
    uint64_t new_gen = 0;
    FakeHttpTransport ol_tr(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("api.oplist.org/baiduyun/renewapi") !=
                  std::string::npos &&
              req.url.find("refresh_token=rt-openlist") != std::string::npos) {
            saw_openlist_get = true;
            resp.status = 200;
            resp.body =
                R"({"access_token":"ol-new-tok","expires_in":3600,"refresh_token":"rt-next"})";
            return 0;
          }
          resp.status = 405;
          return 0;
        });
    ASSERT_EQ(shared->tokens->get_access_token(&ol_tr, &new_tok, &new_gen,
                                               false, 0),
              0);
    ASSERT_EQ(shared->tokens->get_access_token(&ol_tr, &new_tok, &new_gen, true,
                                               new_gen),
              0);
    EXPECT_TRUE(saw_openlist_get);
    EXPECT_EQ(new_tok, "ol-new-tok");
  }

  // 2. CurlHttpTransport dynamic read_stall_timeout_sec aborts stalled bulk GET
  //    promptly with -ETIMEDOUT!
  {
    MockCloudHttpServer server(Provider::kGoogleDrive);
    uint16_t port = server.start();
    ASSERT_GT(port, 0);

    PhotonTransportOptions topts;
    topts.timeout_us = 30ULL * 1000 * 1000;
    topts.read_stall_timeout_sec = 1;
    topts.verify_peer = false;
    std::string slow_url =
        "http://127.0.0.1:" + std::to_string(port) + "/mock_slow?ms=3000";

    std::atomic<bool> done{false};
    int err_out = 0;
    int64_t elapsed_ms = 0;
    std::thread cli([&]() {
      DEFER(done.store(true, std::memory_order_release));
      photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      auto tr = new_curl_http_transport(topts, false);
      ASSERT_NE(tr, nullptr);
      char buf[4096];
      struct iovec iov {
        buf, sizeof(buf)
      };
      IovecSink sink(&iov, 1);
      HttpRequest req;
      req.url = slow_url;
      req.authenticated = false;
      req.sink = &sink;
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
    EXPECT_EQ(err_out, -ETIMEDOUT);
    EXPECT_LT(elapsed_ms, 2500);
  }
}

TEST(CloudDriveProviderTest,
     Round2P2GoogleDriveExtendedProtocolAndMvKeepTarget) {
  // 1. Folder URL parsing + scope shorthands + Google device_code check.
  {
    CloudDriveConfig cfg;
    std::string err;
    const std::string j = R"({
      "provider": "gdrive",
      "client_id": "cid",
      "client_secret": "csec",
      "refresh_token": "rt",
      "root_folder_id": "https://drive.google.com/drive/u/0/folders/fld-url-99?resourcekey=rk-99",
      "scope": "drive.file drive.labels drive.labels.readonly drive.scripts drive.activity.readonly",
      "mv_keep_target": true,
      "v2_download_min_size": 1024
    })";
    ASSERT_EQ(parse_cloud_drive_config(j, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.root_folder_id, "fld-url-99");
    EXPECT_EQ(cfg.resource_key, "rk-99");
    EXPECT_NE(cfg.scope.find("https://www.googleapis.com/auth/drive.labels"),
              std::string::npos);
    EXPECT_NE(
        cfg.scope.find("https://www.googleapis.com/auth/drive.labels.readonly"),
        std::string::npos);
    EXPECT_NE(cfg.scope.find("https://www.googleapis.com/auth/drive.scripts"),
              std::string::npos);
    EXPECT_NE(cfg.scope.find(
                  "https://www.googleapis.com/auth/drive.activity.readonly"),
              std::string::npos);
    EXPECT_TRUE(cfg.mv_keep_target);
    EXPECT_EQ(cfg.v2_download_min_size, 1024u);

    // Round-trip serialization preserves new P2 fields.
    CloudDriveConfig rt;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &rt, &err), 0) << err;
    EXPECT_TRUE(rt.mv_keep_target);
    EXPECT_EQ(rt.v2_download_min_size, 1024u);

    AuthorizeOptions aopts;
    aopts.backend = "gdrive";
    aopts.client_id = "cid";
    aopts.client_secret = "csec";
    aopts.scope = "drive.file";
    aopts.flow = AuthorizeFlow::kDeviceCode;
    ResolvedAuthorizeParams rparams;
    ASSERT_EQ(resolve_authorize_params(aopts, &rparams, &err), 0) << err;
    EXPECT_EQ(rparams.device_code_url, "https://oauth2.googleapis.com/device/code");
  }

  // 2. Path-style root_folder_id + properties/appProperties read/delete +
  //    contentRestrictions + revisions restore/delete/keepForever +
  //    modifyLabels + permission expiration/pagination/update + v2 download +
  //    mv_keep_target!
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.root_folder_id = "/Team/Data";
    cfg.metadata_permissions = true;
    cfg.mv_keep_target = true;
    cfg.v2_download_min_size = 8;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_v2_download = false;
    bool saw_null_prop_delete = false;
    bool saw_lock_patch = false;
    bool saw_rev_restore_get = false;
    bool saw_rev_restore_patch = false;
    bool saw_rev_delete = false;
    bool saw_rev_keep = false;
    bool saw_modify_labels = false;
    bool saw_perm_exp = false;
    bool saw_perm_page2 = false;
    bool saw_perm_patch = false;
    bool saw_mv_keep_replace = false;
    bool saw_mv_keep_remove_src = false;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          resp.status = 200;
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.body =
                R"({"id":"root","name":"My Drive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("Team") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"d-team","name":"Team","mimeType":"application/vnd.google-apps.folder","parents":["root"]}]})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("Data") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"d-data","name":"Data","mimeType":"application/vnd.google-apps.folder","parents":["d-team"]}]})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("report.txt") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"f-rep","name":"report.txt","mimeType":"text/plain","size":"12","version":"v1","parents":["d-data"],"properties":{"env":"prod"},"appProperties":{"appk":"appv"},"contentRestrictions":[{"readOnly":true,"reason":"legal-hold"}]}]})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("src.tmp") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"f-src","name":"src.tmp","mimeType":"text/plain","size":"5","version":"sv1","parents":["d-data"]}]})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("dst.txt") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"f-dst","name":"dst.txt","mimeType":"text/plain","size":"4","version":"dv1","parents":["d-data"]}]})";
            return 0;
          }
          if (req.url.find("/drive/v2/files/f-rep?alt=media") !=
              std::string::npos) {
            saw_v2_download = true;
            resp.status = 206;
            resp.body = "0123456789AB";
            return 0;
          }
          if (req.url.find("/files/f-src?alt=media") != std::string::npos) {
            resp.status = 206;
            resp.body = "HELLO";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/f-dst") !=
                  std::string::npos) {
            saw_mv_keep_replace = true;
            EXPECT_EQ(req.body, "HELLO");
            resp.body =
                R"({"id":"f-dst","name":"dst.txt","mimeType":"text/plain","size":"5","version":"dv2","parents":["d-data"]})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/f-src?") != std::string::npos &&
              req.body.find("\"trashed\":true") != std::string::npos) {
            saw_mv_keep_remove_src = true;
            resp.body = R"({"id":"f-src","trashed":true})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/f-rep?") != std::string::npos) {
            if (req.body.find("\"env\":null") != std::string::npos) {
              saw_null_prop_delete = true;
              resp.body =
                  R"({"id":"f-rep","name":"report.txt","mimeType":"text/plain","size":"12","version":"v1","parents":["d-data"],"appProperties":{"appk":"appv"}})";
              return 0;
            }
            if (req.body.find("\"contentRestrictions\":[{\"readOnly\":false") !=
                std::string::npos) {
              saw_lock_patch = true;
              resp.body =
                  R"({"id":"f-rep","name":"report.txt","mimeType":"text/plain","size":"12","version":"v1","parents":["d-data"]})";
              return 0;
            }
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/f-rep/revisions/rev-1?alt=media") !=
                  std::string::npos) {
            saw_rev_restore_get = true;
            resp.body = "OLD_CONTENT";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/f-rep") !=
                  std::string::npos) {
            saw_rev_restore_patch = true;
            EXPECT_EQ(req.body, "OLD_CONTENT");
            resp.body =
                R"({"id":"f-rep","name":"report.txt","mimeType":"text/plain","size":"11","version":"v2","parents":["d-data"]})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/files/f-rep/revisions/rev-1") !=
                  std::string::npos) {
            saw_rev_delete = true;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/f-rep/revisions/rev-1") !=
                  std::string::npos) {
            saw_rev_keep =
                req.body.find("\"keepForever\":true") != std::string::npos;
            resp.body = R"({"id":"rev-1","keepForever":true})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/f-rep/modifyLabels") != std::string::npos) {
            saw_modify_labels =
                req.body.find("\"labelId\":\"lbl-9\"") != std::string::npos;
            resp.body = R"({"modifiedLabels":[]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/f-rep/permissions") != std::string::npos) {
            saw_perm_exp =
                req.body.find("\"expirationTime\":\"2030-01-01T00:00:00Z\"") !=
                std::string::npos;
            resp.body = R"({"id":"perm-9"})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/f-rep/permissions/perm-9") !=
                  std::string::npos) {
            saw_perm_patch =
                req.body.find("\"role\":\"writer\"") != std::string::npos;
            resp.body = R"({"id":"perm-9","role":"writer"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/f-rep/permissions") != std::string::npos) {
            if (req.url.find("pageToken=p2") != std::string::npos) {
              saw_perm_page2 = true;
              resp.body =
                  R"({"permissions":[{"id":"p2","type":"user","role":"writer","emailAddress":"b@x.com"}]})";
            } else {
              resp.body =
                  R"({"nextPageToken":"p2","permissions":[{"id":"p1","type":"user","role":"reader","emailAddress":"a@x.com"}]})";
            }
            return 0;
          }
          if (req.url.find("/files/f-rep?fields=webViewLink") !=
              std::string::npos) {
            resp.body = R"({"webViewLink":"https://drive.google.com/file/d/f-rep/view"})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos &&
              req.url.find("contains") != std::string::npos) {
            resp.body =
                R"({"files":[{"id":"f-rep","name":"report.txt","mimeType":"text/plain","size":"12"}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(), 0);
    DriveItem root;
    ASSERT_TRUE(shared->id_cache->get("/", &root));
    EXPECT_EQ(root.id, "d-data");

    // Properties/appProperties & contentRestrictions read-back via stat/xattr.
    struct stat st {};
    ASSERT_EQ(store.stat("/report.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_mode & 0777, 0444u);  // contentRestrictions.readOnly -> 0444
    char xbuf[128] = {};
    int xn = store.get_xattr("/report.txt", "user.clouddrive.prop.env", xbuf,
                             sizeof(xbuf));
    ASSERT_EQ(xn, 4);
    EXPECT_EQ(std::string(xbuf, 4), "prod");
    xn = store.get_xattr("/report.txt", "user.clouddrive.app_prop.appk", xbuf,
                         sizeof(xbuf));
    ASSERT_EQ(xn, 4);
    EXPECT_EQ(std::string(xbuf, 4), "appv");
    xn = store.get_xattr("/report.txt", "user.clouddrive.locked", xbuf,
                         sizeof(xbuf));
    ASSERT_EQ(xn, 4);
    EXPECT_EQ(std::string(xbuf, 4), "true");
    xn = store.get_xattr("/report.txt",
                         "user.clouddrive.content_restriction_reason", xbuf,
                         sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, xn), "legal-hold");

    // v2 download for size >= v2_download_min_size (12 >= 8).
    char dbuf[16] = {};
    struct iovec diov {
      dbuf, 12
    };
    ASSERT_EQ(store.get_object_range("/report.txt", &diov, 1, 0), 12);
    EXPECT_TRUE(saw_v2_download);

    // remove_xattr sends JSON null for properties and unlocks contentRestrictions.
    ASSERT_EQ(store.remove_xattr("/report.txt", "user.clouddrive.prop.env"), 0);
    EXPECT_TRUE(saw_null_prop_delete);
    ASSERT_EQ(store.remove_xattr("/report.txt", "user.clouddrive.locked"), 0);
    EXPECT_TRUE(saw_lock_patch);

    // Revisions restore/delete/keepForever + modifyLabels + permissions.
    ASSERT_EQ(store.restore_version("/report.txt", "rev-1"), 0);
    EXPECT_TRUE(saw_rev_restore_get);
    EXPECT_TRUE(saw_rev_restore_patch);
    ASSERT_EQ(store.delete_version("/report.txt", "rev-1"), 0);
    EXPECT_TRUE(saw_rev_delete);
    ASSERT_EQ(store.update_version_keep_forever("/report.txt", "rev-1", true),
              0);
    EXPECT_TRUE(saw_rev_keep);
    ASSERT_EQ(store.modify_labels("/report.txt", "lbl-9", false), 0);
    EXPECT_TRUE(saw_modify_labels);

    ShareLinkOptions sopts;
    sopts.scope = "anyone";
    sopts.role = "reader";
    sopts.expiration_iso = "2030-01-01T00:00:00Z";
    std::string link_url, perm_id;
    ASSERT_EQ(store.create_public_link("/report.txt", sopts, &link_url, &perm_id),
              0);
    EXPECT_TRUE(saw_perm_exp);
    EXPECT_EQ(perm_id, "perm-9");
    ASSERT_EQ(store.update_permission("/report.txt", "perm-9", "writer"), 0);
    EXPECT_TRUE(saw_perm_patch);

    std::string perms;
    DriveItem rep_item;
    ASSERT_TRUE(shared->id_cache->get("/report.txt", &rep_item) ||
                store.stat("/report.txt", &st, nullptr) == 0);
    ASSERT_TRUE(shared->id_cache->get("/report.txt", &rep_item));
    ASSERT_EQ(store.api()->get_item_permissions(rep_item, &perms), 0);
    EXPECT_TRUE(saw_perm_page2);
    EXPECT_NE(perms.find("a@x.com"), std::string::npos);
    EXPECT_NE(perms.find("b@x.com"), std::string::npos);

    std::vector<DriveItem> sres;
    ASSERT_EQ(store.search_items("report", &sres), 0);
    ASSERT_EQ(sres.size(), 1u);

    // mv_keep_target preserves f-dst ID via upload_replace + removes f-src.
    ASSERT_EQ(store.rename_object("/src.tmp", "/dst.txt", false, true), 0);
    EXPECT_TRUE(saw_mv_keep_replace);
    EXPECT_TRUE(saw_mv_keep_remove_src);
    DriveItem dst_after;
    ASSERT_TRUE(shared->id_cache->get("/dst.txt", &dst_after));
    EXPECT_EQ(dst_after.id, "f-dst");
    EXPECT_EQ(dst_after.size, 5u);
  }
}

TEST(CloudDriveProviderTest, Round2P2OneDriveAndBaiduExtendedProtocols) {
  // 1. OneDrive: special_folder, update_metadata (description + listItem/fields),
  //    untrash_item, checkout/checkin + admin commands, metadata_permissions
  //    delta Prefer headers, upload_conflict_behavior="rename", search/thumbs/pdf.
  {
    TempDirGuard tmp("cd_r2_p2_od");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "drv-sp";
    cfg.drive_type = "business";
    cfg.special_folder = "approot";
    cfg.metadata_permissions = true;
    cfg.upload_conflict_behavior = "rename";
    cfg.upload_cutoff = 1;  // Force createUploadSession
    cfg.admin_socket_path = tmp.path() + "/od_admin.sock";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_special_approot = false;
    bool saw_desc_patch = false;
    bool saw_sp_fields_patch = false;
    bool saw_restore = false;
    bool saw_checkout = false;
    bool saw_checkin = false;
    bool saw_perm_delta_prefer = false;
    bool saw_conflict_rename = false;
    bool saw_pdf_no_auth_cdn = false;

    auto shared = make_cloud_drive_shared(cfg);
    auto make_store = [&]() {
      auto tr = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            resp.status = 200;
            if (req.url.find("/drives/drv-sp/special/approot") !=
                std::string::npos) {
              saw_special_approot = true;
              resp.body = R"({"id":"app-root","name":"AppRoot","folder":{}})";
              return 0;
            }
            if (req.url.find("/items/app-root:/doc.docx:") !=
                std::string::npos) {
              resp.body =
                  R"({"id":"f-doc","name":"doc.docx","size":10,"file":{},"eTag":"e1","cTag":"c1","description":"init","parentReference":{"id":"app-root"}})";
              return 0;
            }
            if (req.method == HttpMethod::kPatch &&
                req.url.find("/items/f-doc/listItem/fields") !=
                    std::string::npos) {
              saw_sp_fields_patch =
                  req.body.find("\"Dept\":\"Eng\"") != std::string::npos &&
                  req.body.find("\"OldCol\":null") != std::string::npos;
              resp.body = R"({"Dept":"Eng"})";
              return 0;
            }
            if (req.method == HttpMethod::kPatch &&
                req.url.find("/items/f-doc?") != std::string::npos) {
              saw_desc_patch =
                  req.body.find("\"description\":\"updated\"") !=
                  std::string::npos;
              resp.body =
                  R"({"id":"f-doc","name":"doc.docx","size":10,"file":{},"eTag":"e2","cTag":"c1","description":"updated","parentReference":{"id":"app-root"}})";
              return 0;
            }
            if (req.method == HttpMethod::kPost &&
                req.url.find("/items/del-7/restore") != std::string::npos) {
              saw_restore = true;
              resp.body = R"({"id":"del-7","name":"back.txt","size":1,"file":{}})";
              return 0;
            }
            if (req.method == HttpMethod::kPost &&
                req.url.find("/items/f-doc/checkout") != std::string::npos) {
              saw_checkout = true;
              resp.status = 204;
              return 0;
            }
            if (req.method == HttpMethod::kPost &&
                req.url.find("/items/f-doc/checkin") != std::string::npos) {
              saw_checkin =
                  req.body.find("\"comment\":\"done\"") != std::string::npos;
              resp.status = 204;
              return 0;
            }
            if (req.url.find("/root/delta") != std::string::npos) {
              for (const auto &h : req.headers) {
                if (ascii_equals_ignore_case(h.name, "Prefer") &&
                    h.value.find("hierarchicalsharing") != std::string::npos &&
                    h.value.find("deltashowsharingchanges") !=
                        std::string::npos &&
                    h.value.find("deltatraversepermissiongaps") !=
                        std::string::npos) {
                  saw_perm_delta_prefer = true;
                }
              }
              resp.body =
                  R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-sp/root/delta?token=t2","value":[]})";
              return 0;
            }
            if (req.method == HttpMethod::kPost &&
                req.url.find("createUploadSession") != std::string::npos) {
              saw_conflict_rename =
                  req.body.find("\"@microsoft.graph.conflictBehavior\":\"rename\"") !=
                  std::string::npos;
              resp.body =
                  R"({"uploadUrl":"https://upload.example.test/sess1"})";
              return 0;
            }
            if (req.method == HttpMethod::kPut &&
                req.url.find("upload.example.test/sess1") !=
                    std::string::npos) {
              resp.status = 201;
              resp.body =
                  R"({"id":"f-new","name":"new.bin","size":4,"file":{},"cTag":"cn1"})";
              return 0;
            }
            if (req.url.find("/root/search(") != std::string::npos) {
              resp.body =
                  R"({"value":[{"id":"f-doc","name":"doc.docx","size":10,"file":{}}]})";
              return 0;
            }
            if (req.url.find("/items/f-doc/thumbnails") != std::string::npos) {
              resp.body = R"({"value":[{"id":"0","small":{"url":"https://t/1"}}]})";
              return 0;
            }
            if (req.url.find("/items/f-doc/content?format=pdf") !=
                std::string::npos) {
              resp.status = 302;
              resp.headers.push_back({"Location", "https://cdn.ext.test/f.pdf"});
              return 0;
            }
            if (req.url == "https://cdn.ext.test/f.pdf") {
              bool has_auth = false;
              for (const auto &h : req.headers) {
                if (ascii_equals_ignore_case(h.name, "Authorization")) {
                  has_auth = true;
                }
              }
              saw_pdf_no_auth_cdn = !has_auth;
              resp.body = "%PDF-1.7";
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                  shared->download_urls, shared->provider_shared);
      return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                               ObjStoreOptions{});
    };
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = make_store;
    }

    auto store = make_store();
    ASSERT_EQ(store->check_bucket(), 0);
    EXPECT_TRUE(saw_special_approot);

    struct stat st {};
    ASSERT_EQ(store->stat("/doc.docx", &st, nullptr), 0);
    ASSERT_EQ(store->set_xattr("/doc.docx", "user.clouddrive.description",
                               "updated", 7, 0),
              0);
    EXPECT_TRUE(saw_desc_patch);

    DriveItem doc_item;
    ASSERT_TRUE(shared->id_cache->get("/doc.docx", &doc_item));
    DriveMetadataPatch sp_patch;
    sp_patch.properties["Dept"] = "Eng";
    sp_patch.delete_properties.push_back("OldCol");
    ASSERT_EQ(store->api()->update_metadata(doc_item, sp_patch), 0);
    EXPECT_TRUE(saw_sp_fields_patch);

    DriveItem untrashed;
    ASSERT_EQ(store->untrash_item("del-7", &untrashed), 0);
    EXPECT_TRUE(saw_restore);
    EXPECT_EQ(untrashed.name, "back.txt");

    // Admin commands cd-checkout & cd-checkin.
    std::string aresp;
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path, "cd-checkout /doc.docx",
                                 &aresp),
              0);
    EXPECT_NE(aresp.find("OK checked out"), std::string::npos);
    EXPECT_TRUE(saw_checkout);
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-checkin /doc.docx done", &aresp),
              0);
    EXPECT_NE(aresp.find("OK checked in"), std::string::npos);
    EXPECT_TRUE(saw_checkin);

    // Delta Prefer headers for metadata_permissions.
    std::string dtok;
    ASSERT_EQ(store->api()->init_change_token(&dtok), 0);
    EXPECT_TRUE(saw_perm_delta_prefer);

    // upload_conflict_behavior = "rename"
    char payload[4] = {'T', 'E', 'S', 'T'};
    struct iovec uiov {
      payload, 4
    };
    IovecUploadSource usrc(&uiov, 1);
    DriveItem up_out;
    ASSERT_EQ(store->api()->upload_new("app-root", "new.bin", &usrc, &up_out),
              0);
    EXPECT_TRUE(saw_conflict_rename);

    // search_items, get_thumbnails, export_pdf.
    std::vector<DriveItem> found;
    ASSERT_EQ(store->search_items("doc", &found), 0);
    ASSERT_EQ(found.size(), 1u);
    std::string thumbs, pdf;
    ASSERT_EQ(store->api()->get_thumbnails(doc_item, &thumbs), 0);
    EXPECT_NE(thumbs.find("https://t/1"), std::string::npos);
    ASSERT_EQ(store->api()->export_pdf(doc_item, &pdf), 0);
    EXPECT_TRUE(saw_pdf_no_auth_cdn);
    EXPECT_EQ(pdf, "%PDF-1.7");
  }

  // 2. Baidu: Cookie-only auth (BDUSS+STOKEN), recycle bin (list/restore/clear),
  //    share links (set/cancel/transfer), rapid_upload, cloud_dl, streaming,
  //    categorylist, create_folder_batch!
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.cookie_bduss = "bduss-secret";
    cfg.cookie_stoken = "stoken-secret";
    cfg.root_folder_id = "/apps/test";
    cfg.trashed_only = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool saw_cookie_hdr = false;
    bool saw_recycle_list = false;
    bool saw_recycle_restore = false;
    bool saw_recycle_clear = false;
    bool saw_share_set = false;
    bool saw_share_cancel = false;
    bool saw_share_transfer = false;
    bool saw_rapid_upload = false;
    bool saw_cloud_dl = false;
    bool saw_streaming = false;
    bool saw_category = false;
    int mkdir_count = 0;

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          resp.status = 200;
          for (const auto &h : req.headers) {
            if (ascii_equals_ignore_case(h.name, "Cookie") &&
                h.value.find("BDUSS=bduss-secret") != std::string::npos &&
                h.value.find("STOKEN=stoken-secret") != std::string::npos) {
              saw_cookie_hdr = true;
            }
          }
          // Cookie-only mode must NOT append access_token.
          EXPECT_EQ(req.url.find("access_token="), std::string::npos);

          if (req.url.find("/api/gettemplatevariable") != std::string::npos) {
            resp.body = R"({"errno":0,"result":{"bdstoken":"bds-tok-123"}})";
            return 0;
          }
          if (req.url.find("/api/recycle/list") != std::string::npos) {
            saw_recycle_list = true;
            resp.body =
                R"({"errno":0,"list":[{"fs_id":1001,"path":"/apps/test/old.bin","server_filename":"old.bin","isdir":0,"size":42}]})";
            return 0;
          }
          if (req.url.find("/api/recycle/restore") != std::string::npos) {
            saw_recycle_restore = true;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("/api/recycle/clear") != std::string::npos) {
            saw_recycle_clear = true;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("/share/set") != std::string::npos) {
            saw_share_set =
                req.body.find("pwd=abcd") != std::string::npos;
            resp.body =
                R"({"errno":0,"shareid":8899,"link":"https://pan.baidu.com/s/1xyz"})";
            return 0;
          }
          if (req.url.find("/share/cancel") != std::string::npos) {
            saw_share_cancel =
                req.body.find("8899") != std::string::npos;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("/share/transfer") != std::string::npos) {
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "Cookie") &&
                  h.value.find("BDCLND=rsk1") != std::string::npos) {
                saw_share_transfer = true;
              }
            }
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("/api/rapidupload") != std::string::npos) {
            saw_rapid_upload =
                req.url.find("bdstoken=bds-tok-123") != std::string::npos &&
                req.body.find("content-md5=0123456789abcdef0123456789abcdef") !=
                    std::string::npos;
            resp.body =
                R"({"errno":0,"info":{"fs_id":2002,"path":"/apps/test/fast.iso","size":999,"md5":"0123456789abcdef0123456789abcdef"}})";
            return 0;
          }
          if (req.url.find("/services/cloud_dl?method=add_task") !=
              std::string::npos) {
            saw_cloud_dl =
                req.url.find("bdstoken=bds-tok-123") != std::string::npos;
            resp.body = R"({"errno":0,"task_id":777})";
            return 0;
          }
          if (req.url.find("method=streaming") != std::string::npos) {
            saw_streaming = true;
            resp.body = "#EXTM3U\n#EXT-X-VERSION:3\n";
            return 0;
          }
          if (req.url.find("/api/categorylist") != std::string::npos) {
            saw_category = true;
            resp.body =
                R"({"errno":0,"info":[{"fs_id":3003,"path":"/apps/test/a.mp4","server_filename":"a.mp4","isdir":0,"size":100}]})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos ||
              req.url.find("/api/create") != std::string::npos) {
            mkdir_count++;
            resp.body = R"({"errno":0,"fs_id":4000,"path":"/apps/test/d"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                   shared->download_urls,
                                   shared->provider_shared);
    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
    EXPECT_TRUE(root.read_only);

    std::vector<DriveItem> trashed;
    std::string ptok;
    ASSERT_EQ(api->list_children("/", &trashed, &ptok, 50), 0);
    EXPECT_TRUE(saw_cookie_hdr);
    EXPECT_TRUE(saw_recycle_list);
    ASSERT_EQ(trashed.size(), 1u);
    EXPECT_TRUE(trashed[0].read_only);

    ASSERT_EQ(api->untrash_item("1001"), 0);
    EXPECT_TRUE(saw_recycle_restore);
    ASSERT_EQ(api->empty_trash(), 0);
    EXPECT_TRUE(saw_recycle_clear);

    ShareLinkOptions sopts;
    sopts.password = "abcd";
    std::string url, sid;
    ASSERT_EQ(api->create_public_link(trashed[0], sopts, &url, &sid), 0);
    EXPECT_TRUE(saw_share_set);
    EXPECT_EQ(url, "https://pan.baidu.com/s/1xyz");
    EXPECT_EQ(sid, "8899");
    ASSERT_EQ(api->revoke_permission(trashed[0], sid), 0);
    EXPECT_TRUE(saw_share_cancel);
    ASSERT_EQ(api->transfer_share("8899", "12345", "rsk1", {1001}, "/apps/test"),
              0);
    EXPECT_TRUE(saw_share_transfer);

    DriveItem rapid_out;
    ASSERT_EQ(api->rapid_upload("/apps/test", "fast.iso",
                                "0123456789abcdef0123456789abcdef",
                                "fedcba9876543210fedcba9876543210", 999,
                                &rapid_out),
              0);
    EXPECT_TRUE(saw_rapid_upload);
    EXPECT_EQ(rapid_out.fs_id, 2002u);

    std::string cdl_res;
    ASSERT_EQ(api->cloud_dl_action("add_task", "magnet:?xt=urn:btih:123",
                                   "/apps/test", &cdl_res),
              0);
    EXPECT_TRUE(saw_cloud_dl);
    EXPECT_NE(cdl_res.find("777"), std::string::npos);

    std::string m3u8;
    ASSERT_EQ(api->get_streaming_url(trashed[0], "M3U8_AUTO_720", &m3u8), 0);
    EXPECT_TRUE(saw_streaming);
    EXPECT_NE(m3u8.find("#EXTM3U"), std::string::npos);

    std::vector<DriveItem> cat_items;
    ASSERT_EQ(api->list_by_category(1, &cat_items, 20), 0);
    EXPECT_TRUE(saw_category);
    ASSERT_EQ(cat_items.size(), 1u);

    std::vector<DriveItem> mk_out;
    ASSERT_EQ(api->create_folder_batch("/apps/test", {"d1", "d2", "d3"}, &mk_out),
              0);
    EXPECT_EQ(mkdir_count, 3);
    EXPECT_EQ(mk_out.size(), 3u);
  }
}

TEST(CloudDriveStoreTest,
     Round2P2CryptLayerSpliceReadFdVfsUsedIsSizeFastFingerprintAndHttp3) {
  // 1. CloudDriveCrypt filename SIV & seekable AES-256-CTR + end-to-end
  //    CryptCloudDriveApi roundtrip!
  {
    auto crypt = std::make_shared<CloudDriveCrypt>(
        "super-secret-passphrase", "custom-salt", "standard", "v1");
    ASSERT_TRUE(crypt->valid());

    std::string enc1, enc2, dec;
    ASSERT_TRUE(crypt->encrypt_filename("财务报表 2026.xlsx", &enc1));
    ASSERT_TRUE(crypt->encrypt_filename("财务报表 2026.xlsx", &enc2));
    EXPECT_EQ(enc1, enc2);  // Deterministic SIV
    EXPECT_EQ(enc1.rfind("enc.", 0), 0u);
    ASSERT_TRUE(crypt->decrypt_filename(enc1, &dec));
    EXPECT_EQ(dec, "财务报表 2026.xlsx");
    // Tampered ciphertext rejected cleanly.
    std::string tampered = enc1;
    tampered.back() = (tampered.back() == 'A') ? 'B' : 'A';
    EXPECT_FALSE(crypt->decrypt_filename(tampered, &dec));

    // In-memory mock provider verifying remote never sees plaintext name or bytes.
    std::string stored_remote_name;
    std::string stored_remote_bytes;
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.crypt_password = "super-secret-passphrase";
    cfg.crypt_salt = "custom-salt";
    cfg.crypt_filename_encryption = "standard";
    cfg.crypt_format = "v1";
    cfg.enable_http3 = true;
    cfg.vfs_used_is_size = true;
    cfg.fast_fingerprint = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    EXPECT_EQ(cfg.http_transport, "curl");

    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          resp.status = 200;
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.body =
                R"({"id":"root","name":"root","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            // Extract encrypted name from multipart JSON metadata & payload.
            size_t npos = req.body.find("\"name\":\"");
            if (npos != std::string::npos) {
              size_t end = req.body.find('"', npos + 8);
              stored_remote_name = req.body.substr(npos + 8, end - (npos + 8));
            }
            size_t bpos = req.body.find("OSSCDENC");
            if (bpos != std::string::npos) {
              size_t bend = req.body.find("\r\n--", bpos);
              stored_remote_bytes = req.body.substr(bpos, bend - bpos);
            }
            resp.body = "{\"id\":\"f-enc\",\"name\":\"" + stored_remote_name +
                        "\",\"mimeType\":\"application/octet-stream\",\"size\":\"" +
                        std::to_string(stored_remote_bytes.size()) +
                        "\",\"version\":\"ev1\",\"parents\":[\"root\"]}";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos) {
            if (!stored_remote_name.empty()) {
              resp.body = "{\"files\":[{\"id\":\"f-enc\",\"name\":\"" +
                          stored_remote_name +
                          "\",\"mimeType\":\"application/octet-stream\",\"size\":\"" +
                          std::to_string(stored_remote_bytes.size()) +
                          "\",\"version\":\"ev1\",\"parents\":[\"root\"]}]}";
            } else {
              resp.body = R"({"files":[]})";
            }
            return 0;
          }
          if (req.url.find("/files/f-enc?alt=media") != std::string::npos) {
            uint64_t rstart = 0, rend = stored_remote_bytes.size() - 1;
            for (const auto &h : req.headers) {
              if (ascii_equals_ignore_case(h.name, "Range")) {
                sscanf(h.value.c_str(), "bytes=%lu-%lu", &rstart, &rend);
              }
            }
            rend = std::min<uint64_t>(rend, stored_remote_bytes.size() - 1);
            resp.status = 206;
            resp.body = stored_remote_bytes.substr(rstart, rend - rstart + 1);
            return 0;
          }
          if (req.url.find("/about?") != std::string::npos) {
            resp.status = 500;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    TempDirGuard tmp("cd_r2_p2_crypt");
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/rc";
    cfg.journal_dir = tmp.path() + "/journal";
    auto shared = make_cloud_drive_shared(cfg);
    ASSERT_NE(shared->crypt, nullptr);
    auto raw_api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                        shared->provider_shared);
    static_cast<CloudApiBase *>(raw_api.get())
        ->set_retry_policy(RetryPolicy{2, 1000, 5000});
    auto crypt_api =
        new_crypt_cloud_drive_api(std::move(raw_api), shared->crypt);
    CloudDriveStore store(shared, std::move(crypt_api), ObjStoreOptions{});
    ASSERT_EQ(store.check_bucket(), 0);

    // Upload 8192-byte structured plaintext; verify cloud sees encrypted name &
    // 8192 + 24 bytes ciphertext that does not contain plaintext.
    std::string plain(8192, '\0');
    for (size_t i = 0; i < plain.size(); i++) {
      plain[i] = static_cast<char>('A' + (i % 26));
    }
    struct iovec piov {
      plain.data(), plain.size()
    };
    ASSERT_EQ(store.put_object("/secret.dat", &piov, 1), 8192);
    EXPECT_EQ(stored_remote_name.rfind("enc.", 0), 0u);
    EXPECT_EQ(stored_remote_bytes.size(), 8192u + CloudDriveCrypt::kHeaderSize);
    EXPECT_EQ(stored_remote_bytes.find("ABCDEFGHIJKLMNOP"), std::string::npos);

    // Read offset=0 (populates SparseReadCache & caches IV), then arbitrary
    // unaligned mid-file read (offset=4099, len=100).
    std::string out_full(8192, '\0');
    struct iovec riov {
      out_full.data(), out_full.size()
    };
    ASSERT_EQ(store.get_object_range("/secret.dat", &riov, 1, 0), 8192);
    EXPECT_EQ(out_full, plain);

    // Zero-copy FUSE splice FD handoff via try_get_cached_read_fd!
    int splice_fd = -1;
    off_t splice_off = 0;
    ssize_t slen =
        store.try_get_cached_read_fd("/secret.dat", 4099, 100, &splice_fd,
                                     &splice_off);
    ASSERT_EQ(slen, 100);
    ASSERT_GE(splice_fd, 0);
    EXPECT_EQ(splice_off, 4099);
    // Even if cache is cleared while splice FD is held open, duplicated FD stays
    // valid and readable!
    shared->read_cache->clear();
    std::string slice(100, '\0');
    ASSERT_EQ(::pread(splice_fd, slice.data(), 100, splice_off), 100);
    ::close(splice_fd);
    EXPECT_EQ(slice, plain.substr(4099, 100));

    // Direct random-access encrypted read (cache cleared -> fetches [24+4099..]).
    std::string mid(100, '\0');
    struct iovec miov {
      mid.data(), mid.size()
    };
    ASSERT_EQ(store.get_object_range("/secret.dat", &miov, 1, 4099), 100);
    EXPECT_EQ(mid, plain.substr(4099, 100));

    // vfs_used_is_size statfs reports cached file bytes when quota RPC fails.
    struct statvfs sv {};
    ASSERT_EQ(store.statfs(&sv), 0);
    EXPECT_GE((sv.f_blocks - sv.f_bfree) * sv.f_frsize, 8192u);

    // fast_fingerprint in UploadJournal skips full SHA-256 and records "fast:<size>".
    UploadJournalEntry je;
    IovecUploadSource jsrc(&piov, 1);
    ASSERT_EQ(shared->journal->enqueue_async_upload("/fast.dat", "", "root",
                                                    "fast.dat", "", &jsrc, &je),
              0);
    EXPECT_EQ(je.content_sha256, "fast:8192");
    shared->journal->complete(je.entry_id);
  }
}

TEST(CloudDriveRound2Test, Round2AdminExtendedSixApiCommands) {
  // 1) OneDrive: cd-thumbnails + cd-export-pdf (inline base64, file write,
  //    oversize guard, space-containing paths, and help listing).
  {
    TempDirGuard tmp("cd_r2_admin_od");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
    cfg.api_base_url = "https://graph.mock.local/v1.0";
    cfg.admin_socket_path = tmp.path() + "/od.sock";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    bool return_huge_pdf = false;
    auto shared = make_cloud_drive_shared(cfg);
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = [&]() -> std::unique_ptr<CloudDriveStore> {
        auto tr = std::make_unique<FakeHttpTransport>(
            [&](const FakeHttpTransport::RecordedRequest &req,
                HttpResponse &resp) -> int {
              if (req.url.find("/me/drive") != std::string::npos &&
                  req.url.find("/root") == std::string::npos) {
                resp.status = 200;
                resp.body = R"({"id":"drv-1","driveType":"personal"})";
                return 0;
              }
              if (req.url.find("/drives/drv-1/root?") != std::string::npos ||
                  req.url == "https://graph.mock.local/v1.0/drives/drv-1/root") {
                resp.status = 200;
                resp.body = R"({"id":"root-1","name":"root","folder":{}})";
                return 0;
              }
              if (req.url.find("my%20report.docx") != std::string::npos ||
                  req.url.find("/items/root-1/children") != std::string::npos) {
                if (req.url.find("/children") != std::string::npos) {
                  resp.status = 200;
                  resp.body =
                      R"({"value":[{"id":"od-doc-1","name":"my report.docx","size":1024,"file":{}}]})";
                } else {
                  resp.status = 200;
                  resp.body =
                      R"({"id":"od-doc-1","name":"my report.docx","size":1024,"file":{}})";
                }
                return 0;
              }
              if (req.url.find("/items/od-doc-1/thumbnails") !=
                  std::string::npos) {
                resp.status = 200;
                resp.body =
                    R"({"value":[{"id":"0","small":{"url":"https://cdn.mock/s.jpg"}}]})";
                return 0;
              }
              if (req.url.find("/items/od-doc-1/content?format=pdf") !=
                  std::string::npos) {
                resp.status = 302;
                resp.headers.push_back({"Location", "https://cdn.mock/doc.pdf"});
                return 0;
              }
              if (req.url == "https://cdn.mock/doc.pdf") {
                bool has_auth = false;
                for (const auto &h : req.headers) {
                  if (ascii_equals_ignore_case(h.name, "Authorization")) {
                    has_auth = true;
                  }
                }
                EXPECT_FALSE(has_auth);
                resp.status = 200;
                resp.body = return_huge_pdf ? std::string(750 * 1024, 'P')
                                            : std::string("%PDF-1.7\nMOCKPDF");
                return 0;
              }
              resp.status = 404;
              return 0;
            });
        auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                    shared->download_urls,
                                    shared->provider_shared);
        return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                                 ObjStoreOptions{});
      };
    }

    std::string resp;
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path, "help", &resp), 0);
    EXPECT_NE(resp.find("cd-thumbnails"), std::string::npos);
    EXPECT_NE(resp.find("cd-export-pdf"), std::string::npos);
    EXPECT_NE(resp.find("cd-transfer-share"), std::string::npos);
    EXPECT_NE(resp.find("cd-streaming-url"), std::string::npos);
    EXPECT_NE(resp.find("cd-category-list"), std::string::npos);
    EXPECT_NE(resp.find("cd-shared-drives"), std::string::npos);

    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-thumbnails \"/my report.docx\"", &resp),
              0);
    EXPECT_NE(resp.find("https://cdn.mock/s.jpg"), std::string::npos);

    // Inline base64 export.
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-export-pdf \"/my report.docx\"", &resp),
              0);
    EXPECT_NE(resp.find("\"size\":16"), std::string::npos);
    EXPECT_NE(resp.find("\"base64\":\"" +
                        base64_encode(reinterpret_cast<const uint8_t *>(
                                          "%PDF-1.7\nMOCKPDF"),
                                      16) +
                        "\""),
              std::string::npos);

    // File output export (handles spaces in both remote and local paths).
    std::string pdf_out = tmp.path() + "/exported report.pdf";
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-export-pdf \"/my report.docx\" \"" +
                                     pdf_out + "\"",
                                 &resp),
              0);
    EXPECT_NE(resp.find("OK exported 16 bytes"), std::string::npos);
    std::ifstream ifs(pdf_out, std::ios::binary);
    std::string on_disk((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
    EXPECT_EQ(on_disk, "%PDF-1.7\nMOCKPDF");

    // Oversize inline guard rejects >700 KiB unless out_file is given.
    return_huge_pdf = true;
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-export-pdf \"/my report.docx\"", &resp),
              0);
    EXPECT_NE(resp.find("ERROR pdf too large"), std::string::npos);
  }

  // 2) Baidu: cd-transfer-share, cd-streaming-url, cd-category-list.
  {
    TempDirGuard tmp("cd_r2_admin_bd");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
    cfg.cookie_bduss = "bduss_val";
    cfg.cookie_stoken = "stoken_val";
    cfg.api_base_url = "https://pan.mock.local";
    cfg.admin_socket_path = tmp.path() + "/bd.sock";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::string last_transfer_body;
    std::string last_transfer_cookie;
    std::string last_stream_url;
    std::string last_cat_url;
    auto shared = make_cloud_drive_shared(cfg);
    // Pre-populate /saved in id_cache to verify cd-transfer-share invalidates it.
    DriveItem saved_dir;
    saved_dir.id = "/saved";
    saved_dir.name = "saved";
    saved_dir.is_dir = true;
    shared->id_cache->put("/saved", saved_dir);

    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = [&]() -> std::unique_ptr<CloudDriveStore> {
        auto tr = std::make_unique<FakeHttpTransport>(
            [&](const FakeHttpTransport::RecordedRequest &req,
                HttpResponse &resp) -> int {
              if (req.url.find("/share/transfer?") != std::string::npos) {
                last_transfer_body = req.body;
                last_transfer_cookie.clear();
                for (const auto &h : req.headers) {
                  if (ascii_equals_ignore_case(h.name, "Cookie")) {
                    last_transfer_cookie = h.value;
                  }
                }
                resp.status = 200;
                resp.body = R"({"errno":0})";
                return 0;
              }
              if (req.url.find("method=list") != std::string::npos) {
                resp.status = 200;
                resp.body =
                    R"({"errno":0,"list":[{"fs_id":77,"path":"/clip.mp4","server_filename":"clip.mp4","size":4096,"isdir":0}]})";
                return 0;
              }
              if (req.url.find("method=streaming") != std::string::npos) {
                last_stream_url = req.url;
                resp.status = 200;
                resp.body = "#EXTM3U\n#EXTINF:10,\nseg0.ts\n";
                return 0;
              }
              if (req.url.find("method=categorylist") != std::string::npos) {
                last_cat_url = req.url;
                resp.status = 200;
                resp.body =
                    R"({"errno":0,"info":[{"fs_id":77,"path":"/clip.mp4","server_filename":"clip.mp4","size":4096,"isdir":0}]})";
                return 0;
              }
              resp.status = 404;
              return 0;
            });
        auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                       shared->download_urls,
                                       shared->provider_shared);
        return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                                 ObjStoreOptions{});
      };
    }

    std::string resp;
    ASSERT_EQ(send_admin_command(
                  cfg.admin_socket_path,
                  "cd-transfer-share sh99 uk77 rsk_abc 1001,1002 /saved",
                  &resp),
              0);
    EXPECT_NE(resp.find("OK transferred 2 item(s) to /saved"),
              std::string::npos);
    EXPECT_NE(last_transfer_body.find("1001"), std::string::npos);
    EXPECT_NE(last_transfer_body.find("1002"), std::string::npos);
    EXPECT_NE(last_transfer_cookie.find("BDCLND=rsk_abc"), std::string::npos);
    // /saved should have been invalidated from id_cache.
    DriveItem dummy;
    EXPECT_FALSE(shared->id_cache->get("/saved", &dummy));

    // Dash '-' means empty randsk (no BDCLND cookie).
    ASSERT_EQ(send_admin_command(
                  cfg.admin_socket_path,
                  "cd-transfer-share sh99 uk77 - 1001 /saved", &resp),
              0);
    EXPECT_NE(resp.find("OK transferred 1 item(s)"), std::string::npos);
    EXPECT_EQ(last_transfer_cookie.find("BDCLND="), std::string::npos);

    // Invalid fs_ids rejected cleanly.
    ASSERT_EQ(send_admin_command(
                  cfg.admin_socket_path,
                  "cd-transfer-share sh99 uk77 - 1001,bad /saved", &resp),
              0);
    EXPECT_NE(resp.find("ERROR invalid fs_id"), std::string::npos);

    // cd-streaming-url with explicit transcode type.
    ASSERT_EQ(send_admin_command(
                  cfg.admin_socket_path,
                  "cd-streaming-url /clip.mp4 M3U8_AUTO_720", &resp),
              0);
    EXPECT_NE(last_stream_url.find("type=M3U8_AUTO_720"), std::string::npos);
    EXPECT_NE(resp.find("#EXTM3U"), std::string::npos);
    EXPECT_NE(resp.find("\"type\":\"M3U8_AUTO_720\""), std::string::npos);

    // cd-category-list with named alias and limit.
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-category-list video 50", &resp),
              0);
    EXPECT_NE(last_cat_url.find("category=1"), std::string::npos);
    EXPECT_NE(last_cat_url.find("limit=50"), std::string::npos);
    EXPECT_NE(resp.find("\"category\":1"), std::string::npos);
    EXPECT_NE(resp.find("\"name\":\"clip.mp4\""), std::string::npos);

    // Invalid category rejected.
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path,
                                 "cd-category-list 99", &resp),
              0);
    EXPECT_NE(resp.find("ERROR invalid category"), std::string::npos);
  }

  // 3) Google Drive: cd-shared-drives.
  {
    TempDirGuard tmp("cd_r2_admin_gd");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
    cfg.api_base_url = "https://gd.mock.local/drive/v3";
    cfg.admin_socket_path = tmp.path() + "/gd.sock";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = [&]() -> std::unique_ptr<CloudDriveStore> {
        auto tr = std::make_unique<FakeHttpTransport>(
            [&](const FakeHttpTransport::RecordedRequest &req,
                HttpResponse &resp) -> int {
              if (req.url.find("/drives?pageSize=100") != std::string::npos) {
                resp.status = 200;
                resp.body =
                    R"({"drives":[{"id":"td-1","name":"Engineering"},{"id":"td-2","name":"Finance"}]})";
                return 0;
              }
              resp.status = 404;
              return 0;
            });
        auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                        shared->provider_shared);
        return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                                 ObjStoreOptions{});
      };
    }

    std::string resp;
    ASSERT_EQ(send_admin_command(cfg.admin_socket_path, "cd-shared-drives",
                                 &resp),
              0);
    EXPECT_NE(resp.find("\"count\":2"), std::string::npos);
    EXPECT_NE(resp.find("\"id\":\"td-1\""), std::string::npos);
    EXPECT_NE(resp.find("\"name\":\"Engineering\""), std::string::npos);
    EXPECT_NE(resp.find("\"id\":\"td-2\""), std::string::npos);
  }
}

TEST(CloudDriveReadCacheTest, FullFilePassthroughBackingFd) {
  TempDirGuard tmp("cd_pt_fd");
  SparseReadCache cache(tmp.path(), 16ULL * 1024 * 1024, 4096, 0, false);
  ASSERT_EQ(cache.init(), 0);

  const std::string key =
      SparseReadCache::make_key(Provider::kGoogleDrive, "file-pt-1", "rev-7");
  const uint64_t total_size = 8192;
  std::string blk0(4096, 'A');
  std::string blk1(4096, 'B');

  // Partially cached file (only block 0 present) MUST NOT qualify for full-file
  // kernel passthrough.
  ASSERT_EQ(cache.write_aligned_blocks(key, "file-pt-1", total_size, 0,
                                       blk0.data(), blk0.size()),
            0);
  int fd = -1;
  EXPECT_EQ(cache.open_fully_cached_fd(key, total_size, &fd), -ENOENT);
  EXPECT_EQ(fd, -1);

  // Once block 1 is also written (100% covered), open_fully_cached_fd succeeds
  // and returns an independent readable O_CLOEXEC fd that survives cache clear.
  ASSERT_EQ(cache.write_aligned_blocks(key, "file-pt-1", total_size, 4096,
                                       blk1.data(), blk1.size()),
            0);
  ASSERT_EQ(cache.open_fully_cached_fd(key, total_size, &fd), 0);
  ASSERT_GE(fd, 0);
  cache.clear();

  std::string readback(total_size, '\0');
  ASSERT_EQ(::pread(fd, readback.data(), total_size, 0),
            static_cast<ssize_t>(total_size));
  ::close(fd);
  EXPECT_EQ(readback, blk0 + blk1);
}

TEST(CloudDriveStoreTest, TryOpenFullReadCacheFdForPassthrough) {
  TempDirGuard tmp("cd_store_pt");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
  cfg.api_base_url = "https://gd.mock.local/drive/v3";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp.path() + "/rc";
  cfg.read_cache_block_size = 4096;
  cfg.read_cache_max_bytes = 8ULL * 1024 * 1024;
  cfg.journal_dir = tmp.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->read_cache, nullptr);
  const std::string payload = std::string(4096, 'P') + std::string(2048, 'Q');

  auto tr = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &,
          HttpResponse &resp) -> int {
        resp.status = 404;
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  DriveItem item;
  item.id = "gd-pt-1";
  item.name = "hot.bin";
  item.is_dir = false;
  item.size = payload.size();
  item.version = "v99";
  shared->id_cache->put("/hot.bin", item);

  // Cold cache -> -ENOENT
  int fd = -1;
  std::string ver;
  EXPECT_EQ(store.try_open_full_read_cache_fd("/hot.bin", &fd, &ver), -ENOENT);

  // Populate 100% of file in SparseReadCache -> succeeds with exact version.
  std::string key =
      SparseReadCache::make_key(Provider::kGoogleDrive, "gd-pt-1", "v99");
  ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                key, "gd-pt-1", payload.size(), 0, payload.data(),
                payload.size()),
            0);
  ASSERT_EQ(store.try_open_full_read_cache_fd("/hot.bin", &fd, &ver), 0);
  ASSERT_GE(fd, 0);
  EXPECT_EQ(ver, "v99");
  std::string got(payload.size(), '\0');
  ASSERT_EQ(::pread(fd, got.data(), payload.size(), 0),
            static_cast<ssize_t>(payload.size()));
  ::close(fd);
  EXPECT_EQ(got, payload);
}

TEST(CloudDriveStoreTest, TryGetAndListCachedXattrDirectFastPath) {
  TempDirGuard tmp("cd_store_xattr_fast");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
  cfg.api_base_url = "https://gd.mock.local/drive/v3";
  cfg.metadata_permissions = true;
  cfg.journal_dir = tmp.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  int http_calls = 0;
  auto tr = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &,
          HttpResponse &resp) -> int {
        http_calls++;
        resp.status = 404;
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // Uncached path -> -EAGAIN (forces background fallback) with 0 HTTP calls.
  char buf[256] = {};
  EXPECT_EQ(store.try_get_cached_xattr("/missing.txt", "user.clouddrive.id",
                                       buf, sizeof(buf)),
            -EAGAIN);
  EXPECT_EQ(store.try_list_cached_xattr("/missing.txt", buf, sizeof(buf)),
            -EAGAIN);
  EXPECT_EQ(http_calls, 0);

  // Cached item -> serves getxattr & listxattr directly with 0 HTTP calls.
  DriveItem item;
  item.id = "gd-fast-42";
  item.name = "fast.txt";
  item.is_dir = false;
  item.size = 123;
  item.version = "v7";
  shared->id_cache->put("/fast.txt", item);

  int n = store.try_get_cached_xattr("/fast.txt", "user.clouddrive.id", buf,
                                     sizeof(buf));
  ASSERT_GT(n, 0);
  EXPECT_EQ(std::string(buf, static_cast<size_t>(n)), "gd-fast-42");

  int ln = store.try_list_cached_xattr("/fast.txt", buf, sizeof(buf));
  ASSERT_GT(ln, 0);
  EXPECT_NE(std::string(buf, static_cast<size_t>(ln)).find("user.clouddrive.id"),
            std::string::npos);

  // Missing lazy permissions attribute -> returns -EAGAIN to allow remote fetch.
  EXPECT_EQ(store.try_get_cached_xattr(
                "/fast.txt", "user.clouddrive.permissions", buf, sizeof(buf)),
            -EAGAIN);
  EXPECT_EQ(http_calls, 0);
}

TEST(SparseReadCacheTest, GetFullyCachedFilePathForUserspaceBypass) {
  TempDirGuard tmp("cd_rc_bypass_path");
  SparseReadCache cache(tmp.path(), 16ULL * 1024 * 1024, 4096, 0, false);
  ASSERT_EQ(cache.init(), 0);

  const std::string key =
      SparseReadCache::make_key(Provider::kOneDrive, "file-bp-1", "etag-3");
  const uint64_t total_size = 6144;
  std::string blk0(4096, 'X');
  std::string blk1(2048, 'Y');

  // Partially cached file must NOT expose a bypass path.
  ASSERT_EQ(cache.write_aligned_blocks(key, "file-bp-1", total_size, 0,
                                       blk0.data(), blk0.size()),
            0);
  std::string path;
  EXPECT_FALSE(cache.get_fully_cached_file_path(key, total_size, &path));
  EXPECT_TRUE(path.empty());

  // Fully cached file returns a canonical absolute .sparse path with exact size.
  ASSERT_EQ(cache.write_aligned_blocks(key, "file-bp-1", total_size, 4096,
                                       blk1.data(), blk1.size()),
            0);
  ASSERT_TRUE(cache.get_fully_cached_file_path(key, total_size, &path, true));
  ASSERT_FALSE(path.empty());
  EXPECT_EQ(path[0], '/');

  int fd = ::open(path.c_str(), O_RDONLY);
  ASSERT_GE(fd, 0);
  struct stat st {};
  ASSERT_EQ(::fstat(fd, &st), 0);
  EXPECT_EQ(static_cast<uint64_t>(st.st_size), total_size);
  std::string got(total_size, '\0');
  ASSERT_EQ(::pread(fd, got.data(), total_size, 0),
            static_cast<ssize_t>(total_size));
  ::close(fd);
  EXPECT_EQ(got, blk0 + blk1);

  // Invalidation immediately revokes bypass path eligibility.
  cache.invalidate_item("file-bp-1");
  EXPECT_FALSE(cache.get_fully_cached_file_path(key, total_size, &path));
}


}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem
